//! The TCP transport of the CIP profile: authenticated sessions between two
//! node identities, and the frames a session carries.
//!
//! One connection between two peers carries every link they share. A
//! session is authenticated when it is set up and every frame on it is
//! authenticated; payloads are not encrypted in session version 1.
//!
//! - [`session`] — the three handshake messages, the transcript both sides
//!   sign, and the derivation of the two frame keys. No I/O.
//! - [`frame`] — sealing and opening frames under those keys, and the frame
//!   payload types. No I/O.
//! - [`fabric`] — what a connection is to everything else here: a stream of
//!   bytes that something opens to an address and something accepts. TCP is
//!   one fabric; the types of a TCP socket are named in that file only.
//! - [`dial`] — which addresses may be dialled, and the dial: a peer's
//!   endpoints from the registry in order, each address held to the address
//!   policy, the dialling side of the handshake, and the wait before what
//!   was not reached is dialled again.
//! - [`peer`] — the accepting side of the handshake, and the session that
//!   follows a handshake of either side: a reader and a writer over the two
//!   halves of a connection.
//! - [`admission`] — what is remembered of those the node holds no
//!   session with: the handshakes under way, how often a source and an
//!   identity come, who is left alone after a violation, and what a dial
//!   did not reach. No I/O.
//! - [`manager`] — the table that says which session, if any, the node
//!   holds with each peer: which of two sessions with one peer stays, how
//!   many sessions there are and which gives way to one more, and the
//!   node being told when a session it held ended.
//! - [`limits`] — every bound, and what is counted.
//! - this file — the network a node registers on ([`TcpNetwork`]), its
//!   sender and the listener's loop.
//!
//! A node never opens a connection to a peer its state has not addressed:
//! a dial starts when the node sends a peer a message and holds no session
//! with it, and the message waits, within bounds, for the session. A send
//! never waits on a socket.
//!
//! What is here: a session is opened, authenticated, carries protocol
//! messages in both directions, the link handshake ahead of everything
//! else, and is closed for a violation or because another session with
//! the same peer stays; the node is told when a session it held ended;
//! what a peer may send in a given time is bounded, class by class; a
//! peer of which nothing is heard loses its session; and a node that
//! shuts down has what waits written first. The handshakes under way
//! are bounded, as is how often a source opens a connection and an
//! identity a session, and a peer that wrote something malformed is left
//! alone for a while. The sessions a node holds are bounded in number:
//! one more takes the place of the one longest idle, never that of a
//! peer the node holds a link with, and a session that carries no link
//! for a while is closed. A peer, an address or a name that a dial did
//! not reach is left alone for a time that doubles with each failure in
//! a row.

pub(crate) mod admission;
mod data_queue;
pub(crate) mod dial;
pub(crate) mod fabric;
pub(crate) mod frame;
pub(crate) mod limits;
pub(crate) mod manager;
pub(crate) mod peer;
pub(crate) mod session;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::time::{sleep_until, timeout_at, Instant};

use self::admission::{Book, Cooled, Entered, Source};
use self::data_queue::DataTopic;
use self::dial::Resolver;
use self::fabric::{Fabric, TcpFabric};
use self::limits::{Counters, TokenBucket};
pub use self::limits::{QueueBound, Rate, TransportLimits, TransportStats, MIN_PING_AFTER};
use self::manager::Table;
use self::peer::{accept_session, deadline, run_session, Lane, Refused, Route};
use super::{
    Inbound, InboundWindow, Network, NetworkHandle, NetworkSender, PeerDirectory, SessionPolicy,
};
use crate::crypto::ed25519::PUBLIC_KEY_LEN;
use crate::crypto::{Signer, Verifier};
use crate::error::NetworkError;
use crate::message::Message;
use crate::peer::PeerId;
use crate::profile::DeploymentId;
use crate::topic::TopicId;
use crate::wire::{self, convert, WireError};

/// How long the listener's loop waits before it asks again, after the
/// fabric failed to accept for a reason of the listener's own: a failure
/// that persists (no file descriptor left) must not turn the loop into one
/// that spins.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Whether a failed accept is the failure of one connection, which was
/// gone or broken before it could be handed over, and not of the listener.
///
/// Whoever opens connections can cause these on some systems, so the
/// listener does not pause for them: the next connection in line is one
/// somebody else may be waiting on. Every error that is not known to be of
/// this kind is taken as the listener's own.
fn concerns_one_connection(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
    )
}

/// The settings of a [`TcpNetwork`].
#[derive(Clone, Debug)]
pub struct TcpConfig {
    /// The address to listen on. A port of 0 is a port the operating
    /// system chooses; [`TcpNetwork::local_addr`] gives it.
    pub listen: SocketAddr,
    /// Whether peers may be dialled at loopback, link-local and private
    /// addresses. Off, a registry entry cannot point this node's dials at
    /// the machine it runs on or at the network behind it. A devnet, whose
    /// nodes share one machine, sets it.
    pub allow_private_addresses: bool,
    /// The bounds of the transport.
    pub limits: TransportLimits,
    /// The seed of the random part of the waits between dials. For
    /// tests, which need the same waits every time; a node that runs
    /// leaves it out, and the random parts come from the operating
    /// system.
    pub jitter_seed: Option<u64>,
}

/// Why a [`TcpNetwork`] could not be made.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The listening address could not be bound.
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        /// The address asked for.
        addr: SocketAddr,
        /// What the operating system answered.
        source: std::io::Error,
    },
    /// The signer's key is not an Ed25519 public key: no session could be
    /// authenticated under it.
    #[error("the signing key is not a 32-byte Ed25519 key")]
    UnsupportedIdentity,
}

/// The network of a node of the CIP profile: sessions over TCP with the
/// peers the node's state addresses and with the registered peers that
/// address it.
///
/// One node registers on one network: the identity it registers under is
/// the key the network signs its sessions with. The network listens from
/// [`bind`](Self::bind) on and accepts from the moment the node
/// registers, so that nothing arrives before there is a mailbox for it.
///
/// The network's tasks end when the network and every handle of it are
/// dropped.
pub struct TcpNetwork {
    transport: Transport<TcpFabric>,
}

impl TcpNetwork {
    /// Binds the listening socket of a network that signs as `signer`, in
    /// `deployment`, and asks `directory` where a peer is and whether it
    /// is registered.
    ///
    /// `signer` holds the node's identity key, an Ed25519 key, and
    /// `verifier` verifies Ed25519 signatures: the pair a node of the CIP
    /// profile is built with.
    pub async fn bind(
        config: TcpConfig,
        deployment: DeploymentId,
        signer: Arc<dyn Signer>,
        verifier: Arc<dyn Verifier>,
        directory: Arc<dyn PeerDirectory>,
    ) -> Result<Arc<Self>, TransportError> {
        // The key is looked at before a socket is bound.
        Shared::identity_of(signer.as_ref())?;
        let fabric =
            TcpFabric::bind(config.listen)
                .await
                .map_err(|source| TransportError::Bind {
                    addr: config.listen,
                    source,
                })?;
        let transport = Transport::new(
            fabric,
            &config,
            deployment,
            signer,
            verifier,
            directory,
            dial::system_resolver(),
        )?;
        Ok(Arc::new(Self { transport }))
    }

    /// The address the network listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.transport.local_addr()
    }

    /// The peers the network holds an authenticated session with.
    #[must_use]
    pub fn connected_peers(&self) -> BTreeSet<PeerId> {
        self.transport.connected_peers()
    }

    /// What the network has counted since it was made.
    #[must_use]
    pub fn stats(&self) -> TransportStats {
        self.transport.stats()
    }
}

impl Network for TcpNetwork {
    /// Registers the node `id`: the identity of the network's signer and
    /// no other ([`NetworkError::IdentityMismatch`]), once
    /// ([`NetworkError::DuplicateRegistration`]). Called on a tokio
    /// runtime, which the network's tasks then run on.
    async fn register(&self, id: PeerId) -> Result<NetworkHandle, NetworkError> {
        self.transport.register(id)
    }
}

/// The network over any fabric: [`TcpNetwork`] is this over TCP, and the
/// tests run it over pipes in memory.
pub(crate) struct Transport<F: Fabric> {
    fabric: Arc<F>,
    shared: Arc<Shared>,
    alive: Arc<Alive>,
    /// The requests for a dial, until the node registers and the task that
    /// serves them is started.
    dial_requests: Mutex<Option<UnboundedReceiver<PeerId>>>,
}

/// Held by the network and by every sender of it. When the last one is
/// dropped the channel closes, and every task of the transport, which
/// waits on it beside its work, ends.
struct Alive(#[allow(dead_code, reason = "held for what dropping it does")] watch::Sender<()>);

impl<F: Fabric> Transport<F> {
    /// A transport over `fabric`, which is already listening.
    pub(crate) fn new(
        fabric: F,
        config: &TcpConfig,
        deployment: DeploymentId,
        signer: Arc<dyn Signer>,
        verifier: Arc<dyn Verifier>,
        directory: Arc<dyn PeerDirectory>,
        resolver: Resolver,
    ) -> Result<Self, TransportError> {
        let (self_id, self_key) = Shared::identity_of(signer.as_ref())?;
        let limits = config.limits.clone().effective();
        let (alive, stop) = watch::channel(());
        let (dials, dial_requests) = unbounded_channel();
        let shared = Shared {
            self_id,
            self_key,
            deployment: *deployment.as_bytes(),
            signer,
            verifier,
            directory,
            resolver,
            allow_private: config.allow_private_addresses,
            policy: Mutex::new(None),
            started: Instant::now(),
            recovery_pace: Mutex::new(TokenBucket::new(limits.recovery_out_rate, 0)),
            stats: Counters::default(),
            window: Arc::new(InboundWindow::new(limits.inbound_window)),
            book: Mutex::new(Book::new(config.jitter_seed)),
            partings: Semaphore::new(limits.max_closing_sessions),
            lookups: Arc::new(Semaphore::new(limits.max_name_lookups)),
            limits,
            mailbox: OnceLock::new(),
            table: Mutex::new(Table::default()),
            dials,
            next_session: AtomicU64::new(0),
            closing: watch::Sender::new(None),
            running: Arc::new(watch::Sender::new(0)),
            stop,
        };
        Ok(Self {
            fabric: Arc::new(fabric),
            shared: Arc::new(shared),
            alive: Arc::new(Alive(alive)),
            dial_requests: Mutex::new(Some(dial_requests)),
        })
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.fabric.local_addr()
    }

    pub(crate) fn connected_peers(&self) -> BTreeSet<PeerId> {
        self.shared.connected_peers()
    }

    pub(crate) fn stats(&self) -> TransportStats {
        self.shared.stats.snapshot()
    }

    /// Registers the node and starts accepting and dialling.
    pub(crate) fn register(&self, id: PeerId) -> Result<NetworkHandle, NetworkError> {
        if id != self.shared.self_id {
            return Err(NetworkError::IdentityMismatch(id));
        }
        let dial_requests = self
            .dial_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(dial_requests) = dial_requests else {
            return Err(NetworkError::DuplicateRegistration(id));
        };
        let (mailbox, delivered) = unbounded_channel();
        // The requests were there, so this is the first registration and
        // the mailbox is not set yet.
        let _ = self.shared.mailbox.set(mailbox);

        self.shared.spawn(accept_connections(
            Arc::clone(&self.shared),
            Arc::clone(&self.fabric),
        ));
        self.shared.spawn(serve_dials(
            Arc::clone(&self.shared),
            Arc::clone(&self.fabric),
            dial_requests,
        ));
        self.shared.spawn(maintain(Arc::clone(&self.shared)));
        let sender = TcpSender {
            shared: Arc::clone(&self.shared),
            _alive: Arc::clone(&self.alive),
        };
        Ok(NetworkHandle::new(
            id,
            NetworkSender::Tcp(sender),
            delivered,
            Some(Arc::clone(&self.shared.window)),
        ))
    }
}

impl<F: Fabric> Network for Transport<F> {
    async fn register(&self, id: PeerId) -> Result<NetworkHandle, NetworkError> {
        Transport::register(self, id)
    }
}

/// The sending half of a handle of the TCP network.
#[derive(Clone)]
pub(crate) struct TcpSender {
    shared: Arc<Shared>,
    _alive: Arc<Alive>,
}

impl TcpSender {
    /// Hands `message` to the session with `to`, or has a session opened
    /// and the message wait for it. Never waits on a socket.
    ///
    /// The sender of a frame is the identity the session authenticated,
    /// which is this network's own: there is nothing for a caller to
    /// state.
    ///
    /// A message waits in the queue of its class: a link message is
    /// written before any published message that waits, and a published
    /// message before any message of the recovery exchange.
    ///
    /// [`NetworkError::NotEncodable`] for a message with no wire encoding,
    /// which is not sent, and [`NetworkError::Closed`] once the network is
    /// shutting down. A message that finds its queue full, or whose peer
    /// cannot be reached, is dropped without an error: to the node an
    /// unreachable peer is a silent one.
    pub(crate) fn send(&self, to: &PeerId, message: &Message) -> Result<(), NetworkError> {
        let wire = convert::to_wire(message).map_err(NetworkError::NotEncodable)?;
        let lane = Lane::of(wire.class());
        let payload = frame::protocol_payload(&wire::encode(&wire));
        let limit = self.shared.limits.max_frame_payload;
        if payload.len() > limit {
            return Err(NetworkError::NotEncodable(WireError::TooLarge {
                field: "protocol message",
                limit: limit.saturating_sub(1),
                got: payload.len().saturating_sub(1),
            }));
        }
        let topic = match message {
            Message::Dissemination(signed) => Some(self.shared.data_topic(&signed.plain.topic)),
            _ => None,
        };
        self.shared.offer(to, Route { lane, topic }, payload)
    }

    /// Gives the network the node's answers about its peers. From now on
    /// a registered peer that opens a connection is answered only if a
    /// session with it has a use to the node. A second call replaces the
    /// answers of the first.
    pub(crate) fn attach_session_policy(&self, policy: Arc<dyn SessionPolicy>) {
        let attached = self.shared.policy.lock();
        *attached.unwrap_or_else(PoisonError::into_inner) = Some(policy);
    }

    /// The node's state reported `peer` for a link message it had no right
    /// to deliver: the session with it, if there is one, is closed with
    /// `Close(Violation)`, and the peer is left alone for a while
    /// ([`violation_cooloff`](TransportLimits::violation_cooloff)).
    pub(crate) fn report_violation(&self, peer: &PeerId) {
        self.shared.violated(peer, None);
    }

    /// Shuts the network down, giving what the node has handed it the time
    /// the transport gives a shutdown
    /// ([`shutdown_flush`](TransportLimits::shutdown_flush)) to be written.
    ///
    /// From the call on the network accepts no connection, takes no session
    /// a peer opens and takes nothing to send. Every session writes the
    /// link messages and the published messages that wait on it, says
    /// `Close(Shutdown)` and ends; a dial that is under way may still give
    /// a session, which writes the frames that waited for it and closes. A
    /// dial is under way from the send that asked for it, so a message sent
    /// just before this call to a peer with no session is waited for.
    /// Returns when every session has ended or the time has passed,
    /// whichever comes first: a peer that cannot be reached, or does not
    /// read, within that time does not get what was meant for it, and is
    /// left with a session that ended without a word.
    ///
    /// The network does not come back from it. A second call waits for the
    /// first one's deadline.
    pub(crate) async fn flush_and_close(&self) {
        let until = deadline(Instant::now(), self.shared.limits.shutdown_flush);
        self.shared.begin_flush(until);
        // The deadline the first call set, were this not the first.
        let until = self.shared.closing.borrow().unwrap_or(until);
        let mut running = self.shared.running.subscribe();
        let all_ended = running.wait_for(|running| *running == 0);
        let _ = timeout_at(until, all_ended).await;
    }
}

/// What every task of a transport shares.
pub(crate) struct Shared {
    /// The node's identity, and its 32 bytes.
    self_id: PeerId,
    self_key: [u8; PUBLIC_KEY_LEN],
    deployment: [u8; DeploymentId::LEN],
    signer: Arc<dyn Signer>,
    verifier: Arc<dyn Verifier>,
    directory: Arc<dyn PeerDirectory>,
    resolver: Resolver,
    allow_private: bool,
    /// The node's answers about its peers, from the moment the node gave
    /// them. Until then a registered peer is taken as it is.
    policy: Mutex<Option<Arc<dyn SessionPolicy>>>,
    /// When the transport was made: the moment its counts take their
    /// time from.
    started: Instant,
    /// What the node may write of the recovery exchange, on all its
    /// sessions together.
    recovery_pace: Mutex<TokenBucket>,
    limits: TransportLimits,
    stats: Counters,
    /// The bound on the frames delivered to the node and not yet applied.
    window: Arc<InboundWindow>,
    /// What is remembered of those the node holds no session with. Taken
    /// for a look or a change and never across a wait; after the table of
    /// sessions when both are needed, never before it.
    book: Mutex<Book>,
    /// One place for each session the node does not hold that takes the
    /// time to say why it closes.
    partings: Semaphore,
    /// One place for each name lookup in flight, held until the resolver
    /// is done with it.
    lookups: Arc<Semaphore>,
    /// The node's mailbox, from its registration on.
    mailbox: OnceLock<UnboundedSender<Inbound>>,
    /// The peers the node holds a session with or is dialling.
    table: Mutex<Table>,
    /// Where a dial is asked for. At most one is under way for a peer.
    dials: UnboundedSender<PeerId>,
    next_session: AtomicU64,
    /// Until when the sessions may write what waits, once the node is
    /// shutting down: what the listener and the dials watch. The table has
    /// the same moment under its lock.
    closing: watch::Sender<Option<Instant>>,
    /// How many dials were asked for and have not ended, and how many
    /// sessions are running. A shutdown waits for none.
    running: Arc<watch::Sender<usize>>,
    /// Closes when the network and every sender of it are dropped.
    stop: watch::Receiver<()>,
}

impl Shared {
    /// The identity a signer signs as, when its key is an Ed25519 key.
    fn identity_of(signer: &dyn Signer) -> Result<(PeerId, [u8; PUBLIC_KEY_LEN]), TransportError> {
        let key = signer.public_key();
        let id = PeerId::from_ed25519(key.as_bytes())
            .map_err(|_| TransportError::UnsupportedIdentity)?;
        let bytes = *id
            .ed25519_bytes()
            .ok_or(TransportError::UnsupportedIdentity)?;
        Ok((id, bytes))
    }

    /// Runs `task` until it ends or the transport is dropped.
    fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut stop = self.stop.clone();
        tokio::spawn(async move {
            tokio::select! {
                // Nothing is ever sent: this is the channel closing.
                _ = stop.changed() => {}
                () = task => {}
            }
        });
    }

    /// The node's answers about its peers, if the node gave them. Asked
    /// with none of the transport's locks held: the answer is read from
    /// the node's state, under the state's own lock.
    fn policy(&self) -> Option<Arc<dyn SessionPolicy>> {
        let attached = self.policy.lock();
        attached.unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// `topic` as the data queue of a session keeps it, with the budget
    /// the node gives it.
    fn data_topic(&self, topic: &TopicId) -> Arc<DataTopic> {
        let flow = self.policy().and_then(|policy| policy.topic_flow(topic));
        Arc::new(DataTopic {
            topic: topic.clone(),
            flow,
        })
    }

    /// The time, as the transport's counts read it: the milliseconds
    /// since the transport was made.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Whether the node may write a frame of the recovery exchange of
    /// `len` bytes now; if so it is counted, and if not, in how many
    /// milliseconds it may.
    fn pace_recovery(&self, len: usize) -> Result<(), u64> {
        let pace = self.recovery_pace.lock();
        let mut pace = pace.unwrap_or_else(PoisonError::into_inner);
        pace.take(u64::try_from(len).unwrap_or(u64::MAX), self.now_ms())
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        // Nothing panics while it holds the book.
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place among the handshakes under way for a connection from
    /// `from`, and what tells its task that it lost the place to a newer
    /// connection. `None` for a connection that gets none: its source is
    /// left alone after a violation, opened more connections than a
    /// source may in the time, or has as many in their handshake as a
    /// source may.
    ///
    /// When there are as many handshakes under way as there may be, the
    /// oldest loses its place to this one.
    fn place_for(self: &Arc<Self>, from: &SocketAddr) -> Option<(Place, oneshot::Receiver<()>)> {
        let source = Source::of(from);
        let now = self.now_ms();
        let limits = &self.limits;
        let (evict, evicted) = oneshot::channel();
        let mut book = self.book();
        if book.cooling.active(&Cooled::Source(source), now) {
            return None;
        }
        let rate = limits.accept_rate_per_source;
        if !book.accepts.take(&source, rate, now, limits.max_remembered) {
            return None;
        }
        let entered = book.pending.enter(
            source,
            evict,
            limits.max_pending_inbound,
            limits.max_pending_per_source,
        );
        drop(book);
        let Entered::Placed { id, evicted: lost } = entered else {
            return None;
        };
        self.tell_evicted(lost);
        let place = Place {
            shared: Arc::clone(self),
            id,
        };
        Some((place, evicted))
    }

    /// Tells a connection that lost its place among the handshakes that
    /// it did.
    fn tell_evicted(&self, lost: Option<oneshot::Sender<()>>) {
        if let Some(lost) = lost {
            // Its task may have ended on its own just now.
            let _ = lost.send(());
            self.stats.handshakes_evicted_inbound.add();
        }
    }

    /// The connection at `place` claims `identity`, and the node means to
    /// answer it: when as many others from the same source claim the same
    /// in their handshake as may, the oldest of them loses its place.
    fn claim(&self, place: u64, identity: &PeerId) {
        let per_identity = self.limits.max_pending_per_identity;
        let lost = self.book().pending.claim(place, identity, per_identity);
        self.tell_evicted(lost);
    }

    /// Whether `peer` is left alone after a violation.
    fn is_cooling(&self, peer: &PeerId) -> bool {
        let now = self.now_ms();
        let whom = Cooled::Identity(peer.clone());
        self.book().cooling.active(&whom, now)
    }

    /// `peer` wrote something malformed under its own key, or the node's
    /// state reported it: it is left alone for a while, and so are the
    /// sources its connections came from, of those it opened.
    fn cool_off(&self, peer: &PeerId, source: Option<Source>, also: Option<Source>) {
        let now = self.now_ms();
        let cooloff = self.limits.violation_cooloff.as_millis();
        let until = now.saturating_add(u64::try_from(cooloff).unwrap_or(u64::MAX));
        let at_most = self.limits.max_remembered;
        let mut book = self.book();
        let whom = Cooled::Identity(peer.clone());
        book.cooling.start(whom, until, now, at_most);
        for source in [source, also].into_iter().flatten() {
            book.cooling
                .start(Cooled::Source(source), until, now, at_most);
        }
        drop(book);
        self.stats.cooloffs_started.add();
    }

    /// Whether `peer`, which completed a handshake, may open a session
    /// now: an identity opens so many in a time and no more. Counted
    /// either way.
    fn session_in_rate(&self, peer: &PeerId) -> bool {
        let now = self.now_ms();
        let rate = self.limits.session_rate_per_identity;
        let at_most = self.limits.max_remembered;
        let may = self.book().sessions.take(peer, rate, now, at_most);
        if !may {
            self.stats.sessions_refused_rate.add();
        }
        may
    }

    fn next_session_number(&self) -> u64 {
        self.next_session.fetch_add(1, Ordering::Relaxed)
    }

    /// Puts `inbound` in the node's mailbox. `false` when there is no node
    /// to take it.
    fn deliver(&self, inbound: Inbound) -> bool {
        self.mailbox
            .get()
            .is_some_and(|mailbox| mailbox.send(inbound).is_ok())
    }

    /// Waits until the node began to shut down, and returns the moment
    /// its sessions have until. Never returns for a node that does not.
    async fn flush_begun(&self) -> Instant {
        let mut closing = self.closing.subscribe();
        let until = match closing.wait_for(Option::is_some).await {
            Ok(until) => *until,
            Err(_) => None,
        };
        match until {
            Some(until) => until,
            // The sender is this struct's own: not reached while a task
            // holds it.
            None => pending().await,
        }
    }

    /// Waits until the node shut down and the time its sessions had for
    /// what waited has passed. Never returns for a node that does not.
    async fn flush_is_over(&self) {
        let until = self.flush_begun().await;
        sleep_until(until).await;
    }
}

/// A place among the handshakes under way, from the accept to the end of
/// the handshake: given back when this is dropped.
struct Place {
    shared: Arc<Shared>,
    id: u64,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.shared.book().pending.leave(self.id);
    }
}

/// The listener's loop: each connection the fabric accepts is given a
/// place among the handshakes under way ([`Shared::place_for`]), or
/// closed at once when it gets none, and a task of its own that runs its
/// handshake and, if that completes, its session. A connection that loses
/// its place to a newer one is closed where it is.
///
/// An accept that fails is counted. When the failure is the listener's
/// own the loop pauses before it asks again; when it is one connection's,
/// it asks again at once. The loop ends when the node shuts down.
///
/// A connection that has not completed its handshake holds one place, one
/// task and one array of 129 bytes, for at most the time a handshake is
/// given.
async fn accept_connections<F: Fabric>(shared: Arc<Shared>, fabric: Arc<F>) {
    loop {
        let accepted = tokio::select! {
            accepted = fabric.accept() => accepted,
            // A node that is shutting down accepts nothing more.
            _ = shared.flush_begun() => return,
        };
        let (mut stream, from) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                shared.stats.accepts_failed.add();
                if concerns_one_connection(&error) {
                    // At debug: whoever can open a connection can cause
                    // this as often as it likes.
                    tracing::debug!(
                        target: "pubsub_node::network::tcp",
                        %error,
                        "accept.connection_failed",
                    );
                } else {
                    // At most ten of these a second: the pause is here.
                    tracing::warn!(
                        target: "pubsub_node::network::tcp",
                        %error,
                        "accept.failed",
                    );
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                }
                continue;
            }
        };
        let accepted = Instant::now();
        let Some((place, mut evicted)) = shared.place_for(&from) else {
            shared.stats.handshakes_refused_inbound.add();
            tracing::debug!(
                target: "pubsub_node::network::tcp",
                %from,
                "handshake.no_place",
            );
            continue;
        };
        let session = Arc::clone(&shared);
        shared.spawn(async move {
            let outcome = tokio::select! {
                outcome = accept_session(&session, &mut stream, accepted, place.id) => outcome,
                // Nothing is sent but the word that the place is lost.
                Ok(()) = &mut evicted => Err(Refused::Evicted),
            };
            drop(place);
            let source = Some(Source::of(&from));
            match outcome {
                Ok((peer, keys)) => run_session(session, peer, source, stream, keys).await,
                Err(refused) => {
                    session.stats.handshakes_failed_inbound.add();
                    // At debug: whoever can open a connection can cause
                    // this as often as it likes.
                    tracing::debug!(
                        target: "pubsub_node::network::tcp",
                        %from,
                        ?refused,
                        "handshake.refused",
                    );
                }
            }
        });
    }
}

/// Looks after the transport, once in every
/// [`maintenance_interval`](TransportLimits::maintenance_interval), until
/// the node shuts down: the sessions held with peers the node has no
/// link with are closed when they have waited long enough for one, and
/// what need not be remembered any more is forgotten.
async fn maintain(shared: Arc<Shared>) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(shared.limits.maintenance_interval) => {}
            _ = shared.flush_begun() => return,
        }
        shared.reap_unlinked();
        let now = shared.now_ms();
        let mut book = shared.book();
        book.accepts.prune(now);
        book.sessions.prune(now);
        book.cooling.prune(now);
        // A failure is remembered for as long again as the longest wait
        // lasts, twice: what fails again within that waits longer.
        let keep = shared.limits.backoff_max.saturating_mul(2);
        book.backoff.prune(now, keep);
        book.stays.prune(now, shared.limits.stay_gap);
    }
}

/// Starts a dial for each peer one is asked for.
async fn serve_dials<F: Fabric>(
    shared: Arc<Shared>,
    fabric: Arc<F>,
    mut asked: UnboundedReceiver<PeerId>,
) {
    while let Some(peer) = asked.recv().await {
        shared.spawn(dial::dial(Arc::clone(&shared), Arc::clone(&fabric), peer));
    }
}
