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
//!   policy, the dialling side of the handshake.
//! - [`peer`] — the accepting side of the handshake, and the session that
//!   follows a handshake of either side: a reader and a writer over the two
//!   halves of a connection.
//! - [`limits`] — every bound, and what is counted.
//! - this file — the network a node registers on ([`TcpNetwork`]), its
//!   sender, the listener's loop, and the table that says which session,
//!   if any, the node holds with each peer.
//!
//! A node never opens a connection to a peer its state has not addressed:
//! a dial starts when the node sends a peer a message and holds no session
//! with it, and the message waits, within bounds, for the session. A send
//! never waits on a socket.
//!
//! What is here is the first part of the transport. A session is opened,
//! authenticated, carries protocol messages in both directions and is
//! closed for a violation. Which of two sessions with one peer survives
//! when both sides dialled at once, the node being told that a session
//! ended, the queues by class, a graceful shutdown, and the limits on
//! sessions and on what a session may send are not built yet.

pub(crate) mod dial;
pub(crate) mod fabric;
pub(crate) mod frame;
pub(crate) mod limits;
pub(crate) mod peer;
pub(crate) mod session;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::{watch, Semaphore};
use tokio::time::Instant;

use self::dial::{DialQueue, Resolver};
use self::fabric::{Fabric, TcpFabric};
use self::frame::CloseReason;
use self::limits::Counters;
pub use self::limits::{QueueBound, TransportLimits, TransportStats};
use self::peer::{accept_session, run_session, Offered, SessionHandle};
use super::{Inbound, InboundWindow, Network, NetworkHandle, NetworkSender, PeerDirectory};
use crate::crypto::ed25519::PUBLIC_KEY_LEN;
use crate::crypto::{Signer, Verifier};
use crate::error::NetworkError;
use crate::message::Message;
use crate::peer::PeerId;
use crate::profile::DeploymentId;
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
            stats: Counters::default(),
            window: Arc::new(InboundWindow::new(limits.inbound_window)),
            pending: Arc::new(Semaphore::new(limits.max_pending_inbound)),
            lookups: Arc::new(Semaphore::new(limits.max_name_lookups)),
            limits,
            mailbox: OnceLock::new(),
            table: Mutex::new(BTreeMap::new()),
            dials,
            next_session: AtomicU64::new(0),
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
    /// [`NetworkError::NotEncodable`] for a message with no wire encoding,
    /// which is not sent. A message that finds its queue full, or whose
    /// peer cannot be reached, is dropped without an error: to the node an
    /// unreachable peer is a silent one.
    pub(crate) fn send(&self, to: &PeerId, message: &Message) -> Result<(), NetworkError> {
        let wire = convert::to_wire(message).map_err(NetworkError::NotEncodable)?;
        let payload = frame::protocol_payload(&wire::encode(&wire));
        let limit = self.shared.limits.max_frame_payload;
        if payload.len() > limit {
            return Err(NetworkError::NotEncodable(WireError::TooLarge {
                field: "protocol message",
                limit: limit.saturating_sub(1),
                got: payload.len().saturating_sub(1),
            }));
        }
        self.shared.offer(to, payload)
    }

    /// The node's state reported `peer` for a link message it had no right
    /// to deliver: the session with it, if there is one, is closed with
    /// `Close(Violation)`.
    pub(crate) fn report_violation(&self, peer: &PeerId) {
        self.shared.close_session(peer, CloseReason::Violation);
    }
}

/// What the node holds for one peer: a session, a dial under way with the
/// frames that wait for it, or both. A peer with neither has no entry.
#[derive(Default)]
struct PeerEntry {
    session: Option<SessionHandle>,
    dial: Option<DialQueue>,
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
    limits: TransportLimits,
    stats: Counters,
    /// The bound on the frames delivered to the node and not yet applied.
    window: Arc<InboundWindow>,
    /// One place for each accepted connection whose handshake is under
    /// way.
    pending: Arc<Semaphore>,
    /// One place for each name lookup in flight, held until the resolver
    /// is done with it.
    lookups: Arc<Semaphore>,
    /// The node's mailbox, from its registration on.
    mailbox: OnceLock<UnboundedSender<Inbound>>,
    /// The peers the node holds a session with or is dialling.
    table: Mutex<BTreeMap<PeerId, PeerEntry>>,
    /// Where a dial is asked for. At most one is under way for a peer.
    dials: UnboundedSender<PeerId>,
    next_session: AtomicU64,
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

    fn table(&self) -> MutexGuard<'_, BTreeMap<PeerId, PeerEntry>> {
        // Nothing panics while it holds the table; were it to, the table
        // would still be what the last complete change left.
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connected_peers(&self) -> BTreeSet<PeerId> {
        let table = self.table();
        let connected = table.iter().filter(|(_, entry)| entry.session.is_some());
        connected.map(|(peer, _)| peer.clone()).collect()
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

    /// The send path: `payload` goes to the session with `to`; with no
    /// session it waits for the dial to `to`, which is started if none is
    /// under way.
    fn offer(&self, to: &PeerId, payload: Vec<u8>) -> Result<(), NetworkError> {
        if *to == self.self_id {
            self.stats.dropped_self.add();
            return Ok(());
        }
        let mut table = self.table();
        let entry = table.entry(to.clone()).or_default();
        let offered = match &entry.session {
            Some(session) => session.queue.offer(payload),
            None => Offered::Closed(payload),
        };
        let payload = match offered {
            Offered::Queued => return Ok(()),
            Offered::Full => {
                drop(table);
                self.dropped_for_want_of_room(to, "session");
                return Ok(());
            }
            Offered::Closed(payload) => payload,
        };
        // No session, or one that is over and has not said so yet.
        entry.session = None;
        let bound = self.limits.dial_queue;
        if let Some(waiting) = &mut entry.dial {
            if !waiting.push(Instant::now(), payload, bound) {
                drop(table);
                self.dropped_for_want_of_room(to, "dial");
            }
            return Ok(());
        }
        let mut waiting = DialQueue::default();
        let room = waiting.push(Instant::now(), payload, bound);
        entry.dial = Some(waiting);
        if self.dials.send(to.clone()).is_err() {
            // The task that dials is gone, and the transport with it.
            table.remove(to);
            return Err(NetworkError::Closed);
        }
        drop(table);
        if !room {
            self.dropped_for_want_of_room(to, "dial");
        }
        Ok(())
    }

    /// A frame for `to` found the queue it was offered to full, and is
    /// dropped: counted, and said at debug, since a peer that reads slowly
    /// causes one of these for every frame the node sends it.
    fn dropped_for_want_of_room(&self, to: &PeerId, queue: &'static str) {
        self.stats.dropped_outbound_queue_full.add();
        tracing::debug!(
            target: "pubsub_node::network::tcp",
            peer = %to,
            queue,
            "send.dropped",
        );
    }

    /// A handshake with `peer` completed: `session` is the one the node
    /// holds with it from now on.
    ///
    /// The frames that waited for a dial to `peer` are offered to it
    /// first, in the order they were sent, under the table's lock: a frame
    /// sent meanwhile comes after them. A session the node already held
    /// with `peer` is closed as a duplicate.
    ///
    /// A session the peer opened takes the frames and leaves the node's
    /// own dial, if one is under way, to run to its end.
    fn install(&self, peer: &PeerId, dialled: bool, session: SessionHandle) {
        let now = Instant::now();
        let mut table = self.table();
        let entry = table.entry(peer.clone()).or_default();
        let waited = if dialled {
            entry.dial.take()
        } else {
            entry.dial.as_mut().map(std::mem::take)
        };
        let (mut expired, mut refused) = (0usize, 0usize);
        if let Some(mut waited) = waited {
            let (fresh, old) = waited.drain(now, self.limits.dial_queue_age);
            expired = old;
            for payload in fresh {
                if session.queue.offer(payload) != Offered::Queued {
                    refused = refused.saturating_add(1);
                }
            }
        }
        if let Some(replaced) = entry.session.replace(session) {
            replaced.close(CloseReason::Duplicate);
        }
        drop(table);
        self.stats.dropped_outbound_expired.add_many(expired);
        self.stats.dropped_outbound_queue_full.add_many(refused);
        if expired > 0 || refused > 0 {
            tracing::info!(
                target: "pubsub_node::network::tcp",
                peer = %peer,
                expired,
                refused,
                "dial.frames_dropped",
            );
        }
    }

    /// The dial to `peer` ended without a session, because of `why`: the
    /// frames that waited for it are dropped.
    fn dial_failed(&self, peer: &PeerId, why: &'static str) {
        self.stats.dials_failed.add();
        let mut table = self.table();
        let mut dropped = 0usize;
        if let Some(entry) = table.get_mut(peer) {
            if let Some(waited) = entry.dial.take() {
                dropped = waited.len();
            }
            if entry.session.is_none() {
                table.remove(peer);
            }
        }
        drop(table);
        self.stats.dropped_outbound_dial_failed.add_many(dropped);
        // At debug: a dial is started by a message of the node's own, and
        // the node answers what a peer asks of it. A registered peer that
        // cannot be dialled, and that closes its session before the
        // answer, has this said once for each request it sends. Counted
        // in `dials_failed` whatever the level.
        tracing::debug!(
            target: "pubsub_node::network::tcp",
            peer = %peer,
            why,
            dropped,
            "dial.failed",
        );
    }

    /// The session numbered `number` with `peer` is over. If it is the one
    /// the node holds with `peer`, the node holds none.
    fn session_ended(&self, peer: &PeerId, number: u64) {
        let mut table = self.table();
        let Some(entry) = table.get_mut(peer) else {
            return;
        };
        if entry
            .session
            .as_ref()
            .is_some_and(|held| held.number == number)
        {
            entry.session = None;
        }
        if entry.session.is_none() && entry.dial.is_none() {
            table.remove(peer);
        }
    }

    /// Has the session with `peer`, if there is one, closed with `reason`.
    fn close_session(&self, peer: &PeerId, reason: CloseReason) {
        let table = self.table();
        if let Some(session) = table.get(peer).and_then(|entry| entry.session.as_ref()) {
            session.close(reason);
        }
    }
}

/// The listener's loop: each connection the fabric accepts is given a
/// place among the handshakes under way, or closed at once when there is
/// none, and a task of its own that runs its handshake and, if that
/// completes, its session.
///
/// An accept that fails is counted. When the failure is the listener's
/// own the loop pauses before it asks again; when it is one connection's,
/// it asks again at once.
///
/// A connection that has not completed its handshake holds one place, one
/// task and one array of 129 bytes, for at most the time a handshake is
/// given.
async fn accept_connections<F: Fabric>(shared: Arc<Shared>, fabric: Arc<F>) {
    loop {
        let (mut stream, from) = match fabric.accept().await {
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
        let Ok(place) = Arc::clone(&shared.pending).try_acquire_owned() else {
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
            let outcome = accept_session(&session, &mut stream, accepted).await;
            drop(place);
            match outcome {
                Ok((peer, keys)) => run_session(session, peer, false, stream, keys).await,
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
