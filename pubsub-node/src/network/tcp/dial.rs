//! Reaching a peer: which addresses may be dialled, the frames that wait
//! for a dial, and the dial itself.
//!
//! A node dials a peer when its state sends that peer a message and no
//! session with it exists. Where the peer is said to be comes from the
//! registry ([`PeerDirectory`](crate::network::PeerDirectory)), and what
//! the registry holds was written by the peer's operator: any host name,
//! any address. So nothing an endpoint says is trusted.
//!
//! - A host name is text. It is handed to the resolver and to nothing
//!   else, and it is not written to the log.
//! - Whether an address may be dialled is asked of every socket address,
//!   after resolution, of a literal address and of a name alike
//!   ([`address_allowed`]). The kind of host an endpoint gave decides
//!   nothing: a name can be the text of an address, or resolve to one of
//!   this machine's.
//! - Who answers at an address is proven by the session handshake, under
//!   the identity the node meant to reach. A wrong or hostile endpoint can
//!   fail, and can do nothing else.
//!
//! Every step has its own deadline and the dial as a whole has one. A dial
//! that ends without a session, for whatever reason, is the same thing to
//! the node: the peer did not answer.
//!
//! **What was not reached is left alone for a while**
//! ([`Backoff`](super::admission::Backoff)). A name that did not resolve
//! and an address where nothing answered, or where what answered did not
//! prove to be the peer, are passed over by the dials to that peer that
//! follow, for a time that doubles with each failure in a row; the dial
//! goes on to the peer's other endpoints. A peer that no dial reached, or
//! that ended its session before the session had lasted, is not dialled
//! at all for such a time: what the node sends it meanwhile is dropped,
//! as for a peer that does not answer, and a session the peer opens is
//! taken as ever. Each of these is remembered under the peer the dial was
//! for, and not under the address alone: the registry's entries are
//! written by their operators, and one of them naming the address of
//! another peer must not keep the node from dialling that peer.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{timeout, Instant};
use zeroize::Zeroizing;

use super::admission::Unreached;
use super::fabric::Fabric;
use super::limits::QueueBound;
use super::peer::{run_session, Route};
use super::session::{Initiator, SessionKeys, EPHEMERAL_LEN, REPLY_LEN};
use super::Shared;
use crate::chain::{Endpoint, HostAddr};
use crate::peer::PeerId;

/// Whether the transport may open a connection to `addr`.
///
/// Never: a port of 0; the unspecified address and the rest of
/// `0.0.0.0/8`; a multicast address; the IPv4 broadcast address.
///
/// Unless `allow_private` is set, also not: a loopback address; a
/// link-local one; a private IPv4 address (RFC 1918) or one of the shared
/// range (RFC 6598); a unique local IPv6 address, one of the site-local
/// range that came before it, or one under the prefix a network uses for
/// its own translation to IPv4 (RFC 8215). A registry entry is
/// written by its operator, and without this rule it could point a node's
/// dials at the machine the node runs on or at the network behind it. A
/// devnet, whose nodes share one machine, sets the flag.
///
/// An IPv6 address that stands for an IPv4 one (IPv4-mapped, or under the
/// well-known prefix of RFC 6052) is judged as the IPv4 address it stands
/// for, and as an IPv6 address too.
#[must_use]
pub(crate) fn address_allowed(addr: &SocketAddr, allow_private: bool) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(ip) => v4_allowed(ip, allow_private),
        IpAddr::V6(ip) => {
            v6_allowed(ip, allow_private)
                && embedded_v4(ip).is_none_or(|inner| v4_allowed(inner, allow_private))
        }
    }
}

fn v4_allowed(ip: Ipv4Addr, allow_private: bool) -> bool {
    let [first, second, ..] = ip.octets();
    // `0.0.0.0/8` is this host on this network: no destination.
    if first == 0 || ip.is_multicast() || ip.is_broadcast() {
        return false;
    }
    // 100.64.0.0/10, the shared address space.
    let shared = first == 100 && (64..128).contains(&second);
    allow_private || !(ip.is_loopback() || ip.is_link_local() || ip.is_private() || shared)
}

fn v6_allowed(ip: Ipv6Addr, allow_private: bool) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segments = ip.segments();
    // fec0::/10, site-local until RFC 3879 took it back.
    let site_local = segments[0] & 0xffc0 == 0xfec0;
    // 64:ff9b:1::/48: what it reaches is for the network around the node
    // to say, so it is no address of the internet.
    let local_translation = segments[..3] == [0x64, 0xff9b, 1];
    allow_private
        || !(ip.is_loopback()
            || ip.is_unicast_link_local()
            || ip.is_unique_local()
            || site_local
            || local_translation)
}

/// The IPv4 address an IPv6 address stands for: `::ffff:a.b.c.d`, which a
/// socket open to both families connects as IPv4, and `64:ff9b::a.b.c.d`,
/// which a translating gateway does.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return Some(mapped);
    }
    match ip.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
            let [a, b] = high.to_be_bytes();
            let [c, d] = low.to_be_bytes();
            Some(Ipv4Addr::new(a, b, c, d))
        }
        _ => None,
    }
}

/// What an endpoint asks the dialler to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// Dial this address.
    Address(SocketAddr),
    /// Resolve this name, and dial the addresses it gives at this port.
    Name(String, u16),
}

/// What `endpoint` asks for. Nothing is checked here: the address policy
/// is applied to socket addresses, after resolution.
pub(crate) fn target_of(endpoint: &Endpoint) -> Target {
    match &endpoint.host {
        HostAddr::V4(octets) => Target::Address(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(*octets)),
            endpoint.port,
        )),
        HostAddr::V6(octets) => Target::Address(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(*octets)),
            endpoint.port,
        )),
        HostAddr::Name(name) => Target::Name(name.clone(), endpoint.port),
    }
}

/// The addresses a name resolves to.
type Resolved = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;

/// One place among the name lookups in flight
/// ([`max_name_lookups`](super::TransportLimits::max_name_lookups)).
///
/// A resolver is handed the place with the question and keeps it for as
/// long as the work of answering goes on, which can be long after the dial
/// that asked stopped waiting: dropping it is what gives the place back.
pub(crate) struct LookupPlace(
    #[allow(dead_code, reason = "held for what dropping it does")] OwnedSemaphorePermit,
);

/// Resolves a host name and a port into at most so many socket addresses,
/// in the order the source of the answer gave them. The caller bounds the
/// time it waits; the resolver holds the place it is given until its own
/// work is over.
pub(crate) type Resolver = Arc<dyn Fn(String, u16, usize, LookupPlace) -> Resolved + Send + Sync>;

/// The resolver of the operating system.
///
/// The system's lookup is a call that blocks and cannot be interrupted, so
/// it runs on a thread of the runtime's pool for such calls, and a dial
/// that gives up at its deadline leaves the thread where it is until the
/// system answers or gives up in turn. The place goes with the call and
/// comes back when the call returns: no more threads of that pool are
/// ever held by lookups than there are places, however the names of the
/// registry resolve.
pub(crate) fn system_resolver() -> Resolver {
    Arc::new(|name, port, at_most, place| {
        Box::pin(async move {
            let lookup = tokio::task::spawn_blocking(move || {
                let _held_until_the_call_returns = place;
                let found = (name.as_str(), port).to_socket_addrs()?;
                Ok::<Vec<SocketAddr>, io::Error>(found.take(at_most).collect())
            });
            lookup.await.map_err(io::Error::other)?
        })
    })
}

/// The frames that wait for a dial to one peer, oldest first, each with
/// the moment it was offered and the queue of the session it is for.
#[derive(Default)]
pub(crate) struct DialQueue {
    frames: VecDeque<(Instant, Route, Vec<u8>)>,
    bytes: usize,
}

impl DialQueue {
    /// Adds `payload`, offered at `now` for the queue `route` names of the
    /// session to come, unless the queue would then hold more than `bound`
    /// allows. `false` when it was not added: the queue keeps what waited
    /// longer.
    pub(crate) fn push(
        &mut self,
        now: Instant,
        route: impl Into<Route>,
        payload: Vec<u8>,
        bound: QueueBound,
    ) -> bool {
        let Some(bytes) = self.bytes.checked_add(payload.len()) else {
            return false;
        };
        if self.frames.len() >= bound.frames || bytes > bound.bytes {
            return false;
        }
        self.bytes = bytes;
        self.frames.push_back((now, route.into(), payload));
        true
    }

    /// How many frames wait.
    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }

    /// Takes every frame out, oldest first, in two parts: those that have
    /// waited no longer than `age` at `now`, in order, and how many had
    /// waited longer.
    pub(crate) fn drain(&mut self, now: Instant, age: Duration) -> (Vec<(Route, Vec<u8>)>, usize) {
        self.bytes = 0;
        let mut expired = 0usize;
        let mut fresh = Vec::with_capacity(self.frames.len());
        for (offered, route, payload) in self.frames.drain(..) {
            if now.saturating_duration_since(offered) > age {
                expired = expired.saturating_add(1);
            } else {
                fresh.push((route, payload));
            }
        }
        (fresh, expired)
    }
}

/// Thirty-two fresh random bytes from the operating system, drawn into the
/// buffer that overwrites itself: the secret of one handshake's ephemeral
/// key.
pub(super) fn fresh_secret() -> Zeroizing<[u8; EPHEMERAL_LEN]> {
    let mut secret = Zeroizing::new([0; EPHEMERAL_LEN]);
    rand::rngs::OsRng.fill_bytes(secret.as_mut_slice());
    secret
}

/// The dialling side of the handshake over a connection that is open:
/// write the Hello that names `peer`, read the Reply, verify it under
/// `peer`'s key, write the Finish.
///
/// `None` for whatever does not end in a session: the stream failed or
/// ended, or the Reply does not verify. The caller bounds the time.
async fn initiate<S>(shared: &Shared, stream: &mut S, peer: &PeerId) -> Option<SessionKeys>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer_key = *peer.ed25519_bytes()?;
    let (initiator, hello) =
        Initiator::start(shared.deployment, shared.self_key, peer_key, fresh_secret());
    stream.write_all(&hello).await.ok()?;
    stream.flush().await.ok()?;
    let mut reply = [0; REPLY_LEN];
    stream.read_exact(&mut reply).await.ok()?;
    let (finish, keys) = initiator
        .on_reply(&reply, shared.signer.as_ref(), shared.verifier.as_ref())
        .ok()?;
    stream.write_all(&finish).await.ok()?;
    stream.flush().await.ok()?;
    Some(keys)
}

/// What one dial tried, for the waits between dials. It is kept where
/// the dial's task cannot lose it, so that a dial whose time ran out in
/// the middle of a step still says what it had tried.
///
/// It holds no more than a dial looks at: so many endpoints, and so many
/// addresses of each.
#[derive(Default)]
pub(super) struct Attempts {
    /// What was tried and not reached.
    failed: Vec<Unreached>,
    /// What was tried and reached.
    reached: Vec<Unreached>,
    /// What the dial is trying now.
    at: Option<Unreached>,
    /// Whether the dial waits for a place to look a name up in. The name
    /// is not what the dial is trying: it has not been asked for.
    waits_for_a_place: bool,
    /// When the first of what the dial passed over may be tried again: a
    /// count of milliseconds, as the transport counts. Passed over is
    /// what waits after a failure, and a name the dial could not ask for.
    passed_over: Option<u64>,
    /// Whether the dial has not come to everything yet that it knows the
    /// peer to have: an endpoint after the one it is at, or an address
    /// after the one it is at among those a name gave.
    more_to_look_at: bool,
}

impl Attempts {
    /// Whether `what` waits. If it does the dial passes it over, and
    /// remembers until when at the soonest.
    fn passes_over(&mut self, shared: &Shared, what: &Unreached) -> bool {
        let Some(until) = shared.left_alone(what) else {
            return false;
        };
        self.passed_over = Some(self.passed_over.map_or(until, |soonest| soonest.min(until)));
        true
    }

    /// The name the dial waited to ask for could not be asked for, for no
    /// fault of its own, and may be from `now_ms` on: it is passed over,
    /// and has not failed.
    fn not_asked(&mut self, now_ms: u64) {
        let soonest = self
            .passed_over
            .map_or(now_ms, |soonest| soonest.min(now_ms));
        self.passed_over = Some(soonest);
    }

    /// What the dial is at was not reached.
    fn failed(&mut self) {
        self.failed.extend(self.at.take());
    }

    /// What the dial is at was reached.
    fn reached(&mut self) {
        self.reached.extend(self.at.take());
    }
}

impl Shared {
    /// Until when `what` is left alone, if it is now.
    pub(super) fn left_alone(&self, what: &Unreached) -> Option<u64> {
        let now = self.now_ms();
        self.book().backoff.waits_until(what, now)
    }

    /// `peer` was not reached, or the session with it did not last: it is
    /// not dialled again for a while, longer after each time in a row.
    /// Returns for how long.
    pub(super) fn peer_failed(&self, peer: &PeerId) -> Duration {
        let now = self.now_ms();
        let span = (self.limits.backoff_base, self.limits.backoff_max);
        let at_most = self.limits.max_remembered;
        let mut book = self.book();
        let jitter = book.backoff.jitter();
        let whom = Unreached::Peer(peer.clone());
        let until = book.backoff.failed(whom, jitter, now, span, at_most);
        Duration::from_millis(until.saturating_sub(now))
    }

    /// A session the node held with `peer` ended, `lasted` after it was
    /// established, and no other took its place. One that lasted
    /// [`stable_after`](super::TransportLimits::stable_after) has the
    /// failures of the peer forgotten. A shorter one is a failure of the
    /// peer when it ended `by_the_peer`: the peer closed it, or its
    /// connection was lost.
    ///
    /// A short session this node ended is neither. The node closes a
    /// session for what it decided itself (no link came, nothing was
    /// heard, a violation, which has a cool-off of its own), and a frame
    /// whose tag fails can be the work of anyone on the path: were those
    /// failures of the peer, the node would stop dialling a peer for
    /// what the peer did not do.
    pub(super) fn session_lasted(&self, peer: &PeerId, lasted: Duration, by_the_peer: bool) {
        if lasted >= self.limits.stable_after {
            let whom = Unreached::Peer(peer.clone());
            self.book().backoff.reached(&whom);
            return;
        }
        if !by_the_peer {
            return;
        }
        let wait = self.peer_failed(peer);
        // At debug: the session's end is said at info where it ends.
        tracing::debug!(
            target: "pubsub_node::network::tcp",
            peer = %peer,
            lasted_ms = u64::try_from(lasted.as_millis()).unwrap_or(u64::MAX),
            wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            "session.short",
        );
    }

    /// The dial to `peer` is over, and `attempts` is what it tried. What
    /// it reached has its failures forgotten, and what it did not reach
    /// waits; a dial that stopped in the middle of a step did not reach
    /// what it was at. One that stopped while a name waited for a place
    /// had not asked for the name: it passed the name over, as it would
    /// have with the wait at its end.
    ///
    /// Without a session the peer waits too, and that is a failure of
    /// the peer, except when the dial tried nothing because everything
    /// it could try was passed over: then the peer is left alone until
    /// the first of that may be tried again, and has not failed.
    ///
    /// The failures of one dial share one random part, so that a peer
    /// with one address may be dialled again at the moment the address
    /// may. When the dial's time ran out with endpoints or addresses it
    /// had not come to, what it did try waits twice as long as the peer
    /// does now, however often either failed before: the dial that
    /// follows the peer's wait passes it over, and comes to the others.
    ///
    /// Returns how long the peer waits, if it does. A node that is
    /// shutting down dials nobody again, and remembers nothing.
    fn dial_is_over(
        &self,
        peer: &PeerId,
        attempts: &mut Attempts,
        gave_a_session: bool,
    ) -> Option<Duration> {
        if self.closing.borrow().is_some() {
            return None;
        }
        let now = self.now_ms();
        let span = (self.limits.backoff_base, self.limits.backoff_max);
        let at_most = self.limits.max_remembered;
        if std::mem::take(&mut attempts.waits_for_a_place) {
            attempts.not_asked(now);
        }
        attempts.failed();
        let twice = !gave_a_session && attempts.more_to_look_at;
        let whom = Unreached::Peer(peer.clone());
        let mut book = self.book();
        for what in attempts.reached.drain(..) {
            book.backoff.reached(&what);
        }
        if attempts.failed.is_empty() {
            if gave_a_session {
                return None;
            }
            if let Some(until) = attempts.passed_over {
                if until > now {
                    book.backoff.hold(whom, until, at_most);
                }
                return Some(Duration::from_millis(until.saturating_sub(now)));
            }
        }
        let jitter = book.backoff.jitter();
        // The peer first: what the dial tried may have to wait by it.
        let peer_waits = (!gave_a_session).then(|| {
            let until = book.backoff.failed(whom, jitter, now, span, at_most);
            until.saturating_sub(now)
        });
        for what in attempts.failed.drain(..) {
            book.backoff
                .failed(what.clone(), jitter, now, span, at_most);
            if let (true, Some(wait)) = (twice, peer_waits) {
                // Twice the peer's wait, and not twice its own: the
                // peer may have failed more often than it has.
                let until = now.saturating_add(wait.saturating_mul(2));
                book.backoff.hold(what, until, at_most);
            }
        }
        peer_waits.map(Duration::from_millis)
    }
}

/// The socket addresses of `target`, at most as many as a name may give.
/// None for a name that does not resolve in time, or gives no address,
/// none for a name that waits after it did not resolve, and none for a
/// name that could not be asked for.
///
/// A name is looked up in one of the places for lookups in flight. It
/// waits for a place for as long as a lookup is given, and has that time
/// again, whole, for the lookup once it has the place. With every place
/// held by a lookup that has not returned, the resolver is not asked, and
/// the name has not failed: whether it resolves is not known, and the
/// places are held by the names of other peers, which whoever wrote those
/// registry entries can have never resolve. The name is passed over, and
/// the peer is not held to a wait for it.
///
/// So the name is what the dial is at only from the moment it has its
/// place. Until then `attempts` says that the dial waits for one, and a
/// dial whose time runs out in that wait is told so
/// ([`Shared::dial_is_over`]).
async fn addresses_of(
    shared: &Shared,
    peer: &PeerId,
    target: Target,
    attempts: &mut Attempts,
) -> Vec<SocketAddr> {
    match target {
        Target::Address(addr) => vec![addr],
        Target::Name(name, port) => {
            let asked_for = Unreached::Name(peer.clone(), name.clone(), port);
            if attempts.passes_over(shared, &asked_for) {
                return Vec::new();
            }
            let at_most = shared.limits.max_addrs_per_name;
            let given = shared.limits.dns_timeout;
            let waiting = Arc::clone(&shared.lookups).acquire_owned();
            attempts.waits_for_a_place = true;
            let place = timeout(given, waiting).await;
            attempts.waits_for_a_place = false;
            let Ok(Ok(place)) = place else {
                attempts.not_asked(shared.now_ms());
                tracing::debug!(
                    target: "pubsub_node::network::tcp",
                    peer = %peer,
                    "dial.name_not_asked",
                );
                return Vec::new();
            };
            attempts.at = Some(asked_for);
            let asked = (shared.resolver)(name, port, at_most, LookupPlace(place));
            let why = match timeout(given, asked).await {
                Ok(Ok(mut found)) if !found.is_empty() => {
                    // Whatever the resolver was asked for, no more than
                    // this is looked at.
                    found.truncate(at_most);
                    attempts.reached();
                    return found;
                }
                Ok(Ok(_)) => "no_address",
                Ok(Err(_)) => "no_answer",
                Err(_) => "not_in_time",
            };
            attempts.failed();
            // The peer and not the name, which is untrusted text.
            tracing::debug!(
                target: "pubsub_node::network::tcp",
                peer = %peer,
                why,
                "dial.name_unresolved",
            );
            Vec::new()
        }
    }
}

/// One pass over the endpoints of `peer`, in the registry's order: the
/// first address that may be dialled, does not wait after a failure,
/// opens, and completes the handshake under `peer`'s identity wins. An
/// address is tried once in a pass, however often it is listed.
/// `attempts` is told what was tried and what came of it.
///
/// An address that may not be dialled is not remembered: whether it may
/// is asked again by every dial, and costs nothing to ask.
async fn reach<F: Fabric>(
    shared: &Shared,
    fabric: &F,
    peer: &PeerId,
    attempts: &mut Attempts,
) -> Option<(F::Stream, SessionKeys)> {
    let endpoints = shared.directory.endpoints(peer);
    let looked_at = shared.limits.max_endpoints_per_peer.min(endpoints.len());
    // An address listed twice, or that two names resolve to, is tried
    // once in a pass.
    let mut tried_here = std::collections::BTreeSet::new();
    for (nth, endpoint) in endpoints.iter().take(looked_at).enumerate() {
        let endpoints_follow = nth.saturating_add(1) < looked_at;
        attempts.more_to_look_at = endpoints_follow;
        let addresses = addresses_of(shared, peer, target_of(endpoint), attempts).await;
        let last = addresses.len().saturating_sub(1);
        for (mth, addr) in addresses.into_iter().enumerate() {
            attempts.more_to_look_at = endpoints_follow || mth < last;
            if !address_allowed(&addr, shared.allow_private) {
                tracing::debug!(
                    target: "pubsub_node::network::tcp",
                    peer = %peer,
                    %addr,
                    "dial.address_refused",
                );
                continue;
            }
            if !tried_here.insert(addr) {
                continue;
            }
            let tried = Unreached::Address(peer.clone(), addr);
            if attempts.passes_over(shared, &tried) {
                continue;
            }
            attempts.at = Some(tried);
            let opening = timeout(shared.limits.connect_timeout, fabric.connect(addr));
            let Ok(Ok(mut stream)) = opening.await else {
                attempts.failed();
                tracing::debug!(
                    target: "pubsub_node::network::tcp",
                    peer = %peer,
                    %addr,
                    "dial.connect_failed",
                );
                continue;
            };
            let handshake = timeout(
                shared.limits.handshake_timeout,
                initiate(shared, &mut stream, peer),
            );
            if let Ok(Some(keys)) = handshake.await {
                attempts.reached();
                return Some((stream, keys));
            }
            attempts.failed();
            shared.stats.handshakes_failed_outbound.add();
            tracing::debug!(
                target: "pubsub_node::network::tcp",
                peer = %peer,
                %addr,
                "dial.handshake_failed",
            );
        }
    }
    None
}

/// A dial that is under way. Dropped without a session, it tells the table
/// that the dial failed, however the dial came to stop: no endpoint
/// answered, the budget was spent, the transport's tasks are being ended,
/// or something the dial called panicked. The table has a peer down as
/// being dialled until it is told otherwise, and starts no second dial
/// for it meanwhile, so a dial that ended without a word would leave the
/// peer out of reach for as long as the node runs.
///
/// It also holds what the dial tried, and says it where the waits
/// between dials are kept ([`Shared::dial_is_over`]), with or without a
/// session.
struct UnderWay {
    shared: Arc<Shared>,
    peer: PeerId,
    /// Why the dial has no session, were it to end now; `None` once it
    /// has one.
    without: Option<&'static str>,
    attempts: Attempts,
}

impl UnderWay {
    /// The dial has its session: the table is told by the session.
    fn reached(mut self) {
        self.without = None;
        self.shared
            .dial_is_over(&self.peer, &mut self.attempts, true);
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        if let Some(why) = self.without {
            let wait = self
                .shared
                .dial_is_over(&self.peer, &mut self.attempts, false);
            self.shared.dial_failed(&self.peer, why, wait);
        }
    }
}

/// The dial to `peer`, from the lookup of its endpoints to the end of the
/// session it opens.
///
/// Within the dial budget: [`reach`]. With a session, the frames that
/// waited are written on it and the task goes on as that session. Without
/// one they are dropped, and the peer is not dialled again for a while:
/// the first message the node sends it after that starts another dial.
///
/// A dial that is under way when the node shuts down has until the
/// shutdown's deadline to give a session, and is given up then. The
/// shutdown waits for it from the moment it was asked for: the table
/// counts a dial from then until it is told how the dial ended, by the
/// session's install or by [`UnderWay`], and this task counts nothing.
pub(super) async fn dial<F: Fabric>(shared: Arc<Shared>, fabric: Arc<F>, peer: PeerId) {
    let mut under_way = UnderWay {
        shared: Arc::clone(&shared),
        peer: peer.clone(),
        without: Some("interrupted"),
        attempts: Attempts::default(),
    };
    let reaching = timeout(
        shared.limits.dial_budget,
        reach(&shared, fabric.as_ref(), &peer, &mut under_way.attempts),
    );
    let reached = tokio::select! {
        reached = reaching => reached,
        () = shared.flush_is_over() => {
            under_way.without = Some("shutting_down");
            return;
        }
    };
    match reached {
        Ok(Some((stream, keys))) => {
            under_way.reached();
            run_session(shared, peer, None, stream, keys).await;
        }
        Ok(None) => under_way.without = Some("no_endpoint_answered"),
        Err(_) => under_way.without = Some("budget_spent"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use proptest::prelude::*;
    use tokio::time::Instant;

    use super::super::peer::Lane;
    use super::{address_allowed, fresh_secret, target_of, DialQueue, Route, Target};
    use crate::chain::{Endpoint, HostAddr};
    use crate::network::tcp::limits::QueueBound;

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    /// What the policy says of `text` with the flag unset and set.
    fn policy(text: &str) -> (bool, bool) {
        let addr = addr(text);
        (address_allowed(&addr, false), address_allowed(&addr, true))
    }

    const ALWAYS: (bool, bool) = (true, true);
    const PRIVATE: (bool, bool) = (false, true);
    const NEVER: (bool, bool) = (false, false);

    // The table of the address policy: one representative, and the edges,
    // of every class the policy names.
    #[test]
    fn the_address_policy_by_class() {
        let table: &[(&str, (bool, bool))] = &[
            // Addresses anyone may be reached at.
            ("8.8.8.8:3001", ALWAYS),
            ("203.0.113.7:1", ALWAYS),
            ("100.63.255.255:3001", ALWAYS),
            ("100.128.0.0:3001", ALWAYS),
            ("172.15.255.255:3001", ALWAYS),
            ("172.32.0.0:3001", ALWAYS),
            ("169.253.255.255:3001", ALWAYS),
            ("126.255.255.255:3001", ALWAYS),
            ("128.0.0.0:3001", ALWAYS),
            ("223.255.255.255:3001", ALWAYS),
            ("[2001:db8::1]:3001", ALWAYS),
            ("[2606:4700::1111]:65535", ALWAYS),
            ("[fbff::1]:3001", ALWAYS),
            ("[fe00::1]:3001", ALWAYS),
            // Port 0 is no port.
            ("8.8.8.8:0", NEVER),
            ("127.0.0.1:0", NEVER),
            ("[2001:db8::1]:0", NEVER),
            // Unspecified, and the rest of 0.0.0.0/8.
            ("0.0.0.0:3001", NEVER),
            ("0.1.2.3:3001", NEVER),
            ("0.255.255.255:3001", NEVER),
            ("[::]:3001", NEVER),
            // Multicast and broadcast.
            ("224.0.0.1:3001", NEVER),
            ("239.255.255.255:3001", NEVER),
            ("255.255.255.255:3001", NEVER),
            ("[ff00::1]:3001", NEVER),
            ("[ff02::1]:3001", NEVER),
            ("[ff0e::1]:3001", NEVER),
            // Loopback.
            ("127.0.0.1:3001", PRIVATE),
            ("127.255.255.254:3001", PRIVATE),
            ("[::1]:3001", PRIVATE),
            // Link-local.
            ("169.254.0.1:3001", PRIVATE),
            ("169.254.255.255:3001", PRIVATE),
            ("[fe80::1]:3001", PRIVATE),
            ("[febf::1]:3001", PRIVATE),
            // RFC 1918.
            ("10.0.0.1:3001", PRIVATE),
            ("10.255.255.255:3001", PRIVATE),
            ("172.16.0.1:3001", PRIVATE),
            ("172.31.255.255:3001", PRIVATE),
            ("192.168.0.1:3001", PRIVATE),
            ("192.168.255.255:3001", PRIVATE),
            // RFC 6598.
            ("100.64.0.0:3001", PRIVATE),
            ("100.127.255.255:3001", PRIVATE),
            // Unique local IPv6.
            ("[fc00::1]:3001", PRIVATE),
            ("[fdff:ffff::1]:3001", PRIVATE),
            // Site-local IPv6, as it was.
            ("[fec0::1]:3001", PRIVATE),
            ("[feff::1]:3001", PRIVATE),
            // An IPv6 address that stands for an IPv4 one is judged as it.
            ("[::ffff:8.8.8.8]:3001", ALWAYS),
            ("[::ffff:127.0.0.1]:3001", PRIVATE),
            ("[::ffff:10.1.2.3]:3001", PRIVATE),
            ("[::ffff:192.168.1.1]:3001", PRIVATE),
            ("[::ffff:100.64.0.1]:3001", PRIVATE),
            ("[::ffff:169.254.1.1]:3001", PRIVATE),
            ("[::ffff:0.0.0.0]:3001", NEVER),
            ("[::ffff:224.0.0.1]:3001", NEVER),
            ("[::ffff:255.255.255.255]:3001", NEVER),
            ("[64:ff9b::8.8.8.8]:3001", ALWAYS),
            ("[64:ff9b::127.0.0.1]:3001", PRIVATE),
            ("[64:ff9b::10.0.0.1]:3001", PRIVATE),
            ("[64:ff9b::0.0.0.0]:3001", NEVER),
            // The prefix a network translates under for itself.
            ("[64:ff9b:1::10.0.0.1]:3001", PRIVATE),
            ("[64:ff9b:1::8.8.8.8]:3001", PRIVATE),
            ("[64:ff9b:1:ffff::1]:3001", PRIVATE),
            // The prefixes beside the two are prefixes like any other.
            ("[64:ff9b:2::10.0.0.1]:3001", ALWAYS),
            ("[64:ff9a::10.0.0.1]:3001", ALWAYS),
            ("[64:ff9b:0:1::10.0.0.1]:3001", ALWAYS),
        ];
        for (text, expected) in table {
            assert_eq!(policy(text), *expected, "{text}");
        }
    }

    // An endpoint is turned into what to dial and nothing is judged yet:
    // a literal address of the registry is an address whatever it is, and
    // a name is kept as text, the text of an address included.
    #[test]
    fn an_endpoint_says_what_to_dial_and_is_not_judged() {
        let port = 3001;
        let v4 = Endpoint {
            host: HostAddr::V4([127, 0, 0, 1]),
            port,
        };
        assert_eq!(target_of(&v4), Target::Address(addr("127.0.0.1:3001")));
        let mut v6_bytes = [0; 16];
        v6_bytes[15] = 1;
        let v6 = Endpoint {
            host: HostAddr::V6(v6_bytes),
            port,
        };
        assert_eq!(target_of(&v6), Target::Address(addr("[::1]:3001")));
        for name in [
            "relay.example",
            "localhost",
            "127.0.0.1",
            "0x7f.1",
            "2130706433",
        ] {
            let named = Endpoint {
                host: HostAddr::Name(name.to_owned()),
                port,
            };
            assert_eq!(target_of(&named), Target::Name(name.to_owned(), port));
        }
        // A port of 0 is carried as it is; the policy refuses the address.
        let no_port = Endpoint {
            host: HostAddr::V4([8, 8, 8, 8]),
            port: 0,
        };
        assert_eq!(target_of(&no_port), Target::Address(addr("8.8.8.8:0")));
    }

    fn bound(frames: usize, bytes: usize) -> QueueBound {
        QueueBound { frames, bytes }
    }

    /// `payloads` as a queue of data frames gives them back.
    fn data(payloads: Vec<Vec<u8>>) -> Vec<(Route, Vec<u8>)> {
        let with_lane = payloads
            .into_iter()
            .map(|payload| (Lane::Data.into(), payload));
        with_lane.collect()
    }

    // A frame that waits for a dial keeps the queue of the session it is
    // for, and the frames come back in the order they were offered, not
    // sorted by queue: the session's queues do that.
    #[tokio::test(start_paused = true)]
    async fn a_frame_that_waits_for_a_dial_keeps_its_queue() {
        let now = Instant::now();
        let mut queue = DialQueue::default();
        let offered = [
            (Lane::Data, vec![1]),
            (Lane::Control, vec![2]),
            (Lane::Recovery, vec![3]),
            (Lane::Control, vec![4]),
        ]
        .map(|(lane, payload)| (Route::from(lane), payload));
        for (lane, payload) in offered.clone() {
            assert!(queue.push(now, lane, payload, bound(10, 100)));
        }
        let (fresh, expired) = queue.drain(now, Duration::from_secs(1));
        assert_eq!((fresh.as_slice(), expired), (offered.as_slice(), 0));
    }

    // The queue of a dial takes frames up to its count and up to its
    // bytes; what is offered beyond either is refused and what waited
    // stays, in order.
    #[tokio::test(start_paused = true)]
    async fn the_dial_queue_is_bounded_in_frames_and_in_bytes() {
        let now = Instant::now();
        let hour = Duration::from_secs(3_600);

        let mut by_count = DialQueue::default();
        assert!(by_count.push(now, Lane::Data, vec![1], bound(2, 100)));
        assert!(by_count.push(now, Lane::Data, vec![2], bound(2, 100)));
        assert!(
            !by_count.push(now, Lane::Data, vec![3], bound(2, 100)),
            "a third frame"
        );
        assert_eq!(by_count.len(), 2);
        assert_eq!(by_count.drain(now, hour), (data(vec![vec![1], vec![2]]), 0));

        let mut by_bytes = DialQueue::default();
        assert!(by_bytes.push(now, Lane::Data, vec![1; 6], bound(100, 10)));
        assert!(
            !by_bytes.push(now, Lane::Data, vec![2; 5], bound(100, 10)),
            "11 bytes"
        );
        assert!(
            by_bytes.push(now, Lane::Data, vec![3; 4], bound(100, 10)),
            "10 bytes"
        );
        assert!(!by_bytes.push(now, Lane::Data, vec![4; 1], bound(100, 10)));
        assert_eq!(
            by_bytes.drain(now, hour),
            (data(vec![vec![1; 6], vec![3; 4]]), 0)
        );

        // Emptied, the queue has its room again.
        assert_eq!(by_bytes.len(), 0);
        assert!(by_bytes.push(now, Lane::Data, vec![5; 10], bound(100, 10)));

        // A queue of no frame takes none.
        assert!(!DialQueue::default().push(now, Lane::Data, vec![1], bound(0, 100)));
    }

    // A frame that waited longer than a frame may is not written: it is
    // counted, and the ones behind it keep their order.
    #[tokio::test(start_paused = true)]
    async fn a_frame_that_waited_too_long_is_dropped_when_the_queue_is_drained() {
        let age = Duration::from_secs(30);
        let mut queue = DialQueue::default();
        let start = Instant::now();
        assert!(queue.push(start, Lane::Data, vec![1], bound(10, 100)));
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(queue.push(Instant::now(), Lane::Data, vec![2], bound(10, 100)));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(queue.push(Instant::now(), Lane::Data, vec![3], bound(10, 100)));

        // At exactly the age the first frame is still written.
        let mut at_the_age = DialQueue::default();
        assert!(at_the_age.push(start, Lane::Data, vec![1], bound(10, 100)));
        assert_eq!(
            at_the_age.drain(Instant::now(), age),
            (data(vec![vec![1]]), 0)
        );

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(
            queue.drain(Instant::now(), age),
            (data(vec![vec![2], vec![3]]), 1)
        );
        assert_eq!(queue.len(), 0);
    }

    // Two secrets are not the same bytes, and neither is the buffer they
    // were drawn into: the bytes come from the operating system.
    #[test]
    fn a_fresh_secret_is_drawn_each_time() {
        let (a, b) = (fresh_secret(), fresh_secret());
        assert_ne!(*a, *b);
        assert_ne!(*a, [0; 32]);
    }

    fn any_v4() -> impl Strategy<Value = Ipv4Addr> {
        prop_oneof![
            any::<[u8; 4]>().prop_map(Ipv4Addr::from),
            // The ranges the policy names, which four random bytes seldom
            // hit.
            (0u8..8, any::<[u8; 3]>()).prop_map(|(class, [b, c, d])| {
                let (first, second) = match class {
                    0 => (0, b),
                    1 => (10, b),
                    2 => (100, 64 + (b % 64)),
                    3 => (127, b),
                    4 => (169, 254),
                    5 => (172, 16 + (b % 16)),
                    6 => (192, 168),
                    _ => (224 + (b % 32), c),
                };
                Ipv4Addr::new(first, second, c, d)
            }),
        ]
    }

    proptest! {
        // For every IPv4 address and port: the flag only ever allows
        // more; port 0 is refused; and the IPv6 addresses that stand for
        // the address are judged exactly as it is.
        #[test]
        fn the_policy_of_an_ipv4_address_holds_for_the_ipv6_forms_of_it(
            ip in any_v4(),
            port in any::<u16>(),
        ) {
            let plain = SocketAddr::new(IpAddr::V4(ip), port);
            let strict = address_allowed(&plain, false);
            let lenient = address_allowed(&plain, true);
            prop_assert!(!strict || lenient);
            if port == 0 {
                prop_assert!(!lenient);
            }
            let [a, b, c, d] = ip.octets();
            let high = u16::from_be_bytes([a, b]);
            let low = u16::from_be_bytes([c, d]);
            for v6 in [
                ip.to_ipv6_mapped(),
                Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, high, low),
            ] {
                let stands_for = SocketAddr::new(IpAddr::V6(v6), port);
                prop_assert_eq!(address_allowed(&stands_for, false), strict);
                prop_assert_eq!(address_allowed(&stands_for, true), lenient);
            }
        }

        // For every IPv6 address: the flag only ever allows more, port 0
        // is refused, and nothing panics.
        #[test]
        fn the_policy_of_any_ipv6_address_is_monotone_in_the_flag(
            segments in any::<[u16; 8]>(),
            port in any::<u16>(),
        ) {
            let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(segments)), port);
            let strict = address_allowed(&addr, false);
            let lenient = address_allowed(&addr, true);
            prop_assert!(!strict || lenient);
            if port == 0 {
                prop_assert!(!lenient);
            }
        }

        // Whatever is offered, the queue never holds more than its bound,
        // and what it gives back is what it took, in order.
        #[test]
        fn the_dial_queue_never_exceeds_its_bound(
            frames in 0usize..6,
            bytes in 0usize..40,
            offered in proptest::collection::vec(0usize..12, 0..24),
        ) {
            let now = Instant::now();
            let bound = QueueBound { frames, bytes };
            let mut queue = DialQueue::default();
            let mut taken = Vec::new();
            for (n, len) in offered.into_iter().enumerate() {
                let payload = vec![u8::try_from(n).expect("few"); len];
                let held: usize = taken.iter().map(Vec::len).sum();
                let room = taken.len() < frames && held + len <= bytes;
                prop_assert_eq!(queue.push(now, Lane::Data, payload.clone(), bound), room);
                if room {
                    taken.push(payload);
                }
                prop_assert_eq!(queue.len(), taken.len());
            }
            prop_assert_eq!(queue.drain(now, Duration::ZERO), (data(taken), 0));
        }
    }
}
