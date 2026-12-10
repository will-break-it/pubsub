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

use super::fabric::Fabric;
use super::limits::QueueBound;
use super::peer::{run_session, Lane};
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
    frames: VecDeque<(Instant, Lane, Vec<u8>)>,
    bytes: usize,
}

impl DialQueue {
    /// Adds `payload`, offered at `now` for the queue `lane` of the
    /// session to come, unless the queue would then hold more than `bound`
    /// allows. `false` when it was not added: the queue keeps what waited
    /// longer.
    pub(crate) fn push(
        &mut self,
        now: Instant,
        lane: Lane,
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
        self.frames.push_back((now, lane, payload));
        true
    }

    /// How many frames wait.
    pub(crate) fn len(&self) -> usize {
        self.frames.len()
    }

    /// Takes every frame out, oldest first, in two parts: those that have
    /// waited no longer than `age` at `now`, in order, and how many had
    /// waited longer.
    pub(crate) fn drain(&mut self, now: Instant, age: Duration) -> (Vec<(Lane, Vec<u8>)>, usize) {
        self.bytes = 0;
        let mut expired = 0usize;
        let mut fresh = Vec::with_capacity(self.frames.len());
        for (offered, lane, payload) in self.frames.drain(..) {
            if now.saturating_duration_since(offered) > age {
                expired = expired.saturating_add(1);
            } else {
                fresh.push((lane, payload));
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

/// The socket addresses of `target`, at most as many as a name may give.
/// None for a name that does not resolve in time.
///
/// A name is looked up in one of the places for lookups in flight, and
/// the time a lookup is given covers the wait for a place: with every
/// place held by a lookup that has not returned, the name is one that did
/// not resolve, and the resolver is not asked.
async fn addresses_of(shared: &Shared, peer: &PeerId, target: Target) -> Vec<SocketAddr> {
    match target {
        Target::Address(addr) => vec![addr],
        Target::Name(name, port) => {
            let at_most = shared.limits.max_addrs_per_name;
            let lookup = async {
                let place = Arc::clone(&shared.lookups).acquire_owned().await.ok()?;
                let asked = (shared.resolver)(name, port, at_most, LookupPlace(place));
                asked.await.ok()
            };
            let why = match timeout(shared.limits.dns_timeout, lookup).await {
                Ok(Some(mut found)) => {
                    // Whatever the resolver was asked for, no more than
                    // this is looked at.
                    found.truncate(at_most);
                    return found;
                }
                Ok(None) => "no_answer",
                Err(_) => "not_in_time",
            };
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
/// first address that may be dialled, opens, and completes the handshake
/// under `peer`'s identity wins.
async fn reach<F: Fabric>(
    shared: &Shared,
    fabric: &F,
    peer: &PeerId,
) -> Option<(F::Stream, SessionKeys)> {
    let endpoints = shared.directory.endpoints(peer);
    let looked_at = shared.limits.max_endpoints_per_peer;
    for endpoint in endpoints.iter().take(looked_at) {
        for addr in addresses_of(shared, peer, target_of(endpoint)).await {
            if !address_allowed(&addr, shared.allow_private) {
                tracing::debug!(
                    target: "pubsub_node::network::tcp",
                    peer = %peer,
                    %addr,
                    "dial.address_refused",
                );
                continue;
            }
            let opening = timeout(shared.limits.connect_timeout, fabric.connect(addr));
            let Ok(Ok(mut stream)) = opening.await else {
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
                return Some((stream, keys));
            }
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
struct UnderWay {
    shared: Arc<Shared>,
    peer: PeerId,
    /// Why the dial has no session, were it to end now; `None` once it
    /// has one.
    without: Option<&'static str>,
}

impl UnderWay {
    /// The dial has its session: the table is told by the session.
    fn reached(mut self) {
        self.without = None;
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        if let Some(why) = self.without {
            self.shared.dial_failed(&self.peer, why);
        }
    }
}

/// The dial to `peer`, from the lookup of its endpoints to the end of the
/// session it opens.
///
/// Within the dial budget: [`reach`]. With a session, the frames that
/// waited are written on it and the task goes on as that session. Without
/// one they are dropped, and the next message the node sends the peer
/// starts another dial.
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
    };
    let reaching = timeout(
        shared.limits.dial_budget,
        reach(&shared, fabric.as_ref(), &peer),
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

    use super::{address_allowed, fresh_secret, target_of, DialQueue, Lane, Target};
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
    fn data(payloads: Vec<Vec<u8>>) -> Vec<(Lane, Vec<u8>)> {
        let with_lane = payloads.into_iter().map(|payload| (Lane::Data, payload));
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
        ];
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
