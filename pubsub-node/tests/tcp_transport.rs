//! The TCP network of the CIP profile on sockets: networks in one process
//! that listen on the loopback interface, each on a port the operating
//! system chose, and reach each other as two nodes on two machines would.
//!
//! The tests use what a program that embeds the node can use and nothing
//! else. A network is observed through what it holds and what it has
//! counted ([`TcpNetwork::connected_peers`], [`TcpNetwork::stats`]): what a
//! delivered frame says is the node's to read, and the tests inside the
//! crate read it.
//!
//! Nothing here waits for an amount of time, and nothing asserts on how
//! long something took. A test waits until the networks are in the state
//! it expects, asking every few milliseconds, and fails when that state
//! has not come after a time no run needs. One test sets a deadline of
//! its own, short enough to pass in a run, and waits for the state the
//! deadline brings. The rules about time (when each deadline of a
//! handshake and of a dial falls, the age of what waits) are tested
//! inside the crate, over pipes in memory and a clock the test moves.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pubsub_node::chain::{Endpoint, HostAddr};
use pubsub_node::{
    CipProfile, ConnectionAction, DeploymentId, Ed25519Signer, Ed25519Verifier, EpochIndex,
    LinkMessage, Message, MessagePayload, Network, NetworkError, NetworkHandle, PeerDirectory,
    PeerId, PlainLink, PlainMessage, Profile, PublisherId, Signer, TcpConfig, TcpNetwork,
    Timestamp, TopicId, TransportError, TransportLimits,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The deployment of the tests, and another one.
const DEPLOYMENT: [u8; 28] = [0xd1; 28];
const ELSEWHERE: [u8; 28] = [0xd2; 28];

/// Longer than any run needs for anything a test waits for.
const NEVER: Duration = Duration::from_secs(30);

fn signer(n: u8) -> Arc<Ed25519Signer> {
    Arc::new(Ed25519Signer::from_seed(&[n; 32]))
}

fn identity(n: u8) -> PeerId {
    PeerId::from_ed25519(&signer(n).public_key_bytes()).expect("a valid key")
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// The endpoint a registry entry gives for a loopback port.
fn endpoint(port: u16) -> Endpoint {
    Endpoint {
        host: HostAddr::V4([127, 0, 0, 1]),
        port,
    }
}

fn topic() -> TopicId {
    TopicId::from_id([0x70; 32])
}

/// A link request of node `from` to node `to`, signed as the CIP profile
/// signs it.
fn link_message(from: u8, to: u8) -> Message {
    let deployment = DeploymentId::from_script_hash(DEPLOYMENT);
    let plain = PlainLink {
        emitter: identity(from),
        action: ConnectionAction::Request { topic: topic() },
        epoch: EpochIndex::new(3),
    };
    let preimage = plain
        .signed_bytes(&deployment, &identity(to))
        .expect("a CIP form");
    Message::Link(LinkMessage {
        signature: signer(from).sign(&preimage),
        plain,
    })
}

/// A message published by node `by`, signed as the CIP profile signs it.
fn published(by: u8, sequence: u64, payload: &[u8]) -> Message {
    let plain = PlainMessage {
        scheme: pubsub_node::SignatureScheme::Ed25519,
        topic: topic(),
        publisher_id: PublisherId::new(signer(by).public_key()),
        parent_hash: None,
        sequence,
        timestamp: Timestamp::from_millis(1_700_000_000_000),
        payload: MessagePayload::Opaque(Arc::from(payload)),
    };
    let profile = Profile::Cip(CipProfile {
        deployment: DeploymentId::from_script_hash(DEPLOYMENT),
    });
    Message::Dissemination(
        profile
            .sign_message(signer(by).as_ref(), plain)
            .expect("a message with a CIP form"),
    )
}

/// Waits until `reached` holds.
async fn until(what: &str, reached: impl Fn() -> bool) {
    let started = Instant::now();
    while !reached() {
        assert!(started.elapsed() < NEVER, "never came: {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// What one node's registry says: who is registered, and where.
#[derive(Default)]
struct Registry {
    nodes: Mutex<BTreeMap<PeerId, Vec<Endpoint>>>,
}

impl Registry {
    fn set(&self, n: u8, endpoints: Vec<Endpoint>) {
        let mut nodes = self.nodes.lock().expect("not poisoned");
        nodes.insert(identity(n), endpoints);
    }
}

impl PeerDirectory for Registry {
    fn endpoints(&self, peer: &PeerId) -> Vec<Endpoint> {
        let nodes = self.nodes.lock().expect("not poisoned");
        nodes.get(peer).cloned().unwrap_or_default()
    }

    fn is_registered(&self, peer: &PeerId) -> bool {
        self.nodes.lock().expect("not poisoned").contains_key(peer)
    }
}

/// How a test's network differs from the usual one.
struct Settings {
    deployment: [u8; 28],
    allow_private: bool,
    limits: TransportLimits,
}

/// One network on a loopback port, the handle its node holds, and the
/// registry it reads.
struct Member {
    id: PeerId,
    network: Arc<TcpNetwork>,
    handle: NetworkHandle,
    registry: Arc<Registry>,
}

impl Member {
    /// The network of node `n`, bound and registered.
    async fn start(n: u8) -> Self {
        Self::start_with(n, |_| {}).await
    }

    async fn start_with(n: u8, change: impl FnOnce(&mut Settings)) -> Self {
        let (network, registry) = bind(n, change).await;
        let handle = network
            .register(identity(n))
            .await
            .expect("the signer's identity, once");
        Self {
            id: identity(n),
            network,
            handle,
            registry,
        }
    }

    fn port(&self) -> u16 {
        self.network.local_addr().port()
    }

    /// Makes `other` known to this node, at the port it listens on.
    fn knows(&self, n: u8, other: &Self) {
        self.registry.set(n, vec![endpoint(other.port())]);
    }

    async fn send(&self, to: &PeerId, message: Message) {
        self.handle
            .send(to, message)
            .await
            .expect("a message with a wire encoding");
    }

    fn connected(&self) -> Vec<PeerId> {
        self.network.connected_peers().into_iter().collect()
    }
}

/// Binds the network of node `n` on a loopback port.
async fn bind(n: u8, change: impl FnOnce(&mut Settings)) -> (Arc<TcpNetwork>, Arc<Registry>) {
    let mut settings = Settings {
        deployment: DEPLOYMENT,
        allow_private: true,
        limits: TransportLimits::default(),
    };
    change(&mut settings);
    let registry = Arc::new(Registry::default());
    let config = TcpConfig {
        listen: loopback(0),
        allow_private_addresses: settings.allow_private,
        limits: settings.limits,
        jitter_seed: None,
    };
    let network = TcpNetwork::bind(
        config,
        DeploymentId::from_script_hash(settings.deployment),
        signer(n),
        Arc::new(Ed25519Verifier),
        Arc::clone(&registry) as Arc<dyn PeerDirectory>,
    )
    .await
    .expect("a loopback port");
    (network, registry)
}

/// A loopback port nothing listens on: one the operating system gave a
/// listener that is gone again.
async fn dead_port() -> u16 {
    let listener = TcpListener::bind(loopback(0)).await.expect("a port");
    listener.local_addr().expect("bound").port()
}

// Two networks exchange link and dissemination messages: one session,
// opened by the node that had something to send, carries the frames of
// both directions.
#[tokio::test]
async fn two_networks_exchange_link_and_dissemination_messages() {
    let (a, b) = (Member::start(1).await, Member::start(2).await);
    a.knows(2, &b);
    b.knows(1, &a);

    a.send(&b.id, link_message(1, 2)).await;
    until("the request arrived", || b.network.stats().frames_in == 1).await;
    assert_eq!(a.connected(), std::slice::from_ref(&b.id));
    assert_eq!(b.connected(), std::slice::from_ref(&a.id));

    // The answer and what follows go back on the session there is.
    b.send(&a.id, link_message(2, 1)).await;
    b.send(&a.id, published(2, 0, b"a first message")).await;
    a.send(&b.id, published(1, 0, &vec![0xab; 60_000])).await;
    until("all of it arrived", || {
        a.network.stats().frames_in == 2 && b.network.stats().frames_in == 2
    })
    .await;

    for member in [&a, &b] {
        let stats = member.network.stats();
        assert_eq!((stats.frames_out, stats.frames_in), (2, 2));
        assert_eq!((stats.sessions_established, stats.sessions_closed), (1, 0));
        assert_eq!((stats.tag_failures, stats.violations), (0, 0));
        assert_eq!(stats.dials_failed, 0);
    }
    assert_eq!(b.network.stats().handshakes_failed_inbound, 0);
}

// A network of another deployment yields no session: its node does not
// answer the Hello, and the dialling node finds nobody at the endpoint.
#[tokio::test]
async fn a_different_deployment_yields_no_session() {
    let a = Member::start(1).await;
    let b = Member::start_with(2, |settings| settings.deployment = ELSEWHERE).await;
    a.knows(2, &b);
    b.knows(1, &a);

    a.send(&b.id, link_message(1, 2)).await;
    until("the dial has failed", || {
        a.network.stats().dials_failed == 1
    })
    .await;
    until("and the other side has counted it", || {
        b.network.stats().handshakes_failed_inbound == 1
    })
    .await;

    let (dialler, listener) = (a.network.stats(), b.network.stats());
    assert_eq!(dialler.handshakes_failed_outbound, 1);
    assert_eq!(dialler.dropped_outbound_dial_failed, 1);
    assert_eq!(
        (dialler.sessions_established, listener.sessions_established),
        (0, 0)
    );
    assert_eq!(listener.frames_in, 0);
    assert!(a.connected().is_empty() && b.connected().is_empty());
}

// An initiator the listening node's registry does not hold is refused,
// whatever it can sign.
#[tokio::test]
async fn an_unregistered_initiator_is_refused() {
    // The dialler does not wait before it dials again a peer it did not
    // reach: that wait is not what is tested here.
    let a = Member::start_with(1, |settings| {
        settings.limits.backoff_base = Duration::ZERO;
    })
    .await;
    let b = Member::start(2).await;
    a.knows(2, &b);

    a.send(&b.id, link_message(1, 2)).await;
    until("the dial has failed", || {
        a.network.stats().dials_failed == 1
    })
    .await;
    until("and the other side has counted it", || {
        b.network.stats().handshakes_failed_inbound == 1
    })
    .await;
    assert_eq!(b.network.stats().sessions_established, 0);
    assert!(a.connected().is_empty() && b.connected().is_empty());

    // Registered, the same node is answered.
    b.knows(1, &a);
    a.send(&b.id, link_message(1, 2)).await;
    until("the request arrived", || b.network.stats().frames_in == 1).await;
    assert_eq!(b.connected(), std::slice::from_ref(&a.id));
}

// A peer's endpoints are tried in the registry's order, and the first at
// which the peer answers is the one: the endpoint after it is not
// contacted.
#[tokio::test]
async fn endpoints_are_tried_in_order_and_the_first_success_wins() {
    let a = Member::start(1).await;
    // The peer listens at two ports, and the registry names a third first.
    let (first, second) = (Member::start(2).await, Member::start(2).await);
    first.knows(1, &a);
    second.knows(1, &a);
    let dead = dead_port().await;
    a.registry.set(
        2,
        vec![
            endpoint(dead),
            endpoint(first.port()),
            endpoint(second.port()),
        ],
    );

    a.send(&identity(2), link_message(1, 2)).await;
    until("the request arrived", || {
        first.network.stats().frames_in == 1
    })
    .await;

    assert_eq!(a.connected(), [identity(2)]);
    let dialler = a.network.stats();
    assert_eq!((dialler.sessions_established, dialler.dials_failed), (1, 0));
    let untouched = second.network.stats();
    assert_eq!(untouched.sessions_established, 0);
    assert_eq!(untouched.handshakes_failed_inbound, 0);
}

// A send before the session exists is queued and delivered after the
// handshake, with what was sent after it, in the order of the sends.
#[tokio::test]
async fn a_send_before_the_session_exists_is_queued_and_delivered_after_the_handshake() {
    let (a, b) = (Member::start(1).await, Member::start(2).await);
    a.knows(2, &b);
    b.knows(1, &a);

    a.send(&b.id, link_message(1, 2)).await;
    a.send(&b.id, published(1, 0, b"first")).await;
    a.send(&b.id, published(1, 1, b"second")).await;
    // The sends returned, and no session is there yet.
    assert!(a.connected().is_empty());
    assert_eq!(a.network.stats().sessions_established, 0);

    until("all three arrived", || b.network.stats().frames_in == 3).await;
    let stats = a.network.stats();
    assert_eq!((stats.frames_out, stats.sessions_established), (3, 1));
    assert_eq!(stats.dropped_outbound_queue_full, 0);
    assert_eq!(stats.dropped_outbound_expired, 0);
    assert_eq!(stats.dropped_outbound_dial_failed, 0);
}

// Registering an identity other than the signer's fails, and so does a
// second registration of the signer's own.
#[tokio::test]
async fn registering_an_identity_other_than_the_signers_fails() {
    let (network, _registry) = bind(1, |_| {}).await;

    let refused = network.register(identity(2)).await;
    assert!(
        matches!(&refused, Err(NetworkError::IdentityMismatch(id)) if *id == identity(2)),
        "{:?}",
        refused.err()
    );

    // The refusal registered nothing: the signer's identity still can.
    let handle = network.register(identity(1)).await.expect("its own");
    assert_eq!(*handle.id(), identity(1));
    let again = network.register(identity(1)).await;
    assert!(
        matches!(&again, Err(NetworkError::DuplicateRegistration(id)) if *id == identity(1)),
        "{:?}",
        again.err()
    );
}

// A connection that says something other than a Hello is closed, and
// nothing was written to it: whoever is there learns nothing of the node.
#[tokio::test]
async fn a_connection_that_speaks_no_handshake_is_closed_with_nothing_said() {
    let b = Member::start(2).await;
    let mut stream = TcpStream::connect(loopback(b.port()))
        .await
        .expect("the node listens");
    stream.write_all(&[0x47; 129]).await.expect("written");

    let mut answer = Vec::new();
    let read = tokio::time::timeout(NEVER, stream.read_to_end(&mut answer)).await;
    assert!(read.is_ok(), "the node closes the connection");
    assert!(answer.is_empty(), "{answer:02x?}");
    until("the node has counted it", || {
        b.network.stats().handshakes_failed_inbound == 1
    })
    .await;
    assert!(b.connected().is_empty());
}

// A connection that says nothing is closed by the deadline of its Hello,
// with nothing said: the deadline of the whole handshake is set beyond
// this test's patience, so a node that waited for that one would not have
// closed the connection when the test gives up. That the deadline is not
// early is held on the clock the tests inside the crate move.
#[tokio::test]
async fn a_connection_that_says_nothing_is_closed_at_the_hello_deadline() {
    let b = Member::start_with(2, |settings| {
        settings.limits.hello_timeout = Duration::from_millis(300);
        // The time a whole handshake is given is not the time for a Hello.
        settings.limits.handshake_timeout = NEVER * 10;
    })
    .await;
    let mut stream = TcpStream::connect(loopback(b.port()))
        .await
        .expect("the node listens");

    let mut answer = Vec::new();
    let read = tokio::time::timeout(NEVER, stream.read_to_end(&mut answer)).await;
    assert!(matches!(read, Ok(Ok(0))), "{read:?}");
    until("the node has counted it", || {
        b.network.stats().handshakes_failed_inbound == 1
    })
    .await;
    assert!(b.connected().is_empty());
}

// An endpoint that names a host is resolved, and the peer is reached at
// the address the name gives. A lookup that returned holds no place among
// the lookups in flight: with one place, a second name resolves after the
// first.
#[tokio::test]
async fn an_endpoint_that_names_a_host_is_resolved() {
    let a = Member::start_with(1, |settings| settings.limits.max_name_lookups = 1).await;
    let (b, c) = (Member::start(2).await, Member::start(3).await);
    for (n, member) in [(2, &b), (3, &c)] {
        member.knows(1, &a);
        a.registry.set(
            n,
            vec![Endpoint {
                host: HostAddr::Name("localhost".to_owned()),
                port: member.port(),
            }],
        );
    }

    a.send(&b.id, link_message(1, 2)).await;
    until("the request arrived", || b.network.stats().frames_in == 1).await;
    assert_eq!(a.connected(), std::slice::from_ref(&b.id));

    a.send(&c.id, link_message(1, 3)).await;
    until("the second arrived", || c.network.stats().frames_in == 1).await;
    let both = BTreeSet::from([b.id.clone(), c.id.clone()]);
    assert_eq!(a.network.connected_peers(), both);
    assert_eq!(a.network.stats().dials_failed, 0);
}

// With private addresses not allowed, a registry entry that points at
// the loopback interface is not dialled: the node that listens there is
// not contacted.
#[tokio::test]
async fn a_loopback_endpoint_is_not_dialled_unless_private_addresses_are_allowed() {
    let a = Member::start_with(1, |settings| settings.allow_private = false).await;
    let b = Member::start(2).await;
    a.knows(2, &b);
    b.knows(1, &a);
    a.registry.set(
        2,
        vec![
            endpoint(b.port()),
            Endpoint {
                host: HostAddr::Name("localhost".to_owned()),
                port: b.port(),
            },
        ],
    );

    a.send(&b.id, link_message(1, 2)).await;
    until("the dial has failed", || {
        a.network.stats().dials_failed == 1
    })
    .await;
    // The dial is over, and it opened no connection.
    let listener = b.network.stats();
    assert_eq!(listener.sessions_established, 0);
    assert_eq!(listener.handshakes_failed_inbound, 0);
    assert_eq!(a.network.stats().handshakes_failed_outbound, 0);
    assert!(a.connected().is_empty());

    // What the node may not dial it may still be dialled from.
    b.send(&a.id, link_message(2, 1)).await;
    until("the request arrived", || a.network.stats().frames_in == 1).await;
    assert_eq!(a.connected(), std::slice::from_ref(&b.id));
}

// An address somebody listens on already cannot be bound, and the error
// names it.
#[tokio::test]
async fn an_address_in_use_cannot_be_bound() {
    let a = Member::start(1).await;
    let taken = a.network.local_addr();
    let config = TcpConfig {
        listen: taken,
        allow_private_addresses: true,
        limits: TransportLimits::default(),
        jitter_seed: None,
    };
    let second = TcpNetwork::bind(
        config,
        DeploymentId::from_script_hash(DEPLOYMENT),
        signer(2),
        Arc::new(Ed25519Verifier),
        Arc::new(Registry::default()),
    )
    .await;
    match second {
        Err(TransportError::Bind { addr, .. }) => assert_eq!(addr, taken),
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("two listeners on {taken}"),
    }
}

// The network's tasks end when the network and its handles are dropped:
// its sessions are closed, and its port is free again.
#[tokio::test]
async fn dropping_a_network_and_its_handle_closes_its_sessions_and_frees_its_port() {
    let (a, b) = (Member::start(1).await, Member::start(2).await);
    a.knows(2, &b);
    b.knows(1, &a);
    a.send(&b.id, link_message(1, 2)).await;
    until("the request arrived", || b.network.stats().frames_in == 1).await;
    let port = b.port();

    let Member {
        network, handle, ..
    } = b;
    // The network alone is not all of it: the node's handle sends on it.
    drop(network);
    handle
        .send(&a.id, link_message(2, 1))
        .await
        .expect("still sent");
    until("the answer arrived", || a.network.stats().frames_in == 1).await;
    assert_eq!(a.connected(), [identity(2)]);
    drop(handle);

    until("the session is over at the other end", || {
        a.connected().is_empty()
    })
    .await;
    let mut listener = None;
    let started = Instant::now();
    while listener.is_none() {
        assert!(started.elapsed() < NEVER, "the port is never free");
        listener = TcpListener::bind(loopback(port)).await.ok();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let connected: BTreeSet<PeerId> = a.network.connected_peers();
    assert!(connected.is_empty());
    // The node at the other end was told that its session ended, once.
    assert_eq!(a.network.stats().disconnects_reported, 1);
}

// A simultaneous open over sockets: each of two nodes sends the other a
// message while neither holds a session, so each dials. Both handshakes
// complete, each node closes one of its two sessions, and the two are
// left with one session between them, which carries what they send next.
//
// On sockets nothing fixes the order in which a node sees what happens on
// its two connections, so only what holds in every order is asserted
// here: a node may give up the session it held for the other, refuse the
// other, or read its peer's `Close` of the first before the second is
// there. Which of the two stays, what each node is told and what becomes
// of the first messages is tested inside the crate, where a test can hold
// a handshake where it wants it.
#[tokio::test]
async fn a_simultaneous_open_over_sockets_ends_with_one_session() {
    let (a, b) = (Member::start(1).await, Member::start(2).await);
    a.knows(2, &b);
    b.knows(1, &a);

    // Neither send waits: both dials are asked for before either runs.
    a.send(&b.id, published(1, 0, b"from a")).await;
    b.send(&a.id, published(2, 0, b"from b")).await;
    until("each has closed one of two sessions", || {
        [&a, &b].iter().all(|member| {
            let stats = member.network.stats();
            (stats.sessions_established, stats.sessions_closed) == (2, 1)
        })
    })
    .await;
    assert_eq!(a.connected(), std::slice::from_ref(&b.id));
    assert_eq!(b.connected(), std::slice::from_ref(&a.id));
    for member in [&a, &b] {
        let stats = member.network.stats();
        // The session that went was refused at once, or was held: given
        // up for the other, or closed by the peer before the other was
        // there. The node is told of it exactly when it was held.
        assert!(stats.sessions_replaced + stats.sessions_refused <= 1);
        assert_eq!(stats.disconnects_reported, 1 - stats.sessions_refused);
        assert_eq!((stats.dials_failed, stats.violations), (0, 0));
    }

    let arrived = (a.network.stats().frames_in, b.network.stats().frames_in);
    a.send(&b.id, link_message(1, 2)).await;
    b.send(&a.id, link_message(2, 1)).await;
    until("both arrived", || {
        let now = (a.network.stats().frames_in, b.network.stats().frames_in);
        now == (arrived.0 + 1, arrived.1 + 1)
    })
    .await;
    for member in [&a, &b] {
        let stats = member.network.stats();
        assert_eq!((stats.sessions_established, stats.sessions_closed), (2, 1));
    }
}

// A node that holds as many sessions as it may, none of which gives way,
// does not take one more: the peer that came is told so and its session
// is over, and the session that was there stays. Which session gives way
// and which never does is tested inside the crate.
#[tokio::test]
async fn a_node_with_no_room_does_not_take_one_more_session() {
    let a = Member::start_with(1, |settings| {
        settings.limits.max_sessions = 1;
        // However long this run takes, the first session is a young one.
        settings.limits.eviction_min_age = Duration::from_secs(86_400);
    })
    .await;
    let (b, c) = (Member::start(2).await, Member::start(3).await);
    a.knows(2, &b);
    a.knows(3, &c);
    b.knows(1, &a);
    c.knows(1, &a);

    b.send(&a.id, link_message(2, 1)).await;
    until("the first arrived", || a.network.stats().frames_in == 1).await;
    c.send(&a.id, link_message(3, 1)).await;
    until("the newcomer's session is over at both ends", || {
        a.network.stats().sessions_closed == 1 && c.network.stats().sessions_closed == 1
    })
    .await;

    let stats = a.network.stats();
    assert_eq!(
        (stats.sessions_refused_capacity, stats.sessions_evicted),
        (1, 0)
    );
    assert_eq!(stats.frames_in, 1, "nothing of the newcomer was read");
    assert_eq!(stats.disconnects_reported, 0);
    assert_eq!(a.connected(), std::slice::from_ref(&b.id));
    assert!(c.connected().is_empty());
    assert_eq!(b.network.stats().sessions_closed, 0);
}

// A node that did not reach a peer does not dial it again at once: what
// it sends the peer meanwhile is dropped and counted, and no connection
// is opened, though the peer is there by now. A session the peer opens
// is taken all the same. How long the wait is, and what ends it, is
// tested inside the crate.
#[tokio::test]
async fn a_peer_that_was_not_reached_is_not_dialled_again_at_once() {
    let a = Member::start_with(1, |settings| {
        // However long this run takes, the wait is not over.
        settings.limits.backoff_base = Duration::from_secs(7_200);
        settings.limits.backoff_max = Duration::from_secs(7_200);
    })
    .await;
    a.registry.set(2, vec![endpoint(dead_port().await)]);
    a.send(&identity(2), link_message(1, 2)).await;
    until("the dial has failed", || {
        a.network.stats().dials_failed == 1
    })
    .await;

    // The peer is there now, and the node knows where.
    let b = Member::start(2).await;
    a.knows(2, &b);
    b.knows(1, &a);
    a.send(&b.id, link_message(1, 2)).await;
    until("the send was dropped", || {
        a.network.stats().dropped_outbound_backoff == 1
    })
    .await;
    let stats = a.network.stats();
    assert_eq!((stats.dials_failed, stats.sessions_established), (1, 0));
    assert_eq!(b.network.stats().sessions_established, 0);

    b.send(&a.id, link_message(2, 1)).await;
    until("the peer's request arrived", || {
        a.network.stats().frames_in == 1
    })
    .await;
    a.send(&b.id, link_message(1, 2)).await;
    until("and the node's own went on that session", || {
        b.network.stats().frames_in == 1
    })
    .await;
    let stats = a.network.stats();
    assert_eq!((stats.dials_failed, stats.dropped_outbound_backoff), (1, 1));
    assert_eq!(a.connected(), std::slice::from_ref(&b.id));
}
