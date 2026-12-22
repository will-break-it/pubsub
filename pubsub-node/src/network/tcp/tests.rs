//! The transport as a whole, over the fabric of pipes in memory and on a
//! paused clock: no test here waits in real time, and a rule about time is
//! held to the millisecond of the runtime's clock.
//!
//! One end of most tests is a transport as a node runs it; the other is
//! the test itself, which speaks the handshake and the frames by hand and
//! can therefore say what no node would.

mod backoff;
mod flood;
mod limits;
mod room;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{timeout, timeout_at, Instant};
use zeroize::Zeroizing;

use super::admission::Unreached;
use super::dial::{LookupPlace, Resolver};
use super::fabric::{DuplexFabric, DuplexNet, Fabric};
use super::frame::{
    close_payload, parse_payload, ping_payload, pong_payload, protocol_payload, CloseReason,
    FramePayload, Opener, Sealer,
};
use super::session::{Hello, Initiator, Responder, SessionKeys, FINISH_LEN, HELLO_LEN, REPLY_LEN};
use super::{
    Rate, Shared, TcpConfig, TcpNetwork, Transport, TransportError, TransportLimits, TransportStats,
};
use crate::chain::{Endpoint, HostAddr};
use crate::cip::link::Action;
use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
use crate::crypto::mock::MockCryptoScheme;
use crate::crypto::{Signer, Timestamp};
use crate::epoch::EpochIndex;
use crate::error::NetworkError;
use crate::message::{
    ConnectionAction, LinkMessage, Message, MessagePayload, PlainLink, PlainMessage, PublisherId,
};
use crate::network::{
    Inbound, Network, NetworkHandle, NetworkSender, PeerDirectory, SessionFlow, SessionPolicy,
};
use crate::peer::PeerId;
use crate::profile::{CipProfile, DeploymentId, Profile};
use crate::recovery::{CatchUpRequest, CatchUpResponse, RecoveryMessage, ResponseStatus};
use crate::topic::TopicId;
use crate::wire::{self, convert, Decoded, LinkControl, WireMessage, MAX_FRAME_PAYLOAD};

/// The deployment of the tests.
const DEPLOYMENT: [u8; 28] = [0xd1; 28];
/// Another one.
const ELSEWHERE: [u8; 28] = [0xd2; 28];
/// Where the hand-driven end of a test connects from.
const STRANGER: [u8; 4] = [198, 51, 100, 7];

fn deployment() -> DeploymentId {
    DeploymentId::from_script_hash(DEPLOYMENT)
}

/// The signer of the numbered node.
fn signer(n: u8) -> Arc<Ed25519Signer> {
    Arc::new(Ed25519Signer::from_seed(&[n; 32]))
}

/// The key of the numbered node.
fn key(n: u8) -> [u8; 32] {
    signer(n).public_key_bytes()
}

/// The identity of the numbered node.
pub(super) fn identity(n: u8) -> PeerId {
    PeerId::from_ed25519(&key(n)).expect("a valid key")
}

/// Where the numbered node listens.
fn addr(n: u8) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, n], 4000))
}

/// The endpoint a registry entry gives for an address.
fn endpoint(addr: SocketAddr) -> Endpoint {
    let SocketAddr::V4(v4) = addr else {
        panic!("the tests use IPv4 addresses");
    };
    Endpoint {
        host: HostAddr::V4(v4.ip().octets()),
        port: addr.port(),
    }
}

/// The endpoint that names a host.
fn named(name: &str, port: u16) -> Endpoint {
    Endpoint {
        host: HostAddr::Name(name.to_owned()),
        port,
    }
}

fn topic() -> TopicId {
    TopicId::from_id([0x70; 32])
}

/// A link request of node `from` to node `to`, signed as the CIP profile
/// signs it.
pub(super) fn link_message(from: u8, to: u8) -> Message {
    link_of(from, to, ConnectionAction::Request { topic: topic() })
}

/// The notice of node `from` to node `to` that their link is over.
fn terminated(from: u8, to: u8) -> Message {
    link_of(from, to, ConnectionAction::Terminated { topic: topic() })
}

/// A request of the recovery exchange, as a node sends one.
pub(super) fn catch_up(request_id: u64) -> Message {
    Message::Recovery(RecoveryMessage::CatchUpRequest(CatchUpRequest {
        request_id,
        epoch: EpochIndex::new(3),
        topic: topic(),
        after: None,
    }))
}

/// An answer of the recovery exchange, as a node that holds nothing of
/// what was asked for sends one.
pub(super) fn caught_up(request_id: u64) -> Message {
    Message::Recovery(RecoveryMessage::CatchUpResponse(CatchUpResponse {
        request_id,
        status: ResponseStatus::Empty,
        heads: Vec::new(),
        next: None,
    }))
}

/// A link message of node `from` to node `to`, signed as the CIP profile
/// signs it.
fn link_of(from: u8, to: u8, action: ConnectionAction) -> Message {
    let plain = PlainLink {
        emitter: identity(from),
        action,
        epoch: EpochIndex::new(3),
    };
    let preimage = plain
        .signed_bytes(&deployment(), &identity(to))
        .expect("a CIP form");
    Message::Link(LinkMessage {
        signature: signer(from).sign(&preimage),
        plain,
    })
}

/// A message published by node `by`, signed as the CIP profile signs it.
pub(super) fn published(by: u8, sequence: u64, payload: &[u8]) -> Message {
    let plain = PlainMessage {
        scheme: crate::SignatureScheme::Ed25519,
        topic: topic(),
        publisher_id: PublisherId::new(signer(by).public_key()),
        parent_hash: None,
        sequence,
        timestamp: Timestamp::from_millis(1_700_000_000_000),
        payload: MessagePayload::Opaque(Arc::from(payload)),
    };
    let profile = Profile::Cip(CipProfile {
        deployment: deployment(),
    });
    Message::Dissemination(
        profile
            .sign_message(signer(by).as_ref(), plain)
            .expect("a message with a CIP form"),
    )
}

/// The payload of the frame that carries `message`.
pub(super) fn payload_of(message: &Message) -> Vec<u8> {
    let wire = convert::to_wire(message).expect("a CIP value");
    protocol_payload(&wire::encode(&wire))
}

/// The message a frame's payload carries.
fn message_of(payload: &[u8]) -> Message {
    let Ok(FramePayload::Protocol(bytes)) = parse_payload(payload) else {
        panic!("not a protocol frame: {payload:02x?}");
    };
    let Ok(Decoded::Message(wire)) = wire::decode(bytes) else {
        panic!("not a protocol message");
    };
    convert::from_wire(wire).expect("a value of the core")
}

/// What the tasks of a transport share, of a transport that nothing runs:
/// for a test of one piece of a session that reads its limits and counts.
pub(super) fn shared_of_no_transport() -> Arc<Shared> {
    let transport = World::new().transport(1, |_| {});
    Arc::clone(&transport.shared)
}

/// The same, of a transport that may write `pace` of the recovery
/// exchange.
pub(super) fn shared_of_a_paced_node(pace: Rate) -> Arc<Shared> {
    let world = World::new();
    let transport = world.transport(1, |settings| settings.limits.recovery_out_rate = pace);
    Arc::clone(&transport.shared)
}

/// What the tasks of the transport of a node share, and the node's
/// mailbox: for a test of one piece of a session that delivers. The node
/// has a window of `window` frames.
pub(super) fn shared_of_a_node(window: usize) -> (Arc<Shared>, UnboundedReceiver<Inbound>) {
    let world = World::new();
    let node = world.start_with(1, |settings| settings.limits.inbound_window = window);
    (Arc::clone(&node.transport.shared), node.inbox)
}

/// What `wait` gives. A test that waits for something that never comes
/// fails here, after an hour of the paused clock and no time of the wall
/// clock.
async fn within<T>(wait: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(3_600), wait)
        .await
        .expect("what the test waits for never came")
}

/// Lets the tasks that are ready run until `reached` holds, without
/// moving the clock.
async fn until(what: &str, mut reached: impl FnMut() -> bool) {
    for _ in 0..10_000 {
        if reached() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never, without the clock moving: {what}");
}

/// Lets the tasks that are ready run, without moving the clock.
async fn settle() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// Lets the time pass that a peer is left alone for, at the most, after
/// it was not reached `failures` times in a row: for a test of something
/// other than that wait, which then finds the peer free to be dialled.
async fn wait_out(failures: u32) {
    let limits = TransportLimits::default();
    let (base, max) = (limits.backoff_base, limits.backoff_max);
    let longest = super::limits::backoff_delay(failures.saturating_sub(1), 1_000, base, max);
    tokio::time::sleep(longest).await;
}

/// The registry of a test: who is registered, and where each says it is.
#[derive(Default)]
struct Registry {
    nodes: Mutex<BTreeMap<PeerId, Vec<Endpoint>>>,
    /// Whether the next question for a peer's endpoints panics.
    fails_next: AtomicBool,
}

impl Registry {
    fn set(&self, n: u8, endpoints: Vec<Endpoint>) {
        let mut nodes = self.nodes.lock().expect("not poisoned");
        nodes.insert(identity(n), endpoints);
    }

    /// Has the next question for a peer's endpoints panic, as a directory
    /// with a fault in it would.
    fn fail_next(&self) {
        self.fails_next.store(true, Ordering::SeqCst);
    }
}

impl PeerDirectory for Registry {
    fn endpoints(&self, peer: &PeerId) -> Vec<Endpoint> {
        assert!(
            !self.fails_next.swap(false, Ordering::SeqCst),
            "the directory of the test was told to fail"
        );
        let nodes = self.nodes.lock().expect("not poisoned");
        nodes.get(peer).cloned().unwrap_or_default()
    }

    fn is_registered(&self, peer: &PeerId) -> bool {
        self.nodes.lock().expect("not poisoned").contains_key(peer)
    }
}

/// The answers of a node about its peers, as a test sets them.
#[derive(Default)]
struct Answers {
    admissible: Mutex<BTreeSet<PeerId>>,
    linked: Mutex<BTreeSet<PeerId>>,
    /// What the topics of any session add up to.
    flow: Mutex<Option<SessionFlow>>,
}

impl Answers {
    /// The answers by which a session with the numbered nodes has a use,
    /// and with no other; the node holds no link.
    fn admitting(nodes: impl IntoIterator<Item = u8>) -> Arc<Self> {
        let answers = Arc::new(Self::default());
        for n in nodes {
            answers.admit(n);
        }
        answers
    }

    /// From now on a session with node `n` has a use.
    fn admit(&self, n: u8) {
        let mut admissible = self.admissible.lock().expect("not poisoned");
        admissible.insert(identity(n));
    }

    /// From now on the node holds a link with node `n`.
    fn link(&self, n: u8) {
        self.admit(n);
        let mut linked = self.linked.lock().expect("not poisoned");
        linked.insert(identity(n));
    }

    /// From now on the node holds no link with node `n`.
    fn unlink(&self, n: u8) {
        let mut linked = self.linked.lock().expect("not poisoned");
        linked.remove(&identity(n));
    }
}

impl SessionPolicy for Answers {
    fn admissible(&self, peer: &PeerId) -> bool {
        self.admissible.lock().expect("not poisoned").contains(peer)
    }

    fn linked(&self) -> BTreeSet<PeerId> {
        self.linked.lock().expect("not poisoned").clone()
    }

    fn session_flow(&self, _peer: &PeerId) -> Option<SessionFlow> {
        *self.flow.lock().expect("not poisoned")
    }
}

/// The names a test's resolver knows, and what it was asked.
#[derive(Default)]
struct Names {
    known: Mutex<HashMap<String, Vec<SocketAddr>>>,
    silent: Mutex<HashSet<String>>,
    /// The names whose lookup goes on after whoever asked stopped waiting.
    stuck: Mutex<HashSet<String>>,
    /// The places of those lookups, held as a resolver that has not
    /// returned holds them.
    held: Mutex<Vec<LookupPlace>>,
    asked: Mutex<Vec<(String, u16, usize)>>,
}

impl Names {
    fn know(&self, name: &str, addresses: &[SocketAddr]) {
        let mut known = self.known.lock().expect("not poisoned");
        known.insert(name.to_owned(), addresses.to_vec());
    }

    /// Makes `name` one the resolver never answers for.
    fn silence(&self, name: &str) {
        let mut silent = self.silent.lock().expect("not poisoned");
        silent.insert(name.to_owned());
    }

    /// Makes `name` one the resolver never answers for and never stops
    /// working on: the place of each lookup of it stays taken until
    /// [`unstick`](Self::unstick).
    fn stick(&self, name: &str) {
        self.silence(name);
        let mut stuck = self.stuck.lock().expect("not poisoned");
        stuck.insert(name.to_owned());
    }

    /// The lookups that were stuck return: their places are free.
    fn unstick(&self) {
        self.held.lock().expect("not poisoned").clear();
    }

    /// The names that were asked for, in the order asked.
    fn asked_for(&self) -> Vec<String> {
        let asked = self.asked.lock().expect("not poisoned");
        asked.iter().map(|(name, _, _)| name.clone()).collect()
    }

    /// Notes the question and gives the answer, `None` for a silent name.
    fn answer(&self, name: &str, port: u16, at_most: usize) -> Option<io::Result<Vec<SocketAddr>>> {
        let mut asked = self.asked.lock().expect("not poisoned");
        asked.push((name.to_owned(), port, at_most));
        drop(asked);
        if self.silent.lock().expect("not poisoned").contains(name) {
            return None;
        }
        let known = self.known.lock().expect("not poisoned");
        Some(
            known
                .get(name)
                .cloned()
                .ok_or_else(|| io::ErrorKind::NotFound.into()),
        )
    }

    /// A resolver that answers from the names: every address it knows for
    /// a name, however many were asked for, an error for a name it does
    /// not know, and nothing at all for a silent one. It keeps the place
    /// of a lookup for as long as it is waited for, and that of a stuck
    /// name beyond.
    fn resolver(self: &Arc<Self>) -> Resolver {
        let names = Arc::clone(self);
        Arc::new(move |name, port, at_most, place| {
            let names = Arc::clone(&names);
            let answer = names.answer(&name, port, at_most);
            let place = if names.stuck.lock().expect("not poisoned").contains(&name) {
                names.held.lock().expect("not poisoned").push(place);
                None
            } else {
                Some(place)
            };
            Box::pin(async move {
                let _place = place;
                match answer {
                    Some(answer) => answer,
                    None => std::future::pending().await,
                }
            })
        })
    }
}

/// What a test sets for one transport.
struct Settings {
    deployment: [u8; 28],
    allow_private: bool,
    limits: TransportLimits,
    /// What the random parts of the node's waits are drawn from; from
    /// the operating system when there is none.
    jitter_seed: Option<u64>,
}

/// The pipes, the registry and the names the transports of a test share.
struct World {
    net: Arc<DuplexNet>,
    registry: Arc<Registry>,
    names: Arc<Names>,
    /// What each node that was started has counted.
    started: Mutex<BTreeMap<u8, Arc<Shared>>>,
    /// How many strangers' addresses were made up so far.
    strangers: AtomicU32,
}

/// What a node finds in its mailbox.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// A message, and the peer whose session delivered it.
    Frame(PeerId, Message),
    /// The word that the session with this peer ended.
    Ended(PeerId),
}

/// A transport with its node's end: the handle and the mailbox.
struct Node {
    id: PeerId,
    transport: Transport<DuplexFabric>,
    handle: NetworkHandle,
    inbox: UnboundedReceiver<Inbound>,
}

impl World {
    fn new() -> Self {
        Self {
            net: Arc::new(DuplexNet::default()),
            registry: Arc::new(Registry::default()),
            names: Arc::new(Names::default()),
            started: Mutex::default(),
            strangers: AtomicU32::new(0),
        }
    }

    /// An address nobody connected from before: each connection of a test
    /// comes from its own, unless the test says where from.
    fn stranger(&self) -> SocketAddr {
        let n = self.strangers.fetch_add(1, Ordering::Relaxed);
        let [_, high, low, last] = n.to_be_bytes();
        SocketAddr::from(([STRANGER[0], high, low, last], 50_000))
    }

    /// How many peers the numbered node, which was started, holds
    /// anything for: a session, or frames that wait for a dial.
    fn held_by(&self, n: u8) -> usize {
        let started = self.started.lock().expect("not poisoned");
        let shared = started.get(&n).expect("started");
        let held = shared.table().len();
        held
    }

    /// Whether the session the numbered node, which was started, holds
    /// with node `peer` is one it opened; `None` when it holds none.
    fn dialled_by(&self, n: u8, peer: u8) -> Option<bool> {
        let started = self.started.lock().expect("not poisoned");
        let shared = started.get(&n).expect("started");
        let dialled = shared.table().dialled(&identity(peer));
        dialled
    }

    /// How many sessions the numbered node has had, if it was started.
    fn sessions_of(&self, n: u8) -> Option<u64> {
        let started = self.started.lock().expect("not poisoned");
        let shared = started.get(&n)?;
        Some(shared.stats.snapshot().sessions_established)
    }

    /// The transport of the numbered node, listening at its address and
    /// not registered on.
    fn transport(&self, n: u8, tweak: impl FnOnce(&mut Settings)) -> Transport<DuplexFabric> {
        let mut settings = Settings {
            deployment: DEPLOYMENT,
            allow_private: true,
            limits: TransportLimits::default(),
            jitter_seed: None,
        };
        tweak(&mut settings);
        let config = TcpConfig {
            listen: addr(n),
            allow_private_addresses: settings.allow_private,
            limits: settings.limits,
            jitter_seed: settings.jitter_seed,
        };
        Transport::new(
            self.net.listen(addr(n)),
            &config,
            DeploymentId::from_script_hash(settings.deployment),
            signer(n),
            Arc::new(Ed25519Verifier),
            self.registry.clone(),
            self.names.resolver(),
        )
        .expect("an Ed25519 identity")
    }

    /// The numbered node: registered in the registry at its address,
    /// listening there, and registered on its transport.
    fn start(&self, n: u8) -> Node {
        self.start_with(n, |_| {})
    }

    fn start_with(&self, n: u8, tweak: impl FnOnce(&mut Settings)) -> Node {
        self.registry.set(n, vec![endpoint(addr(n))]);
        let transport = self.transport(n, tweak);
        let mut handle = transport.register(identity(n)).expect("registers");
        let inbox = handle.take_receiver();
        let mut started = self.started.lock().expect("not poisoned");
        started.insert(n, Arc::clone(&transport.shared));
        drop(started);
        Node {
            id: identity(n),
            transport,
            handle,
            inbox,
        }
    }

    /// A connection to the numbered node from an address of its own.
    async fn open_to(&self, n: u8) -> DuplexStream {
        self.open_from(self.stranger(), n).await
    }

    /// A connection from `from` to the numbered node.
    async fn open_from(&self, from: SocketAddr, n: u8) -> DuplexStream {
        within(self.net.connect(from, addr(n)))
            .await
            .expect("the node listens")
    }

    /// The dialling side of a handshake with node `to` over `stream`, as
    /// node `from`, to its last byte. Whether the node then holds the
    /// session is for the node to say.
    async fn handshake_over(&self, mut stream: DuplexStream, from: u8, to: u8) -> Raw {
        let (initiator, hello) = hello(from, to);
        stream.write_all(&hello).await.expect("written");
        let mut reply = [0; REPLY_LEN];
        within(stream.read_exact(&mut reply))
            .await
            .expect("the node replies");
        let (finish, keys) = initiator
            .on_reply(&reply, signer(from).as_ref(), &Ed25519Verifier)
            .expect("the node's reply verifies");
        stream.write_all(&finish).await.expect("written");
        Raw::new(stream, &keys)
    }

    /// A session with node `to` that the test holds as node `from`. When
    /// this returns the node holds it too: a frame the node is then asked
    /// to send goes to this session and does not wait for a dial.
    async fn session_as(&self, from: u8, to: u8) -> Raw {
        self.session_from(self.stranger(), from, to).await
    }

    /// The same, over a connection from the address `source`.
    async fn session_from(&self, source: SocketAddr, from: u8, to: u8) -> Raw {
        let before = self.sessions_of(to);
        let stream = self.open_from(source, to).await;
        let raw = self.handshake_over(stream, from, to).await;
        until("the node holds the session", || {
            self.sessions_of(to) > before
        })
        .await;
        raw
    }
}

impl Node {
    async fn send(&self, to: &PeerId, message: &Message) {
        self.handle
            .send(to, message.clone())
            .await
            .expect("a message with a wire encoding");
    }

    /// The next frame the transport delivered, applied as the node's loop
    /// applies it: its place in the window is given back.
    async fn next(&mut self) -> (PeerId, Message) {
        let frame = self.next_unapplied().await;
        self.window().release_one();
        frame
    }

    /// The next frame the transport delivered, its place still taken.
    async fn next_unapplied(&mut self) -> (PeerId, Message) {
        match within(self.inbox.recv()).await {
            Some(Inbound::Frame(frame)) => (frame.from, frame.message),
            Some(Inbound::PeerDisconnected(peer)) => {
                panic!("the end of the session with {peer} where a frame was expected")
            }
            None => panic!("the transport is gone"),
        }
    }

    /// The next thing in the mailbox, which is the word that a session
    /// ended: the peer it was with.
    async fn next_ended(&mut self) -> PeerId {
        match within(self.inbox.recv()).await {
            Some(Inbound::PeerDisconnected(peer)) => peer,
            Some(Inbound::Frame(frame)) => {
                panic!(
                    "a frame of {} where a session's end was expected",
                    frame.from
                )
            }
            None => panic!("the transport is gone"),
        }
    }

    /// Everything in the mailbox now, in order, each frame applied.
    fn seen(&mut self) -> Vec<Seen> {
        let mut seen = Vec::new();
        while let Ok(inbound) = self.inbox.try_recv() {
            seen.push(match inbound {
                Inbound::Frame(frame) => {
                    self.window().release_one();
                    Seen::Frame(frame.from, frame.message)
                }
                Inbound::PeerDisconnected(peer) => Seen::Ended(peer),
            });
        }
        seen
    }

    fn nothing_delivered(&mut self) -> bool {
        matches!(self.inbox.try_recv(), Err(TryRecvError::Empty))
    }

    fn window(&self) -> Arc<crate::network::InboundWindow> {
        self.handle.inbound_window().expect("a transport has one")
    }

    fn sender(&self) -> NetworkSender {
        self.handle.sender()
    }

    /// Gives the transport the node's answers about its peers.
    fn answers(&self, answers: &Arc<Answers>) {
        self.sender()
            .attach_session_policy(Arc::clone(answers) as Arc<dyn SessionPolicy>);
    }

    fn stats(&self) -> TransportStats {
        self.transport.stats()
    }

    fn connected(&self) -> Vec<PeerId> {
        self.transport.connected_peers().into_iter().collect()
    }
}

/// The Hello of node `from` to node `to` in the tests' deployment, and the
/// dialling side that goes with it.
fn hello(from: u8, to: u8) -> (Initiator, [u8; HELLO_LEN]) {
    Initiator::start(DEPLOYMENT, key(from), key(to), secret(from))
}

fn secret(n: u8) -> Zeroizing<[u8; 32]> {
    Zeroizing::new([n.wrapping_add(100); 32])
}

/// A rate that holds nothing back.
fn no_limit() -> Rate {
    Rate {
        burst: u64::MAX,
        refill: u64::MAX,
        per: Duration::from_millis(1),
    }
}

/// For a node whose peer floods it with messages of a kind nobody defined
/// ([`Raw::flood`]): the two counts that would end the flood, lifted.
fn floodable(settings: &mut Settings) {
    settings.limits.unknown_kind_in = no_limit();
    settings.limits.data_in_bytes = no_limit();
}

/// One end of a session, driven by the test.
struct Raw {
    stream: DuplexStream,
    sealer: Sealer,
    opener: Opener,
}

impl Raw {
    fn new(stream: DuplexStream, keys: &SessionKeys) -> Self {
        Self {
            stream,
            sealer: Sealer::new(keys.send, MAX_FRAME_PAYLOAD),
            opener: Opener::new(keys.recv, MAX_FRAME_PAYLOAD),
        }
    }

    /// The frame that carries `payload`, sealed.
    fn sealed(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        self.sealer.seal(payload, &mut frame).expect("sealable");
        frame
    }

    async fn write(&mut self, bytes: &[u8]) {
        within(self.stream.write_all(bytes)).await.expect("written");
    }

    async fn send(&mut self, payload: &[u8]) {
        let frame = self.sealed(payload);
        self.write(&frame).await;
    }

    async fn send_message(&mut self, message: &Message) {
        self.send(&payload_of(message)).await;
    }

    /// The payload of the next frame. `None` when the other side closed
    /// before another frame began.
    async fn next(&mut self) -> Option<Vec<u8>> {
        let mut header = [0; 4];
        if within(self.stream.read_exact(&mut header)).await.is_err() {
            return None;
        }
        let follows = self.opener.expect(header).expect("a length in the limits");
        let mut rest = vec![0; follows];
        within(self.stream.read_exact(&mut rest))
            .await
            .expect("the frame is whole");
        let payload = self.opener.open(header, &rest).expect("the tag verifies");
        Some(payload.to_vec())
    }

    async fn next_message(&mut self) -> Message {
        message_of(&self.next().await.expect("a frame"))
    }

    /// Everything the other side writes until it closes.
    async fn rest(&mut self) -> Vec<u8> {
        rest_of(&mut self.stream).await
    }

    /// Has this end write frames the node reads and skips, one after the
    /// other, for as long as the node takes them and the test runs: the
    /// node's reader of this session always has something to read. The
    /// node has to be one that lets it ([`floodable`]). What is given back is the half the node writes to, which nothing reads
    /// unless the test does.
    fn flood(self) -> Listening {
        let (read, mut write) = tokio::io::split(self.stream);
        let mut sealer = self.sealer;
        tokio::spawn(async move {
            // [99, h'00']: a protocol message of a kind nobody defined.
            let skipped = protocol_payload(&[0x82, 0x18, 0x63, 0x41, 0x00]);
            let mut frame = Vec::new();
            loop {
                frame.clear();
                sealer.seal(&skipped, &mut frame).expect("sealable");
                if write.write_all(&frame).await.is_err() {
                    return;
                }
            }
        });
        Listening {
            read,
            opener: self.opener,
        }
    }
}

/// The reading half of the test's end of a session whose writing half
/// floods the node.
struct Listening {
    read: ReadHalf<DuplexStream>,
    opener: Opener,
}

impl Listening {
    /// The message of the next frame the node wrote. Called when the frame
    /// is there: with a flood under way the clock does not move by itself,
    /// and a wait for what never comes would not end.
    async fn next_message(&mut self) -> Message {
        let mut header = [0; 4];
        self.read.read_exact(&mut header).await.expect("a frame");
        let follows = self.opener.expect(header).expect("a length in the limits");
        let mut rest = vec![0; follows];
        self.read.read_exact(&mut rest).await.expect("whole");
        let payload = self.opener.open(header, &rest).expect("the tag verifies");
        message_of(payload)
    }
}

/// Everything the other side of `stream` writes until it closes.
async fn rest_of(stream: &mut DuplexStream) -> Vec<u8> {
    let mut rest = Vec::new();
    within(stream.read_to_end(&mut rest))
        .await
        .expect("the other side closes");
    rest
}

/// The accepting side of a handshake, driven by the test as node `n`:
/// reads the Hello from `stream` and stops there.
async fn read_hello(stream: &mut DuplexStream) -> Hello {
    let mut hello = [0; HELLO_LEN];
    within(stream.read_exact(&mut hello))
        .await
        .expect("the Hello arrives");
    Hello::decode(&hello).expect("a Hello")
}

/// Answers `hello` as node `n` and completes the handshake.
async fn answer(mut stream: DuplexStream, hello: Hello, n: u8) -> Raw {
    let (responder, reply) =
        Responder::reply(hello, &DEPLOYMENT, secret(n), signer(n).as_ref()).expect("answerable");
    stream.write_all(&reply).await.expect("written");
    let mut finish = [0; FINISH_LEN];
    within(stream.read_exact(&mut finish))
        .await
        .expect("the Finish arrives");
    let keys = responder
        .on_finish(&finish, &Ed25519Verifier)
        .expect("the Finish verifies");
    Raw::new(stream, &keys)
}

// --- Two transports ---------------------------------------------------

// Two networks exchange link and dissemination messages, in both
// directions, over the one session that the first message opened. Each
// frame arrives under the identity the session authenticated.
#[tokio::test(start_paused = true)]
async fn two_networks_exchange_link_and_dissemination_messages() {
    let world = World::new();
    let mut a = world.start(1);
    let mut b = world.start(2);

    let (request, first) = (link_message(1, 2), published(1, 0, b"from a"));
    a.send(&b.id, &request).await;
    a.send(&b.id, &first).await;
    assert_eq!(b.next().await, (a.id.clone(), request));
    assert_eq!(b.next().await, (a.id.clone(), first));

    let (accepted, second) = (link_message(2, 1), published(2, 0, b"from b"));
    b.send(&a.id, &accepted).await;
    b.send(&a.id, &second).await;
    assert_eq!(a.next().await, (b.id.clone(), accepted));
    assert_eq!(a.next().await, (b.id.clone(), second));

    assert_eq!(a.connected(), [b.id.clone()]);
    assert_eq!(b.connected(), [a.id.clone()]);
    assert_eq!(world.net.connects(), [addr(2)], "one connection");
    until("the frames are counted as written", || {
        a.stats().frames_out == 2 && b.stats().frames_out == 2
    })
    .await;
    let expected = TransportStats {
        sessions_established: 1,
        frames_in: 2,
        frames_out: 2,
        ..TransportStats::default()
    };
    assert_eq!(a.stats(), expected);
    assert_eq!(b.stats(), expected);
}

// A frame is attributed to the identity of its session whatever it says
// of itself: a link message that names another emitter is delivered as
// from the peer that sent it. What to make of it is the node's.
#[tokio::test(start_paused = true)]
async fn a_frame_is_delivered_under_the_identity_of_its_session() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    let in_anothers_name = link_message(3, 1);
    raw.send_message(&in_anothers_name).await;
    assert_eq!(a.next().await, (identity(2), in_anothers_name));
}

// A message sent before the session exists waits for it and is delivered
// after the handshake, behind nothing and in the order it was sent; so is
// one sent while the handshake is under way.
#[tokio::test(start_paused = true)]
async fn a_send_before_the_session_exists_is_queued_and_delivered_after_the_handshake() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(9, vec![endpoint(addr(9))]);
    let listener = world.net.listen(addr(9));

    let sent: Vec<Message> = (0..4).map(|n| published(1, n, b"queued")).collect();
    for message in &sent[..3] {
        a.send(&identity(9), message).await;
    }
    let (mut stream, from) = within(listener.accept()).await.expect("dialled");
    assert_eq!(from, addr(1));
    let hello = read_hello(&mut stream).await;
    assert_eq!((hello.initiator, hello.responder), (key(1), key(9)));

    // The handshake is under way: nothing was written past the Hello, and
    // the node holds no session.
    a.send(&identity(9), &sent[3]).await;
    settle().await;
    assert!(a.connected().is_empty());
    assert_eq!(a.stats().frames_out, 0);

    let mut raw = answer(stream, hello, 9).await;
    for message in &sent {
        assert_eq!(&raw.next_message().await, message);
    }
    assert_eq!(a.connected(), [identity(9)]);
    until("the frames are counted", || a.stats().frames_out == 4).await;
    assert_eq!(
        a.stats(),
        TransportStats {
            sessions_established: 1,
            frames_out: 4,
            ..TransportStats::default()
        }
    );
    assert_eq!(world.net.connects(), [addr(9)], "one dial for four sends");
}

// A session the peer opens while the node's own dial to it is under way
// takes the frames that wait for the dial. The dial goes on to its own
// end: nothing a peer does cancels it.
#[tokio::test(start_paused = true)]
async fn a_session_the_peer_opens_takes_the_frames_that_wait_for_the_dial() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(9, vec![endpoint(addr(9))]);
    world.net.make_silent(addr(9));

    let waiting = published(1, 0, b"waits for the dial");
    a.send(&identity(9), &waiting).await;
    until("the dial is under way", || {
        world.net.connects() == [addr(9)]
    })
    .await;

    let mut raw = world.session_as(9, 1).await;
    assert_eq!(raw.next_message().await, waiting);
    assert_eq!(a.connected(), [identity(9)]);

    // The dial fails at its deadline and takes nothing with it.
    let later = published(1, 1, b"after the dial gave up");
    until_time("the dial has failed", || a.stats().dials_failed == 1).await;
    a.send(&identity(9), &later).await;
    assert_eq!(raw.next_message().await, later);
    let stats = a.stats();
    assert_eq!(stats.dropped_outbound_dial_failed, 0);
    assert_eq!((stats.sessions_established, stats.sessions_closed), (1, 0));

    // Nothing of the dial that failed is left: once the peer's session is
    // over, and the peer has waited for a dial that failed and a session
    // that did not last, the next message starts a dial of its own.
    drop(raw);
    until("the session is over", || a.stats().sessions_closed == 1).await;
    wait_out(2).await;
    a.send(&identity(9), &published(1, 2, b"dials again")).await;
    // (Between the two, the test's own connection to the node.)
    until("a second dial is under way", || {
        world.net.connects() == [addr(9), addr(1), addr(9)]
    })
    .await;
}

/// Whether `elapsed` is `expected`, give or take the few milliseconds a
/// test that polls the clock may be late by.
fn about(elapsed: Duration, expected: Duration) -> bool {
    elapsed >= expected && elapsed < expected + Duration::from_millis(5)
}

/// Moves the clock a millisecond at a time until `reached` holds.
async fn until_time(what: &str, mut reached: impl FnMut() -> bool) {
    for _ in 0..120_000 {
        if reached() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("never, in two minutes of the clock: {what}");
}

/// Moves the clock a millisecond at a time until `reached` holds, and
/// fails when it does not within `at_most`. For a test in which something
/// is always ready to run: the paused clock then does not move by itself,
/// and a sleep would not end.
async fn until_stepped(what: &str, at_most: Duration, mut reached: impl FnMut() -> bool) {
    let started = Instant::now();
    while !reached() {
        assert!(
            started.elapsed() < at_most,
            "not within {at_most:?}: {what}"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
    }
}

// A message the node addresses to itself is dropped and counted: no
// connection is opened for it.
#[tokio::test(start_paused = true)]
async fn a_message_the_node_addresses_to_itself_is_dropped() {
    let world = World::new();
    let mut a = world.start(1);
    a.send(&a.id.clone(), &published(1, 0, b"to myself")).await;
    settle().await;
    assert!(a.nothing_delivered());
    assert!(world.net.connects().is_empty());
    assert_eq!(
        a.stats(),
        TransportStats {
            dropped_self: 1,
            ..TransportStats::default()
        }
    );
}

// A value of the prototype profile has no wire encoding: the send is
// refused with the error that says so, and no dial is started for it.
#[tokio::test(start_paused = true)]
async fn a_message_with_no_wire_encoding_is_refused_and_starts_no_dial() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, vec![endpoint(addr(2))]);

    let Message::Dissemination(mut named_topic) = published(1, 0, b"x") else {
        panic!("a published message");
    };
    named_topic.plain.topic = "a-name".parse().expect("a topic name");
    let refused = a
        .handle
        .send(&identity(2), Message::Dissemination(named_topic))
        .await;
    assert!(matches!(refused, Err(NetworkError::NotEncodable(_))));
    settle().await;
    assert!(world.net.connects().is_empty());
    assert_eq!(a.stats(), TransportStats::default());
}

// --- Registration -----------------------------------------------------

// A node registers under the key its network signs sessions with, and
// under no other; and once.
#[tokio::test(start_paused = true)]
async fn registering_an_identity_other_than_the_signers_fails() {
    let world = World::new();
    let transport = world.transport(1, |_| {});

    let other = transport.register(identity(2));
    assert!(matches!(other, Err(NetworkError::IdentityMismatch(id)) if id == identity(2)));
    let alias: PeerId = "node-a".parse().expect("an alias");
    let mock = transport.register(alias.clone());
    assert!(matches!(mock, Err(NetworkError::IdentityMismatch(id)) if id == alias));

    // A refused registration used nothing up.
    let handle = Network::register(&transport, identity(1)).await;
    assert_eq!(handle.expect("the signer's identity").id(), &identity(1));
    let again = transport.register(identity(1));
    assert!(matches!(again, Err(NetworkError::DuplicateRegistration(id)) if id == identity(1)));
}

// A signer whose key is not an Ed25519 key makes no transport: the mock
// signer of the prototype profile, whose key is of another length, and
// before any socket is bound.
#[tokio::test]
async fn a_signer_that_is_no_ed25519_key_makes_no_transport() {
    let scheme = MockCryptoScheme::with_seed([0; 32]);
    let mock: Arc<dyn Signer> =
        Arc::new(scheme.signer(scheme.keypair_from_alias("node-a").private));
    let world = World::new();
    let config = TcpConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        allow_private_addresses: true,
        limits: TransportLimits::default(),
        jitter_seed: None,
    };
    let over_pipes = Transport::new(
        world.net.listen(addr(1)),
        &config,
        deployment(),
        mock.clone(),
        Arc::new(Ed25519Verifier),
        world.registry.clone(),
        world.names.resolver(),
    );
    assert!(matches!(
        over_pipes,
        Err(TransportError::UnsupportedIdentity)
    ));
    let over_tcp = TcpNetwork::bind(
        config,
        deployment(),
        mock,
        Arc::new(Ed25519Verifier),
        world.registry.clone(),
    )
    .await;
    assert!(matches!(over_tcp, Err(TransportError::UnsupportedIdentity)));
}

// Nothing is accepted before the node registers: a Hello that arrives
// earlier is answered once there is a mailbox, and not before.
#[tokio::test(start_paused = true)]
async fn a_connection_is_not_answered_before_the_node_registers() {
    let world = World::new();
    world.registry.set(1, vec![endpoint(addr(1))]);
    world.registry.set(2, Vec::new());
    let transport = world.transport(1, |_| {});

    let mut stream = world.open_to(1).await;
    let (initiator, hello) = hello(2, 1);
    stream.write_all(&hello).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    let early = timeout(Duration::from_secs(600), stream.read_exact(&mut reply)).await;
    assert!(early.is_err(), "no answer in ten minutes without a node");

    let _handle = transport.register(identity(1)).expect("registers");
    within(stream.read_exact(&mut reply))
        .await
        .expect("answered now");
    initiator
        .on_reply(&reply, signer(2).as_ref(), &Ed25519Verifier)
        .expect("the reply verifies");
}

// --- The accepting side -----------------------------------------------

/// Sends `hello` to node 1 on a new connection and returns everything the
/// node writes before it closes the connection.
async fn answer_to(world: &World, hello: &[u8]) -> Vec<u8> {
    let mut stream = world.open_to(1).await;
    stream.write_all(hello).await.expect("written");
    rest_of(&mut stream).await
}

// A Hello this node does not answer gets nothing: not a byte is written,
// the connection is closed, and no session exists. One case for each
// check, each differing from a Hello that is answered in one field.
#[tokio::test(start_paused = true)]
async fn a_hello_the_node_does_not_answer_gets_no_byte_and_no_session() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let (_, good) = hello(2, 1);
    let not_a_key = (0..=255u8)
        .map(|byte| [byte; 32])
        .find(|bytes| PeerId::from_ed25519(bytes).is_err())
        .expect("some 32 bytes are no key");

    let mut bad_magic = good;
    bad_magic[0] ^= 1;
    let mut other_version = good;
    other_version[4] = 2;
    let (_, other_deployment) = Initiator::start(ELSEWHERE, key(2), key(1), secret(2));
    let (_, other_responder) = hello(2, 3);
    let (_, own_identity) = hello(1, 1);
    let (_, unregistered) = hello(77, 1);
    let (_, no_key) = Initiator::start(DEPLOYMENT, not_a_key, key(1), secret(2));

    let refused: [(&str, [u8; HELLO_LEN]); 7] = [
        ("another magic", bad_magic),
        ("another version", other_version),
        ("another deployment", other_deployment),
        ("another responder", other_responder),
        ("the node's own identity", own_identity),
        ("an initiator that is not registered", unregistered),
        ("an initiator that is no key", no_key),
    ];
    for (n, (what, bytes)) in refused.iter().enumerate() {
        assert_eq!(answer_to(&world, bytes).await, Vec::<u8>::new(), "{what}");
        let failed = u64::try_from(n).expect("few") + 1;
        assert_eq!(a.stats().handshakes_failed_inbound, failed, "{what}");
    }
    assert!(a.connected().is_empty());
    assert_eq!(a.stats().sessions_established, 0);

    // The Hello they all differ from is answered.
    let mut stream = world.open_to(1).await;
    stream.write_all(&good).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(stream.read_exact(&mut reply))
        .await
        .expect("a Reply");
}

// A different deployment yields no session, between two transports: the
// dial ends without one, the frame that waited is dropped, and the
// accepting side wrote nothing.
#[tokio::test(start_paused = true)]
async fn a_different_deployment_yields_no_session() {
    let world = World::new();
    let a = world.start(1);
    let mut b = world.start_with(2, |settings| settings.deployment = ELSEWHERE);

    a.send(&b.id, &link_message(1, 2)).await;
    until("the dial has failed", || a.stats().dials_failed == 1).await;
    assert!(a.connected().is_empty() && b.connected().is_empty());
    assert!(b.nothing_delivered());
    assert_eq!(
        a.stats(),
        TransportStats {
            handshakes_failed_outbound: 1,
            dials_failed: 1,
            dropped_outbound_dial_failed: 1,
            ..TransportStats::default()
        }
    );
    assert_eq!(
        b.stats(),
        TransportStats {
            handshakes_failed_inbound: 1,
            ..TransportStats::default()
        }
    );
}

// An initiator that is not registered is refused, between two transports;
// once the registry holds it, the same node is accepted.
#[tokio::test(start_paused = true)]
async fn an_unregistered_initiator_is_refused() {
    let world = World::new();
    let a = world.start(1);
    let mut b = world.start(2);
    world
        .registry
        .nodes
        .lock()
        .expect("not poisoned")
        .remove(&a.id);

    a.send(&b.id, &link_message(1, 2)).await;
    until("the dial has failed", || a.stats().dials_failed == 1).await;
    assert!(a.connected().is_empty() && b.connected().is_empty());
    assert!(b.nothing_delivered());
    assert_eq!(b.stats().handshakes_failed_inbound, 1);
    assert_eq!(b.stats().sessions_established, 0);

    world.registry.set(1, vec![endpoint(addr(1))]);
    wait_out(1).await;
    let request = link_message(1, 2);
    a.send(&b.id, &request).await;
    assert_eq!(b.next().await, (a.id.clone(), request));
}

// A Hello slower than one second is closed: at the deadline, counted from
// the moment the connection was accepted, and not before. A Hello that is
// complete just inside the deadline is answered.
#[tokio::test(start_paused = true)]
async fn a_hello_slower_than_one_second_is_closed() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let (_, hello) = hello(2, 1);
    let second = Duration::from_secs(1);

    // All but the last byte, and then nothing.
    let mut slow = world.open_to(1).await;
    let opened = Instant::now();
    slow.write_all(&hello[..HELLO_LEN - 1])
        .await
        .expect("written");
    let mut byte = [0; 1];
    let early = timeout(Duration::from_millis(999), slow.read(&mut byte)).await;
    assert!(early.is_err(), "open until the deadline");
    assert_eq!(within(slow.read(&mut byte)).await.expect("closed"), 0);
    assert!(about(opened.elapsed(), second));
    assert_eq!(a.stats().handshakes_failed_inbound, 1);
    // The last byte, late, finds nobody.
    let late = slow.write_all(&hello[HELLO_LEN - 1..]).await;
    assert!(late.is_err(), "the connection is closed");

    // A connection that says nothing at all is closed at the same moment.
    let mut mute = world.open_to(1).await;
    let opened = Instant::now();
    assert_eq!(within(mute.read(&mut byte)).await.expect("closed"), 0);
    assert!(about(opened.elapsed(), second));

    // The last byte at 999 ms: answered.
    let mut in_time = world.open_to(1).await;
    in_time
        .write_all(&hello[..HELLO_LEN - 1])
        .await
        .expect("written");
    tokio::time::sleep(Duration::from_millis(999)).await;
    in_time
        .write_all(&hello[HELLO_LEN - 1..])
        .await
        .expect("written");
    let mut reply = [0; REPLY_LEN];
    within(in_time.read_exact(&mut reply))
        .await
        .expect("a Reply");
    assert_eq!(a.stats().handshakes_failed_inbound, 2);
}

// A Finish that does not come is waited for until five seconds after the
// connection was accepted, and no longer: the Hello's own second is part
// of the five.
#[tokio::test(start_paused = true)]
async fn a_finish_slower_than_the_handshake_deadline_is_closed() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let (initiator, hello) = hello(2, 1);

    let mut stream = world.open_to(1).await;
    let opened = Instant::now();
    tokio::time::sleep(Duration::from_millis(900)).await;
    stream.write_all(&hello).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(stream.read_exact(&mut reply))
        .await
        .expect("a Reply");
    let (finish, _keys) = initiator
        .on_reply(&reply, signer(2).as_ref(), &Ed25519Verifier)
        .expect("the reply verifies");

    let mut byte = [0; 1];
    let still_open = opened + Duration::from_millis(4_999);
    assert!(timeout_at(still_open, stream.read(&mut byte))
        .await
        .is_err());
    assert_eq!(within(stream.read(&mut byte)).await.expect("closed"), 0);
    assert!(about(opened.elapsed(), Duration::from_secs(5)));

    // The Finish, late, opens nothing.
    assert!(stream.write_all(&finish).await.is_err());
    assert!(a.connected().is_empty());
    assert_eq!(a.stats().handshakes_failed_inbound, 1);
    assert_eq!(a.stats().sessions_established, 0);
}

// The Hello has no more time than the handshake as a whole: with a Hello
// deadline set beyond the handshake's, a connection that says nothing is
// closed at the handshake's.
#[tokio::test(start_paused = true)]
async fn a_hello_has_no_more_time_than_the_handshake() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.hello_timeout = Duration::from_secs(10);
    });

    let mut mute = world.open_to(1).await;
    let opened = Instant::now();
    let mut byte = [0; 1];
    assert_eq!(within(mute.read(&mut byte)).await.expect("closed"), 0);
    assert!(about(opened.elapsed(), Duration::from_secs(5)));
    assert_eq!(a.stats().handshakes_failed_inbound, 1);
}

// A deadline longer than the clock can count to is no deadline: the
// largest duration there is, the usual way to ask for none, refuses
// nothing. A day passes before the Hello and another before the Finish,
// and the handshake completes. The Hello's own deadline holds beside a
// handshake that has none.
#[tokio::test(start_paused = true)]
async fn a_deadline_beyond_the_clock_is_no_deadline() {
    let day = Duration::from_secs(86_400);
    for hello_timeout in [Duration::from_secs(1), Duration::MAX] {
        let world = World::new();
        let mut a = world.start_with(1, |settings| {
            settings.limits.hello_timeout = hello_timeout;
            settings.limits.handshake_timeout = Duration::MAX;
        });
        world.registry.set(2, Vec::new());

        let mut stream = world.open_to(1).await;
        if hello_timeout == Duration::MAX {
            tokio::time::sleep(day).await;
        }
        let (initiator, hello) = hello(2, 1);
        stream.write_all(&hello).await.expect("still open");
        let mut reply = [0; REPLY_LEN];
        within(stream.read_exact(&mut reply))
            .await
            .expect("a Reply");
        let (finish, keys) = initiator
            .on_reply(&reply, signer(2).as_ref(), &Ed25519Verifier)
            .expect("the reply verifies");
        tokio::time::sleep(day).await;
        stream.write_all(&finish).await.expect("still open");
        let mut raw = Raw::new(stream, &keys);
        let message = published(2, 0, b"after two days");
        raw.send_message(&message).await;
        assert_eq!(a.next().await, (identity(2), message));
        assert_eq!(a.stats().handshakes_failed_inbound, 0);

        if hello_timeout != Duration::MAX {
            let mut mute = world.open_to(1).await;
            let opened = Instant::now();
            let mut byte = [0; 1];
            assert_eq!(within(mute.read(&mut byte)).await.expect("closed"), 0);
            assert!(about(opened.elapsed(), hello_timeout));
        }
    }
}

// A Hello that names a registered identity, finished by another key, gets
// no session: the claim was never proven. The node's Reply to it is all
// the claim obtained.
#[tokio::test(start_paused = true)]
async fn a_finish_that_does_not_prove_the_claimed_identity_gets_no_session() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());

    // Node 3 claims to be node 2, and signs the Finish with its own key.
    let mut stream = world.open_to(1).await;
    let (_, claim) = hello(2, 1);
    stream.write_all(&claim).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(stream.read_exact(&mut reply))
        .await
        .expect("a Reply");
    let own = Hello::decode(&claim).expect("a Hello");
    let transcript = super::session::transcript(&own, reply[..32].try_into().expect("32"));
    let preimage = super::session::signature_preimage(&transcript, super::session::Role::Initiator);
    let forged = signer(3).sign(&preimage);
    stream.write_all(forged.as_bytes()).await.expect("written");

    assert_eq!(rest_of(&mut stream).await, Vec::<u8>::new());
    assert!(a.connected().is_empty());
    assert!(a.nothing_delivered());
    assert_eq!(a.stats().handshakes_failed_inbound, 1);
    assert_eq!(a.stats().sessions_established, 0);
}

// An accept that fails because one connection was gone before it could be
// handed over costs the connections behind it nothing: the listener asks
// again at once. One that fails for a reason of the listener's own, as
// when no descriptor is left, is followed by a pause of a tenth of a
// second, and then the listener accepts again. Both are counted.
#[tokio::test(start_paused = true)]
async fn the_listener_pauses_after_a_failure_of_its_own_and_of_no_single_connection() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let of_one_connection = [
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::NetworkDown,
        io::ErrorKind::TimedOut,
        io::ErrorKind::Interrupted,
    ];

    let started = Instant::now();
    for kind in of_one_connection {
        world.net.fail_accept(addr(1), kind.into());
    }
    let _first = world.session_as(2, 1).await;
    assert_eq!(started.elapsed(), Duration::ZERO, "no pause");
    assert_eq!(a.stats().accepts_failed, 8);

    // Twice in a row: a pause after each.
    let of_the_listener = [io::ErrorKind::OutOfMemory, io::ErrorKind::Other];
    for kind in of_the_listener {
        world.net.fail_accept(addr(1), kind.into());
    }
    let mut stream = world.open_to(1).await;
    let (_, hello) = hello(2, 1);
    stream.write_all(&hello).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(stream.read_exact(&mut reply))
        .await
        .expect("accepted after the pauses");
    assert_eq!(started.elapsed(), Duration::from_millis(200));
    assert_eq!(a.stats().accepts_failed, 10);
    assert_eq!(a.stats().handshakes_failed_inbound, 0);
}

// --- The dialling side --------------------------------------------------

// Endpoints are tried in order and the first success wins: an address
// that refuses, then one that answers; the one after it is never tried.
#[tokio::test(start_paused = true)]
async fn endpoints_are_tried_in_order_and_the_first_success_wins() {
    let world = World::new();
    let a = world.start(1);
    let mut b = world.start(2);
    let (nobody, also_b) = (addr(50), addr(51));
    world.registry.set(
        2,
        vec![endpoint(nobody), endpoint(addr(2)), endpoint(also_b)],
    );

    let request = link_message(1, 2);
    a.send(&b.id, &request).await;
    assert_eq!(b.next().await, (a.id.clone(), request));
    assert_eq!(world.net.connects(), [nobody, addr(2)]);
    assert_eq!(a.stats().dials_failed, 0);
    assert_eq!(a.stats().handshakes_failed_outbound, 0);
}

// An endpoint at which somebody else answers is a failed attempt and the
// next endpoint is tried: who answers is proven under the identity the
// node meant to reach, by another node and by a responder that signs with
// another key alike.
#[tokio::test(start_paused = true)]
async fn an_endpoint_where_somebody_else_answers_is_passed_over() {
    let world = World::new();
    let a = world.start(1);
    let mut b = world.start(2);
    let c = world.start(3);
    let impostor = world.net.listen(addr(60));
    world.registry.set(
        2,
        vec![endpoint(addr(3)), endpoint(addr(60)), endpoint(addr(2))],
    );

    let request = link_message(1, 2);
    a.send(&b.id, &request).await;

    // The impostor answers the Hello meant for node 2 with a Reply signed
    // by node 4's key, and is sent no Finish.
    let (mut stream, _) = within(impostor.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;
    assert_eq!(hello.responder, key(2));
    let as_itself = Hello {
        responder: key(4),
        ..hello
    };
    let (_, reply) = Responder::reply(as_itself, &DEPLOYMENT, secret(4), signer(4).as_ref())
        .expect("signs as itself");
    stream.write_all(&reply).await.expect("written");
    assert_eq!(rest_of(&mut stream).await, Vec::<u8>::new(), "no Finish");

    assert_eq!(b.next().await, (a.id.clone(), request));
    assert_eq!(world.net.connects(), [addr(3), addr(60), addr(2)]);
    assert_eq!(a.stats().handshakes_failed_outbound, 2);
    assert_eq!(a.connected(), [b.id.clone()]);
    assert!(c.connected().is_empty());
    assert_eq!(c.stats().handshakes_failed_inbound, 1);
}

// The address policy holds for every address a dial would open, a literal
// one and one a name resolved to alike. With private addresses not
// allowed, a registry entry cannot point the node at loopback or at a
// private network, whatever it is spelled as.
#[tokio::test(start_paused = true)]
async fn an_address_the_policy_refuses_is_not_dialled() {
    let world = World::new();
    let public: SocketAddr = "203.0.113.20:4000".parse().expect("an address");
    let a = world.start_with(1, |settings| {
        settings.allow_private = false;
        settings.limits.max_endpoints_per_peer = 8;
    });
    world.registry.set(
        2,
        vec![
            endpoint(addr(2)),
            endpoint("127.0.0.1:4000".parse().expect("an address")),
            named("localhost", 4000),
            named("2130706433", 4000),
            endpoint(public),
        ],
    );
    world.names.know(
        "localhost",
        &["127.0.0.1:4000".parse().expect("an address"), addr(2)],
    );
    world
        .names
        .know("2130706433", &["127.0.0.1:4000".parse().expect("one")]);
    // Something listens at every address the policy refuses.
    let _private = world.net.listen(addr(2));
    let _loopback = world
        .net
        .listen("127.0.0.1:4000".parse().expect("an address"));
    let listener = world.net.listen(public);

    let waiting = published(1, 0, b"x");
    a.send(&identity(2), &waiting).await;
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;
    let mut raw = answer(stream, hello, 2).await;
    assert_eq!(raw.next_message().await, waiting);
    assert_eq!(world.net.connects(), [public], "and nothing else");
}

// A host name is resolved when the dial reaches it; of the addresses it
// gives, no more than the limit are looked at, in the resolver's order;
// and of a peer's endpoints no more than the limit. A name that does not
// resolve is passed over.
#[tokio::test(start_paused = true)]
async fn names_and_endpoints_are_looked_at_in_order_and_up_to_their_limits() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.max_addrs_per_name = 2;
        settings.limits.max_endpoints_per_peer = 3;
    });
    // The peer listens, at the endpoint the dial does not get to.
    let _b = world.start(2);
    world.registry.set(
        2,
        vec![
            named("unknown.example", 4000),
            named("many.example", 4000),
            endpoint(addr(73)),
            endpoint(addr(2)),
        ],
    );
    world
        .names
        .know("many.example", &[addr(70), addr(71), addr(72)]);

    a.send(&identity(2), &published(1, 0, b"x")).await;
    until("the dial has failed", || a.stats().dials_failed == 1).await;
    // Two addresses of the name, the third endpoint, and not the fourth,
    // which is the one that would have answered.
    assert_eq!(world.net.connects(), [addr(70), addr(71), addr(73)]);
    let asked = world.names.asked.lock().expect("not poisoned").clone();
    assert_eq!(
        asked,
        [
            ("unknown.example".to_owned(), 4000, 2),
            ("many.example".to_owned(), 4000, 2)
        ]
    );
    assert!(a.connected().is_empty());
}

// The name lookups in flight are bounded, and a lookup is in flight until
// the resolver is done with it, not until the dial stopped waiting. With
// the one place held by a lookup that does not return, the next name is
// given the time a lookup may take to get a place and gets none: the
// resolver is not asked, and the dial ends without a session. That is
// held against neither the name nor its peer, however often it happens:
// the next message dials again at once. When the lookup that was stuck
// returns, the dial that waits for its place has it, and the name
// resolves.
#[tokio::test(start_paused = true)]
async fn the_name_lookups_in_flight_are_bounded() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.max_name_lookups = 1);
    let mut b = world.start(2);
    world.registry.set(2, vec![named("b.example", 4000)]);
    world.names.know("b.example", &[addr(2)]);
    world.registry.set(3, vec![named("stuck.example", 4000)]);
    world.names.stick("stuck.example");
    let five_seconds = Duration::from_secs(5);

    let started = Instant::now();
    a.send(&identity(3), &link_message(1, 3)).await;
    until_time("the dial has failed", || a.stats().dials_failed == 1).await;
    assert!(about(started.elapsed(), five_seconds));

    // The dial gave up; the lookup has not returned.
    for round in 2..=4 {
        let started = Instant::now();
        a.send(&b.id, &link_message(1, 2)).await;
        until_time("the dial has failed", || a.stats().dials_failed == round).await;
        assert!(about(started.elapsed(), five_seconds), "round {round}");
        assert_eq!(world.names.asked_for(), ["stuck.example"]);
        assert!(world.net.connects().is_empty());
        assert!(b.nothing_delivered());
    }
    assert_eq!(a.stats().dropped_outbound_backoff, 0, "held against nobody");
    let waits = a.transport.shared.book().backoff.len();
    assert_eq!(waits, 2, "the name that was asked for, and its peer");

    let request = link_message(1, 2);
    a.send(&b.id, &request).await;
    settle().await;
    world.names.unstick();
    assert_eq!(b.next().await, (a.id.clone(), request));
    assert_eq!(world.names.asked_for(), ["stuck.example", "b.example"]);
    assert_eq!(a.stats().dropped_outbound_backoff, 0);
}

/// A peer registered with `names` names that all resolve, dialled by a
/// node whose one place for lookups is held by another peer's name and
/// whose dials have `budget`: less than the names would wait for a place
/// together, so each dial's time runs out while one of them waits.
///
/// No name was asked for, so none has failed and the peer has not: the
/// next message dials at once, every time, and nothing is written down
/// for the peer or its names. When the place is free the first of the
/// names resolves.
async fn a_dial_is_cut_off_while_a_name_waits_for_a_place(budget: Duration, names: u8) {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.max_name_lookups = 1;
        settings.limits.dial_budget = budget;
        settings.jitter_seed = Some(7);
    });
    let mut b = world.start(2);
    let registered: Vec<String> = (0..names).map(|n| format!("b{n}.example")).collect();
    for name in &registered {
        world.names.know(name, &[addr(2)]);
    }
    let endpoints = registered.iter().map(|name| named(name, 4000)).collect();
    world.registry.set(2, endpoints);
    world.registry.set(3, vec![named("stuck.example", 4000)]);
    world.names.stick("stuck.example");
    a.send(&identity(3), &link_message(1, 3)).await;
    until_time("the dial has failed", || a.stats().dials_failed == 1).await;

    for round in 2..=5 {
        let started = Instant::now();
        a.send(&b.id, &link_message(1, 2)).await;
        assert_eq!(a.stats().dropped_outbound_backoff, 0, "round {round}");
        until_time("the dial has failed", || a.stats().dials_failed == round).await;
        assert!(about(started.elapsed(), budget), "round {round}");
        assert_eq!(world.names.asked_for(), ["stuck.example"]);
        for name in &registered {
            let name = Unreached::Name(b.id.clone(), name.clone(), 4000);
            assert_eq!(a.transport.shared.left_alone(&name), None, "round {round}");
        }
        let peer = Unreached::Peer(b.id.clone());
        assert_eq!(a.transport.shared.left_alone(&peer), None, "round {round}");
        let waits = a.transport.shared.book().backoff.len();
        assert_eq!(waits, 2, "the name that was asked for, and its peer");
    }

    let request = link_message(1, 2);
    a.send(&b.id, &request).await;
    settle().await;
    world.names.unstick();
    assert_eq!(b.next().await, (a.id.clone(), request));
    assert_eq!(world.names.asked_for(), ["stuck.example", "b0.example"]);
    assert_eq!(a.stats().dropped_outbound_backoff, 0);
    assert!(b.nothing_delivered());
}

// With the limits as they are by default a dial has the time of three
// waits for a place: the fourth name is the one that waits when the time
// runs out. (On the clock of a test the third wait and the dial's time
// end at one moment, and the wait ends first.)
#[tokio::test(start_paused = true)]
async fn a_dial_cut_off_while_a_name_waits_for_a_place_has_failed_nothing() {
    a_dial_is_cut_off_while_a_name_waits_for_a_place(Duration::from_secs(15), 4).await;
}

// The same in the middle of a wait: the third name has waited two of its
// five seconds when the dial's time runs out.
#[tokio::test(start_paused = true)]
async fn a_dial_cut_off_in_the_middle_of_a_wait_for_a_place_has_failed_nothing() {
    a_dial_is_cut_off_while_a_name_waits_for_a_place(Duration::from_secs(12), 3).await;
}

// And with nothing passed over before: the one name of the peer is the
// first thing the dial comes to, and the dial's time is shorter than the
// wait for a place. The dial tried nothing and passed over nothing but
// the name it could not ask for, and that is no failure of the peer.
#[tokio::test(start_paused = true)]
async fn a_dial_cut_off_in_its_first_wait_for_a_place_has_failed_nothing() {
    a_dial_is_cut_off_while_a_name_waits_for_a_place(Duration::from_secs(3), 1).await;
}

// A name that has its place is asked for, and the dial waits for a place
// no longer. One that then resolves to nothing the node may dial leaves a
// dial that tried no address and passed nothing over: the peer was not
// reached, and waits as any peer that was not.
#[tokio::test(start_paused = true)]
async fn a_name_that_was_asked_for_does_not_wait_for_a_place_any_more() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.allow_private = false);
    let loopback: SocketAddr = "127.0.0.1:4000".parse().expect("an address");
    world.registry.set(2, vec![named("b.example", 4000)]);
    world.names.know("b.example", &[loopback]);

    a.send(&identity(2), &link_message(1, 2)).await;
    until_time("the dial has failed", || a.stats().dials_failed == 1).await;
    assert_eq!(world.names.asked_for(), ["b.example"]);
    assert!(world.net.connects().is_empty());
    let peer = Unreached::Peer(identity(2));
    assert!(a.transport.shared.left_alone(&peer).is_some());
    a.send(&identity(2), &link_message(1, 2)).await;
    settle().await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
}

// What a dial did try and did not reach has failed, whatever the dial was
// waiting for when its time ran out. Two addresses where nothing answers
// and then a name that waits for a place: the addresses wait, and the peer
// with them, since nothing of it was reached; the name, which was not
// asked for, does not.
#[tokio::test(start_paused = true)]
async fn a_name_that_waits_for_a_place_when_the_time_runs_out_is_not_among_what_failed() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.max_name_lookups = 1;
        settings.limits.dial_budget = Duration::from_secs(12);
        settings.jitter_seed = Some(7);
    });
    let _b = world.start(2);
    world.net.make_silent(addr(70));
    world.net.make_silent(addr(71));
    world.names.know("b.example", &[addr(2)]);
    world.registry.set(
        2,
        vec![
            endpoint(addr(70)),
            endpoint(addr(71)),
            named("b.example", 4000),
        ],
    );
    world.registry.set(3, vec![named("stuck.example", 4000)]);
    world.names.stick("stuck.example");
    a.send(&identity(3), &link_message(1, 3)).await;
    until_time("the dial has failed", || a.stats().dials_failed == 1).await;

    let started = Instant::now();
    a.send(&identity(2), &link_message(1, 2)).await;
    until_time("the dial has failed", || a.stats().dials_failed == 2).await;
    assert!(about(started.elapsed(), Duration::from_secs(12)));
    assert_eq!(world.net.connects(), [addr(70), addr(71)]);
    assert_eq!(world.names.asked_for(), ["stuck.example"]);

    let shared = &a.transport.shared;
    let name = Unreached::Name(identity(2), "b.example".to_owned(), 4000);
    assert_eq!(shared.left_alone(&name), None, "it was not asked for");
    for tried in [addr(70), addr(71)] {
        let tried = Unreached::Address(identity(2), tried);
        assert!(shared.left_alone(&tried).is_some(), "nothing answered");
    }
    let peer = Unreached::Peer(identity(2));
    assert!(shared.left_alone(&peer).is_some(), "nothing was reached");
    let waits = shared.book().backoff.len();
    assert_eq!(waits, 5, "the name that waited for a place is not one");
}

// The time a lookup is given is the resolver's own. A name that waited
// for a place has the whole of it from the moment it has the place: one
// that waited four seconds and is then not answered is given up five
// seconds after that, and not one second after. It was asked for and did
// not resolve, which is a failure of the name.
#[tokio::test(start_paused = true)]
async fn a_name_that_waited_for_a_place_has_the_time_of_a_lookup_from_then() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.max_name_lookups = 1);
    world.registry.set(2, vec![named("slow.example", 4000)]);
    world.names.silence("slow.example");
    world.registry.set(3, vec![named("stuck.example", 4000)]);
    world.names.stick("stuck.example");
    a.send(&identity(3), &link_message(1, 3)).await;
    until_time("the dial has failed", || a.stats().dials_failed == 1).await;

    let started = Instant::now();
    a.send(&identity(2), &link_message(1, 2)).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(world.names.asked_for(), ["stuck.example"]);
    world.names.unstick();
    until_time("the dial has failed", || a.stats().dials_failed == 2).await;
    assert!(about(started.elapsed(), Duration::from_secs(9)));
    assert_eq!(world.names.asked_for(), ["stuck.example", "slow.example"]);
    // It waits now, and so does its peer.
    a.send(&identity(2), &link_message(1, 2)).await;
    settle().await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
}

// A lookup that was only slow gives its place back when the dial stops
// waiting for it, in the resolver of the tests as in any resolver whose
// work ends with the wait: with one place, a name that never answers
// costs the next name nothing.
#[tokio::test(start_paused = true)]
async fn a_lookup_that_ended_holds_no_place() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.max_name_lookups = 1);
    let mut b = world.start(2);
    world.registry.set(
        2,
        vec![named("slow.example", 4000), named("b.example", 4000)],
    );
    world.names.silence("slow.example");
    world.names.know("b.example", &[addr(2)]);

    let started = Instant::now();
    let request = link_message(1, 2);
    a.send(&b.id, &request).await;
    assert_eq!(b.next().await, (a.id.clone(), request));
    assert!(about(started.elapsed(), Duration::from_secs(5)));
}

// A peer the registry gives no endpoint for is a peer that does not
// answer: the dial fails at once, the frame that waited is dropped, and
// nothing remains of the attempt. The next message after the peer's wait
// starts another dial.
#[tokio::test(start_paused = true)]
async fn a_peer_with_no_endpoint_is_a_peer_that_does_not_answer() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());

    for sent in 1..=2 {
        a.send(&identity(2), &link_message(1, 2)).await;
        assert_eq!(world.held_by(1), 1, "the frame that waits");
        until("the dial has failed", || a.stats().dials_failed == sent).await;
        assert_eq!(a.stats().dropped_outbound_dial_failed, sent);
        assert_eq!(world.held_by(1), 0, "nothing remains");
        // Not at once: it is a peer that was not reached.
        a.send(&identity(2), &link_message(1, 2)).await;
        assert_eq!(a.stats().dropped_outbound_backoff, sent);
        assert_eq!(a.stats().dials_failed, sent);
        wait_out(u32::try_from(sent).expect("small")).await;
    }
    assert!(a.connected().is_empty());
    assert!(world.net.connects().is_empty());

    // Not registered at all: the same.
    a.send(&identity(88), &link_message(1, 88)).await;
    until("the dial has failed", || a.stats().dials_failed == 3).await;

    // Once the peer is there, the next message reaches it.
    let mut b = world.start(2);
    let request = link_message(1, 2);
    a.send(&b.id, &request).await;
    assert_eq!(b.next().await, (a.id.clone(), request));
}

// A dial that ends by a panic, in something the transport was handed (the
// directory, here), is a dial that failed: the frames that waited are
// dropped and counted, nothing is left of it, and the next message for the
// peer after its wait starts a dial. It does not leave the peer one that
// is being dialled for ever.
#[tokio::test(start_paused = true)]
async fn a_dial_that_panics_is_a_dial_that_failed() {
    let world = World::new();
    let a = world.start(1);
    let mut b = world.start(2);

    world.registry.fail_next();
    a.send(&b.id, &link_message(1, 2)).await;
    until("the dial is over", || a.stats().dials_failed == 1).await;
    assert_eq!(a.stats().dropped_outbound_dial_failed, 1);
    assert_eq!(world.held_by(1), 0);
    assert!(world.net.connects().is_empty());

    wait_out(1).await;
    let request = link_message(1, 2);
    a.send(&b.id, &request).await;
    assert_eq!(b.next().await, (a.id.clone(), request));
}

// Each step of a dial has its deadline: a connection that does not open
// is given up after five seconds, a Reply that does not come after five
// more, a name that does not resolve after five more, and then the next
// endpoint is tried.
#[tokio::test(start_paused = true)]
async fn each_step_of_a_dial_has_a_deadline() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.dial_budget = Duration::from_secs(60);
    });
    let (never_opens, never_replies) = (addr(80), addr(81));
    world.net.make_silent(never_opens);
    let mute = world.net.listen(never_replies);
    world.names.silence("slow.example");
    let mut b = world.start(2);
    world.registry.set(
        2,
        vec![
            endpoint(never_opens),
            endpoint(never_replies),
            named("slow.example", 4000),
            endpoint(addr(2)),
        ],
    );

    let started = Instant::now();
    let request = link_message(1, 2);
    a.send(&b.id, &request).await;
    let (mut held, _) = within(mute.accept()).await.expect("dialled");
    assert!(
        about(started.elapsed(), Duration::from_secs(5)),
        "the first"
    );
    let _hello = read_hello(&mut held).await;
    assert_eq!(rest_of(&mut held).await, Vec::<u8>::new());
    assert!(
        about(started.elapsed(), Duration::from_secs(10)),
        "the second"
    );

    assert_eq!(b.next().await, (a.id.clone(), request));
    assert!(
        about(started.elapsed(), Duration::from_secs(15)),
        "the name"
    );
    assert_eq!(world.net.connects(), [never_opens, never_replies, addr(2)]);
    let stats = a.stats();
    assert_eq!(
        (stats.handshakes_failed_outbound, stats.dials_failed),
        (1, 0)
    );
}

// The dial as a whole has a budget: when it is spent the dial is given
// up where it stands, the endpoints it had not reached are not tried, and
// the frame that waited is dropped.
#[tokio::test(start_paused = true)]
async fn a_dial_is_given_up_when_its_budget_is_spent() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.dial_budget = Duration::from_secs(12);
    });
    let silent = [addr(80), addr(81), addr(82)];
    for addr in silent {
        world.net.make_silent(addr);
    }
    let mut b = world.start(2);
    let mut endpoints: Vec<Endpoint> = silent.into_iter().map(endpoint).collect();
    endpoints.push(endpoint(addr(2)));
    world.registry.set(2, endpoints);

    let started = Instant::now();
    a.send(&b.id, &link_message(1, 2)).await;
    until_time("the dial has failed", || a.stats().dials_failed == 1).await;
    assert!(about(started.elapsed(), Duration::from_secs(12)));
    assert_eq!(world.net.connects(), silent, "the third was under way");
    assert_eq!(a.stats().dropped_outbound_dial_failed, 1);
    assert!(a.connected().is_empty());
    assert!(b.nothing_delivered());
}

// What waits for a dial is bounded: a frame offered beyond the bound is
// dropped and counted, and the frames that waited are delivered. A frame
// that waited longer than a frame may is dropped when the session is
// there.
#[tokio::test(start_paused = true)]
async fn what_waits_for_a_dial_is_bounded_in_number_and_in_age() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.dial_queue.frames = 2;
        settings.limits.dial_queue_age = Duration::from_secs(2);
    });
    world.registry.set(9, vec![endpoint(addr(9))]);
    let listener = world.net.listen(addr(9));

    let sent: Vec<Message> = (0..4).map(|n| published(1, n, b"waits")).collect();
    a.send(&identity(9), &sent[0]).await;
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;

    // The first frame is three seconds old when the session is there;
    // the second one, and the third is one too many.
    tokio::time::sleep(Duration::from_secs(2)).await;
    a.send(&identity(9), &sent[1]).await;
    a.send(&identity(9), &sent[2]).await;
    assert_eq!(a.stats().dropped_outbound_queue_full, 1);
    tokio::time::sleep(Duration::from_secs(1)).await;

    let mut raw = answer(stream, hello, 9).await;
    assert_eq!(raw.next_message().await, sent[1]);
    a.send(&identity(9), &sent[3]).await;
    assert_eq!(raw.next_message().await, sent[3]);
    let stats = a.stats();
    assert_eq!(stats.dropped_outbound_expired, 1);
    assert_eq!(stats.dropped_outbound_queue_full, 1);
}

// --- A session's frames -------------------------------------------------

// A bad tag closes the connection without a word and is not held against
// the peer: no Close is written, no violation is counted, and the same
// identity is given a session again at once.
#[tokio::test(start_paused = true)]
async fn a_bad_tag_closes_without_a_word_and_is_not_held_against_the_peer() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    let before = published(2, 0, b"before");
    raw.send_message(&before).await;
    assert_eq!(a.next().await, (identity(2), before));

    let mut frame = raw.sealed(&payload_of(&published(2, 1, b"tampered")));
    let last = frame.len() - 1;
    frame[last] ^= 0x01;
    raw.write(&frame).await;
    assert_eq!(raw.rest().await, Vec::<u8>::new(), "closed, and no Close");
    until("the session is counted as closed", || {
        a.stats().sessions_closed == 1
    })
    .await;
    assert_eq!(a.seen(), [Seen::Ended(identity(2))], "and no frame");
    assert!(a.connected().is_empty());
    let stats = a.stats();
    assert_eq!((stats.tag_failures, stats.violations), (1, 0));

    let started = Instant::now();
    let mut again = world.session_as(2, 1).await;
    let after = published(2, 2, b"after");
    again.send_message(&after).await;
    assert_eq!(a.next().await, (identity(2), after));
    assert_eq!(started.elapsed(), Duration::ZERO, "no wait was imposed");
}

// A frame out of its place fails its tag like a tampered one: the same
// frame twice, or a frame of another session.
#[tokio::test(start_paused = true)]
async fn a_repeated_frame_fails_its_tag() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    let message = published(2, 0, b"once");
    let frame = raw.sealed(&payload_of(&message));
    raw.write(&frame).await;
    raw.write(&frame).await;
    assert_eq!(a.next().await, (identity(2), message));
    assert_eq!(raw.rest().await, Vec::<u8>::new());
    until("counted", || a.stats().tag_failures == 1).await;
    assert_eq!(a.seen(), [Seen::Ended(identity(2))], "not the frame again");
}

// A length of zero, or above the frame limit, closes the connection when
// its four bytes are read: before any payload exists, without a word, and
// without a violation.
#[tokio::test(start_paused = true)]
async fn a_length_outside_the_limits_closes_before_a_payload_is_read() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.max_frame_payload = 1_000);
    world.registry.set(2, Vec::new());

    for (closed, header) in [(1, 0u32), (2, 1_001), (3, u32::MAX)] {
        let mut raw = world.session_as(2, 1).await;
        raw.write(&header.to_be_bytes()).await;
        assert_eq!(raw.rest().await, Vec::<u8>::new(), "length {header}");
        until("closed", || a.stats().sessions_closed == closed).await;
    }
    let stats = a.stats();
    assert_eq!((stats.violations, stats.tag_failures), (0, 0));

    // A frame of exactly the limit is read.
    let mut raw = world.session_as(2, 1).await;
    let mut unknown_kind = vec![0x00, 0x82, 0x18, 0x63];
    unknown_kind.resize(1_000, 0x00);
    raw.send(&unknown_kind).await;
    until("read", || a.stats().unknown_kind_frames == 1).await;
    assert_eq!(a.connected(), [identity(2)]);
}

/// A link message, encoded, whose emitter is 32 bytes that are no key.
fn link_with_no_key_for_an_emitter() -> Vec<u8> {
    let not_a_key = (0..=255u8)
        .map(|byte| [byte; 32])
        .find(|bytes| PeerId::from_ed25519(bytes).is_err())
        .expect("some 32 bytes are no key");
    wire::encode(&WireMessage::Link(LinkControl {
        emitter: not_a_key,
        action: Action::Request,
        topic: [0x70; 32],
        epoch: 3,
        signature: [0x5a; 64],
    }))
}

// A malformed protocol body closes with Close(Violation), and so does
// everything else that is malformed under a tag that verifies: the peer
// wrote it. The frame is not delivered, the Close is the last thing the
// node writes, and the violation is counted.
#[tokio::test(start_paused = true)]
async fn a_malformed_protocol_body_closes_with_close_violation() {
    let world = World::new();
    // The peer comes back at once after each, and eleven times: neither
    // the time it is left alone after a violation nor how often an
    // identity may open a session is what this test is about.
    let mut a = world.start_with(1, |settings| {
        settings.limits.violation_cooloff = Duration::ZERO;
        settings.limits.session_rate_per_identity = no_limit();
    });
    world.registry.set(2, Vec::new());
    let truncated = payload_of(&published(2, 0, b"cut short"));
    let malformed: Vec<(&str, Vec<u8>)> = vec![
        ("bytes that are no CBOR", vec![0x00, 0xff, 0xff, 0xff]),
        ("no protocol message at all", vec![0x00]),
        (
            "a message cut short",
            truncated[..truncated.len() - 1].to_vec(),
        ),
        (
            "a message with a byte after it",
            [truncated.clone(), vec![0x00]].concat(),
        ),
        (
            "an emitter that is no key",
            protocol_payload(&link_with_no_key_for_an_emitter()),
        ),
        ("an unknown frame type", vec![0x04, 0x00]),
        ("another unknown frame type", vec![0xff]),
        ("a Ping of three bytes", vec![0x01, 1, 2, 3]),
        (
            "a Pong of nine bytes",
            vec![0x02, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ),
        ("a Close without a reason", vec![0x03]),
        ("a Close with an undefined reason", vec![0x03, 0x06]),
    ];
    for (n, (what, payload)) in malformed.iter().enumerate() {
        let closed = u64::try_from(n).expect("few") + 1;
        let mut raw = world.session_as(2, 1).await;
        raw.send(payload).await;
        assert_eq!(
            raw.next().await,
            Some(close_payload(CloseReason::Violation).to_vec()),
            "{what}"
        );
        assert_eq!(raw.next().await, None, "{what}: nothing after the Close");
        drop(raw);
        until("the session is closed", || {
            a.stats().sessions_closed == closed
        })
        .await;
        assert_eq!(a.stats().violations, closed, "{what}");
        assert_eq!(a.seen(), [Seen::Ended(identity(2))], "{what}: no frame");
        assert!(a.connected().is_empty(), "{what}");
    }
    assert_eq!(a.stats().tag_failures, 0);
}

// A protocol message of a kind this code does not know is skipped: it is
// no violation, and the frame after it is delivered. So it is after a
// Ping and a Pong; the Ping is answered, and nothing else is written.
#[tokio::test(start_paused = true)]
async fn an_unknown_kind_a_ping_and_a_pong_are_read_and_the_session_goes_on() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    // [99, h'00']: kind 99 with some body.
    raw.send(&protocol_payload(&[0x82, 0x18, 0x63, 0x41, 0x00]))
        .await;
    raw.send(&ping_payload(7)).await;
    raw.send(&pong_payload(7)).await;
    let after = published(2, 0, b"after them");
    raw.send_message(&after).await;
    assert_eq!(a.next().await, (identity(2), after));

    let stats = a.stats();
    assert_eq!((stats.unknown_kind_frames, stats.frames_in), (1, 1));
    assert_eq!((stats.violations, stats.sessions_closed), (0, 0));
    assert_eq!(a.connected(), [identity(2)]);
    // The Pong for the Ping was written back, and nothing else: no Close.
    assert_eq!(raw.next().await, Some(pong_payload(7).to_vec()));
    settle().await;
    let mut byte = [0; 1];
    let more = timeout(Duration::from_secs(1), raw.stream.read(&mut byte)).await;
    assert!(more.is_err(), "nothing more");
    assert_eq!((a.stats().pongs_sent, a.stats().frames_out), (1, 1));
}

// The peer's Close ends the session: the node holds none with it, writes
// nothing back, counts no violation, and is told that the session ended.
// So for a peer that says it shuts down, `Close(Shutdown)`, as for any
// other reason it gives.
#[tokio::test(start_paused = true)]
async fn the_peers_close_ends_the_session() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    for (n, reason) in [
        CloseReason::Shutdown,
        CloseReason::Busy,
        CloseReason::Violation,
    ]
    .into_iter()
    .enumerate()
    {
        let mut raw = world.session_as(2, 1).await;
        assert_eq!(a.connected(), [identity(2)]);
        assert_eq!(world.held_by(1), 1);
        raw.send(&close_payload(reason)).await;
        assert_eq!(raw.rest().await, Vec::<u8>::new());
        let closed = u64::try_from(n).expect("few") + 1;
        until("closed", || a.stats().sessions_closed == closed).await;
        assert!(a.connected().is_empty());
        assert_eq!(world.held_by(1), 0, "nothing is kept of a peer once met");
        assert_eq!(
            a.seen(),
            [Seen::Ended(identity(2))],
            "{reason:?}: told once"
        );
        assert_eq!(a.stats().disconnects_reported, closed);
    }
    assert_eq!(a.stats().violations, 0);
}

// A peer the node's state reports is closed with Close(Violation), and
// the report of a peer the node holds no session with does nothing.
#[tokio::test(start_paused = true)]
async fn a_peer_the_node_reports_is_closed_with_close_violation() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut reported = world.session_as(2, 1).await;
    let mut other = world.session_as(3, 1).await;

    a.sender().report_violation(&identity(4));
    a.sender().report_violation(&identity(2));
    assert_eq!(
        reported.next().await,
        Some(close_payload(CloseReason::Violation).to_vec())
    );
    assert_eq!(reported.next().await, None);
    drop(reported);
    until("closed", || a.stats().sessions_closed == 1).await;
    assert_eq!(a.connected(), [identity(3)]);
    assert_eq!(a.stats().violations, 1);

    // The other peer's session is as it was.
    let still = published(1, 0, b"still there");
    a.send(&identity(3), &still).await;
    assert_eq!(other.next_message().await, still);
}

// A session the node closes is given two seconds to hear the peer close
// in turn. A peer that keeps its end open and says nothing is left when
// they have passed. For the node the session is over from the moment it
// decided: the next message for the peer starts a dial.
#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_close_in_turn_is_left_after_two_seconds() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    let started = Instant::now();
    a.sender().report_violation(&identity(2));
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Violation).to_vec())
    );
    assert!(a.connected().is_empty(), "over, for the node");
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(a.stats().sessions_closed, 0, "the connection is still held");

    // The test's end stays open. What it writes meanwhile is discarded.
    raw.send_message(&published(2, 0, b"after the Close")).await;
    until_time("the connection is dropped", || {
        a.stats().sessions_closed == 1
    })
    .await;
    assert!(about(started.elapsed(), Duration::from_secs(2)));
    assert_eq!(raw.next().await, None);
    assert_eq!(a.seen(), [Seen::Ended(identity(2))], "and no frame");
    assert_eq!(a.stats().frames_in, 0);
}

// The node holds one session with a peer. A second one that the peer
// opens as it opened the first takes the first one's place: the peer
// would not open another had it not given the first up. The first is
// closed as a duplicate, the node is told that a session with the peer
// ended, once and ahead of every frame of the second, and what the node
// sends goes over the second.
#[tokio::test(start_paused = true)]
async fn a_reconnect_in_the_same_direction_replaces_the_old_session() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut first = world.session_as(2, 1).await;
    let over_the_first = published(2, 0, b"over the first");
    first.send_message(&over_the_first).await;
    assert_eq!(a.next().await, (identity(2), over_the_first));

    let mut second = world.session_as(2, 1).await;
    assert_eq!(world.dialled_by(1, 2), Some(false));
    assert_eq!(
        first.next().await,
        Some(close_payload(CloseReason::Duplicate).to_vec())
    );
    assert_eq!(first.next().await, None);
    drop(first);
    until("the first is closed", || a.stats().sessions_closed == 1).await;
    assert_eq!(a.connected(), [identity(2)]);
    assert_eq!(a.stats().violations, 0);

    let out = published(1, 0, b"over the second");
    a.send(&identity(2), &out).await;
    assert_eq!(second.next_message().await, out);
    let back = published(2, 1, b"and back");
    second.send_message(&back).await;
    until("delivered", || a.stats().frames_in == 2).await;
    assert_eq!(
        a.seen(),
        [Seen::Ended(identity(2)), Seen::Frame(identity(2), back)],
        "the word once, and before the second session's frame"
    );
    let stats = a.stats();
    assert_eq!(stats.sessions_established, 2);
    assert_eq!(
        (stats.sessions_replaced, stats.sessions_refused),
        (1, 0),
        "the new one stayed"
    );
    assert_eq!(stats.disconnects_reported, 1);
    assert!(
        world.net.connects().iter().all(|to| *to == addr(1)),
        "no dial"
    );
}

// A reader delivers no more frames than the node's window has places:
// with every place taken it reads nothing more, and one place given back
// lets one more frame through.
#[tokio::test(start_paused = true)]
async fn a_reader_waits_for_a_place_in_the_window() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| settings.limits.inbound_window = 2);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    let sent: Vec<Message> = (0..5).map(|n| published(2, n, b"one of five")).collect();
    for message in &sent {
        raw.send_message(message).await;
    }
    assert_eq!(a.next_unapplied().await.1, sent[0]);
    assert_eq!(a.next_unapplied().await.1, sent[1]);
    settle().await;
    assert!(a.nothing_delivered(), "both places are taken");
    assert_eq!(a.window().outstanding(), 2);

    a.window().release_one();
    assert_eq!(a.next_unapplied().await.1, sent[2]);
    settle().await;
    assert!(a.nothing_delivered());
    assert_eq!(a.stats().frames_in, 3);

    // The session ends while its reader waits for a place: the frame it
    // held is given up, the node is told that the session ended, and the
    // places that come free later are not taken.
    drop(raw);
    a.sender().report_violation(&identity(2));
    until("the session is closed", || a.stats().sessions_closed == 1).await;
    assert_eq!(a.next_ended().await, identity(2));
    a.window().release_one();
    a.window().release_one();
    settle().await;
    assert!(a.nothing_delivered(), "no frame of a session that is over");
    assert_eq!(a.window().outstanding(), 0);
    assert_eq!(a.stats().frames_in, 3);
}

// A frame that the peer does not read is given thirty seconds, and then
// the session is over. Meanwhile what the node may hold for the peer is
// bounded: frames beyond the session's queue are dropped and counted.
#[tokio::test(start_paused = true)]
async fn a_peer_that_reads_nothing_loses_its_session_at_the_write_deadline() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.data_queue.frames = 4);
    world.registry.set(2, Vec::new());
    let raw = world.session_as(2, 1).await;

    // Each frame is larger than half of what a pipe holds: the first is
    // written, the second does not fit, and four more fill the queue.
    let large = published(1, 0, &vec![0x55; 40_000]);
    let started = Instant::now();
    for _ in 0..9 {
        a.send(&identity(2), &large).await;
        settle().await;
    }
    assert_eq!(a.stats().dropped_outbound_queue_full, 3);
    assert_eq!(a.stats().frames_out, 1);
    assert_eq!(a.connected(), [identity(2)]);

    until_time("the session is closed", || a.stats().sessions_closed == 1).await;
    assert!(about(started.elapsed(), Duration::from_secs(30)));
    assert!(a.connected().is_empty());
    assert_eq!(a.stats().violations, 0);
    // The four that waited behind the frame that was not taken are lost
    // with the session, and counted.
    assert_eq!(a.stats().dropped_outbound_session_ended, 4);
    drop(raw);
}

// A peer that sends without pause is written to all the same: the
// session's writer does not wait for its reader to run out of frames to
// read. The reader is stopped by the runtime after so many frames and
// starts again at once; the writer has to get its turn in between.
#[tokio::test(start_paused = true)]
async fn a_peer_that_floods_is_still_written_to() {
    let world = World::new();
    let a = world.start_with(1, floodable);
    world.registry.set(2, Vec::new());
    let mut listening = world.session_as(2, 1).await.flood();
    until("the flood is being read", || {
        a.stats().unknown_kind_frames > 1_000
    })
    .await;

    let out = published(1, 0, b"to a peer that floods");
    a.send(&identity(2), &out).await;
    until("the frame is written", || a.stats().frames_out == 1).await;
    assert_eq!(listening.next_message().await, out);
    let (read, closed) = (a.stats().unknown_kind_frames, a.stats().sessions_closed);
    assert!(read > 1_000 && closed == 0, "and the flood is still read");
}

// The write deadline holds against a peer that floods and reads nothing:
// its session is over when the frame it does not take has waited as long
// as a frame may, however much the peer gives the reader to do meanwhile.
#[tokio::test(start_paused = true)]
async fn a_peer_that_floods_and_reads_nothing_loses_its_session_at_the_write_deadline() {
    let deadline = Duration::from_secs(2);
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.write_timeout = deadline;
        floodable(settings);
    });
    world.registry.set(2, Vec::new());
    let raw = world.session_as(2, 1).await;

    // Two frames, each more than half of what a pipe holds: the first is
    // written and the node is left inside the second.
    let large = published(1, 0, &vec![0x55; 40_000]);
    a.send(&identity(2), &large).await;
    a.send(&identity(2), &large).await;
    until("the first is written", || a.stats().frames_out == 1).await;
    let started = Instant::now();
    let _never_read = raw.flood();
    until_stepped("the session is closed", deadline * 2, || {
        a.stats().sessions_closed == 1
    })
    .await;
    assert!(
        about(started.elapsed(), deadline),
        "{:?}",
        started.elapsed()
    );
    assert!(a.connected().is_empty());
    assert_eq!(a.stats().frames_out, 1);
    assert!(a.stats().unknown_kind_frames > 1_000, "the flood was read");
}

// The bytes of a session's queue are bounded beside its frames.
#[tokio::test(start_paused = true)]
async fn a_sessions_queue_is_bounded_in_bytes() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.max_frame_payload = 50_000;
        settings.limits.data_queue.bytes = 100_000;
    });
    world.registry.set(2, Vec::new());
    let _raw = world.session_as(2, 1).await;

    let large = published(1, 0, &vec![0x55; 40_000]);
    for _ in 0..6 {
        a.send(&identity(2), &large).await;
        settle().await;
    }
    // One written, one being written, two waiting within 100,000 bytes.
    assert_eq!(a.stats().dropped_outbound_queue_full, 2);
}

// A message larger than the frame limit of this transport is refused
// where it is sent, and the session is not ended over it: by one byte,
// while a message whose frame is exactly the limit is sent and arrives.
#[tokio::test(start_paused = true)]
async fn a_message_above_the_frame_limit_is_refused_where_it_is_sent() {
    let at_the_limit = published(1, 0, &[0x33; 500]);
    let one_byte_more = published(1, 1, &[0x33; 501]);
    let limit = payload_of(&at_the_limit).len();
    assert_eq!(payload_of(&one_byte_more).len(), limit + 1);

    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.max_frame_payload = limit);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    for too_large in [one_byte_more, published(1, 2, &[0; 2_000])] {
        let refused = a.handle.send(&identity(2), too_large).await;
        assert!(matches!(refused, Err(NetworkError::NotEncodable(_))));
    }
    a.send(&identity(2), &at_the_limit).await;
    assert_eq!(raw.next_message().await, at_the_limit);
    assert_eq!(a.stats().sessions_closed, 0);
    assert_eq!(a.stats().frames_out, 1);
}

// When the network and every handle of it are dropped, its tasks end: the
// sessions are closed, and the listener accepts nothing more. While a
// handle is held they go on.
#[tokio::test(start_paused = true)]
async fn dropping_the_network_and_its_handles_ends_its_tasks() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    let Node {
        transport,
        handle,
        inbox,
        ..
    } = a;
    drop(transport);
    let kept = published(1, 0, b"the handle keeps the tasks");
    handle.send(&identity(2), kept.clone()).await.expect("sent");
    assert_eq!(raw.next_message().await, kept);

    drop(handle);
    assert_eq!(raw.rest().await, Vec::<u8>::new(), "the session is closed");
    // The listener went with them.
    let from = SocketAddr::from((STRANGER, 50_000));
    assert!(world.net.connect(from, addr(1)).await.is_err());
    drop(inbox);
}

// A node that is gone takes no frames: the session that would deliver one
// ends, and the place it took for the frame is given back.
#[tokio::test(start_paused = true)]
async fn a_frame_for_a_node_that_is_gone_ends_the_session() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let Node {
        transport,
        handle,
        inbox,
        ..
    } = a;
    drop(inbox);

    raw.send_message(&published(2, 0, b"for nobody")).await;
    assert_eq!(raw.rest().await, Vec::<u8>::new());
    until("closed", || transport.stats().sessions_closed == 1).await;
    let window = handle.inbound_window().expect("a window");
    assert_eq!(window.outstanding(), 0);
    assert_eq!(transport.stats().frames_in, 0);
}

// --- Two sessions with one peer -----------------------------------------

/// The numbers of two nodes: one whose key is below node 1's, byte by
/// byte, and one whose key is above it.
fn below_and_above() -> (u8, u8) {
    let below = (2..=u8::MAX).find(|n| key(*n) < key(1));
    let above = (2..=u8::MAX).find(|n| key(*n) > key(1));
    (below.expect("some key is"), above.expect("some key is"))
}

/// The two sessions node 1 and a node the test drives opened to each
/// other.
struct Crossed {
    /// The one node 1 opened.
    dialled: Raw,
    /// The one the other node opened.
    accepted: Raw,
}

/// Has node 1 and node `p`, which the test drives, each open a session to
/// the other. `own_first` says which of the two node 1 holds first: the
/// one it dialled, or the one `p` opened while that dial was under way.
///
/// The dial is started by a link message of node 1, which is read off the
/// session that carried it: the first one held.
async fn cross(world: &World, a: &Node, p: u8, own_first: bool) -> Crossed {
    world.registry.set(p, vec![endpoint(addr(p))]);
    let listener = world.net.listen(addr(p));
    let starts_the_dial = link_message(1, p);
    a.send(&identity(p), &starts_the_dial).await;
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;
    if own_first {
        let mut dialled = answer(stream, hello, p).await;
        assert_eq!(dialled.next_message().await, starts_the_dial);
        let accepted = world.session_as(p, 1).await;
        Crossed { dialled, accepted }
    } else {
        let mut accepted = world.session_as(p, 1).await;
        assert_eq!(accepted.next_message().await, starts_the_dial);
        let dialled = answer(stream, hello, p).await;
        until("both are authenticated", || {
            a.stats().sessions_established == 2
        })
        .await;
        Crossed { dialled, accepted }
    }
}

// Of two sessions two nodes opened to each other, the one the smaller key
// opened stays, at whichever end and whichever of the two that end held
// first. Here at one end, with the other driven by hand, for a peer whose
// key is below the node's and one whose key is above it, and for both
// orders.
//
// The session that goes is told `Close(Duplicate)` and nothing written on
// it afterwards reaches the node. The node is told that a session ended
// when the one that goes is one it held, and is told nothing when the one
// that goes was never its session.
#[tokio::test(start_paused = true)]
async fn of_two_sessions_opened_from_opposite_sides_the_one_the_smaller_key_opened_stays() {
    let (below, above) = below_and_above();
    for p in [below, above] {
        for own_first in [true, false] {
            let own_stays = p == above;
            let case = format!("the node's own stays: {own_stays}, and came first: {own_first}");
            let world = World::new();
            let mut a = world.start(1);
            let Crossed { dialled, accepted } = cross(&world, &a, p, own_first).await;
            let (mut kept, mut goes) = if own_stays {
                (dialled, accepted)
            } else {
                (accepted, dialled)
            };
            // Whether the session that goes is the one the node held.
            let held_goes = own_first != own_stays;

            assert_eq!(world.dialled_by(1, p), Some(own_stays), "{case}");
            assert_eq!(a.connected(), [identity(p)], "{case}");
            goes.send_message(&published(p, 0, b"on the session that goes"))
                .await;
            assert_eq!(
                goes.next().await,
                Some(close_payload(CloseReason::Duplicate).to_vec()),
                "{case}"
            );
            assert_eq!(goes.next().await, None, "{case}");
            drop(goes);
            until("the one that goes is closed", || {
                a.stats().sessions_closed == 1
            })
            .await;

            let back = published(p, 1, b"on the session that stays");
            kept.send_message(&back).await;
            let out = published(1, 0, b"from the node");
            a.send(&identity(p), &out).await;
            assert_eq!(kept.next_message().await, out, "{case}");
            until("delivered", || a.stats().frames_in == 1).await;
            let mut expected = Vec::new();
            if held_goes {
                expected.push(Seen::Ended(identity(p)));
            }
            expected.push(Seen::Frame(identity(p), back));
            assert_eq!(a.seen(), expected, "{case}");

            let stats = a.stats();
            let (replaced, refused) = if held_goes { (1, 0) } else { (0, 1) };
            assert_eq!(
                (stats.sessions_replaced, stats.sessions_refused),
                (replaced, refused),
                "{case}"
            );
            assert_eq!(stats.disconnects_reported, replaced, "{case}");
            assert_eq!(stats.dropped_outbound_session_ended, 0, "{case}");
            assert_eq!(stats.violations, 0, "{case}");
            assert_eq!(world.dialled_by(1, p), Some(own_stays), "{case}");
        }
    }
}

// A simultaneous open: two nodes each send the other messages while
// neither holds a session, and each dials. It ends with exactly one
// session, the same one at both ends: the one the smaller key opened. A
// message sent once it is over goes over that session.
//
// What becomes of the messages that waited for the two dials is held
// here exactly, for the order of this test on its paused clock, in which
// each node's own dial completes at its own end before the other's does
// there. Those of the smaller key's node arrive, each once and in order,
// behind the word that a session ended. Those of the larger key's node
// are lost, all of them: it wrote them on the session it had dialled as
// soon as it held it, and the other node, which held its own by then,
// refused that session and read nothing from it. No queue dropped them
// and no count of dropped frames moves; the node that wrote them is the
// one that is told a session ended.
#[tokio::test(start_paused = true)]
async fn a_simultaneous_open_ends_with_the_one_session_the_smaller_key_opened() {
    let world = World::new();
    let mut a = world.start(1);
    let mut b = world.start(2);
    let a_is_smaller = key(1) < key(2);

    let from_a: Vec<Message> = (0..3).map(|n| published(1, n, b"a's")).collect();
    let from_b: Vec<Message> = (0..3).map(|n| published(2, n, b"b's")).collect();
    for (ours, theirs) in from_a.iter().zip(&from_b) {
        a.send(&b.id, ours).await;
        b.send(&a.id, theirs).await;
    }
    until("each has had two sessions and closed one", || {
        let (a, b) = (a.stats(), b.stats());
        (a.sessions_established, a.sessions_closed) == (2, 1)
            && (b.sessions_established, b.sessions_closed) == (2, 1)
    })
    .await;

    assert_eq!(a.connected(), [b.id.clone()]);
    assert_eq!(b.connected(), [a.id.clone()]);
    assert_eq!((world.held_by(1), world.held_by(2)), (1, 1));
    assert_eq!(world.dialled_by(1, 2), Some(a_is_smaller));
    assert_eq!(world.dialled_by(2, 1), Some(!a_is_smaller));
    let mut dials = world.net.connects();
    dials.sort();
    assert_eq!(dials, [addr(1), addr(2)], "one dial each");

    for node in [&a, &b] {
        let stats = node.stats();
        assert_eq!(
            (
                stats.dropped_outbound_session_ended,
                stats.dropped_outbound_queue_full,
                stats.dropped_outbound_dial_failed,
                stats.dropped_outbound_expired,
            ),
            (0, 0, 0, 0),
            "no queue dropped a frame, and no count shows the three lost"
        );
        assert_eq!(stats.frames_out, 3, "each wrote what waited for its dial");
    }

    let (smaller, larger, from_smaller) = if a_is_smaller {
        (&mut a, &mut b, &from_a)
    } else {
        (&mut b, &mut a, &from_b)
    };
    // The smaller key's node kept the session it dialled and refused the
    // other unread: it is told nothing, and has nothing of what its peer
    // wrote there.
    let stats = smaller.stats();
    assert_eq!((stats.sessions_replaced, stats.sessions_refused), (0, 1));
    assert_eq!((stats.disconnects_reported, stats.frames_in), (0, 0));
    assert_eq!(smaller.seen(), [], "the three sent to it are lost");
    // The larger key's node gave up the session it dialled for the one
    // its peer opened: it is told so, and then has what its peer sent.
    let stats = larger.stats();
    assert_eq!((stats.sessions_replaced, stats.sessions_refused), (1, 0));
    assert_eq!((stats.disconnects_reported, stats.frames_in), (1, 3));
    let peer = smaller.id.clone();
    let mut expected = vec![Seen::Ended(peer.clone())];
    for message in from_smaller {
        expected.push(Seen::Frame(peer.clone(), message.clone()));
    }
    assert_eq!(larger.seen(), expected);

    let (ours, theirs) = (published(1, 9, b"after"), published(2, 9, b"after"));
    a.send(&b.id, &ours).await;
    b.send(&a.id, &theirs).await;
    assert_eq!(b.next().await, (a.id.clone(), ours));
    assert_eq!(a.next().await, (b.id.clone(), theirs));
    assert_eq!(a.stats().sessions_established, 2, "over the session held");
    assert_eq!(b.stats().sessions_established, 2);
}

/// A connection to node 1 on which a Hello that names node `victim` as
/// its sender was written and the node's Reply read: as far as anyone gets
/// without the victim's key.
async fn forged_hello(world: &World, victim: u8) -> DuplexStream {
    let mut forged = world.open_to(1).await;
    let (_no_key_to_finish_with, hello) = hello(victim, 1);
    forged.write_all(&hello).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(forged.read_exact(&mut reply))
        .await
        .expect("the node replies to a registered identity");
    forged
}

// A Hello that names a peer proves nothing, and nothing the node holds for
// that peer changes by it. One that names a peer the node is dialling, or
// is about to dial, and is left unfinished, neither cancels the dial nor
// delays it nor takes the frames that wait for it.
//
// The peer named is one whose key is below the node's: had the node
// decided between the two connections by the keys when the Hello arrived,
// the forged one would have been the one to keep.
#[tokio::test(start_paused = true)]
async fn a_forged_hello_left_unfinished_neither_cancels_nor_delays_the_dial_to_the_peer_it_names() {
    let (victim, _) = below_and_above();
    for forged_first in [true, false] {
        let world = World::new();
        let mut a = world.start(1);
        world.registry.set(victim, vec![endpoint(addr(victim))]);
        let listener = world.net.listen(addr(victim));
        let waiting = [
            link_message(1, victim),
            published(1, 0, b"waits for the dial"),
        ];
        let started = Instant::now();

        let mut forged = None;
        if forged_first {
            forged = Some(forged_hello(&world, victim).await);
        }
        for message in &waiting {
            a.send(&identity(victim), message).await;
        }
        let (mut stream, _) = within(listener.accept()).await.expect("dialled");
        let hello = read_hello(&mut stream).await;
        if !forged_first {
            forged = Some(forged_hello(&world, victim).await);
        }
        settle().await;
        assert!(a.connected().is_empty(), "a Hello is no session");

        let mut raw = answer(stream, hello, victim).await;
        for message in &waiting {
            assert_eq!(&raw.next_message().await, message);
        }
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "the dial was not delayed"
        );
        assert_eq!(world.dialled_by(1, victim), Some(true));
        let dials = world.net.connects();
        let to_the_victim = dials.iter().filter(|to| **to == addr(victim));
        assert_eq!(
            to_the_victim.count(),
            1,
            "one dial, and it was not started again"
        );

        // The forged connection is closed at the deadline of a handshake,
        // having had the Reply and nothing else, and the session is as it
        // was.
        let mut forged = forged.expect("made before or after");
        assert_eq!(rest_of(&mut forged).await, Vec::<u8>::new());
        let stats = a.stats();
        assert_eq!(stats.handshakes_failed_inbound, 1);
        assert_eq!((stats.sessions_established, stats.sessions_closed), (1, 0));
        assert_eq!(a.connected(), [identity(victim)]);
        assert!(a.nothing_delivered(), "and the node was told nothing");
        let still = published(1, 1, b"still over the session it dialled");
        a.send(&identity(victim), &still).await;
        assert_eq!(raw.next_message().await, still);
    }
}

// The frames that still waited to be written on a session when another
// took its place are written on that one: none is dropped, they keep
// their order, and they go ahead of what is sent later. The frame the
// node was writing is finished on the old session, before its Close.
#[tokio::test(start_paused = true)]
async fn the_frames_that_waited_on_a_replaced_session_are_written_on_the_one_that_stays() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut first = world.session_as(2, 1).await;

    // Each of these is larger than half of what a pipe holds, and the test
    // reads nothing: the first is written, the node is left inside the
    // second, and two wait.
    let data: Vec<Message> = (0..4)
        .map(|n| published(1, n, &vec![0x55; 40_000]))
        .collect();
    for message in &data {
        a.send(&identity(2), message).await;
        settle().await;
    }
    let (asked, link) = (catch_up(7), link_message(1, 2));
    a.send(&identity(2), &asked).await;
    a.send(&identity(2), &link).await;
    assert_eq!(a.stats().frames_out, 1);

    let mut second = world.session_as(2, 1).await;
    let later = published(1, 9, b"sent after");
    a.send(&identity(2), &later).await;

    assert_eq!(first.next_message().await, data[0]);
    assert_eq!(first.next_message().await, data[1]);
    assert_eq!(
        first.next().await,
        Some(close_payload(CloseReason::Duplicate).to_vec())
    );
    assert_eq!(first.next().await, None);
    drop(first);

    // The link message first, then the data in the order it was sent, and
    // the request of the recovery exchange when no data waits.
    for expected in [&link, &data[2], &data[3], &later, &asked] {
        assert_eq!(&second.next_message().await, expected);
    }
    until("the first is closed", || a.stats().sessions_closed == 1).await;
    let stats = a.stats();
    assert_eq!(stats.dropped_outbound_session_ended, 0);
    assert_eq!(stats.dropped_outbound_queue_full, 0);
    assert_eq!(stats.sessions_replaced, 1);
    assert_eq!(a.seen(), [Seen::Ended(identity(2))]);
}

// The node is told that a session it held ended once for each, whatever
// ended it, and after the last frame the session delivered. Asking for
// the session of a peer the node holds none with to be closed says
// nothing.
#[tokio::test(start_paused = true)]
async fn the_node_is_told_once_of_each_session_it_held_and_after_its_last_frame() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());

    // The connection is lost.
    let mut raw = world.session_as(2, 1).await;
    let last = published(2, 0, b"the last frame");
    raw.send_message(&last).await;
    drop(raw);
    until("closed", || a.stats().sessions_closed == 1).await;
    assert_eq!(
        a.seen(),
        [Seen::Frame(identity(2), last), Seen::Ended(identity(2)),]
    );

    // The node closes it, and is asked to twice.
    let raw = world.session_as(2, 1).await;
    a.sender().report_violation(&identity(2));
    a.sender().report_violation(&identity(2));
    drop(raw);
    until("closed", || a.stats().sessions_closed == 2).await;
    assert_eq!(a.seen(), [Seen::Ended(identity(2))]);

    a.sender().report_violation(&identity(2));
    settle().await;
    assert!(a.nothing_delivered());
    assert_eq!(a.stats().disconnects_reported, 2);
}

// A reader holds a frame and waits for a place in the node's window when
// another session takes its session's place. The node's mailbox then has
// what the session delivered, the word that it ended, and the frames of
// the session that follows: the frame the reader held is given up, and
// the place that comes free goes to the session the node holds.
#[tokio::test(start_paused = true)]
async fn a_frame_whose_reader_waited_for_a_place_when_its_session_ended_is_not_delivered() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| settings.limits.inbound_window = 1);
    world.registry.set(2, Vec::new());
    let mut first = world.session_as(2, 1).await;
    let sent = [
        published(2, 0, b"delivered"),
        published(2, 1, b"held by the reader"),
    ];
    for message in &sent {
        first.send_message(message).await;
    }
    assert_eq!(a.next_unapplied().await.1, sent[0]);
    settle().await;
    assert!(a.nothing_delivered(), "the one place is taken");

    let mut second = world.session_as(2, 1).await;
    let over_the_second = published(2, 2, b"over the second");
    second.send_message(&over_the_second).await;
    settle().await;
    a.window().release_one();
    until("delivered", || a.stats().frames_in == 2).await;
    settle().await;
    assert_eq!(
        a.seen(),
        [
            Seen::Ended(identity(2)),
            Seen::Frame(identity(2), over_the_second),
        ]
    );
    assert_eq!(a.window().outstanding(), 0);
    assert_eq!(a.stats().frames_in, 2);
}

// --- A session's queues -------------------------------------------------

// A link message is written before the published messages that wait, and
// a published message before a message of the recovery exchange. When
// one more published message does not fit in its queue, the oldest that
// wait are dropped for it; no link message is.
#[tokio::test(start_paused = true)]
async fn link_messages_overtake_the_data_that_waits_and_a_full_data_queue_drops_its_oldest() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.data_queue.frames = 2);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    // Each larger than half of what a pipe holds, and the test reads
    // nothing yet: the first is written, the node is left inside the
    // second, and the next two fill the queue.
    let data: Vec<Message> = (0..6)
        .map(|n| published(1, n, &vec![0x55; 40_000]))
        .collect();
    for message in &data[..4] {
        a.send(&identity(2), message).await;
        settle().await;
    }
    let asked = catch_up(1);
    let links = [link_message(1, 2), terminated(1, 2)];
    a.send(&identity(2), &asked).await;
    for link in &links {
        a.send(&identity(2), link).await;
    }
    assert_eq!(a.stats().dropped_outbound_queue_full, 0);
    for message in &data[4..] {
        a.send(&identity(2), message).await;
    }
    assert_eq!(a.stats().dropped_outbound_queue_full, 2);

    let written = [
        &data[0], &data[1], &links[0], &links[1], &data[4], &data[5], &asked,
    ];
    for expected in written {
        assert_eq!(&raw.next_message().await, expected);
    }
    assert_eq!(a.connected(), [identity(2)]);
    assert_eq!(a.stats().dropped_outbound_session_ended, 0);
}

// No link message is dropped to make room for another. A peer that lets
// as many of them wait as their queue holds is not reading: the session
// is closed, the peer is told `Close(Timeout)`, and the node is told that
// the session ended. It is not held against the peer as a violation.
#[tokio::test(start_paused = true)]
async fn a_peer_that_lets_the_link_messages_pile_up_is_closed_as_not_reading() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| settings.limits.control_queue.frames = 2);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    let data: Vec<Message> = (0..2)
        .map(|n| published(1, n, &vec![0x55; 40_000]))
        .collect();
    for message in &data {
        a.send(&identity(2), message).await;
        settle().await;
    }
    let link = link_message(1, 2);
    a.send(&identity(2), &link).await;
    a.send(&identity(2), &link).await;
    settle().await;
    assert_eq!(a.connected(), [identity(2)], "the queue holds two");
    assert!(a.nothing_delivered());

    a.send(&identity(2), &link).await;
    assert_eq!(a.next_ended().await, identity(2));
    assert!(a.connected().is_empty());
    assert_eq!(raw.next_message().await, data[0]);
    assert_eq!(raw.next_message().await, data[1]);
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Timeout).to_vec())
    );
    assert_eq!(raw.next().await, None);
    let stats = a.stats();
    assert_eq!(stats.dropped_outbound_queue_full, 1, "the one too many");
    assert_eq!(
        stats.dropped_outbound_session_ended, 2,
        "the two that waited"
    );
    assert_eq!(stats.violations, 0);
}

// The requests and the answers of the recovery exchange wait in a queue
// with a bound of its own, which is not the bound of the published
// messages: one that finds it full is dropped and counted, what waited
// there stays, and a published message still finds room in its queue.
#[tokio::test(start_paused = true)]
async fn a_full_recovery_queue_drops_the_request_offered_and_keeps_what_waited() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.recovery_queue.frames = 1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;

    // Each larger than half of what a pipe holds, and the test reads
    // nothing yet: the first is written and the node is left inside the
    // second, so that what is sent now waits.
    let data: Vec<Message> = (0..2)
        .map(|n| published(1, n, &vec![0x55; 40_000]))
        .collect();
    for message in &data {
        a.send(&identity(2), message).await;
        settle().await;
    }
    let (first, second) = (catch_up(1), catch_up(2));
    a.send(&identity(2), &first).await;
    assert_eq!(a.stats().dropped_outbound_queue_full, 0);
    a.send(&identity(2), &second).await;
    assert_eq!(a.stats().dropped_outbound_queue_full, 1, "the second");
    let more = published(1, 2, b"the data queue has room");
    a.send(&identity(2), &more).await;
    assert_eq!(a.stats().dropped_outbound_queue_full, 1);

    for expected in [&data[0], &data[1], &more, &first] {
        assert_eq!(&raw.next_message().await, expected);
    }
    // The queue is empty again and takes the next request.
    let third = catch_up(3);
    a.send(&identity(2), &third).await;
    assert_eq!(raw.next_message().await, third);
    assert_eq!(a.connected(), [identity(2)]);
    let stats = a.stats();
    assert_eq!(stats.dropped_outbound_queue_full, 1);
    assert_eq!(stats.dropped_outbound_session_ended, 0);
}

// A frame that waits for a dial waits for the queue of its class. When
// the session is there, a link message is written ahead of the published
// messages and the request of the recovery exchange that were sent
// before it, and the published messages ahead of the request: whether
// the session is the one the dial gave or one the peer opened meanwhile.
#[tokio::test(start_paused = true)]
async fn what_waited_for_a_dial_is_written_in_the_order_of_the_queues() {
    for peer_opens in [false, true] {
        let world = World::new();
        let a = world.start(1);
        world.registry.set(9, vec![endpoint(addr(9))]);
        let listener = world.net.listen(addr(9));

        let asked = catch_up(1);
        let data = [published(1, 0, b"first"), published(1, 1, b"second")];
        let link = link_message(1, 9);
        for message in [&asked, &data[0], &data[1], &link] {
            a.send(&identity(9), message).await;
        }
        let (mut stream, _) = within(listener.accept()).await.expect("dialled");
        let hello = read_hello(&mut stream).await;
        let mut raw = if peer_opens {
            world.session_as(9, 1).await
        } else {
            answer(stream, hello, 9).await
        };
        for expected in [&link, &data[0], &data[1], &asked] {
            assert_eq!(
                &raw.next_message().await,
                expected,
                "the peer opened the session: {peer_opens}"
            );
        }
        let stats = a.stats();
        assert_eq!(stats.dropped_outbound_queue_full, 0);
        assert_eq!(stats.dropped_outbound_expired, 0);
    }
}

// --- Shutting down ------------------------------------------------------

/// Has the node's network write what waits and close, on a task of its
/// own.
fn flush(a: &Node) -> tokio::task::JoinHandle<()> {
    let sender = a.sender();
    tokio::spawn(async move { sender.flush_and_close().await })
}

// A network that is shut down writes the link messages and the published
// messages that wait on each session, the link messages first, then says
// `Close(Shutdown)` and ends the session. From the call on it takes
// nothing to send. It is done when the last session is, and no later.
//
// What waits of the recovery exchange is not written: nobody will be
// there for the answer.
#[tokio::test(start_paused = true)]
async fn flush_and_close_delivers_queued_frames_and_then_close_shutdown() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut slow = world.session_as(2, 1).await;
    let mut idle = world.session_as(3, 1).await;

    // For the first peer, which reads nothing yet: one frame written, the
    // node inside the second, and three that wait.
    let data: Vec<Message> = (0..3)
        .map(|n| published(1, n, &vec![0x55; 40_000]))
        .collect();
    for message in &data {
        a.send(&identity(2), message).await;
        settle().await;
    }
    let (asked, notice) = (catch_up(1), terminated(1, 2));
    a.send(&identity(2), &asked).await;
    a.send(&identity(2), &notice).await;

    let started = Instant::now();
    let flushing = flush(&a);
    settle().await;
    let too_late = published(1, 9, b"too late");
    for peer in [2, 3, 4] {
        let refused = a.handle.send(&identity(peer), too_late.clone()).await;
        assert!(matches!(refused, Err(NetworkError::Closed)), "to {peer}");
    }
    assert!(!flushing.is_finished(), "frames still wait");

    assert_eq!(
        idle.next().await,
        Some(close_payload(CloseReason::Shutdown).to_vec())
    );
    assert_eq!(idle.next().await, None);
    drop(idle);
    settle().await;
    assert!(!flushing.is_finished(), "one session is not done");

    for expected in [&data[0], &data[1], &notice, &data[2]] {
        assert_eq!(&slow.next_message().await, expected);
    }
    assert_eq!(
        slow.next().await,
        Some(close_payload(CloseReason::Shutdown).to_vec())
    );
    assert_eq!(slow.next().await, None);
    drop(slow);
    within(flushing).await.expect("ran to its end");
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "as long as the peers took"
    );

    assert!(a.connected().is_empty());
    assert_eq!(world.held_by(1), 0);
    let stats = a.stats();
    assert_eq!(stats.sessions_closed, 2);
    assert_eq!(
        stats.dropped_outbound_session_ended, 1,
        "the recovery request"
    );
    let mut told = a.seen();
    told.sort_by_key(|seen| *seen != Seen::Ended(identity(2)));
    assert_eq!(told, [Seen::Ended(identity(2)), Seen::Ended(identity(3))]);
    assert_eq!(world.net.connects().len(), 2, "no dial was started");
}

// A network that shuts down takes no session a peer opens, also one whose
// handshake was under way: the peer is told `Close(Shutdown)`, the session
// delivers nothing and the node is told nothing of it. A connection that
// is made afterwards is not answered.
#[tokio::test(start_paused = true)]
async fn a_network_that_shuts_down_takes_no_session_and_answers_no_connection() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());

    let mut stream = world.open_to(1).await;
    let (initiator, first_hello) = hello(2, 1);
    stream.write_all(&first_hello).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(stream.read_exact(&mut reply))
        .await
        .expect("the node replies");
    let (finish, keys) = initiator
        .on_reply(&reply, signer(2).as_ref(), &Ed25519Verifier)
        .expect("the node's reply verifies");

    // The node holds no session: there is nothing to wait for.
    let started = Instant::now();
    a.sender().flush_and_close().await;
    assert_eq!(started.elapsed(), Duration::ZERO);

    stream.write_all(&finish).await.expect("written");
    let mut raw = Raw::new(stream, &keys);
    raw.send_message(&published(2, 0, b"for a node that shuts down"))
        .await;
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Shutdown).to_vec())
    );
    assert_eq!(raw.next().await, None);
    drop(raw);
    until("closed", || a.stats().sessions_closed == 1).await;
    assert!(a.seen().is_empty(), "it was never the node's session");
    assert!(a.connected().is_empty());
    assert_eq!(a.stats().sessions_refused, 1);
    assert_eq!(a.stats().frames_in, 0);

    let mut late = world.open_to(1).await;
    late.write_all(&hello(2, 1).1).await.expect("written");
    let mut byte = [0; 1];
    let answered = timeout(Duration::from_secs(60), late.read(&mut byte)).await;
    assert!(answered.is_err(), "nothing in a minute");
}

// A shutdown has a bounded time. A peer that does not read what waits for
// it, and a peer that cannot be reached, are left when it has passed:
// their frames are dropped and counted, and the call returns then.
#[tokio::test(start_paused = true)]
async fn flush_and_close_leaves_a_peer_that_does_not_read_when_its_time_has_passed() {
    let time = Duration::from_millis(500);
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.shutdown_flush = time);
    world.registry.set(2, Vec::new());
    let raw = world.session_as(2, 1).await;
    world.registry.set(9, vec![endpoint(addr(9))]);
    world.net.make_silent(addr(9));

    let large = published(1, 0, &vec![0x55; 40_000]);
    for _ in 0..3 {
        a.send(&identity(2), &large).await;
        settle().await;
    }
    a.send(
        &identity(9),
        &published(1, 1, b"for a peer that is not there"),
    )
    .await;
    until("the dial is under way", || {
        world.net.connects().contains(&addr(9))
    })
    .await;

    let started = Instant::now();
    a.sender().flush_and_close().await;
    assert_eq!(started.elapsed(), time);
    until("the session and the dial are given up", || {
        a.connected().is_empty() && a.stats().dials_failed == 1
    })
    .await;
    assert_eq!(started.elapsed(), time, "at that moment, not later");
    let stats = a.stats();
    assert_eq!(stats.frames_out, 1);
    assert_eq!(
        stats.dropped_outbound_session_ended, 1,
        "the one that waited"
    );
    assert_eq!(stats.dropped_outbound_dial_failed, 1);
    assert_eq!(world.held_by(1), 0);
    drop(raw);
}

// A dial that is under way when the node shuts down may still complete:
// the session it gives writes the frames that waited for it, says
// `Close(Shutdown)` and ends, and the shutdown waits for it.
#[tokio::test(start_paused = true)]
async fn a_dial_under_way_at_shutdown_may_complete_and_write_what_waited_for_it() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(9, vec![endpoint(addr(9))]);
    let listener = world.net.listen(addr(9));
    let waiting = [terminated(1, 9), published(1, 0, b"waits for the dial")];
    for message in &waiting {
        a.send(&identity(9), message).await;
    }
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;

    let started = Instant::now();
    let flushing = flush(&a);
    settle().await;
    assert!(!flushing.is_finished(), "the dial is under way");

    let mut raw = answer(stream, hello, 9).await;
    for message in &waiting {
        assert_eq!(&raw.next_message().await, message);
    }
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Shutdown).to_vec())
    );
    assert_eq!(raw.next().await, None);
    drop(raw);
    within(flushing).await.expect("ran to its end");
    assert_eq!(started.elapsed(), Duration::ZERO);
    let stats = a.stats();
    assert_eq!(stats.frames_out, 2);
    assert_eq!(stats.dropped_outbound_session_ended, 0);
    assert_eq!(stats.dropped_outbound_dial_failed, 0);
}

// The first call decides until when a shutdown lasts. A second call,
// made later, waits for that same moment and gives nothing more time: a
// session that a dial under way gives after both calls, to a peer that
// reads nothing, is left at the first call's deadline, and both calls
// return then.
#[tokio::test(start_paused = true)]
async fn a_second_flush_and_close_waits_for_the_first_ones_deadline() {
    let time = Duration::from_millis(500);
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.shutdown_flush = time);
    world.registry.set(9, vec![endpoint(addr(9))]);
    let listener = world.net.listen(addr(9));
    // More than a pipe holds, for a peer that will read none of it.
    let large = published(1, 0, &vec![0x55; 40_000]);
    for _ in 0..3 {
        a.send(&identity(9), &large).await;
    }
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;

    let started = Instant::now();
    let first = flush(&a);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let second = flush(&a);
    settle().await;
    assert!(!first.is_finished(), "the dial is under way");
    assert!(!second.is_finished(), "the dial is under way");

    let raw = answer(stream, hello, 9).await;
    within(first).await.expect("ran to its end");
    assert_eq!(started.elapsed(), time);
    within(second).await.expect("ran to its end");
    assert_eq!(started.elapsed(), time, "the first call's, not its own");
    until("the session is given up", || a.stats().sessions_closed == 1).await;
    assert_eq!(started.elapsed(), time, "and so is the session's");
    assert_eq!(a.stats().frames_out, 1, "what the pipe took");
    drop(raw);
}

// A dial is one of the things a shutdown waits for from the moment it is
// asked for, and not from when its task first runs. A notice for a peer
// the node holds no session with, and the shutdown straight after it with
// no wait between the two, on a task of their own as a node's shutdown
// has them: the call returns when the notice is written and its session
// over, and not before the peer was dialled.
#[tokio::test(start_paused = true)]
async fn a_shutdown_straight_after_a_send_waits_for_the_dial_the_send_started() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(9, vec![endpoint(addr(9))]);
    let listener = world.net.listen(addr(9));
    let notice = terminated(1, 9);

    let (sender, last) = (a.sender(), notice.clone());
    let shared = Arc::clone(&a.transport.shared);
    let started = Instant::now();
    let shutting_down = tokio::spawn(async move {
        let sent = sender.send(&identity(1), &identity(9), last).await;
        sent.expect("a message with a wire encoding");
        sender.flush_and_close().await;
        // What was done when the call returned.
        let stats = shared.stats.snapshot();
        (stats.frames_out, stats.sessions_closed)
    });

    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;
    let mut raw = answer(stream, hello, 9).await;
    assert_eq!(raw.next_message().await, notice);
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Shutdown).to_vec())
    );
    assert_eq!(raw.next().await, None);
    drop(raw);
    let done_at_its_return = within(shutting_down).await.expect("ran to its end");
    assert_eq!(
        done_at_its_return,
        (1, 1),
        "the notice written and its session over"
    );
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "as long as the peer took"
    );
    assert_eq!(a.stats().dropped_outbound_dial_failed, 0);
    assert_eq!(world.held_by(1), 0);
}

// --- Sockets ------------------------------------------------------------

// The same exchange over TCP on loopback, with the content of each frame
// read off the mailbox. The only test here on a clock that runs.
#[tokio::test]
async fn two_networks_exchange_messages_over_loopback_sockets() {
    let registry = Arc::new(Registry::default());
    let mut nodes = Vec::new();
    for n in [1, 2] {
        let config = TcpConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            allow_private_addresses: true,
            limits: TransportLimits::default(),
            jitter_seed: None,
        };
        let network = TcpNetwork::bind(
            config,
            deployment(),
            signer(n),
            Arc::new(Ed25519Verifier),
            registry.clone(),
        )
        .await
        .expect("binds on loopback");
        registry.set(n, vec![endpoint(network.local_addr())]);
        let mut handle = network.register(identity(n)).await.expect("registers");
        let inbox = handle.take_receiver();
        nodes.push((network, handle, inbox));
    }
    let (b_net, b_handle, mut b_inbox) = nodes.pop().expect("two");
    let (a_net, a_handle, mut a_inbox) = nodes.pop().expect("two");

    let limit = Duration::from_secs(30);
    let sent = [link_message(1, 2), published(1, 0, &vec![0xab; 60_000])];
    for message in &sent {
        a_handle
            .send(&identity(2), message.clone())
            .await
            .expect("sent");
    }
    for message in &sent {
        let got = timeout(limit, b_inbox.recv()).await.expect("in time");
        let Some(Inbound::Frame(frame)) = got else {
            panic!("a frame");
        };
        assert_eq!((&frame.from, &frame.message), (&identity(1), message));
    }
    let back = link_message(2, 1);
    b_handle
        .send(&identity(1), back.clone())
        .await
        .expect("sent");
    let got = timeout(limit, a_inbox.recv()).await.expect("in time");
    let Some(Inbound::Frame(frame)) = got else {
        panic!("a frame");
    };
    assert_eq!((frame.from, frame.message), (identity(2), back));

    assert_eq!(a_net.connected_peers(), [identity(2)].into());
    assert_eq!(b_net.connected_peers(), [identity(1)].into());
    assert_eq!(a_net.stats().sessions_established, 1);
    assert_eq!(b_net.stats().sessions_established, 1);
}

// --- Whatever arrives before a session ---------------------------------

/// Runs `test` on a runtime of its own whose clock is paused.
fn on_a_paused_clock<T>(test: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime")
        .block_on(test)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    // Whatever bytes somebody writes to a connection it opened, fewer than
    // a Hello, as many or more, the node writes nothing back, closes the
    // connection and holds no session.
    #[test]
    fn no_bytes_from_a_stranger_are_answered(
        bytes in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let (answer, stats, connected) = on_a_paused_clock(async {
            let world = World::new();
            let a = world.start(1);
            world.registry.set(2, Vec::new());
            let answer = answer_to(&world, &bytes).await;
            (answer, a.stats(), a.connected())
        });
        prop_assert!(answer.is_empty());
        prop_assert_eq!(stats.handshakes_failed_inbound, 1);
        prop_assert_eq!(stats.sessions_established, 0);
        prop_assert!(connected.is_empty());
    }

    // A Hello the node would answer, with any one byte before the
    // ephemeral key changed, is one it does not: every one of those bytes
    // is checked before anything is made for the connection.
    #[test]
    fn a_hello_changed_in_any_checked_byte_is_not_answered(
        at in 0..HELLO_LEN - 32,
        change in 1..=255u8,
    ) {
        let (_, mut changed) = hello(2, 1);
        changed[at] ^= change;
        let (answer, stats) = on_a_paused_clock(async {
            let world = World::new();
            let a = world.start(1);
            world.registry.set(2, Vec::new());
            (answer_to(&world, &changed).await, a.stats())
        });
        prop_assert!(answer.is_empty(), "byte {}", at);
        prop_assert_eq!(stats.handshakes_failed_inbound, 1);
    }

    // Whatever follows the node's Reply in place of the Finish, nothing
    // more is written, and no session comes of it.
    #[test]
    fn no_bytes_in_place_of_a_finish_open_a_session(
        bytes in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let (after_reply, stats, connected) = on_a_paused_clock(async {
            let world = World::new();
            let a = world.start(1);
            world.registry.set(2, Vec::new());
            let mut stream = world.open_to(1).await;
            let (_, claim) = hello(2, 1);
            stream.write_all(&claim).await.expect("written");
            let mut reply = [0; REPLY_LEN];
            within(stream.read_exact(&mut reply)).await.expect("a Reply");
            stream.write_all(&bytes).await.expect("written");
            (rest_of(&mut stream).await, a.stats(), a.connected())
        });
        prop_assert!(after_reply.is_empty());
        prop_assert_eq!(stats.handshakes_failed_inbound, 1);
        prop_assert_eq!(stats.sessions_established, 0);
        prop_assert!(connected.is_empty());
    }
}
