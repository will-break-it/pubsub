//! The catch-up rounds of a node in the CIP profile: whom it asks for the
//! heads of a topic's streams, when, and for which page; what it does with
//! an answer; and what its own numbering of its publications waits for.
//!
//! The states enter their epoch as a node does, from the snapshot of
//! `cip_recovery` that registers the nodes 0 to 7 on the topic. The links
//! are written into the state, the handshake having its own tests, and so
//! is which of its peers a node selected itself ([`enter`]). Nothing is
//! written into what a state knows of its rounds: a round begins, asks and
//! ends through `apply`.
//!
//! A peer is one of three things. A *silent* peer is a link and nothing
//! behind it: what is sent to it is lost. A *scripted* peer is the test:
//! it reads the request the node sent and hands the node the response it
//! means it to see, well formed or not. A peer *in the mesh* is a state of
//! its own, and the effects of each state are carried to the others
//! ([`Mesh`]): its answers are what a node answers.

use std::collections::VecDeque;

use sha2::{Digest, Sha256};

use super::super::recovery::receive_recovery;
use super::super::*;
use super::cip_message::{
    bulk, caught_up, hash_of, id, link, message, plain, sign, store, topic_t, CAST, EPOCH, NODE,
};
use super::cip_recovery::{chained, snapshot_leaving_out, snapshot_with, START};
use super::*;
use crate::message::PublisherId;
use crate::recovery::{
    CatchUpRequest, CatchUpResponse, Delivery, PublishBlocked, RecoveryMessage, ResponseStatus,
    MAX_HEAD_MESSAGES,
};
use crate::strategies::view::NodeView;

// ---- fixtures --------------------------------------------------------------

/// The selection secret of the fixtures' nodes, unless a test names one.
const SECRET: [u8; 32] = [0x33; 32];

/// A second topic.
fn topic_u() -> TopicId {
    cip_topic(0x78)
}

/// A selection that picks, on every topic the node subscribes to, the
/// peers a test names, and that names where a catch-up round begins as
/// [`Selection`] does with the secret it was given. It lets a test say
/// which of its peers a node selected itself, where [`Selection`] draws
/// them.
struct Chosen {
    picks: BTreeSet<PeerId>,
    secret: Selection,
}

impl ConnectionStrategy for Chosen {
    fn expected_links(&self, view: &NodeView<'_>) -> BTreeSet<(PeerId, TopicId)> {
        view.subscriptions
            .iter()
            .flat_map(|topic| {
                view.candidates_for(topic)
                    .filter(|peer| self.picks.contains(*peer))
                    .map(move |peer| (peer.clone(), topic.clone()))
            })
            .collect()
    }

    fn catch_up_offset(&self, topic: &TopicId, epoch: EpochIndex, round: u64) -> Option<u64> {
        self.secret.catch_up_offset(topic, epoch, round)
    }
}

/// The strategies of node `n` with `secret` as its selection secret, which
/// selects the peers numbered `picks` itself: symmetric, without a gate
/// and without a bound on admissions.
fn strategies_with(n: u16, secret: [u8; 32], picks: &[u16]) -> NodeStrategies {
    let dial = Chosen {
        picks: picks.iter().map(|pick| id(*pick)).collect(),
        secret: Selection::new(id(n), secret),
    };
    let accept = UnifiedAcceptance::new(id(n)).with_symmetric(true);
    NodeStrategies::relay_only(Arc::new(dial), Arc::new(accept)).with_symmetric_edges(true)
}

/// Node `n` in the CIP profile with `secret` as its selection secret,
/// under the recovery settings given, in no epoch yet. In every epoch it
/// selects the peers numbered `picks` itself.
fn idle_with(n: u16, secret: [u8; 32], settings: RecoveryConfig, picks: &[u16]) -> NodeState {
    cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(n)),
        strategies_with(n, secret, picks),
        settings,
    )
}

/// Have `state` install the epoch `index` with the nodes 0 to 7 on the
/// topic, and give it active links on the topic with the nodes numbered
/// `linked`. Returns the effects of the install.
fn enter(state: &mut NodeState, index: u64, linked: &[u16]) -> Vec<Effect> {
    let effects = cip_install(state, index, snapshot_with([]));
    for peer in linked {
        link(state, &topic_t(), *peer);
    }
    effects
}

/// Node `n` in epoch [`EPOCH`] under the recovery settings given, with
/// active links with the nodes numbered `linked`, of which it selected
/// those numbered `selected` itself. Its round on the topic has begun and
/// has asked nobody.
fn asker_of(n: u16, settings: RecoveryConfig, linked: &[u16], selected: &[u16]) -> NodeState {
    let mut state = idle_with(n, SECRET, settings, selected);
    enter(&mut state, EPOCH, linked);
    state
}

/// [`asker_of`] for a node that selected every peer it holds a link with.
fn asker_as(n: u16, settings: RecoveryConfig, linked: &[u16]) -> NodeState {
    asker_of(n, settings, linked, linked)
}

/// [`asker_as`] the node under test.
fn asker(settings: RecoveryConfig, linked: &[u16]) -> NodeState {
    asker_as(NODE, settings, linked)
}

/// The node under test with links with the nodes numbered `linked`, of
/// which it selected node 1 alone: node 1 is the peer its round asks
/// first, whatever its secret names.
fn asker_of_one(settings: RecoveryConfig, linked: &[u16]) -> NodeState {
    asker_of(NODE, settings, linked, &[1])
}

/// Settings under which a round asks `peers` peers, and everything else is
/// as the node has it by default.
fn asking(peers: u8) -> RecoveryConfig {
    RecoveryConfig {
        catchup_peers: peers,
        ..RecoveryConfig::default()
    }
}

/// Node `n` as a peer that answers: in epoch [`EPOCH`] with active links
/// with the nodes numbered `linked`, and with its own round on the topic
/// taken to be over, so that it asks nobody.
fn responder(n: u16, settings: RecoveryConfig, linked: &[u16]) -> NodeState {
    let mut state = asker_as(n, settings, linked);
    caught_up(&mut state, &topic_t());
    state
}

/// Have node `from` deliver `messages` to `state`, which accepts them.
fn hold(state: &mut NodeState, from: u16, messages: &[SignedMessage]) {
    for held in messages {
        let effects = apply(
            state,
            Event::MessageReceived {
                from: id(from),
                message: Message::Dissemination(held.clone()),
            },
        );
        assert!(
            delivered(&effects).contains(held),
            "the fixture's message was not accepted"
        );
    }
}

/// The number of the node `peer` is.
fn number(peer: &PeerId) -> u16 {
    (0..CAST)
        .find(|n| id(*n) == *peer)
        .expect("one of the numbered nodes")
}

/// The publisher that node `n` is.
fn publisher(n: u16) -> PublisherId {
    message(n, 0, b"").plain.publisher_id
}

/// The numbered nodes in the order of their keys.
fn by_key() -> Vec<u16> {
    let mut nodes: Vec<u16> = (0..CAST).collect();
    nodes.sort_by_key(|n| publisher(*n));
    nodes
}

/// The catch-up requests among `effects`, each with the number of the
/// peer it is sent to, in the order they are sent.
fn asks(effects: &[Effect]) -> Vec<(u16, CatchUpRequest)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send {
                to,
                message: Message::Recovery(RecoveryMessage::CatchUpRequest(request)),
            } => Some((number(to), request.clone())),
            _ => None,
        })
        .collect()
}

/// The peers `effects` ask, in the order they are asked.
fn asked(effects: &[Effect]) -> Vec<u16> {
    asks(effects).into_iter().map(|(to, _)| to).collect()
}

/// The slot clock tells `state` the slot `slot`.
fn at(state: &mut NodeState, slot: u64) -> Vec<Effect> {
    apply(state, tick(slot))
}

/// The slot clock tells `state` every slot from `from` to `to`, and the
/// node asks nobody and tells its application of no round.
fn quiet(state: &mut NodeState, from: u64, to: u64) {
    for slot in from..=to {
        let effects = at(state, slot);
        assert_eq!(asked(&effects), [] as [u16; 0], "slot {slot}");
        assert_eq!(completed(&effects), [], "slot {slot}");
    }
}

/// The rounds `effects` tell the application to have ended, as
/// `(asked, answered)`. Each is a round on the topic.
fn completed(effects: &[Effect]) -> Vec<(u8, u8)> {
    completed_in(effects)
        .into_iter()
        .map(|(topic, _, asked, answered)| {
            assert_eq!(topic, topic_t());
            (asked, answered)
        })
        .collect()
}

/// The rounds `effects` tell the application to have ended, as
/// `(topic, epoch, asked, answered)`.
fn completed_in(effects: &[Effect]) -> Vec<(TopicId, u64, u8, u8)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Notify(AppNotification::CatchUpCompleted {
                topic,
                epoch,
                asked,
                answered,
            }) => Some((topic.clone(), epoch.get(), *asked, *answered)),
            _ => None,
        })
        .collect()
}

/// The messages `effects` tell the application of.
fn delivered(effects: &[Effect]) -> Vec<SignedMessage> {
    deliveries(effects)
        .into_iter()
        .map(|delivery| delivery.message)
        .collect()
}

/// The deliveries `effects` tell the application of.
fn deliveries(effects: &[Effect]) -> Vec<Delivery> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Notify(AppNotification::Delivered(delivery)) => Some((**delivery).clone()),
            _ => None,
        })
        .collect()
}

/// The messages `effects` send on, each with the number of its peer.
fn forwards(effects: &[Effect]) -> Vec<(u16, SignedMessage)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send {
                to,
                message: Message::Dissemination(sent),
            } => Some((number(to), sent.clone())),
            _ => None,
        })
        .collect()
}

/// A response to `request` as a scripted peer writes it.
fn page(
    request: &CatchUpRequest,
    status: ResponseStatus,
    heads: &[SignedMessage],
    next: Option<PublisherId>,
) -> CatchUpResponse {
    CatchUpResponse {
        request_id: request.request_id,
        status,
        heads: heads.to_vec(),
        next,
    }
}

/// The response that says that the peer holds nothing above the request's
/// bound.
fn nothing(request: &CatchUpRequest) -> CatchUpResponse {
    page(request, ResponseStatus::Empty, &[], None)
}

/// Node `from` answers `request`, the first of its walk in a round that
/// begins below the node's own key, and the request for the second
/// stretch that follows it, as a peer that holds nothing. Returns the
/// effects of the second answer, with which the peer has answered.
fn answer_with_nothing(state: &mut NodeState, from: u16, request: &CatchUpRequest) -> Vec<Effect> {
    assert!(request.after.is_some(), "the first stretch");
    let effects = respond(state, from, nothing(request));
    assert!(completed(&effects).is_empty());
    let (to, again) = asks(&effects).remove(0);
    assert_eq!((to, again.after.as_ref()), (from, None));
    respond(state, from, nothing(&again))
}

/// The response that says that the peer cannot answer now.
fn busy(request: &CatchUpRequest) -> CatchUpResponse {
    page(request, ResponseStatus::Busy, &[], None)
}

/// Node `from` delivers `response` to `state`, through `apply`.
fn respond(state: &mut NodeState, from: u16, response: CatchUpResponse) -> Vec<Effect> {
    apply(
        state,
        Event::MessageReceived {
            from: id(from),
            message: Message::Recovery(RecoveryMessage::CatchUpResponse(response)),
        },
    )
}

/// What `apply` runs for [`respond`], with what became of the response.
fn outcome_of(
    state: &mut NodeState,
    from: u16,
    response: CatchUpResponse,
) -> (MessageOutcome, Vec<Effect>) {
    receive_recovery(state, &id(from), RecoveryMessage::CatchUpResponse(response))
}

/// How many requests the node has pending, and how many peers it asks
/// nothing more in this epoch, as it reports them.
fn pending_and_struck(state: &NodeState) -> (usize, usize) {
    let status = state.status().recovery.expect("a CIP-profile state");
    (status.outstanding_requests, status.struck_peers)
}

/// The id the requests to publish of these tests carry.
const REQUEST: u64 = 77;

/// The node is asked to publish `payload` on the topic under its identity
/// key. Returns the answer and the other effects.
fn publish_on(
    state: &mut NodeState,
    topic: TopicId,
    payload: &[u8],
) -> (PublishOutcome, Vec<Effect>) {
    let mut effects = apply(
        state,
        Event::PublishLocal {
            request_id: REQUEST,
            topic,
            publisher: None,
            payload: Arc::from(payload),
            timestamp: Timestamp::from_millis(1_700_000_000_000),
        },
    );
    let Some(Effect::PublishOutcome {
        request_id: REQUEST,
        outcome,
    }) = effects.pop()
    else {
        panic!("a request to publish is answered last");
    };
    (outcome, effects)
}

/// [`publish_on`] the topic of these tests.
fn publish_local(state: &mut NodeState, payload: &[u8]) -> (PublishOutcome, Vec<Effect>) {
    publish_on(state, topic_t(), payload)
}

/// The refusal a node gives that does not know where its stream stands.
fn pending() -> PublishOutcome {
    PublishOutcome::Rejected(PublishRejection::Blocked(PublishBlocked::CatchUpPending))
}

/// The sequence number of an accepted publication, and the message the
/// node made for it.
fn accepted((outcome, effects): (PublishOutcome, Vec<Effect>)) -> (u64, SignedMessage) {
    let PublishOutcome::Accepted { sequence, hash, .. } = outcome else {
        panic!("the publication was not accepted: {outcome:?}");
    };
    let made = delivered(&effects);
    let [made] = made.as_slice() else {
        panic!("one delivery of the node's own publication");
    };
    assert_eq!(hash_of(made), hash);
    assert_eq!(made.plain.sequence, sequence);
    (sequence, made.clone())
}

/// States of numbered nodes, and what they send one another.
///
/// A message a state sends to a node of the mesh is delivered to that
/// node's state through `apply`, and so is what that brings about, until
/// nothing is left to deliver. A message to a node that is not in the mesh
/// is lost: that node is silent. The messages of the link handshake are
/// not delivered; the fixtures wrote the links.
struct Mesh {
    nodes: BTreeMap<u16, NodeState>,
    /// Every message of the recovery exchange a node of the mesh sent, as
    /// `(from, to, message)`, in the order they were sent.
    exchanged: Vec<(u16, u16, RecoveryMessage)>,
    /// What each node told its application.
    told: BTreeMap<u16, Vec<AppNotification>>,
}

impl Mesh {
    fn of(nodes: impl IntoIterator<Item = (u16, NodeState)>) -> Self {
        Self {
            nodes: nodes.into_iter().collect(),
            exchanged: Vec::new(),
            told: BTreeMap::new(),
        }
    }

    fn node(&mut self, n: u16) -> &mut NodeState {
        self.nodes.get_mut(&n).expect("a node of the mesh")
    }

    /// Carry `effects` of node `from` out, and what follows from them.
    fn carry(&mut self, from: u16, effects: Vec<Effect>) {
        let mut queue: VecDeque<(u16, Effect)> =
            effects.into_iter().map(|effect| (from, effect)).collect();
        while let Some((from, effect)) = queue.pop_front() {
            match effect {
                Effect::Notify(notification) => {
                    self.told.entry(from).or_default().push(notification);
                }
                Effect::Send { to, message } => {
                    let to = number(&to);
                    match &message {
                        Message::Recovery(recovery) => {
                            self.exchanged.push((from, to, recovery.clone()));
                        }
                        Message::Dissemination(_) => {}
                        _ => continue,
                    }
                    if let Some(state) = self.nodes.get_mut(&to) {
                        let effects = apply(
                            state,
                            Event::MessageReceived {
                                from: id(from),
                                message,
                            },
                        );
                        queue.extend(effects.into_iter().map(|effect| (to, effect)));
                    }
                }
                _ => {}
            }
        }
    }

    /// The slot clock tells every node the slot `slot`, in the order of
    /// their numbers.
    fn tick(&mut self, slot: u64) {
        let numbers: Vec<u16> = self.nodes.keys().copied().collect();
        for n in numbers {
            let effects = at(self.node(n), slot);
            self.carry(n, effects);
        }
    }

    /// Node `n` is asked to publish `payload` on the topic. The answer,
    /// and the message the node made if it accepted the request.
    fn publish(&mut self, n: u16, payload: &[u8]) -> (PublishOutcome, Option<SignedMessage>) {
        let (outcome, effects) = publish_local(self.node(n), payload);
        let made = delivered(&effects).pop();
        self.carry(n, effects);
        (outcome, made)
    }

    /// The catch-up requests node `from` sent, each with its peer.
    fn requests(&self, from: u16) -> Vec<(u16, CatchUpRequest)> {
        self.exchanged
            .iter()
            .filter_map(|(sender, to, message)| match message {
                RecoveryMessage::CatchUpRequest(request) if *sender == from => {
                    Some((*to, request.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// The catch-up responses node `from` sent.
    fn responses(&self, from: u16) -> Vec<CatchUpResponse> {
        self.exchanged
            .iter()
            .filter_map(|(sender, _, message)| match message {
                RecoveryMessage::CatchUpResponse(response) if *sender == from => {
                    Some(response.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// The rounds node `n` told its application to have ended on the
    /// topic, as `(asked, answered)`.
    fn rounds(&self, n: u16) -> Vec<(u8, u8)> {
        self.told_to(n)
            .iter()
            .filter_map(|notification| match notification {
                AppNotification::CatchUpCompleted {
                    asked, answered, ..
                } => Some((*asked, *answered)),
                _ => None,
            })
            .collect()
    }

    /// The deliveries node `n` told its application of.
    fn deliveries(&self, n: u16) -> Vec<Delivery> {
        self.told_to(n)
            .iter()
            .filter_map(|notification| match notification {
                AppNotification::Delivered(delivery) => Some((**delivery).clone()),
                _ => None,
            })
            .collect()
    }

    fn told_to(&self, n: u16) -> &[AppNotification] {
        self.told.get(&n).map_or(&[], Vec::as_slice)
    }
}

// ---- when a round begins ---------------------------------------------------

/// A snapshot with the nodes 0 to 7 on both topics.
fn on_both_topics() -> RegistrySnapshot {
    cip_snapshot(
        (0..CAST).map(|n| (id(n), cip_active([topic_t(), topic_u()]))),
        [(topic_t(), cip_open_topic()), (topic_u(), cip_open_topic())],
    )
}

/// Have `state` install the epoch `index` on both topics, and give it a
/// link with node 1 on each.
fn enter_both(state: &mut NodeState, index: u64) -> Vec<Effect> {
    let effects = cip_install(state, index, on_both_topics());
    for topic in [topic_t(), topic_u()] {
        link(state, &topic, 1);
    }
    effects
}

// A round begins on every topic the node subscribes to at every install:
// the next tick asks a peer on each, in the epoch the node is in. The
// install itself asks nobody: the links of the epoch are not formed yet.
#[test]
fn a_round_begins_on_every_topic_at_every_install() {
    let mut state = idle_with(NODE, SECRET, RecoveryConfig::default(), &[1]);
    let install = enter_both(&mut state, EPOCH);
    assert!(asks(&install).is_empty());
    assert_eq!(pending_and_struck(&state), (0, 0));

    let first = asks(&at(&mut state, START + 1));
    let topics = |requests: &[(u16, CatchUpRequest)]| -> BTreeSet<TopicId> {
        requests
            .iter()
            .map(|(_, request)| request.topic.clone())
            .collect()
    };
    assert_eq!(first.len(), 2);
    assert_eq!(topics(&first), BTreeSet::from([topic_t(), topic_u()]));
    for (to, request) in &first {
        assert_eq!(*to, 1);
        assert_eq!(request.epoch, EpochIndex::new(EPOCH));
    }
    assert_eq!(pending_and_struck(&state), (2, 0));

    let mut ended = Vec::new();
    for (to, request) in &first {
        ended.extend(completed_in(&answer_with_nothing(&mut state, *to, request)));
    }
    ended.sort();
    assert_eq!(
        ended,
        [(topic_t(), EPOCH, 1, 1), (topic_u(), EPOCH, 1, 1)],
        "each round ended with its one peer's answer"
    );
    assert_eq!(pending_and_struck(&state), (0, 0));

    // The next epoch: a round on each topic again.
    let install = enter_both(&mut state, EPOCH + 1);
    assert!(asks(&install).is_empty());
    let second = asks(&at(&mut state, START + CIP_EPOCH_SLOTS + 1));
    assert_eq!(second.len(), 2);
    assert_eq!(topics(&second), BTreeSet::from([topic_t(), topic_u()]));
    for (_, request) in &second {
        assert_eq!(request.epoch, EpochIndex::new(EPOCH + 1));
    }
    // No request has the id of another.
    let ids: BTreeSet<u64> = first
        .iter()
        .chain(&second)
        .map(|(_, request)| request.request_id)
        .collect();
    assert_eq!(ids.len(), 4);
    assert!(!ids.contains(&0));
}

// What the node asked in an epoch it has left is answered no more: the
// requests of the epoch before are let go at the install, and a response
// to one of them is dropped.
#[test]
fn the_requests_of_an_epoch_end_with_it() {
    let mut state = asker(RecoveryConfig::default(), &[1]);
    let old = asks(&at(&mut state, START + 1));
    assert_eq!(pending_and_struck(&state), (1, 0));

    enter(&mut state, EPOCH + 1, &[1]);
    assert_eq!(pending_and_struck(&state), (0, 0));
    let (outcome, effects) = outcome_of(&mut state, 1, nothing(&old[0].1));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));
    assert!(effects.is_empty());
}

// A node that is in no epoch asks nobody.
#[test]
fn a_node_in_no_epoch_asks_nobody() {
    let mut state = idle_with(NODE, SECRET, RecoveryConfig::default(), &[1]);
    for slot in 0..30 {
        assert!(at(&mut state, slot).is_empty());
    }
    assert_eq!(pending_and_struck(&state), (0, 0));
    // And a response answers nothing there.
    let (outcome, effects) = outcome_of(
        &mut state,
        1,
        CatchUpResponse {
            request_id: 1,
            status: ResponseStatus::Empty,
            heads: Vec::new(),
            next: None,
        },
    );
    assert_eq!(outcome, Err(DropCause::NotParticipating));
    assert!(effects.is_empty());
}

// ---- whom a round asks -----------------------------------------------------

/// Where the walk of the round numbered `round` begins for a node with
/// the selection secret `secret`, in the epoch `epoch` on the topic of
/// these tests: the first eight bytes of the hash of the written-out
/// preimage, big-endian.
fn offset(secret: &[u8; 32], epoch: u64, round: u64) -> u64 {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&[0, 0, 0, 29]);
    preimage.extend_from_slice(b"pubsub-node/catchup-offset/v1");
    preimage.extend_from_slice(&[0, 0, 0, 32]);
    preimage.extend_from_slice(secret);
    preimage.extend_from_slice(&[0, 0, 0, 32]);
    preimage.extend_from_slice(&[0x77; 32]);
    preimage.extend_from_slice(&epoch.to_be_bytes());
    preimage.extend_from_slice(&round.to_be_bytes());
    let digest: [u8; 32] = Sha256::digest(&preimage).into();
    let mut first = [0_u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first)
}

/// The order in which the round numbered `round` of a node with the
/// secret `secret` goes through the peers numbered `linked`: the order of
/// their keys, begun at the peer the offset names.
fn walk(secret: &[u8; 32], round: u64, linked: &[u16]) -> Vec<u16> {
    let mut peers = linked.to_vec();
    peers.sort_by_key(|n| id(*n));
    let count = u64::try_from(peers.len()).expect("a few peers");
    let start = usize::try_from(offset(secret, EPOCH, round) % count).expect("below the count");
    peers.rotate_left(start);
    peers
}

/// A selection secret, every byte `fill`.
fn secret(fill: u8) -> [u8; 32] {
    [fill; 32]
}

// The peers of a round are taken in the order of their keys, from the
// one the node's secret names for the topic, the epoch and the round. A
// node with another secret begins elsewhere; one secret always names the
// same peer. Three peers are asked at once, and when none of them has
// answered in time, the three that follow them.
#[test]
fn the_order_of_the_peers_differs_between_secrets_and_is_stable_for_one() {
    let peers = [1, 2, 3, 4, 5, 6, 7];
    let mut begun_at = BTreeSet::new();
    for fill in 0..16_u8 {
        let expected = walk(&secret(fill), 0, &peers);
        let mut state = idle_with(NODE, secret(fill), RecoveryConfig::default(), &peers);
        enter(&mut state, EPOCH, &peers);

        assert_eq!(
            asked(&at(&mut state, START + 1)),
            expected[..3],
            "secret {fill}"
        );
        quiet(&mut state, START + 2, START + 10);
        // The three did not answer within ten ticks.
        assert_eq!(
            asked(&at(&mut state, START + 11)),
            expected[3..6],
            "secret {fill}"
        );
        begun_at.insert(expected[0]);

        // The same secret again, in another state.
        let mut again = idle_with(NODE, secret(fill), RecoveryConfig::default(), &peers);
        enter(&mut again, EPOCH, &peers);
        assert_eq!(asked(&at(&mut again, START + 1)), expected[..3]);
    }
    assert!(
        begun_at.len() > 2,
        "sixteen secrets begin at several of seven peers: {begun_at:?}"
    );
}

// Until `catchup_fallback_ticks` have passed since the round began, only
// the peers the node selected itself are asked, though the round lacks
// peers. From then on every linked peer is.
#[test]
fn only_the_nodes_own_selections_are_asked_at_first() {
    let peers = [1, 2, 3, 4, 5];
    let mut state = asker_of(NODE, RecoveryConfig::default(), &peers, &[2]);

    assert_eq!(asked(&at(&mut state, START + 1)), [2]);
    quiet(&mut state, START + 2, START + 4);
    // Five ticks after the round began the others are asked, in the order
    // of the walk, until three are.
    let others: Vec<u16> = walk(&SECRET, 0, &peers)
        .into_iter()
        .filter(|peer| *peer != 2)
        .collect();
    assert_eq!(asked(&at(&mut state, START + 5)), others[..2]);
    assert_eq!(pending_and_struck(&state), (3, 0));

    // The five ticks are counted from the install of each epoch.
    enter(&mut state, EPOCH + 1, &peers);
    let next = START + CIP_EPOCH_SLOTS;
    assert_eq!(asked(&at(&mut state, next + 1)), [2]);
    quiet(&mut state, next + 2, next + 4);
    assert_eq!(asked(&at(&mut state, next + 5)).len(), 2);

    // An epoch whose inputs came ahead is installed by the tick that
    // reaches its first slot, and its round begins at that slot, whatever
    // slot the clock told last.
    apply(
        &mut state,
        prepared(cip_inputs(EPOCH + 2, snapshot_with([]))),
    );
    let later = START + 2 * CIP_EPOCH_SLOTS;
    at(&mut state, later);
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(EPOCH + 2)));
    for peer in peers {
        link(&mut state, &topic_t(), peer);
    }
    assert_eq!(asked(&at(&mut state, later + 1)), [2]);
    quiet(&mut state, later + 2, later + 4);
    assert_eq!(asked(&at(&mut state, later + 5)).len(), 2);
}

// A node has at most `max_inflight_per_peer` requests pending at one
// peer: a round whose only peer has no room waits for it.
#[test]
fn a_round_waits_for_room_at_its_peer() {
    let one_at_a_time = RecoveryConfig {
        max_inflight_per_peer: 1,
        ..RecoveryConfig::default()
    };
    let mut state = idle_with(NODE, SECRET, one_at_a_time, &[1]);
    enter_both(&mut state, EPOCH);

    let first = asks(&at(&mut state, START + 1));
    assert_eq!(first.len(), 1, "one request at the one peer");
    assert_eq!(pending_and_struck(&state), (1, 0));
    assert!(asks(&at(&mut state, START + 2)).is_empty());

    // The first topic's round is answered: the peer has room.
    let end = answer_with_nothing(&mut state, 1, &first[0].1);
    assert_eq!(completed_in(&end).len(), 1);
    let second = asks(&at(&mut state, START + 3));
    assert_eq!(second.len(), 1);
    assert_ne!(second[0].1.topic, first[0].1.topic);
    let end = answer_with_nothing(&mut state, 1, &second[0].1);
    assert_eq!(completed_in(&end).len(), 1);
}

// A peer that does not answer in time is replaced by the next of the
// walk, until six peers were asked. Then the round ends, and the
// application is told that six were asked and none answered. The node
// does not number a publication, and after `retry_ticks` it begins the
// next round, whose walk the secret names anew.
#[test]
fn a_round_falls_back_on_up_to_six_peers_and_is_begun_again() {
    let peers = [1, 2, 3, 4, 5, 6, 7];
    let mut state = asker(RecoveryConfig::default(), &peers);
    let order = walk(&SECRET, 0, &peers);

    assert_eq!(asked(&at(&mut state, START + 1)), order[..3]);
    assert_eq!(pending_and_struck(&state), (3, 0));
    quiet(&mut state, START + 2, START + 10);
    assert_eq!(asked(&at(&mut state, START + 11)), order[3..6]);
    quiet(&mut state, START + 12, START + 20);
    assert_eq!(publish_local(&mut state, b"too early").0, pending());

    // The second three timed out as well. The seventh peer is not asked.
    let end = at(&mut state, START + 21);
    assert!(asks(&end).is_empty());
    assert_eq!(completed_in(&end), [(topic_t(), EPOCH, 6, 0)]);
    assert_eq!(
        pending_and_struck(&state),
        (0, 0),
        "a timeout strikes nobody"
    );
    assert_eq!(publish_local(&mut state, b"nobody answered").0, pending());

    // Sixty ticks later the next round: three peers again, in the order
    // the secret names for the second round of the epoch.
    quiet(&mut state, START + 22, START + 80);
    let again = at(&mut state, START + 81);
    assert_eq!(asked(&again), walk(&SECRET, 1, &peers)[..3]);
    assert_eq!(pending_and_struck(&state), (3, 0));
}

// A peer whose session ended is not waited for: its request is pending no
// longer, the next tick asks another peer in its place, and it is not
// struck. The round ends when the other answers.
#[test]
fn a_peer_whose_session_ended_is_replaced() {
    let peers = [1, 2];
    let mut state = asker(asking(1), &peers);
    let order = walk(&SECRET, 0, &peers);

    let first = asks(&at(&mut state, START + 1));
    assert_eq!(asked_peers(&first), [order[0]]);
    let gone = apply(&mut state, Event::PeerDisconnected { peer: id(order[0]) });
    assert!(gone.is_empty());
    assert_eq!(pending_and_struck(&state), (0, 0));

    let second = asks(&at(&mut state, START + 2));
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].0, order[1]);
    // What the first peer sends now answers nothing.
    let (outcome, _) = outcome_of(&mut state, order[0], nothing(&first[0].1));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));

    let end = answer_with_nothing(&mut state, order[1], &second[0].1);
    assert_eq!(completed(&end), [(2, 1)]);
}

// A node with no link on the topic asks nobody. Its round ends once the
// links of the epoch had their time to form, and the application is told
// that nobody was asked. No further round begins while it has no link.
#[test]
fn a_node_without_a_link_is_told_once_that_nobody_was_asked() {
    let mut state = asker(RecoveryConfig::default(), &[]);
    quiet(&mut state, START + 1, START + 14);
    let end = at(&mut state, START + 15);
    assert_eq!(completed(&end), [(0, 0)]);
    quiet(&mut state, START + 16, START + 99);
    assert_eq!(publish_local(&mut state, b"alone").0, pending());
}

// A round that ended unanswered is begun again once the node holds a
// link: here one that appears after the round was due.
#[test]
fn the_next_round_waits_for_a_link() {
    let mut state = asker_of(NODE, RecoveryConfig::default(), &[], &[3]);
    let mut ended = Vec::new();
    for slot in START + 1..=START + 80 {
        let effects = at(&mut state, slot);
        assert!(asks(&effects).is_empty());
        ended.extend(completed(&effects));
    }
    assert_eq!(ended, [(0, 0)]);
    link(&mut state, &topic_t(), 3);
    assert_eq!(asked(&at(&mut state, START + 81)), [3]);
}

// ---- which page a round asks for ---------------------------------------------

/// The 32 bytes that follow `bound` in the order of the keys.
fn just_above(bound: &PublisherId) -> Vec<u8> {
    let mut bytes = bound.as_public_key().as_bytes().to_vec();
    for byte in bytes.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
    bytes
}

/// A publisher whose key is the node's own with its first byte moved by
/// `by`: above the node's key, or below it.
fn beside_own(by: i16) -> PublisherId {
    let mut bytes = publisher(NODE).as_public_key().as_bytes().to_vec();
    let moved = i16::from(bytes[0]) + by;
    bytes[0] = u8::try_from(moved).expect("the fixture's key has room on both sides");
    PublisherId::new(PublicKey::new(bytes))
}

// While no round on the topic was answered, a peer's first page begins
// just below the node's own key, so that the head under the node's own key
// is the first the peer returns. When the peer has reached the highest
// key the walk is begun again at the lowest, and it ends where it began.
#[test]
fn the_first_page_begins_just_below_the_nodes_own_key_and_the_walk_comes_round() {
    let mut state = asker(asking(1), &[1]);
    let first = asks(&at(&mut state, START + 1)).remove(0).1;
    let begin = first.after.clone().expect("the first page has a bound");
    assert_eq!(
        just_above(&begin),
        publisher(NODE).as_public_key().as_bytes(),
        "nothing lies between the bound and the node's key"
    );
    assert_eq!(begin.as_public_key().as_bytes().len(), 32);

    // A page that is not the last: the next begins where the peer says.
    let further = beside_own(1);
    let effects = respond(
        &mut state,
        1,
        page(&first, ResponseStatus::Partial, &[], Some(further.clone())),
    );
    let second = asks(&effects).remove(0).1;
    assert_eq!(second.after, Some(further));
    assert_ne!(second.request_id, first.request_id);
    assert!(completed(&effects).is_empty());

    // The peer has nothing above: the walk is begun again at the lowest
    // key.
    let effects = respond(&mut state, 1, nothing(&second));
    let third = asks(&effects).remove(0).1;
    assert_eq!(third.after, None);
    assert!(completed(&effects).is_empty());

    // A page that ends below where the walk began: the walk goes on.
    let lower = beside_own(-2);
    let effects = respond(
        &mut state,
        1,
        page(&third, ResponseStatus::Partial, &[], Some(lower.clone())),
    );
    let fourth = asks(&effects).remove(0).1;
    assert_eq!(fourth.after, Some(lower));

    // A page that reaches where the walk began: the peer has answered.
    let effects = respond(
        &mut state,
        1,
        page(&fourth, ResponseStatus::Partial, &[], Some(begin)),
    );
    assert!(asks(&effects).is_empty());
    assert_eq!(completed(&effects), [(1, 1)]);
    assert_eq!(pending_and_struck(&state), (0, 0));
}

// The second stretch of a walk also ends with a peer that has nothing
// more: its last page says so.
#[test]
fn a_walk_that_came_round_ends_with_the_peers_last_page() {
    let mut state = asker(asking(1), &[1]);
    let first = asks(&at(&mut state, START + 1)).remove(0).1;
    let second = asks(&respond(&mut state, 1, nothing(&first))).remove(0).1;
    assert_eq!(second.after, None);
    let effects = respond(
        &mut state,
        1,
        page(&second, ResponseStatus::Complete, &[], None),
    );
    assert!(asks(&effects).is_empty());
    assert_eq!(completed(&effects), [(1, 1)]);
}

/// Settings of a node whose round that follows an answered one begins
/// twenty ticks after it.
fn refreshing(peers: u8) -> RecoveryConfig {
    RecoveryConfig {
        catchup_refresh_ticks: 20,
        ..asking(peers)
    }
}

// A round that was answered is followed, `catchup_refresh_ticks` later,
// by one that asks a single peer, from the lowest key: the node knows
// where its own stream stands. The peer is the one the secret names for
// the second round. A setting of zero has no round follow.
#[test]
fn an_answered_round_is_followed_by_one_that_asks_one_peer() {
    let peers = [1, 2, 3, 4];
    let mut state = asker(refreshing(3), &peers);
    let first = asks(&at(&mut state, START + 1));
    assert_eq!(first.len(), 3);
    let mut ended = Vec::new();
    for (to, request) in &first {
        ended.extend(completed(&answer_with_nothing(&mut state, *to, request)));
    }
    assert_eq!(ended, [(3, 3)]);

    quiet(&mut state, START + 2, START + 20);
    let refresh = asks(&at(&mut state, START + 21));
    assert_eq!(refresh.len(), 1);
    assert_eq!(refresh[0].0, walk(&SECRET, 1, &peers)[0]);
    assert_eq!(refresh[0].1.after, None);
    let end = respond(&mut state, refresh[0].0, nothing(&refresh[0].1));
    assert_eq!(completed(&end), [(1, 1)]);
    // And twenty ticks after that one, the third round of the epoch.
    quiet(&mut state, START + 22, START + 40);
    let third = asks(&at(&mut state, START + 41));
    assert_eq!(third.len(), 1);
    assert_eq!(third[0].0, walk(&SECRET, 2, &peers)[0]);

    // Without the setting: no round follows the answered one.
    let never = RecoveryConfig {
        catchup_refresh_ticks: 0,
        ..asking(1)
    };
    let mut state = asker(never, &[1]);
    let first = asks(&at(&mut state, START + 1)).remove(0).1;
    assert_eq!(
        completed(&answer_with_nothing(&mut state, 1, &first)),
        [(1, 1)]
    );
    quiet(&mut state, START + 2, START + 99);
}

// A peer is asked for at most `catchup_max_pages` pages beyond its first.
// A peer whose pages ran out before its walk ended has not answered: what
// it sent was taken, and the round counts it as asked.
#[test]
fn a_peer_whose_pages_run_out_has_not_answered() {
    let settings = RecoveryConfig {
        catchup_max_pages: 2,
        ..asking(1)
    };
    let mut state = asker(settings, &[1]);
    let lowest = by_key();
    let head = message(lowest[0], 4, b"head");

    // The first page, from just below the node's key: nothing there.
    let first = asks(&at(&mut state, START + 1)).remove(0).1;
    // One page beyond the first: the second stretch, with a head.
    let second = asks(&respond(&mut state, 1, nothing(&first))).remove(0).1;
    let effects = respond(
        &mut state,
        1,
        page(
            &second,
            ResponseStatus::Partial,
            std::slice::from_ref(&head),
            Some(publisher(lowest[0])),
        ),
    );
    assert_eq!(delivered(&effects), std::slice::from_ref(&head));
    // Two pages beyond the first: it says that there is more, and the
    // node asks for no third.
    let third = asks(&effects).remove(0).1;
    let effects = respond(
        &mut state,
        1,
        page(
            &third,
            ResponseStatus::Partial,
            &[],
            Some(publisher(lowest[1])),
        ),
    );
    assert!(effects.is_empty(), "no request and no end of the round");
    assert_eq!(pending_and_struck(&state), (0, 0));

    // The round ends when the links had their time: one asked, none
    // answered. What the peer sent is held.
    quiet(&mut state, START + 2, START + 14);
    assert_eq!(completed(&at(&mut state, START + 15)), [(1, 0)]);
    assert!(store(&state).contains(&hash_of(&head)));
    assert_eq!(publish_local(&mut state, b"unanswered").0, pending());
}

// Two states and pages as large as a response may be: a node whose key
// lies in the middle walks what its peer holds, begins with its own key,
// comes round, and its application is told of every head once.
#[test]
fn a_node_pages_through_what_a_peer_holds_from_its_own_key_on() {
    let order = by_key();
    let (asking_node, serving_node, third) = (order[3], order[0], order[7]);
    // A head of each of the eight publishers, in the order of their keys.
    let heads: Vec<SignedMessage> = order.iter().map(|n| bulk(*n, 0, 0xb0)).collect();
    let mut serving = responder(
        serving_node,
        RecoveryConfig::default(),
        &[asking_node, third],
    );
    hold(&mut serving, third, &heads);
    let mut mesh = Mesh::of([
        (
            asking_node,
            asker_as(asking_node, asking(1), &[serving_node]),
        ),
        (serving_node, serving),
    ]);

    mesh.tick(START + 1);
    assert_eq!(mesh.rounds(asking_node), [(1, 1)]);

    // The requests: the first just below the node's key, later one from
    // the lowest key, and after that one below the node's key.
    let own = publisher(asking_node);
    let requests = mesh.requests(asking_node);
    let responses = mesh.responses(serving_node);
    assert_eq!(requests.len(), responses.len());
    assert!(requests.iter().all(|(to, _)| *to == serving_node));
    let begin = requests[0].1.after.clone().expect("a bound");
    assert_eq!(just_above(&begin), own.as_public_key().as_bytes());
    let wrapped = requests
        .iter()
        .position(|(_, request)| request.after.is_none())
        .expect("the walk is begun again at the lowest key");
    assert!(wrapped >= 2, "five heads of this size are two pages");
    for (_, request) in &requests[1..wrapped] {
        assert!(request.after.as_ref().is_some_and(|after| *after > own));
    }
    for (_, request) in &requests[wrapped + 1..] {
        assert!(request.after.as_ref().is_some_and(|after| *after < own));
    }

    // The first response begins with the head under the node's own key,
    // and the first stretch holds the heads from there on.
    assert_eq!(responses[0].heads[0], heads[3]);
    let first_stretch: Vec<SignedMessage> = responses[..wrapped]
        .iter()
        .flat_map(|response| response.heads.clone())
        .collect();
    assert_eq!(first_stretch, heads[3..]);

    // Every head once, each as a peer's answer brought it: from the
    // node's key on, and then those below it.
    let told = mesh.deliveries(asking_node);
    let got: Vec<SignedMessage> = told
        .iter()
        .map(|delivery| delivery.message.clone())
        .collect();
    let expected: Vec<SignedMessage> = heads[3..].iter().chain(&heads[..3]).cloned().collect();
    assert_eq!(got, expected);
    for delivery in &told {
        assert_eq!(delivery.source, DeliverySource::CatchUp);
        assert_eq!(delivery.origin, Origin::Peer(id(serving_node)));
    }
}

// ---- a peer that says Busy --------------------------------------------------

/// Settings under which a peer's serving allowance regains the cost of a
/// request in four ticks, and more than that in five: a node under them
/// waits five ticks before it asks a busy peer again.
fn regaining_in_four(peers: u8) -> RecoveryConfig {
    RecoveryConfig {
        serve_peer_refill_bytes: 128,
        ..asking(peers)
    }
}

// A peer that answers `Busy` has not answered and is not replaced: the
// round asks nobody in its place. After the time an allowance needs to
// regain more than the cost of a request the same page is asked of the
// same peer again, under a new id. Its answer then counts.
#[test]
fn a_busy_peer_is_asked_again_after_the_refill_and_is_not_counted() {
    let peers = [1, 2];
    let mut state = asker(regaining_in_four(1), &peers);
    let (peer, first) = asks(&at(&mut state, START + 1)).remove(0);

    let effects = respond(&mut state, peer, busy(&first));
    assert!(effects.is_empty(), "nothing is told and nobody else asked");
    assert_eq!(pending_and_struck(&state), (0, 0));
    quiet(&mut state, START + 2, START + 5);

    let again = asks(&at(&mut state, START + 6));
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].0, peer);
    assert_eq!(again[0].1.after, first.after);
    assert_eq!(again[0].1.topic, first.topic);
    assert_ne!(again[0].1.request_id, first.request_id);
    // The first request is answered no more.
    let (outcome, _) = outcome_of(&mut state, peer, nothing(&first));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));

    let end = answer_with_nothing(&mut state, peer, &again[0].1);
    assert_eq!(completed(&end), [(1, 1)], "one asked, and it answered");
}

// A node under the default settings asks a busy peer again at the next
// tick: an allowance regains more than a request costs in one.
#[test]
fn the_wait_for_a_busy_peer_is_a_tick_by_default() {
    let mut state = asker(asking(1), &[1]);
    let first = asks(&at(&mut state, START + 1)).remove(0).1;
    respond(&mut state, 1, busy(&first));
    assert_eq!(asked(&at(&mut state, START + 2)), [1]);
}

// A peer is told `Busy` once in a tick, so of two requests pending at it
// one is answered `Busy` and the other is not answered. The node reads
// the `Busy` as said of both: neither stays pending, and both are asked
// again after the wait.
#[test]
fn a_busy_is_read_as_said_of_every_request_pending_at_the_peer() {
    let mut state = idle_with(NODE, SECRET, regaining_in_four(1), &[1]);
    enter_both(&mut state, EPOCH);
    let first = asks(&at(&mut state, START + 1));
    assert_eq!(first.len(), 2);
    assert_eq!(pending_and_struck(&state), (2, 0));

    let effects = respond(&mut state, 1, busy(&first[0].1));
    assert!(effects.is_empty());
    assert_eq!(pending_and_struck(&state), (0, 0));
    // The other request is answered no more either.
    let (outcome, _) = outcome_of(&mut state, 1, nothing(&first[1].1));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));

    for slot in START + 2..=START + 5 {
        assert!(asks(&at(&mut state, slot)).is_empty(), "slot {slot}");
    }
    let again = asks(&at(&mut state, START + 6));
    assert_eq!(again.len(), 2);
    let pages = |requests: &[(u16, CatchUpRequest)]| -> BTreeSet<(TopicId, Option<PublisherId>)> {
        requests
            .iter()
            .map(|(_, request)| (request.topic.clone(), request.after.clone()))
            .collect()
    };
    assert_eq!(pages(&again), pages(&first));
    assert_eq!(pending_and_struck(&state), (2, 0));
}

// A peer that is busy again and again has not answered: after eight
// further tries the round gives it up and asks the next peer.
#[test]
fn a_peer_that_stays_busy_is_given_up() {
    let peers = [1, 2];
    let mut state = asker(asking(1), &peers);
    let order = walk(&SECRET, 0, &peers);
    let mut slot = START + 1;
    let mut request = asks(&at(&mut state, slot)).remove(0);
    assert_eq!(request.0, order[0]);
    for attempt in 1..=8 {
        assert!(respond(&mut state, order[0], busy(&request.1)).is_empty());
        slot += 1;
        let again = asks(&at(&mut state, slot));
        assert_eq!(asked_peers(&again), [order[0]], "attempt {attempt}");
        request = again.into_iter().next().expect("one request");
    }
    // The ninth `Busy`.
    assert!(respond(&mut state, order[0], busy(&request.1)).is_empty());
    assert_eq!(asked(&at(&mut state, slot + 1)), [order[1]]);
    assert_eq!(pending_and_struck(&state), (1, 0), "busy is no strike");
}

// A busy peer whose link is gone when its wait is over is not asked
// again: it has not answered, and the next peer is asked in its place.
#[test]
fn a_busy_peer_that_lost_its_link_is_not_asked_again() {
    let peers = [1, 2];
    let mut state = asker(regaining_in_four(1), &peers);
    let order = walk(&SECRET, 0, &peers);
    let first = asks(&at(&mut state, START + 1)).remove(0);
    assert_eq!(first.0, order[0]);
    assert!(respond(&mut state, order[0], busy(&first.1)).is_empty());

    // The link is given up, as a `Terminated` of the peer leaves it.
    let key = LinkKey::new(topic_t(), id(order[0]), LinkKind::Relay);
    state.upstream.remove(&key);
    state.downstream.remove(&key);
    // The wait runs out at the sixth tick; the round asks the other peer
    // then, and not before, since it still waits for the first.
    quiet(&mut state, START + 2, START + 5);
    assert_eq!(asked(&at(&mut state, START + 6)), [order[1]]);
    assert_eq!(pending_and_struck(&state), (1, 0));
}

/// The peers of `requests`.
fn asked_peers(requests: &[(u16, CatchUpRequest)]) -> Vec<u16> {
    requests.iter().map(|(to, _)| *to).collect()
}

// Two states: a peer whose allowance for the node is used up tells it
// `Busy`. The node waits as long as its own settings say an allowance
// needs, asks the same page again and is answered; the request for the
// second stretch finds the allowance short again, and is asked again in
// its turn.
#[test]
fn a_node_waits_for_a_peer_whose_allowance_is_used_up() {
    let settings = RecoveryConfig {
        serve_peer_capacity_bytes: crate::recovery::config::MIN_SERVE_PEER_CAPACITY_BYTES,
        ..regaining_in_four(1)
    };
    let mut serving = responder(1, settings.clone(), &[NODE, 2]);
    // The node's allowance at the peer: 262,656 bytes are 513 requests
    // that carry nothing.
    for request_id in 1..=513 {
        let effects = apply(
            &mut serving,
            Event::MessageReceived {
                from: id(NODE),
                message: Message::Recovery(RecoveryMessage::CatchUpRequest(CatchUpRequest {
                    request_id,
                    epoch: EpochIndex::new(EPOCH),
                    topic: topic_t(),
                    after: Some(PublisherId::new(PublicKey::new(vec![0xff; 32]))),
                })),
            },
        );
        assert_eq!(effects.len(), 1, "the fixture's request is answered");
    }
    let mut mesh = Mesh::of([(NODE, asker(settings, &[1])), (1, serving)]);
    let statuses = |mesh: &Mesh| -> Vec<ResponseStatus> {
        mesh.responses(1)
            .iter()
            .map(|response| response.status)
            .collect()
    };
    let bounds = |mesh: &Mesh| -> Vec<bool> {
        mesh.requests(NODE)
            .iter()
            .map(|(_, request)| request.after.is_some())
            .collect()
    };

    // The node is ticked before the peer in each slot. Its first request
    // finds nothing left.
    mesh.tick(START + 1);
    assert_eq!(statuses(&mesh), [ResponseStatus::Busy]);
    for slot in START + 2..=START + 5 {
        mesh.tick(slot);
        assert_eq!(mesh.requests(NODE).len(), 1, "slot {slot}");
    }
    // Five ticks brought the peer 640 bytes for the node: the request is
    // answered, and what is left does not cover the next.
    mesh.tick(START + 6);
    assert_eq!(
        statuses(&mesh),
        [
            ResponseStatus::Busy,
            ResponseStatus::Empty,
            ResponseStatus::Busy
        ]
    );
    assert_eq!(bounds(&mesh), [true, true, false]);
    assert!(mesh.rounds(NODE).is_empty());
    for slot in START + 7..=START + 10 {
        mesh.tick(slot);
        assert_eq!(mesh.requests(NODE).len(), 3, "slot {slot}");
    }
    mesh.tick(START + 11);
    assert_eq!(bounds(&mesh), [true, true, false, false]);
    assert_eq!(statuses(&mesh).last(), Some(&ResponseStatus::Empty));
    assert_eq!(mesh.rounds(NODE), [(1, 1)]);
}

// ---- what the application is told of a round -------------------------------

// Three peers answer: three asked, three answered, on the topic and in the
// epoch of the round.
#[test]
fn catch_up_completed_counts_the_peers_asked_and_those_that_answered() {
    let peers = [1, 2, 3];
    let mut mesh = Mesh::of(
        [(NODE, asker(RecoveryConfig::default(), &peers))]
            .into_iter()
            .chain(peers.map(|n| (n, responder(n, RecoveryConfig::default(), &[NODE])))),
    );
    mesh.tick(START + 1);
    assert_eq!(
        mesh.told_to(NODE),
        [AppNotification::CatchUpCompleted {
            topic: topic_t(),
            epoch: EpochIndex::new(EPOCH),
            asked: 3,
            answered: 3,
        }]
    );
    // Each peer was asked from just below the node's key and again from
    // the lowest key.
    assert_eq!(mesh.requests(NODE).len(), 6);
}

// One of the first three is silent: it is replaced when its time is up,
// and the round ends with four asked and three answered.
#[test]
fn a_silent_peer_is_counted_as_asked_and_not_as_answered() {
    let peers = [1, 2, 3, 4];
    let silent = walk(&SECRET, 0, &peers)[0];
    let mut mesh = Mesh::of(
        [(NODE, asker(RecoveryConfig::default(), &peers))]
            .into_iter()
            .chain(
                peers
                    .into_iter()
                    .filter(|n| *n != silent)
                    .map(|n| (n, responder(n, RecoveryConfig::default(), &[NODE]))),
            ),
    );
    for slot in START + 1..=START + 10 {
        mesh.tick(slot);
    }
    assert!(
        mesh.rounds(NODE).is_empty(),
        "two answered, one is waited for"
    );
    mesh.tick(START + 11);
    assert_eq!(mesh.rounds(NODE), [(4, 3)]);
}

// ---- the heads take the message path ---------------------------------------

/// Three of the nodes 4 to 7 in the order of their keys.
fn three_publishers() -> [u16; 3] {
    let ordered: Vec<u16> = by_key().into_iter().filter(|n| *n >= 4).collect();
    [ordered[0], ordered[1], ordered[2]]
}

// A head a peer returns is accepted like any message of a peer: the
// application is told of it, as brought by a catch-up answer of that
// peer, and it is sent on to the node's other peers, and not back.
#[test]
fn a_head_is_accepted_and_sent_on_as_a_message_of_the_peer_that_answered() {
    let [first, second, _] = three_publishers();
    let heads = [message(first, 3, b"one"), message(second, 0, b"two")];
    let mut state = asker_of_one(asking(1), &[1, 2, 3]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    let request = asks(&respond(&mut state, 1, nothing(&request))).remove(0).1;

    let effects = respond(
        &mut state,
        1,
        page(&request, ResponseStatus::Complete, &heads, None),
    );
    let told = deliveries(&effects);
    assert_eq!(told.len(), 2);
    for (delivery, head) in told.iter().zip(&heads) {
        assert_eq!(
            *delivery,
            Delivery {
                message: head.clone(),
                hash: hash_of(head),
                origin: Origin::Peer(id(1)),
                source: DeliverySource::CatchUp,
                late: false,
                conflicts_with: None,
                first_epoch: EpochIndex::new(EPOCH),
            }
        );
        assert!(store(&state).contains(&hash_of(head)));
    }
    let mut sent = forwards(&effects);
    sent.sort_by_key(|(to, sent)| (hash_of(sent), *to));
    let mut expected: Vec<(u16, SignedMessage)> = heads
        .iter()
        .flat_map(|head| [(2, head.clone()), (3, head.clone())])
        .collect();
    expected.sort_by_key(|(to, sent)| (hash_of(sent), *to));
    assert_eq!(sent, expected);
    assert_eq!(completed(&effects), [(1, 1)]);

    // The same heads again, from another peer in the next round: held.
    // Nothing is told and nothing sent.
    let mut state = asker(asking(2), &[1, 2]);
    let requests = asks(&at(&mut state, START + 1));
    let mut effects = Vec::new();
    for (to, request) in &requests {
        let again = asks(&respond(&mut state, *to, nothing(request)))
            .remove(0)
            .1;
        effects.push(respond(
            &mut state,
            *to,
            page(&again, ResponseStatus::Complete, &heads, None),
        ));
    }
    assert_eq!(delivered(&effects[0]), heads);
    assert!(delivered(&effects[1]).is_empty());
    assert!(forwards(&effects[1]).is_empty());
    assert_eq!(completed(&effects[1]), [(2, 2)]);
}

// A head whose publisher may not publish on the topic as the node sees
// the chain is dropped, and nobody is held to it: two nodes may see the
// chain at different points. The other heads of the response are taken,
// and the peer has answered.
#[test]
fn an_unauthorised_head_is_dropped_and_its_peer_is_not_held_to_it() {
    let [first, second, third] = three_publishers();
    let heads = [
        message(first, 1, b"one"),
        message(second, 1, b"not registered here"),
        message(third, 1, b"three"),
    ];
    // The peer holds all three. The node's snapshot leaves the second
    // publisher out.
    let mut serving = responder(1, RecoveryConfig::default(), &[NODE, 2]);
    hold(&mut serving, 2, &heads);
    let mut asking_node = idle_with(NODE, SECRET, asking(1), &[1]);
    cip_install(&mut asking_node, EPOCH, snapshot_leaving_out(second));
    link(&mut asking_node, &topic_t(), 1);
    let mut mesh = Mesh::of([(NODE, asking_node), (1, serving)]);

    mesh.tick(START + 1);
    let got: Vec<SignedMessage> = mesh
        .deliveries(NODE)
        .into_iter()
        .map(|delivery| delivery.message)
        .collect();
    assert_eq!(got, [heads[0].clone(), heads[2].clone()]);
    assert!(!store(mesh.node(NODE)).contains(&hash_of(&heads[1])));
    assert_eq!(mesh.rounds(NODE), [(1, 1)]);
    assert_eq!(pending_and_struck(mesh.node(NODE)), (0, 0));
    assert!(mesh.node(NODE).upstream.contains_key(&LinkKey::new(
        topic_t(),
        id(1),
        LinkKind::Relay
    )));
}

/// `message` with a signature that does not verify.
fn forged(message: &SignedMessage) -> SignedMessage {
    let mut bytes = message.signature.as_bytes().to_vec();
    bytes[5] ^= 0x40;
    SignedMessage {
        plain: message.plain.clone(),
        signature: crate::crypto::Signature::new(bytes),
    }
}

// A head whose signature does not verify ends the response: the link
// with the peer is given up, the peer is reported, and it is asked
// nothing more in this epoch. What the response held before the forged
// head was taken; what it holds after it is not looked at.
#[test]
fn a_forged_head_severs_the_link_and_strikes_the_peer() {
    let [first, second, third] = three_publishers();
    let good = message(first, 1, b"one");
    let unseen = message(third, 1, b"three");
    let heads = [
        good.clone(),
        forged(&message(second, 1, b"two")),
        unseen.clone(),
    ];
    let mut state = asker_of_one(asking(1), &[1, 2, 3]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    let request = asks(&respond(&mut state, 1, nothing(&request))).remove(0).1;
    let link_with_one = LinkKey::new(topic_t(), id(1), LinkKind::Relay);
    assert!(state.upstream.contains_key(&link_with_one));

    let (outcome, effects) = outcome_of(
        &mut state,
        1,
        page(&request, ResponseStatus::Complete, &heads, None),
    );
    assert_eq!(outcome, Err(DropCause::InvalidSignature));
    assert_eq!(delivered(&effects), std::slice::from_ref(&good));
    assert_eq!(
        misbehaved(&effects),
        [(id(1), topic_t(), "invalid_signature")]
    );
    assert_eq!(severed_kinds(&effects), [LinkKind::Relay]);
    assert!(!state.upstream.contains_key(&link_with_one));
    assert!(!state.downstream.contains_key(&link_with_one));
    assert!(store(&state).contains(&hash_of(&good)));
    assert!(!store(&state).contains(&hash_of(&unseen)));
    assert_eq!(pending_and_struck(&state), (0, 1));
    assert!(completed(&effects).is_empty(), "the peer has not answered");

    // The round goes on with the peers that are left, once it may ask
    // those the node did not select: five ticks after it began.
    quiet(&mut state, START + 2, START + 4);
    let next = asked(&at(&mut state, START + 5));
    assert_eq!(next.len(), 1);
    assert_ne!(next[0], 1);
}

// The same through `apply`, as a peer's message arrives.
#[test]
fn a_forged_head_is_reported_through_apply() {
    let [first, _, _] = three_publishers();
    let mut state = asker(asking(1), &[1]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    let request = asks(&respond(&mut state, 1, nothing(&request))).remove(0).1;
    let effects = respond(
        &mut state,
        1,
        page(
            &request,
            ResponseStatus::Complete,
            &[forged(&message(first, 0, b"x"))],
            None,
        ),
    );
    assert_eq!(
        misbehaved(&effects),
        [(id(1), topic_t(), "invalid_signature")]
    );
    assert_eq!(effects.len(), 1);
    assert_eq!(pending_and_struck(&state), (0, 1));
}

// ---- a response the node refuses ---------------------------------------------

/// A node with one peer, node 1, and the request for the second stretch
/// of that peer's walk, which begins at the lowest key.
fn asked_from_the_lowest() -> (NodeState, CatchUpRequest) {
    let mut state = asker_of_one(asking(1), &[1, 2]);
    let first = asks(&at(&mut state, START + 1)).remove(0).1;
    let second = asks(&respond(&mut state, 1, nothing(&first))).remove(0).1;
    assert_eq!(second.after, None);
    (state, second)
}

/// A node with one peer, node 1, and the request for a page that begins
/// at the key of `after`.
fn asked_above(after: &PublisherId) -> (NodeState, CatchUpRequest) {
    let (mut state, lowest) = asked_from_the_lowest();
    assert!(
        *after < publisher(NODE),
        "fixture: below where the walk began"
    );
    let effects = respond(
        &mut state,
        1,
        page(&lowest, ResponseStatus::Partial, &[], Some(after.clone())),
    );
    let request = asks(&effects).remove(0).1;
    assert_eq!(request.after.as_ref(), Some(after));
    (state, request)
}

/// Assert that `response` of node 1 is refused for its structure: the
/// response is dropped whole, the peer is struck and keeps its link, and
/// nobody is reported.
fn assert_refused(mut state: NodeState, response: CatchUpResponse, what: &str) {
    let held = store(&state).len();
    let (outcome, effects) = outcome_of(&mut state, 1, response);
    assert_eq!(outcome, Err(DropCause::MalformedResponse), "{what}");
    assert!(effects.is_empty(), "{what}");
    assert_eq!(store(&state).len(), held, "{what}");
    assert_eq!(pending_and_struck(&state), (0, 1), "{what}");
    assert!(
        state
            .upstream
            .contains_key(&LinkKey::new(topic_t(), id(1), LinkKind::Relay)),
        "{what}"
    );
}

/// Assert that `response` of node 1 is taken: the peer is not struck.
fn assert_taken(mut state: NodeState, response: CatchUpResponse, what: &str) -> Vec<Effect> {
    let (outcome, effects) = outcome_of(&mut state, 1, response);
    assert_eq!(outcome, Ok(()), "{what}");
    assert_eq!(pending_and_struck(&state).1, 0, "{what}");
    effects
}

// What a response may be is checked before a message of it is looked at.
// Each of these is refused whole, and its peer struck.
#[test]
fn a_response_that_is_not_what_a_response_may_be_strikes_its_peer() {
    let [first, second, third] = three_publishers();
    let one = message(first, 2, b"one");
    let two = message(second, 2, b"two");
    let three = message(third, 2, b"three");
    let ascending = [one.clone(), two.clone(), three.clone()];
    let refuse = |status, heads: &[SignedMessage], next, what: &str| {
        let (state, request) = asked_from_the_lowest();
        assert_refused(state, page(&request, status, heads, next), what);
    };
    let after_two = Some(publisher(second));

    // The control: the page the cases below are one step away from.
    let (state, request) = asked_from_the_lowest();
    let effects = assert_taken(
        state,
        page(&request, ResponseStatus::Complete, &ascending, None),
        "the control",
    );
    assert_eq!(delivered(&effects), ascending);

    refuse(
        ResponseStatus::Empty,
        &ascending[..1],
        None,
        "an empty response with a message",
    );
    refuse(
        ResponseStatus::Busy,
        &ascending[..1],
        None,
        "a busy response with a message",
    );
    refuse(
        ResponseStatus::Partial,
        &ascending,
        None,
        "a partial response that names no next page",
    );
    refuse(
        ResponseStatus::Complete,
        &ascending,
        Some(publisher(third)),
        "a complete response that names a next page",
    );
    refuse(
        ResponseStatus::Empty,
        &[],
        after_two.clone(),
        "an empty response that names a next page",
    );
    refuse(
        ResponseStatus::Complete,
        &[
            one.clone(),
            sign(second, plain(second, topic_u(), 2, b"two")),
        ],
        None,
        "a message of another topic",
    );
    refuse(
        ResponseStatus::Complete,
        &[two.clone(), one.clone()],
        None,
        "publishers in descending order",
    );
    refuse(
        ResponseStatus::Complete,
        &[one.clone(), two.clone(), message(first, 3, b"again")],
        None,
        "a publisher in two places",
    );
    refuse(
        ResponseStatus::Partial,
        &ascending,
        after_two.clone(),
        "a next page that begins below a publisher of this one",
    );
}

// Two messages of one publisher are two contents of one position, the
// lower hash first; no publisher has three. And a response carries at
// most 128 messages, counted before any is looked at.
#[test]
fn the_messages_of_one_publisher_are_one_or_a_pair() {
    let [first, second, third] = three_publishers();
    let one = message(first, 2, b"one");
    let two = message(second, 2, b"two");
    let three = message(third, 2, b"three");
    let refuse = |status, heads: &[SignedMessage], next, what: &str| {
        let (state, request) = asked_from_the_lowest();
        assert_refused(state, page(&request, status, heads, next), what);
    };
    let other = message(second, 2, b"another content");
    let (low, high) = if hash_of(&two) < hash_of(&other) {
        (two.clone(), other.clone())
    } else {
        (other.clone(), two.clone())
    };
    let (state, request) = asked_from_the_lowest();
    let effects = assert_taken(
        state,
        page(
            &request,
            ResponseStatus::Complete,
            &[one.clone(), low.clone(), high.clone(), three.clone()],
            None,
        ),
        "two contents of one position, in the order of their hashes",
    );
    assert_eq!(delivered(&effects).len(), 4);
    refuse(
        ResponseStatus::Complete,
        &[one.clone(), high.clone(), low.clone()],
        None,
        "two contents in the wrong order",
    );
    refuse(
        ResponseStatus::Complete,
        &[one.clone(), two.clone(), two.clone()],
        None,
        "one content twice",
    );
    refuse(
        ResponseStatus::Complete,
        &[two.clone(), message(second, 3, b"the next")],
        None,
        "two positions of one publisher",
    );
    refuse(
        ResponseStatus::Complete,
        &[low, high, message(second, 2, b"a third content")],
        None,
        "three messages of one publisher",
    );

    // More messages than a response may carry: counted before any is
    // looked at.
    let many = vec![one.clone(); MAX_HEAD_MESSAGES + 1];
    refuse(ResponseStatus::Complete, &many, None, "129 messages");
}

// The bound of the request is part of what a response may be: its first
// publisher lies above it, and so does the next page.
#[test]
fn a_page_lies_above_the_bound_of_its_request() {
    let below: Vec<u16> = by_key()
        .into_iter()
        .filter(|n| publisher(*n) < publisher(NODE))
        .collect();
    assert!(below.len() >= 2, "fixture: two keys below the node's");
    let (low, high) = (below[0], below[1]);
    let bound = publisher(high);

    let (state, request) = asked_above(&bound);
    assert_refused(
        state,
        page(
            &request,
            ResponseStatus::Complete,
            &[message(high, 0, b"at the bound")],
            None,
        ),
        "a head at the bound",
    );
    let (state, request) = asked_above(&bound);
    assert_refused(
        state,
        page(
            &request,
            ResponseStatus::Complete,
            &[message(low, 0, b"below the bound")],
            None,
        ),
        "a head below the bound",
    );
    let (state, request) = asked_above(&bound);
    assert_refused(
        state,
        page(&request, ResponseStatus::Partial, &[], Some(bound.clone())),
        "a next page at the bound: the walk would not move",
    );
    let (state, request) = asked_above(&bound);
    assert_refused(
        state,
        page(&request, ResponseStatus::Partial, &[], Some(publisher(low))),
        "a next page below the bound",
    );
}

// A partial page may hold no head, and its next page may begin above
// its last publisher: a peer names the last stream it looked at, whether
// it served it or not. Both are taken and the walk goes on from there.
#[test]
fn a_partial_page_without_a_head_is_a_valid_page() {
    let below = by_key()
        .into_iter()
        .find(|n| publisher(*n) < publisher(NODE))
        .expect("fixture: a key below the node's");

    // No head at all.
    let (state, request) = asked_from_the_lowest();
    let effects = assert_taken(
        state,
        page(
            &request,
            ResponseStatus::Partial,
            &[],
            Some(publisher(below)),
        ),
        "a partial page with no head",
    );
    assert_eq!(asks(&effects).remove(0).1.after, Some(publisher(below)));

    // The next page begins at the last publisher of this one.
    let head = message(below, 0, b"head");
    let (state, request) = asked_from_the_lowest();
    let effects = assert_taken(
        state,
        page(
            &request,
            ResponseStatus::Partial,
            std::slice::from_ref(&head),
            Some(publisher(below)),
        ),
        "a next page that begins at the last publisher",
    );
    assert_eq!(delivered(&effects), std::slice::from_ref(&head));
    assert_eq!(asks(&effects).remove(0).1.after, Some(publisher(below)));

    // The next page begins above the last publisher of this one.
    let mut above = publisher(below).as_public_key().as_bytes().to_vec();
    above[31] = above[31].wrapping_add(1);
    let above = PublisherId::new(PublicKey::new(above));
    assert!(
        above > publisher(below) && above < publisher(NODE),
        "fixture"
    );
    let (state, request) = asked_from_the_lowest();
    let effects = assert_taken(
        state,
        page(
            &request,
            ResponseStatus::Partial,
            std::slice::from_ref(&head),
            Some(above.clone()),
        ),
        "a next page that begins above the last publisher",
    );
    assert_eq!(asks(&effects).remove(0).1.after, Some(above));
}

// A struck peer is asked nothing more in the epoch, though the node
// holds its link: not in the round, and not in the rounds that follow.
// The next epoch begins without strikes.
#[test]
fn a_struck_peer_is_asked_nothing_more_in_the_epoch() {
    let settings = RecoveryConfig {
        retry_ticks: 20,
        ..asking(1)
    };
    let mut state = asker(settings, &[1]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    let (outcome, _) = outcome_of(
        &mut state,
        1,
        page(&request, ResponseStatus::Complete, &[], Some(publisher(1))),
    );
    assert_eq!(outcome, Err(DropCause::MalformedResponse));
    assert_eq!(pending_and_struck(&state), (0, 1));

    // The round ends with one asked and none answered, and no round
    // follows it while the only peer is struck.
    let mut ended = Vec::new();
    for slot in START + 2..=START + 99 {
        let effects = at(&mut state, slot);
        assert!(asks(&effects).is_empty(), "slot {slot}");
        ended.extend(completed(&effects));
    }
    assert_eq!(ended, [(1, 0)]);

    // A second peer appears: the rounds ask it, and never the struck one.
    let mut state = asker(
        RecoveryConfig {
            retry_ticks: 20,
            ..asking(2)
        },
        &[1, 2],
    );
    let requests = asks(&at(&mut state, START + 1));
    assert_eq!(requests.len(), 2);
    let of_one = requests
        .iter()
        .find(|(to, _)| *to == 1)
        .expect("node 1 is asked");
    let (outcome, _) = outcome_of(
        &mut state,
        1,
        page(&of_one.1, ResponseStatus::Busy, &[], Some(publisher(1))),
    );
    assert_eq!(outcome, Err(DropCause::MalformedResponse));
    assert_eq!(pending_and_struck(&state), (1, 1));
    let mut later = Vec::new();
    for slot in START + 2..=START + 99 {
        later.extend(asked(&at(&mut state, slot)));
    }
    assert!(!later.is_empty(), "the rounds that follow ask");
    assert!(later.iter().all(|peer| *peer == 2), "{later:?}");

    // The next epoch.
    enter(&mut state, EPOCH + 1, &[1, 2]);
    assert_eq!(pending_and_struck(&state), (0, 0));
    let mut next = asked(&at(&mut state, START + CIP_EPOCH_SLOTS + 1));
    next.sort_unstable();
    assert_eq!(next, [1, 2]);
}

// ---- a response nobody asked for ---------------------------------------------

// A response is taken only if it answers a request pending at the peer
// that sent it. Any other is dropped: nothing changes, nobody is struck,
// and the request it claims to answer stays pending.
#[test]
fn a_response_that_answers_no_request_of_its_peer_changes_nothing() {
    // A head under the node's own key: the first page of a walk begins
    // just below it.
    let head = message(NODE, 0, b"head");
    let mut state = asker_of_one(asking(1), &[1, 2]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    let complete = |request_id: u64| CatchUpResponse {
        request_id,
        status: ResponseStatus::Complete,
        heads: vec![head.clone()],
        next: None,
    };
    let unsolicited = |state: &mut NodeState, from: u16, response: CatchUpResponse, what: &str| {
        let before = state.status();
        let (outcome, effects) = outcome_of(state, from, response);
        assert_eq!(outcome, Err(DropCause::UnsolicitedResponse), "{what}");
        assert!(effects.is_empty(), "{what}");
        assert_eq!(state.status(), before, "{what}");
        assert!(!store(state).contains(&hash_of(&head)), "{what}");
    };

    unsolicited(
        &mut state,
        1,
        complete(request.request_id + 1),
        "an id the node did not give",
    );
    unsolicited(&mut state, 1, complete(0), "the id zero");
    unsolicited(
        &mut state,
        2,
        complete(request.request_id),
        "the id of a request to another peer",
    );
    unsolicited(
        &mut state,
        5,
        complete(request.request_id),
        "a node the state holds no link with",
    );
    assert_eq!(pending_and_struck(&state), (1, 0));

    // The request is still answered by its peer, once.
    let effects = respond(&mut state, 1, complete(request.request_id));
    assert_eq!(delivered(&effects), std::slice::from_ref(&head));
    let (outcome, _) = outcome_of(&mut state, 1, complete(request.request_id));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));
    assert_eq!(pending_and_struck(&state).1, 0);
}

// A response that comes after its request's time is up answers nothing.
#[test]
fn a_response_that_comes_too_late_answers_nothing() {
    let mut state = asker(asking(1), &[1]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    quiet(&mut state, START + 2, START + 10);
    assert_eq!(pending_and_struck(&state), (1, 0));
    at(&mut state, START + 11);
    assert_eq!(pending_and_struck(&state), (0, 0));
    let (outcome, effects) = outcome_of(&mut state, 1, nothing(&request));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));
    assert!(effects.is_empty());
}

// A state in the prototype profile keeps no record of requests and takes
// no response.
#[test]
fn a_prototype_state_takes_no_response() {
    let mut state = node_state("self", HashSet::from([topic("t1")]));
    let (outcome, effects) = receive_recovery(
        &mut state,
        &peer("other"),
        RecoveryMessage::CatchUpResponse(CatchUpResponse {
            request_id: 1,
            status: ResponseStatus::Empty,
            heads: Vec::new(),
            next: None,
        }),
    );
    assert_eq!(outcome, Err(DropCause::RecoveryDisabled));
    assert!(effects.is_empty());
}

// ---- the numbering of the node's own publications --------------------------

// A node that has not published on a stream in this process numbers
// nothing on it until a round on the topic ended with a peer's answer:
// it cannot tell a stream it never published on from one it published on
// before it was restarted. With the answer, and nothing known of the
// stream, it begins at zero.
#[test]
fn a_node_numbers_nothing_until_a_round_was_answered() {
    let mut mesh = Mesh::of([
        (NODE, asker(asking(1), &[1])),
        (1, responder(1, RecoveryConfig::default(), &[NODE])),
    ]);
    assert_eq!(mesh.publish(NODE, b"too early").0, pending());

    mesh.tick(START + 1);
    assert_eq!(mesh.rounds(NODE), [(1, 1)]);
    let (outcome, made) = mesh.publish(NODE, b"first");
    let made = made.expect("accepted");
    assert!(
        matches!(
            outcome,
            PublishOutcome::Accepted {
                sequence: 0,
                forwarded_to: 1,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(made.plain.parent_hash, None);
    // The peer accepted it.
    assert_eq!(
        mesh.deliveries(1)
            .into_iter()
            .map(|delivery| delivery.message)
            .collect::<Vec<_>>(),
        [made]
    );
}

// A stream the node published on in this process continues, whatever the
// rounds say: an install begins a round that nobody has answered yet,
// and the node's next publication follows its last.
#[test]
fn a_known_cursor_does_not_wait_for_a_round() {
    let mut state = asker(asking(1), &[1]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    assert_eq!(
        completed(&answer_with_nothing(&mut state, 1, &request)),
        [(1, 1)]
    );
    let (sequence, first) = accepted(publish_local(&mut state, b"first"));
    assert_eq!(sequence, 0);

    // The next epoch, with no peer at all.
    enter(&mut state, EPOCH + 1, &[]);
    let (sequence, second) = accepted(publish_local(&mut state, b"second"));
    assert_eq!(sequence, 1);
    assert_eq!(second.plain.parent_hash, Some(hash_of(&first)));
}

// What the node knows of a topic it keeps while it subscribes to it: a
// topic it left and came back to is one it has to ask about again.
#[test]
fn what_a_round_said_of_a_topic_is_forgotten_when_the_node_leaves_it() {
    let mut state = idle_with(NODE, SECRET, asking(1), &[1]);
    enter_both(&mut state, EPOCH);
    for (to, request) in asks(&at(&mut state, START + 1)) {
        answer_with_nothing(&mut state, to, &request);
    }
    // An epoch on the first topic alone, and then on both again.
    enter(&mut state, EPOCH + 1, &[1]);
    enter_both(&mut state, EPOCH + 2);

    // The first topic was subscribed to throughout; the second was not.
    assert_eq!(accepted(publish_on(&mut state, topic_t(), b"kept")).0, 0);
    assert_eq!(publish_on(&mut state, topic_u(), b"left").0, pending());
}

// No peer answers: the node keeps refusing, round after round. A node
// whose operator states that its keys never published in the deployment
// begins at zero once a round has ended, and not before.
#[test]
fn fresh_start_gives_sequence_zero_once_a_round_has_ended_unanswered() {
    // Without the setting.
    let mut state = asker(RecoveryConfig::default(), &[1]);
    for slot in START + 1..=START + 99 {
        at(&mut state, slot);
        assert_eq!(publish_local(&mut state, b"x").0, pending(), "slot {slot}");
    }

    // With it.
    let fresh = RecoveryConfig {
        fresh_start: true,
        ..RecoveryConfig::default()
    };
    let mut state = asker(fresh.clone(), &[1]);
    assert_eq!(publish_local(&mut state, b"x").0, pending());
    let mut ended = Vec::new();
    for slot in START + 1..=START + 14 {
        ended.extend(completed(&at(&mut state, slot)));
        assert_eq!(publish_local(&mut state, b"x").0, pending(), "slot {slot}");
    }
    assert!(ended.is_empty());
    // The one peer's time was up at the eleventh tick, and the links have
    // had their time: the round ends unanswered.
    assert_eq!(completed(&at(&mut state, START + 15)), [(1, 0)]);
    let (sequence, first) = accepted(publish_local(&mut state, b"first"));
    assert_eq!(sequence, 0);
    assert_eq!(first.plain.parent_hash, None);

    // The same for a node that has no link at all.
    let mut alone = asker(fresh, &[]);
    for slot in START + 1..=START + 14 {
        at(&mut alone, slot);
        assert_eq!(publish_local(&mut alone, b"x").0, pending(), "slot {slot}");
    }
    assert_eq!(completed(&at(&mut alone, START + 15)), [(0, 0)]);
    assert_eq!(accepted(publish_local(&mut alone, b"first")).0, 0);
}

// A peer holds messages under the node's key: the node learns the head
// of its stream in the round, and its next publication follows that head
// and names it as its parent.
#[test]
fn a_known_head_gives_head_plus_one_with_its_hash_as_the_parent() {
    let chain = chained(NODE, 5);
    let mut serving = responder(1, RecoveryConfig::default(), &[NODE, 2]);
    hold(&mut serving, 2, &chain);
    let mut mesh = Mesh::of([(NODE, asker(asking(1), &[1])), (1, serving)]);
    assert_eq!(mesh.publish(NODE, b"too early").0, pending());

    mesh.tick(START + 1);
    assert_eq!(mesh.rounds(NODE), [(1, 1)]);
    // The head came in the first page, as the first message.
    assert_eq!(mesh.responses(1)[0].heads[0], chain[4]);

    let (outcome, made) = mesh.publish(NODE, b"the sixth");
    let made = made.expect("accepted");
    assert!(
        matches!(outcome, PublishOutcome::Accepted { sequence: 5, .. }),
        "{outcome:?}"
    );
    assert_eq!(made.plain.sequence, 5);
    assert_eq!(made.plain.parent_hash, Some(hash_of(&chain[4])));
    // The peer takes it as the continuation of the stream it holds.
    let at_the_peer = mesh.told_to(1);
    assert_eq!(at_the_peer.len(), 1, "{at_the_peer:?}");
    assert!(matches!(&at_the_peer[0],
        AppNotification::Delivered(delivery) if delivery.message == made));
}

// A peer holds two messages at the head of the node's stream: somebody
// signed two contents with the node's key. The node cannot continue the
// stream, and says so.
#[test]
fn two_heads_under_the_nodes_key_block_its_publications() {
    let chain = chained(NODE, 3);
    let other = sign(
        NODE,
        PlainMessage {
            parent_hash: Some(hash_of(&chain[1])),
            ..plain(NODE, topic_t(), 2, b"another third")
        },
    );
    let mut serving = responder(1, RecoveryConfig::default(), &[NODE, 2]);
    hold(&mut serving, 2, &chain);
    hold(&mut serving, 2, std::slice::from_ref(&other));
    let mut mesh = Mesh::of([(NODE, asker(asking(1), &[1])), (1, serving)]);

    mesh.tick(START + 1);
    assert_eq!(mesh.rounds(NODE), [(1, 1)]);
    assert_eq!(mesh.responses(1)[0].heads.len(), 2, "both contents");
    assert_eq!(
        mesh.publish(NODE, b"a fourth").0,
        PublishOutcome::Rejected(PublishRejection::Blocked(PublishBlocked::OwnEquivocation))
    );
    // And it stays so in the rounds that follow.
    for slot in START + 2..=START + 99 {
        mesh.tick(slot);
    }
    assert_eq!(
        mesh.publish(NODE, b"a fourth").0,
        PublishOutcome::Rejected(PublishRejection::Blocked(PublishBlocked::OwnEquivocation))
    );
}

// Two nodes, each asking the other. One publishes, is restarted without
// its record of the stream, learns the head of its own stream from the
// other and continues the sequence, which the other accepts as one
// stream without a gap or a conflict.
#[test]
fn a_node_restarted_without_its_cursor_learns_its_head_and_continues() {
    let fresh = |n: u16, peer: u16| asker_as(n, asking(1), &[peer]);
    let mut mesh = Mesh::of([(NODE, fresh(NODE, 1)), (1, fresh(1, NODE))]);
    mesh.tick(START + 1);
    assert_eq!(mesh.rounds(NODE), [(1, 1)]);
    assert_eq!(mesh.rounds(1), [(1, 1)]);

    let mut published = Vec::new();
    for payload in [b"zero", b"one ", b"two "] {
        let (outcome, made) = mesh.publish(NODE, payload);
        assert!(matches!(outcome, PublishOutcome::Accepted { .. }));
        published.push(made.expect("accepted"));
    }
    assert_eq!(published[2].plain.sequence, 2);
    assert_eq!(mesh.deliveries(1).len(), 3);

    // The node is restarted: a state that knows nothing, in the same
    // epoch, with the link formed again.
    mesh.nodes.insert(NODE, fresh(NODE, 1));
    assert_eq!(mesh.publish(NODE, b"again").0, pending());
    mesh.tick(START + 2);
    assert_eq!(mesh.rounds(NODE), [(1, 1), (1, 1)]);
    let learnt: Vec<SignedMessage> = mesh
        .deliveries(NODE)
        .into_iter()
        .filter(|delivery| delivery.source == DeliverySource::CatchUp)
        .map(|delivery| delivery.message)
        .collect();
    assert_eq!(learnt, [published[2].clone()]);

    let (outcome, made) = mesh.publish(NODE, b"three");
    let made = made.expect("accepted");
    assert!(
        matches!(outcome, PublishOutcome::Accepted { sequence: 3, .. }),
        "{outcome:?}"
    );
    assert_eq!(made.plain.parent_hash, Some(hash_of(&published[2])));

    // The other node: four deliveries of one stream, and nothing else
    // about it. No gap, no conflict, no second content.
    let stream: Vec<&AppNotification> = mesh
        .told_to(1)
        .iter()
        .filter(|notification| !matches!(notification, AppNotification::CatchUpCompleted { .. }))
        .collect();
    assert_eq!(stream.len(), 4, "{stream:?}");
    for (notification, expected) in stream.iter().zip(published.iter().chain([&made])) {
        assert!(matches!(notification,
            AppNotification::Delivered(delivery)
                if delivery.message == *expected && delivery.conflicts_with.is_none()));
    }
}

// A node that published on a stream finds, in a later round, that the
// stream reaches further at a peer: somebody else signs with its key. A
// message above its own last blocks its next publication when it is
// accepted, and when the round has ended with the peer's answer the node
// continues after the head it found.
#[test]
fn a_cursor_that_is_behind_follows_the_head_a_round_finds() {
    let mut serving = responder(1, RecoveryConfig::default(), &[NODE, 2]);
    let mut state = asker(refreshing(1), &[1]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    answer_with_nothing(&mut state, 1, &request);
    let (_, own) = accepted(publish_local(&mut state, b"mine"));

    // Elsewhere the stream went on for two more messages.
    let mut chain = vec![own];
    for sequence in 1..=2 {
        let next = PlainMessage {
            parent_hash: chain.last().map(hash_of),
            ..plain(NODE, topic_t(), sequence, b"elsewhere")
        };
        chain.push(sign(NODE, next));
    }
    hold(&mut serving, 2, &chain);
    let mut mesh = Mesh::of([(NODE, state), (1, serving)]);

    // The round that follows the answered one, twenty ticks later.
    for slot in START + 2..=START + 21 {
        mesh.tick(slot);
    }
    assert_eq!(mesh.rounds(NODE), [(1, 1)]);
    let (outcome, made) = mesh.publish(NODE, b"after the head");
    let made = made.expect("accepted");
    assert!(
        matches!(outcome, PublishOutcome::Accepted { sequence: 3, .. }),
        "{outcome:?}"
    );
    assert_eq!(made.plain.parent_hash, Some(hash_of(&chain[2])));
}

// Between the acceptance of a message above the node's own last and the
// end of the round the node does not publish: it does not know yet how
// far the stream reaches.
#[test]
fn a_message_above_the_nodes_last_blocks_until_the_round_has_ended() {
    let mut state = asker(refreshing(1), &[1]);
    let request = asks(&at(&mut state, START + 1)).remove(0).1;
    answer_with_nothing(&mut state, 1, &request);
    let (_, own) = accepted(publish_local(&mut state, b"mine"));
    let above = sign(
        NODE,
        PlainMessage {
            parent_hash: Some(hash_of(&own)),
            ..plain(NODE, topic_t(), 1, b"elsewhere")
        },
    );
    quiet(&mut state, START + 2, START + 20);
    let refresh = asks(&at(&mut state, START + 21)).remove(0).1;

    // The page is not the peer's last: the round is not over.
    let effects = respond(
        &mut state,
        1,
        page(
            &refresh,
            ResponseStatus::Partial,
            std::slice::from_ref(&above),
            Some(publisher(NODE)),
        ),
    );
    assert_eq!(delivered(&effects), std::slice::from_ref(&above));
    let last = asks(&effects).remove(0).1;
    assert_eq!(
        publish_local(&mut state, b"in between").0,
        PublishOutcome::Rejected(PublishRejection::Blocked(PublishBlocked::OwnEquivocation))
    );

    let effects = respond(&mut state, 1, nothing(&last));
    assert_eq!(completed(&effects), [(1, 1)]);
    let (sequence, next) = accepted(publish_local(&mut state, b"after"));
    assert_eq!(sequence, 2);
    assert_eq!(next.plain.parent_hash, Some(hash_of(&above)));
}
