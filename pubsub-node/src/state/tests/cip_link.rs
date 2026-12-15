//! The link handshake of the CIP profile, through `apply`.
//!
//! The states are built by [`cip_state`]: real Ed25519 keys and a topic
//! given by its identifier. The node's membership and its epoch come from
//! the epochs it installs, each from a snapshot of the registries
//! ([`on_topic`], [`enters`]); the fixtures' first epoch has index zero. A
//! message is delivered as the network would deliver it, with the sender
//! it authenticated beside it.
//!
//! What a test reads back is the state and the effects. A reply is only
//! counted as one if it is a link message from the node, at the index of its
//! epoch, whose signature verifies for the peer it is sent to (see
//! [`link_sends`]).

use std::sync::{Mutex, OnceLock};

use proptest::prelude::*;

use super::super::*;
use super::*;
use crate::cip;
use crate::crypto::{Signature, VerifyError};
use crate::strategies::config::CipStrategyParams;
use crate::strategies::view::NodeView;

/// The node under test is node 0; its peers are numbered from 1.
const NODE: u16 = 0;

/// How many numbered nodes the tests draw on.
const CAST: u16 = 48;

/// An Ed25519 signer that remembers what it signed.
///
/// An Ed25519 signature is a function of the key and the message, so a
/// remembered signature is the signature. The tests sign the same few
/// messages many times over, and without optimisation each signature costs
/// milliseconds.
pub(super) struct RememberingSigner {
    inner: Ed25519Signer,
    signed: Mutex<HashMap<Vec<u8>, Signature>>,
}

impl Signer for RememberingSigner {
    fn public_key(&self) -> PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Signature {
        let mut signed = self.signed.lock().expect("not poisoned");
        signed
            .entry(msg.to_vec())
            .or_insert_with(|| self.inner.sign(msg))
            .clone()
    }
}

/// The Ed25519 verifier, remembering its verdicts.
///
/// A verdict is a function of the key, the message and the signature, all
/// three of which are the key it is remembered under: the first time a
/// triple is seen it is verified by [`Ed25519Verifier`], and that verdict is
/// the one given from then on.
struct RememberingVerifier {
    verdicts: Mutex<HashMap<Verified, bool>>,
}

/// What a verdict is remembered under: the key, the message, the signature.
type Verified = (PublicKey, Vec<u8>, Vec<u8>);

impl Verifier for RememberingVerifier {
    fn verify(&self, key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), VerifyError> {
        let mut verdicts = self.verdicts.lock().expect("not poisoned");
        let valid = *verdicts
            .entry((key.clone(), msg.to_vec(), sig.as_bytes().to_vec()))
            .or_insert_with(|| Ed25519Verifier.verify(key, msg, sig).is_ok());
        if valid {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}

/// The one remembering verifier of the tests.
fn remembering_verifier() -> Arc<RememberingVerifier> {
    static VERIFIER: OnceLock<Arc<RememberingVerifier>> = OnceLock::new();
    Arc::clone(VERIFIER.get_or_init(|| {
        Arc::new(RememberingVerifier {
            verdicts: Mutex::new(HashMap::new()),
        })
    }))
}

/// The remembering verifier, for the states another file builds for its
/// own properties.
pub(super) fn shared_verifier() -> Arc<dyn Verifier> {
    remembering_verifier()
}

/// One numbered node: its signer and its identity.
pub(super) struct Member {
    pub(super) signer: Arc<RememberingSigner>,
    pub(super) id: PeerId,
}

/// The numbered nodes, made once: deriving a key from its seed is the
/// costly part of a signer.
fn cast() -> &'static [Member] {
    static CAST_MEMBERS: OnceLock<Vec<Member>> = OnceLock::new();
    CAST_MEMBERS.get_or_init(|| {
        (0..CAST)
            .map(|n| Member {
                signer: Arc::new(RememberingSigner {
                    inner: cip_signer(n),
                    signed: Mutex::new(HashMap::new()),
                }),
                id: cip_node(n),
            })
            .collect()
    })
}

pub(super) fn member(n: u16) -> &'static Member {
    &cast()[usize::from(n)]
}

/// The identity of node `n`.
pub(super) fn id(n: u16) -> PeerId {
    member(n).id.clone()
}

/// The raw key of node `n`.
fn key(n: u16) -> [u8; 32] {
    *member(n).id.ed25519_bytes().expect("a 32-byte key")
}

/// The topic every test here is on.
const TOPIC_ID: [u8; 32] = [0x77; 32];

pub(super) fn topic_t() -> TopicId {
    TopicId::from_id(TOPIC_ID)
}

pub(super) fn link_key(n: u16) -> LinkKey {
    LinkKey::new(topic_t(), id(n), LinkKind::Relay)
}

/// Symmetric relay strategies for the node, built by hand so that a test
/// states each knob: how many of the gate's survivors the node dials
/// (`None`: all of them, `Some(0)`: nobody), the bucket count of the gate on
/// both seams (`None`: no gate), and the admission budget (`None`: no
/// bound).
pub(super) fn strategies(
    pick: Option<usize>,
    buckets: Option<usize>,
    budget: Option<usize>,
) -> NodeStrategies {
    let dial = Selection::new(id(NODE), [0x33; 32])
        .with_symmetric(true)
        .with_bucket_count(buckets)
        .with_pick_count(pick);
    let accept = UnifiedAcceptance::new(id(NODE))
        .with_symmetric(true)
        .with_gate(buckets)
        .with_accept_cap(budget);
    NodeStrategies::relay_only(Arc::new(dial), Arc::new(accept)).with_symmetric_edges(true)
}

/// The picks of a [`Picking`] selection, which a test may change at any
/// time.
type Picks = Arc<Mutex<BTreeSet<PeerId>>>;

/// A selection that picks, on every topic the node subscribes to, the
/// members among the peers it was told and no other. It lets a test say
/// which peers of a topic the node selects itself and which it does not,
/// by their numbers, where [`Selection`] draws them.
struct Picking(Picks);

impl ConnectionStrategy for Picking {
    fn expected_links(&self, view: &NodeView<'_>) -> BTreeSet<(PeerId, TopicId)> {
        let picks = self.0.lock().expect("not poisoned");
        view.subscriptions
            .iter()
            .flat_map(|topic| {
                view.candidates_for(topic)
                    .filter(|peer| picks.contains(*peer))
                    .map(move |peer| (peer.clone(), topic.clone()))
            })
            .collect()
    }
}

/// Symmetric relay strategies for a node that picks the peers numbered
/// `picks` where they are members, with no gate and the admission budget
/// given; and the handle by which a test changes the picks.
fn picking_with_handle(
    picks: impl IntoIterator<Item = u16>,
    budget: Option<usize>,
) -> (NodeStrategies, Picks) {
    let picks: Picks = Arc::new(Mutex::new(ids(picks)));
    let accept = UnifiedAcceptance::new(id(NODE))
        .with_symmetric(true)
        .with_accept_cap(budget);
    let set = NodeStrategies::relay_only(Arc::new(Picking(Arc::clone(&picks))), Arc::new(accept))
        .with_symmetric_edges(true);
    (set, picks)
}

/// Symmetric relay strategies for a node that picks the peers numbered
/// `picks` where they are members, whatever the gate says of them, and
/// admits by the gate at `buckets` buckets with no bound on admissions:
/// for a test that needs a dial the acceptance side would not have
/// granted.
pub(super) fn picking_gated(
    picks: impl IntoIterator<Item = u16>,
    buckets: usize,
) -> NodeStrategies {
    let picks: Picks = Arc::new(Mutex::new(ids(picks)));
    let accept = UnifiedAcceptance::new(id(NODE))
        .with_symmetric(true)
        .with_gate(Some(buckets));
    NodeStrategies::relay_only(Arc::new(Picking(picks)), Arc::new(accept))
        .with_symmetric_edges(true)
}

/// [`picking_with_handle`] for a test that leaves the picks as they are.
pub(super) fn picking(
    picks: impl IntoIterator<Item = u16>,
    budget: Option<usize>,
) -> NodeStrategies {
    picking_with_handle(picks, budget).0
}

/// The snapshot in which the topic is open and the nodes `0..=peers`, the
/// node under test among them, are active on it.
pub(super) fn topic_snapshot(peers: u16) -> RegistrySnapshot {
    snapshot_of(0..=peers)
}

/// The snapshot in which the topic is open and the nodes numbered
/// `members` are active on it.
pub(super) fn snapshot_of(members: impl IntoIterator<Item = u16>) -> RegistrySnapshot {
    cip_snapshot(
        members
            .into_iter()
            .map(|n| (id(n), cip_active([topic_t()]))),
        [(topic_t(), cip_open_topic())],
    )
}

/// The registry-stream events that put a prototype-profile node on the
/// topic with the peers `1..=peers`, and then the readiness signal.
fn stream_events(peers: u16) -> Vec<Event> {
    let mut events = vec![Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
        topic: topic_t(),
        publishers: BTreeSet::new(),
    })];
    for n in 0..=peers {
        events.push(Event::MembershipUpdate(MembershipEvent::Joined {
            node: id(n),
            topics: BTreeSet::from([topic_t()]),
        }));
    }
    events.push(Event::Synced);
    events
}

/// The node's state in the CIP profile, in epoch zero on the topic with
/// the peers `1..=peers`. The effects are those of the install: the
/// requests of the epoch's first dial pass.
pub(super) fn on_topic(strategies: NodeStrategies, peers: u16) -> (NodeState, Vec<Effect>) {
    on_topic_at(0, strategies, peers)
}

/// [`on_topic`] with `epoch` as the first epoch the node installs.
pub(super) fn on_topic_at(
    epoch: u64,
    strategies: NodeStrategies,
    peers: u16,
) -> (NodeState, Vec<Effect>) {
    let mut state = cip_state(NODE, strategies);
    let effects = enters(&mut state, epoch, peers);
    (state, effects)
}

/// The node installs `epoch` on the topic with the peers `1..=peers`.
/// The effects are those of the install.
pub(super) fn enters(state: &mut NodeState, epoch: u64, peers: u16) -> Vec<Effect> {
    cip_install(state, epoch, topic_snapshot(peers))
}

/// [`on_topic`] for a state that verifies with the remembering verifier
/// and signs with the node's remembering signer: for the properties, which
/// put the same messages to a state thousands of times.
pub(super) fn on_topic_remembering(
    strategies: NodeStrategies,
    peers: u16,
) -> (NodeState, Vec<Effect>) {
    let signer: Arc<dyn Signer> = Arc::clone(&member(NODE).signer) as Arc<dyn Signer>;
    let mut state = cip_state_with(remembering_verifier(), signer, strategies);
    let effects = enters(&mut state, 0, peers);
    (state, effects)
}

/// What a link message is signed for, beside what it carries.
#[derive(Clone)]
pub(super) struct Binding {
    pub(super) deployment: DeploymentId,
    pub(super) recipient: PeerId,
    pub(super) epoch: u64,
}

impl Binding {
    /// The binding the node accepts in the fixtures' first epoch: its own
    /// deployment, itself, index zero.
    pub(super) fn valid() -> Self {
        Self {
            deployment: cip_deployment(),
            recipient: id(NODE),
            epoch: 0,
        }
    }

    pub(super) fn at_epoch(epoch: u64) -> Self {
        Self {
            epoch,
            ..Self::valid()
        }
    }
}

/// A link message from node `emitter` carrying `action` at the epoch of
/// `binding`, signed by the emitter for that binding.
pub(super) fn link_message(
    emitter: u16,
    action: ConnectionAction,
    binding: &Binding,
) -> LinkMessage {
    let plain = PlainLink {
        emitter: id(emitter),
        action,
        epoch: EpochIndex::new(binding.epoch),
    };
    let preimage = plain
        .signed_bytes(&binding.deployment, &binding.recipient)
        .expect("the fixture's messages have a CIP form");
    let signature = member(emitter).signer.sign(&preimage);
    LinkMessage { plain, signature }
}

/// `message` as delivered by node `from`.
pub(super) fn delivered(from: u16, message: LinkMessage) -> Event {
    Event::MessageReceived {
        from: id(from),
        message: Message::Link(message),
    }
}

/// The four actions of the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Act {
    Request,
    Accepted,
    Terminated,
    Rejected,
}

pub(super) const ACTS: [Act; 4] = [Act::Request, Act::Accepted, Act::Terminated, Act::Rejected];

impl Act {
    pub(super) fn action(self) -> ConnectionAction {
        let topic = topic_t();
        match self {
            Self::Request => ConnectionAction::Request { topic },
            Self::Accepted => ConnectionAction::Accepted { topic },
            Self::Terminated => ConnectionAction::Terminated { topic },
            Self::Rejected => ConnectionAction::Rejected { topic },
        }
    }
}

/// A valid message of `act` from node `emitter` in the fixtures' first
/// epoch, delivered by the emitter.
pub(super) fn valid(emitter: u16, act: Act) -> Event {
    valid_at(0, emitter, act)
}

/// A valid message of `act` from node `emitter` at the index `epoch`,
/// delivered by the emitter.
pub(super) fn valid_at(epoch: u64, emitter: u16, act: Act) -> Event {
    delivered(
        emitter,
        link_message(emitter, act.action(), &Binding::at_epoch(epoch)),
    )
}

pub(super) fn request(emitter: u16) -> Event {
    valid(emitter, Act::Request)
}

pub(super) fn accepted(emitter: u16) -> Event {
    valid(emitter, Act::Accepted)
}

pub(super) fn terminated(emitter: u16) -> Event {
    valid(emitter, Act::Terminated)
}

pub(super) fn rejected(emitter: u16) -> Event {
    valid(emitter, Act::Rejected)
}

/// What a batch of effects sends, as `(to, action)`.
///
/// Every effect must be a link message from the node, at the index of its
/// epoch, whose signature verifies for the peer it is sent to in the node's
/// deployment: the message that peer would accept. Anything else fails the
/// test.
pub(super) fn link_sends(state: &NodeState, effects: &[Effect]) -> Vec<(PeerId, ConnectionAction)> {
    effects
        .iter()
        .map(|effect| {
            let Effect::Send {
                to,
                message: Message::Link(link),
            } = effect
            else {
                panic!("an effect that is not a link message");
            };
            assert_eq!(link.plain.emitter, state.self_id, "the emitter");
            assert_eq!(link.plain.epoch, state.epoch.index, "the epoch index");
            let preimage = link
                .plain
                .signed_bytes(&cip_deployment(), to)
                .expect("a sent link message has a CIP form");
            assert!(
                remembering_verifier()
                    .verify(state.self_id.as_public_key(), &preimage, &link.signature)
                    .is_ok(),
                "the signature, for the peer the message is sent to",
            );
            (to.clone(), link.plain.action.clone())
        })
        .collect()
}

/// A batch of effects without what the catch-up put into it: the requests
/// a round sends to a linked peer and the notification that a round ended.
/// A tick of the slot clock carries both beside the dial pass; the rounds
/// have their own tests (`cip_catch_up`).
pub(super) fn beside_catch_up(effects: Vec<Effect>) -> Vec<Effect> {
    effects
        .into_iter()
        .filter(|effect| {
            !matches!(
                effect,
                Effect::Send {
                    message: Message::Recovery(crate::recovery::RecoveryMessage::CatchUpRequest(_)),
                    ..
                } | Effect::Notify(AppNotification::CatchUpCompleted { .. })
            )
        })
        .collect()
}

/// The peers a batch of effects sends a `Request` on the topic to, and
/// nothing else.
pub(super) fn dialled(state: &NodeState, effects: &[Effect]) -> BTreeSet<PeerId> {
    link_sends(state, effects)
        .into_iter()
        .map(|(to, action)| {
            assert_eq!(action, Act::Request.action());
            to
        })
        .collect()
}

pub(super) fn is_reply(state: &NodeState, effects: &[Effect], to: u16, act: Act) -> bool {
    link_sends(state, effects) == vec![(id(to), act.action())]
}

/// Whether `effects` is the one report of an attributable violation by node
/// `peer` on the topic, marked as a handshake violation and not as a
/// severed link.
fn is_violation_by(effects: &[Effect], peer: u16) -> bool {
    matches!(
        effects,
        [report @ Effect::Misbehaved { peer: reported, topic, kind: LinkKind::Relay, .. }]
            if *reported == id(peer) && *topic == topic_t() && report.is_handshake_violation()
    )
}

/// Everything of a state a transition can change, for "nothing changed".
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    upstream: BTreeMap<LinkKey, LinkState>,
    downstream: BTreeMap<LinkKey, LinkState>,
    admitted: BTreeMap<TopicId, BTreeSet<PeerId>>,
    admitted_counts: BTreeMap<(TopicId, LinkKind), usize>,
    refused_dials: BTreeSet<(TopicId, PeerId)>,
    selected: BTreeSet<(TopicId, PeerId)>,
    epoch: EpochContext,
    epoch_status: EpochStatus,
    profile: Profile,
    subscriptions: BTreeSet<TopicId>,
    candidates: BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    registered_topics: BTreeMap<TopicId, TopicEntry>,
    registered_nodes: Arc<BTreeSet<PublicKey>>,
    synced: bool,
    received: usize,
    seen: usize,
}

pub(super) fn snapshot(state: &NodeState) -> Snapshot {
    Snapshot {
        upstream: state.upstream.clone(),
        downstream: state.downstream.clone(),
        admitted: state.admitted.clone(),
        admitted_counts: state.admitted_counts.clone(),
        refused_dials: state.refused_dials.clone(),
        selected: state.selected.clone(),
        epoch: state.epoch,
        epoch_status: state.epoch_status(),
        profile: state.profile,
        subscriptions: state.subscriptions.clone(),
        candidates: state.candidates.clone(),
        registered_topics: state
            .registered_topics
            .iter()
            .map(|(topic, entry)| (topic.clone(), entry.clone()))
            .collect(),
        registered_nodes: Arc::clone(&state.registered_nodes),
        synced: state.synced,
        received: state.received.len(),
        seen: state.seen.len(),
    }
}

impl Snapshot {
    /// This snapshot with the slot clock at `slot` and nothing else
    /// changed: what a state shows that only the clock moved.
    pub(super) fn with_clock_at(mut self, slot: Slot) -> Self {
        self.epoch_status.now = slot;
        self
    }

    /// This snapshot with the chain reader's status `status` and nothing
    /// else changed: what a state shows that only stored what the reader
    /// said of itself.
    pub(super) fn with_chain(mut self, status: ChainStatus) -> Self {
        self.epoch_status.chain = Some(status);
        self
    }
}

/// The peers admitted on the topic in this epoch.
pub(super) fn admitted(state: &NodeState) -> BTreeSet<PeerId> {
    state.admitted.get(&topic_t()).cloned().unwrap_or_default()
}

/// The count the acceptance strategy reads for the topic.
pub(super) fn admitted_count(state: &NodeState) -> usize {
    state.view().admitted_count(LinkKind::Relay, &topic_t())
}

/// Whether the node holds the link with node `n` in both directions.
pub(super) fn is_linked(state: &NodeState, n: u16) -> bool {
    state.upstream.get(&link_key(n)) == Some(&LinkState::Active)
        && state.downstream.get(&link_key(n)) == Some(&LinkState::Active)
}

/// Whether the node holds nothing for node `n`, in either direction.
pub(super) fn holds_nothing_for(state: &NodeState, n: u16) -> bool {
    !state.upstream.contains_key(&link_key(n)) && !state.downstream.contains_key(&link_key(n))
}

pub(super) fn ids(numbers: impl IntoIterator<Item = u16>) -> BTreeSet<PeerId> {
    numbers.into_iter().map(id).collect()
}

/// The peers the node selected on the topic in this epoch.
pub(super) fn selected(state: &NodeState) -> BTreeSet<PeerId> {
    state
        .selected
        .iter()
        .map(|(topic, peer)| {
            assert_eq!(*topic, topic_t());
            peer.clone()
        })
        .collect()
}

// ---- entering the CIP profile ----------------------------------------------

/// `NodeState::new` over the fixture's verifier and fan-out, for the tests
/// of `into_cip`.
fn prototype_state(
    self_id: PeerId,
    signer: Arc<dyn Signer>,
    strategies: NodeStrategies,
) -> NodeState {
    NodeState::new(
        self_id,
        BTreeSet::new(),
        0,
        Arc::new(Ed25519Verifier),
        signer,
        strategies,
        Arc::new(ForwardToAll),
    )
}

fn node_signer() -> Arc<dyn Signer> {
    Arc::new(cip_signer(NODE))
}

fn cip_parts() -> CipParts {
    CipParts {
        profile: CipProfile {
            deployment: cip_deployment(),
        },
        epoch: EpochConfig::default(),
        recovery: RecoveryConfig::default(),
        population: PopulationRange::ANY,
        local_signers: Vec::new(),
        verifiers: Vec::new(),
        restored: crate::recovery::RestoredRecovery::default(),
    }
}

#[test]
fn into_cip_puts_a_symmetric_ed25519_state_in_the_cip_profile() {
    let state = prototype_state(id(NODE), node_signer(), strategies(None, None, None));
    assert_eq!(state.profile, Profile::Prototype);

    let state = state.into_cip(cip_parts()).expect("fits the profile");
    let expected = Profile::Cip(CipProfile {
        deployment: cip_deployment(),
    });
    assert_eq!(state.profile, expected);
    assert_eq!(state.view().profile, expected);
    // It is in no epoch until it installs one.
    assert_eq!(state.epoch_context(), None);
}

#[test]
fn into_cip_takes_the_strategy_set_of_the_cip_profile() {
    let set = NodeStrategies::cip(CipStrategyParams {
        self_id: id(NODE),
        pick_count: 10,
        admission_budget: 23,
        selection_secret: cip_signer(NODE).selection_secret(),
    })
    .expect("a valid set");
    assert!(prototype_state(id(NODE), node_signer(), set)
        .into_cip(cip_parts())
        .is_ok());
}

#[test]
fn into_cip_refuses_relay_links_that_are_not_symmetric() {
    let directional = strategies(None, None, None).with_symmetric_edges(false);
    let refused = prototype_state(id(NODE), node_signer(), directional).into_cip(cip_parts());
    assert_eq!(refused.err(), Some(ProfileError::RequiresSymmetricLinks));
}

// The vocabulary switch alone does not make the links symmetric. An
// acceptance that is not symmetric compares its budget with the links still
// open: in the CIP profile, where a link is held in both directions, the
// node's own selections would spend the budget and a peer closing its link
// would restore it. Such a set is refused, with or without a budget or a
// gate.
#[test]
fn into_cip_refuses_an_acceptance_that_counts_the_links_still_open() {
    let directional = [
        UnifiedAcceptance::new(id(NODE)),
        UnifiedAcceptance::new(id(NODE)).with_accept_cap(Some(1)),
        UnifiedAcceptance::new(id(NODE)).with_gate(Some(2)),
    ];
    for accept in directional {
        let dial = Selection::new(id(NODE), [0x33; 32]).with_symmetric(true);
        let set =
            NodeStrategies::relay_only(Arc::new(dial), Arc::new(accept)).with_symmetric_edges(true);
        let refused = prototype_state(id(NODE), node_signer(), set).into_cip(cip_parts());
        assert_eq!(refused.err(), Some(ProfileError::RequiresSymmetricLinks));
    }
}

#[test]
fn into_cip_refuses_publisher_strategies() {
    let dial: Arc<dyn ConnectionStrategy> =
        Arc::new(Selection::new(id(NODE), [0; 32]).for_kind(LinkKind::Publisher));
    let accept: Arc<dyn ConnectionAcceptanceStrategy> =
        Arc::new(UnifiedAcceptance::new(id(NODE)).for_kind(LinkKind::Publisher));

    let cases = [
        (Some(Arc::clone(&dial)), None),
        (None, Some(Arc::clone(&accept))),
        (Some(dial), Some(accept)),
    ];
    for (publisher_connection, publisher_acceptance) in cases {
        let mut set = strategies(None, None, None);
        set.publisher_connection = publisher_connection;
        set.publisher_acceptance = publisher_acceptance;
        let refused = prototype_state(id(NODE), node_signer(), set).into_cip(cip_parts());
        assert_eq!(refused.err(), Some(ProfileError::PublisherLinksUnsupported));
    }
}

#[test]
fn into_cip_refuses_an_identity_that_is_not_an_ed25519_key() {
    // The identity point: 32 bytes, on the curve, of small order.
    let mut small_order = [0u8; 32];
    small_order[0] = 1;
    // 32 bytes that decode to no point of the curve.
    let mut off_curve = [0u8; 32];
    off_curve[0] = 2;

    let identities = [
        peer("node-a"),
        // An alias whose mock key is 32 bytes long, and whose 32 bytes
        // decode to no point of the curve. The length is not what refuses
        // it: a mock key of 32 bytes that do decode to a point is taken.
        peer("0123456789abcdef012345678"),
        PeerId::new(PublicKey::new(vec![7; 31])),
        PeerId::new(PublicKey::new(vec![7; 33])),
        PeerId::new(PublicKey::new(Vec::new())),
        PeerId::new(PublicKey::new(small_order.to_vec())),
        PeerId::new(PublicKey::new(off_curve.to_vec())),
    ];
    for identity in identities {
        let refused = prototype_state(
            identity.clone(),
            node_signer(),
            strategies(None, None, None),
        )
        .into_cip(cip_parts());
        assert_eq!(
            refused.err(),
            Some(ProfileError::IdentityNotEd25519),
            "{identity}",
        );
    }
}

// A state enters the CIP profile with nothing of what it held before. The
// topics, the members and the subscriptions the registry streams fed it,
// the links and the admission the prototype's handshake left, and its
// readiness are dropped: it is the state a fresh one becomes. In the CIP
// profile each of these is written by an install and by nothing else.
#[test]
fn into_cip_drops_what_the_registry_streams_and_the_prototype_handshake_left() {
    // The node dials node 1 and admits node 2: a pending dial, a link held
    // in both directions and one admission counted.
    let mut fed = on_topic_in_the_prototype_profile(picking([1], None), 3);
    apply(
        &mut fed,
        prototype_control(2, HandshakeKind::Symmetric, Act::Request),
    );
    assert!(fed.is_synced());
    assert_eq!(fed.subscriptions, BTreeSet::from([topic_t()]));
    assert!(fed.candidates.contains_key(&topic_t()));
    assert!(fed.is_registered(&topic_t()));
    assert_eq!(
        fed.upstream.get(&link_key(1)),
        Some(&LinkState::AwaitingAccept)
    );
    assert!(is_linked(&fed, 2));
    assert_eq!(admitted_count(&fed), 1);

    let fed = fed.into_cip(cip_parts()).expect("fits the profile");
    let fresh = prototype_state(id(NODE), node_signer(), picking([1], None))
        .into_cip(cip_parts())
        .expect("fits the profile");
    assert_eq!(snapshot(&fed), snapshot(&fresh));
    assert!(!fed.is_synced());
    assert!(fed.subscriptions.is_empty() && fed.candidates.is_empty());
    assert!(!fed.is_registered(&topic_t()));
    assert!(fed.upstream.is_empty() && fed.downstream.is_empty());
    assert_eq!(admitted_count(&fed), 0);

    // The subscriptions the constructor was given go the same way.
    let subscribed = NodeState::new(
        id(NODE),
        BTreeSet::from([topic_t()]),
        0,
        Arc::new(Ed25519Verifier),
        node_signer(),
        strategies(None, None, None),
        Arc::new(ForwardToAll),
    );
    assert_eq!(subscribed.subscriptions, BTreeSet::from([topic_t()]));
    let subscribed = subscribed.into_cip(cip_parts()).expect("fits the profile");
    assert!(subscribed.subscriptions.is_empty());
}

// ---- building ---------------------------------------------------------------

// The first dial pass of an epoch speaks the link vocabulary: one Request
// per selected peer, signed for that peer at the index of the node's epoch
// (`dialled` checks each), and a pending entry for each.
#[test]
fn the_dial_pass_sends_link_requests_signed_for_each_peer() {
    let (state, effects) = on_topic(strategies(None, None, None), 3);
    assert_eq!(dialled(&state, &effects), ids(1..=3));
    for n in 1..=3 {
        assert_eq!(
            state.upstream.get(&link_key(n)),
            Some(&LinkState::AwaitingAccept)
        );
        assert!(!state.downstream.contains_key(&link_key(n)));
    }
}

// A member whose identity is not a 32-byte key has no link message in the
// CIP profile: there are no bytes to sign for it. The dial pass asks the
// peers that have one and leaves nothing behind for the one that has not:
// no request, no pending dial, no selection, at the install's dial pass and
// at every pass after it.
#[test]
fn a_dial_with_no_cip_form_sends_nothing_and_leaves_no_pending_entry() {
    let alias = peer("node-a");
    let members = (0..=2)
        .map(id)
        .chain([alias.clone()])
        .map(|node| (node, cip_active([topic_t()])));
    let with_alias = cip_snapshot(members, [(topic_t(), cip_open_topic())]);
    let mut state = cip_state(NODE, strategies(None, None, None));
    let install = cip_install(&mut state, 0, with_alias);
    assert!(
        state.candidates_snapshot(&topic_t()).contains(&alias),
        "the strategy is shown the member"
    );

    let alias_key = LinkKey::new(topic_t(), alias, LinkKind::Relay);
    let passes = [
        install,
        apply(&mut state, Event::Heartbeat),
        apply(&mut state, Event::Heartbeat),
    ];
    for effects in passes {
        assert_eq!(dialled(&state, &effects), ids(1..=2));
        assert!(!state.upstream.contains_key(&alias_key));
        assert!(!state.downstream.contains_key(&alias_key));
        assert_eq!(state.upstream.len(), 2);
        assert_eq!(selected(&state), ids(1..=2));
    }
}

// A topic given by a name has no link message in the CIP profile either.
// A node subscribed to one dials nobody on it and holds nothing for it.
#[test]
fn a_dial_on_a_named_topic_sends_nothing_and_leaves_no_pending_entry() {
    let named = topic("t1");
    let on_a_name = cip_snapshot(
        (0..=2).map(|n| (id(n), cip_active([named.clone()]))),
        [(named.clone(), cip_open_topic())],
    );
    let mut state = cip_state(NODE, strategies(None, None, None));
    let install = cip_install(&mut state, 0, on_a_name);
    assert_eq!(state.subscriptions, BTreeSet::from([named.clone()]));
    assert_eq!(
        state
            .candidates_snapshot(&named)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        ids(1..=2),
        "the strategy is shown the members"
    );

    assert!(install.is_empty());
    for _ in 0..2 {
        assert!(apply(&mut state, Event::Heartbeat).is_empty());
        assert!(state.upstream.is_empty() && state.downstream.is_empty());
        assert!(state.selected.is_empty());
    }
}

// The messages a node builds carry the index of the epoch it is in.
#[test]
fn built_messages_carry_the_index_of_the_nodes_epoch() {
    let (mut state, install) = on_topic_at(5, strategies(None, None, None), 2);
    let passes = [install, apply(&mut state, Event::Heartbeat)];
    for effects in passes {
        assert_eq!(dialled(&state, &effects), ids(1..=2));
        for effect in &effects {
            let Effect::Send {
                message: Message::Link(link),
                ..
            } = effect
            else {
                panic!("not a link message");
            };
            assert_eq!(link.plain.epoch, EpochIndex::new(5));
        }
    }

    // A request at that index is answered at that index (`is_reply` checks
    // it); one at another index is not answered.
    let earlier = delivered(3, link_message(3, Act::Request.action(), &Binding::valid()));
    let (mut state, _) = on_topic_at(5, strategies(Some(0), None, None), 3);
    assert!(apply(&mut state, earlier).is_empty());
    let current = delivered(
        3,
        link_message(3, Act::Request.action(), &Binding::at_epoch(5)),
    );
    let effects = apply(&mut state, current);
    assert!(is_reply(&state, &effects, 3, Act::Accepted));
}

// A node that shuts down tells each peer it holds a link with, in the link
// vocabulary, and holds nothing afterwards.
#[test]
fn shutdown_sends_a_link_terminated_for_each_link() {
    let (mut state, _) = on_topic(strategies(Some(0), None, None), 3);
    apply(&mut state, request(1));
    apply(&mut state, request(2));
    // A dial of the node's own that is still pending is a link it holds.
    state
        .upstream
        .insert(link_key(3), LinkState::AwaitingAccept);

    let effects = apply(&mut state, Event::Shutdown);
    let sent = link_sends(&state, &effects);
    assert_eq!(
        sent.iter()
            .map(|(to, _)| to.clone())
            .collect::<BTreeSet<_>>(),
        ids(1..=3),
    );
    assert_eq!(sent.len(), 3, "one notice per link");
    assert!(sent
        .iter()
        .all(|(_, action)| *action == Act::Terminated.action()));
    assert!(state.upstream.is_empty() && state.downstream.is_empty());
}

// ---- the checks every message passes ----------------------------------------

/// A state in which a valid message of `act` from node 1 changes
/// something: a Request is granted, an Accepted completes a pending dial, a
/// Terminated removes a held link, a Rejected removes a pending dial and is
/// remembered.
pub(super) fn primed(act: Act) -> NodeState {
    primed_at(0, act)
}

/// [`primed`] for a node whose first epoch has the index `epoch`: the
/// state in which a valid message of `act` at that index changes
/// something.
pub(super) fn primed_at(epoch: u64, act: Act) -> NodeState {
    match act {
        Act::Request => on_topic_at(epoch, strategies(Some(0), None, None), 3).0,
        Act::Accepted | Act::Rejected => on_topic_at(epoch, strategies(None, None, None), 3).0,
        Act::Terminated => {
            let mut state = on_topic_at(epoch, strategies(Some(0), None, None), 3).0;
            apply(&mut state, valid_at(epoch, 1, Act::Request));
            state
        }
    }
}

/// Apply `event` to the state primed for `act` and require that nothing
/// changed. The effects are the caller's to judge.
fn changes_nothing(act: Act, event: Event) -> Vec<Effect> {
    let mut state = primed(act);
    let before = snapshot(&state);
    let effects = apply(&mut state, event);
    assert_eq!(snapshot(&state), before, "{act:?}");
    effects
}

// The control of the tests below: in the primed state the valid message of
// each action does change the state.
#[test]
fn a_valid_message_of_each_action_changes_the_primed_state() {
    for act in ACTS {
        let mut state = primed(act);
        let before = snapshot(&state);
        let effects = apply(&mut state, valid(1, act));
        assert_ne!(snapshot(&state), before, "{act:?}");
        match act {
            Act::Request => assert!(is_reply(&state, &effects, 1, Act::Accepted)),
            Act::Accepted | Act::Terminated | Act::Rejected => assert!(effects.is_empty()),
        }
    }
}

// Check 1a: the emitter a message carries must be the peer that delivered
// it. A valid message of node 1 delivered by node 2 (a replay by a third
// party: same recipient, same deployment, same epoch) changes nothing, and
// node 2 is reported.
#[test]
fn a_message_delivered_by_another_peer_than_its_emitter_is_dropped() {
    for act in ACTS {
        let relayed = delivered(2, link_message(1, act.action(), &Binding::valid()));
        let effects = changes_nothing(act, relayed);
        assert!(is_violation_by(&effects, 2), "{act:?}");
    }
}

// Check 1a comes before check 1b. A message that carries the node's own
// identity as emitter and is delivered by node 2 was not sent by its
// emitter: it changes nothing and node 2 is reported. Were the self check
// first, node 2 could deliver such messages without ever being reported.
#[test]
fn a_message_in_the_nodes_own_name_delivered_by_a_peer_is_reported() {
    for act in ACTS {
        let in_own_name = delivered(2, link_message(NODE, act.action(), &Binding::valid()));
        let effects = changes_nothing(act, in_own_name);
        assert!(is_violation_by(&effects, 2), "{act:?}");
    }
}

// Check 1b: the emitter must not be the node itself. A state no transition
// produces holds entries for the node's own identity, so that the check is
// what stands between the message and a change: without it the Accepted
// would complete the entry, the Terminated and the Rejected remove it. (A
// Request of the node's own is refused by the membership check as well.)
#[test]
fn a_message_emitted_by_the_node_itself_is_dropped() {
    for act in ACTS {
        let (mut state, _) = on_topic(strategies(Some(0), None, None), 3);
        match act {
            Act::Request => {}
            Act::Accepted | Act::Rejected => {
                state
                    .upstream
                    .insert(link_key(NODE), LinkState::AwaitingAccept);
            }
            Act::Terminated => {
                state.upstream.insert(link_key(NODE), LinkState::Active);
                state.downstream.insert(link_key(NODE), LinkState::Active);
            }
        }
        let before = snapshot(&state);
        let effects = apply(&mut state, valid(NODE, act));
        assert_eq!(snapshot(&state), before, "{act:?}");
        assert!(effects.is_empty(), "{act:?}");

        // Check 1b comes before check 1c: the node's own message with a
        // signature that does not verify is a self message, dropped without
        // a report, and not a signature failure of the node's own.
        let mut forged = link_message(NODE, act.action(), &Binding::valid());
        forged.signature = Signature::new(vec![0; 64]);
        let effects = apply(&mut state, delivered(NODE, forged));
        assert_eq!(snapshot(&state), before, "{act:?}");
        assert!(effects.is_empty(), "{act:?}");
    }
}

/// Check 1c for one message from node 1 that is otherwise valid: it changes
/// nothing and node 1 is reported.
fn fails_the_signature_check(act: Act, message: LinkMessage, what: &str) {
    let effects = changes_nothing(act, delivered(1, message));
    assert!(is_violation_by(&effects, 1), "{act:?}: {what}");
}

// Check 1c: a signature made for another recipient does not verify here.
#[test]
fn a_signature_made_for_another_recipient_is_refused() {
    for act in ACTS {
        let elsewhere = Binding {
            recipient: id(2),
            ..Binding::valid()
        };
        fails_the_signature_check(
            act,
            link_message(1, act.action(), &elsewhere),
            "another recipient",
        );
    }
}

// Check 1c: a signature made in another deployment does not verify here.
#[test]
fn a_signature_made_for_another_deployment_is_refused() {
    for act in ACTS {
        let mut hash = *cip_deployment().as_bytes();
        hash[27] ^= 0x01;
        let elsewhere = Binding {
            deployment: DeploymentId::from_script_hash(hash),
            ..Binding::valid()
        };
        fails_the_signature_check(
            act,
            link_message(1, act.action(), &elsewhere),
            "another deployment",
        );
    }
}

// Check 1c: the signature covers everything the message carries. A message
// signed at one epoch and carrying another, signed for one action or topic
// and carrying another, signed by another key, or with a signature of no
// valid shape, is refused.
#[test]
fn a_signature_that_does_not_cover_the_message_is_refused() {
    for act in ACTS {
        // Signed at epoch 1, carried as epoch 0, which is the node's.
        let mut message = link_message(1, act.action(), &Binding::at_epoch(1));
        message.plain.epoch = EpochIndex::ZERO;
        fails_the_signature_check(act, message, "another epoch signed");

        // Signed as another action.
        let other = ACTS[(ACTS.iter().position(|a| *a == act).expect("listed") + 1) % 4];
        let mut message = link_message(1, other.action(), &Binding::valid());
        message.plain.action = act.action();
        fails_the_signature_check(act, message, "another action signed");

        // Signed by node 2 in node 1's name.
        let mut message = link_message(2, act.action(), &Binding::valid());
        message.plain.emitter = id(1);
        fails_the_signature_check(act, message, "another key");

        // One bit of the signature changed; and no signature at all.
        let mut message = link_message(1, act.action(), &Binding::valid());
        let mut bytes = message.signature.as_bytes().to_vec();
        bytes[40] ^= 0x10;
        message.signature = Signature::new(bytes);
        fails_the_signature_check(act, message, "a changed signature");

        let mut message = link_message(1, act.action(), &Binding::valid());
        message.signature = Signature::new(Vec::new());
        fails_the_signature_check(act, message, "an empty signature");
    }

    // Signed for another topic. The topic carried is one the node is on, so
    // only the signature stands in the way.
    let other_topic = ConnectionAction::Request {
        topic: cip_topic(0x78),
    };
    let mut message = link_message(1, other_topic, &Binding::valid());
    message.plain.action = Act::Request.action();
    fails_the_signature_check(Act::Request, message, "another topic signed");
}

// Check 1c: a message with no CIP form has no bytes a signature could
// cover. A topic given by a name is refused, whatever is signed.
#[test]
fn a_message_with_no_cip_form_is_refused() {
    let named = ConnectionAction::Request { topic: topic("t1") };
    let plain = PlainLink {
        emitter: id(1),
        action: named,
        epoch: EpochIndex::ZERO,
    };
    let signature = member(1).signer.sign(b"whatever");
    let mut state = primed(Act::Request);
    let before = snapshot(&state);
    let effects = apply(&mut state, delivered(1, LinkMessage { plain, signature }));
    assert_eq!(snapshot(&state), before);
    assert!(matches!(
        effects.as_slice(),
        [report @ Effect::Misbehaved { peer, .. }]
            if *peer == id(1) && report.is_handshake_violation()
    ));
}

// The report of a handshake violation is told apart from the report of a
// severed link, which is what the same effect means on the message path:
// there the link that admitted a payload with a bad signature is removed,
// and its topic is one the node holds a link on.
#[test]
fn a_severed_link_is_not_reported_as_a_handshake_violation() {
    let mut state = state_subscribed(vec![topic("t1")]);
    with_active_upstream(&mut state, "b", "t1");
    let effects = apply(&mut state, tampered_payload_from("b", "t1", 1));
    assert!(matches!(
        effects.as_slice(),
        [report @ Effect::Misbehaved { .. }] if !report.is_handshake_violation()
    ));
    assert_eq!(upstream_state(&state, "b", "t1"), None, "severed");

    // A send is no report at all.
    let (state, dial) = on_topic(strategies(None, None, None), 1);
    assert_eq!(dialled(&state, &dial), ids([1]));
    assert!(dial.iter().all(|effect| !effect.is_handshake_violation()));
}

// Check 2: the epoch a message carries must be the node's. A message
// validly signed at another index changes nothing and is not misbehaviour:
// its emitter may simply be in another epoch.
#[test]
fn a_message_of_another_epoch_is_dropped() {
    for act in ACTS {
        for epoch in [1, 2, u64::MAX] {
            let other = delivered(1, link_message(1, act.action(), &Binding::at_epoch(epoch)));
            let effects = changes_nothing(act, other);
            assert!(effects.is_empty(), "{act:?} at {epoch}");
        }
    }

    // The node in epoch 3: the index before, the index after and the index
    // it started in are all refused, and its own is taken.
    for act in ACTS {
        for epoch in [0, 2, 4] {
            let mut state = primed_at(3, act);
            let before = snapshot(&state);
            let other = delivered(1, link_message(1, act.action(), &Binding::at_epoch(epoch)));
            assert!(apply(&mut state, other).is_empty(), "{act:?} at {epoch}");
            assert_eq!(snapshot(&state), before, "{act:?} at {epoch}");
        }
        let mut state = primed_at(3, act);
        let before = snapshot(&state);
        apply(&mut state, valid_at(3, 1, act));
        assert_ne!(snapshot(&state), before, "{act:?} at the node's epoch");
    }
}

// The order of the checks decides what a refusal reveals. A message that
// fails both the signature and the epoch is a signature failure: reported.
#[test]
fn the_signature_is_checked_before_the_epoch() {
    let mut message = link_message(1, Act::Request.action(), &Binding::at_epoch(1));
    message.signature = Signature::new(vec![0; 64]);
    let effects = changes_nothing(Act::Request, delivered(1, message));
    assert!(is_violation_by(&effects, 1));
}

// ---- Request ------------------------------------------------------------------

// A valid Request from a member is granted: the link is held in both
// directions, the reply is Accepted, and the peer is the one admission
// spent.
#[test]
fn a_valid_request_is_accepted_and_the_link_is_active() {
    let (mut state, dial) = on_topic(strategies(Some(0), None, Some(2)), 3);
    assert!(dial.is_empty(), "the node dials nobody");

    let effects = apply(&mut state, request(1));

    assert!(is_reply(&state, &effects, 1, Act::Accepted));
    assert!(is_linked(&state, 1));
    assert_eq!(admitted(&state), ids([1]));
    assert_eq!(admitted_count(&state), 1);
    assert!(state.refused_dials.is_empty());
}

// Once the budget is spent, a request from a peer the node did not select
// and has not admitted is answered Rejected: no link, nothing spent.
#[test]
fn a_request_over_the_budget_is_rejected() {
    let (mut state, _) = on_topic(strategies(Some(0), None, Some(2)), 4);
    for n in [1, 2] {
        let effects = apply(&mut state, request(n));
        assert!(is_reply(&state, &effects, n, Act::Accepted));
    }
    let before = snapshot(&state);

    for n in [3, 4, 3] {
        let effects = apply(&mut state, request(n));
        assert!(is_reply(&state, &effects, n, Act::Rejected), "{n}");
        assert!(holds_nothing_for(&state, n));
    }
    assert_eq!(snapshot(&state), before);
    assert_eq!(admitted(&state), ids([1, 2]));
    assert_eq!(admitted_count(&state), 2);
}

// A budget of zero admits nobody, and says so.
#[test]
fn a_budget_of_zero_rejects_every_admission() {
    let (mut state, _) = on_topic(strategies(Some(0), None, Some(0)), 2);
    for n in [1, 2] {
        let effects = apply(&mut state, request(n));
        assert!(is_reply(&state, &effects, n, Act::Rejected));
    }
    assert!(admitted(&state).is_empty());
    assert!(state.upstream.is_empty() && state.downstream.is_empty());
}

// A request that answers the node's own pending dial is a crossing: it is
// completed whatever the budget, and spends nothing.
#[test]
fn a_crossing_request_is_accepted_without_spending() {
    // Budget zero: nothing but a crossing can be granted.
    let (mut state, dial) = on_topic(strategies(None, None, Some(0)), 3);
    assert_eq!(dialled(&state, &dial), ids(1..=3));

    for n in 1..=3 {
        let effects = apply(&mut state, request(n));
        assert!(is_reply(&state, &effects, n, Act::Accepted), "{n}");
        assert!(is_linked(&state, n));
    }
    assert!(admitted(&state).is_empty());
    assert_eq!(admitted_count(&state), 0);

    // With a budget of one, three crossings leave it whole for the peer the
    // node did not select.
    let (mut state, _) = on_topic(picking(1..=3, Some(1)), 4);
    for n in 1..=3 {
        apply(&mut state, request(n));
    }
    let effects = apply(&mut state, request(4));
    assert!(is_reply(&state, &effects, 4, Act::Accepted));
    assert_eq!(admitted(&state), ids([4]));
}

// The peers the node asks in a dial pass are its selections of the epoch,
// and stay so whatever becomes of the dial: completed, refused or closed.
#[test]
fn the_peers_the_node_dials_are_its_selections_of_the_epoch() {
    let (mut state, dial) = on_topic(strategies(None, None, None), 3);
    assert_eq!(dialled(&state, &dial), ids(1..=3));
    assert_eq!(selected(&state), ids(1..=3));

    apply(&mut state, accepted(1));
    apply(&mut state, rejected(2));
    apply(&mut state, terminated(3));
    assert_eq!(selected(&state), ids(1..=3));

    // A member the node does not pick is not a selection, at the install
    // or at a later pass, which asks the one pick that is neither held nor
    // refused.
    let (mut state, dial) = on_topic(picking(1..=3, None), 4);
    assert_eq!(dialled(&state, &dial), ids(1..=3));
    apply(&mut state, accepted(1));
    apply(&mut state, rejected(2));
    apply(&mut state, terminated(3));
    let effects = apply(&mut state, Event::Heartbeat);
    assert_eq!(dialled(&state, &effects), ids([3]));
    assert_eq!(selected(&state), ids(1..=3));

    // A node that dials nobody selects nobody, and a peer it admits is not
    // a selection.
    let (mut state, _) = on_topic(strategies(Some(0), None, None), 2);
    apply(&mut state, request(1));
    assert!(state.selected.is_empty());
}

// A peer the node selected and that refused the node's dial is still the
// node's own selection. Its later Request is completed and spends nothing:
// the budget is whole for a peer the node did not select. Without this the
// peer would be charged, and the node never asks it again in the epoch.
#[test]
fn a_selected_peer_that_refused_the_dial_is_not_charged() {
    let (mut state, _) = on_topic(picking(1..=2, Some(1)), 3);
    apply(&mut state, rejected(2));
    for _ in 0..3 {
        apply(&mut state, Event::Heartbeat);
    }
    assert!(holds_nothing_for(&state, 2), "not asked again");

    let effects = apply(&mut state, request(2));
    assert!(is_reply(&state, &effects, 2, Act::Accepted));
    assert!(is_linked(&state, 2));
    assert!(admitted(&state).is_empty(), "the node's own selection");
    assert_eq!(admitted_count(&state), 0);

    let effects = apply(&mut state, request(3));
    assert!(is_reply(&state, &effects, 3, Act::Accepted));
    assert_eq!(admitted(&state), ids([3]));
}

// Admitting other peers cannot make the node refuse a peer it selected
// itself: with the budget spent on another peer, the selected peer that
// refused the dial, or closed it, is still completed.
#[test]
fn a_spent_budget_does_not_refuse_a_peer_the_node_selected() {
    let (mut state, _) = on_topic(picking(1..=3, Some(1)), 5);
    let effects = apply(&mut state, request(4));
    assert!(is_reply(&state, &effects, 4, Act::Accepted));
    assert_eq!(admitted(&state), ids([4]), "the budget is spent");

    // Peer 1 refused the dial; peer 2 closed the pending dial; peer 3
    // accepted it and then closed the link.
    apply(&mut state, rejected(1));
    apply(&mut state, terminated(2));
    apply(&mut state, accepted(3));
    apply(&mut state, terminated(3));
    for n in 1..=3 {
        assert!(holds_nothing_for(&state, n), "{n}");
        let effects = apply(&mut state, request(n));
        assert!(is_reply(&state, &effects, n, Act::Accepted), "{n}");
        assert!(is_linked(&state, n), "{n}");
    }
    assert_eq!(admitted(&state), ids([4]));
    assert_eq!(admitted_count(&state), 1);

    // The control: a peer the node did not select is refused.
    let effects = apply(&mut state, request(5));
    assert!(is_reply(&state, &effects, 5, Act::Rejected));
}

// A selection is of its epoch. A peer the node selected in the epoch
// before, and that the dial pass of the new epoch's install does not pick,
// is an admission like any other in the new epoch; the peers that pass
// picks are selections from the install on.
#[test]
fn a_new_epoch_forgets_the_nodes_selections() {
    let (set, picks) = picking_with_handle(1..=2, Some(0));
    let (mut state, _) = on_topic(set, 2);
    assert_eq!(selected(&state), ids(1..=2));

    *picks.lock().expect("not poisoned") = ids([2]);
    let dial = enters(&mut state, 1, 2);
    assert_eq!(dialled(&state, &dial), ids([2]));
    assert_eq!(selected(&state), ids([2]));

    let effects = apply(&mut state, valid_at(1, 1, Act::Request));
    assert!(is_reply(&state, &effects, 1, Act::Rejected));
    let effects = apply(&mut state, valid_at(1, 2, Act::Request));
    assert!(is_reply(&state, &effects, 2, Act::Accepted));
    assert!(admitted(&state).is_empty());
}

// A link is of its epoch. A dial that was pending and a link that was held
// when the epoch changed are gone after the install, whose dial pass asks
// every pick again; a Request for a link of the epoch before, from a peer
// the new pass does not pick, is an admission of the new epoch.
#[test]
fn a_link_of_the_epoch_before_is_not_held_in_the_new_epoch() {
    let (set, picks) = picking_with_handle(1..=2, Some(1));
    let (mut state, _) = on_topic(set, 3);
    // Held through the node's own dial, held through an admission, and a
    // dial still pending.
    apply(&mut state, accepted(1));
    apply(&mut state, request(3));
    assert!(is_linked(&state, 1) && is_linked(&state, 3));
    assert_eq!(admitted(&state), ids([3]));
    assert_eq!(
        state.upstream.get(&link_key(2)),
        Some(&LinkState::AwaitingAccept)
    );

    *picks.lock().expect("not poisoned") = ids([2]);
    let dial = enters(&mut state, 1, 3);
    assert_eq!(dialled(&state, &dial), ids([2]));
    assert!(holds_nothing_for(&state, 1) && holds_nothing_for(&state, 3));
    assert_eq!(state.downstream.len(), 0);
    assert!(admitted(&state).is_empty());
    assert_eq!(admitted_count(&state), 0);

    // The budget of one is whole again, and is spent by the first of the
    // two peers the node no longer selects.
    let effects = apply(&mut state, valid_at(1, 1, Act::Request));
    assert!(is_reply(&state, &effects, 1, Act::Accepted));
    assert_eq!(admitted(&state), ids([1]));
    let effects = apply(&mut state, valid_at(1, 3, Act::Request));
    assert!(is_reply(&state, &effects, 3, Act::Rejected));
}

// A dial pass selects every peer it picks, also one it does not ask because
// it holds the link already. A link held through an admission is with a
// peer a later pass may pick. The pass then selects it and asks nothing,
// and the admission that was spent is not given back. From then on the
// peer is the node's own selection: when it closes the link and asks
// again, the Request is completed whatever the budget.
#[test]
fn an_admitted_peer_the_dial_pass_picks_is_selected_and_stays_charged() {
    let (set, picks) = picking_with_handle(1..=2, Some(1));
    let (mut state, _) = on_topic(set, 4);
    apply(&mut state, request(3));
    assert_eq!(admitted(&state), ids([3]));
    assert_eq!(selected(&state), ids(1..=2));

    *picks.lock().expect("not poisoned") = ids(1..=3);
    let effects = apply(&mut state, Event::Heartbeat);
    assert_eq!(dialled(&state, &effects), ids(1..=2));
    assert_eq!(selected(&state), ids(1..=3));
    assert_eq!(admitted(&state), ids([3]));
    assert_eq!(admitted_count(&state), 1);

    apply(&mut state, terminated(3));
    assert!(holds_nothing_for(&state, 3));
    let effects = apply(&mut state, request(3));
    assert!(is_reply(&state, &effects, 3, Act::Accepted));
    assert!(is_linked(&state, 3));
    assert_eq!(admitted_count(&state), 1);

    // The control: the budget is spent, and a peer the node does not
    // select is refused.
    let effects = apply(&mut state, request(4));
    assert!(is_reply(&state, &effects, 4, Act::Rejected));
}

// The link the node selected itself and the peer accepted is held. A
// Request for it is answered Accepted again and is no admission: the node's
// own selections are never charged against the budget.
#[test]
fn a_request_for_a_link_the_node_selected_and_holds_spends_nothing() {
    let (mut state, _) = on_topic(strategies(None, None, Some(1)), 2);
    assert!(apply(&mut state, accepted(1)).is_empty());
    assert!(is_linked(&state, 1));

    for _ in 0..3 {
        let effects = apply(&mut state, request(1));
        assert!(is_reply(&state, &effects, 1, Act::Accepted));
    }
    assert!(admitted(&state).is_empty());
    assert_eq!(admitted_count(&state), 0);
    assert!(is_linked(&state, 1));
}

// A Request for a link already held after an admission is answered
// Accepted again, which repairs a lost reply, and spends nothing more.
#[test]
fn a_repeated_request_is_accepted_again_and_spends_once() {
    let (mut state, _) = on_topic(strategies(Some(0), None, Some(2)), 3);
    for _ in 0..4 {
        let effects = apply(&mut state, request(1));
        assert!(is_reply(&state, &effects, 1, Act::Accepted));
    }
    assert_eq!(admitted(&state), ids([1]));
    assert_eq!(admitted_count(&state), 1);
}

// The budget is not restored when a link is closed, and the peer that was
// admitted is not charged again: after Terminated its next Request is
// granted even though the budget is spent, while another peer is refused.
#[test]
fn an_admitted_peer_is_granted_again_after_terminating_and_the_budget_is_not_restored() {
    let (mut state, _) = on_topic(strategies(Some(0), None, Some(1)), 2);
    apply(&mut state, request(1));

    assert!(apply(&mut state, terminated(1)).is_empty());
    assert!(holds_nothing_for(&state, 1));
    assert_eq!(
        admitted(&state),
        ids([1]),
        "closing a link restores nothing"
    );
    assert_eq!(admitted_count(&state), 1);

    let effects = apply(&mut state, request(2));
    assert!(is_reply(&state, &effects, 2, Act::Rejected));

    let effects = apply(&mut state, request(1));
    assert!(is_reply(&state, &effects, 1, Act::Accepted));
    assert!(is_linked(&state, 1));
    assert_eq!(admitted(&state), ids([1]));
    assert_eq!(admitted_count(&state), 1);
}

// A request from a node that is not on the topic is dropped without a
// reply, also when the budget is spent: a refusal for capacity is only
// given to a request that is valid for the epoch.
#[test]
fn a_request_from_a_non_member_is_dropped_silently() {
    for budget in [Some(0), Some(2), None] {
        let (mut state, _) = on_topic(strategies(Some(0), None, budget), 2);
        let before = snapshot(&state);
        // Node 3 has a key and a valid signature, and is not on the topic.
        assert!(apply(&mut state, request(3)).is_empty());
        assert_eq!(snapshot(&state), before);
    }
}

// A request on a topic the node is not on is dropped without a reply.
#[test]
fn a_request_on_another_topic_is_dropped_silently() {
    let (mut state, _) = on_topic(strategies(Some(0), None, None), 2);
    let before = snapshot(&state);
    let elsewhere = ConnectionAction::Request {
        topic: cip_topic(0x78),
    };
    let event = delivered(1, link_message(1, elsewhere, &Binding::valid()));
    assert!(apply(&mut state, event).is_empty());
    assert_eq!(snapshot(&state), before);
}

// A request that arrives before the node has installed its first epoch is
// dropped without a reply and without a report. Until then the node knows
// no topic and no member, and is in no epoch a request could be for. The
// same request after the install is granted.
#[test]
fn a_request_before_the_first_epoch_is_installed_is_dropped_silently() {
    let mut state = cip_state(NODE, strategies(Some(0), None, None));
    let before = snapshot(&state);
    assert!(!before.synced, "the fixture stops short of readiness");

    assert!(apply(&mut state, request(1)).is_empty());
    assert_eq!(snapshot(&state), before);

    assert!(enters(&mut state, 0, 2).is_empty());
    assert!(state.synced);
    let effects = apply(&mut state, request(1));
    assert!(is_reply(&state, &effects, 1, Act::Accepted));
    assert!(is_linked(&state, 1));
}

// Checks 1a and 1c come before the epoch, also at a node that is in none.
// Before its first install a node reports a message that another peer than
// its emitter delivered, and a message whose signature does not verify, as
// it does in an epoch, and changes nothing. Only a message that passes
// both is dropped for the epoch, unreported (the test above).
#[test]
fn a_node_in_no_epoch_reports_a_forwarded_message_and_a_bad_signature() {
    for act in ACTS {
        let mut state = cip_state(NODE, strategies(Some(0), None, None));
        assert_eq!(state.epoch_context(), None);
        let before = snapshot(&state);

        // 1a: a valid message of node 2, delivered by node 1.
        let forwarded = delivered(1, link_message(2, act.action(), &Binding::valid()));
        let effects = apply(&mut state, forwarded);
        assert!(is_violation_by(&effects, 1), "{act:?}, forwarded");

        // 1c: a message of node 1 with a signature that covers nothing.
        let mut unsigned = link_message(1, act.action(), &Binding::valid());
        unsigned.signature = Signature::new(vec![0; 64]);
        let effects = apply(&mut state, delivered(1, unsigned));
        assert!(is_violation_by(&effects, 1), "{act:?}, signature");

        assert_eq!(snapshot(&state), before, "{act:?}");

        // The control: the same message validly signed is not reported.
        assert!(apply(&mut state, valid(1, act)).is_empty(), "{act:?}");
        assert_eq!(snapshot(&state), before, "{act:?}");
    }
}

/// Whether the pair (node, `n`) passes the CIP's gate at `buckets` under
/// the randomness of the fixtures' epoch `epoch`.
pub(super) fn gate_holds(epoch: u64, n: u16, buckets: u64) -> bool {
    cip::gate::holds(
        cip_eta(epoch).as_bytes(),
        &TOPIC_ID,
        &key(NODE),
        &key(n),
        buckets,
    )
}

// A request from a member whose pair fails the gate is dropped without a
// reply, whatever the budget; one whose pair passes is granted.
#[test]
fn a_request_that_fails_the_gate_is_dropped_silently() {
    let peers = 24;
    let passing: Vec<u16> = (1..=peers).filter(|n| gate_holds(0, *n, 3)).collect();
    let failing: Vec<u16> = (1..=peers).filter(|n| !gate_holds(0, *n, 3)).collect();
    assert!(passing.len() >= 2 && failing.len() >= 2, "both kinds occur");

    // Budget one: the first passing peer spends it.
    let (mut state, _) = on_topic(strategies(Some(0), Some(3), Some(1)), peers);
    for n in &failing {
        let before = snapshot(&state);
        assert!(apply(&mut state, request(*n)).is_empty(), "{n}");
        assert_eq!(snapshot(&state), before, "{n}");
    }
    let effects = apply(&mut state, request(passing[0]));
    assert!(is_reply(&state, &effects, passing[0], Act::Accepted));
    let effects = apply(&mut state, request(passing[1]));
    assert!(is_reply(&state, &effects, passing[1], Act::Rejected));
    // The budget spent, a pair that fails the gate still gets no reply.
    for n in &failing {
        assert!(apply(&mut state, request(*n)).is_empty(), "{n}");
    }
}

// ---- Accepted, Terminated, Rejected ---------------------------------------------

// An Accepted that answers the node's own dial completes the link in both
// directions; one that answers nothing creates nothing.
#[test]
fn an_accepted_completes_the_nodes_own_dial() {
    let (mut state, _) = on_topic(strategies(None, None, None), 2);
    assert!(apply(&mut state, accepted(1)).is_empty());
    assert!(is_linked(&state, 1));
    assert_eq!(
        state.upstream.get(&link_key(2)),
        Some(&LinkState::AwaitingAccept)
    );
    assert!(admitted(&state).is_empty(), "the node's own pick");

    let (mut state, _) = on_topic(strategies(Some(0), None, None), 2);
    let before = snapshot(&state);
    assert!(apply(&mut state, accepted(1)).is_empty());
    assert_eq!(snapshot(&state), before, "an unsolicited Accepted");
}

// A Terminated removes the link in both directions, and a pending dial as
// well; one for a link that is not held changes nothing. It is never
// answered.
#[test]
fn a_terminated_removes_the_link_in_both_directions() {
    let (mut state, _) = on_topic(strategies(Some(0), None, None), 2);
    apply(&mut state, request(1));
    assert!(is_linked(&state, 1));
    assert!(apply(&mut state, terminated(1)).is_empty());
    assert!(holds_nothing_for(&state, 1));

    let before = snapshot(&state);
    assert!(apply(&mut state, terminated(1)).is_empty());
    assert!(apply(&mut state, terminated(2)).is_empty());
    assert_eq!(snapshot(&state), before);

    let (mut state, _) = on_topic(strategies(None, None, None), 2);
    assert!(apply(&mut state, terminated(1)).is_empty());
    assert!(holds_nothing_for(&state, 1));
    assert_eq!(
        state.upstream.get(&link_key(2)),
        Some(&LinkState::AwaitingAccept)
    );
}

// A Rejected answer to the node's own dial removes the pending entry and is
// remembered: the next dial pass skips that peer and still dials the
// others.
#[test]
fn a_rejected_answer_is_remembered_and_the_next_dial_pass_skips_that_peer() {
    let (mut state, dial) = on_topic(strategies(None, None, None), 3);
    assert_eq!(dialled(&state, &dial), ids(1..=3));

    assert!(apply(&mut state, rejected(2)).is_empty());
    assert!(holds_nothing_for(&state, 2));
    assert_eq!(state.refused_dials, BTreeSet::from([(topic_t(), id(2))]));

    for _ in 0..3 {
        let effects = apply(&mut state, Event::Heartbeat);
        assert_eq!(dialled(&state, &effects), ids([1, 3]));
        assert!(holds_nothing_for(&state, 2));
    }
}

// The control of the test above: a peer whose pending dial was closed by a
// Terminated, not refused, is dialled again by the next pass.
#[test]
fn a_peer_that_did_not_reject_is_dialled_again() {
    let (mut state, _) = on_topic(strategies(None, None, None), 3);
    apply(&mut state, terminated(2));
    assert!(holds_nothing_for(&state, 2));
    assert!(state.refused_dials.is_empty());

    let effects = apply(&mut state, Event::Heartbeat);
    assert_eq!(dialled(&state, &effects), ids(1..=3));
}

// A Rejected that answers no pending dial is not remembered: a peer cannot
// take itself off the node's dial list before it was asked, and the set
// only ever holds dials the node made.
#[test]
fn an_unsolicited_rejected_is_not_remembered() {
    // Nothing pending at all.
    let (mut state, _) = on_topic(strategies(Some(0), None, None), 2);
    let before = snapshot(&state);
    assert!(apply(&mut state, rejected(1)).is_empty());
    assert_eq!(snapshot(&state), before);

    // A link that is already active is not a pending dial.
    let (mut state, _) = on_topic(strategies(None, None, None), 2);
    apply(&mut state, accepted(1));
    let before = snapshot(&state);
    assert!(apply(&mut state, rejected(1)).is_empty());
    assert_eq!(snapshot(&state), before);
    assert!(is_linked(&state, 1));
}

// A refusal holds for the epoch it was given in. The admission budget
// likewise: both are forgotten when the epoch changes.
#[test]
fn a_new_epoch_forgets_refusals_and_refunds_the_budget() {
    // The node picks peers 1 and 2; peer 3 is on the topic and not picked.
    let (mut state, _) = on_topic(picking(1..=2, Some(1)), 3);
    apply(&mut state, rejected(2));
    apply(&mut state, request(3));
    assert_eq!(admitted(&state), ids([3]));
    assert_eq!(state.refused_dials.len(), 1);

    // The dial pass of the install asks every pick: peer 1, whose dial was
    // pending, and peer 2, whose refusal is forgotten.
    let effects = enters(&mut state, 1, 3);
    assert_eq!(dialled(&state, &effects), ids([1, 2]), "dialled again");
    assert!(admitted(&state).is_empty());
    assert_eq!(admitted_count(&state), 0);
    assert!(state.refused_dials.is_empty());

    // The budget is whole again for the peer the node did not select.
    let effects = apply(&mut state, valid_at(1, 3, Act::Request));
    assert!(is_reply(&state, &effects, 3, Act::Accepted));
    assert_eq!(admitted(&state), ids([3]));
}

// ---- the two vocabularies -----------------------------------------------------

/// A prototype-vocabulary control message from node `emitter`, signed with
/// its Ed25519 key over the prototype's bytes: a message the prototype
/// handlers of a state with the fixture's verifier would take.
fn prototype_control(emitter: u16, kind: HandshakeKind, act: Act) -> Event {
    let plain = PlainConnection {
        emitter: id(emitter),
        action: act.action(),
    };
    let signature = member(emitter).signer.sign(&plain.signed_bytes(kind));
    Event::MessageReceived {
        from: id(emitter),
        message: Message::connection(kind, ConnectionMessage { plain, signature }),
    }
}

/// The fixture's state left in the prototype profile: the same identity,
/// keys, strategies and membership as [`on_topic`], without `into_cip`.
fn on_topic_in_the_prototype_profile(strategies: NodeStrategies, peers: u16) -> NodeState {
    let mut state = prototype_state(id(NODE), node_signer(), strategies);
    for event in stream_events(peers) {
        apply(&mut state, event);
    }
    state
}

// A CIP-profile state drops the prototype's three connection vocabularies:
// no action of any of them changes it or is answered.
#[test]
fn prototype_connection_messages_are_dropped_by_a_cip_state() {
    let kinds = [
        HandshakeKind::Relay,
        HandshakeKind::Publisher,
        HandshakeKind::Symmetric,
    ];
    for kind in kinds {
        for act in ACTS {
            let effects = changes_nothing(act, prototype_control(1, kind, act));
            assert!(effects.is_empty(), "{kind:?} {act:?}");
        }
    }
}

// The control of the test above: the same symmetric messages, to the same
// state left in the prototype profile, are taken. So it is the profile that
// drops them, not their signature or the membership.
#[test]
fn the_same_prototype_messages_are_taken_by_a_prototype_state() {
    let kind = HandshakeKind::Symmetric;

    let mut state = on_topic_in_the_prototype_profile(strategies(Some(0), None, None), 3);
    let effects = apply(&mut state, prototype_control(1, kind, Act::Request));
    assert_eq!(effects.len(), 1);
    assert!(is_linked(&state, 1));
    apply(&mut state, prototype_control(1, kind, Act::Terminated));
    assert!(holds_nothing_for(&state, 1));

    let mut state = on_topic_in_the_prototype_profile(strategies(None, None, None), 3);
    apply(&mut state, prototype_control(1, kind, Act::Accepted));
    assert!(is_linked(&state, 1));
    apply(&mut state, prototype_control(2, kind, Act::Rejected));
    assert!(holds_nothing_for(&state, 2));
}

// A prototype-profile state drops the link message: no action changes it or
// is answered, in a state where the prototype's own message of that action
// would be taken (the test above).
#[test]
fn a_link_message_is_dropped_by_a_prototype_state() {
    for act in ACTS {
        let mut state = match act {
            Act::Request => on_topic_in_the_prototype_profile(strategies(Some(0), None, None), 3),
            Act::Accepted | Act::Rejected => {
                on_topic_in_the_prototype_profile(strategies(None, None, None), 3)
            }
            Act::Terminated => {
                let mut state =
                    on_topic_in_the_prototype_profile(strategies(Some(0), None, None), 3);
                apply(
                    &mut state,
                    prototype_control(1, HandshakeKind::Symmetric, Act::Request),
                );
                state
            }
        };
        let before = snapshot(&state);
        let effects = apply(&mut state, valid(1, act));
        assert!(effects.is_empty(), "{act:?}");
        assert_eq!(snapshot(&state), before, "{act:?}");
    }
}

// The prototype profile keeps its admission counter as it was: there a peer
// that requests, terminates and requests again is charged each time. This
// is the behaviour the CIP profile's admission set replaces, held here so
// that the replacement is seen not to reach the prototype.
#[test]
fn the_prototype_profile_keeps_its_counter() {
    let kind = HandshakeKind::Symmetric;
    let mut state = on_topic_in_the_prototype_profile(strategies(Some(0), None, Some(2)), 3);
    for _ in 0..2 {
        let effects = apply(&mut state, prototype_control(1, kind, Act::Request));
        assert_eq!(effects.len(), 1);
        assert!(is_linked(&state, 1));
        apply(&mut state, prototype_control(1, kind, Act::Terminated));
    }
    assert_eq!(admitted_count(&state), 2);
    assert!(state.admitted.is_empty(), "the set is the CIP profile's");
    apply(&mut state, prototype_control(2, kind, Act::Request));
    assert!(
        holds_nothing_for(&state, 2),
        "refused: the counter is spent"
    );
}

// ---- the strategy set of the CIP profile ------------------------------------------

/// The node's state under `NodeStrategies::cip` with pick count 1 and the
/// budget given, on the topic with the peers `1..=peers`.
fn under_the_cip_set(budget: usize, peers: u16) -> (NodeState, BTreeSet<PeerId>) {
    let set = NodeStrategies::cip(CipStrategyParams {
        self_id: id(NODE),
        pick_count: 1,
        admission_budget: budget,
        selection_secret: cip_signer(NODE).selection_secret(),
    })
    .expect("a valid set");
    let (state, dial) = on_topic(set, peers);
    let picked = dialled(&state, &dial);
    (state, picked)
}

// On a topic of 41 the table's gate is on at two buckets and the budget is
// the configured one: a pair that fails the gate is refused silently, the
// first `budget` passing peers are admitted, the next is rejected, and the
// peer the node picked itself is completed whatever the budget.
#[test]
fn on_a_topic_of_41_the_cip_set_gates_at_two_buckets_and_caps_at_the_budget() {
    let peers = 40;
    let (mut state, picked) = under_the_cip_set(2, peers);
    assert_eq!(picked.len(), 1, "the pick count");
    let passing: Vec<u16> = (1..=peers)
        .filter(|n| gate_holds(0, *n, 2) && !picked.contains(&id(*n)))
        .collect();
    let failing: Vec<u16> = (1..=peers).filter(|n| !gate_holds(0, *n, 2)).collect();
    assert!(passing.len() >= 3 && failing.len() >= 3, "both kinds occur");
    assert!(picked
        .iter()
        .all(|peer| !failing.iter().any(|n| id(*n) == *peer)));

    for n in &failing {
        let before = snapshot(&state);
        assert!(apply(&mut state, request(*n)).is_empty(), "{n}");
        assert_eq!(snapshot(&state), before, "{n}");
    }
    for n in &passing[..2] {
        let effects = apply(&mut state, request(*n));
        assert!(is_reply(&state, &effects, *n, Act::Accepted), "{n}");
    }
    for n in &passing[2..] {
        let effects = apply(&mut state, request(*n));
        assert!(is_reply(&state, &effects, *n, Act::Rejected), "{n}");
    }
    assert_eq!(admitted(&state), ids(passing[..2].iter().copied()));

    let own = (1..=peers)
        .find(|n| picked.contains(&id(*n)))
        .expect("picked among the peers");
    let effects = apply(&mut state, request(own));
    assert!(is_reply(&state, &effects, own, Act::Accepted));
    assert_eq!(admitted(&state).len(), 2, "a crossing spends nothing");
}

// On a topic of 40 the gate is off and the budget is raised to the number
// of the node's peers: every peer is admitted, whatever the configured
// budget.
#[test]
fn on_a_topic_of_40_the_cip_set_admits_every_peer() {
    let peers = 39;
    let (mut state, picked) = under_the_cip_set(2, peers);
    for n in 1..=peers {
        let effects = apply(&mut state, request(n));
        assert!(is_reply(&state, &effects, n, Act::Accepted), "{n}");
        assert!(is_linked(&state, n));
    }
    assert_eq!(
        admitted(&state).len() + picked.len(),
        usize::from(peers),
        "every peer but the node's own pick is an admission",
    );
}

// ---- the admission budget, as properties -------------------------------------------

/// One step of an interleaving. Peers are numbered from 1.
#[derive(Clone, Debug)]
enum Op {
    /// A valid Request from the peer.
    Request(u16),
    /// A valid Terminated from the peer.
    Terminated(u16),
    /// A valid Accepted from the peer.
    Accepted(u16),
    /// A valid Rejected from the peer.
    Rejected(u16),
    /// A dial pass of the node.
    Heartbeat,
    /// The node installs the next epoch: new randomness, the links ended,
    /// the budget refunded. The topic's members are the peers whose bit is
    /// set in the mask, and the node itself unless `absent` says its entry
    /// is not in the snapshot.
    NextEpoch { members: u8, absent: bool },
    /// A Request signed at, and carrying, another epoch index: the node's
    /// plus this, or less this where that is an index.
    OtherEpoch(u16, u64),
    /// A valid Request of `emitter` delivered by the peer `via`.
    Relayed { emitter: u16, via: u16 },
    /// A Request signed for another recipient than the node.
    Misdirected(u16),
    /// A valid Request from a node that is not on the topic.
    Outsider,
    /// The network says the session with the peer ended.
    SessionLost(u16),
    /// The network says the session with a node that is not on the topic
    /// ended.
    OutsiderSessionLost,
}

/// What the handshake of the CIP profile must do, written apart from the
/// handler: the sets of peers, by their numbers.
#[derive(Debug)]
struct Model {
    members: u16,
    budget: Option<usize>,
    buckets: Option<usize>,
    /// The index of the epoch the node is in.
    epoch: u64,
    /// Peers that are on the topic in the epoch, as the node sees it: none
    /// when the node is not on the topic itself.
    present: BTreeSet<u16>,
    /// Peers the node has dialled and not heard from.
    pending: BTreeSet<u16>,
    /// Peers the node holds the link with.
    active: BTreeSet<u16>,
    /// Peers granted an admission in this epoch.
    admitted: BTreeSet<u16>,
    /// Peers that answered the node's dial with Rejected in this epoch.
    refused: BTreeSet<u16>,
    /// Peers a dial pass of this epoch picked: the node's own selections,
    /// asked or not.
    selected: BTreeSet<u16>,
    /// Peers that sent a valid Request in this epoch.
    requested: BTreeSet<u16>,
}

/// What a Request is answered with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Accepted,
    Rejected,
    Silence,
}

impl Model {
    fn gate(&self, n: u16) -> bool {
        self.buckets
            .is_none_or(|buckets| gate_holds(self.epoch, n, u64::try_from(buckets).expect("fits")))
    }

    fn has_room(&self) -> bool {
        self.budget
            .is_none_or(|budget| self.admitted.len() < budget)
    }

    /// The request checks in the CIP's order from the third on: membership,
    /// held, gate, then the budget, which a crossing, a peer the node
    /// selected in this epoch and an admitted peer do not face.
    fn request(&mut self, n: u16) -> Answer {
        self.requested.insert(n);
        if !self.present.contains(&n) {
            return Answer::Silence;
        }
        if self.active.contains(&n) {
            return Answer::Accepted;
        }
        if !self.gate(n) {
            return Answer::Silence;
        }
        let crossing = self.pending.remove(&n);
        if crossing || self.selected.contains(&n) || self.admitted.contains(&n) {
            self.active.insert(n);
            return Answer::Accepted;
        }
        if self.has_room() {
            self.admitted.insert(n);
            self.active.insert(n);
            return Answer::Accepted;
        }
        Answer::Rejected
    }

    fn terminated(&mut self, n: u16) {
        self.pending.remove(&n);
        self.active.remove(&n);
    }

    fn accepted(&mut self, n: u16) {
        if self.pending.remove(&n) {
            self.active.insert(n);
        }
    }

    /// The session with the peer ended: the links with it are gone, the
    /// pending dial among them, and nothing else is. In particular the
    /// peer is as admitted, as refused and as selected as it was.
    fn session_lost(&mut self, n: u16) {
        self.pending.remove(&n);
        self.active.remove(&n);
    }

    fn rejected(&mut self, n: u16) {
        if self.pending.remove(&n) {
            self.refused.insert(n);
        }
    }

    /// A dial pass of the node's over the peers its strategy `picked`.
    /// Every pick is a selection of the epoch. The peers asked, which the
    /// pass returns, are the picks whose link is not held and that have not
    /// refused the node in this epoch; each is pending afterwards.
    fn pass(&mut self, picked: &BTreeSet<u16>) -> BTreeSet<u16> {
        let mut asked = BTreeSet::new();
        for n in picked {
            self.selected.insert(*n);
            if !self.active.contains(n) && !self.refused.contains(n) {
                self.pending.insert(*n);
                asked.insert(*n);
            }
        }
        asked
    }

    /// The node installs the next epoch, on the topic with `present`:
    /// nothing of the epoch before is left.
    fn next_epoch(&mut self, present: BTreeSet<u16>) {
        self.epoch += 1;
        self.present = present;
        self.pending.clear();
        self.active.clear();
        self.admitted.clear();
        self.refused.clear();
        self.selected.clear();
        self.requested.clear();
    }

    /// The bound of the admission budget: no more admissions than peers
    /// that asked, than peers there are, than the budget.
    fn bound(&self) -> usize {
        let asked = self.requested.len().min(usize::from(self.members));
        self.budget.map_or(asked, |budget| asked.min(budget))
    }

    /// The state the model stands for, compared with the one the handler
    /// left.
    fn check(&self, state: &NodeState) -> Result<(), TestCaseError> {
        let mut upstream = BTreeMap::new();
        let mut downstream = BTreeMap::new();
        for n in &self.pending {
            upstream.insert(link_key(*n), LinkState::AwaitingAccept);
        }
        for n in &self.active {
            upstream.insert(link_key(*n), LinkState::Active);
            downstream.insert(link_key(*n), LinkState::Active);
        }
        prop_assert_eq!(&state.upstream, &upstream);
        prop_assert_eq!(&state.downstream, &downstream);
        prop_assert_eq!(admitted(state), ids(self.admitted.iter().copied()));
        prop_assert_eq!(admitted_count(state), self.admitted.len());
        let refused: BTreeSet<(TopicId, PeerId)> =
            self.refused.iter().map(|n| (topic_t(), id(*n))).collect();
        prop_assert_eq!(&state.refused_dials, &refused);
        prop_assert_eq!(selected(state), ids(self.selected.iter().copied()));
        prop_assert!(admitted(state).len() <= self.bound());
        Ok(())
    }
}

/// The peers of an interleaving are drawn from at most this many.
const MAX_PEERS: u16 = 6;

fn op() -> impl Strategy<Value = Op> {
    let peer = 0..MAX_PEERS;
    prop_oneof![
        8 => peer.clone().prop_map(Op::Request),
        5 => peer.clone().prop_map(Op::Terminated),
        2 => peer.clone().prop_map(Op::Accepted),
        2 => peer.clone().prop_map(Op::Rejected),
        2 => Just(Op::Heartbeat),
        2 => (any::<u8>(), proptest::bool::weighted(0.1))
            .prop_map(|(members, absent)| Op::NextEpoch { members, absent }),
        1 => (peer.clone(), 1..4u64).prop_map(|(n, epoch)| Op::OtherEpoch(n, epoch)),
        1 => (peer.clone(), peer.clone()).prop_map(|(emitter, via)| Op::Relayed { emitter, via }),
        1 => peer.clone().prop_map(Op::Misdirected),
        1 => Just(Op::Outsider),
        4 => peer.prop_map(Op::SessionLost),
        1 => Just(Op::OutsiderSessionLost),
    ]
}

proptest! {
    // One peer that requests and terminates, any number of times, spends
    // one admission and is never rejected. The rest of the budget is still
    // there afterwards for the peers that have not asked, and is exactly
    // the budget less one.
    #[test]
    fn one_peer_cycling_request_and_terminated_spends_one_admission(
        cycles in 1usize..24,
        budget in 1usize..5,
        // Whether the peer terminates before each new Request, or asks
        // again while the link is held.
        terminates in proptest::collection::vec(any::<bool>(), 24),
        // The other peers that ask before the cycle begins.
        earlier in 0usize..4,
    ) {
        let others = 5u16;
        let earlier = earlier.min(budget - 1);
        let (mut state, _) =
            on_topic_remembering(strategies(Some(0), None, Some(budget)), others + 1);
        // Peer 1 cycles; peers 2.. are the others.
        let mut spent = BTreeSet::new();
        for n in (2..).take(earlier) {
            let effects = apply(&mut state, request(n));
            prop_assert!(is_reply(&state, &effects, n, Act::Accepted));
            spent.insert(n);
        }

        for terminate in terminates.iter().take(cycles) {
            let effects = apply(&mut state, request(1));
            prop_assert!(is_reply(&state, &effects, 1, Act::Accepted), "never rejected");
            prop_assert!(is_linked(&state, 1));
            spent.insert(1);
            prop_assert_eq!(admitted(&state), ids(spent.iter().copied()));
            prop_assert_eq!(admitted_count(&state), spent.len());
            if *terminate {
                prop_assert!(apply(&mut state, terminated(1)).is_empty());
                prop_assert!(holds_nothing_for(&state, 1));
                prop_assert_eq!(admitted_count(&state), spent.len());
            }
        }

        // The peers that have not asked find the budget less what was
        // spent: one for the cycling peer, one for each earlier peer.
        let left = budget - spent.len();
        let fresh: Vec<u16> = (2..=others + 1).filter(|n| !spent.contains(n)).collect();
        for (position, n) in fresh.iter().enumerate() {
            let effects = apply(&mut state, request(*n));
            let expected = if position < left { Act::Accepted } else { Act::Rejected };
            prop_assert!(is_reply(&state, &effects, *n, expected), "peer {} at {}", n, position);
        }
        prop_assert!(admitted(&state).len() <= budget);

        // And with the budget spent the cycling peer is still granted.
        prop_assert!(apply(&mut state, terminated(1)).is_empty());
        let effects = apply(&mut state, request(1));
        prop_assert!(is_reply(&state, &effects, 1, Act::Accepted));
    }

    // Any interleaving of requests, terminations, the node's own dials and
    // their answers, sessions that end, installs of a next epoch with
    // other members, and messages that are not valid here, from `m` peers:
    // the handler does what the model says at every step.
    // In particular the peers admitted on the topic are never more than
    // those that asked, than `m`, than the budget; a peer already admitted,
    // or one a dial pass of the epoch picked, asked or found held, is never
    // rejected, and the latter is never charged; a session that ends takes
    // the links with its peer and no admission, refusal or selection; and
    // a message that is not valid here changes nothing.
    #[test]
    fn any_interleaving_keeps_the_admissions_within_the_budget(
        members in 1..=MAX_PEERS,
        budget in proptest::option::weighted(0.9, 0usize..=4),
        buckets in prop_oneof![3 => Just(None), 2 => Just(Some(2)), 1 => Just(Some(3))],
        pick in prop_oneof![1 => Just(None), 3 => (0usize..=3).prop_map(Some)],
        ops in proptest::collection::vec(op(), 1..120),
    ) {
        let (mut state, dial) = on_topic_remembering(strategies(pick, buckets, budget), members);
        let mut model = Model {
            members,
            budget,
            buckets,
            epoch: 0,
            present: (1..=members).collect(),
            pending: BTreeSet::new(),
            active: BTreeSet::new(),
            admitted: BTreeSet::new(),
            refused: BTreeSet::new(),
            selected: BTreeSet::new(),
            requested: BTreeSet::new(),
        };
        let number = |peer: &PeerId| (1..=members).find(|n| id(*n) == *peer).expect("a peer");
        let numbers =
            |peers: BTreeSet<PeerId>| peers.iter().map(number).collect::<BTreeSet<u16>>();
        // The picks of a dial pass, asked of the selection strategy as the
        // pass asks it: the model does not take them from what the pass did.
        let picks = |state: &NodeState| {
            let links = state.connection_strategy.expected_links(&state.view());
            links
                .into_iter()
                .map(|(peer, topic)| {
                    assert_eq!(topic, topic_t());
                    number(&peer)
                })
                .collect::<BTreeSet<u16>>()
        };
        // The install made the first dial pass of the epoch.
        let picked = picks(&state);
        prop_assert_eq!(numbers(dialled(&state, &dial)), model.pass(&picked));
        model.check(&state)?;
        // The node outside the topic: one beyond the members.
        let outsider = members + 1;

        for op in ops {
            // A drawn peer is one of the `members`.
            let of = |n: u16| 1 + n % members;
            // A valid message of the peer at the index of the node's epoch.
            let now = model.epoch;
            let request = |n: u16| valid_at(now, n, Act::Request);
            let terminated = |n: u16| valid_at(now, n, Act::Terminated);
            let accepted = |n: u16| valid_at(now, n, Act::Accepted);
            let rejected = |n: u16| valid_at(now, n, Act::Rejected);
            match op {
                Op::Request(n) => {
                    let n = of(n);
                    let was_admitted = model.admitted.contains(&n);
                    let was_pending = model.pending.contains(&n);
                    let was_selected = model.selected.contains(&n);
                    let passes = model.present.contains(&n) && model.gate(n);
                    let answer = model.request(n);
                    let effects = apply(&mut state, request(n));
                    match answer {
                        Answer::Accepted => {
                            prop_assert!(is_reply(&state, &effects, n, Act::Accepted));
                            prop_assert!(is_linked(&state, n));
                        }
                        Answer::Rejected => {
                            prop_assert!(is_reply(&state, &effects, n, Act::Rejected));
                            prop_assert!(holds_nothing_for(&state, n));
                        }
                        Answer::Silence => prop_assert!(effects.is_empty()),
                    }
                    if passes && (was_admitted || was_pending || was_selected) {
                        prop_assert_eq!(answer, Answer::Accepted, "peer {} is never rejected", n);
                    }
                    // A peer the node selected in this epoch is never charged.
                    if was_selected {
                        prop_assert_eq!(model.admitted.contains(&n), was_admitted, "peer {}", n);
                    }
                }
                Op::Terminated(n) => {
                    let n = of(n);
                    model.terminated(n);
                    prop_assert!(apply(&mut state, terminated(n)).is_empty());
                }
                Op::Accepted(n) => {
                    let n = of(n);
                    model.accepted(n);
                    prop_assert!(apply(&mut state, accepted(n)).is_empty());
                }
                Op::Rejected(n) => {
                    let n = of(n);
                    model.rejected(n);
                    prop_assert!(apply(&mut state, rejected(n)).is_empty());
                }
                Op::Heartbeat => {
                    let picked = picks(&state);
                    for n in &picked {
                        prop_assert!(model.present.contains(n), "a pick of a peer that left");
                        prop_assert!(model.gate(*n), "a pick that fails the gate");
                    }
                    let effects = apply(&mut state, Event::Heartbeat);
                    // Exactly the picks not held and not refused are asked.
                    prop_assert_eq!(numbers(dialled(&state, &effects)), model.pass(&picked));
                }
                Op::NextEpoch { members: mask, absent } => {
                    let listed: BTreeSet<u16> =
                        (1..=members).filter(|n| mask & (1 << (n - 1)) != 0).collect();
                    let own = (!absent).then_some(NODE);
                    let registries = snapshot_of(own.into_iter().chain(listed.iter().copied()));
                    // A node that is not on the topic sees nobody on it.
                    model.next_epoch(if absent { BTreeSet::new() } else { listed });
                    let effects = cip_install(&mut state, model.epoch, registries);
                    // The install makes the first dial pass of the epoch,
                    // which asks every pick: nothing is held or refused.
                    let picked = picks(&state);
                    for n in &picked {
                        prop_assert!(model.present.contains(n), "a pick that is no member");
                        prop_assert!(model.gate(*n), "a pick that fails the gate");
                    }
                    prop_assert_eq!(numbers(dialled(&state, &effects)), picked.clone());
                    prop_assert_eq!(model.pass(&picked), picked);
                }
                Op::OtherEpoch(n, offset) => {
                    let n = of(n);
                    let before = snapshot(&state);
                    let epoch = now.checked_sub(offset).unwrap_or(now + offset);
                    let message = link_message(n, Act::Request.action(), &Binding::at_epoch(epoch));
                    prop_assert!(apply(&mut state, delivered(n, message)).is_empty());
                    prop_assert_eq!(snapshot(&state), before);
                }
                Op::Relayed { emitter, via } => {
                    let (emitter, via) = (of(emitter), of(via));
                    // Delivered by its own emitter it is a plain Request.
                    let via = if via == emitter { outsider } else { via };
                    let before = snapshot(&state);
                    let message =
                        link_message(emitter, Act::Request.action(), &Binding::at_epoch(now));
                    let effects = apply(&mut state, delivered(via, message));
                    prop_assert!(is_violation_by(&effects, via));
                    prop_assert_eq!(snapshot(&state), before);
                }
                Op::Misdirected(n) => {
                    let n = of(n);
                    let before = snapshot(&state);
                    let elsewhere = Binding { recipient: id(outsider), ..Binding::at_epoch(now) };
                    let message = link_message(n, Act::Request.action(), &elsewhere);
                    let effects = apply(&mut state, delivered(n, message));
                    prop_assert!(is_violation_by(&effects, n));
                    prop_assert_eq!(snapshot(&state), before);
                }
                Op::Outsider => {
                    let before = snapshot(&state);
                    prop_assert!(apply(&mut state, request(outsider)).is_empty());
                    prop_assert_eq!(snapshot(&state), before);
                }
                Op::SessionLost(n) => {
                    let n = of(n);
                    model.session_lost(n);
                    let lost = Event::PeerDisconnected { peer: id(n) };
                    prop_assert!(apply(&mut state, lost).is_empty());
                    prop_assert!(holds_nothing_for(&state, n));
                }
                Op::OutsiderSessionLost => {
                    let before = snapshot(&state);
                    let lost = Event::PeerDisconnected { peer: id(outsider) };
                    prop_assert!(apply(&mut state, lost).is_empty());
                    prop_assert_eq!(snapshot(&state), before);
                }
            }
            model.check(&state)?;
        }
    }
}
