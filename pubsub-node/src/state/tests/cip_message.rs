//! The message path of the CIP profile.
//!
//! The states are built by [`cip_state`] and its variants: real Ed25519
//! keys and a topic given by its identifier. A state enters its epoch as
//! every CIP-profile state does, by installing one, here from a snapshot
//! that holds no node and no topic ([`in_epoch`]). What the test is about
//! (the registered nodes, a topic's policy and retention, a later epoch's
//! index) and the links are then written into the state: the install and
//! the handshake have their own tests, and a test here states one such
//! value at a time, some of which no snapshot can state (a topic with no
//! retention). A message reaches the state as the event that carries it.
//!
//! `apply` returns the effects. The cause of a drop is what the handler
//! logs, and a log is not read here: where a test names a cause it calls
//! the function `apply` runs for the event ([`receive_message`],
//! [`publish_message`]), which returns the cause beside the effects.
//!
//! "Nothing changed" is asserted on a [`Fingerprint`]: every field of the
//! state a message could touch, and what the store says of the messages
//! the test handles.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use proptest::prelude::*;

use super::super::recovery::{accept, AcceptRefusal};
use super::super::*;
use super::*;
use crate::crypto::{Signature, VerifyError};
use crate::recovery::config::MIN_STREAM_MAX_BYTES;
use crate::recovery::{
    Delivery, DeliveryRecord, RecoveryConfigError, StreamKey, STORED_OVERHEAD_BYTES,
};

/// The node under test is node 0; the others are peers and publishers.
const NODE: u16 = 0;

/// How many numbered nodes the tests draw on.
const CAST: u16 = 8;

/// One numbered node: its signer and its identity.
struct Member {
    signer: Ed25519Signer,
    id: PeerId,
}

/// The numbered nodes, made once: deriving a key from its seed is the
/// costly part of a signer.
fn cast() -> &'static [Member] {
    static CAST_MEMBERS: OnceLock<Vec<Member>> = OnceLock::new();
    CAST_MEMBERS.get_or_init(|| {
        (0..CAST)
            .map(|n| Member {
                signer: cip_signer(n),
                id: cip_node(n),
            })
            .collect()
    })
}

fn member(n: u16) -> &'static Member {
    &cast()[usize::from(n)]
}

/// The identity of node `n`.
fn id(n: u16) -> PeerId {
    member(n).id.clone()
}

/// The key of node `n`, as a publisher's.
fn key(n: u16) -> PublicKey {
    id(n).as_public_key().clone()
}

/// The topic the tests are on.
fn topic_t() -> TopicId {
    cip_topic(0x77)
}

/// Symmetric relay strategies for the node under test, without a gate and
/// without a bound on admissions: the tests here put the links into the
/// state.
fn strategies() -> NodeStrategies {
    strategies_of(NODE)
}

/// [`strategies`] for node `n`.
fn strategies_of(n: u16) -> NodeStrategies {
    let dial = Selection::new(id(n), [0x33; 32]).with_symmetric(true);
    let accept = UnifiedAcceptance::new(id(n)).with_symmetric(true);
    NodeStrategies::relay_only(Arc::new(dial), Arc::new(accept)).with_symmetric_edges(true)
}

/// The keys of the nodes numbered `nodes`, as the set a snapshot installs.
fn registered(nodes: &[u16]) -> Arc<BTreeSet<PublicKey>> {
    Arc::new(nodes.iter().map(|n| key(*n)).collect())
}

/// Put `state` in the epoch with this index: it installs the epoch from a
/// snapshot that holds no node and no topic, which leaves it in the epoch
/// and ready, with nothing registered and nobody to dial.
fn in_epoch(mut state: NodeState, index: u64) -> NodeState {
    let dial = cip_install(&mut state, index, cip_snapshot([], []));
    assert!(dial.is_empty());
    state
}

/// A state in the CIP profile, in epoch zero, that subscribes to the
/// topic, with the topic registered under `policy` and the nodes numbered
/// `nodes` registered.
fn cip_on_topic(policy: PublicationPolicy, nodes: &[u16]) -> NodeState {
    let mut state = in_epoch(cip_state(NODE, strategies()), 0);
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(policy));
    state.subscriptions.insert(topic_t());
    state.registered_nodes = registered(nodes);
    state
}

/// A prototype-profile state that subscribes to the topic `t1`, registered
/// under `policy`.
fn prototype_on_topic(policy: PublicationPolicy) -> NodeState {
    let mut state = node_state("self", HashSet::from([topic("t1")]));
    state
        .registered_topics
        .insert(topic("t1"), TopicEntry::from_policy(policy));
    state
}

/// A restricted policy listing the keys of the nodes numbered `nodes`.
fn restricted(nodes: &[u16]) -> PublicationPolicy {
    PublicationPolicy::Restricted(nodes.iter().map(|n| key(*n)).collect())
}

/// An unsigned message of node `publisher` on `topic`.
fn plain(publisher: u16, topic: TopicId, sequence: u64, payload: &[u8]) -> PlainMessage {
    PlainMessage {
        topic,
        publisher_id: key(publisher).into(),
        parent_hash: None,
        sequence,
        timestamp: Timestamp::from_millis(1_700_000_000_000),
        payload: MessagePayload::Opaque(Arc::from(payload)),
    }
}

// ---- who may publish -------------------------------------------------------

#[test]
fn a_state_built_by_new_has_no_registered_nodes() {
    assert!(node_state("self", HashSet::new())
        .registered_nodes
        .is_empty());
    assert!(cip_state(NODE, strategies()).registered_nodes.is_empty());
}

#[test]
fn nobody_stands_on_a_topic_that_is_not_registered() {
    let cip = cip_on_topic(PublicationPolicy::Open, &[1]);
    assert_eq!(
        cip.publisher_standing(&cip_topic(0x78), &key(1)),
        Standing::NotInSnapshot
    );
    let prototype = prototype_on_topic(PublicationPolicy::Open);
    assert_eq!(
        prototype.publisher_standing(&topic("t2"), &key(1)),
        Standing::NotInSnapshot
    );
}

// The CIP's open topic: the publisher's key must be the identity key of a
// registered node. Which nodes are registered is the snapshot's to say.
#[test]
fn an_open_topic_of_the_cip_profile_takes_the_keys_of_registered_nodes_only() {
    let state = cip_on_topic(PublicationPolicy::Open, &[1, 2]);
    assert_eq!(
        state.publisher_standing(&topic_t(), &key(1)),
        Standing::Authorised
    );
    assert_eq!(
        state.publisher_standing(&topic_t(), &key(2)),
        Standing::Authorised
    );
    assert_eq!(
        state.publisher_standing(&topic_t(), &key(3)),
        Standing::NotInSnapshot
    );
    // The node's own key is one more key: it stands if it is registered.
    assert_eq!(
        state.publisher_standing(&topic_t(), &key(NODE)),
        Standing::NotInSnapshot
    );

    let nobody = cip_on_topic(PublicationPolicy::Open, &[]);
    assert_eq!(
        nobody.publisher_standing(&topic_t(), &key(1)),
        Standing::NotInSnapshot
    );
}

// The prototype's open topic takes any key, registered nodes or none.
#[test]
fn an_open_topic_of_the_prototype_profile_takes_any_key() {
    let mut state = prototype_on_topic(PublicationPolicy::Open);
    assert_eq!(
        state.publisher_standing(&topic("t1"), &key(3)),
        Standing::Authorised
    );
    assert_eq!(
        state.publisher_standing(&topic("t1"), &alias_public("anyone")),
        Standing::Authorised
    );
    // Not even a set of registered nodes narrows it.
    state.registered_nodes = registered(&[1]);
    assert_eq!(
        state.publisher_standing(&topic("t1"), &key(3)),
        Standing::Authorised
    );
}

// A restricted topic answers from its list alone: a listed key need not be
// a registered node's, and a registered node that is not listed may not
// publish.
#[test]
fn a_restricted_topic_takes_its_listed_keys_and_no_other() {
    let cip = cip_on_topic(restricted(&[3]), &[1, 2]);
    assert_eq!(
        cip.publisher_standing(&topic_t(), &key(3)),
        Standing::Authorised
    );
    assert_eq!(
        cip.publisher_standing(&topic_t(), &key(1)),
        Standing::NotInSnapshot
    );

    let prototype = prototype_on_topic(restricted(&[3]));
    assert_eq!(
        prototype.publisher_standing(&topic("t1"), &key(3)),
        Standing::Authorised
    );
    assert_eq!(
        prototype.publisher_standing(&topic("t1"), &key(1)),
        Standing::NotInSnapshot
    );
}

// An empty list authorises nobody: the topic stays restricted, it does not
// become open.
#[test]
fn a_restricted_topic_with_an_empty_list_takes_nobody() {
    let cip = cip_on_topic(restricted(&[]), &[1, 2]);
    for n in [NODE, 1, 2, 3] {
        assert_eq!(
            cip.publisher_standing(&topic_t(), &key(n)),
            Standing::NotInSnapshot
        );
    }
    let prototype = prototype_on_topic(restricted(&[]));
    assert_eq!(
        prototype.publisher_standing(&topic("t1"), &key(1)),
        Standing::NotInSnapshot
    );
}

#[test]
fn a_standing_that_is_not_authorised_has_its_cause() {
    assert_eq!(Standing::Authorised.refusal(), None);
    assert_eq!(
        Standing::NotInSnapshot.refusal(),
        Some(DropCause::PublisherNotAuthorized)
    );
    assert_eq!(
        Standing::RevokedAtTip.refusal(),
        Some(DropCause::PublisherRevoked)
    );
}

// The checks before the signature, which need none: topic, then standing.
#[test]
fn the_checks_before_the_signature_ask_the_standing() {
    let open = cip_on_topic(PublicationPolicy::Open, &[1]);
    assert_eq!(
        validate_dissemination(&open, &plain(1, topic_t(), 0, b"a")),
        None
    );
    assert_eq!(
        validate_dissemination(&open, &plain(2, topic_t(), 0, b"a")),
        Some(DropCause::PublisherNotAuthorized)
    );

    let closed = cip_on_topic(restricted(&[]), &[1]);
    assert_eq!(
        validate_dissemination(&closed, &plain(1, topic_t(), 0, b"a")),
        Some(DropCause::PublisherNotAuthorized)
    );

    let listed = cip_on_topic(restricted(&[2]), &[1]);
    assert_eq!(
        validate_dissemination(&listed, &plain(2, topic_t(), 0, b"a")),
        None
    );
    assert_eq!(
        validate_dissemination(&listed, &plain(1, topic_t(), 0, b"a")),
        Some(DropCause::PublisherNotAuthorized)
    );

    // The topic is asked first: on a topic the node does not subscribe to,
    // or one that is not registered, the publisher is not looked at.
    assert_eq!(
        validate_dissemination(&open, &plain(2, cip_topic(0x78), 0, b"a")),
        Some(DropCause::TopicNotSubscribed)
    );
    let mut unregistered = cip_on_topic(PublicationPolicy::Open, &[1]);
    unregistered.registered_topics.clear();
    assert_eq!(
        validate_dissemination(&unregistered, &plain(2, topic_t(), 0, b"a")),
        Some(DropCause::TopicNotRegistered)
    );
}

// ---- the message path: fixtures --------------------------------------------

/// The index of the epoch the states of these tests are in.
const EPOCH: u64 = 7;

/// The Ed25519 verifier, counting how often it is asked. Beside what
/// Ed25519 takes it takes the signatures a test names, so that a test can
/// hold two signatures that both verify for one message.
struct CountingVerifier {
    asked: AtomicUsize,
    also_valid: Mutex<Vec<Signature>>,
}

impl CountingVerifier {
    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    fn take_as_valid(&self, signature: &Signature) {
        self.also_valid
            .lock()
            .expect("not poisoned")
            .push(signature.clone());
    }
}

impl Verifier for CountingVerifier {
    fn verify(&self, key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), VerifyError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.also_valid.lock().expect("not poisoned").contains(sig) {
            return Ok(());
        }
        Ed25519Verifier.verify(key, msg, sig)
    }
}

/// The CIP profile of the test states.
fn profile() -> Profile {
    Profile::Cip(CipProfile {
        deployment: cip_deployment(),
    })
}

/// `plain` signed by node `publisher` under the CIP profile.
fn sign(publisher: u16, plain: PlainMessage) -> SignedMessage {
    profile()
        .sign_message(&member(publisher).signer, plain)
        .expect("the publisher holds the key and the message has a CIP form")
}

/// A signed message of node `publisher` on the topic, at `sequence`.
fn message(publisher: u16, sequence: u64, payload: &[u8]) -> SignedMessage {
    sign(publisher, plain(publisher, topic_t(), sequence, payload))
}

/// The hash of a message under the CIP profile.
fn hash_of(message: &SignedMessage) -> MessageHash {
    profile()
        .message_hash(&message.plain)
        .expect("the message has a CIP form")
}

fn link_key(topic: &TopicId, n: u16) -> LinkKey {
    LinkKey::new(topic.clone(), id(n), LinkKind::Relay)
}

/// Give the state an active link with node `n` on `topic`: both halves, as
/// the handshake of the CIP profile leaves them.
fn link(state: &mut NodeState, topic: &TopicId, n: u16) {
    state.upstream.insert(link_key(topic, n), LinkState::Active);
    state
        .downstream
        .insert(link_key(topic, n), LinkState::Active);
}

/// A state in the CIP profile under the recovery settings given, verifying
/// with a counting verifier: in epoch [`EPOCH`], subscribed to the topic,
/// which is open, with the nodes 0 to 5 registered and active links with
/// the nodes 1, 2 and 3.
fn ready_with(recovery: RecoveryConfig) -> (NodeState, Arc<CountingVerifier>) {
    ready_node(NODE, &[1, 2, 3], recovery)
}

/// [`ready_with`] for node `n`, with active links with the nodes numbered
/// `linked`.
fn ready_node(
    n: u16,
    linked: &[u16],
    recovery: RecoveryConfig,
) -> (NodeState, Arc<CountingVerifier>) {
    let verifier = Arc::new(CountingVerifier {
        asked: AtomicUsize::new(0),
        also_valid: Mutex::new(Vec::new()),
    });
    let fresh = cip_state_recovering(
        Arc::clone(&verifier) as Arc<dyn Verifier>,
        Arc::new(cip_signer(n)),
        strategies_of(n),
        recovery,
    );
    let mut state = in_epoch(fresh, EPOCH);
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(PublicationPolicy::Open));
    state.subscriptions.insert(topic_t());
    state.registered_nodes = registered(&[0, 1, 2, 3, 4, 5]);
    for peer in linked {
        link(&mut state, &topic_t(), *peer);
    }
    (state, verifier)
}

/// [`ready_with`] under the default settings.
fn ready() -> (NodeState, Arc<CountingVerifier>) {
    ready_with(RecoveryConfig::default())
}

/// `message` as node `from` delivers it.
fn delivery(from: u16, message: &SignedMessage) -> Event {
    Event::MessageReceived {
        from: id(from),
        message: Message::Dissemination(message.clone()),
    }
}

/// What `apply` runs for [`delivery`], with the outcome.
fn receive(
    state: &mut NodeState,
    from: u16,
    message: &SignedMessage,
) -> (MessageOutcome, Vec<Effect>) {
    receive_message(state, id(from), message.clone())
}

/// What `apply` runs for `Event::Publish`, with the outcome.
fn publish(state: &mut NodeState, message: &SignedMessage) -> (MessageOutcome, Vec<Effect>) {
    publish_message(state, message.clone())
}

/// The store of a CIP-profile state.
fn store(state: &NodeState) -> &crate::recovery::MessageStore {
    &state
        .recovery
        .as_ref()
        .expect("a CIP-profile state has its recovery state")
        .store
}

/// What the store says of one message.
#[derive(Debug, PartialEq)]
struct Held {
    body: bool,
    slot: Vec<MessageHash>,
    first_epoch: Option<EpochIndex>,
    expires_at: Option<EpochIndex>,
}

/// Everything of a state that a message could change, with what the store
/// says of the messages named.
#[derive(Debug, PartialEq)]
struct Fingerprint {
    subscriptions: BTreeSet<TopicId>,
    received: Vec<ReceivedDelivery>,
    candidates: BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    registered_topics: BTreeMap<TopicId, TopicEntry>,
    registered_nodes: Arc<BTreeSet<PublicKey>>,
    upstream: BTreeMap<LinkKey, LinkState>,
    downstream: BTreeMap<LinkKey, LinkState>,
    epoch: EpochContext,
    synced: bool,
    seen: BTreeSet<MessageHash>,
    admitted_counts: BTreeMap<(TopicId, LinkKind), usize>,
    admitted: BTreeMap<TopicId, BTreeSet<PeerId>>,
    refused_dials: BTreeSet<(TopicId, PeerId)>,
    selected: BTreeSet<(TopicId, PeerId)>,
    stored: Option<(usize, u64)>,
    held: Vec<Held>,
}

fn fingerprint(state: &NodeState, messages: &[&SignedMessage]) -> Fingerprint {
    let store = state.recovery.as_ref().map(|recovery| &recovery.store);
    Fingerprint {
        subscriptions: state.subscriptions.clone(),
        received: state.received.clone(),
        candidates: state.candidates.clone(),
        registered_topics: state
            .registered_topics
            .iter()
            .map(|(topic, entry)| (topic.clone(), entry.clone()))
            .collect(),
        registered_nodes: Arc::clone(&state.registered_nodes),
        upstream: state.upstream.clone(),
        downstream: state.downstream.clone(),
        epoch: state.epoch,
        synced: state.synced,
        seen: state.seen.iter().cloned().collect(),
        admitted_counts: state.admitted_counts.clone(),
        admitted: state.admitted.clone(),
        refused_dials: state.refused_dials.clone(),
        selected: state.selected.clone(),
        stored: store.map(|store| (store.len(), store.bytes())),
        held: store
            .into_iter()
            .flat_map(|store| {
                messages.iter().filter_map(move |message| {
                    let hash = profile().message_hash(&message.plain)?;
                    Some(Held {
                        body: store.contains(&hash),
                        slot: store.slot_hashes(&StreamKey::of(message), message.plain.sequence),
                        first_epoch: store.first_epoch(&hash),
                        expires_at: store.expires_at(&hash),
                    })
                })
            })
            .collect(),
    }
}

/// The notifications among `effects`, in order.
fn notifications(effects: &[Effect]) -> Vec<AppNotification> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Notify(notification) => Some(notification.clone()),
            _ => None,
        })
        .collect()
}

/// The kind of each effect, in order.
fn kinds(effects: &[Effect]) -> Vec<&'static str> {
    effects
        .iter()
        .map(|effect| match effect {
            Effect::Send { .. } => "send",
            Effect::Misbehaved { .. } => "misbehaved",
            Effect::Notify(_) => "notify",
        })
        .collect()
}

/// The forwards among `effects`, by recipient.
fn forwards(effects: &[Effect]) -> Vec<(PeerId, SignedMessage)> {
    let mut sends = signed_sends(effects);
    sends.sort_by(|a, b| a.0.cmp(&b.0));
    sends
}

/// `message` as forwarded to each of the nodes numbered `to`, by recipient.
fn forwarded(message: &SignedMessage, to: &[u16]) -> Vec<(PeerId, SignedMessage)> {
    let mut sends: Vec<_> = to.iter().map(|n| (id(*n), message.clone())).collect();
    sends.sort_by(|a, b| a.0.cmp(&b.0));
    sends
}

/// The delivery of `message` the application is told of: accepted in
/// [`EPOCH`], not late.
fn delivered(
    message: &SignedMessage,
    origin: Origin,
    conflicts_with: Option<&SignedMessage>,
) -> AppNotification {
    let source = match origin {
        Origin::Local => DeliverySource::Publish,
        Origin::Peer(_) => DeliverySource::Dissemination,
    };
    AppNotification::Delivered(Box::new(Delivery {
        message: message.clone(),
        hash: hash_of(message),
        origin,
        source,
        late: false,
        conflicts_with: conflicts_with.map(hash_of),
        first_epoch: EpochIndex::new(EPOCH),
    }))
}

/// Assert that `effects` are exactly the notifications `expected`, in
/// order: nothing was sent and nothing reported.
fn assert_only_notified(effects: &[Effect], expected: &[AppNotification]) {
    assert_eq!(notifications(effects), expected);
    assert_eq!(effects.len(), expected.len(), "{:?}", kinds(effects));
}

/// Assert that `message`, as node `from` delivers it, is dropped for
/// `cause` with no effect and no change to the state.
fn assert_dropped_unchanged(
    state: &mut NodeState,
    from: u16,
    message: &SignedMessage,
    cause: DropCause,
) {
    let before = fingerprint(state, &[message]);
    let (outcome, effects) = receive(state, from, message);
    assert_eq!(outcome, Err(cause));
    assert!(effects.is_empty(), "a drop for {cause:?} has no effect");
    assert_eq!(fingerprint(state, &[message]), before);
}

// ---- construction ----------------------------------------------------------

#[test]
fn a_state_enters_the_cip_profile_with_a_store_and_a_prototype_state_has_none() {
    let prototype = node_state("self", HashSet::new());
    assert!(prototype.recovery.is_none());

    let settings = RecoveryConfig {
        default_retention_epochs: 9,
        ..RecoveryConfig::default()
    };
    let (state, _) = ready_with(settings.clone());
    let recovery = state.recovery.as_ref().expect("present");
    assert_eq!(recovery.config, settings);
    assert_eq!((recovery.store.len(), recovery.store.bytes()), (0, 0));
}

#[test]
fn into_cip_refuses_recovery_settings_that_are_out_of_bounds() {
    let prototype = || {
        NodeState::new(
            id(NODE),
            BTreeSet::new(),
            0,
            Arc::new(Ed25519Verifier),
            Arc::new(cip_signer(NODE)),
            strategies(),
            Arc::new(ForwardToAll),
        )
    };
    let parts = |recovery| CipParts {
        profile: CipProfile {
            deployment: cip_deployment(),
        },
        epoch: EpochConfig::default(),
        recovery,
    };

    let no_retention = RecoveryConfig {
        max_retention_epochs: 0,
        ..RecoveryConfig::default()
    };
    assert!(matches!(
        prototype().into_cip(parts(no_retention)),
        Err(ProfileError::Recovery(RecoveryConfigError::TooSmall {
            name: "max_retention_epochs",
            min: 1
        }))
    ));

    let stream_above_store = RecoveryConfig {
        store_max_bytes: MIN_STREAM_MAX_BYTES,
        stream_max_bytes: MIN_STREAM_MAX_BYTES + 1,
        ..RecoveryConfig::default()
    };
    assert!(matches!(
        prototype().into_cip(parts(stream_above_store)),
        Err(ProfileError::Recovery(
            RecoveryConfigError::StreamExceedsStore
        ))
    ));

    assert!(prototype()
        .into_cip(parts(RecoveryConfig::default()))
        .is_ok());
}

// ---- a message that is accepted --------------------------------------------

// Through `apply`: the application is told first, then the message is sent
// on every link of the topic but the one it arrived on, unchanged.
#[test]
fn a_received_message_is_stored_delivered_and_forwarded() {
    let (mut state, verifier) = ready();
    let m = message(4, 0, b"hello");

    let effects = apply(&mut state, delivery(1, &m));

    assert_eq!(kinds(&effects), ["notify", "send", "send"]);
    assert_eq!(
        notifications(&effects),
        vec![delivered(&m, Origin::Peer(id(1)), None)]
    );
    assert_eq!(forwards(&effects), forwarded(&m, &[2, 3]));
    assert_eq!(verifier.asked(), 1);

    let hash = hash_of(&m);
    assert_eq!(store(&state).get(&hash), Some(&m));
    assert_eq!(store(&state).len(), 1);
    assert_eq!(
        store(&state).first_epoch(&hash),
        Some(EpochIndex::new(EPOCH))
    );
    assert_eq!(
        state.received,
        vec![ReceivedDelivery {
            origin: Origin::Peer(id(1)),
            message: Message::Dissemination(m),
        }]
    );
    // The prototype's set of hashes is not the CIP profile's.
    assert!(state.seen.is_empty());
}

// Through `apply`: a publication is the same path with no arrival link.
#[test]
fn a_published_message_is_stored_delivered_and_sent_on_every_link() {
    let (mut state, verifier) = ready();
    let m = message(4, 0, b"hello");

    let effects = apply(&mut state, Event::Publish(m.clone()));

    assert_eq!(kinds(&effects), ["notify", "send", "send", "send"]);
    assert_eq!(
        notifications(&effects),
        vec![delivered(&m, Origin::Local, None)]
    );
    assert_eq!(forwards(&effects), forwarded(&m, &[1, 2, 3]));
    assert_eq!(verifier.asked(), 1);
    assert_eq!(store(&state).get(&hash_of(&m)), Some(&m));
    assert_eq!(
        state.received,
        vec![ReceivedDelivery {
            origin: Origin::Local,
            message: Message::Dissemination(m),
        }]
    );
}

// The node's own key publishes like any other registered node's.
#[test]
fn the_node_publishes_under_its_own_key() {
    let (mut state, _) = ready();
    let m = message(NODE, 0, b"mine");
    let (outcome, effects) = publish(&mut state, &m);
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        notifications(&effects),
        vec![delivered(&m, Origin::Local, None)]
    );
    assert_eq!(forwards(&effects), forwarded(&m, &[1, 2, 3]));
}

#[test]
fn a_node_with_no_other_link_delivers_and_forwards_nothing() {
    let (mut state, _) = ready();
    for n in [2, 3] {
        state.upstream.remove(&link_key(&topic_t(), n));
        state.downstream.remove(&link_key(&topic_t(), n));
    }
    let m = message(4, 0, b"hello");
    let (outcome, effects) = receive(&mut state, 1, &m);
    assert_eq!(outcome, Ok(()));
    assert_eq!(kinds(&effects), ["notify"]);
}

// The functions the tests below call are the ones `apply` runs.
#[test]
fn apply_returns_the_effects_of_the_message_path() {
    let m = message(4, 0, b"hello");
    let other = message(5, 3, b"other");

    let (mut via_apply, _) = ready();
    let (mut direct, _) = ready();
    let from_apply = apply(&mut via_apply, delivery(1, &m));
    let (_, from_function) = receive(&mut direct, 1, &m);
    assert_eq!(kinds(&from_apply), kinds(&from_function));
    assert_eq!(notifications(&from_apply), notifications(&from_function));
    assert_eq!(forwards(&from_apply), forwards(&from_function));

    let from_apply = apply(&mut via_apply, Event::Publish(other.clone()));
    let (_, from_function) = publish(&mut direct, &other);
    assert_eq!(kinds(&from_apply), kinds(&from_function));
    assert_eq!(notifications(&from_apply), notifications(&from_function));
    assert_eq!(forwards(&from_apply), forwards(&from_function));
    assert_eq!(
        fingerprint(&via_apply, &[&m, &other]),
        fingerprint(&direct, &[&m, &other])
    );
}

// ---- the checks, each with its cause ---------------------------------------

// Check 0: the peer that delivers holds an active link on the topic.
#[test]
fn check_0_a_message_from_a_peer_without_an_active_link_is_not_linked() {
    let (mut state, verifier) = ready();
    let m = message(4, 0, b"hello");

    // Node 4 has no link, although it is the publisher and is registered.
    assert_dropped_unchanged(&mut state, 4, &m, DropCause::NotLinked);

    // A dial that is still pending is not a link.
    state
        .upstream
        .insert(link_key(&topic_t(), 5), LinkState::AwaitingAccept);
    assert_dropped_unchanged(&mut state, 5, &m, DropCause::NotLinked);

    // A link on another topic is not a link on this one.
    let other = cip_topic(0x78);
    link(&mut state, &other, 4);
    assert_dropped_unchanged(&mut state, 4, &m, DropCause::NotLinked);

    assert_eq!(verifier.asked(), 0);
    assert!(apply(&mut state, delivery(4, &m)).is_empty());
}

// Check 0': the node subscribes to the topic.
#[test]
fn check_0_prime_a_message_on_a_topic_the_node_does_not_subscribe_to() {
    let (mut state, verifier) = ready();
    let other = cip_topic(0x78);
    state.registered_topics.insert(
        other.clone(),
        TopicEntry::from_policy(PublicationPolicy::Open),
    );
    link(&mut state, &other, 1);
    let m = sign(4, plain(4, other, 0, b"hello"));

    assert_dropped_unchanged(&mut state, 1, &m, DropCause::TopicNotSubscribed);
    let (outcome, effects) = publish(&mut state, &m);
    assert_eq!(outcome, Err(DropCause::TopicNotSubscribed));
    assert!(effects.is_empty());
    assert_eq!(verifier.asked(), 0);
}

// Check 1: the topic is registered. The snapshot keeps every subscribed
// topic registered, so the state is written: the check stands for a state
// in which it did not.
#[test]
fn check_1_a_message_on_a_topic_that_is_not_registered() {
    let (mut state, verifier) = ready();
    let other = cip_topic(0x78);
    state.subscriptions.insert(other.clone());
    link(&mut state, &other, 1);
    let m = sign(4, plain(4, other, 0, b"hello"));

    assert_dropped_unchanged(&mut state, 1, &m, DropCause::TopicNotRegistered);
    let (outcome, effects) = publish(&mut state, &m);
    assert_eq!(outcome, Err(DropCause::TopicNotRegistered));
    assert!(effects.is_empty());
    assert_eq!(verifier.asked(), 0);
}

// Check 2: the publisher may publish. On an open topic that is the key of a
// registered node and no other.
#[test]
fn check_2_an_open_topic_accepts_the_keys_of_registered_nodes_only() {
    let (mut state, verifier) = ready();

    // Node 6 holds a valid key and signs correctly; it is not registered.
    let unregistered = message(6, 0, b"hello");
    assert_dropped_unchanged(
        &mut state,
        1,
        &unregistered,
        DropCause::PublisherNotAuthorized,
    );
    let (outcome, effects) = publish(&mut state, &unregistered);
    assert_eq!(outcome, Err(DropCause::PublisherNotAuthorized));
    assert!(effects.is_empty());
    assert_eq!(verifier.asked(), 0, "refused before the signature is read");

    // Registered, the same message is accepted.
    state.registered_nodes = registered(&[0, 1, 2, 3, 4, 5, 6]);
    let (outcome, _) = receive(&mut state, 1, &unregistered);
    assert_eq!(outcome, Ok(()));

    // A registered node that delivers its own message is its publisher too.
    let own = message(2, 0, b"from the peer itself");
    let (outcome, _) = receive(&mut state, 2, &own);
    assert_eq!(outcome, Ok(()));
}

#[test]
fn check_2_a_restricted_topic_accepts_its_listed_keys_only() {
    let (mut state, _) = ready();
    // Node 6 is listed and not registered; node 4 is registered and not
    // listed.
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(restricted(&[6])));
    assert_dropped_unchanged(
        &mut state,
        1,
        &message(4, 0, b"hello"),
        DropCause::PublisherNotAuthorized,
    );
    let (outcome, _) = receive(&mut state, 1, &message(6, 0, b"hello"));
    assert_eq!(outcome, Ok(()));
}

#[test]
fn check_2_a_restricted_topic_with_an_empty_list_accepts_nobody() {
    let (mut state, verifier) = ready();
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(restricted(&[])));
    for publisher in [NODE, 1, 4, 6] {
        let m = message(publisher, 0, b"hello");
        assert_dropped_unchanged(&mut state, 1, &m, DropCause::PublisherNotAuthorized);
        let (outcome, effects) = publish(&mut state, &m);
        assert_eq!(outcome, Err(DropCause::PublisherNotAuthorized));
        assert!(effects.is_empty());
    }
    assert_eq!(verifier.asked(), 0);
}

// Check 4, first half: the message has a form in the profile. One whose
// payload is longer than the CIP's limit has none, and so has no bytes a
// signature could cover: it is dropped before the verifier is asked, and the
// link is kept.
#[test]
fn check_4_a_message_with_no_cip_form_is_malformed_for_the_profile() {
    let (mut state, verifier) = ready();
    let too_long = vec![0x61; crate::cip::message::MAX_PAYLOAD_LEN + 1];
    let m = SignedMessage {
        plain: plain(4, topic_t(), 0, &too_long),
        signature: Signature::new(vec![0x5a; 64]),
    };
    assert_dropped_unchanged(&mut state, 1, &m, DropCause::MalformedForProfile);
    let (outcome, effects) = publish(&mut state, &m);
    assert_eq!(outcome, Err(DropCause::MalformedForProfile));
    assert!(effects.is_empty());

    // A payload of exactly the limit has a form.
    let at_limit = message(4, 1, &too_long[1..]);
    let (outcome, _) = receive(&mut state, 1, &at_limit);
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        verifier.asked(),
        1,
        "asked for the message of the limit only"
    );

    // A topic given by a name has no form either, whatever the state holds
    // for it.
    let named = topic("named");
    state.subscriptions.insert(named.clone());
    state.registered_topics.insert(
        named.clone(),
        TopicEntry::from_policy(PublicationPolicy::Open),
    );
    link(&mut state, &named, 1);
    let on_a_name = SignedMessage {
        plain: plain(4, named, 0, b"hello"),
        signature: Signature::new(vec![0x5a; 64]),
    };
    assert_dropped_unchanged(&mut state, 1, &on_a_name, DropCause::MalformedForProfile);
    assert_eq!(verifier.asked(), 1);
}

// Check 4, second half: the signature verifies. A peer that forwards a
// message that passed every earlier check and does not verify loses its
// link, both halves, and is reported; nothing is said to it. The admission
// set and the node's own selections are not the link's and stay.
#[test]
fn check_4_a_received_message_with_an_invalid_signature_severs_the_link() {
    let (mut state, verifier) = ready();
    state
        .admitted
        .insert(topic_t(), BTreeSet::from([id(1), id(2)]));
    state
        .admitted_counts
        .insert((topic_t(), LinkKind::Relay), 2);
    state.selected.insert((topic_t(), id(1)));
    let mut m = message(4, 0, b"hello");
    m.plain.sequence = 1;

    let mut expected = fingerprint(&state, &[&m]);
    let effects = apply(&mut state, delivery(1, &m));

    match effects.as_slice() {
        [report @ Effect::Misbehaved {
            peer,
            topic,
            kind: LinkKind::Relay,
            cause: "invalid_signature",
        }] => {
            assert_eq!((peer, topic), (&id(1), &topic_t()));
            assert!(!report.is_handshake_violation());
        }
        _ => panic!("one report of the severed link, and nothing sent"),
    }
    expected.upstream.remove(&link_key(&topic_t(), 1));
    expected.downstream.remove(&link_key(&topic_t(), 1));
    assert_eq!(fingerprint(&state, &[&m]), expected);
    assert_eq!(verifier.asked(), 1);

    // The cause, from the function `apply` ran; the link with node 2 goes
    // the same way.
    let (outcome, _) = receive(&mut state, 2, &m);
    assert_eq!(outcome, Err(DropCause::InvalidSignature));
    assert_eq!(state.upstream.len(), 1);
    assert_eq!(state.downstream.len(), 1);
}

// On the publish path there is no link to sever: the message is dropped and
// that is all.
#[test]
fn check_4_a_published_message_with_an_invalid_signature_is_dropped_and_nothing_else() {
    let (mut state, verifier) = ready();
    let mut m = message(4, 0, b"hello");
    m.plain.sequence = 1;

    let before = fingerprint(&state, &[&m]);
    assert!(apply(&mut state, Event::Publish(m.clone())).is_empty());
    assert_eq!(fingerprint(&state, &[&m]), before);

    let (outcome, effects) = publish(&mut state, &m);
    assert_eq!(outcome, Err(DropCause::InvalidSignature));
    assert!(effects.is_empty());
    assert_eq!(fingerprint(&state, &[&m]), before);
    assert_eq!(verifier.asked(), 2);
}

// The order of the checks: the topic and the publisher's standing are asked
// before the signature is read. A message that fails an earlier check and
// carries a signature that does not verify is dropped for the earlier
// check, the link is kept, and the verifier is not asked.
#[test]
fn a_bad_signature_is_not_looked_at_before_the_checks_that_need_none() {
    let (mut state, verifier) = ready();
    let mut unregistered = message(6, 0, b"hello");
    unregistered.signature = Signature::new(vec![0x5a; 64]);
    assert_dropped_unchanged(
        &mut state,
        1,
        &unregistered,
        DropCause::PublisherNotAuthorized,
    );

    let other = cip_topic(0x78);
    link(&mut state, &other, 1);
    let mut unsubscribed = sign(4, plain(4, other, 0, b"hello"));
    unsubscribed.signature = Signature::new(vec![0x5a; 64]);
    assert_dropped_unchanged(&mut state, 1, &unsubscribed, DropCause::TopicNotSubscribed);

    assert_eq!(verifier.asked(), 0);
}

// Check 5 and the fast path before the signature: a copy of a held message
// with the very signature that was verified when it was accepted is a
// duplicate, and the verifier is not asked again.
#[test]
fn check_5_a_byte_identical_duplicate_is_dropped_without_verification() {
    let (mut state, verifier) = ready();
    let m = message(4, 0, b"hello");
    let (outcome, _) = receive(&mut state, 1, &m);
    assert_eq!(outcome, Ok(()));
    assert_eq!(verifier.asked(), 1);

    // From the same peer, from another peer, and published.
    assert_dropped_unchanged(&mut state, 1, &m, DropCause::Duplicate);
    assert_dropped_unchanged(&mut state, 2, &m, DropCause::Duplicate);
    let before = fingerprint(&state, &[&m]);
    let (outcome, effects) = publish(&mut state, &m);
    assert_eq!(outcome, Err(DropCause::Duplicate));
    assert!(effects.is_empty());
    assert_eq!(fingerprint(&state, &[&m]), before);

    assert_eq!(verifier.asked(), 1, "no copy was verified again");
    assert!(apply(&mut state, delivery(3, &m)).is_empty());
    assert_eq!(verifier.asked(), 1);
}

// A copy of a held message with other signature bytes was not verified
// before, so it is verified now. If it verifies it is the duplicate it
// claims to be.
#[test]
fn check_5_a_known_hash_with_another_valid_signature_is_verified_and_is_a_duplicate() {
    let (mut state, verifier) = ready();
    let m = message(4, 0, b"hello");
    let (outcome, _) = receive(&mut state, 1, &m);
    assert_eq!(outcome, Ok(()));

    let mut resigned = m.clone();
    resigned.signature = Signature::new(vec![0xab; 64]);
    verifier.take_as_valid(&resigned.signature);
    assert_eq!(hash_of(&resigned), hash_of(&m));

    assert_dropped_unchanged(&mut state, 2, &resigned, DropCause::Duplicate);
    assert_eq!(verifier.asked(), 2, "the other signature was verified");
    // The copy the store holds is the one it accepted.
    assert_eq!(store(&state).get(&hash_of(&m)), Some(&m));
}

// If it does not verify, the peer forwarded a forged copy of a message the
// node holds, and loses its link like any peer that forwards a message with
// an invalid signature.
#[test]
fn check_5_a_known_hash_with_an_invalid_signature_is_verified_and_severs() {
    let (mut state, verifier) = ready();
    let m = message(4, 0, b"hello");
    let (outcome, _) = receive(&mut state, 1, &m);
    assert_eq!(outcome, Ok(()));

    let mut forged = m.clone();
    forged.signature = Signature::new(vec![0xcd; 64]);
    let mut expected = fingerprint(&state, &[&m]);

    let (outcome, effects) = receive(&mut state, 2, &forged);

    assert_eq!(outcome, Err(DropCause::InvalidSignature));
    assert_eq!(
        misbehaved(&effects),
        vec![(id(2), topic_t(), "invalid_signature")]
    );
    assert_eq!(kinds(&effects), ["misbehaved"]);
    expected.upstream.remove(&link_key(&topic_t(), 2));
    expected.downstream.remove(&link_key(&topic_t(), 2));
    assert_eq!(fingerprint(&state, &[&m]), expected);
    assert_eq!(verifier.asked(), 2);
}

// Check 6: two different contents for one topic, publisher and sequence
// number are both accepted, delivered and forwarded, the second marked and
// the pair reported; a third is dropped.
#[test]
fn check_6_a_second_content_is_delivered_as_a_conflict_and_a_third_is_dropped() {
    let (mut state, _) = ready();
    let first = message(4, 9, b"one");
    let second = message(4, 9, b"two");
    let third = message(4, 9, b"three");

    let effects = apply(&mut state, delivery(1, &first));
    assert_eq!(
        notifications(&effects),
        vec![delivered(&first, Origin::Peer(id(1)), None)]
    );

    let effects = apply(&mut state, delivery(2, &second));
    assert_eq!(kinds(&effects), ["notify", "notify", "send", "send"]);
    assert_eq!(
        notifications(&effects),
        vec![
            delivered(&second, Origin::Peer(id(2)), Some(&first)),
            AppNotification::Equivocation {
                stream: StreamKey::of(&first),
                sequence: 9,
                first: hash_of(&first),
                second: hash_of(&second),
            },
        ]
    );
    assert_eq!(forwards(&effects), forwarded(&second, &[1, 3]));
    assert_eq!(state.received.len(), 2);
    assert_eq!(store(&state).len(), 2);

    // The third, from each peer and published: dropped, nothing changed.
    let before = fingerprint(&state, &[&first, &second, &third]);
    for from in [1, 2, 3] {
        let (outcome, effects) = receive(&mut state, from, &third);
        assert_eq!(outcome, Err(DropCause::SequenceConflict));
        assert!(effects.is_empty());
    }
    let (outcome, effects) = publish(&mut state, &third);
    assert_eq!(outcome, Err(DropCause::SequenceConflict));
    assert!(effects.is_empty());
    assert!(apply(&mut state, delivery(3, &third)).is_empty());
    assert_eq!(fingerprint(&state, &[&first, &second, &third]), before);

    // Each of the pair is a duplicate from now on.
    assert_dropped_unchanged(&mut state, 3, &first, DropCause::Duplicate);
    assert_dropped_unchanged(&mut state, 3, &second, DropCause::Duplicate);

    // Another sequence number of the same publisher, and the same sequence
    // number of another publisher, are other slots.
    let (outcome, _) = receive(&mut state, 1, &message(4, 10, b"three"));
    assert_eq!(outcome, Ok(()));
    let (outcome, effects) = receive(&mut state, 1, &message(5, 9, b"three"));
    assert_eq!(outcome, Ok(()));
    assert_eq!(notifications(&effects).len(), 1);
}

// The ceiling holds for the node's own publications as for any other.
#[test]
fn check_6_a_second_published_content_is_reported_and_a_third_is_dropped() {
    let (mut state, _) = ready();
    let first = message(NODE, 0, b"one");
    let second = message(NODE, 0, b"two");
    let third = message(NODE, 0, b"three");

    apply(&mut state, Event::Publish(first.clone()));
    let effects = apply(&mut state, Event::Publish(second.clone()));
    assert_eq!(
        kinds(&effects),
        ["notify", "notify", "send", "send", "send"]
    );
    assert_eq!(
        notifications(&effects),
        vec![
            delivered(&second, Origin::Local, Some(&first)),
            AppNotification::Equivocation {
                stream: StreamKey::of(&first),
                sequence: 0,
                first: hash_of(&first),
                second: hash_of(&second),
            },
        ]
    );
    let (outcome, effects) = publish(&mut state, &third);
    assert_eq!(outcome, Err(DropCause::SequenceConflict));
    assert!(effects.is_empty());
}

// ---- what the store is told ------------------------------------------------

/// The epoch at which the store lets go of `message`.
fn expiry(state: &NodeState, message: &SignedMessage) -> Option<u64> {
    store(state)
        .expires_at(&hash_of(message))
        .map(EpochIndex::get)
}

#[test]
fn the_retention_of_a_topic_is_what_its_entry_states() {
    let (mut state, _) = ready();
    assert_eq!(state.topic_retention(&topic_t()), None, "none stated");
    assert_eq!(state.topic_retention(&cip_topic(0x78)), None, "no entry");
    state.registered_topics.insert(
        topic_t(),
        TopicEntry::from_policy(PublicationPolicy::Open).with_retention(5),
    );
    assert_eq!(state.topic_retention(&topic_t()), Some(5));
    assert_eq!(state.topic_retention(&cip_topic(0x78)), None);
}

// A message accepted in epoch e on a topic with retention R leaves at
// e + R + 1. R is the topic's, held to what the node honours, or the
// node's default where the topic states none.
#[test]
fn a_message_is_stored_for_its_topics_retention_from_the_epoch_of_acceptance() {
    let settings = RecoveryConfig {
        default_retention_epochs: 3,
        max_retention_epochs: 40,
        ..RecoveryConfig::default()
    };
    let (mut state, _) = ready_with(settings);

    let by_default = message(4, 0, b"a");
    assert_eq!(receive(&mut state, 1, &by_default).0, Ok(()));
    assert_eq!(expiry(&state, &by_default), Some(EPOCH + 3 + 1));

    state.registered_topics.insert(
        topic_t(),
        TopicEntry::from_policy(PublicationPolicy::Open).with_retention(5),
    );
    let stated = message(4, 1, b"b");
    assert_eq!(receive(&mut state, 1, &stated).0, Ok(()));
    assert_eq!(expiry(&state, &stated), Some(EPOCH + 5 + 1));

    state.registered_topics.insert(
        topic_t(),
        TopicEntry::from_policy(PublicationPolicy::Open).with_retention(100),
    );
    let clamped = message(4, 2, b"c");
    assert_eq!(receive(&mut state, 1, &clamped).0, Ok(()));
    assert_eq!(expiry(&state, &clamped), Some(EPOCH + 40 + 1));

    // The epoch of first acceptance is the node's, not one the message
    // could name; a later epoch counts from itself.
    state.epoch.index = EpochIndex::new(EPOCH + 2);
    let later = message(4, 3, b"d");
    let (_, effects) = receive(&mut state, 1, &later);
    assert_eq!(expiry(&state, &later), Some(EPOCH + 2 + 40 + 1));
    match notifications(&effects).as_slice() {
        [AppNotification::Delivered(delivery)] => {
            assert_eq!(delivery.first_epoch, EpochIndex::new(EPOCH + 2));
        }
        _ => panic!("one delivery"),
    }
    // What was stored before is where it was.
    assert_eq!(expiry(&state, &by_default), Some(EPOCH + 3 + 1));
}

// The list of received deliveries is kept or not as the settings say; the
// application is told either way.
#[test]
fn deliveries_are_recorded_in_the_list_only_when_the_settings_say_so() {
    let settings = RecoveryConfig {
        delivery_record: DeliveryRecord::NotificationsOnly,
        ..RecoveryConfig::default()
    };
    let (mut state, _) = ready_with(settings);
    let m = message(4, 0, b"hello");
    let effects = apply(&mut state, delivery(1, &m));
    assert_eq!(
        notifications(&effects),
        vec![delivered(&m, Origin::Peer(id(1)), None)]
    );
    assert_eq!(forwards(&effects), forwarded(&m, &[2, 3]));
    assert!(state.received.is_empty());
    assert_eq!(store(&state).get(&hash_of(&m)), Some(&m));

    let (mut both, _) = ready();
    apply(&mut both, delivery(1, &m));
    assert_eq!(both.received.len(), 1);
}

/// A state like [`ready`] whose store holds the least `validate` permits,
/// subscribed to three open topics, with a small message of node 4 held on
/// the second and the third. Each topic's share of the store is then a
/// third of it: 43,861 bytes.
fn small_store() -> (NodeState, Arc<CountingVerifier>, [TopicId; 3]) {
    let settings = RecoveryConfig {
        store_max_bytes: MIN_STREAM_MAX_BYTES,
        stream_max_bytes: MIN_STREAM_MAX_BYTES,
        ..RecoveryConfig::default()
    };
    let (mut state, verifier) = ready_with(settings);
    let topics = [topic_t(), cip_topic(0x78), cip_topic(0x79)];
    for other in &topics[1..] {
        state.registered_topics.insert(
            other.clone(),
            TopicEntry::from_policy(PublicationPolicy::Open),
        );
        state.subscriptions.insert(other.clone());
        let (outcome, _) = publish(&mut state, &sign(4, plain(4, other.clone(), 0, b"small")));
        assert_eq!(outcome, Ok(()));
    }
    assert_eq!(store(&state).len(), 2);
    (state, verifier, topics)
}

/// A payload whose message is accounted above a third of the smallest
/// store, so that its body cannot be held by [`small_store`].
fn payload_above_a_share(fill: u8) -> Vec<u8> {
    let share = usize::try_from(MIN_STREAM_MAX_BYTES / 3).expect("fits");
    let overhead = usize::try_from(STORED_OVERHEAD_BYTES).expect("fits");
    vec![fill; share - overhead + 1]
}

// A message the store cannot keep is accepted all the same, and the
// application receives it. It is not forwarded: the store's record of a
// message is what makes its next copy a duplicate, and a node that forwarded
// what it does not record would forward every copy that came back to it.
//
// Without its body a first content leaves no trace in the store, and the
// acceptance point in this form knows nothing but the store: the same
// message arriving again is accepted and delivered again. That is a known
// limit of this form, and this is a test to turn round when a stream's
// accepted positions are tracked: the second arrival is then dropped.
#[test]
fn a_first_content_the_store_cannot_hold_is_delivered_and_never_forwarded() {
    let (mut state, _, _) = small_store();
    let large = message(4, 0, &payload_above_a_share(0x61));

    for from in [1, 1, 2] {
        let (outcome, effects) = receive(&mut state, from, &large);
        assert_eq!(outcome, Ok(()));
        assert_only_notified(&effects, &[delivered(&large, Origin::Peer(id(from)), None)]);
        assert!(!store(&state).contains(&hash_of(&large)));
        assert!(store(&state)
            .slot_hashes(&StreamKey::of(&large), 0)
            .is_empty());
        assert_eq!(store(&state).len(), 2, "the other topics kept theirs");
    }
    assert_eq!(state.received.len(), 3 + 2);
}

// The node's own publication is held to the same rule: one the store cannot
// keep reaches the node's application and no link.
#[test]
fn a_publication_the_store_cannot_hold_is_delivered_and_sent_to_nobody() {
    let (mut state, _, _) = small_store();
    let large = message(NODE, 0, &payload_above_a_share(0x63));

    let (outcome, effects) = publish(&mut state, &large);
    assert_eq!(outcome, Ok(()));
    assert_only_notified(&effects, &[delivered(&large, Origin::Local, None)]);
    assert!(!store(&state).contains(&hash_of(&large)));

    // One the store keeps goes to every link, as before.
    let small = message(NODE, 1, b"small");
    let (_, effects) = publish(&mut state, &small);
    assert_eq!(forwards(&effects), forwarded(&small, &[1, 2, 3]));
}

// A second content the store cannot hold is one of the pair all the same:
// the slot records it. Offered again it is a duplicate, found by the slot
// after its signature was verified, there being no held copy to compare
// with; and a third content is beyond the pair.
#[test]
fn a_second_content_the_store_cannot_hold_still_completes_the_pair() {
    let (mut state, verifier, _) = small_store();
    let first = message(4, 0, b"small");
    let second = message(4, 0, &payload_above_a_share(0x62));
    let third = message(4, 0, b"third");

    let (outcome, _) = receive(&mut state, 1, &first);
    assert_eq!(outcome, Ok(()));
    let effects = apply(&mut state, delivery(1, &second));
    assert_eq!(
        notifications(&effects),
        vec![
            delivered(&second, Origin::Peer(id(1)), Some(&first)),
            AppNotification::Equivocation {
                stream: StreamKey::of(&first),
                sequence: 0,
                first: hash_of(&first),
                second: hash_of(&second),
            },
        ]
    );
    assert_eq!(forwards(&effects), forwarded(&second, &[2, 3]));
    assert!(!store(&state).contains(&hash_of(&second)));

    let asked = verifier.asked();
    assert_dropped_unchanged(&mut state, 2, &second, DropCause::Duplicate);
    assert_eq!(verifier.asked(), asked + 1);
    assert_dropped_unchanged(&mut state, 2, &third, DropCause::SequenceConflict);
}

// ---- what the store does not record ----------------------------------------
//
// The store forgets a slot with its last body, and the acceptance point in
// this form knows nothing but the store. A message is forwarded only if the
// store records it once it is accepted, so that a message no store records
// stops at the node it reached and none circulates without end. What
// remains until a stream's accepted positions are tracked is stated by the
// tests named `until_positions_are_tracked_`: each asserts a limit, and is
// a test to turn round then. Two of the limits are of forwarding itself: a
// message the store let go of crosses the mesh again once the store can
// record it, and a new message the store cannot record is not forwarded.

/// Settings with the smallest bound for a stream, which holds two messages
/// of [`BULK`] bytes and not three, and the default store.
fn narrow_streams() -> RecoveryConfig {
    RecoveryConfig {
        stream_max_bytes: MIN_STREAM_MAX_BYTES,
        ..RecoveryConfig::default()
    }
}

/// The payload length of the messages that fill a stream of
/// [`narrow_streams`]: accounted at 60,256 bytes each.
const BULK: usize = 60_000;

/// A message of [`BULK`] bytes, every byte `fill`.
fn bulk(publisher: u16, sequence: u64, fill: u8) -> SignedMessage {
    message(publisher, sequence, &vec![fill; BULK])
}

// Under the default settings a stream holds 255 messages of the largest
// payload. Below such a stream a message is the one that leaves when it is
// inserted, so the store keeps no trace of it: it is delivered, and it is
// not forwarded, however often and from whomever it arrives.
#[test]
fn a_message_below_a_full_stream_is_delivered_and_never_forwarded() {
    let (mut state, _) = ready();
    let largest = vec![0x6c; crate::cip::message::MAX_PAYLOAD_LEN];
    for sequence in 1000..1255 {
        let m = message(4, sequence, &largest);
        let (outcome, effects) = receive(&mut state, 1, &m);
        assert_eq!(outcome, Ok(()));
        assert_eq!(forwards(&effects), forwarded(&m, &[2, 3]));
    }
    let stream = StreamKey::of(&message(4, 0, b"old"));
    assert_eq!(store(&state).len(), 255);
    assert_eq!(
        store(&state).stream_bytes(&stream),
        RecoveryConfig::default().stream_max_bytes - 256,
        "one byte more than the overhead of a body no longer fits"
    );

    let old = message(4, 0, b"old");
    for from in [1, 1, 2, 3] {
        let (outcome, effects) = receive(&mut state, from, &old);
        assert_eq!(outcome, Ok(()));
        assert_only_notified(&effects, &[delivered(&old, Origin::Peer(id(from)), None)]);
        assert!(store(&state).slot_hashes(&stream, 0).is_empty());
        assert_eq!(store(&state).len(), 255, "the stream kept its top");
    }
    let (outcome, effects) = publish(&mut state, &old);
    assert_eq!(outcome, Ok(()));
    assert_only_notified(&effects, &[delivered(&old, Origin::Local, None)]);
}

/// Four nodes, numbered 0 to 3, each linked with the three others, under
/// [`narrow_streams`]; node 0 also has a link with node 4, which is not one
/// of the four.
fn clique() -> Vec<NodeState> {
    clique_under(&narrow_streams())
}

/// [`clique`] under the recovery settings given.
fn clique_under(settings: &RecoveryConfig) -> Vec<NodeState> {
    (0..4_u16)
        .map(|n| {
            let mut linked: Vec<u16> = (0..4).filter(|other| *other != n).collect();
            if n == 0 {
                linked.push(4);
            }
            ready_node(n, &linked, settings.clone()).0
        })
        .collect()
}

/// Deliver `message` from node `from` to node `to` of `nodes` and then
/// every copy the four send one another, round by round, for at most
/// `rounds` rounds. Returns how many copies were delivered in each round
/// and how many times an application was told of the message.
fn flood(
    nodes: &mut [NodeState],
    from: u16,
    to: u16,
    message: &SignedMessage,
    rounds: usize,
) -> (Vec<usize>, usize) {
    let mut in_flight = vec![(from, to)];
    let mut per_round = Vec::new();
    let mut notified = 0;
    while !in_flight.is_empty() && per_round.len() < rounds {
        per_round.push(in_flight.len());
        let mut next = Vec::new();
        for (from, to) in in_flight {
            let effects = apply(&mut nodes[usize::from(to)], delivery(from, message));
            notified += notifications(&effects).len();
            for (recipient, sent) in signed_sends(&effects) {
                assert_eq!(&sent, message);
                let recipient = (0..CAST)
                    .find(|n| id(*n) == recipient)
                    .expect("a send goes to a numbered node");
                if recipient < 4 {
                    next.push((to, recipient));
                }
            }
        }
        in_flight = next;
    }
    (per_round, notified)
}

// Dissemination ends: in a mesh where every pair of nodes is linked a
// message crosses each node once, whether the nodes keep it or not. The
// two messages that fill the stream reach all four and stop when every copy
// meets a node that holds the message. The third, of a lower sequence
// number, is kept by none of them; it is delivered where it arrived and
// sent no further, so no copy can come back to be accepted again.
#[test]
fn a_message_no_node_records_does_not_circulate() {
    let mut nodes = clique();
    for sequence in [1, 2] {
        let (per_round, notified) = flood(&mut nodes, 4, 0, &bulk(5, sequence, 0x61), 6);
        // Node 0, then the three it sends to, then the two copies each of
        // those sends to the other two, which are duplicates.
        assert_eq!(per_round, [1, 3, 6]);
        assert_eq!(notified, 4, "each of the four was told once");
    }

    let below = bulk(5, 0, 0x62);
    let (per_round, notified) = flood(&mut nodes, 4, 0, &below, 6);
    assert_eq!(per_round, [1], "the one copy that arrived");
    assert_eq!(notified, 1);
    for node in &nodes {
        assert!(store(node)
            .slot_hashes(&StreamKey::of(&below), 0)
            .is_empty());
        assert_eq!(store(node).len(), 2);
    }
}

// A second content that leaves the store with the first, in the insertion
// that brought it, is reported like any second content and is not
// forwarded: the slot it completed is gone, so its next copy would be a
// first content again. Sequence number 0 holds a small first content below
// two messages that nearly fill the stream; the second content of
// sequence number 0 takes the stream over its bound, which evicts from the
// lowest sequence number upwards: the first content, then the second.
#[test]
fn a_second_content_that_leaves_with_the_first_is_reported_and_not_forwarded() {
    let (mut state, _) = ready_with(narrow_streams());
    let first = message(4, 0, b"one");
    for m in [&first, &bulk(4, 1, 0x61), &bulk(4, 2, 0x61)] {
        let (outcome, effects) = receive(&mut state, 1, m);
        assert_eq!(outcome, Ok(()));
        assert_eq!(forwards(&effects), forwarded(m, &[2, 3]));
    }
    assert_eq!(store(&state).len(), 3);

    let second = bulk(4, 0, 0x62);
    let (outcome, effects) = receive(&mut state, 1, &second);
    assert_eq!(outcome, Ok(()));
    assert_only_notified(
        &effects,
        &[
            delivered(&second, Origin::Peer(id(1)), Some(&first)),
            AppNotification::Equivocation {
                stream: StreamKey::of(&first),
                sequence: 0,
                first: hash_of(&first),
                second: hash_of(&second),
            },
        ],
    );
    assert!(store(&state)
        .slot_hashes(&StreamKey::of(&first), 0)
        .is_empty());
    assert_eq!(store(&state).len(), 2);
}

// A limit of this form, to turn round when a stream's accepted positions
// are tracked. A publisher that has filled its own stream can publish any
// number of contents at a lower sequence number: each leaves the store in
// the insertion that brought it, so each is the first content of an empty
// slot. Each is delivered, none is marked as a conflict and no conflict is
// reported. None is forwarded, so only a node the publisher sends them to
// itself sees them.
#[test]
fn until_positions_are_tracked_contents_below_a_full_stream_are_each_the_first() {
    let (mut state, _) = ready_with(narrow_streams());
    for sequence in [1, 2] {
        let (outcome, _) = receive(&mut state, 1, &bulk(4, sequence, 0x61));
        assert_eq!(outcome, Ok(()));
    }

    for fill in 0x62..0x67 {
        let content = bulk(4, 0, fill);
        let (outcome, effects) = receive(&mut state, 1, &content);
        assert_eq!(outcome, Ok(()));
        assert_only_notified(&effects, &[delivered(&content, Origin::Peer(id(1)), None)]);
        assert_eq!(store(&state).len(), 2);
    }
}

// A limit of this form, to turn round when a stream's accepted positions
// are tracked. The ceiling of two contents and the report of a conflict
// hold for as long as the store holds a body of the slot. Once the stream's
// bound has evicted both bodies the slot is forgotten, and a publisher that
// goes on to sign a third and a fourth content for it has both accepted
// and forwarded, as a first and a second: four contents forwarded for one
// topic, publisher and sequence number. For each further pair the
// publisher has to push its stream past the bound again.
#[test]
fn until_positions_are_tracked_the_ceiling_ends_with_the_last_body_of_a_slot() {
    let (mut state, _) = ready_with(narrow_streams());
    let [one, two, three, four, five] =
        [b"1", b"2", b"3", b"4", b"5"].map(|payload| message(4, 0, payload));

    assert_eq!(receive(&mut state, 1, &one).0, Ok(()));
    let (outcome, effects) = receive(&mut state, 1, &two);
    assert_eq!(outcome, Ok(()));
    assert_eq!(notifications(&effects).len(), 2, "the pair is reported");
    assert_dropped_unchanged(&mut state, 1, &three, DropCause::SequenceConflict);

    // Three messages above evict the pair: the stream holds two of them.
    for sequence in [1, 2, 3] {
        assert_eq!(receive(&mut state, 1, &bulk(4, sequence, 0x61)).0, Ok(()));
    }
    assert!(store(&state)
        .slot_hashes(&StreamKey::of(&one), 0)
        .is_empty());

    let (outcome, effects) = receive(&mut state, 1, &three);
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        notifications(&effects),
        vec![delivered(&three, Origin::Peer(id(1)), None)]
    );
    assert_eq!(forwards(&effects), forwarded(&three, &[2, 3]));

    let (outcome, effects) = receive(&mut state, 1, &four);
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        notifications(&effects),
        vec![
            delivered(&four, Origin::Peer(id(1)), Some(&three)),
            AppNotification::Equivocation {
                stream: StreamKey::of(&three),
                sequence: 0,
                first: hash_of(&three),
                second: hash_of(&four),
            },
        ]
    );
    assert_eq!(forwards(&effects), forwarded(&four, &[2, 3]));

    assert_dropped_unchanged(&mut state, 1, &five, DropCause::SequenceConflict);
    // The first pair is unknown again, and beyond the new one.
    assert_dropped_unchanged(&mut state, 1, &one, DropCause::SequenceConflict);
}

/// Settings with the smallest store `validate` permits, which is also the
/// bound of a stream: 131,584 bytes, all of them the share of the one topic
/// of [`ready_with`].
fn smallest_store() -> RecoveryConfig {
    RecoveryConfig {
        store_max_bytes: MIN_STREAM_MAX_BYTES,
        stream_max_bytes: MIN_STREAM_MAX_BYTES,
        ..RecoveryConfig::default()
    }
}

/// A message of node `publisher` at `sequence` with a payload of `len`
/// bytes, accounted at `len + 256`.
fn sized(publisher: u16, sequence: u64, len: usize) -> SignedMessage {
    message(publisher, sequence, &vec![0x73; len])
}

// The same limit by the topic's share, at no cost to the publisher of the
// pair: the traffic that empties the slot is other publishers'. Publisher
// 4's two contents of 30,256 bytes make its stream the largest of the
// topic, so when the bodies of five other publishers, 25,256 bytes each,
// take the topic over its share, the share takes the pair, one body at a
// time. A third and a fourth content, a few bytes each, are then a new
// pair: accepted, forwarded and reported.
#[test]
fn until_positions_are_tracked_the_ceiling_ends_when_other_publishers_fill_the_topic() {
    let (mut state, _) = ready_with(smallest_store());
    let [one, two] = [0x31, 0x32].map(|fill| message(4, 0, &vec![fill; 30_000]));
    let [three, four, five] = [b"3", b"4", b"5"].map(|payload| message(4, 0, payload));
    let slot = |state: &NodeState| store(state).slot_hashes(&StreamKey::of(&one), 0);

    for m in [&one, &two] {
        let (outcome, effects) = receive(&mut state, 1, m);
        assert_eq!(outcome, Ok(()));
        assert_eq!(forwards(&effects), forwarded(m, &[2, 3]));
    }
    assert_dropped_unchanged(&mut state, 1, &three, DropCause::SequenceConflict);

    for publisher in [1, 2, 3, 5] {
        let other = sized(publisher, 0, 25_000);
        let (outcome, effects) = receive(&mut state, 1, &other);
        assert_eq!(outcome, Ok(()));
        assert_eq!(forwards(&effects), forwarded(&other, &[2, 3]));
    }
    assert_eq!(slot(&state), vec![hash_of(&one), hash_of(&two)]);
    assert!(
        !store(&state).contains(&hash_of(&one)),
        "the first body left"
    );
    let own = sized(NODE, 0, 25_000);
    let (_, effects) = publish(&mut state, &own);
    assert_eq!(forwards(&effects), forwarded(&own, &[1, 2, 3]));
    assert!(
        slot(&state).is_empty(),
        "the second body left, and the slot"
    );
    assert_eq!(store(&state).len(), 5, "the five other publishers' bodies");

    let (outcome, effects) = receive(&mut state, 1, &three);
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        notifications(&effects),
        vec![delivered(&three, Origin::Peer(id(1)), None)]
    );
    assert_eq!(forwards(&effects), forwarded(&three, &[2, 3]));

    let (outcome, effects) = receive(&mut state, 1, &four);
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        notifications(&effects),
        vec![
            delivered(&four, Origin::Peer(id(1)), Some(&three)),
            AppNotification::Equivocation {
                stream: StreamKey::of(&three),
                sequence: 0,
                first: hash_of(&three),
                second: hash_of(&four),
            },
        ]
    );
    assert_eq!(forwards(&effects), forwarded(&four, &[2, 3]));
    assert_dropped_unchanged(&mut state, 1, &five, DropCause::SequenceConflict);
}

/// Put every node of `nodes` in the epoch with this index.
fn enter_epoch(nodes: &mut [NodeState], index: u64) {
    for node in nodes {
        node.epoch.index = EpochIndex::new(index);
    }
}

// A limit of this form, to turn round when a stream's accepted positions
// are tracked. A message the store recorded and has since let go of is a
// first content again, and is forwarded again if the store can record it on
// that arrival: every node that forgot it then delivers it once more and
// sends it on, so one replayed copy crosses the whole mesh. Any linked peer
// can replay it; the message is the publisher's own.
//
// The topic's share holds three bodies of 40,256 bytes. Publisher 5's
// sequence numbers 0 and 1 and one body each of publishers 1 and 2 are four,
// so each node lets go of the body that expires first in the largest
// stream: publisher 5's sequence number 0. Replayed in the same epoch it is
// the one that leaves again, the two of its stream expiring together, and
// it stops at the node it reached. Replayed in a later epoch it expires
// after sequence number 1, which leaves in its place: it is recorded,
// forwarded and delivered by all four. Sequence number 1 is then the
// forgotten one, and crosses the mesh in its turn. This repeats in every
// epoch.
#[test]
fn until_positions_are_tracked_a_forgotten_message_crosses_the_mesh_again_in_a_later_epoch() {
    let mut nodes = clique_under(&smallest_store());
    let [zero, one] = [sized(5, 0, 40_000), sized(5, 1, 40_000)];
    for m in [&zero, &one, &sized(1, 0, 40_000), &sized(2, 0, 40_000)] {
        let (per_round, notified) = flood(&mut nodes, 4, 0, m, 6);
        assert_eq!(per_round, [1, 3, 6]);
        assert_eq!(notified, 4);
    }
    for node in &nodes {
        assert!(store(node).slot_hashes(&StreamKey::of(&zero), 0).is_empty());
        assert_eq!(store(node).len(), 3);
    }

    let (per_round, notified) = flood(&mut nodes, 4, 0, &zero, 6);
    assert_eq!(per_round, [1], "in the epoch it was forgotten in");
    assert_eq!(notified, 1);

    for later in 1..=3 {
        enter_epoch(&mut nodes, EPOCH + later);
        for replayed in [&zero, &one] {
            let (per_round, notified) = flood(&mut nodes, 4, 0, replayed, 6);
            assert_eq!(per_round, [1, 3, 6], "epoch {later}: across the mesh again");
            assert_eq!(notified, 4, "epoch {later}: each of the four told again");
        }
        // Both bodies of the stream now expire together, so a further
        // replay of the lower one is again the one that leaves.
        let (per_round, notified) = flood(&mut nodes, 4, 0, &zero, 6);
        assert_eq!(per_round, [1], "epoch {later}: a second time in one epoch");
        assert_eq!(notified, 1);
        for node in &nodes {
            assert_eq!(store(node).len(), 3);
        }
    }
}

// The same limit without a change of epoch: what the store can record
// depends on the other streams of the topic. Publisher 5's sequence number
// 0 leaves while its stream is the largest of a topic at its share, and a
// replay then leaves again. Once publisher 3's stream has outgrown publisher
// 5's, the replay is recorded at the cost of a body of publisher 3: the
// application is told a third time, and the message is forwarded a second
// time.
#[test]
fn until_positions_are_tracked_a_forgotten_message_is_forwarded_again_once_another_stream_is_larger(
) {
    let (mut state, _) = ready_with(smallest_store());
    let forgotten = sized(5, 0, 20_000);
    let third_of_three = sized(3, 0, 35_000);
    for m in [
        &forgotten,
        &sized(5, 1, 20_000),
        &sized(1, 0, 30_000),
        &sized(2, 0, 30_000),
        &third_of_three,
    ] {
        let (outcome, effects) = receive(&mut state, 1, m);
        assert_eq!(outcome, Ok(()));
        assert_eq!(forwards(&effects), forwarded(m, &[2, 3]));
    }
    let slot = |state: &NodeState, m: &SignedMessage| {
        store(state).slot_hashes(&StreamKey::of(m), m.plain.sequence)
    };
    assert!(slot(&state, &forgotten).is_empty());
    assert_eq!(store(&state).len(), 4);

    // Publisher 5's stream would be the largest again: 40,512 bytes
    // against publisher 3's 35,256.
    let (outcome, effects) = receive(&mut state, 1, &forgotten);
    assert_eq!(outcome, Ok(()));
    assert_only_notified(
        &effects,
        &[delivered(&forgotten, Origin::Peer(id(1)), None)],
    );
    assert!(slot(&state, &forgotten).is_empty());

    // Publisher 3's stream grows to 45,512 bytes, within the share.
    let grown = sized(3, 1, 10_000);
    let (_, effects) = receive(&mut state, 1, &grown);
    assert_eq!(forwards(&effects), forwarded(&grown, &[2, 3]));
    assert_eq!(store(&state).len(), 5);

    let (outcome, effects) = receive(&mut state, 1, &forgotten);
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        notifications(&effects),
        vec![delivered(&forgotten, Origin::Peer(id(1)), None)]
    );
    assert_eq!(forwards(&effects), forwarded(&forgotten, &[2, 3]));
    assert_eq!(slot(&state, &forgotten), vec![hash_of(&forgotten)]);
    assert!(slot(&state, &third_of_three).is_empty());
    assert_eq!(state.received.len(), 8, "the forgotten message three times");
}

// A limit of this form, to turn round when a stream's accepted positions
// are tracked: whether a new message is forwarded depends on what the store
// can keep. A topic over its share loses a body of its largest stream. A
// new message that is alone in its stream is that body when no other
// stream of the topic is larger, and then the store keeps no trace of it:
// it is delivered and sent on no link, though it is below both byte bounds
// and at the head of its stream. The node's own publications are held to
// the same rule.
//
// The share holds two bodies of 60,256 bytes, of publishers 1 and 2. Every
// further message here is one byte longer.
#[test]
fn until_positions_are_tracked_a_new_message_the_topics_share_evicts_is_not_forwarded() {
    let (mut state, _) = ready_with(smallest_store());
    for publisher in [1, 2] {
        let m = sized(publisher, 0, BULK);
        let (outcome, effects) = receive(&mut state, 1, &m);
        assert_eq!(outcome, Ok(()));
        assert_eq!(forwards(&effects), forwarded(&m, &[2, 3]));
    }

    for sequence in 0..4 {
        let new = sized(4, sequence, BULK + 1);
        let (outcome, effects) = receive(&mut state, 1, &new);
        assert_eq!(outcome, Ok(()));
        assert_only_notified(&effects, &[delivered(&new, Origin::Peer(id(1)), None)]);
        assert!(store(&state)
            .slot_hashes(&StreamKey::of(&new), sequence)
            .is_empty());
    }
    for sequence in 0..3 {
        let own = sized(NODE, sequence, BULK + 1);
        let (outcome, effects) = publish(&mut state, &own);
        assert_eq!(outcome, Ok(()));
        assert_only_notified(&effects, &[delivered(&own, Origin::Local, None)]);
    }
    assert_eq!(store(&state).len(), 2, "publishers 1 and 2 kept theirs");

    // A smaller message finds room at the cost of a larger stream, and is
    // forwarded.
    let smaller = sized(4, 4, BULK - 1);
    let (_, effects) = receive(&mut state, 1, &smaller);
    assert_eq!(forwards(&effects), forwarded(&smaller, &[2, 3]));
}

// The same limit among streams of one size: the store lets go of the stream
// of the lowest publisher key. Two publishers hold one body each and a
// third brings one of the same size. If its key is the lowest of the three
// its message is the one that leaves, and is not forwarded; if not, it is
// kept in place of the lower holder's and forwarded. Which publisher a full
// topic stops is thus a matter of the order of the keys.
#[test]
fn until_positions_are_tracked_among_equal_streams_the_lowest_key_is_not_forwarded() {
    let mut by_key: Vec<u16> = (0..6).collect();
    by_key.sort_by_key(|n| StreamKey::of(&sized(*n, 0, BULK)).publisher);
    let holders = [by_key[2], by_key[3]];
    let holding = || {
        let (mut state, _) = ready_with(smallest_store());
        for holder in holders {
            assert_eq!(receive(&mut state, 1, &sized(holder, 0, BULK)).0, Ok(()));
        }
        state
    };
    let held = |state: &NodeState, n: u16| {
        !store(state)
            .slot_hashes(&StreamKey::of(&sized(n, 0, BULK)), 0)
            .is_empty()
    };

    for lower in [by_key[0], by_key[1]] {
        let mut state = holding();
        let new = sized(lower, 0, BULK);
        let (outcome, effects) = receive(&mut state, 1, &new);
        assert_eq!(outcome, Ok(()));
        assert_only_notified(&effects, &[delivered(&new, Origin::Peer(id(1)), None)]);
        assert_eq!(
            [lower, holders[0], holders[1]].map(|n| held(&state, n)),
            [false, true, true]
        );
    }
    for higher in [by_key[4], by_key[5]] {
        let mut state = holding();
        let new = sized(higher, 0, BULK);
        let (outcome, effects) = receive(&mut state, 1, &new);
        assert_eq!(outcome, Ok(()));
        assert_eq!(forwards(&effects), forwarded(&new, &[2, 3]));
        assert_eq!(
            [higher, holders[0], holders[1]].map(|n| held(&state, n)),
            [true, false, true]
        );
    }
}

// The same limit in a mesh: where every node's store is in the same state,
// a new message stops at the first node it reaches. The bodies of
// publishers 1 and 2 fill the share at all four nodes; publisher 5's
// messages, at the head of its stream and one byte longer, reach node 0 and
// nobody else.
#[test]
fn until_positions_are_tracked_a_new_message_can_stop_at_the_first_node() {
    let mut nodes = clique_under(&smallest_store());
    for publisher in [1, 2] {
        let (per_round, notified) = flood(&mut nodes, 4, 0, &sized(publisher, 0, BULK), 6);
        assert_eq!(per_round, [1, 3, 6]);
        assert_eq!(notified, 4);
    }

    for sequence in 0..3 {
        let new = sized(5, sequence, BULK + 1);
        let (per_round, notified) = flood(&mut nodes, 4, 0, &new, 6);
        assert_eq!(per_round, [1], "sequence number {sequence}");
        assert_eq!(notified, 1);
    }
    for node in &nodes {
        assert_eq!(store(node).len(), 2);
    }
}

// The two byte bounds of the settings reach the store each as itself: the
// one per stream bounds a stream, the one for the store bounds the whole.
// Three times the smallest stream bound for the store, the smallest for a
// stream, and messages accounted at 60,256 bytes: a stream holds two of
// them, and the store has room for the two streams' four.
#[test]
fn the_store_is_bounded_per_stream_and_in_total_as_the_settings_say() {
    let settings = RecoveryConfig {
        store_max_bytes: 3 * MIN_STREAM_MAX_BYTES,
        stream_max_bytes: MIN_STREAM_MAX_BYTES,
        ..RecoveryConfig::default()
    };
    let (mut state, _) = ready_with(settings);
    let of_four: Vec<_> = (0..3).map(|n| message(4, n, &vec![0x61; 60_000])).collect();
    let of_five: Vec<_> = (0..2).map(|n| message(5, n, &vec![0x62; 60_000])).collect();
    for m in of_four.iter().chain(&of_five) {
        let (outcome, effects) = receive(&mut state, 1, m);
        assert_eq!(outcome, Ok(()));
        assert_eq!(notifications(&effects).len(), 1);
    }

    let held = |m: &SignedMessage| store(&state).contains(&hash_of(m));
    // Node 4's stream let go of its oldest to take its third; node 5's
    // stream and the store as a whole had room.
    assert_eq!(
        of_four.iter().map(held).collect::<Vec<_>>(),
        [false, true, true]
    );
    assert_eq!(of_five.iter().map(held).collect::<Vec<_>>(), [true, true]);
    assert_eq!(store(&state).len(), 4);
    assert_eq!(store(&state).bytes(), 4 * (60_000 + STORED_OVERHEAD_BYTES));
}

// ---- the acceptance point without a store ----------------------------------

// A state that keeps no store has no acceptance point. The record point
// does not send such a state there; asked all the same, it refuses and
// touches nothing.
#[test]
fn the_acceptance_point_refuses_a_state_that_keeps_no_store() {
    let mut state = state_subscribed(vec![topic("t1")]);
    let m = signed(signed_ping(&signer(), topic("t1"), 1));
    let before = fingerprint(&state, &[]);
    let mut effects = Vec::new();
    let refused = accept(
        &mut state,
        &m,
        MessageHash::of(&m.plain),
        Origin::Local,
        DeliverySource::Publish,
        &mut effects,
    );
    assert_eq!(refused, Err(AcceptRefusal::NotParticipating));
    assert_eq!(
        DropCause::from(AcceptRefusal::NotParticipating),
        DropCause::NotParticipating
    );
    assert!(effects.is_empty());
    assert_eq!(fingerprint(&state, &[]), before);
}

// ---- the prototype profile beside it ---------------------------------------

/// One step of a script for a prototype-profile state. Nodes and topics are
/// numbered within a small cast, so that a random script often names a
/// registered topic, a member and a linked peer.
#[derive(Clone, Debug)]
enum Step {
    Register {
        topic: u8,
        restricted_to: Option<u8>,
    },
    Remove {
        topic: u8,
    },
    Join {
        node: u8,
        topic: u8,
    },
    Leave {
        node: u8,
    },
    Synced,
    Heartbeat,
    Epoch {
        nonce: u64,
    },
    Shutdown,
    Control {
        from: u8,
        topic: u8,
        action: u8,
        symmetric: bool,
    },
    Link {
        from: u8,
        topic: u8,
    },
    Deliver {
        via: u8,
        publisher: u8,
        topic: u8,
        n: u64,
        tampered: bool,
    },
    Publish {
        publisher: u8,
        topic: u8,
        n: u64,
        tampered: bool,
    },
}

const STEP_NODES: [&str; 4] = ["self", "a", "b", "c"];
const STEP_TOPICS: [&str; 2] = ["t0", "t1"];

fn step_node(n: u8) -> &'static str {
    STEP_NODES[usize::from(n) % STEP_NODES.len()]
}

fn step_topic(t: u8) -> &'static str {
    STEP_TOPICS[usize::from(t) % STEP_TOPICS.len()]
}

/// The signed message of a payload event.
fn payload_of(event: Event) -> SignedMessage {
    match event {
        Event::MessageReceived {
            message: Message::Dissemination(signed),
            ..
        } => signed,
        _ => unreachable!("the payload helpers build a dissemination delivery"),
    }
}

fn step_event(step: &Step) -> Event {
    match *step {
        Step::Register {
            topic: t,
            restricted_to,
        } => Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
            topic: topic(step_topic(t)),
            publishers: restricted_to
                .into_iter()
                .map(|n| alias_public(step_node(n)))
                .collect(),
        }),
        Step::Remove { topic: t } => Event::TopicRegistryUpdate(TopicRegistryEvent::Removed {
            topic: topic(step_topic(t)),
        }),
        Step::Join { node, topic: t } => membership_joined(step_node(node), [step_topic(t)]),
        Step::Leave { node } => Event::MembershipUpdate(MembershipEvent::Left {
            node: peer(step_node(node)),
        }),
        Step::Synced => Event::Synced,
        Step::Heartbeat => Event::Heartbeat,
        Step::Epoch { nonce } => Event::Epoch { nonce },
        Step::Shutdown => Event::Shutdown,
        Step::Control {
            from,
            topic: t,
            action,
            symmetric,
        } => {
            let (from, t) = (step_node(from), step_topic(t));
            match (action % 4, symmetric) {
                (0, false) => request_from(from, t),
                (1, false) => accepted_from(from, t),
                (2, false) => terminated_from(from, t),
                (_, false) => rejected_from(from, t),
                (0, true) => symmetric_request_from(from, t),
                (1, true) => symmetric_accepted_from(from, t),
                (2, true) => symmetric_terminated_from(from, t),
                (_, true) => symmetric_rejected_from(from, t),
            }
        }
        Step::Link { from, topic: t } => Event::MessageReceived {
            from: peer(step_node(from)),
            message: Message::Link(LinkMessage {
                plain: PlainLink {
                    emitter: peer(step_node(from)),
                    action: ConnectionAction::Request {
                        topic: topic(step_topic(t)),
                    },
                    epoch: EpochIndex::new(0),
                },
                signature: Signature::new(vec![0x5a; 64]),
            }),
        },
        Step::Deliver {
            via,
            publisher,
            topic: t,
            n,
            tampered,
        } => {
            let message = if tampered {
                tampered_payload_from(step_node(publisher), step_topic(t), n)
            } else {
                payload_from(step_node(publisher), step_topic(t), n)
            };
            Event::MessageReceived {
                from: peer(step_node(via)),
                message: Message::Dissemination(payload_of(message)),
            }
        }
        Step::Publish {
            publisher,
            topic: t,
            n,
            tampered,
        } => {
            let message = if tampered {
                tampered_payload_from(step_node(publisher), step_topic(t), n)
            } else {
                payload_from(step_node(publisher), step_topic(t), n)
            };
            Event::Publish(payload_of(message))
        }
    }
}

fn step() -> impl Strategy<Value = Step> {
    let node = 0..4_u8;
    let topic = 0..2_u8;
    // Who delivers: more often than not a peer the script began linked
    // with, `a` or `b`.
    let via = prop_oneof![3 => 1..3_u8, 1 => node.clone()];
    prop_oneof![
        3 => (topic.clone(), proptest::option::weighted(0.2, node.clone()))
            .prop_map(|(topic, restricted_to)| Step::Register { topic, restricted_to }),
        1 => topic.clone().prop_map(|topic| Step::Remove { topic }),
        4 => (node.clone(), topic.clone()).prop_map(|(node, topic)| Step::Join { node, topic }),
        1 => node.clone().prop_map(|node| Step::Leave { node }),
        2 => Just(Step::Synced),
        2 => Just(Step::Heartbeat),
        1 => any::<u64>().prop_map(|nonce| Step::Epoch { nonce }),
        1 => Just(Step::Shutdown),
        6 => (node.clone(), topic.clone(), 0..4_u8, any::<bool>()).prop_map(
            |(from, topic, action, symmetric)| Step::Control { from, topic, action, symmetric }
        ),
        1 => (node.clone(), topic.clone()).prop_map(|(from, topic)| Step::Link { from, topic }),
        8 => (via, node.clone(), topic.clone(), 0..3_u64, proptest::bool::weighted(0.2))
            .prop_map(|(via, publisher, topic, n, tampered)| Step::Deliver {
                via, publisher, topic, n, tampered
            }),
        4 => (node, topic, 0..3_u64, proptest::bool::weighted(0.2)).prop_map(
            |(publisher, topic, n, tampered)| Step::Publish { publisher, topic, n, tampered }
        ),
    ]
}

/// The peers every script state begins linked with, on both topics. Node
/// `c` is a member with no link.
const LINKED: [&str; 2] = ["a", "b"];

/// A prototype-profile state for the scripts, under directional relay
/// links or the symmetric handshake, built by the events a node is fed:
/// both topics registered open and subscribed, the three other nodes
/// members of both, the node synced, and its dials to `a` and `b` accepted
/// on both topics. A script therefore begins where a delivery from a
/// linked peer passes the link gate and reaches the checks behind it, and
/// goes on to remove topics, members and links as its steps say.
fn script_state(symmetric: bool) -> NodeState {
    let topics: HashSet<TopicId> = STEP_TOPICS.into_iter().map(topic).collect();
    let mut state = if symmetric {
        node_state_symmetric("self", topics, accept_all("self"))
    } else {
        node_state("self", topics)
    };
    apply(&mut state, membership_joined("self", STEP_TOPICS));
    for node in &STEP_NODES[1..] {
        apply(&mut state, membership_joined(node, STEP_TOPICS));
    }
    apply(&mut state, Event::Synced);
    for from in LINKED {
        for t in STEP_TOPICS {
            let accepted = if symmetric {
                symmetric_accepted_from(from, t)
            } else {
                accepted_from(from, t)
            };
            apply(&mut state, accepted);
        }
    }
    state
}

/// Run `steps` on a script state, through `apply`. Returns how many of the
/// effects were notifications, how many messages the state recorded, and
/// whether the state ended with a recovery state.
fn run_script(symmetric: bool, steps: &[Step]) -> (usize, usize, bool) {
    let mut state = script_state(symmetric);
    let mut notified = 0;
    for step in steps {
        let effects = apply(&mut state, step_event(step));
        notified += notifications(&effects).len();
    }
    (notified, state.received.len(), state.recovery.is_some())
}

/// What became of the messages of a script.
#[derive(Debug, Default, PartialEq)]
struct Reached {
    /// Deliveries by a peer that were recorded.
    from_a_peer: usize,
    /// Publications that were recorded.
    published: usize,
    /// Deliveries and publications dropped as duplicates at the record
    /// point.
    duplicates: usize,
    /// Deliveries whose signature did not verify, which severed the link
    /// they came on.
    severed: usize,
    /// Deliveries from a peer with no link.
    not_linked: usize,
    /// How many messages the state recorded.
    recorded: usize,
    /// How many of the effects were notifications.
    notified: usize,
}

/// Run `steps` like [`run_script`], and say how far each message got. A
/// message step runs the function `apply` runs for its event, which returns
/// the cause of a drop beside the effects; every other step runs `apply`.
fn trace_script(symmetric: bool, steps: &[Step]) -> Reached {
    let mut state = script_state(symmetric);
    let mut reached = Reached::default();
    for step in steps {
        let (outcome, effects) = match step_event(step) {
            Event::MessageReceived {
                from,
                message: Message::Dissemination(signed),
            } => {
                let (outcome, effects) = receive_message(&mut state, from, signed);
                reached.from_a_peer += usize::from(outcome.is_ok());
                reached.severed += misbehaved(&effects).len();
                (Some(outcome), effects)
            }
            Event::Publish(signed) => {
                let (outcome, effects) = publish_message(&mut state, signed);
                reached.published += usize::from(outcome.is_ok());
                (Some(outcome), effects)
            }
            event => (None, apply(&mut state, event)),
        };
        reached.duplicates += usize::from(outcome == Some(Err(DropCause::Duplicate)));
        reached.not_linked += usize::from(outcome == Some(Err(DropCause::NotLinked)));
        reached.notified += notifications(&effects).len();
    }
    reached.recorded = state.received.len();
    reached
}

// The state the scripts begin from is linked as its description says, in
// both handshakes: a delivery from `a` or `b` passes the link gate on
// either topic, and one from `c` does not.
#[test]
fn a_script_begins_with_active_links_on_both_topics() {
    for symmetric in [false, true] {
        let state = script_state(symmetric);
        assert!(state.synced);
        let links: Vec<(TopicId, PeerId)> = state
            .upstream
            .iter()
            .filter(|(_, link)| matches!(link, LinkState::Active))
            .map(|(key, _)| (key.topic.clone(), key.peer.clone()))
            .collect();
        let mut expected: Vec<(TopicId, PeerId)> = STEP_TOPICS
            .into_iter()
            .flat_map(|t| LINKED.map(|from| (topic(t), peer(from))))
            .collect();
        expected.sort();
        assert_eq!(links, expected);
        assert!(state.received.is_empty());
    }
}

// The steps reach every branch of the message path the property is about:
// this script, made of them, records a publication and a delivery from a
// linked peer, drops a duplicate of each at the record point, drops a
// delivery from a peer with no link, and severs a link for a signature
// that does not verify, after which that peer's next delivery finds no
// link. Run through `apply` it records the same messages.
#[test]
fn a_script_of_these_steps_reaches_every_branch_of_the_message_path() {
    let deliver = |via, n, tampered| Step::Deliver {
        via,
        publisher: 2,
        topic: 0,
        n,
        tampered,
    };
    let publication = Step::Publish {
        publisher: 0,
        topic: 0,
        n: 1,
        tampered: false,
    };
    let steps = [
        publication.clone(),
        deliver(1, 2, false),
        deliver(1, 2, false),
        publication,
        deliver(3, 0, false),
        deliver(1, 0, true),
        deliver(1, 0, false),
    ];
    for symmetric in [false, true] {
        assert_eq!(
            trace_script(symmetric, &steps),
            Reached {
                from_a_peer: 1,
                published: 1,
                duplicates: 2,
                severed: 1,
                not_linked: 2,
                recorded: 2,
                notified: 0,
            }
        );
        assert_eq!(run_script(symmetric, &steps), (0, 2, false));
    }
}

// The property below holds only for the branches its scripts reach, so the
// scripts must reach the message path: of 400 drawn as the property draws
// them, with the runner's fixed seed, at least half record a delivery from
// a peer, an eighth drop a duplicate at the record point, a quarter sever
// a link, and half record a publication (245, 74, 125 and 256 when this
// was written). The counts are the same on every run. Both runners record
// the same number of messages for every script, so what is counted here is
// what the property runs.
#[test]
fn the_scripts_reach_the_message_path() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    let mut runner = TestRunner::deterministic();
    let strategy = (
        any::<bool>(),
        proptest::collection::vec(step(), 0..SCRIPT_STEPS),
    );
    let cases = 400;
    let (mut from_a_peer, mut duplicates, mut severed, mut published) = (0, 0, 0, 0);
    for _ in 0..cases {
        let (symmetric, steps) = strategy.new_tree(&mut runner).expect("a case").current();
        let reached = trace_script(symmetric, &steps);
        assert_eq!(
            run_script(symmetric, &steps),
            (reached.notified, reached.recorded, false)
        );
        from_a_peer += u32::from(reached.from_a_peer > 0);
        duplicates += u32::from(reached.duplicates > 0);
        severed += u32::from(reached.severed > 0);
        published += u32::from(reached.published > 0);
    }
    for (what, count, least) in [
        ("a delivery from a peer", from_a_peer, 200),
        ("a duplicate", duplicates, 50),
        ("a severed link", severed, 100),
        ("a publication", published, 200),
    ] {
        assert!(count >= least, "{what}: {count} of {cases}");
    }
}

/// The longest script, in steps.
const SCRIPT_STEPS: usize = 60;

proptest! {
    // A node in the prototype profile tells its application nothing through
    // notifications and never gains a recovery state, whatever it is fed:
    // its record point is the one it had. Every script begins linked
    // ([`script_state`]), and `the_scripts_reach_the_message_path` counts
    // how many get how far.
    #[test]
    fn a_prototype_state_never_emits_a_notification(
        symmetric in any::<bool>(),
        steps in proptest::collection::vec(step(), 0..SCRIPT_STEPS),
    ) {
        let (notified, _, recovering) = run_script(symmetric, &steps);
        prop_assert_eq!(notified, 0);
        prop_assert!(!recovering);
    }
}
