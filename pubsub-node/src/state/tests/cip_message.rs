//! The message path of the CIP profile.
//!
//! The states are built by [`cip_state`]: real Ed25519 keys and a topic
//! given by its identifier. What a snapshot will install (the registered
//! nodes, a topic's policy) is written into the state, there being no
//! snapshot yet; everything else reaches the state as events.

use std::sync::OnceLock;

use super::super::*;
use super::*;
use crate::topic_registry::PublicationPolicy;

/// The node under test is node 0; the others are peers and publishers.
const NODE: u16 = 0;

/// How many numbered nodes the tests draw on.
const CAST: u16 = 8;

/// The identities of the numbered nodes, made once: deriving a key from its
/// seed is costly.
fn cast() -> &'static [PeerId] {
    static CAST_MEMBERS: OnceLock<Vec<PeerId>> = OnceLock::new();
    CAST_MEMBERS.get_or_init(|| (0..CAST).map(cip_node).collect())
}

/// The identity of node `n`.
fn id(n: u16) -> PeerId {
    cast()[usize::from(n)].clone()
}

/// The key of node `n`, as a publisher's.
fn key(n: u16) -> PublicKey {
    id(n).as_public_key().clone()
}

/// The topic the tests are on.
fn topic_t() -> TopicId {
    cip_topic(0x77)
}

/// Symmetric relay strategies for the node, without a gate and without a
/// bound on admissions: the tests here put the links into the state.
fn strategies() -> NodeStrategies {
    let dial = Selection::new(id(NODE), [0x33; 32]).with_symmetric(true);
    let accept = UnifiedAcceptance::new(id(NODE)).with_symmetric(true);
    NodeStrategies::relay_only(Arc::new(dial), Arc::new(accept)).with_symmetric_edges(true)
}

/// The keys of the nodes numbered `nodes`, as the set a snapshot installs.
fn registered(nodes: &[u16]) -> Arc<BTreeSet<PublicKey>> {
    Arc::new(nodes.iter().map(|n| key(*n)).collect())
}

/// A state in the CIP profile that subscribes to the topic, with the topic
/// registered under `policy` and the nodes numbered `nodes` registered.
fn cip_on_topic(policy: PublicationPolicy, nodes: &[u16]) -> NodeState {
    let mut state = cip_state(NODE, strategies());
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
