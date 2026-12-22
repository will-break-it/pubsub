//! The requests to publish that are answered: `Event::PublishLocal`, which
//! the node signs, and `Event::PublishSigned`, which is signed already.
//!
//! The states are those of `cip_message` ([`ready`], [`ready_of`]): in the
//! CIP profile, in epoch [`EPOCH`], subscribed to the one open topic, with
//! links with the nodes 1, 2 and 3. Where a test needs an epoch that was
//! installed from a snapshot (a node that stops, a publisher the chain
//! revokes, bodies that expire) it takes the states of `cip_recovery`
//! ([`node`], [`install`]).
//!
//! A request reaches the state through `apply`, and what became of it is
//! read from the effects: the answer is the one `Effect::PublishOutcome`
//! among them ([`answer`]). The message a node builds for a local
//! publication is stated in full by the test ([`built`]): Ed25519
//! signatures are deterministic, so the node's message and the test's are
//! equal byte for byte or the test fails.
//!
//! "Nothing changed" is asserted on the [`fingerprint`] of `cip_message`,
//! which holds the publication cursor and the allowance of the streams
//! named, and on the node's status.

use proptest::prelude::*;

use super::super::*;
use super::cip_message::{
    caught_up, delivered, fingerprint, forwarded, forwards, hash_of, id, key, kinds, message,
    notifications, payload_above_a_share, plain, ready, ready_node, ready_of, ready_with, receive,
    restricted, sign, small_store, store, strategies_of, topic_t, EPOCH, NODE,
};
use super::cip_recovery::{chained, install, largest, node, restricting, START};
use super::*;
use crate::cip::message::MAX_PAYLOAD_LEN;
use crate::crypto::Signature;
use crate::message::PublisherId;
use crate::recovery::{PublishBlocked, StreamKey};

// ---- fixtures --------------------------------------------------------------

/// The id the requests of these tests carry.
const REQUEST: u64 = 41;

/// The publication time the requests of these tests state: the one the
/// messages of `cip_message` carry.
const STAMP: u64 = 1_700_000_000_000;

/// A request to publish `payload` on `topic` under the key of node
/// `publisher`, or under the node's identity key.
fn local_as(publisher: Option<u16>, topic: TopicId, payload: &[u8]) -> Event {
    Event::PublishLocal {
        request_id: REQUEST,
        topic,
        publisher: publisher.map(key),
        payload: Arc::from(payload),
        timestamp: Timestamp::from_millis(STAMP),
    }
}

/// A request to publish `payload` on the topic under the node's identity
/// key.
fn local(payload: &[u8]) -> Event {
    local_as(None, topic_t(), payload)
}

/// A request to publish `message`, which is signed.
fn signed(message: &SignedMessage) -> Event {
    Event::PublishSigned {
        request_id: REQUEST,
        message: message.clone(),
    }
}

/// The answer among `effects`.
///
/// # Panics
///
/// Unless there is exactly one, it is the last effect, and it carries the
/// id of the request.
fn answer(effects: &[Effect]) -> PublishOutcome {
    let answers: Vec<(usize, u64, PublishOutcome)> = effects
        .iter()
        .enumerate()
        .filter_map(|(at, effect)| match effect {
            Effect::PublishOutcome {
                request_id,
                outcome,
            } => Some((at, *request_id, outcome.clone())),
            _ => None,
        })
        .collect();
    let [(at, request_id, outcome)] = answers.as_slice() else {
        panic!("{} answers to one request", answers.len());
    };
    assert_eq!(*at + 1, effects.len(), "the answer is the last effect");
    assert_eq!(*request_id, REQUEST);
    outcome.clone()
}

/// The message a node builds for a local publication of `payload` under
/// the key of node `publisher`, at `sequence`, after the message with the
/// hash `parent`.
fn built(
    publisher: u16,
    sequence: u64,
    parent: Option<MessageHash>,
    payload: &[u8],
) -> SignedMessage {
    sign(
        publisher,
        PlainMessage {
            parent_hash: parent,
            ..plain(publisher, topic_t(), sequence, payload)
        },
    )
}

/// The stream of node `publisher` on the topic, as a message of it.
fn stream(publisher: u16) -> SignedMessage {
    message(publisher, 0, b"")
}

/// Assert that the request `event` is refused with `rejection`: the answer
/// is the only effect, and nothing the state holds of the streams of the
/// nodes 0, 4 and 6, and nothing the node reports, is other than before.
fn assert_refused(state: &mut NodeState, event: Event, rejection: PublishRejection) {
    let streams = [stream(NODE), stream(4), stream(6)];
    let streams: Vec<&SignedMessage> = streams.iter().collect();
    let before = fingerprint(state, &streams);
    let status = state.status();
    let effects = apply(state, event);
    assert_eq!(kinds(&effects), ["outcome"], "refused for {rejection:?}");
    assert_eq!(answer(&effects), PublishOutcome::Rejected(rejection));
    assert_eq!(fingerprint(state, &streams), before);
    assert_eq!(state.status(), status);
}

/// Assert that the request `event` is accepted as `message`, which the
/// application is told of as the node's own and which is sent to the
/// nodes numbered `to`, and that the answer follows all of that.
fn assert_accepted(state: &mut NodeState, event: Event, message: &SignedMessage, to: &[u16]) {
    let effects = apply(state, event);
    assert_eq!(
        notifications(&effects),
        vec![delivered(message, Origin::Local, None)]
    );
    assert_eq!(forwards(&effects), forwarded(message, to));
    let mut expected = vec!["notify"];
    expected.resize(1 + to.len(), "send");
    expected.push("outcome");
    assert_eq!(kinds(&effects), expected);
    assert_eq!(
        answer(&effects),
        PublishOutcome::Accepted {
            sequence: message.plain.sequence,
            hash: hash_of(message),
            forwarded_to: u32::try_from(to.len()).expect("a few links"),
        }
    );
}

/// What the node's record says of its next publication under the key of
/// node `publisher`.
fn next(state: &NodeState, publisher: u16) -> Result<(u64, Option<MessageHash>), PublishBlocked> {
    state
        .recovery
        .as_ref()
        .expect("a CIP-profile state has its recovery state")
        .next_publication(&StreamKey::of(&stream(publisher)))
}

/// [`ready`] for a node that signs with the keys of the nodes numbered
/// `publishers` beside its own, on the topic under `policy`.
fn signing(publishers: &[u16], policy: PublicationPolicy) -> NodeState {
    signing_under(publishers, RecoveryConfig::default(), policy)
}

/// [`signing`] under the recovery settings given.
fn signing_under(
    publishers: &[u16],
    recovery: RecoveryConfig,
    policy: PublicationPolicy,
) -> NodeState {
    let parts = CipParts {
        local_signers: publishers
            .iter()
            .map(|n| Arc::new(cip_signer(*n)) as Arc<dyn Signer>)
            .collect(),
        ..cip_parts(recovery)
    };
    let (mut state, _) = ready_of(NODE, &[1, 2, 3], parts);
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(policy));
    state
}

/// A payload of the greatest length a message carries.
fn greatest_payload() -> Vec<u8> {
    vec![0x6c; MAX_PAYLOAD_LEN]
}

// ---- the refusals, in their order ------------------------------------------

// A state of the prototype profile takes neither request, whatever else
// would be said of it: the payload is above the limit and the key is one
// the node does not hold, and the answer is still the profile. A signed
// message that `Event::Publish` would take is refused as well.
#[test]
fn a_prototype_state_answers_that_it_does_not_take_the_requests() {
    let mut state = state_subscribed([topic("t1")]);
    let too_large = vec![0u8; MAX_PAYLOAD_LEN + 1];
    assert_refused(
        &mut state,
        local_as(Some(4), topic("t1"), &too_large),
        PublishRejection::UnsupportedProfile,
    );
    assert_refused(
        &mut state,
        local_as(None, topic("t1"), b"small"),
        PublishRejection::UnsupportedProfile,
    );

    let Message::Dissemination(valid) = signed_ping(&signer(), topic("t1"), 1) else {
        unreachable!("signed_ping builds a dissemination message");
    };
    assert_refused(
        &mut state,
        signed(&valid),
        PublishRejection::UnsupportedProfile,
    );
    // The prototype's own way to publish takes the same message.
    let effects = apply(&mut state, Event::Publish(valid));
    assert!(effects.is_empty(), "nothing to forward to, and no answer");
    assert_eq!(state.received.len(), 1);
}

// A node that has installed no epoch takes no part, and neither does one
// that has stopped. The epoch is asked before the payload and the key.
#[test]
fn a_node_in_no_epoch_does_not_take_part() {
    let too_large = vec![0u8; MAX_PAYLOAD_LEN + 1];

    let mut idle = cip_state(NODE, strategies_of(NODE));
    assert_eq!(idle.epoch_status().phase, EpochPhase::Idle);
    assert_refused(
        &mut idle,
        local(b"early"),
        PublishRejection::NotParticipating,
    );
    assert_refused(
        &mut idle,
        local_as(Some(4), topic_t(), &too_large),
        PublishRejection::NotParticipating,
    );
    assert_refused(
        &mut idle,
        signed(&message(4, 0, b"early")),
        PublishRejection::NotParticipating,
    );

    // A node whose epoch ended long ago, with no later one to install.
    let mut stopped = node(RecoveryConfig::default());
    assert_accepted(
        &mut stopped,
        local(b"while it runs"),
        &built(NODE, 0, None, b"while it runs"),
        &[1, 2, 3],
    );
    apply(&mut stopped, tick(START + 10 * CIP_EPOCH_SLOTS));
    assert!(matches!(
        stopped.epoch_status().phase,
        EpochPhase::Stopped { .. }
    ));
    assert_refused(
        &mut stopped,
        local(b"late"),
        PublishRejection::NotParticipating,
    );
    assert_refused(
        &mut stopped,
        signed(&message(4, 0, b"late")),
        PublishRejection::NotParticipating,
    );
}

// The greatest payload is 65,536 bytes. One byte more is refused, before
// the key and the topic are looked at; the greatest is published.
#[test]
fn a_payload_of_65_537_bytes_is_refused_and_one_of_65_536_is_published() {
    assert_eq!(MAX_PAYLOAD_LEN, 65_536);
    let (mut state, _) = ready();
    let too_large = vec![0x6c; 65_537];
    let refusal = PublishRejection::PayloadTooLarge {
        len: 65_537,
        max: 65_536,
    };
    assert_refused(&mut state, local(&too_large), refusal.clone());
    // A key the node does not hold, on a topic it does not subscribe to.
    assert_refused(
        &mut state,
        local_as(Some(4), cip_topic(0x78), &too_large),
        refusal.clone(),
    );
    // A signed message is measured before its signature is looked at.
    let unsigned = SignedMessage {
        plain: plain(4, topic_t(), 0, &too_large),
        signature: Signature::new(vec![0; 64]),
    };
    assert_refused(&mut state, signed(&unsigned), refusal);

    let greatest = greatest_payload();
    assert_accepted(
        &mut state,
        local(&greatest),
        &built(NODE, 0, None, &greatest),
        &[1, 2, 3],
    );
}

// A request that names a key the node has no signer for is refused before
// the topic is looked at.
#[test]
fn a_key_the_node_does_not_sign_with_is_no_local_key() {
    let (mut state, _) = ready();
    assert_refused(
        &mut state,
        local_as(Some(4), topic_t(), b"x"),
        PublishRejection::NoLocalKey,
    );
    assert_refused(
        &mut state,
        local_as(Some(4), cip_topic(0x78), b"x"),
        PublishRejection::NoLocalKey,
    );
    // A node that signs with one publisher key does not sign with another.
    let mut one = signing(&[6], restricted(&[6, 7]));
    assert_refused(
        &mut one,
        local_as(Some(7), topic_t(), b"x"),
        PublishRejection::NoLocalKey,
    );
}

// The checks of the message path that need no signature are made before
// the message is numbered or signed: the topic, then who may publish.
#[test]
fn a_local_publication_the_message_path_would_drop_is_refused_with_its_cause() {
    let (mut state, _) = ready();
    assert_refused(
        &mut state,
        local_as(None, cip_topic(0x78), b"x"),
        PublishRejection::Check(DropCause::TopicNotSubscribed),
    );

    let (mut unregistered, _) = ready();
    unregistered.registered_topics.clear();
    assert_refused(
        &mut unregistered,
        local(b"x"),
        PublishRejection::Check(DropCause::TopicNotRegistered),
    );

    // The node's own key is one more key: on an open topic it publishes
    // only if the node is registered.
    let (mut unlisted, _) = ready();
    unlisted.registered_nodes = Arc::new(BTreeSet::from([key(1)]));
    assert_refused(
        &mut unlisted,
        local(b"x"),
        PublishRejection::Check(DropCause::PublisherNotAuthorized),
    );

    // A key the chain tip has revoked.
    let mut revoked = node(RecoveryConfig::default());
    apply(&mut revoked, restricting(EPOCH, &[1]));
    assert_refused(
        &mut revoked,
        local(b"x"),
        PublishRejection::Check(DropCause::PublisherRevoked),
    );
}

// Who may publish is asked before the stream is: a key that may not
// publish is told so, whatever stands in the way of numbering its
// publication.
#[test]
fn who_may_publish_is_asked_before_the_publication_is_numbered() {
    let (mut state, _) = ready();
    assert_eq!(receive(&mut state, 1, &message(NODE, 0, b"a")).0, Ok(()));
    assert_eq!(receive(&mut state, 2, &message(NODE, 0, b"b")).0, Ok(()));
    assert_eq!(next(&state, NODE), Err(PublishBlocked::OwnEquivocation));
    state.registered_nodes = Arc::new(BTreeSet::from([key(1)]));
    assert_refused(
        &mut state,
        local(b"x"),
        PublishRejection::Check(DropCause::PublisherNotAuthorized),
    );
}

// ---- numbering a publication -----------------------------------------------

// The first publication of a stream has sequence number 0 and no parent.
// The second has sequence number 1 and names the first. Each is delivered
// to the node's application as its own, sent on every link, and answered
// last, with the number of links it was sent on.
#[test]
fn the_first_publication_is_sequence_zero_and_the_second_names_it_as_its_parent() {
    let (mut state, _) = ready();
    assert_eq!(next(&state, NODE), Ok((0, None)));

    let first = built(NODE, 0, None, b"one");
    assert_eq!(first.plain.parent_hash, None);
    assert_accepted(&mut state, local(b"one"), &first, &[1, 2, 3]);
    assert_eq!(next(&state, NODE), Ok((1, Some(hash_of(&first)))));

    let second = built(NODE, 1, Some(hash_of(&first)), b"two");
    assert_accepted(&mut state, local(b"two"), &second, &[1, 2, 3]);
    assert_eq!(next(&state, NODE), Ok((2, Some(hash_of(&second)))));

    assert!(store(&state).contains(&hash_of(&first)));
    assert!(store(&state).contains(&hash_of(&second)));
    assert_eq!(state.received.len(), 2);
}

// The message is verified like any other on its way: the verifier is
// asked once for it.
#[test]
fn a_local_publication_is_verified_once_on_the_message_path() {
    let (mut state, verifier) = ready();
    let effects = apply(&mut state, local(b"one"));
    assert!(matches!(answer(&effects), PublishOutcome::Accepted { .. }));
    assert_eq!(verifier.asked(), 1);
}

// A stream the node has not published on in this process, and of which
// its peers brought messages, goes on after the highest of them.
#[test]
fn a_stream_met_from_the_peers_goes_on_after_its_head() {
    let (mut state, _) = ready();
    let chain = chained(NODE, 3);
    for known in &chain {
        assert_eq!(receive(&mut state, 1, known).0, Ok(()));
    }
    assert_eq!(next(&state, NODE), Ok((3, Some(hash_of(&chain[2])))));
    let fourth = built(NODE, 3, Some(hash_of(&chain[2])), b"next");
    assert_accepted(&mut state, local(b"next"), &fourth, &[1, 2, 3]);

    // The head is what counts, whatever is missing below it.
    let (mut gapped, _) = ready();
    assert_eq!(receive(&mut gapped, 1, &chain[0]).0, Ok(()));
    assert_eq!(receive(&mut gapped, 1, &chain[2]).0, Ok(()));
    assert_accepted(&mut gapped, local(b"next"), &fourth, &[1, 2, 3]);
}

// Once the node has published on a stream in this process, its next
// publication follows its last, also when a peer brings a second content
// for the position it published at: the node names its own.
#[test]
fn a_stream_the_node_published_on_goes_on_after_its_last_publication() {
    let (mut state, _) = ready();
    let first = built(NODE, 0, None, b"one");
    assert_accepted(&mut state, local(b"one"), &first, &[1, 2, 3]);

    assert_eq!(
        receive(&mut state, 1, &message(NODE, 0, b"rival")).0,
        Ok(())
    );
    assert_eq!(next(&state, NODE), Ok((1, Some(hash_of(&first)))));
    let second = built(NODE, 1, Some(hash_of(&first)), b"two");
    assert_accepted(&mut state, local(b"two"), &second, &[1, 2, 3]);
}

// A message under the node's key above its last publication is one the
// node did not publish: somebody else signs with the key. The node does
// not number over it. A publication at the position after its own last
// would be a second content there, signed by the node knowing the first,
// and a third request would find two and be refused from then on. It
// publishes nothing on the stream until the application hands in a
// message that continues it.
#[test]
fn a_message_of_the_nodes_key_above_its_last_publication_blocks_the_next() {
    for above in [1, 9] {
        let (mut state, _) = ready();
        let first = built(NODE, 0, None, b"one");
        assert_accepted(&mut state, local(b"one"), &first, &[1, 2, 3]);

        let theirs = message(NODE, above, b"signed elsewhere");
        assert_eq!(receive(&mut state, 1, &theirs).0, Ok(()));
        assert_eq!(next(&state, NODE), Err(PublishBlocked::OwnEquivocation));
        assert_refused(
            &mut state,
            local(b"two"),
            PublishRejection::Blocked(PublishBlocked::OwnEquivocation),
        );
        // Nothing was signed over the position: it holds one content.
        assert_eq!(
            store(&state).slot_hashes(&StreamKey::of(&theirs), above),
            vec![hash_of(&theirs)]
        );

        // A signed message that follows the highest is a publication of
        // the node's, and the stream goes on after it.
        let follows = built(NODE, above + 1, Some(hash_of(&theirs)), b"follows");
        let effects = apply(&mut state, signed(&follows));
        assert!(matches!(
            answer(&effects),
            PublishOutcome::Accepted { sequence, .. } if sequence == above + 1
        ));
        let then = built(NODE, above + 2, Some(hash_of(&follows)), b"then");
        assert_accepted(&mut state, local(b"then"), &then, &[1, 2, 3]);
    }
}

// The head of a stream is known by what the node remembers of the
// position where the store kept no body: a message a peer brought that is
// above the store's share is the parent of the node's next publication,
// and two of them are a conflict.
#[test]
fn a_head_the_store_did_not_keep_is_the_parent_or_a_conflict() {
    let (mut state, _, _) = small_store();
    let head = built(NODE, 0, None, &payload_above_a_share(0x63));
    assert_eq!(receive(&mut state, 1, &head).0, Ok(()));
    assert!(store(&state)
        .slot_hashes(&StreamKey::of(&head), 0)
        .is_empty());
    assert_eq!(next(&state, NODE), Ok((1, Some(hash_of(&head)))));

    let rival = built(NODE, 0, None, &payload_above_a_share(0x64));
    assert_eq!(receive(&mut state, 2, &rival).0, Ok(()));
    assert!(store(&state)
        .slot_hashes(&StreamKey::of(&head), 0)
        .is_empty());
    assert_eq!(next(&state, NODE), Err(PublishBlocked::OwnEquivocation));
}

// A signed message of the node's own key that the application hands in is
// a publication of the node's: the stream goes on after it. One below the
// last publication moves nothing.
#[test]
fn a_signed_publication_under_the_nodes_key_moves_its_stream_on() {
    let (mut state, _) = ready();
    let fifth = built(NODE, 5, None, b"five");
    assert_accepted(&mut state, signed(&fifth), &fifth, &[1, 2, 3]);
    assert_eq!(next(&state, NODE), Ok((6, Some(hash_of(&fifth)))));

    let below = built(NODE, 2, None, b"two");
    let effects = apply(&mut state, signed(&below));
    assert!(matches!(
        answer(&effects),
        PublishOutcome::Accepted { sequence: 2, .. }
    ));
    assert_eq!(next(&state, NODE), Ok((6, Some(hash_of(&fifth)))));

    let sixth = built(NODE, 6, Some(hash_of(&fifth)), b"six");
    assert_accepted(&mut state, local(b"six"), &sixth, &[1, 2, 3]);
}

// Two contents at the head of a stream the node has not published on are
// a conflict it cannot continue: it would have to name one of them.
#[test]
fn two_contents_at_the_head_block_the_publication() {
    let (mut state, _) = ready();
    assert_eq!(receive(&mut state, 1, &message(NODE, 4, b"a")).0, Ok(()));
    assert_eq!(receive(&mut state, 2, &message(NODE, 4, b"b")).0, Ok(()));
    assert_eq!(next(&state, NODE), Err(PublishBlocked::OwnEquivocation));
    assert_refused(
        &mut state,
        local(b"x"),
        PublishRejection::Blocked(PublishBlocked::OwnEquivocation),
    );
}

// The highest sequence number has none after it, whether the node
// published there or a peer brought the message.
#[test]
fn the_last_sequence_number_has_no_successor() {
    let last = built(NODE, u64::MAX, None, b"last");

    // (The message is the first the node meets of its stream, and shows
    // everything below it to be missing: the application is told of that
    // beside the delivery.)
    let (mut published, _) = ready();
    let effects = apply(&mut published, signed(&last));
    assert_eq!(
        answer(&effects),
        PublishOutcome::Accepted {
            sequence: u64::MAX,
            hash: hash_of(&last),
            forwarded_to: 3,
        }
    );
    assert_eq!(
        next(&published, NODE),
        Err(PublishBlocked::SequenceExhausted)
    );
    assert_refused(
        &mut published,
        local(b"x"),
        PublishRejection::Blocked(PublishBlocked::SequenceExhausted),
    );

    let (mut brought, _) = ready();
    assert_eq!(receive(&mut brought, 1, &last).0, Ok(()));
    assert_refused(
        &mut brought,
        local(b"x"),
        PublishRejection::Blocked(PublishBlocked::SequenceExhausted),
    );
}

// A node that saw its own message at the head of its stream names it as
// the parent of its next publication after the body has expired: it
// remembers what it saw under its key for as long as it runs. Here a peer
// brought the node's own earlier message.
#[test]
fn a_head_of_the_nodes_own_is_named_after_its_body_expired() {
    let mut state = node(RecoveryConfig::default());
    let earlier = message(NODE, 3, b"earlier");
    assert_eq!(receive(&mut state, 1, &earlier).0, Ok(()));
    assert_eq!(next(&state, NODE), Ok((4, Some(hash_of(&earlier)))));

    let mut later = EPOCH;
    while store(&state).contains(&hash_of(&earlier)) {
        later += 1;
        assert!(later < EPOCH + 10, "the body expires");
        install(&mut state, later);
    }
    assert_eq!(next(&state, NODE), Ok((4, Some(hash_of(&earlier)))));
}

// ---- the keys a node signs with --------------------------------------------

// A node that was given a signer for a publisher key publishes under it:
// the message carries that key and its signature, on a stream of its own.
// The identity key has its stream beside it.
#[test]
fn a_publication_under_a_publisher_key_is_signed_with_that_key() {
    let mut state = signing(&[6], restricted(&[NODE, 6]));

    let first = built(6, 0, None, b"under six");
    assert_eq!(first.plain.publisher_id, PublisherId::from(key(6)));
    assert_accepted(
        &mut state,
        local_as(Some(6), topic_t(), b"under six"),
        &first,
        &[1, 2, 3],
    );
    let own = built(NODE, 0, None, b"under the identity");
    assert_accepted(&mut state, local(b"under the identity"), &own, &[1, 2, 3]);
    let second = built(6, 1, Some(hash_of(&first)), b"again");
    assert_accepted(
        &mut state,
        local_as(Some(6), topic_t(), b"again"),
        &second,
        &[1, 2, 3],
    );
    // Naming the identity key is the same as naming none.
    let named = built(NODE, 1, Some(hash_of(&own)), b"named");
    assert_accepted(
        &mut state,
        local_as(Some(NODE), topic_t(), b"named"),
        &named,
        &[1, 2, 3],
    );
}

// Each key is held to the topic's policy by itself: a topic that lists the
// publisher key and not the node's identity takes the one and not the
// other.
#[test]
fn each_key_a_node_signs_with_is_held_to_the_policy_by_itself() {
    let mut state = signing(&[6], restricted(&[6]));
    assert_refused(
        &mut state,
        local(b"x"),
        PublishRejection::Check(DropCause::PublisherNotAuthorized),
    );
    assert_accepted(
        &mut state,
        local_as(Some(6), topic_t(), b"x"),
        &built(6, 0, None, b"x"),
        &[1, 2, 3],
    );
}

/// A signer that names a key which is no Ed25519 public key.
struct NamesNoKey;

impl Signer for NamesNoKey {
    fn sign(&self, _msg: &[u8]) -> Signature {
        Signature::new(vec![0; 64])
    }

    fn public_key(&self) -> PublicKey {
        PublicKey::new(vec![1, 2, 3])
    }
}

/// A signer that names the key of node `names` and signs with the key of
/// node `signs`: told apart from the signer of the key it names by what
/// becomes of a publication it signed.
struct SignsAs {
    names: u16,
    signs: u16,
}

impl Signer for SignsAs {
    fn sign(&self, msg: &[u8]) -> Signature {
        cip_signer(self.signs).sign(msg)
    }

    fn public_key(&self) -> PublicKey {
        key(self.names)
    }
}

// The publisher keys are checked when the state enters the profile: each
// is a valid Ed25519 public key. A signer of the identity key adds
// nothing, and of two signers of one key the first is kept.
#[test]
fn into_cip_keeps_one_signer_for_each_publisher_key_and_refuses_a_key_that_is_none() {
    let state = signing(&[NODE, 6, 6, 5], PublicationPolicy::Open);
    assert_eq!(
        state.local_signers.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([key(5), key(6)])
    );
    assert!(state.signer_for(&key(NODE)).is_some());
    assert!(state.signer_for(&key(6)).is_some());
    assert!(state.signer_for(&key(4)).is_none());

    // Two signers that both name key 6, of which one signs with it: the
    // first given is the one the node signs with, in either order.
    let given = |first: Arc<dyn Signer>, second: Arc<dyn Signer>| {
        let parts = CipParts {
            local_signers: vec![first, second],
            ..cip_parts(RecoveryConfig::default())
        };
        let (mut state, _) = ready_of(NODE, &[1, 2, 3], parts);
        state
            .registered_topics
            .insert(topic_t(), TopicEntry::from_policy(restricted(&[NODE, 6])));
        state
    };
    let other = || Arc::new(SignsAs { names: 6, signs: 5 });
    let mut right_first = given(Arc::new(cip_signer(6)), other());
    assert_accepted(
        &mut right_first,
        local_as(Some(6), topic_t(), b"x"),
        &built(6, 0, None, b"x"),
        &[1, 2, 3],
    );
    let mut wrong_first = given(other(), Arc::new(cip_signer(6)));
    assert_refused(
        &mut wrong_first,
        local_as(Some(6), topic_t(), b"x"),
        PublishRejection::InvalidSignature,
    );

    let refused = NodeState::new(
        id(NODE),
        BTreeSet::new(),
        0,
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        Arc::new(ForwardToAll),
    )
    .into_cip(CipParts {
        local_signers: vec![Arc::new(cip_signer(6)), Arc::new(NamesNoKey)],
        ..cip_parts(RecoveryConfig::default())
    });
    assert!(matches!(refused, Err(ProfileError::LocalKeyNotEd25519)));
}

// ---- a message that is signed already --------------------------------------

// A message any publisher of the topic signed is published as the node's
// own publications are.
#[test]
fn a_signed_message_of_another_publisher_is_published() {
    let (mut state, verifier) = ready();
    let theirs = message(4, 0, b"theirs");
    assert_accepted(&mut state, signed(&theirs), &theirs, &[1, 2, 3]);
    assert_eq!(verifier.asked(), 1);
    assert!(store(&state).contains(&hash_of(&theirs)));
}

// The node numbers the publications of the keys it signs with, and of no
// other: a signed message of another publisher leaves no record of where
// that publisher's stream stands for the node's own numbering.
#[test]
fn a_signed_message_of_another_publisher_moves_no_cursor() {
    let mut state = signing(&[6], restricted(&[NODE, 4, 6]));
    let cursor = |state: &NodeState, publisher: u16| {
        state
            .recovery
            .as_ref()
            .expect("a CIP-profile state has its recovery state")
            .cursor(&StreamKey::of(&stream(publisher)))
            .map(|cursor| cursor.sequence)
    };
    for publisher in [NODE, 4, 6] {
        let theirs = message(publisher, 2, b"signed");
        assert_accepted(&mut state, signed(&theirs), &theirs, &[1, 2, 3]);
    }
    assert_eq!(cursor(&state, NODE), Some(2));
    assert_eq!(cursor(&state, 6), Some(2));
    assert_eq!(cursor(&state, 4), None);
}

// Exactly the message the node accepted before, however it came, is a
// duplicate: the answer names it and nothing else happens.
#[test]
fn a_signed_message_the_node_accepted_before_is_a_duplicate() {
    let (mut state, _) = ready();
    let published = message(4, 0, b"published");
    assert_accepted(&mut state, signed(&published), &published, &[1, 2, 3]);
    let brought = message(4, 1, b"brought");
    assert_eq!(receive(&mut state, 1, &brought).0, Ok(()));

    for known in [&published, &brought] {
        let before = fingerprint(&state, &[known]);
        let effects = apply(&mut state, signed(known));
        assert_eq!(kinds(&effects), ["outcome"]);
        assert_eq!(
            answer(&effects),
            PublishOutcome::Duplicate {
                sequence: known.plain.sequence,
                hash: hash_of(known),
            }
        );
        assert_eq!(fingerprint(&state, &[known]), before);
    }
}

// A signature that does not verify refuses the request. The application
// is the node's own: no link is severed and nobody is reported.
#[test]
fn a_signed_message_whose_signature_does_not_verify_is_refused() {
    let (mut state, verifier) = ready();
    let forged = SignedMessage {
        plain: plain(4, topic_t(), 0, b"other bytes"),
        signature: message(4, 0, b"signed bytes").signature,
    };
    assert_refused(
        &mut state,
        signed(&forged),
        PublishRejection::InvalidSignature,
    );
    assert_eq!(verifier.asked(), 1);
    assert_eq!(state.upstream.len(), 3, "every link is kept");
}

// A second content at a sequence number is accepted and reported as a
// conflict; a third is refused.
#[test]
fn a_third_content_at_a_sequence_number_is_a_sequence_conflict() {
    let (mut state, _) = ready();
    let first = message(4, 0, b"first");
    let second = message(4, 0, b"second");
    assert_accepted(&mut state, signed(&first), &first, &[1, 2, 3]);

    let effects = apply(&mut state, signed(&second));
    assert_eq!(
        answer(&effects),
        PublishOutcome::Accepted {
            sequence: 0,
            hash: hash_of(&second),
            forwarded_to: 3,
        }
    );
    assert!(notifications(&effects).contains(&delivered(&second, Origin::Local, Some(&first))));

    assert_refused(
        &mut state,
        signed(&message(4, 0, b"third")),
        PublishRejection::SequenceConflict,
    );
}

// A signed message takes the checks of the message path as they are: a
// key that may not publish, a topic the node is not on, a message that
// has no form in the profile.
#[test]
fn a_signed_message_the_message_path_drops_is_refused_with_its_cause() {
    let (mut state, _) = ready();
    assert_refused(
        &mut state,
        signed(&message(6, 0, b"not registered")),
        PublishRejection::Check(DropCause::PublisherNotAuthorized),
    );
    assert_refused(
        &mut state,
        signed(&sign(4, plain(4, cip_topic(0x78), 0, b"elsewhere"))),
        PublishRejection::Check(DropCause::TopicNotSubscribed),
    );
    // A topic given by a name has no form in the profile, whatever the
    // state holds for it: nothing can be signed for it, and nothing that
    // names it can be verified.
    let named = topic("named");
    state.subscriptions.insert(named.clone());
    state.registered_topics.insert(
        named.clone(),
        TopicEntry::from_policy(PublicationPolicy::Open),
    );
    // Written into the state like the topic itself: the node numbers a
    // publication on it, and it is the form that refuses the message.
    caught_up(&mut state, &named);
    let no_form = SignedMessage {
        plain: plain(4, named.clone(), 0, b"hello"),
        signature: Signature::new(vec![0; 64]),
    };
    assert_refused(
        &mut state,
        signed(&no_form),
        PublishRejection::Check(DropCause::MalformedForProfile),
    );
    assert_refused(
        &mut state,
        local_as(None, named, b"hello"),
        PublishRejection::Check(DropCause::MalformedForProfile),
    );
}

// ---- how many peers a publication was sent to ------------------------------

// `forwarded_to` is the number of sends: none for a node with no link on
// the topic, whose publication is accepted all the same.
#[test]
fn a_publication_of_a_node_with_no_link_is_accepted_and_sent_to_nobody() {
    let (mut state, _) = ready_node(NODE, &[], RecoveryConfig::default());
    let alone = built(NODE, 0, None, b"alone");
    assert_accepted(&mut state, local(b"alone"), &alone, &[]);
    assert!(store(&state).contains(&hash_of(&alone)));

    let (mut one, _) = ready_node(NODE, &[2], RecoveryConfig::default());
    assert_accepted(&mut one, local(b"alone"), &alone, &[2]);
}

// A local publication the store does not record is accepted, delivered
// and sent on every link, and answered with the number of links. The
// stream goes on after it: the next publication names it as its parent,
// although the node holds no body of it.
#[test]
fn a_local_publication_the_store_does_not_record_is_answered_with_its_links() {
    let (mut state, _, _) = small_store();
    let payload = payload_above_a_share(0x63);
    let large = built(NODE, 0, None, &payload);
    assert_accepted(&mut state, local(&payload), &large, &[1, 2, 3]);
    assert!(!store(&state).contains(&hash_of(&large)));
    assert!(store(&state)
        .slot_hashes(&StreamKey::of(&large), 0)
        .is_empty());

    let after = built(NODE, 1, Some(hash_of(&large)), b"after");
    assert_accepted(&mut state, local(b"after"), &after, &[1, 2, 3]);
}

// ---- the limits of a publication -------------------------------------------

// A publication made at the node is exempt from its stream's acceptance
// allowance, which covers fifteen messages of the greatest payload and
// not sixteen: twenty are published in one slot, each sent on every link,
// and they take nothing from the allowance, which what the node's peers
// bring of the stream still has whole.
#[test]
fn a_local_publication_is_exempt_from_the_acceptance_allowance() {
    let (mut state, _) = ready_with(with_wide_budget(RecoveryConfig::default()));
    let payload = greatest_payload();
    let mut parent = None;
    for sequence in 0..20 {
        let next = built(NODE, sequence, parent.take(), &payload);
        assert_accepted(&mut state, local(&payload), &next, &[1, 2, 3]);
        parent = Some(hash_of(&next));
    }
    for sequence in 20..35 {
        assert_eq!(
            receive(&mut state, 1, &largest(NODE, sequence)).0,
            Ok(()),
            "sequence number {sequence}"
        );
    }
    assert_eq!(
        receive(&mut state, 1, &largest(NODE, 35)).0,
        Err(DropCause::RateLimited)
    );
}

// An allowance that what the node's peers brought has spent does not keep
// the node from publishing on the stream.
#[test]
fn a_spent_acceptance_allowance_does_not_keep_the_node_from_publishing() {
    let (mut state, _) = ready_with(with_wide_budget(RecoveryConfig::default()));
    for sequence in 0..15 {
        assert_eq!(
            receive(&mut state, 1, &largest(NODE, sequence)).0,
            Ok(()),
            "sequence number {sequence}"
        );
    }
    assert_eq!(
        receive(&mut state, 1, &largest(NODE, 15)).0,
        Err(DropCause::RateLimited)
    );

    // The node signed the message it refused: it numbers above it.
    let payload = greatest_payload();
    let mut parent = Some(hash_of(&largest(NODE, 15)));
    for sequence in 16..35 {
        let next = built(NODE, sequence, parent.take(), &payload);
        assert_accepted(&mut state, local(&payload), &next, &[1, 2, 3]);
        parent = Some(hash_of(&next));
    }
}

// A signed message handed in is a publication made at the node, and is
// exempt as well, whoever signed it.
#[test]
fn a_signed_publication_is_exempt_from_the_acceptance_allowance() {
    let (mut state, _) = ready_with(with_wide_budget(RecoveryConfig::default()));
    let payload = greatest_payload();
    let mut parent = None;
    for sequence in 0..20 {
        let theirs = built(4, sequence, parent.take(), &payload);
        assert_accepted(&mut state, signed(&theirs), &theirs, &[1, 2, 3]);
        parent = Some(hash_of(&theirs));
    }
    // What a peer brings of that stream has the whole allowance still.
    for sequence in 20..35 {
        assert_eq!(receive(&mut state, 1, &largest(4, sequence)).0, Ok(()));
    }
    assert_eq!(
        receive(&mut state, 1, &largest(4, 35)).0,
        Err(DropCause::RateLimited)
    );
}

// The streams of the keys a node signs with are not held to the number of
// streams a topic tracks: no number of other publishers keeps the node
// from publishing under a key of its own. A signed message of a key that
// is not the node's is held to it.
#[test]
fn the_streams_of_the_keys_a_node_signs_with_are_tracked_beyond_the_limit() {
    let settings = RecoveryConfig {
        max_streams_per_topic: 2,
        ..RecoveryConfig::default()
    };
    let mut state = signing_under(&[6], settings, restricted(&[NODE, 3, 4, 5, 6]));
    assert_eq!(receive(&mut state, 1, &message(4, 0, b"four")).0, Ok(()));
    assert_eq!(receive(&mut state, 1, &message(5, 0, b"five")).0, Ok(()));

    assert_refused(
        &mut state,
        signed(&message(3, 0, b"three")),
        PublishRejection::Check(DropCause::StreamLimit),
    );
    assert_accepted(
        &mut state,
        local_as(Some(6), topic_t(), b"six"),
        &built(6, 0, None, b"six"),
        &[1, 2, 3],
    );
    assert_accepted(
        &mut state,
        local(b"own"),
        &built(NODE, 0, None, b"own"),
        &[1, 2, 3],
    );
    // And a peer brings a message of a key the node signs with.
    assert_eq!(receive(&mut state, 1, &message(6, 1, b"six")).0, Ok(()));
    assert_eq!(
        receive(&mut state, 1, &message(3, 0, b"three")).0,
        Err(DropCause::StreamLimit)
    );
}

// A stream of a key the node signs with never makes room for another,
// however idle it is: a node that lost the track of such a stream would
// take the stream for one it knows nothing of, and number its next
// publication under the key from zero.
#[test]
fn a_stream_of_a_key_the_node_signs_with_makes_no_room() {
    let tracked = |state: &NodeState, publisher: u16| {
        state
            .recovery
            .as_ref()
            .expect("a CIP-profile state has its recovery state")
            .tracks
            .get(&StreamKey::of(&stream(publisher)))
            .is_some()
    };
    let settings = RecoveryConfig {
        max_streams_per_topic: 2,
        ..RecoveryConfig::default()
    };
    let mut state = signing_under(&[6], settings, restricted(&[NODE, 3, 4, 5, 6]));
    // A peer brings two messages of each of two publishers, which is as
    // many streams as the topic tracks, and one of the key the node
    // signs with: of the three streams the node's has the lowest head,
    // and would be the first to go.
    for publisher in [4, 5] {
        for known in chained(publisher, 2) {
            assert_eq!(receive(&mut state, 1, &known).0, Ok(()));
        }
    }
    assert_eq!(receive(&mut state, 1, &message(6, 0, b"six")).0, Ok(()));

    // Every body expires: the three streams are idle.
    let mut later = EPOCH;
    while store(&state).len() > 0 {
        later += 1;
        assert!(later < EPOCH + 10, "the bodies expire");
        install(&mut state, later);
    }
    assert!(tracked(&state, 6) && tracked(&state, 4) && tracked(&state, 5));

    // Two streams have to go for one that is new, and the stream of the
    // node's key is not one of them.
    assert_eq!(receive(&mut state, 1, &message(3, 0, b"three")).0, Ok(()));
    assert!(tracked(&state, 6) && tracked(&state, 3));
    assert!(!tracked(&state, 4) && !tracked(&state, 5));
    // The node still knows which message is at the head: it saw it under
    // its key.
    assert_eq!(
        next(&state, 6),
        Ok((1, Some(hash_of(&message(6, 0, b"six")))))
    );
}

// ---- the answer as a name --------------------------------------------------

#[test]
fn every_refusal_has_a_stable_name() {
    let named = [
        (PublishRejection::UnsupportedProfile, "unsupported_profile"),
        (PublishRejection::NotParticipating, "not_participating"),
        (
            PublishRejection::PayloadTooLarge { len: 2, max: 1 },
            "payload_too_large",
        ),
        (PublishRejection::NoLocalKey, "no_local_key"),
        (
            PublishRejection::Check(DropCause::TopicNotSubscribed),
            "topic_not_subscribed",
        ),
        (
            PublishRejection::Check(DropCause::PublisherRevoked),
            "publisher_revoked",
        ),
        (
            PublishRejection::Check(DropCause::StreamLimit),
            "stream_limit",
        ),
        (
            PublishRejection::Check(DropCause::RateLimited),
            "rate_limited",
        ),
        (
            PublishRejection::Blocked(PublishBlocked::CatchUpPending),
            "catch_up_pending",
        ),
        (
            PublishRejection::Blocked(PublishBlocked::OwnEquivocation),
            "own_equivocation",
        ),
        (
            PublishRejection::Blocked(PublishBlocked::SequenceExhausted),
            "sequence_exhausted",
        ),
        (PublishRejection::InvalidSignature, "invalid_signature"),
        (PublishRejection::SequenceConflict, "sequence_conflict"),
        (PublishRejection::NodeStopped, "node_stopped"),
    ];
    for (rejection, name) in named {
        assert_eq!(rejection.code(), name);
    }
}

// A cause of the message path that has an answer of its own is given that
// answer, so that one cause has one name whichever request met it.
#[test]
fn a_cause_with_an_answer_of_its_own_is_never_a_check() {
    assert_eq!(
        PublishRejection::from(DropCause::NotParticipating),
        PublishRejection::NotParticipating
    );
    assert_eq!(
        PublishRejection::from(DropCause::InvalidSignature),
        PublishRejection::InvalidSignature
    );
    assert_eq!(
        PublishRejection::from(DropCause::SequenceConflict),
        PublishRejection::SequenceConflict
    );
    assert_eq!(
        PublishRejection::from(DropCause::Settled),
        PublishRejection::Check(DropCause::Settled)
    );
}

// ---- properties ------------------------------------------------------------

/// One step of a script: a request, or something that happens between two
/// requests.
#[derive(Clone, Debug)]
enum Step {
    /// A local publication of `len` bytes, every byte `fill`, under the
    /// key of node `publisher` (the identity key for `None`), on the
    /// topic or on one the node does not subscribe to.
    Local {
        publisher: Option<u16>,
        len: usize,
        fill: u8,
        elsewhere: bool,
    },
    /// A signed message of node `publisher` at `sequence`, with its
    /// signature or with one that does not verify.
    Signed {
        publisher: u16,
        sequence: u64,
        fill: u8,
        forged: bool,
    },
    /// A peer brings a message of node `publisher` at `sequence`.
    Brought {
        publisher: u16,
        sequence: u64,
        fill: u8,
    },
    /// The slot clock moves on by one slot.
    Tick,
}

fn step() -> impl Strategy<Value = Step> {
    // The keys: the identity (0), a publisher key the node signs with
    // (6), a registered node the node does not sign for (4), and a key
    // that may not publish (7).
    let local_key = prop_oneof![
        3 => Just(None),
        2 => Just(Some(6u16)),
        1 => Just(Some(NODE)),
        1 => Just(Some(4u16)),
    ];
    let len = prop_oneof![
        6 => 0usize..64,
        2 => Just(MAX_PAYLOAD_LEN),
        1 => Just(MAX_PAYLOAD_LEN + 1),
    ];
    let any_key = prop_oneof![Just(NODE), Just(4u16), Just(6u16), Just(7u16)];
    prop_oneof![
        6 => (local_key, len, 0u8..3, prop::bool::weighted(0.1)).prop_map(
            |(publisher, len, fill, elsewhere)| Step::Local {
                publisher,
                len,
                fill,
                elsewhere,
            }
        ),
        3 => (any_key.clone(), 0u64..4, 0u8..3, prop::bool::weighted(0.2)).prop_map(
            |(publisher, sequence, fill, forged)| Step::Signed {
                publisher,
                sequence,
                fill,
                forged,
            }
        ),
        2 => (any_key, 0u64..4, 0u8..3).prop_map(|(publisher, sequence, fill)| Step::Brought {
            publisher,
            sequence,
            fill,
        }),
        1 => Just(Step::Tick),
    ]
}

/// The message a `Signed` or a `Brought` step is about.
fn scripted(publisher: u16, sequence: u64, fill: u8) -> SignedMessage {
    message(publisher, sequence, &[fill; 3])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    // Whatever a node is asked to publish, in whatever order, and
    // whatever its peers bring meanwhile:
    //
    // - each request is answered once, last, under its id;
    // - a request that is refused, and one whose message is a duplicate,
    //   has no other effect and changes nothing;
    // - an accepted request delivered exactly its message to the
    //   application, as the node's own, and was sent to as many peers as
    //   the answer says, which is every link;
    // - the publications of a key the node signs with form a chain: each
    //   local one has the next sequence number after the highest the
    //   node published before it, and names that one as its parent;
    // - a local publication is never the second content of a position.
    #[test]
    fn a_request_to_publish_is_answered_once_and_a_refusal_changes_nothing(
        steps in prop::collection::vec(step(), 1..40),
    ) {
        let mut state = signing(&[6], restricted(&[NODE, 4, 6]));
        let streams = [stream(NODE), stream(4), stream(6), stream(7)];
        let streams: Vec<&SignedMessage> = streams.iter().collect();
        // The last local publication accepted under each key.
        let mut last: BTreeMap<PublicKey, (u64, MessageHash)> = BTreeMap::new();
        let mut slot = START;

        for step in steps {
            let before = fingerprint(&state, &streams);
            let status = state.status();
            let (event, own_key, local) = match step {
                Step::Tick => {
                    slot += 1;
                    let _ = apply(&mut state, tick(slot));
                    continue;
                }
                Step::Brought { publisher, sequence, fill } => {
                    let _ = receive(&mut state, 1, &scripted(publisher, sequence, fill));
                    continue;
                }
                Step::Local { publisher, len, fill, elsewhere } => {
                    let topic = if elsewhere { cip_topic(0x78) } else { topic_t() };
                    let signer = publisher.unwrap_or(NODE);
                    (local_as(publisher, topic, &vec![fill; len]), Some(key(signer)), true)
                }
                Step::Signed { publisher, sequence, fill, forged } => {
                    let mut message = scripted(publisher, sequence, fill);
                    if forged {
                        message.signature = scripted(publisher, sequence, fill + 1).signature;
                    }
                    // A signed message under a key the node signs with
                    // is a publication of the node's, like a local one.
                    let own = [NODE, 6].contains(&publisher).then(|| key(publisher));
                    (signed(&message), own, false)
                }
            };
            let effects = apply(&mut state, event);
            let outcome = answer(&effects);
            let sends = kinds(&effects).iter().filter(|kind| **kind == "send").count();
            match outcome {
                PublishOutcome::Accepted { sequence, hash, forwarded_to } => {
                    prop_assert_eq!(usize::try_from(forwarded_to), Ok(sends));
                    prop_assert_eq!(sends, 3, "every link");
                    let told: Vec<_> = notifications(&effects)
                        .into_iter()
                        .filter_map(|notification| match notification {
                            AppNotification::Delivered(delivery) => Some(*delivery),
                            _ => None,
                        })
                        .collect();
                    prop_assert_eq!(told.len(), 1);
                    prop_assert_eq!(&told[0].hash, &hash);
                    prop_assert_eq!(told[0].message.plain.sequence, sequence);
                    prop_assert_eq!(&told[0].origin, &Origin::Local);
                    prop_assert!(
                        !local || told[0].conflicts_with.is_none(),
                        "the node signs no second content for a position"
                    );
                    if let Some(key) = own_key {
                        let plain = &told[0].message.plain;
                        prop_assert_eq!(&plain.publisher_id, &PublisherId::from(key.clone()));
                        let known = last.get(&key);
                        if let (true, Some((before, parent))) = (local, known) {
                            prop_assert_eq!(sequence, before + 1);
                            prop_assert_eq!(plain.parent_hash.as_ref(), Some(parent));
                        }
                        // The stream goes on after the highest publication.
                        if known.is_none_or(|(before, _)| *before < sequence) {
                            last.insert(key, (sequence, hash));
                        }
                    }
                }
                PublishOutcome::Duplicate { .. } | PublishOutcome::Rejected(_) => {
                    prop_assert_eq!(effects.len(), 1);
                    prop_assert_eq!(fingerprint(&state, &streams), before);
                    prop_assert_eq!(state.status(), status);
                    prop_assert!(
                        !local || !matches!(outcome, PublishOutcome::Duplicate { .. }),
                        "a local publication is never a duplicate"
                    );
                }
            }
        }
    }
}
