//! The budget of a topic over all its publishers, on the message path
//! (ADR 0074). What the budget is and how it is divided is tested where it
//! is kept (`recovery::budget`); here is what the node does by it.

use super::super::*;
use super::cip_message::{
    hash_of, id, key, message, publish, ready_with, receive, restricted, topic_t, CountingVerifier,
    CAST,
};
use super::cip_recovery::{tick_to, START};
use super::{cip_topic, node_state};

/// A budget of 512 KiB at once and 128 KiB a tick.
fn budgeted() -> RecoveryConfig {
    RecoveryConfig {
        topic_rate_bytes: 131_072,
        topic_burst_bytes: 524_288,
        ..RecoveryConfig::default()
    }
}

/// A node under [`budgeted`] settings, subscribed to an open topic with
/// the nodes 0 to 7 registered.
fn flooded() -> (NodeState, Arc<CountingVerifier>) {
    let (mut state, verifier) = ready_with(budgeted());
    state.registered_nodes = Arc::new((0..CAST).map(key).collect());
    (state, verifier)
}

/// The payload of a message that is accounted at 32 KiB: a sixteenth of
/// the burst.
const PAYLOAD: usize = 32_768 - 256;

fn heavy(publisher: u16, sequence: u64) -> SignedMessage {
    message(publisher, sequence, &vec![0x68; PAYLOAD])
}

fn refused(state: &NodeState) -> (u64, u64) {
    let status = state.status();
    let topic = status.topics.first().expect("one topic");
    (topic.refused_messages, topic.refused_bytes)
}

/// Node 1 sends `each` messages of every one of `publishers`, one of each
/// in turn. Returns how many the node took.
fn flood(state: &mut NodeState, publishers: &[u16], each: u64) -> usize {
    let mut taken = 0;
    for sequence in 0..each {
        for publisher in publishers {
            let (outcome, effects) = receive(state, 1, &heavy(*publisher, sequence));
            match outcome {
                Ok(()) => taken += 1,
                Err(cause) => {
                    assert_eq!(cause, DropCause::TopicRateLimited);
                    assert!(effects.is_empty(), "a refused message is not forwarded");
                }
            }
        }
    }
    taken
}

// The sum over an open topic's publishers is bounded, and none of them has
// more than its part: the largest message at the least, here two of these.
// What is over the budget is counted, and costs no signature check.
#[test]
fn an_open_topic_over_its_budget_is_refused_before_a_signature_is_checked() {
    let (mut state, verifier) = flooded();
    let publishers = [1, 2, 3, 4, 5, 6, 7];
    let asked = verifier.asked();
    assert_eq!(flood(&mut state, &publishers, 6), 14);
    assert_eq!(verifier.asked() - asked, 14, "one for each that was taken");
    assert_eq!(refused(&state), (28, 28 * 32_768));

    // The budget comes back with the ticks.
    let late = heavy(7, 6);
    assert_eq!(
        receive(&mut state, 2, &late).0,
        Err(DropCause::TopicRateLimited)
    );
    tick_to(&mut state, START + 4);
    assert_eq!(receive(&mut state, 2, &late).0, Ok(()));
}

// A listed publisher that stays within its share is accepted whatever the
// others send.
#[test]
fn a_flood_on_a_restricted_topic_leaves_every_other_publisher_its_share() {
    let (mut state, _) = flooded();
    let policy = restricted(&[4, 5, 6, 7]);
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(policy));
    // Three publishers have a share of 73,584 bytes each, two messages,
    // and share 262,144 bytes, eight.
    assert_eq!(flood(&mut state, &[4, 5, 6], 20), 3 * 2 + 8);
    for sequence in 0..2 {
        assert_eq!(receive(&mut state, 1, &heavy(7, sequence)).0, Ok(()));
    }
    assert_eq!(
        receive(&mut state, 1, &heavy(7, 2)).0,
        Err(DropCause::TopicRateLimited)
    );
}

// A forged message is charged to nobody: the publisher it names has all
// of its part after it.
#[test]
fn a_message_its_publisher_did_not_sign_uses_up_nothing() {
    let (mut state, _) = flooded();
    let mut forged = heavy(4, 0);
    forged.signature = heavy(5, 0).signature;
    assert_eq!(
        receive(&mut state, 1, &forged).0,
        Err(DropCause::InvalidSignature)
    );
    assert_eq!(refused(&state), (0, 0));
    for (from, sequence) in [(2, 0), (3, 1)] {
        assert_eq!(receive(&mut state, from, &heavy(4, sequence)).0, Ok(()));
    }
    assert_eq!(
        receive(&mut state, 2, &heavy(4, 2)).0,
        Err(DropCause::TopicRateLimited)
    );
}

// A publication made at the node is taken when the topic's budget is
// spent, and spends nothing of it.
#[test]
fn a_publication_of_the_node_is_exempt_from_the_budget() {
    let (mut state, _) = flooded();
    flood(&mut state, &[1, 2, 3, 4, 5, 6, 7], 6);
    let own = heavy(0, 0);
    assert_eq!(id(0), state.self_id);
    assert_eq!(own.plain.publisher_id.as_public_key(), &key(0));
    let spent = refused(&state);
    let (outcome, _) = publish(&mut state, &own);
    assert_eq!(outcome, Ok(()));
    let store = &state.recovery.as_ref().expect("a store").store;
    assert!(store.contains(&hash_of(&own)));
    assert_eq!(refused(&state), spent);
}

// The transport is told the budget of a topic and what a session carries:
// each topic once, whatever links the node holds on it with the peer.
#[test]
fn the_transport_is_told_the_budgets_of_a_sessions_topics() {
    let (mut state, _) = flooded();
    let flow = state.topic_flow(&topic_t()).expect("a budget");
    assert_eq!((flow.rate, flow.burst), (131_072, 524_288));
    assert!(!flow.restricted);
    let listed = TopicEntry::from_policy(restricted(&[4]));
    state.registered_topics.insert(topic_t(), listed);
    assert!(state.topic_flow(&topic_t()).is_some_and(|f| f.restricted));

    let one = state.session_flow(&id(1)).expect("a link");
    assert_eq!((one.rate, one.burst), (131_072, 524_288));
    assert_eq!(state.session_flow(&id(5)), None, "no link");
    let other = LinkKey::new(cip_topic(0x78), id(1), LinkKind::Relay);
    state.downstream.insert(other, LinkState::Active);
    let two = state.session_flow(&id(1)).expect("links");
    assert_eq!((two.rate, two.burst), (262_144, 1_048_576));

    let prototype = node_state("self", HashSet::new());
    assert_eq!(prototype.topic_flow(&topic_t()), None);
}
