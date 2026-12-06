//! What the prototype profile's message path makes of a message: the cause
//! of each drop, beside the effects and the state the other tests of the
//! path read.
//!
//! A cause is what the handler logs and returns; `apply` returns the
//! effects only. These tests call the two functions `apply` runs for a
//! dissemination message ([`receive_message`]) and for a publication
//! ([`publish_message`]), which return both.

use super::super::*;
use super::*;

/// The sender and the signed message of a delivery event.
fn delivery(event: Event) -> (PeerId, SignedMessage) {
    match event {
        Event::MessageReceived {
            from,
            message: Message::Dissemination(signed),
        } => (from, signed),
        _ => unreachable!("the helpers build a dissemination delivery"),
    }
}

/// Deliver `event` to `state` as `apply` would, with the outcome.
fn receive(state: &mut NodeState, event: Event) -> (MessageOutcome, Vec<Effect>) {
    let (from, signed) = delivery(event);
    receive_message(state, from, signed)
}

/// Publish the message of `event` on `state` as `apply` would, with the
/// outcome.
fn publish(state: &mut NodeState, event: Event) -> (MessageOutcome, Vec<Effect>) {
    let (_, signed) = delivery(event);
    publish_message(state, signed)
}

/// A state subscribed to `t1`, registered open, with an active link from
/// `b`.
fn linked_state() -> NodeState {
    let mut state = state_subscribed(vec![topic("t1")]);
    with_active_upstream(&mut state, "b", "t1");
    state
}

#[test]
fn a_message_from_a_peer_without_a_link_is_not_linked() {
    let mut state = state_subscribed(vec![topic("t1")]);
    let (outcome, effects) = receive(&mut state, payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::NotLinked));
    assert!(effects.is_empty());
    assert!(state.received.is_empty() && state.seen.is_empty());
}

// The link is asked before the topic: a message on a topic the node does
// not subscribe to, from a peer without a link, is refused for the link.
#[test]
fn the_link_is_checked_before_the_subscription() {
    let mut state = state_subscribed(vec![topic("t1")]);
    let (outcome, _) = receive(&mut state, payload_from("b", "t2", 1));
    assert_eq!(outcome, Err(DropCause::NotLinked));
}

#[test]
fn a_message_on_a_topic_the_node_does_not_subscribe_to() {
    let mut state = state_subscribed(vec![topic("t1")]);
    with_active_upstream(&mut state, "b", "t2");
    let (outcome, effects) = receive(&mut state, payload_from("b", "t2", 1));
    assert_eq!(outcome, Err(DropCause::TopicNotSubscribed));
    assert!(effects.is_empty());
    assert!(state.received.is_empty() && state.seen.is_empty());

    let (outcome, effects) = publish(&mut state, payload_from("b", "t2", 1));
    assert_eq!(outcome, Err(DropCause::TopicNotSubscribed));
    assert!(effects.is_empty());
}

// The folds keep every subscribed topic registered, so the state is written
// here: the check stands for a state in which they did not.
#[test]
fn a_message_on_a_subscribed_topic_that_is_not_registered() {
    let mut state = linked_state();
    state.registered_topics.clear();
    let (outcome, effects) = receive(&mut state, payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::TopicNotRegistered));
    assert!(effects.is_empty());
    assert!(state.received.is_empty() && state.seen.is_empty());

    let (outcome, _) = publish(&mut state, payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::TopicNotRegistered));
}

#[test]
fn a_message_of_a_publisher_the_topic_does_not_list() {
    let mut state = linked_state();
    state.registered_topics.insert(
        topic("t1"),
        TopicEntry::from_publishers(BTreeSet::from([alias_public("c")])),
    );
    let (outcome, effects) = receive(&mut state, payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::PublisherNotAuthorized));
    assert!(effects.is_empty());
    assert!(state.received.is_empty() && state.seen.is_empty());
    assert_eq!(upstream_state(&state, "b", "t1"), Some(LinkState::Active));

    let (outcome, _) = publish(&mut state, payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::PublisherNotAuthorized));
}

// Authorisation is asked before the signature: a message that fails both is
// refused for the first, and the link that carried it is kept.
#[test]
fn authorisation_is_checked_before_the_signature() {
    let mut state = linked_state();
    state.registered_topics.insert(
        topic("t1"),
        TopicEntry::from_publishers(BTreeSet::from([alias_public("c")])),
    );
    let (outcome, effects) = receive(&mut state, tampered_payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::PublisherNotAuthorized));
    assert!(effects.is_empty());
    assert_eq!(upstream_state(&state, "b", "t1"), Some(LinkState::Active));
}

#[test]
fn a_received_message_with_an_invalid_signature_severs_and_is_reported_with_its_tag() {
    let mut state = linked_state();
    let (outcome, effects) = receive(&mut state, tampered_payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::InvalidSignature));
    assert_eq!(
        misbehaved(&effects),
        vec![(
            peer("b"),
            topic("t1"),
            DropCause::InvalidSignature.log_tag()
        )]
    );
    assert_eq!(effects.len(), 1);
    assert_eq!(upstream_state(&state, "b", "t1"), None);
    assert!(state.received.is_empty() && state.seen.is_empty());
}

#[test]
fn a_published_message_with_an_invalid_signature_is_dropped_and_nothing_else() {
    let mut state = linked_state();
    let (outcome, effects) = publish(&mut state, tampered_payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::InvalidSignature));
    assert!(effects.is_empty());
    assert_eq!(upstream_state(&state, "b", "t1"), Some(LinkState::Active));
    assert!(state.received.is_empty() && state.seen.is_empty());
}

#[test]
fn a_message_is_accepted_once_and_a_duplicate_after_that() {
    let mut state = linked_state();
    with_downstream(&mut state, "c", "t1");

    let (outcome, effects) = receive(&mut state, payload_from("b", "t1", 1));
    assert_eq!(outcome, Ok(()));
    assert_eq!(effects.len(), 1, "forwarded to the one other link");
    assert_eq!(state.received.len(), 1);

    let (outcome, effects) = receive(&mut state, payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::Duplicate));
    assert!(effects.is_empty());
    assert_eq!(state.received.len(), 1);
    assert_eq!(state.seen.len(), 1);

    // The publication of the same content is the same duplicate.
    let (outcome, effects) = publish(&mut state, payload_from("b", "t1", 1));
    assert_eq!(outcome, Err(DropCause::Duplicate));
    assert!(effects.is_empty());
    assert_eq!(state.received.len(), 1);
}

#[test]
fn a_published_message_is_accepted_and_sent_on_every_link() {
    let mut state = linked_state();
    with_downstream(&mut state, "c", "t1");
    let (outcome, effects) = publish(&mut state, payload_from("b", "t1", 7));
    assert_eq!(outcome, Ok(()));
    assert_eq!(effects.len(), 1);
    assert_eq!(state.received.len(), 1);
}

// What `apply` returns for the two events is what the two functions return
// beside the outcome.
#[test]
fn apply_returns_the_effects_of_the_two_functions() {
    let mut via_apply = linked_state();
    let mut direct = linked_state();
    for state in [&mut via_apply, &mut direct] {
        with_downstream(state, "c", "t1");
    }
    let from_apply = apply(&mut via_apply, payload_from("b", "t1", 1));
    let (_, from_function) = receive(&mut direct, payload_from("b", "t1", 1));
    assert_eq!(signed_sends(&from_apply), signed_sends(&from_function));
    assert_eq!(signed_sends(&from_apply).len(), 1);
    assert_eq!(via_apply.received, direct.received);

    let (_, signed) = delivery(payload_from("b", "t1", 2));
    let from_apply = apply(&mut via_apply, Event::Publish(signed.clone()));
    let (_, from_function) = publish_message(&mut direct, signed);
    assert_eq!(signed_sends(&from_apply), signed_sends(&from_function));
    assert_eq!(signed_sends(&from_apply).len(), 1);
    assert_eq!(via_apply.received, direct.received);

    let severed = apply(&mut via_apply, tampered_payload_from("b", "t1", 3));
    assert_eq!(
        misbehaved(&severed),
        vec![(peer("b"), topic("t1"), "invalid_signature")]
    );
}
