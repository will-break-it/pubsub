//! Serving the recovery exchange: what a node in the CIP profile answers a
//! peer's request with, which requests it leaves unanswered, and what a
//! request costs the peer that sent it.
//!
//! The states are those of `cip_recovery`: a node in an epoch it
//! installed, with active links with the nodes 1, 2 and 3 that the
//! fixture wrote into the state. Which of them the node selected itself
//! a test states ([`serving`]): it decides the half of the node's
//! allowance a peer draws on. One test lets the handshake decide it
//! ([`admitted_peers_that_use_up_their_half_leave_a_selected_peer_served`]).
//! The store is filled as a node's is, by messages a peer delivers.
//!
//! A request comes in through `apply`, as any message of a peer does, and
//! the answer is the effect that sends it. Every answer is also put
//! through the wire codec and back ([`ask`]). Why a request was left
//! unanswered is read from the function `apply` runs for it.

use super::super::recovery::receive_recovery;
use super::super::*;
use super::cip_link;
use super::cip_message::{
    hash_of, id, link, message, plain, profile, receive, sign, store, topic_t, EPOCH, NODE,
};
use super::cip_recovery::{
    chained, install, install_as, largest, node, restricting, snapshot_leaving_out, snapshot_with,
    tick_to, START,
};
use super::*;
use crate::message::PublisherId;
use crate::recovery::config::{MIN_SERVE_GLOBAL_CAPACITY_BYTES, MIN_SERVE_PEER_CAPACITY_BYTES};
use crate::recovery::wire::embedded_size;
use crate::recovery::{
    CatchUpRequest, CatchUpResponse, PeerClass, RangeRequest, RangeResponse, RecoveryMessage,
    ResponseStatus, REQUEST_COST_BYTES,
};

// ---- fixtures ---------------------------------------------------------------

/// The id the requests of these tests carry.
const ID: u64 = 0x0abc;

/// What a request costs, whatever its answer.
const COST: u64 = REQUEST_COST_BYTES;

/// The node under test in epoch [`EPOCH`] under the recovery settings
/// given, with links with the nodes 1, 2 and 3, of which it selected
/// those numbered `selected` itself.
fn serving(settings: RecoveryConfig, selected: &[u16]) -> NodeState {
    let mut state = node(settings);
    select(&mut state, selected);
    state
}

/// State which peers the node selected itself on the topic in this
/// epoch: those numbered `selected` and no other.
fn select(state: &mut NodeState, selected: &[u16]) {
    state.selected = selected.iter().map(|n| (topic_t(), id(*n))).collect();
}

/// Settings under which a peer may be served `peer` bytes and the node
/// `global`, half of it for each class of peers, and nothing is regained.
fn allowing(peer: u64, global: u64) -> RecoveryConfig {
    RecoveryConfig {
        serve_peer_capacity_bytes: peer,
        serve_peer_refill_bytes: 0,
        serve_global_capacity_bytes: global,
        serve_global_refill_bytes: 0,
        ..RecoveryConfig::default()
    }
}

/// The publisher that node `n` is.
fn publisher(n: u16) -> PublisherId {
    message(n, 0, b"").plain.publisher_id
}

/// Have node 1 deliver `messages`, which the node accepts.
fn hold(state: &mut NodeState, messages: &[SignedMessage]) {
    for message in messages {
        let (outcome, _) = receive(state, 1, message);
        assert_eq!(outcome, Ok(()), "the fixture's message was not accepted");
    }
}

/// A request for the positions `first` to `last` of node `publisher_n`'s
/// stream on the topic, in the epoch `epoch`.
fn range_in(epoch: u64, publisher_n: u16, first: u64, last: u64) -> RecoveryMessage {
    RecoveryMessage::RangeRequest(RangeRequest {
        request_id: ID,
        epoch: EpochIndex::new(epoch),
        topic: topic_t(),
        publisher: publisher(publisher_n),
        first,
        last,
    })
}

/// [`range_in`] the epoch the fixture's node is in.
fn range(publisher_n: u16, first: u64, last: u64) -> RecoveryMessage {
    range_in(EPOCH, publisher_n, first, last)
}

/// A request for the heads of the topic above `after`, in the epoch
/// `epoch`.
fn catch_up_in(epoch: u64, after: Option<PublisherId>) -> RecoveryMessage {
    RecoveryMessage::CatchUpRequest(CatchUpRequest {
        request_id: ID,
        epoch: EpochIndex::new(epoch),
        topic: topic_t(),
        after,
    })
}

fn catch_up(after: Option<PublisherId>) -> RecoveryMessage {
    catch_up_in(EPOCH, after)
}

fn on_topic(request: RecoveryMessage, topic: &TopicId) -> RecoveryMessage {
    match request {
        RecoveryMessage::RangeRequest(request) => RecoveryMessage::RangeRequest(RangeRequest {
            topic: topic.clone(),
            ..request
        }),
        RecoveryMessage::CatchUpRequest(request) => {
            RecoveryMessage::CatchUpRequest(CatchUpRequest {
                topic: topic.clone(),
                ..request
            })
        }
        response => response,
    }
}

/// The answer to a range request of these tests.
fn range_answer(
    status: ResponseStatus,
    run: &[SignedMessage],
    conflicts: &[SignedMessage],
) -> RecoveryMessage {
    RecoveryMessage::RangeResponse(RangeResponse {
        request_id: ID,
        status,
        run: run.to_vec(),
        conflicts: conflicts.to_vec(),
    })
}

/// The answer to a catch-up request of these tests.
fn heads_answer(
    status: ResponseStatus,
    heads: &[SignedMessage],
    next: Option<PublisherId>,
) -> RecoveryMessage {
    RecoveryMessage::CatchUpResponse(CatchUpResponse {
        request_id: ID,
        status,
        heads: heads.to_vec(),
        next,
    })
}

/// The answer that carries no message.
fn nothing(status: ResponseStatus) -> RecoveryMessage {
    range_answer(status, &[], &[])
}

/// Node `from` delivers `request` through `apply`. Returns what the node
/// sends: every effect is a message of the recovery exchange.
fn ask(
    state: &mut NodeState,
    from: u16,
    request: RecoveryMessage,
) -> Vec<(PeerId, RecoveryMessage)> {
    let effects = apply(
        state,
        Event::MessageReceived {
            from: id(from),
            message: Message::Recovery(request),
        },
    );
    effects
        .into_iter()
        .map(|effect| match effect {
            Effect::Send {
                to,
                message: Message::Recovery(answer),
            } => {
                assert_crosses_a_session(&answer);
                (to, answer)
            }
            _ => panic!("a request brought about more than an answer"),
        })
        .collect()
}

/// Whatever the node answers has an encoding, which a peer's decoder
/// accepts and reads back as the same answer: the node sends nothing
/// beyond the limits of the exchange.
fn assert_crosses_a_session(answer: &RecoveryMessage) {
    let message = Message::Recovery(answer.clone());
    let on_the_wire = crate::wire::convert::to_wire(&message).expect("the answer has an encoding");
    let bytes = crate::wire::encode(&on_the_wire);
    assert!(bytes.len() <= crate::wire::MAX_MESSAGE_LEN);
    let Ok(crate::wire::Decoded::Message(read)) = crate::wire::decode(&bytes) else {
        panic!("the answer's encoding is refused");
    };
    assert_eq!(
        crate::wire::convert::from_wire(read).ok(),
        Some(message),
        "the answer is read back as another"
    );
}

/// [`ask`] for a request that is answered: the answer, sent to the peer
/// that asked and to nobody else.
fn answer(state: &mut NodeState, from: u16, request: RecoveryMessage) -> RecoveryMessage {
    let mut sent = ask(state, from, request);
    assert_eq!(sent.len(), 1, "one answer to one request");
    let (to, answer) = sent.remove(0);
    assert_eq!(to, id(from));
    answer
}

/// What is left of node `n`'s allowance; `None` if it never asked in
/// this epoch.
fn left_to(state: &NodeState, n: u16) -> Option<u64> {
    budget(state).peer_level(&id(n))
}

/// What is left of a half of the node's allowance.
fn left_in(state: &NodeState, class: PeerClass) -> u64 {
    budget(state).half_level(class)
}

fn budget(state: &NodeState) -> &crate::recovery::ServeBudget {
    &state
        .recovery
        .as_ref()
        .expect("a CIP-profile state has its recovery state")
        .serve
}

/// The request is left unanswered for `cause`: nothing is sent, nothing
/// is charged to anybody and the store is as it was.
fn assert_unanswered(
    state: &mut NodeState,
    from: u16,
    request: &RecoveryMessage,
    cause: DropCause,
) {
    let before = (
        left_to(state, from),
        left_in(state, PeerClass::Admitted),
        left_in(state, PeerClass::Selected),
        store(state).len(),
    );
    let (outcome, effects) = receive_recovery(state, &id(from), request.clone());
    assert_eq!(outcome, Err(cause));
    assert!(effects.is_empty());
    assert!(ask(state, from, request.clone()).is_empty());
    let after = (
        left_to(state, from),
        left_in(state, PeerClass::Admitted),
        left_in(state, PeerClass::Selected),
        store(state).len(),
    );
    assert_eq!(before, after);
}

fn bytes(messages: &[SignedMessage]) -> u64 {
    messages.iter().map(embedded_size).sum()
}

// ---- answers ----------------------------------------------------------------

// A peer that holds a link asks for a range of a stream. The node sends
// it, and nobody else, the run it holds; its store and what it tells the
// application are untouched.
#[test]
fn a_linked_peer_is_sent_the_range_it_asks_for() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    let chain = chained(4, 4);
    hold(&mut state, &chain);
    let held = store(&state).len();

    assert_eq!(
        ask(&mut state, 2, range(4, 0, 3)),
        vec![(id(2), range_answer(ResponseStatus::Complete, &chain, &[]))]
    );
    assert_eq!(
        answer(&mut state, 3, range(4, 1, 2)),
        range_answer(ResponseStatus::Complete, &chain[1..3], &[])
    );
    assert_eq!(
        answer(&mut state, 2, range(4, 2, 9)),
        range_answer(ResponseStatus::Partial, &chain[2..], &[])
    );
    assert_eq!(
        answer(&mut state, 2, range(4, 4, 9)),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(
        answer(&mut state, 2, range(5, 0, 3)),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(store(&state).len(), held);
}

// The node holds two contents for one position: the run carries the one
// the chain names and the other goes beside it.
#[test]
fn a_second_content_is_sent_as_a_conflict() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    let chain = chained(4, 3);
    let other = sign(
        4,
        PlainMessage {
            parent_hash: Some(hash_of(&chain[0])),
            ..plain(4, topic_t(), 1, b"another second message")
        },
    );
    hold(&mut state, &chain);
    hold(&mut state, std::slice::from_ref(&other));

    assert_eq!(
        answer(&mut state, 2, range(4, 0, 2)),
        range_answer(ResponseStatus::Complete, &chain, &[other])
    );
}

// A peer asks for the heads of the topic: the highest message of each
// publisher the node holds one of, in the order of the publishers' keys,
// and from the publisher the request names.
#[test]
fn a_linked_peer_is_sent_the_heads_of_the_topic() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    let mut chains = [chained(4, 3), chained(5, 2)];
    for chain in &chains {
        hold(&mut state, chain);
    }
    chains.sort_by(|left, right| left[0].plain.publisher_id.cmp(&right[0].plain.publisher_id));
    let heads: Vec<SignedMessage> = chains
        .iter()
        .filter_map(|chain| chain.last().cloned())
        .collect();
    let lower = heads[0].plain.publisher_id.clone();
    let higher = heads[1].plain.publisher_id.clone();

    assert_eq!(
        ask(&mut state, 3, catch_up(None)),
        vec![(id(3), heads_answer(ResponseStatus::Complete, &heads, None))]
    );
    assert_eq!(
        answer(&mut state, 3, catch_up(Some(lower))),
        heads_answer(ResponseStatus::Complete, &heads[1..], None)
    );
    assert_eq!(
        answer(&mut state, 3, catch_up(Some(higher))),
        heads_answer(ResponseStatus::Empty, &[], None)
    );
}

// A link in one direction is a link: the peer the node receives from and
// the peer it sends to are both served, on a relay link and on a
// publisher link.
#[test]
fn a_link_of_either_direction_and_kind_is_served() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    let cases = [
        (4, LinkKind::Relay, true),
        (5, LinkKind::Relay, false),
        (6, LinkKind::Publisher, true),
        (7, LinkKind::Publisher, false),
    ];
    for (n, kind, upstream) in cases {
        assert_unanswered(&mut state, n, &range(4, 0, 3), DropCause::NotLinked);
        let key = LinkKey::new(topic_t(), id(n), kind);
        let links = if upstream {
            &mut state.upstream
        } else {
            &mut state.downstream
        };
        links.insert(key, LinkState::Active);
        assert_eq!(
            answer(&mut state, n, range(4, 0, 3)),
            nothing(ResponseStatus::Empty)
        );
        assert_eq!(
            answer(&mut state, n, catch_up(None)),
            heads_answer(ResponseStatus::Empty, &[], None)
        );
    }
}

// ---- requests left unanswered -----------------------------------------------

// A node the peer holds no link with on the request's topic is not
// served: not a registered node without a link, not one whose link is
// still being asked for, not one that holds a link on another topic.
#[test]
fn a_request_from_a_peer_without_a_link_is_left_unanswered() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    hold(&mut state, &chained(4, 2));
    let requests = [range(4, 0, 1), catch_up(None)];

    for request in &requests {
        assert_unanswered(&mut state, 4, request, DropCause::NotLinked);
    }

    state.upstream.insert(
        LinkKey::new(topic_t(), id(5), LinkKind::Relay),
        LinkState::AwaitingAccept,
    );
    for request in &requests {
        assert_unanswered(&mut state, 5, request, DropCause::NotLinked);
    }

    let other = cip_topic(0x78);
    state.subscriptions.insert(other.clone());
    link(&mut state, &other, 6);
    for request in &requests {
        assert_unanswered(&mut state, 6, request, DropCause::NotLinked);
        // On the topic of its link the peer is answered.
        assert_eq!(
            ask(&mut state, 6, on_topic(request.clone(), &other)).len(),
            1
        );
    }
    assert_eq!(left_to(&state, 4), None);
    assert_eq!(left_to(&state, 5), None);
}

#[test]
fn a_request_for_another_epoch_is_left_unanswered() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    hold(&mut state, &chained(4, 2));

    for epoch in [0, EPOCH - 1, EPOCH + 1, u64::MAX] {
        assert_unanswered(
            &mut state,
            2,
            &range_in(epoch, 4, 0, 1),
            DropCause::EpochMismatch,
        );
        assert_unanswered(
            &mut state,
            2,
            &catch_up_in(epoch, None),
            DropCause::EpochMismatch,
        );
    }
    assert_eq!(left_to(&state, 2), None);
    assert_eq!(ask(&mut state, 2, range(4, 0, 1)).len(), 1);
}

// A topic the node does not subscribe to in this epoch is not served,
// whoever asks: not one it never knew, though the peer holds a link
// entry for it, and not one that ended for the node, of which it still
// holds messages.
#[test]
fn a_request_for_a_topic_the_node_does_not_subscribe_to_is_left_unanswered() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    hold(&mut state, &chained(4, 2));
    let requests = [range(4, 0, 1), catch_up(None)];

    let other = cip_topic(0x78);
    link(&mut state, &other, 2);
    for request in &requests {
        assert_unanswered(
            &mut state,
            2,
            &on_topic(request.clone(), &other),
            DropCause::TopicNotSubscribed,
        );
    }

    state.subscriptions.remove(&topic_t());
    assert!(store(&state).len() > 0);
    for request in &requests {
        assert_unanswered(&mut state, 2, request, DropCause::TopicNotSubscribed);
    }
    assert_eq!(left_to(&state, 2), None);
}

// A node that is in no epoch has no epoch a request could name.
#[test]
fn a_node_in_no_epoch_leaves_every_request_unanswered() {
    let mut state = cip_state(0, super::cip_message::strategies_of(0));
    state.subscriptions.insert(topic_t());
    link(&mut state, &topic_t(), 2);
    assert!(state.epoch_context().is_none());

    for epoch in [0, EPOCH] {
        assert_unanswered(
            &mut state,
            2,
            &range_in(epoch, 4, 0, 1),
            DropCause::NotParticipating,
        );
        assert_unanswered(
            &mut state,
            2,
            &catch_up_in(epoch, None),
            DropCause::NotParticipating,
        );
    }
}

// A range no request may name: reversed, or longer than a response may
// answer. Over a session the decoder refuses it before the node sees it.
#[test]
fn a_range_no_request_may_name_is_left_unanswered() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    hold(&mut state, &chained(4, 2));

    for (first, last) in [(1, 0), (0, 64), (7, u64::MAX), (u64::MAX, 0)] {
        assert_unanswered(
            &mut state,
            2,
            &range(4, first, last),
            DropCause::MalformedRequest,
        );
    }
    assert_eq!(left_to(&state, 2), None);
    // The longest range a request may name is answered.
    assert_eq!(ask(&mut state, 2, range(4, 0, 63)).len(), 1);
    assert_eq!(
        ask(&mut state, 2, range(4, u64::MAX - 63, u64::MAX)).len(),
        1
    );
}

// A request that fails more than one check is dropped for the first of
// them, in the order the module states: the epoch, the subscription, the
// link, the range. Each case fails two checks that follow one another,
// and the last fails all four.
#[test]
fn a_request_that_fails_two_checks_is_dropped_for_the_first() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    hold(&mut state, &chained(4, 2));
    let other = cip_topic(0x78);
    let reversed = range(4, 1, 0);
    let elsewhere = EPOCH + 1;
    assert!(!state.subscriptions.contains(&other));

    // Another epoch and a topic the node does not subscribe to, from a
    // peer that holds a link.
    for request in [range_in(elsewhere, 4, 0, 1), catch_up_in(elsewhere, None)] {
        assert_unanswered(
            &mut state,
            2,
            &on_topic(request, &other),
            DropCause::EpochMismatch,
        );
    }
    // A topic the node does not subscribe to, from a peer without a link.
    for request in [range(4, 0, 1), catch_up(None)] {
        assert_unanswered(
            &mut state,
            4,
            &on_topic(request, &other),
            DropCause::TopicNotSubscribed,
        );
    }
    // A range no request may name, from a peer without a link.
    assert_unanswered(&mut state, 4, &reversed, DropCause::NotLinked);
    // And the two that do not follow one another.
    assert_unanswered(
        &mut state,
        4,
        &range_in(elsewhere, 4, 0, 1),
        DropCause::EpochMismatch,
    );
    assert_unanswered(
        &mut state,
        2,
        &on_topic(reversed, &other),
        DropCause::TopicNotSubscribed,
    );
    // Everything at once.
    assert_unanswered(
        &mut state,
        4,
        &on_topic(range_in(elsewhere, 4, 1, 0), &other),
        DropCause::EpochMismatch,
    );
    assert_eq!(left_to(&state, 2), None);
    assert_eq!(left_to(&state, 4), None);
}

// The node sends no request yet, so a response answers nothing: it is
// dropped, and the messages it carries are not accepted.
#[test]
fn a_response_is_dropped_and_its_messages_are_not_accepted() {
    let mut state = serving(RecoveryConfig::default(), &[]);
    let chain = chained(4, 2);
    let responses = [
        range_answer(ResponseStatus::Complete, &chain, &[]),
        heads_answer(ResponseStatus::Complete, &chain[1..], None),
        nothing(ResponseStatus::Busy),
    ];
    for response in &responses {
        assert_unanswered(&mut state, 2, response, DropCause::UnsolicitedResponse);
    }
    assert_eq!(store(&state).len(), 0);
    assert_eq!(left_to(&state, 2), None);
}

// A node in the prototype profile takes no part in the exchange: it
// drops all four messages, sends nothing and changes nothing.
#[test]
fn a_node_in_the_prototype_profile_drops_the_exchange() {
    let t1 = topic("t1");
    let mut state = node_state("self", HashSet::from([t1.clone()]));
    let peer_a = peer("a");
    state.upstream.insert(
        LinkKey::new(t1.clone(), peer_a.clone(), LinkKind::Relay),
        LinkState::Active,
    );
    assert!(state.recovery.is_none());
    let chain = chained(4, 2);
    let messages = [
        range(4, 0, 1),
        catch_up(None),
        range_answer(ResponseStatus::Complete, &chain, &[]),
        heads_answer(ResponseStatus::Complete, &chain[1..], None),
    ];

    for message in messages {
        let message = on_topic(message, &t1);
        let (outcome, effects) = receive_recovery(&mut state, &peer_a, message.clone());
        assert_eq!(outcome, Err(DropCause::RecoveryDisabled));
        assert!(effects.is_empty());
        let effects = apply(
            &mut state,
            Event::MessageReceived {
                from: peer_a.clone(),
                message: Message::Recovery(message),
            },
        );
        assert!(effects.is_empty());
    }
    assert!(state.received.is_empty());
    assert!(state.recovery.is_none());
    assert_eq!(state.upstream.len(), 1);
    assert!(state.downstream.is_empty());
}

// ---- what a request costs ---------------------------------------------------

// Every request the node answers is charged, whatever the answer: its
// cost, and the bytes of the messages it is sent. Both are taken from
// the peer's allowance and from the half of the node's the peer draws
// on: the half of the peers the node admitted, or the half of the peers
// it selected.
#[test]
fn an_answered_request_is_charged_to_the_peer_and_to_its_half() {
    let settings = RecoveryConfig::default();
    let peer_full = settings.serve_peer_capacity_bytes;
    let half_full = settings.serve_global_capacity_bytes / 2;
    let mut state = serving(settings, &[3]);
    let chain = chained(4, 4);
    hold(&mut state, &chain);
    assert_eq!(left_in(&state, PeerClass::Admitted), half_full);
    assert_eq!(left_in(&state, PeerClass::Selected), half_full);

    // An answer without a message costs the request.
    assert_eq!(
        answer(&mut state, 2, range(5, 0, 3)),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(left_to(&state, 2), Some(peer_full - COST));
    assert_eq!(left_in(&state, PeerClass::Admitted), half_full - COST);

    // An answer with messages costs their bytes beside.
    let _ = answer(&mut state, 2, range(4, 0, 3));
    let _ = answer(&mut state, 2, catch_up(None));
    let served = bytes(&chain) + bytes(&chain[3..]);
    assert_eq!(left_to(&state, 2), Some(peer_full - 3 * COST - served));
    assert_eq!(
        left_in(&state, PeerClass::Admitted),
        half_full - 3 * COST - served
    );
    assert_eq!(left_in(&state, PeerClass::Selected), half_full);

    // The peer the node selected draws on the other half.
    let _ = answer(&mut state, 3, range(4, 0, 0));
    assert_eq!(
        left_to(&state, 3),
        Some(peer_full - COST - bytes(&chain[..1]))
    );
    assert_eq!(
        left_in(&state, PeerClass::Selected),
        half_full - COST - bytes(&chain[..1])
    );
    assert_eq!(
        left_in(&state, PeerClass::Admitted),
        half_full - 3 * COST - served
    );
    assert_eq!(left_to(&state, 1), None);
}

// A peer may be served as much as its allowance holds. When that does
// not cover a request the peer is told so, once in a tick; what it sends
// after that in the tick is dropped. The other peers are served.
#[test]
fn a_peer_that_used_up_its_allowance_is_told_once_per_tick() {
    let settings = RecoveryConfig {
        serve_peer_refill_bytes: COST,
        ..allowing(MIN_SERVE_PEER_CAPACITY_BYTES, 1 << 40)
    };
    let mut state = serving(settings, &[]);
    let request = range(4, 0, 3);

    // 262,656 bytes are 513 requests that carry nothing.
    for _ in 0..513 {
        assert_eq!(
            answer(&mut state, 2, request.clone()),
            nothing(ResponseStatus::Empty)
        );
    }
    assert_eq!(left_to(&state, 2), Some(0));

    assert_eq!(
        answer(&mut state, 2, request.clone()),
        nothing(ResponseStatus::Busy)
    );
    assert_unanswered(&mut state, 2, &request, DropCause::ServeBudgetExhausted);
    assert_unanswered(
        &mut state,
        2,
        &catch_up(None),
        DropCause::ServeBudgetExhausted,
    );
    assert_eq!(
        answer(&mut state, 3, request.clone()),
        nothing(ResponseStatus::Empty)
    );

    // A tick brings the peer the cost of one request.
    tick_to(&mut state, START + 1);
    assert_eq!(
        answer(&mut state, 2, catch_up(None)),
        heads_answer(ResponseStatus::Empty, &[], None)
    );
    assert_eq!(
        answer(&mut state, 2, catch_up(None)),
        heads_answer(ResponseStatus::Busy, &[], None)
    );
    assert_unanswered(&mut state, 2, &request, DropCause::ServeBudgetExhausted);
}

// The allowance covers a request and not its answer: the peer is told
// to wait, and the request is charged. It is told once in a tick, as a
// peer whose allowance does not cover a request is: a further request
// the allowance does not cover the answer of was looked up, is charged
// and is left unanswered. One it does cover is answered.
#[test]
fn a_request_whose_answer_the_allowance_does_not_cover_is_told_to_wait_once_per_tick() {
    let mut state = serving(allowing(MIN_SERVE_PEER_CAPACITY_BYTES, 1 << 40), &[]);
    let large = largest(4, 0);
    let small = chained(5, 1);
    let size = bytes(std::slice::from_ref(&large));
    hold(&mut state, std::slice::from_ref(&large));
    hold(&mut state, &small);
    // A page of heads that begins with the large message.
    let after = Some(publisher(5)).filter(|small| *small < publisher(4));
    let heads_from_the_large = || catch_up(after.clone());

    // 262,656 bytes are three such answers and not four.
    for _ in 0..3 {
        assert_eq!(
            answer(&mut state, 2, range(4, 0, 0)),
            range_answer(ResponseStatus::Complete, std::slice::from_ref(&large), &[])
        );
    }
    let mut left = MIN_SERVE_PEER_CAPACITY_BYTES - 3 * (COST + size);
    assert_eq!(left_to(&state, 2), Some(left));
    assert!(left - COST < size);

    assert_eq!(
        answer(&mut state, 2, range(4, 0, 0)),
        nothing(ResponseStatus::Busy)
    );
    left -= COST;
    assert_eq!(left_to(&state, 2), Some(left));

    // Told once: the same again, and a page of heads that begins with
    // the large message, are charged and not answered.
    for request in [range(4, 0, 0), heads_from_the_large()] {
        assert!(ask(&mut state, 2, request.clone()).is_empty());
        left -= COST;
        assert_eq!(left_to(&state, 2), Some(left));
        let (outcome, effects) = receive_recovery(&mut state, &id(2), request);
        assert_eq!(outcome, Err(DropCause::ServeBudgetExhausted));
        assert!(effects.is_empty());
        left -= COST;
        assert_eq!(left_to(&state, 2), Some(left));
    }
    // What the allowance covers is answered in the same tick, and
    // another peer is told for itself.
    assert_eq!(
        answer(&mut state, 2, range(5, 0, 0)),
        range_answer(ResponseStatus::Complete, &small, &[])
    );
    left -= COST + bytes(&small);
    assert_eq!(left_to(&state, 2), Some(left));

    // In the next tick the peer is told again, once, whichever request
    // comes first.
    tick_to(&mut state, START + 1);
    assert_eq!(
        answer(&mut state, 2, heads_from_the_large()),
        heads_answer(ResponseStatus::Busy, &[], None)
    );
    assert!(ask(&mut state, 2, range(4, 0, 0)).is_empty());
    assert_eq!(left_to(&state, 2), Some(left - 2 * COST));
}

// One `Busy` in a tick, whatever it is for: a peer told to wait for an
// answer is not told again in the tick when its allowance no longer
// covers a request.
#[test]
fn a_peer_told_to_wait_for_an_answer_is_not_told_again_for_a_request() {
    let large = largest(4, 0);
    let size = bytes(std::slice::from_ref(&large));
    let mut state = serving(allowing(MIN_SERVE_PEER_CAPACITY_BYTES, 1 << 40), &[]);
    hold(&mut state, std::slice::from_ref(&large));
    for _ in 0..3 {
        let _ = answer(&mut state, 2, range(4, 0, 0));
    }
    // Use the allowance up to one request and less than another.
    let left = MIN_SERVE_PEER_CAPACITY_BYTES - 3 * (COST + size);
    let nothing_held = range(5, 0, 0);
    for _ in 0..(left / COST - 1) {
        assert_eq!(
            answer(&mut state, 2, nothing_held.clone()),
            nothing(ResponseStatus::Empty)
        );
    }
    let left = left % COST + COST;
    assert_eq!(left_to(&state, 2), Some(left));

    // The answer is not covered: told, and charged.
    assert_eq!(
        answer(&mut state, 2, range(4, 0, 0)),
        nothing(ResponseStatus::Busy)
    );
    assert_eq!(left_to(&state, 2), Some(left - COST));
    // Now a request is not covered: not told again, and not charged.
    assert_unanswered(
        &mut state,
        2,
        &range(4, 0, 0),
        DropCause::ServeBudgetExhausted,
    );
    assert_unanswered(
        &mut state,
        2,
        &nothing_held,
        DropCause::ServeBudgetExhausted,
    );

    // In the next tick it is told again.
    tick_to(&mut state, START + 1);
    assert_eq!(
        answer(&mut state, 2, nothing_held),
        nothing(ResponseStatus::Busy)
    );
}

// What the node serves all the peers it admitted is bounded by a half of
// its own allowance, however much each of them may still be served.
#[test]
fn the_nodes_allowance_bounds_what_the_peers_of_a_class_are_served() {
    let mut state = serving(allowing(1 << 30, MIN_SERVE_GLOBAL_CAPACITY_BYTES), &[]);
    let request = range(4, 0, 3);

    // The half is 262,656 bytes: 513 requests, whoever sends them.
    for n in (1..=3).cycle().take(513) {
        assert_eq!(
            answer(&mut state, n, request.clone()),
            nothing(ResponseStatus::Empty)
        );
    }
    assert_eq!(left_in(&state, PeerClass::Admitted), 0);
    for n in 1..=3 {
        assert_eq!(left_to(&state, n), Some((1 << 30) - 171 * COST));
        assert_eq!(
            answer(&mut state, n, request.clone()),
            nothing(ResponseStatus::Busy)
        );
        assert_unanswered(&mut state, n, &request, DropCause::ServeBudgetExhausted);
    }
}

// The peers a node admits are whoever asked first. The node keeps half
// of what it serves for the peers it selected itself: here the peers 2
// and 3, which the node admitted, use up the half of their class, and
// peer 1, which the node dialled, is served as if they had asked for
// nothing. Which peer is of which class is what the link handshake left.
#[test]
fn admitted_peers_that_use_up_their_half_leave_a_selected_peer_served() {
    let settings = allowing(1 << 30, MIN_SERVE_GLOBAL_CAPACITY_BYTES);
    let half_full = MIN_SERVE_GLOBAL_CAPACITY_BYTES / 2;
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(0)),
        cip_link::picking([1], None),
        settings,
    );
    cip_link::enters(&mut state, 0, 4);
    apply(&mut state, cip_link::accepted(1));
    apply(&mut state, cip_link::request(2));
    apply(&mut state, cip_link::request(3));
    assert_eq!(cip_link::selected(&state), cip_link::ids([1]));
    assert_eq!(cip_link::admitted(&state), cip_link::ids([2, 3]));
    let chain = chained(4, 3);
    hold(&mut state, &chain);

    // The half of the admitted peers is 262,656 bytes: 513 requests that
    // carry nothing, whichever of the two sends them.
    let request = range_in(0, 4, 0, 2);
    let nothing_held = range_in(0, 3, 0, 2);
    for n in [2, 3].into_iter().cycle().take(513) {
        assert_eq!(
            answer(&mut state, n, nothing_held.clone()),
            nothing(ResponseStatus::Empty)
        );
    }
    assert_eq!(left_in(&state, PeerClass::Admitted), 0);
    for n in [2, 3] {
        assert_eq!(
            answer(&mut state, n, request.clone()),
            nothing(ResponseStatus::Busy)
        );
        assert_unanswered(&mut state, n, &request, DropCause::ServeBudgetExhausted);
    }

    // Nothing of it was taken from the half of the peer the node chose.
    assert_eq!(left_in(&state, PeerClass::Selected), half_full);
    assert_eq!(
        answer(&mut state, 1, request.clone()),
        range_answer(ResponseStatus::Complete, &chain, &[])
    );
    assert_eq!(
        answer(&mut state, 1, catch_up_in(0, None)),
        heads_answer(ResponseStatus::Complete, &chain[2..], None)
    );
    assert_eq!(
        left_in(&state, PeerClass::Selected),
        half_full - 2 * COST - bytes(&chain) - bytes(&chain[2..])
    );
}

// The other way round: the peer the node selected uses up its half, and
// the peers the node admitted are served.
#[test]
fn a_selected_peer_that_uses_up_its_half_leaves_admitted_peers_served() {
    let mut state = serving(allowing(1 << 30, MIN_SERVE_GLOBAL_CAPACITY_BYTES), &[1]);
    let request = range(4, 0, 3);
    for _ in 0..513 {
        let _ = answer(&mut state, 1, request.clone());
    }
    assert_eq!(left_in(&state, PeerClass::Selected), 0);
    assert_eq!(
        answer(&mut state, 1, request.clone()),
        nothing(ResponseStatus::Busy)
    );
    assert_eq!(
        answer(&mut state, 2, request.clone()),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(
        left_in(&state, PeerClass::Admitted),
        MIN_SERVE_GLOBAL_CAPACITY_BYTES / 2 - COST
    );
}

// Which half a peer draws on is decided for the topic it asks about. The
// node subscribes to two topics and holds links with peer 2 on both; it
// selected the peer itself on the first and admitted it on the second.
// What the peer asks about the second is charged to the half of the
// admitted peers, and once that half is used up the peer is still served
// on the first. The other way round for peer 3.
#[test]
fn a_peers_class_is_that_of_the_topic_it_asks_about() {
    let half_full = MIN_SERVE_GLOBAL_CAPACITY_BYTES / 2;
    let mut state = serving(allowing(1 << 30, MIN_SERVE_GLOBAL_CAPACITY_BYTES), &[2]);
    let second = cip_topic(0x78);
    state.subscriptions.insert(second.clone());
    link(&mut state, &second, 2);
    link(&mut state, &second, 3);
    state.selected.insert((second.clone(), id(3)));
    let chain = chained(4, 2);
    hold(&mut state, &chain);
    let on_first = range(4, 0, 1);
    let on_second = on_topic(on_first.clone(), &second);
    let levels = |state: &NodeState| {
        (
            left_in(state, PeerClass::Selected),
            left_in(state, PeerClass::Admitted),
        )
    };
    assert_eq!(levels(&state), (half_full, half_full));

    // Peer 2, selected on the first topic and admitted on the second.
    assert_eq!(
        answer(&mut state, 2, on_second.clone()),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(levels(&state), (half_full, half_full - COST));
    assert_eq!(
        answer(&mut state, 2, on_first.clone()),
        range_answer(ResponseStatus::Complete, &chain, &[])
    );
    let selected_left = half_full - COST - bytes(&chain);
    assert_eq!(levels(&state), (selected_left, half_full - COST));

    // Peer 3, admitted on the first topic and selected on the second.
    assert_eq!(
        answer(&mut state, 3, on_second.clone()),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(levels(&state), (selected_left - COST, half_full - COST));
    assert_eq!(
        answer(&mut state, 3, catch_up(None)),
        heads_answer(ResponseStatus::Complete, &chain[1..], None)
    );
    let admitted_left = half_full - 2 * COST - bytes(&chain[1..]);
    assert_eq!(levels(&state), (selected_left - COST, admitted_left));

    // Peer 2 uses up the half of the admitted peers through the second
    // topic, and is served on the first as before.
    while left_in(&state, PeerClass::Admitted) >= COST {
        assert_eq!(
            answer(&mut state, 2, on_second.clone()),
            nothing(ResponseStatus::Empty)
        );
    }
    assert_eq!(
        answer(&mut state, 2, on_second),
        nothing(ResponseStatus::Busy)
    );
    assert_eq!(
        answer(&mut state, 2, on_first),
        range_answer(ResponseStatus::Complete, &chain, &[])
    );
    assert_eq!(
        left_in(&state, PeerClass::Selected),
        selected_left - 2 * COST - bytes(&chain)
    );
}

// An install begins the allowances anew: the links of the epoch before
// are gone, and a peer that had used its allowance up is served in the
// new epoch.
#[test]
fn an_install_begins_the_allowances_anew() {
    let mut state = serving(
        allowing(
            MIN_SERVE_PEER_CAPACITY_BYTES,
            MIN_SERVE_GLOBAL_CAPACITY_BYTES,
        ),
        &[],
    );
    let request = range(4, 0, 3);
    for _ in 0..513 {
        let _ = answer(&mut state, 2, request.clone());
    }
    assert_eq!(
        answer(&mut state, 2, request.clone()),
        nothing(ResponseStatus::Busy)
    );
    assert_eq!(left_in(&state, PeerClass::Admitted), 0);

    install(&mut state, EPOCH + 1);
    select(&mut state, &[]);
    assert_eq!(left_to(&state, 2), None);
    assert_eq!(
        left_in(&state, PeerClass::Admitted),
        MIN_SERVE_GLOBAL_CAPACITY_BYTES / 2
    );
    assert_eq!(
        answer(&mut state, 2, range_in(EPOCH + 1, 4, 0, 3)),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(
        left_to(&state, 2),
        Some(MIN_SERVE_PEER_CAPACITY_BYTES - COST)
    );
    // A request for the epoch before is one for another epoch now.
    assert_unanswered(&mut state, 2, &request, DropCause::EpochMismatch);
}

// ---- a publisher that does not stand ----------------------------------------

// The chain tip revokes a publisher. The node keeps the bodies of its
// stream and serves none of them: a range request for the stream is
// answered as if nothing were held, and the heads of the topic leave the
// publisher out. The request is charged like any other. The streams of
// the other publishers are served as before.
#[test]
fn a_revoked_publishers_stream_is_answered_empty() {
    let settings = RecoveryConfig::default();
    let peer_full = settings.serve_peer_capacity_bytes;
    let mut state = serving(settings, &[]);
    let revoked = chained(4, 3);
    let standing = chained(5, 2);
    hold(&mut state, &revoked);
    hold(&mut state, &standing);
    assert_eq!(
        answer(&mut state, 2, range(4, 0, 2)),
        range_answer(ResponseStatus::Complete, &revoked, &[])
    );
    let held = store(&state).len();

    apply(&mut state, restricting(EPOCH, &[5]));
    assert_eq!(store(&state).len(), held, "the bodies stay");

    let before = left_to(&state, 3);
    assert_eq!(before, None);
    assert_eq!(
        answer(&mut state, 3, range(4, 0, 2)),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(left_to(&state, 3), Some(peer_full - COST));
    assert_eq!(
        answer(&mut state, 3, catch_up(None)),
        heads_answer(ResponseStatus::Complete, &standing[1..], None)
    );
    assert_eq!(
        answer(&mut state, 3, range(5, 0, 1)),
        range_answer(ResponseStatus::Complete, &standing, &[])
    );

    // With the next epoch the publisher stands again and is served.
    install(&mut state, EPOCH + 1);
    assert_eq!(
        answer(&mut state, 3, range_in(EPOCH + 1, 4, 0, 2)),
        range_answer(ResponseStatus::Complete, &revoked, &[])
    );
}

// The snapshot of the next epoch does not permit a publisher. The node
// still holds the bodies it accepted of the stream in the epoch before,
// and serves none of them: a range request for the stream is answered as
// if nothing were held, and the heads of the topic leave the publisher
// out. The request is charged like any other, and the streams of the
// other publishers are served.
#[test]
fn a_stream_of_a_publisher_the_snapshot_does_not_permit_is_answered_empty() {
    let settings = RecoveryConfig::default();
    let peer_full = settings.serve_peer_capacity_bytes;
    let half_full = settings.serve_global_capacity_bytes / 2;
    let mut state = serving(settings, &[]);
    let left_out = chained(4, 3);
    let standing = chained(5, 2);
    hold(&mut state, &left_out);
    hold(&mut state, &standing);
    let held = store(&state).len();

    install_as(&mut state, EPOCH + 1, snapshot_leaving_out(4), &[1, 2, 3]);
    select(&mut state, &[]);
    assert_eq!(store(&state).len(), held, "the bodies stay");
    for message in &left_out {
        assert!(store(&state).contains(&hash_of(message)));
    }
    let range_of = |n: u16, last: u64| range_in(EPOCH + 1, n, 0, last);
    let heads_above = |after| catch_up_in(EPOCH + 1, after);

    assert_eq!(
        answer(&mut state, 3, range_of(4, 2)),
        nothing(ResponseStatus::Empty)
    );
    assert_eq!(left_to(&state, 3), Some(peer_full - COST));
    assert_eq!(left_in(&state, PeerClass::Admitted), half_full - COST);
    assert_eq!(
        answer(&mut state, 3, heads_above(None)),
        heads_answer(ResponseStatus::Complete, &standing[1..], None)
    );
    assert_eq!(
        answer(&mut state, 3, range_of(5, 1)),
        range_answer(ResponseStatus::Complete, &standing, &[])
    );
    assert_eq!(
        left_to(&state, 3),
        Some(peer_full - 3 * COST - bytes(&standing) - bytes(&standing[1..]))
    );

    // A snapshot that permits the publisher again: it is served.
    install(&mut state, EPOCH + 2);
    assert_eq!(
        answer(&mut state, 3, range_in(EPOCH + 2, 4, 0, 2)),
        range_answer(ResponseStatus::Complete, &left_out, &[])
    );
}

// ---- the streams a request has the node look at -----------------------------

/// How many publishers the test of the bound has beside the numbered
/// nodes: more than one request looks at.
const CROWD: u16 = 300;

/// The identities of [`CROWD`] nodes beside the numbered ones, and one
/// signed message of each on the topic, in the order of the publishers'
/// keys.
fn crowd() -> Vec<(PeerId, SignedMessage)> {
    let mut crowd: Vec<(PeerId, SignedMessage)> = (0..CROWD)
        .map(|n| {
            let key = cip_signer(1000 + n);
            let id = PeerId::new(key.public_key());
            let unsigned = PlainMessage {
                publisher_id: id.as_public_key().clone().into(),
                ..plain(NODE, topic_t(), 0, b"head")
            };
            let signed = profile()
                .sign_message(&key, unsigned)
                .expect("the publisher holds the key and the message has a CIP form");
            (id, signed)
        })
        .collect();
    crowd.sort_by(|(_, left), (_, right)| left.plain.publisher_id.cmp(&right.plain.publisher_id));
    crowd
}

// A catch-up request has the node look at 256 streams of the topic at
// most, whatever it holds. The node accepted a message of each of 300
// publishers, as a node's store is filled, and the snapshot of the next
// epoch permits one of them, the one with the highest key. A linked peer
// that asks for the heads is sent a page without a message: it is
// partial and names the 256th publisher the node looked at, which is one
// the node does not serve. Such a page costs the peer a request and
// nothing else. Asked from there, the node looks at the 44 streams that
// are left and sends the one head it serves. Asked for the stream of the
// publisher the first page named, it answers as if it held nothing.
#[test]
fn a_catch_up_request_has_the_node_look_at_256_streams_whatever_it_holds() {
    let settings = RecoveryConfig::default();
    let peer_full = settings.serve_peer_capacity_bytes;
    let mut state = serving(settings, &[]);
    let crowd = crowd();
    let registered = |members: &[(PeerId, SignedMessage)]| {
        snapshot_with(members.iter().map(|(id, _)| id.clone()))
    };
    install_as(&mut state, EPOCH + 1, registered(&crowd), &[1, 2, 3]);
    for (_, message) in &crowd {
        hold(&mut state, std::slice::from_ref(message));
    }
    let stored = store(&state).len();
    assert_eq!(stored, usize::from(CROWD));

    let (served, passed_over) = crowd.split_last().expect("a crowd");
    install_as(
        &mut state,
        EPOCH + 2,
        registered(std::slice::from_ref(served)),
        &[1, 2, 3],
    );
    select(&mut state, &[]);
    assert_eq!(store(&state).len(), stored, "the bodies stay");
    let last_looked_at = passed_over[255].1.plain.publisher_id.clone();
    let heads_above = |after| catch_up_in(EPOCH + 2, after);

    assert_eq!(
        answer(&mut state, 3, heads_above(None)),
        heads_answer(ResponseStatus::Partial, &[], Some(last_looked_at.clone()))
    );
    assert_eq!(left_to(&state, 3), Some(peer_full - COST));

    let head = std::slice::from_ref(&served.1);
    assert_eq!(
        answer(&mut state, 3, heads_above(Some(last_looked_at.clone()))),
        heads_answer(ResponseStatus::Complete, head, None)
    );
    assert_eq!(left_to(&state, 3), Some(peer_full - 2 * COST - bytes(head)));

    // What a page names is where the next begins and not a publisher the
    // node serves.
    let stream_of = |publisher| {
        RecoveryMessage::RangeRequest(RangeRequest {
            request_id: ID,
            epoch: EpochIndex::new(EPOCH + 2),
            topic: topic_t(),
            publisher,
            first: 0,
            last: 0,
        })
    };
    assert_eq!(
        answer(&mut state, 3, stream_of(last_looked_at)),
        nothing(ResponseStatus::Empty)
    );
    let served = served.1.plain.publisher_id.clone();
    assert_eq!(
        answer(&mut state, 3, stream_of(served)),
        range_answer(ResponseStatus::Complete, head, &[])
    );
}
