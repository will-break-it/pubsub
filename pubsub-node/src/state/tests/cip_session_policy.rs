//! What the node's state tells its network about a peer: whether it holds
//! a link with it ([`NodeState::linked_peers`]) and whether a session with
//! it has any use ([`NodeState::session_admissible`]).
//!
//! The network asks the second before it answers a peer that opens a
//! connection, and the first before it closes a session to make room for
//! another. Neither changes the state, and both answer from the state as
//! the last transition left it. A session has a use when the node is in an
//! epoch and one of three things holds: the node holds a link with the
//! peer, a dial that is pending among them; the peer is a member of a
//! topic the node subscribes to and the pair passes that topic's gate in
//! the node's epoch; or the peer and the node are both active members of
//! a live topic in an epoch that is prepared and not yet installed.
//!
//! The fixtures are those of the link handshake ([`super::cip_link`]): the
//! node under test is node 0 and its peers are numbered from 1.

use proptest::prelude::*;

use super::super::*;
use super::cip_link::{
    accepted, gate_holds, holds_nothing_for, id, ids, is_linked, link_key, on_topic,
    on_topic_remembering, picking, picking_gated, rejected, request, strategies, terminated,
    topic_t,
};
use super::*;

/// The node under test.
const NODE: u16 = 0;

/// The slot after the last of the fixtures' epoch 0.
const END: u64 = 100;

/// The bucket count of the gated fixtures: about a third of the pairs
/// pass.
const BUCKETS: usize = 3;

/// The network's word that the session with node `n` ended.
fn session_lost(n: u16) -> Event {
    Event::PeerDisconnected { peer: id(n) }
}

/// A second topic, beside the fixtures' own.
fn topic_u() -> TopicId {
    cip_topic(0x78)
}

/// The peers numbered `1..=peers` whose pair with the node passes the
/// gate of the fixtures' epoch 0 at [`BUCKETS`], and those whose pair
/// fails it.
fn by_gate(peers: u16) -> (Vec<u16>, Vec<u16>) {
    let buckets = u64::try_from(BUCKETS).expect("a small count");
    let (passing, failing): (Vec<u16>, Vec<u16>) =
        (1..=peers).partition(|n| gate_holds(0, *n, buckets));
    assert!(passing.len() >= 2 && failing.len() >= 2, "both kinds occur");
    (passing, failing)
}

// Before its first install the node is in no epoch: no session has a use,
// with a registered peer or with any other, and the node holds no link.
#[test]
fn a_node_in_no_epoch_admits_no_session() {
    let state = cip_state(NODE, strategies(None, None, None));
    assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
    for n in 0..4 {
        assert!(!state.session_admissible(&id(n)), "node {n}");
    }
    assert!(state.linked_peers().is_empty());

    // An epoch that is prepared and has not begun changes nothing: the
    // node is in none, whoever is a member of the one to come.
    let mut state = state;
    let next = next_snapshot(cip_active([topic_t()]), cip_open_topic());
    assert!(apply(&mut state, prepared(cip_inputs(1, next))).is_empty());
    assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
    assert!(!state.session_admissible(&id(5)));
}

// The first row of the table: a dial that is pending. The node picked a
// peer whose pair fails the gate, so nothing but the dial speaks for the
// session. It is admissible while the dial is pending and while the link
// it became is held, and not once the link is gone; a member the node did
// not dial and whose pair fails the gate is not admissible at any time.
#[test]
fn a_peer_the_node_dials_is_admissible_whatever_the_gate_says() {
    let (_, failing) = by_gate(24);
    let (dialled, other) = (failing[0], failing[1]);
    let (mut state, _) = on_topic(picking_gated([dialled], BUCKETS), 24);
    assert_eq!(
        state.upstream.get(&link_key(dialled)),
        Some(&LinkState::AwaitingAccept),
        "the dial is pending"
    );
    assert!(state.session_admissible(&id(dialled)), "a pending dial");
    assert!(!state.session_admissible(&id(other)), "no dial, no gate");

    assert!(apply(&mut state, accepted(dialled)).is_empty());
    assert!(is_linked(&state, dialled));
    assert!(state.session_admissible(&id(dialled)), "an active link");

    assert!(apply(&mut state, session_lost(dialled)).is_empty());
    assert!(holds_nothing_for(&state, dialled));
    assert!(
        !state.session_admissible(&id(dialled)),
        "no link any more, and the pair fails the gate"
    );
}

// The second row: a member of a subscribed topic whose pair passes the
// gate, with no link and no dial. The answer is the gate's, for every
// member; and no gate speaks for a key that is no member, nor for the
// node itself.
#[test]
fn a_candidate_is_admissible_exactly_when_its_pair_passes_the_gate() {
    let peers = 24;
    let (passing, failing) = by_gate(peers);
    // The node dials nobody: no link speaks for anyone.
    let (state, effects) = on_topic(strategies(Some(0), Some(BUCKETS), None), peers);
    assert!(effects.is_empty() && state.linked_peers().is_empty());
    for n in &passing {
        assert!(state.session_admissible(&id(*n)), "node {n} passes");
    }
    for n in &failing {
        assert!(!state.session_admissible(&id(*n)), "node {n} fails");
    }
    assert!(
        !state.session_admissible(&id(peers + 1)),
        "registered nowhere the node is"
    );
    assert!(!state.session_admissible(&id(NODE)), "the node itself");
}

// A node with no room for one more link still has a use for a session
// with a member whose pair passes the gate: that it has no room is an
// answer of the link handshake, and the peer has to be able to hear it.
// A pair that fails the gate is not admissible, room or none.
#[test]
fn a_node_with_no_room_for_a_link_still_admits_the_session() {
    let peers = 24;
    let (passing, failing) = by_gate(peers);
    // The node dials nobody, and its admission budget is nothing.
    let (state, effects) = on_topic(strategies(Some(0), Some(BUCKETS), Some(0)), peers);
    assert!(effects.is_empty() && state.linked_peers().is_empty());
    for n in &passing {
        assert!(state.session_admissible(&id(*n)), "node {n} passes");
    }
    for n in &failing {
        assert!(!state.session_admissible(&id(*n)), "node {n} fails");
    }
}

// A topic that is not gated admits every member, as the small-topic rule
// has it, and nobody else.
#[test]
fn on_a_topic_without_a_gate_every_member_is_admissible() {
    let (state, _) = on_topic(strategies(Some(0), None, None), 5);
    for n in 1..=5 {
        assert!(state.session_admissible(&id(n)), "node {n}");
    }
    assert!(!state.session_admissible(&id(6)), "not a member");
}

// After a session loss the node holds no dial with the peer until its
// next dial pass. A peer the node selected reconnects in between: the
// gate, which the node's own selection passed, is what admits it.
#[test]
fn a_selected_peer_whose_session_was_lost_is_admissible_by_the_gate() {
    let (passing, _) = by_gate(24);
    let peer = passing[0];
    let (mut state, _) = on_topic(strategies(None, Some(BUCKETS), None), 24);
    assert_eq!(
        state.upstream.get(&link_key(peer)),
        Some(&LinkState::AwaitingAccept),
        "the node dialled the peers that pass"
    );
    assert!(apply(&mut state, session_lost(peer)).is_empty());
    assert!(
        holds_nothing_for(&state, peer),
        "no dial until the next pass"
    );
    assert!(state.session_admissible(&id(peer)));
}

/// The snapshot of a prepared epoch: the node and node 5 active on the
/// fixtures' topic, node 6 withdrawing with the topic listed, node 7
/// active on a second topic the node is not on. `own` is the node's own
/// entry and `topic` the record of the fixtures' topic.
fn next_snapshot(own: NodeRecord, topic: TopicRecord) -> RegistrySnapshot {
    cip_snapshot(
        [
            (id(NODE), own),
            (id(5), cip_active([topic_t()])),
            (id(6), cip_withdrawing([topic_t()])),
            (id(7), cip_active([topic_u()])),
        ],
        [(topic_t(), topic), (topic_u(), cip_open_topic())],
    )
}

/// The node in epoch 0 on the fixtures' topic with the peers 1 and 2,
/// dialling nobody, with `next` prepared as epoch 1 and not installed.
fn with_prepared(next: RegistrySnapshot) -> NodeState {
    let (mut state, _) = on_topic(strategies(Some(0), None, None), 2);
    assert!(apply(&mut state, prepared(cip_inputs(1, next))).is_empty());
    assert_eq!(
        state.epoch_status().index,
        Some(EpochIndex::ZERO),
        "the prepared epoch is not installed"
    );
    state
}

// The third row: the peer and the node are both active members of a live
// topic in an epoch that is prepared and not yet installed. The peer may
// already be in that epoch and ask for its links there. A withdrawing
// entry is a member of nothing, a topic the node is not on is not shared,
// and a key the prepared snapshot does not hold has nothing prepared.
#[test]
fn a_member_of_a_prepared_epoch_is_admissible_before_its_install() {
    let state = with_prepared(next_snapshot(cip_active([topic_t()]), cip_open_topic()));
    assert!(
        state.session_admissible(&id(5)),
        "active on the shared topic"
    );
    assert!(!state.session_admissible(&id(6)), "withdrawing");
    assert!(!state.session_admissible(&id(7)), "on another topic");
    assert!(!state.session_admissible(&id(8)), "not in either snapshot");
    // The members of the epoch the node is in stay admissible.
    assert!(state.session_admissible(&id(1)));
    assert!(state.session_admissible(&id(2)));
    // The node is itself an active member of the shared topic in the
    // prepared epoch, and has no use for a session with itself.
    assert!(!state.session_admissible(&id(NODE)), "the node itself");
}

// The node's own entry counts as the peer's does: withdrawing in the
// prepared epoch, the node is a member of nothing there.
#[test]
fn a_prepared_epoch_in_which_the_node_is_withdrawing_admits_nobody() {
    let state = with_prepared(next_snapshot(
        cip_withdrawing([topic_t()]),
        cip_open_topic(),
    ));
    assert!(!state.session_admissible(&id(5)));
    assert!(state.session_admissible(&id(1)), "the epoch the node is in");
}

// A topic that has ended by the prepared epoch has no members in it.
#[test]
fn a_topic_that_is_not_live_in_the_prepared_epoch_is_not_shared() {
    let ended = TopicRecord {
        ends_at: Some(EpochIndex::new(1)),
        ..cip_open_topic()
    };
    let state = with_prepared(next_snapshot(cip_active([topic_t()]), ended));
    assert!(!state.session_admissible(&id(5)));
}

// Once the prepared epoch is installed its snapshot is the node's, and
// the second row decides: a member of the epoch before that the new
// snapshot does not hold is not admissible any more.
#[test]
fn after_the_install_the_new_snapshot_decides() {
    let mut state = with_prepared(next_snapshot(cip_active([topic_t()]), cip_open_topic()));
    apply(&mut state, tick(END));
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(1)));
    assert!(state.session_admissible(&id(5)), "a member now");
    assert!(!state.session_admissible(&id(6)), "withdrawing");
    assert!(!state.session_admissible(&id(1)), "a member no longer");
}

// The phase comes first. While the node keeps the topology of an epoch
// that ended it answers as before; once it takes no part, no session has
// a use, with a linked peer or with a candidate.
#[test]
fn the_answer_follows_the_phase() {
    let (mut state, _) = on_topic(picking([1], None), 2);
    assert!(apply(&mut state, accepted(1)).is_empty());
    let admissible = |state: &NodeState| [1, 2].map(|n| state.session_admissible(&id(n)));
    assert_eq!(state.epoch_status().phase, EpochPhase::Running);
    assert_eq!(admissible(&state), [true, true]);

    apply(&mut state, tick(END));
    assert_eq!(
        state.epoch_status().phase,
        EpochPhase::Overrun { since: Slot(END) }
    );
    assert_eq!(admissible(&state), [true, true]);

    apply(&mut state, tick(2 * END));
    assert!(
        matches!(state.epoch_status().phase, EpochPhase::Stopped { .. }),
        "the node stopped holding the ended epoch"
    );
    assert_eq!(admissible(&state), [false, false]);
}

// The linked peers are the peers of every entry of both maps: a dial that
// is pending, a link the node dialled, a link a peer asked for. A peer is
// in the set once however many topics it is linked on, and leaves it with
// its last entry.
#[test]
fn the_linked_peers_are_those_of_every_link_in_either_direction_and_any_state() {
    let both = || cip_active([topic_t(), topic_u()]);
    let registries = cip_snapshot(
        (0..=4).map(|n| (id(n), both())),
        [(topic_t(), cip_open_topic()), (topic_u(), cip_open_topic())],
    );
    let mut state = cip_state(NODE, picking([1, 4], None));
    cip_install(&mut state, 0, registries);
    // Pending dials to 1 and 4 on both topics.
    assert_eq!(state.linked_peers(), ids([1, 4]));

    assert!(apply(&mut state, accepted(1)).is_empty());
    apply(&mut state, request(2));
    assert_eq!(state.linked_peers(), ids([1, 2, 4]));
    assert!(!state.linked_peers().contains(&id(3)), "no link with 3");

    // Peer 4 refuses on one topic and is still dialled on the other.
    apply(&mut state, rejected(4));
    assert_eq!(state.linked_peers(), ids([1, 2, 4]));
    apply(&mut state, terminated(2));
    assert_eq!(state.linked_peers(), ids([1, 4]));
    apply(&mut state, session_lost(4));
    assert_eq!(state.linked_peers(), ids([1]));
}

// A state of the prototype profile is always in its epoch and answers
// from its links in the same way.
#[test]
fn a_prototype_state_answers_from_its_links() {
    let mut state = node_state("a", HashSet::from([topic("t")]));
    assert!(state.linked_peers().is_empty());
    assert!(!state.session_admissible(&peer("b")));
    with_active_upstream(&mut state, "b", "t");
    with_downstream(&mut state, "c", "t");
    assert_eq!(state.linked_peers(), BTreeSet::from([peer("b"), peer("c")]));
    assert!(state.session_admissible(&peer("b")));
    assert!(state.session_admissible(&peer("c")));
    assert!(!state.session_admissible(&peer("d")));
}

/// One event a peer or the network can cause.
#[derive(Clone, Copy, Debug)]
enum Step {
    Request(u16),
    Accepted(u16),
    Terminated(u16),
    Rejected(u16),
    Lost(u16),
}

fn step() -> impl Strategy<Value = Step> {
    (0u8..5, 1u16..=6).prop_map(|(kind, n)| match kind {
        0 => Step::Request(n),
        1 => Step::Accepted(n),
        2 => Step::Terminated(n),
        3 => Step::Rejected(n),
        _ => Step::Lost(n),
    })
}

proptest! {
    // Whatever the peers and the network do within an epoch: a session
    // with every peer the node says it holds a link with is admissible.
    // The network closes no session of a linked peer to make room, and
    // refuses none: both rest on this. Which peers those are is held by
    // `the_linked_peers_are_those_of_every_link_in_either_direction_and_any_state`.
    #[test]
    fn every_linked_peer_is_admissible(
        picks in proptest::collection::btree_set(1u16..=6, 0..=6),
        gated in any::<bool>(),
        steps in proptest::collection::vec(step(), 0..40),
    ) {
        let strategies = if gated {
            picking_gated(picks, BUCKETS)
        } else {
            picking(picks, Some(2))
        };
        // The state that remembers its verdicts: the same few messages
        // are put to it in every case.
        let (mut state, _) = on_topic_remembering(strategies, 6);
        for step in steps {
            let event = match step {
                Step::Request(n) => request(n),
                Step::Accepted(n) => accepted(n),
                Step::Terminated(n) => terminated(n),
                Step::Rejected(n) => rejected(n),
                Step::Lost(n) => session_lost(n),
            };
            apply(&mut state, event);
            for peer in &state.linked_peers() {
                prop_assert!(state.session_admissible(peer), "{:?} after {:?}", peer, step);
            }
        }
    }
}
