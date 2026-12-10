//! The end of a peer's session, in the CIP profile, through `apply`.
//!
//! A network that holds sessions tells the node when a session it held
//! with a peer ended, whether or not another session took its place
//! (`Event::PeerDisconnected`); what two nodes come to hold when both are
//! told is in [`super::cip_session_pairs`]. Whether a
//! session ends is the peer's to decide, and anyone on the path between
//! the two can end it as well, so the event is one a stranger can cause,
//! as often as it likes. What it may make the node drop is the links with
//! that peer and nothing else: the admission the node granted the peer,
//! the refusal it had from it and its own selection of it are the epoch's,
//! and stay.
//!
//! The fixtures are those of the link handshake ([`super::cip_link`]): the
//! node under test is node 0, its peers are numbered from 1, and a message
//! is delivered with the sender the network authenticated beside it.

use proptest::prelude::*;

use super::super::*;
use super::cip_link::{
    accepted, admitted, admitted_count, beside_catch_up, dialled, enters, holds_nothing_for, id,
    ids, is_linked, is_reply, link_key, link_message, on_topic, on_topic_remembering, picking,
    rejected, request, selected, snapshot, strategies, topic_t, Act, Binding,
};
use super::*;

/// The node under test.
const NODE: u16 = 0;

/// The network's word that the session with node `n` ended.
fn session_lost(n: u16) -> Event {
    Event::PeerDisconnected { peer: id(n) }
}

/// A second topic, beside the fixtures' own.
fn topic_u() -> TopicId {
    cip_topic(0x78)
}

fn key_on(topic: &TopicId, n: u16) -> LinkKey {
    LinkKey::new(topic.clone(), id(n), LinkKind::Relay)
}

/// A valid message of node `emitter` carrying `action`, in the fixtures'
/// first epoch, delivered by the emitter.
fn says(emitter: u16, action: ConnectionAction) -> Event {
    Event::MessageReceived {
        from: id(emitter),
        message: Message::Link(link_message(emitter, action, &Binding::valid())),
    }
}

/// The node in epoch zero on two open topics, both with the peers
/// `1..=peers`, and the effects of the install.
fn on_two_topics(strategies: NodeStrategies, peers: u16) -> (NodeState, Vec<Effect>) {
    let both = || cip_active([topic_t(), topic_u()]);
    let registries = cip_snapshot(
        (0..=peers).map(|n| (id(n), both())),
        [(topic_t(), cip_open_topic()), (topic_u(), cip_open_topic())],
    );
    let mut state = cip_state(NODE, strategies);
    let effects = cip_install(&mut state, 0, registries);
    (state, effects)
}

/// The links of both maps that are with node `n`.
fn links_with(state: &NodeState, n: u16) -> usize {
    state
        .upstream
        .keys()
        .chain(state.downstream.keys())
        .filter(|key| key.peer == id(n))
        .count()
}

// The node holds, on each of two topics: a link it dialled and the peer
// accepted (1), a link a peer asked for and was admitted to (2), a dial
// still pending (4). The end of a peer's session removes every entry with
// that peer, in both maps and on both topics, and no entry with another
// peer.
#[test]
fn a_session_loss_removes_the_peers_links_in_both_directions_on_every_topic() {
    let (mut state, _) = on_two_topics(picking([1, 4], None), 4);
    let topics = [topic_t(), topic_u()];
    for topic in &topics {
        let topic = topic.clone();
        apply(
            &mut state,
            says(
                1,
                ConnectionAction::Accepted {
                    topic: topic.clone(),
                },
            ),
        );
        apply(&mut state, says(2, ConnectionAction::Request { topic }));
    }
    let mut upstream = BTreeMap::new();
    let mut downstream = BTreeMap::new();
    for topic in &topics {
        for n in [1, 2] {
            upstream.insert(key_on(topic, n), LinkState::Active);
            downstream.insert(key_on(topic, n), LinkState::Active);
        }
        upstream.insert(key_on(topic, 4), LinkState::AwaitingAccept);
    }
    assert_eq!(state.upstream, upstream, "the links before");
    assert_eq!(state.downstream, downstream, "the links before");

    // The peer the node dialled: four entries, two topics by two maps.
    assert_eq!(links_with(&state, 1), 4);
    assert!(apply(&mut state, session_lost(1)).is_empty());
    upstream.retain(|key, _| key.peer != id(1));
    downstream.retain(|key, _| key.peer != id(1));
    assert_eq!(state.upstream, upstream, "after peer 1");
    assert_eq!(state.downstream, downstream, "after peer 1");
    assert_eq!(links_with(&state, 1), 0);

    // The peer that asked.
    assert!(apply(&mut state, session_lost(2)).is_empty());
    upstream.retain(|key, _| key.peer != id(2));
    downstream.retain(|key, _| key.peer != id(2));
    assert_eq!(state.upstream, upstream, "after peer 2");
    assert_eq!(state.downstream, downstream, "after peer 2");

    // The peer that has not answered: its pending dials go too.
    assert!(apply(&mut state, session_lost(4)).is_empty());
    assert!(state.upstream.is_empty());
    assert!(state.downstream.is_empty());
}

// A lost session is nobody's fault: the node reports no peer and sends
// nothing, to the peer whose session ended or to any other. A notice would
// have to open a session to be delivered.
#[test]
fn a_session_loss_reports_nobody_and_sends_nothing() {
    let (mut state, _) = on_topic(picking([1], Some(4)), 3);
    apply(&mut state, accepted(1));
    apply(&mut state, request(2));
    assert!(is_linked(&state, 1) && is_linked(&state, 2));

    for n in [1, 2] {
        let effects = apply(&mut state, session_lost(n));
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, Effect::Misbehaved { .. })),
            "peer {n} is not reported"
        );
        assert!(effects.is_empty(), "nothing is sent for peer {n}");
        assert!(holds_nothing_for(&state, n));
    }
}

// What the epoch fixed about a peer outlives its session: the admission
// the node granted, the count its acceptance reads, the refusal the node
// had, and the node's own selections.
#[test]
fn a_session_loss_keeps_the_admissions_the_refusals_and_the_selections() {
    let (mut state, _) = on_topic(picking([1, 3], Some(1)), 3);
    apply(&mut state, accepted(1));
    apply(&mut state, request(2));
    apply(&mut state, rejected(3));
    let refused = BTreeSet::from([(topic_t(), id(3))]);
    assert_eq!(admitted(&state), ids([2]));
    assert_eq!(admitted_count(&state), 1);
    assert_eq!(state.refused_dials, refused);
    assert_eq!(selected(&state), ids([1, 3]));

    for n in [1, 2, 3] {
        assert!(apply(&mut state, session_lost(n)).is_empty());
        assert_eq!(admitted(&state), ids([2]), "after peer {n}");
        assert_eq!(admitted_count(&state), 1, "after peer {n}");
        assert_eq!(state.refused_dials, refused, "after peer {n}");
        assert_eq!(selected(&state), ids([1, 3]), "after peer {n}");
    }
    assert!(state.upstream.is_empty() && state.downstream.is_empty());
}

// The links the node selected are asked for again by its next dial pass,
// and formed again by the peer's answer.
#[test]
fn the_next_dial_pass_asks_again_for_the_links_the_node_selected() {
    let (mut state, dial) = on_topic(picking([1, 2], None), 3);
    assert_eq!(dialled(&state, &dial), ids([1, 2]));
    apply(&mut state, accepted(1));
    apply(&mut state, accepted(2));

    apply(&mut state, session_lost(1));
    let pass = apply(&mut state, Event::Heartbeat);
    // Peer 2's link is held and is not asked for.
    assert_eq!(dialled(&state, &pass), ids([1]));
    assert_eq!(
        state.upstream.get(&link_key(1)),
        Some(&LinkState::AwaitingAccept)
    );
    assert!(apply(&mut state, accepted(1)).is_empty());
    assert!(is_linked(&state, 1));
}

// The same through the slot clock: the pass the epoch engine has scheduled
// is the one that asks again. Nothing asks before it is due.
#[test]
fn the_dial_pass_the_slot_clock_brings_asks_again() {
    let (mut state, _) = on_topic(picking([1], None), 2);
    apply(&mut state, accepted(1));
    // The retries of the install, which find the link held.
    for slot in 1..=40 {
        let pass = beside_catch_up(apply(&mut state, tick(slot)));
        assert!(pass.is_empty(), "slot {slot}");
    }

    assert!(apply(&mut state, session_lost(1)).is_empty());
    let mut asked_at = None;
    for slot in 41..CIP_EPOCH_SLOTS {
        let pass = beside_catch_up(apply(&mut state, tick(slot)));
        if !pass.is_empty() {
            assert_eq!(dialled(&state, &pass), ids([1]));
            asked_at = Some(slot);
            break;
        }
    }
    assert!(asked_at.is_some(), "a pass of the epoch asks again");
}

// A peer the node admitted asks again after its session was lost: it is
// granted, and the admission it had is the one it has. A peer that was not
// admitted finds the budget as spent as before.
#[test]
fn a_peer_that_lost_its_session_is_granted_again_without_spending() {
    let (mut state, _) = on_topic(strategies(Some(0), None, Some(1)), 3);
    let effects = apply(&mut state, request(1));
    assert!(is_reply(&state, &effects, 1, Act::Accepted));
    assert_eq!(admitted(&state), ids([1]));

    assert!(apply(&mut state, session_lost(1)).is_empty());
    assert!(holds_nothing_for(&state, 1));

    // The budget of one is spent, and the session loss did not refund it.
    let effects = apply(&mut state, request(2));
    assert!(is_reply(&state, &effects, 2, Act::Rejected));

    let effects = apply(&mut state, request(1));
    assert!(is_reply(&state, &effects, 1, Act::Accepted));
    assert!(is_linked(&state, 1));
    assert_eq!(admitted(&state), ids([1]));
    assert_eq!(admitted_count(&state), 1);
}

// Peers that take the whole budget and then drop their sessions leave no
// room behind them: the budget is counted as granted, so other peers
// cannot take turns through it within one epoch.
#[test]
fn peers_that_drop_their_sessions_do_not_free_the_budget_for_others() {
    let (mut state, _) = on_topic(strategies(Some(0), None, Some(2)), 6);
    for n in [1, 2] {
        let effects = apply(&mut state, request(n));
        assert!(is_reply(&state, &effects, n, Act::Accepted));
    }
    for round in 0..3 {
        for n in [1, 2] {
            assert!(apply(&mut state, session_lost(n)).is_empty());
        }
        for n in 3..=6 {
            let effects = apply(&mut state, request(n));
            assert!(
                is_reply(&state, &effects, n, Act::Rejected),
                "peer {n} in round {round}"
            );
        }
        for n in [1, 2] {
            let effects = apply(&mut state, request(n));
            assert!(is_reply(&state, &effects, n, Act::Accepted));
        }
        assert_eq!(admitted(&state), ids([1, 2]));
        assert_eq!(admitted_count(&state), 2);
    }
}

// A peer the node selected is not charged for asking again after a session
// loss, and is not refused when other peers have spent the budget since.
#[test]
fn a_selected_peer_that_lost_its_session_is_not_charged_for_asking_again() {
    let (mut state, _) = on_topic(picking([1], Some(1)), 3);
    apply(&mut state, accepted(1));
    let effects = apply(&mut state, request(2));
    assert!(is_reply(&state, &effects, 2, Act::Accepted));
    assert_eq!(admitted(&state), ids([2]));

    assert!(apply(&mut state, session_lost(1)).is_empty());
    // No dial is pending: the request is not a crossing. It is free
    // because the peer is one of the node's selections.
    assert!(holds_nothing_for(&state, 1));
    let effects = apply(&mut state, request(1));
    assert!(is_reply(&state, &effects, 1, Act::Accepted));
    assert!(is_linked(&state, 1));
    assert_eq!(admitted(&state), ids([2]));
    assert_eq!(admitted_count(&state), 1);
}

// A peer that refused the node's dial is not asked again in the epoch,
// also after its session ended: ending a session does not make the node
// forget the refusal.
#[test]
fn a_peer_that_refused_the_dial_is_not_asked_again_after_a_session_loss() {
    let (mut state, _) = on_topic(picking([1, 2], None), 2);
    apply(&mut state, rejected(1));

    assert!(apply(&mut state, session_lost(1)).is_empty());
    let pass = apply(&mut state, Event::Heartbeat);
    // Peer 2 has not answered and is asked again; peer 1 is not.
    assert_eq!(dialled(&state, &pass), ids([2]));
    assert!(holds_nothing_for(&state, 1));
}

// A dial that was pending when the session ended is dropped with it. An
// answer that arrives afterwards answers nothing the node holds; the next
// dial pass asks again, and the answer to that one completes the link.
#[test]
fn an_answer_to_a_dial_dropped_with_the_session_changes_nothing() {
    let (mut state, _) = on_topic(picking([1], None), 2);
    assert_eq!(
        state.upstream.get(&link_key(1)),
        Some(&LinkState::AwaitingAccept)
    );
    assert!(apply(&mut state, session_lost(1)).is_empty());
    assert!(holds_nothing_for(&state, 1));

    let before = snapshot(&state);
    assert!(apply(&mut state, accepted(1)).is_empty());
    assert_eq!(snapshot(&state), before);

    let pass = apply(&mut state, Event::Heartbeat);
    assert_eq!(dialled(&state, &pass), ids([1]));
    apply(&mut state, accepted(1));
    assert!(is_linked(&state, 1));
}

// The end of a session with a peer the node holds nothing with changes
// nothing: a member it has no link with, a node that is not on the topic,
// and the node's own identity.
#[test]
fn a_session_loss_of_a_peer_the_node_holds_no_link_with_changes_nothing() {
    let (mut state, _) = on_topic(picking([1], Some(2)), 3);
    apply(&mut state, accepted(1));
    apply(&mut state, request(2));
    let before = snapshot(&state);

    for n in [3, 9, NODE] {
        assert!(apply(&mut state, session_lost(n)).is_empty(), "node {n}");
        assert_eq!(snapshot(&state), before, "node {n}");
    }
}

// A node that has installed no epoch holds no link, and the event leaves
// it as it is.
#[test]
fn a_node_in_no_epoch_is_not_changed_by_a_session_loss() {
    let mut state = cip_state(NODE, strategies(None, None, None));
    let before = snapshot(&state);
    assert!(apply(&mut state, session_lost(1)).is_empty());
    assert_eq!(snapshot(&state), before);
}

// The links do not survive into the next epoch either way; what the test
// shows is that a session loss leaves the node able to install it, and
// that the admission it kept is the old epoch's and gone with it.
#[test]
fn the_next_epoch_starts_from_nothing_after_a_session_loss() {
    let (mut state, _) = on_topic(strategies(Some(0), None, Some(1)), 3);
    apply(&mut state, request(1));
    apply(&mut state, session_lost(1));
    assert_eq!(admitted(&state), ids([1]));

    enters(&mut state, 1, 3);
    assert!(admitted(&state).is_empty());
    assert_eq!(admitted_count(&state), 0);
}

// A state of the prototype profile ignores the event: its network holds no
// session, and its links are not the event's to drop.
#[test]
fn a_prototype_state_ignores_a_session_loss() {
    let mut state = node_state_symmetric("a", HashSet::from([topic("t")]), accept_all("a"));
    for alias in ["b", "c"] {
        apply(&mut state, membership_joined(alias, ["t"]));
    }
    with_active_upstream(&mut state, "b", "t");
    with_downstream(&mut state, "b", "t");
    state.upstream.insert(
        LinkKey::new(topic("t"), peer("c"), LinkKind::Relay),
        LinkState::AwaitingAccept,
    );
    state
        .admitted_counts
        .insert((topic("t"), LinkKind::Relay), 1);
    let before = snapshot(&state);

    for alias in ["b", "c", "a", "z"] {
        let effects = apply(&mut state, Event::PeerDisconnected { peer: peer(alias) });
        assert!(effects.is_empty(), "{alias}");
        assert_eq!(snapshot(&state), before, "{alias}");
    }
    assert_eq!(upstream_state(&state, "b", "t"), Some(LinkState::Active));
    assert!(has_downstream(&state, "b", "t"));
}

proptest! {
    // One peer that asks, loses its session or closes the link, and asks
    // again, any number of times, spends one admission and is never
    // refused. What is left of the budget afterwards is the budget less
    // one.
    #[test]
    fn one_peer_cycling_request_and_session_loss_spends_one_admission(
        budget in 1usize..4,
        // Before each new request: the session is lost, the peer closes
        // the link, or the peer asks while the link is held.
        between in proptest::collection::vec(0u8..3, 1..16),
    ) {
        let others = 4u16;
        let (mut state, _) =
            on_topic_remembering(strategies(Some(0), None, Some(budget)), others + 1);
        for step in &between {
            let effects = apply(&mut state, request(1));
            prop_assert!(is_reply(&state, &effects, 1, Act::Accepted), "never refused");
            prop_assert!(is_linked(&state, 1));
            prop_assert_eq!(admitted(&state), ids([1]));
            prop_assert_eq!(admitted_count(&state), 1);
            match step {
                0 => {
                    prop_assert!(apply(&mut state, session_lost(1)).is_empty());
                    prop_assert!(holds_nothing_for(&state, 1));
                }
                1 => {
                    let closes = says(1, ConnectionAction::Terminated { topic: topic_t() });
                    prop_assert!(apply(&mut state, closes).is_empty());
                    prop_assert!(holds_nothing_for(&state, 1));
                }
                _ => {}
            }
            prop_assert_eq!(admitted(&state), ids([1]));
            prop_assert_eq!(admitted_count(&state), 1);
        }

        // The other peers find the budget less the one admission.
        for (position, n) in (2..=others + 1).enumerate() {
            let effects = apply(&mut state, request(n));
            let expected = if position < budget - 1 { Act::Accepted } else { Act::Rejected };
            prop_assert!(is_reply(&state, &effects, n, expected), "peer {} at {}", n, position);
        }
        prop_assert_eq!(admitted(&state).len(), budget.min(usize::from(others) + 1));
    }
}
