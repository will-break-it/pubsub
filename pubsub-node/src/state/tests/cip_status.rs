//! What a node reports of itself (`NodeState::status`).
//!
//! The states are those of `cip_link`: a node of the CIP profile that
//! installs an epoch from a snapshot, on one topic with numbered peers,
//! and whose links are made by the handshake, through `apply`. A test
//! states the whole value it expects where it can, so that a field the
//! view fills wrongly fails it whichever field that is.

use super::super::*;
use super::cip_link::{
    accepted, enters, id, on_topic, picking, request, snapshot_of, strategies, topic_snapshot,
    topic_t,
};
use super::cip_message::{message, NODE as PUBLISHER_NODE};
use super::cip_recovery::{chained, node, tick_to, START};
use super::*;
use crate::chain::BlockRef;
use crate::recovery::RecoveryStatus;

/// The node under test, as `cip_link` numbers it.
const NODE: u16 = 0;

/// The key of node `n`.
fn key(n: u16) -> PublicKey {
    id(n).as_public_key().clone()
}

/// The keys of the nodes numbered `nodes`, in ascending order of the keys.
fn keys(nodes: impl IntoIterator<Item = u16>) -> Vec<PublicKey> {
    nodes
        .into_iter()
        .map(key)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// A link with node `n` in `state`, as the status shows it.
fn shown(n: u16, state: LinkState) -> LinkStatus {
    LinkStatus { peer: id(n), state }
}

/// `links` in ascending order of their peers.
fn by_peer(mut links: Vec<LinkStatus>) -> Vec<LinkStatus> {
    links.sort_by(|a, b| a.peer.cmp(&b.peer));
    links
}

/// The one topic the status of `state` shows.
fn the_topic(state: &NodeState) -> TopicStatus {
    let status = state.status();
    let [topic] = status.topics.as_slice() else {
        panic!("{} topics, not one", status.topics.len());
    };
    topic.clone()
}

/// A snapshot in which the nodes numbered `members` are active on the
/// topic, which is restricted to the keys of the nodes numbered `listed`
/// and keeps its messages for `retention` epochs.
fn restricted_snapshot(
    members: impl IntoIterator<Item = u16>,
    listed: impl IntoIterator<Item = u16>,
    retention: u64,
) -> RegistrySnapshot {
    cip_snapshot(
        members
            .into_iter()
            .map(|n| (id(n), cip_active([topic_t()]))),
        [(
            topic_t(),
            TopicRecord {
                policy: PublicationPolicy::Restricted(listed.into_iter().map(key).collect()),
                retention,
                ends_at: None,
                schemes: BTreeMap::new(),
            },
        )],
    )
}

/// The chain reader's view in which the topic was confirmed as restricted
/// to the keys of the nodes numbered `listed` since the cutoff of epoch
/// zero.
fn restricting_to(listed: impl IntoIterator<Item = u16>) -> Event {
    let mut narrowing = TipNarrowing::default();
    narrowing.observe(&PublicationPolicy::Restricted(
        listed.into_iter().map(key).collect(),
    ));
    Event::TipView(Box::new(TipView {
        horizon: BlockRef {
            height: 1,
            slot: Slot(7),
            hash: [0xb1; 32],
        },
        narrowings: vec![(
            EpochIndex::ZERO,
            Arc::new(Narrowings::from([(topic_t(), narrowing)])),
        )],
    }))
}

// ---- a node that is in no epoch --------------------------------------------

// A node of the CIP profile that has installed no epoch reports that, and
// its identity, and nothing else: no topic, and a recovery state that
// holds nothing.
#[test]
fn a_node_before_its_first_epoch_reports_its_identity_and_the_idle_phase() {
    let state = cip_state(NODE, strategies(None, None, None));
    assert_eq!(
        state.status(),
        CoreStatus {
            node_id: id(NODE),
            phase: EpochPhase::Idle,
            epoch: None,
            now_slot: Slot(0),
            overrun_slots: None,
            frozen: None,
            chain: None,
            registered: false,
            topics: vec![],
            recovery: Some(RecoveryStatus::default()),
        }
    );
}

// A node of the prototype profile has no installed epoch and no recovery
// state. It reports the topics the registry streams gave it, in ascending
// order, with its links.
#[test]
fn a_prototype_node_reports_its_topics_and_links_and_no_epoch() {
    let mut state = state_subscribed([topic("t1"), topic("t0")]);
    with_active_upstream(&mut state, "a", "t1");
    let status = state.status();
    assert_eq!(status.node_id, peer("self"));
    assert_eq!(status.phase, EpochPhase::Idle);
    assert_eq!(status.epoch, None);
    assert_eq!(status.recovery, None);
    assert!(status.registered, "a member of a topic");
    assert_eq!(
        status
            .topics
            .iter()
            .map(|shown| shown.topic.clone())
            .collect::<Vec<_>>(),
        [topic("t0"), topic("t1")]
    );
    assert_eq!(status.topics[0].links, vec![]);
    assert_eq!(
        status.topics[1].links,
        vec![LinkStatus {
            peer: peer("a"),
            state: LinkState::Active,
        }]
    );
    assert_eq!(status.topics[1].policy, PolicyKind::Open);
    assert_eq!(status.topics[1].retention, None);
    assert!(status.topics[1].population_in_range);
    assert_eq!(
        (
            status.topics[0].admissions_granted,
            status.topics[1].admissions_granted
        ),
        (0, 0)
    );

    // The prototype counts its admissions for each kind of link: the
    // status shows their sum for the topic, and no other topic's.
    state
        .admitted_counts
        .insert((topic("t1"), LinkKind::Relay), 2);
    state
        .admitted_counts
        .insert((topic("t1"), LinkKind::Publisher), 3);
    state
        .admitted_counts
        .insert((topic("t0"), LinkKind::Relay), 1);
    let status = state.status();
    assert_eq!(
        (
            status.topics[0].admissions_granted,
            status.topics[1].admissions_granted
        ),
        (1, 5)
    );

    let nowhere = node_state("self", HashSet::new());
    assert!(!nowhere.status().registered);
}

// A peer the node holds more than one entry for is one link, established
// if any of the entries is and asked for otherwise. The prototype's
// directional links are where the entries differ: the node has asked a
// peer and holds what that peer asked of it.
#[test]
fn a_link_held_in_two_entries_is_established_if_either_is() {
    let relay = |p: &str| LinkKey::new(topic("t1"), peer(p), LinkKind::Relay);
    let publisher = |p: &str| LinkKey::new(topic("t1"), peer(p), LinkKind::Publisher);
    let mut state = state_subscribed([topic("t1")]);
    // Asked, and serving the peer.
    state.upstream.insert(relay("a"), LinkState::AwaitingAccept);
    state.downstream.insert(relay("a"), LinkState::Active);
    // Receiving from the peer, and asked as a publisher.
    state.upstream.insert(relay("b"), LinkState::Active);
    state
        .downstream
        .insert(publisher("b"), LinkState::AwaitingAccept);
    // Asked twice, answered never.
    state.upstream.insert(relay("c"), LinkState::AwaitingAccept);
    state
        .downstream
        .insert(publisher("c"), LinkState::AwaitingAccept);

    let shown = |p: &str, state: LinkState| LinkStatus {
        peer: peer(p),
        state,
    };
    assert_eq!(
        the_topic(&state).links,
        by_peer(vec![
            shown("a", LinkState::Active),
            shown("b", LinkState::Active),
            shown("c", LinkState::AwaitingAccept),
        ])
    );
}

// ---- a node in an epoch ----------------------------------------------------

// The status of a known state, whole. The node is on the topic with four
// peers. It dials the nodes 1 and 2: node 1 has accepted, node 2 has not
// answered. Node 3 asked and was admitted. Node 4 is a member it holds no
// link with.
#[test]
fn the_status_of_a_node_on_a_topic_with_its_links_and_admissions() {
    let (mut state, _) = on_topic(picking([1, 2], Some(2)), 4);
    apply(&mut state, accepted(1));
    apply(&mut state, request(3));

    assert_eq!(
        state.status(),
        CoreStatus {
            node_id: id(NODE),
            phase: EpochPhase::Running,
            epoch: Some(EpochView {
                index: EpochIndex::ZERO,
                start_slot: Slot(0),
                end_slot: Slot(CIP_EPOCH_SLOTS),
                randomness: cip_eta(0),
                snapshot_digest: topic_snapshot(4).digest,
            }),
            now_slot: Slot(0),
            overrun_slots: None,
            frozen: None,
            chain: None,
            registered: true,
            topics: vec![TopicStatus {
                topic: topic_t(),
                members: 5,
                bucket_count: 1,
                population_in_range: true,
                policy: PolicyKind::Open,
                retention: Some(1),
                links: by_peer(vec![
                    shown(1, LinkState::Active),
                    shown(2, LinkState::AwaitingAccept),
                    shown(3, LinkState::Active),
                ]),
                admissions_granted: 1,
                revoked: vec![],
                revoked_total: 0,
                refused_messages: 0,
                refused_bytes: 0,
            }],
            recovery: Some(RecoveryStatus::default()),
        }
    );
    assert_ne!(
        topic_snapshot(4).digest,
        [0; 32],
        "a digest that says something"
    );
}

// A link is shown once for its peer although the node holds it in both
// directions, and the admissions are those of the epoch: a second peer
// admitted makes two.
#[test]
fn a_link_is_shown_once_and_every_admission_is_counted() {
    let (mut state, _) = on_topic(strategies(Some(0), None, Some(3)), 4);
    assert_eq!(the_topic(&state).links, vec![]);
    assert_eq!(the_topic(&state).admissions_granted, 0);
    for n in [3, 1] {
        apply(&mut state, request(n));
    }
    let topic = the_topic(&state);
    assert_eq!(
        topic.links,
        by_peer(vec![
            shown(1, LinkState::Active),
            shown(3, LinkState::Active)
        ])
    );
    assert_eq!(topic.admissions_granted, 2);
    assert_eq!(state.upstream.len() + state.downstream.len(), 4);
}

// The bucket count is the CIP's for the topic's population, the node
// included: 1 up to forty members and 2 from forty-one. The population is
// held against the range the deployment's profile was computed for.
#[test]
fn the_bucket_count_and_the_range_follow_the_population() {
    let range = PopulationRange::new(2, 40).expect("a range");
    let within = |peers: u16| {
        let mut state = cip_state_of(
            Arc::new(Ed25519Verifier),
            Arc::new(cip_signer(NODE)),
            strategies(Some(0), None, None),
            CipParts {
                population: range,
                ..cip_parts(RecoveryConfig::default())
            },
        );
        enters(&mut state, 0, peers);
        the_topic(&state)
    };

    let forty = within(39);
    assert_eq!(
        (forty.members, forty.bucket_count, forty.population_in_range),
        (40, 1, true)
    );
    let forty_one = within(40);
    assert_eq!(
        (
            forty_one.members,
            forty_one.bucket_count,
            forty_one.population_in_range
        ),
        (41, 2, false)
    );
    // The node alone on its topic is below the range.
    let alone = within(0);
    assert_eq!(
        (alone.members, alone.bucket_count, alone.population_in_range),
        (1, 1, false)
    );
    // A node that was given no range holds every population to be in it.
    let (unbounded, _) = on_topic(strategies(Some(0), None, None), 40);
    assert!(the_topic(&unbounded).population_in_range);
}

#[test]
fn a_population_range_has_both_ends_included_and_the_lower_end_first() {
    let range = PopulationRange::new(2, 40).expect("a range");
    assert_eq!((range.min(), range.max()), (2, 40));
    assert_eq!(
        [1, 2, 3, 40, 41].map(|population| range.contains(population)),
        [false, true, true, true, false]
    );
    assert!(PopulationRange::new(7, 7).is_some_and(|one| one.contains(7)));
    assert_eq!(PopulationRange::new(41, 40), None);
    assert!(PopulationRange::ANY.contains(0));
    assert!(PopulationRange::ANY.contains(usize::MAX));
}

// The publisher keys the chain tip has revoked are named, in ascending
// order, sixteen of them at most, with their number. Nothing is revoked
// before the chain says so.
#[test]
fn the_revoked_keys_of_a_restricted_topic_are_named_up_to_sixteen() {
    assert_eq!(MAX_REVOKED_SHOWN, 16);
    let mut state = cip_state(NODE, strategies(Some(0), None, None));
    cip_install(&mut state, 0, restricted_snapshot(0..=4, 1..=20, 3));

    let before = the_topic(&state);
    assert_eq!(before.policy, PolicyKind::Restricted);
    assert_eq!(before.retention, Some(3));
    assert_eq!((before.revoked, before.revoked_total), (vec![], 0));

    // The chain confirms a list that keeps two of the twenty keys.
    apply(&mut state, restricting_to([5, 12]));
    let after = the_topic(&state);
    let revoked = keys((1..=20).filter(|n| ![5, 12].contains(n)));
    assert_eq!(revoked.len(), 18);
    assert_eq!(after.revoked_total, 18);
    assert_eq!(after.revoked, revoked[..16]);

    // Fewer than sixteen are all named.
    let mut few = cip_state(NODE, strategies(Some(0), None, None));
    cip_install(&mut few, 0, restricted_snapshot(0..=4, 1..=20, 3));
    apply(&mut few, restricting_to((1..=20).filter(|n| n % 5 != 0)));
    let shown = the_topic(&few);
    assert_eq!(shown.revoked, keys([5, 10, 15, 20]));
    assert_eq!(shown.revoked_total, 4);
}

// On an open topic the keys that may publish are those of the registered
// nodes, the node's own among them: the ones a later list leaves out are
// the revoked.
#[test]
fn the_revoked_keys_of_an_open_topic_are_registered_nodes() {
    let (mut state, _) = on_topic(strategies(Some(0), None, None), 4);
    apply(&mut state, restricting_to([1, 30]));
    let topic = the_topic(&state);
    assert_eq!(topic.policy, PolicyKind::Open, "the snapshot's policy");
    assert_eq!(topic.revoked, keys([0, 2, 3, 4]));
    assert_eq!(topic.revoked_total, 4);
}

// `registered` is the node's own entry in the snapshot: active or not.
#[test]
fn a_node_whose_entry_is_withdrawing_or_absent_is_not_registered() {
    let mut withdrawing = cip_state(NODE, strategies(Some(0), None, None));
    cip_install(
        &mut withdrawing,
        0,
        cip_snapshot(
            [
                (id(NODE), cip_withdrawing([topic_t()])),
                (id(1), cip_active([topic_t()])),
            ],
            [(topic_t(), cip_open_topic())],
        ),
    );
    let status = withdrawing.status();
    assert!(!status.registered);
    assert_eq!(status.topics, vec![]);
    assert_eq!(status.phase, EpochPhase::Running);

    let mut absent = cip_state(NODE, strategies(Some(0), None, None));
    cip_install(&mut absent, 0, snapshot_of([1, 2]));
    assert!(!absent.status().registered);

    // An active entry that lists no live topic is registered all the same.
    let mut idle_member = cip_state(NODE, strategies(Some(0), None, None));
    cip_install(
        &mut idle_member,
        0,
        cip_snapshot([(id(NODE), cip_active([]))], []),
    );
    let status = idle_member.status();
    assert!(status.registered);
    assert_eq!(status.topics, vec![]);
}

// The clock, the chain reader's word and the end of an epoch show in the
// status as they come. A node that has stopped still names the epoch it
// was in.
#[test]
fn the_status_follows_the_clock_the_chain_reader_and_the_end_of_the_epoch() {
    let (mut state, _) = on_topic(strategies(Some(0), None, None), 2);
    apply(&mut state, tick(42));
    assert_eq!(state.status().now_slot, Slot(42));

    let trouble = ChainStatus::Unavailable {
        reason: "no route".to_owned(),
    };
    apply(&mut state, Event::ChainStatus(trouble.clone()));
    assert_eq!(state.status().chain, Some(trouble));

    // The epoch ends with no later one prepared: its topology is kept.
    apply(&mut state, tick(CIP_EPOCH_SLOTS + 30));
    let kept = state.status();
    assert_eq!(
        kept.phase,
        EpochPhase::Overrun {
            since: Slot(CIP_EPOCH_SLOTS)
        }
    );
    assert_eq!(kept.overrun_slots, Some(30));
    assert_eq!(
        kept.epoch.as_ref().map(|epoch| epoch.index),
        Some(EpochIndex::ZERO)
    );
    assert_eq!(kept.topics.len(), 1);

    // And then the node stops.
    apply(&mut state, tick(10 * CIP_EPOCH_SLOTS));
    let stopped = state.status();
    assert!(matches!(stopped.phase, EpochPhase::Stopped { .. }));
    assert_eq!(stopped.overrun_slots, None);
    assert_eq!(
        stopped.epoch.map(|epoch| epoch.index),
        Some(EpochIndex::ZERO)
    );
}

// The counters of the recovery state: the streams the node tracks, the
// messages it holds with their size, and the missing ranges it has told
// its application of.
#[test]
fn the_recovery_counters_follow_what_the_node_accepts_and_declares() {
    let mut state = node(RecoveryConfig::default());
    assert_eq!(state.status().recovery, Some(RecoveryStatus::default()));

    let chain = chained(4, 4);
    for from_four in [&chain[0], &chain[3]] {
        apply(
            &mut state,
            Event::MessageReceived {
                from: id(1),
                message: Message::Dissemination(from_four.clone()),
            },
        );
    }
    let own = message(PUBLISHER_NODE, 0, b"own");
    apply(&mut state, Event::Publish(own.clone()));
    let held = state.status().recovery.expect("a CIP-profile state");
    assert_eq!(
        (held.streams, held.cached_messages, held.declared_gaps),
        (2, 3, 0)
    );
    // A message counts as its payload and 256 bytes: the payloads are
    // "link 0", "link 3" and "own", 15 bytes in all.
    let payloads: usize = [&chain[0], &chain[3], &own]
        .iter()
        .map(|held| held.plain.payload.opaque_bytes().len())
        .sum();
    assert_eq!(payloads, 15);
    assert_eq!(held.cached_bytes, 15 + 3 * 256);
    assert_eq!(
        (held.outstanding_requests, held.struck_peers),
        (0, 0),
        "the fixture's node asks nobody"
    );

    // The grace period ends: the gap of stream 4 is declared, and the
    // node asks a peer for it.
    tick_to(&mut state, START + 2);
    let declared = state.status().recovery.expect("a CIP-profile state");
    assert_eq!(
        RecoveryStatus {
            declared_gaps: 1,
            outstanding_requests: 1,
            ..held
        },
        declared
    );
}

// Reading the status changes nothing, and two readings of one state are
// equal: what lets a watcher be woken only by a change.
#[test]
fn two_readings_of_one_state_are_equal_and_an_event_that_shows_nothing_leaves_them_so() {
    let (mut state, _) = on_topic(picking([1, 2], Some(2)), 4);
    let first = state.status();
    assert_eq!(state.status(), first);
    // A request the node refuses to answer changes nothing it reports: a
    // tick of the slot it is at, and a message from a peer it holds no
    // link with.
    apply(&mut state, tick(0));
    apply(
        &mut state,
        Event::MessageReceived {
            from: id(4),
            message: Message::Dissemination(message(4, 0, b"unlinked")),
        },
    );
    assert_eq!(state.status(), first);
    // One that completes a link does.
    apply(&mut state, accepted(2));
    assert_ne!(state.status(), first);
}
