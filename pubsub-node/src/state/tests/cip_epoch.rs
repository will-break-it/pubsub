//! The epoch engine of the CIP profile, through `apply`.
//!
//! A state is handed what the shell hands it: the slot clock's ticks and
//! the epochs the chain reader prepared. What a test reads back is the
//! state, the effects, and what the node reports of its epoch
//! ([`NodeState::epoch_status`]). The node under test is node 0 of the
//! link handshake's fixtures (`cip_link`), whose peers, topic, messages and
//! "nothing changed" snapshot are used here as they are there.

use proptest::prelude::*;

use super::super::recovery::{accept, AcceptRefusal};
use super::super::*;
use super::cip_link::{
    accepted, admitted, admitted_count, beside_catch_up, delivered, dialled, enters,
    holds_nothing_for, id, ids, is_linked, is_reply, link_key, link_message, link_sends, member,
    on_topic, picking, primed, rejected, request, selected, snapshot, snapshot_of, strategies,
    topic_snapshot, topic_t, valid_at, Act, Binding, ACTS,
};
use super::*;
use crate::chain::BlockRef;
use crate::epoch::DegradedPolicy;

/// The node under test.
const NODE: u16 = 0;

/// A second topic, a third, and so on, by the byte that fills the
/// identifier.
fn other_topic(fill: u8) -> TopicId {
    cip_topic(fill)
}

/// The key of node `n`, as a publisher's and as a snapshot holds it.
fn key(n: u16) -> PublicKey {
    id(n).as_public_key().clone()
}

/// A topic record with this policy and retention, live in every epoch
/// before `ends_at`.
fn topic_record(policy: PublicationPolicy, retention: u64, ends_at: Option<u64>) -> TopicRecord {
    TopicRecord {
        policy,
        retention,
        ends_at: ends_at.map(EpochIndex::new),
        schemes: BTreeMap::new(),
    }
}

/// A CIP-profile state for the node under test with the engine settings
/// given, in no epoch.
fn state_under(config: EpochConfig, strategies: NodeStrategies) -> NodeState {
    NodeState::new(
        id(NODE),
        BTreeSet::new(),
        0,
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies,
        Arc::new(ForwardToAll),
    )
    .into_cip(CipParts {
        profile: CipProfile {
            deployment: cip_deployment(),
        },
        epoch: config,
        recovery: RecoveryConfig::default(),
        population: PopulationRange::ANY,
        local_signers: Vec::new(),
        verifiers: Vec::new(),
        restored: crate::recovery::RestoredRecovery::default(),
    })
    .expect("the fixture's identity, strategies and settings fit the CIP profile")
}

/// A CIP-profile state for the node under test that dials every member, in
/// no epoch.
fn idle() -> NodeState {
    cip_state(NODE, strategies(None, None, None))
}

/// A CIP-profile state for the node under test that dials nobody, in no
/// epoch.
fn idle_and_quiet() -> NodeState {
    cip_state(NODE, strategies(Some(0), None, None))
}

/// The index of the epoch the node reports.
fn index_of(state: &NodeState) -> Option<u64> {
    state.epoch_status().index.map(EpochIndex::get)
}

/// A message of node `publisher` on `topic`, signed with its key over the
/// CIP's bytes.
fn published(publisher: u16, topic: TopicId, sequence: u64) -> SignedMessage {
    let plain = PlainMessage {
        scheme: crate::SignatureScheme::Ed25519,
        topic,
        publisher_id: key(publisher).into(),
        parent_hash: None,
        sequence,
        timestamp: Timestamp::from_millis(1_700_000_000_000),
        payload: MessagePayload::Opaque(Arc::from(&b"epoch"[..])),
    };
    Profile::Cip(CipProfile {
        deployment: cip_deployment(),
    })
    .sign_message(member(publisher).signer.as_ref(), plain)
    .expect("the fixture's messages have a CIP form")
}

// ---- before the first epoch ------------------------------------------------

// A state that has just entered the CIP profile is in no epoch: it reports
// the idle phase and nothing else, and has no epoch context, although its
// epoch field holds a value.
#[test]
fn a_state_is_in_no_epoch_until_it_installs_one() {
    let state = idle();
    assert_eq!(state.epoch_context(), None);
    assert_eq!(
        state.epoch_status(),
        EpochStatus {
            phase: EpochPhase::Idle,
            index: None,
            start_slot: None,
            end_slot: None,
            snapshot_digest: None,
            now: Slot(0),
            overrun_slots: None,
            chain: None,
            frozen: None,
        }
    );
    assert!(!state.is_synced());
}

// A state of the prototype profile is always in the epoch of its nonce.
#[test]
fn a_prototype_state_is_always_in_its_epoch() {
    let mut state = node_state("self", HashSet::from([topic("t1")]));
    assert_eq!(state.epoch_context(), Some(&EpochContext::prototype(0)));
    apply(&mut state, Event::Epoch { nonce: 9 });
    assert_eq!(state.epoch_context(), Some(&EpochContext::prototype(9)));
    assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
    assert_eq!(state.epoch_status().index, None);
}

/// A state in no epoch that holds all the same what a dial pass reads: it
/// is ready, subscribed to the topic, and knows the topic's members, the
/// nodes 1 to 3 beside itself. It holds a link with node 1 and was refused
/// by node 2, the two picks a pass remembers as selections without asking,
/// so that a pass would leave a trace of each member even where it could
/// build no request.
///
/// No event leaves a node of the CIP profile so before its first install:
/// the fields are written here, as the message tests write theirs.
fn idle_with_members() -> NodeState {
    let mut state = idle();
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(PublicationPolicy::Open));
    state.subscriptions.insert(topic_t());
    state.candidates.insert(topic_t(), Arc::new(ids(0..=3)));
    state.synced = true;
    state.upstream.insert(link_key(1), LinkState::Active);
    state.downstream.insert(link_key(1), LinkState::Active);
    state.refused_dials.insert((topic_t(), id(2)));
    state
}

// No dialling when idle: neither the slot clock nor a heartbeat makes a
// node that is in no epoch dial, although it is ready and its selection has
// members to pick. It sends nothing, begins no dial and remembers no pick,
// and only the clock's slot changes.
#[test]
fn an_idle_node_dials_nobody() {
    let mut state = idle_with_members();
    assert_eq!(state.epoch_context(), None);
    assert!(state.is_synced());
    // The control: there is somebody to dial. The node's own selection
    // picks the three members.
    assert_eq!(
        state.connection_strategy.expected_links(&state.view()),
        BTreeSet::from([1, 2, 3].map(|n| (id(n), topic_t())))
    );
    let before = snapshot(&state);
    let links = (state.upstream.clone(), state.downstream.clone());

    for slot in 0..60 {
        assert!(apply(&mut state, tick(slot)).is_empty(), "slot {slot}");
        assert!(
            apply(&mut state, Event::Heartbeat).is_empty(),
            "slot {slot}"
        );
    }
    assert_eq!(
        (state.upstream.clone(), state.downstream.clone()),
        links,
        "no dial was begun"
    );
    assert!(state.selected.is_empty(), "no pick was remembered");
    assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
    assert_eq!(state.epoch_context(), None);

    // Apart from the clock's slot, nothing changed.
    assert_ne!(snapshot(&state), before, "the clock's slot is the state's");
    assert_eq!(snapshot(&state), before.with_clock_at(Slot(59)));
}

// The clock never goes back: the state keeps the greatest slot it was
// told.
#[test]
fn the_clock_keeps_the_greatest_slot() {
    let mut state = idle();
    for (slot, greatest) in [(7, 7), (3, 7), (7, 7), (8, 8), (0, 8), (u64::MAX, u64::MAX)] {
        apply(&mut state, tick(slot));
        assert_eq!(state.epoch_status().now, Slot(greatest));
    }
}

// ---- the install -----------------------------------------------------------

/// The snapshot of the install test, read in epoch 4.
///
/// Topics: `0x77` open, retention 3; `0x78` restricted to node 5, retention
/// 9; `0x79` ended at epoch 4; `0x7a` ending at epoch 5; `0x7b` open, which
/// the node does not list. Nodes: the node under test lists the first four
/// and a topic the snapshot does not hold; node 3 is withdrawing.
fn busy_snapshot() -> RegistrySnapshot {
    let [t, u, ended, ending, unlisted, unknown] =
        [0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c].map(other_topic);
    cip_snapshot(
        [
            (
                id(0),
                cip_active([t.clone(), u.clone(), ended.clone(), ending.clone(), unknown]),
            ),
            (id(1), cip_active([t.clone(), ended.clone()])),
            (id(2), cip_active([t.clone(), u.clone()])),
            (id(3), cip_withdrawing([t.clone(), u.clone()])),
            (id(4), cip_active([u.clone(), unlisted.clone()])),
            (id(5), cip_active([unlisted.clone()])),
        ],
        [
            (t, topic_record(PublicationPolicy::Open, 3, None)),
            (
                u,
                topic_record(
                    PublicationPolicy::Restricted(BTreeSet::from([key(5)])),
                    9,
                    None,
                ),
            ),
            (ended, topic_record(PublicationPolicy::Open, 1, Some(4))),
            (ending, topic_record(PublicationPolicy::Open, 2, Some(5))),
            (unlisted, topic_record(PublicationPolicy::Open, 7, None)),
        ],
    )
}

// An install sets the topics, the registered nodes, the subscriptions and
// the candidates from the snapshot, and puts the node in the epoch.
#[test]
fn an_install_sets_what_the_snapshot_fixes() {
    let [t, u, ended, ending, unlisted, unknown] =
        [0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c].map(other_topic);
    let registries = busy_snapshot();
    let digest = registries.digest;
    assert_ne!(digest, [0; 32], "the fixture's snapshot has a digest");
    let mut state = idle();

    cip_install(&mut state, 4, registries);

    // The topics live in epoch 4, each with its policy and its retention.
    let registered: BTreeSet<TopicId> = state.registered_topics.keys().cloned().collect();
    assert_eq!(
        registered,
        BTreeSet::from([t.clone(), u.clone(), ending.clone(), unlisted.clone()])
    );
    assert!(!state.is_registered(&ended), "ended at this epoch");
    assert!(!state.is_registered(&unknown), "not in the snapshot");
    assert_eq!(state.topic_retention(&t), Some(3));
    assert_eq!(state.topic_retention(&u), Some(9));
    assert_eq!(state.topic_retention(&ending), Some(2));
    assert_eq!(state.topic_retention(&unlisted), Some(7));
    assert_eq!(state.topic_retention(&ended), None);
    assert_eq!(
        state.registered_topics.get(&u).map(TopicEntry::policy),
        Some(&PublicationPolicy::Restricted(BTreeSet::from([key(5)])))
    );
    assert_eq!(
        state.registered_topics.get(&t).map(TopicEntry::policy),
        Some(&PublicationPolicy::Open)
    );

    // The registered nodes: every entry, the withdrawing one among them.
    assert_eq!(
        *state.registered_nodes,
        (0..=5).map(key).collect::<BTreeSet<_>>()
    );
    assert_eq!(state.publisher_standing(&t, &key(3)), Standing::Authorised);
    assert_eq!(
        state.publisher_standing(&t, &key(6)),
        Standing::NotInSnapshot
    );
    assert_eq!(state.publisher_standing(&u, &key(5)), Standing::Authorised);
    assert_eq!(
        state.publisher_standing(&u, &key(1)),
        Standing::NotInSnapshot
    );

    // The subscriptions: what the node's own entry lists, of the live
    // topics.
    assert_eq!(
        state.subscriptions,
        BTreeSet::from([t.clone(), u.clone(), ending.clone()])
    );

    // The candidates: per subscribed topic the active entries that list
    // it, the node's own among them and the withdrawing one not.
    let members = |topic: &TopicId| state.candidates.get(topic).map(|peers| (**peers).clone());
    assert_eq!(members(&t), Some(ids([0, 1, 2])));
    assert_eq!(members(&u), Some(ids([0, 2, 4])));
    assert_eq!(members(&ending), Some(ids([0])));
    assert_eq!(members(&unlisted), None, "not subscribed");
    assert_eq!(state.candidates.len(), 3);

    // The node is in the epoch, ready, and says so.
    assert_eq!(
        state.epoch_context(),
        Some(&EpochContext {
            index: EpochIndex::new(4),
            randomness: cip_eta(4),
        })
    );
    assert!(state.is_synced());
    assert_eq!(
        state.epoch_status(),
        EpochStatus {
            phase: EpochPhase::Running,
            index: Some(EpochIndex::new(4)),
            start_slot: Some(cip_epoch_start(4)),
            end_slot: Some(cip_epoch_start(5)),
            snapshot_digest: Some(digest),
            now: cip_epoch_start(4),
            overrun_slots: None,
            chain: None,
            frozen: None,
        }
    );
}

// An install makes the epoch's first dial pass: one request per member of
// each subscribed topic, signed at the epoch's index (`link_sends` checks
// each), and a pending dial for each.
#[test]
fn an_install_dials_the_members_of_the_subscribed_topics() {
    let [t, u] = [0x77, 0x78].map(other_topic);
    let mut state = idle();

    let effects = cip_install(&mut state, 4, busy_snapshot());

    let request = |topic: &TopicId| ConnectionAction::Request {
        topic: topic.clone(),
    };
    let sent: BTreeSet<(PeerId, TopicId)> = link_sends(&state, &effects)
        .into_iter()
        .map(|(to, action)| {
            let ConnectionAction::Request { topic } = action else {
                panic!("a dial pass sends requests");
            };
            (to, topic)
        })
        .collect();
    let expected = BTreeSet::from([
        (id(1), t.clone()),
        (id(2), t.clone()),
        (id(2), u.clone()),
        (id(4), u.clone()),
    ]);
    assert_eq!(sent, expected);
    assert_eq!(effects.len(), 4);
    assert!(link_sends(&state, &effects)
        .iter()
        .all(|(_, action)| *action == request(&t) || *action == request(&u)));
    let pending: BTreeSet<(PeerId, TopicId)> = state
        .upstream
        .iter()
        .map(|(link, held)| {
            assert_eq!(*held, LinkState::AwaitingAccept);
            (link.peer.clone(), link.topic.clone())
        })
        .collect();
    assert_eq!(pending, expected);
    assert!(state.downstream.is_empty());
}

// The links, the admissions, the refusals and the node's own selections
// are of their epoch: an install leaves none of them, and its dial pass
// asks every pick again, the peer whose link was held and the peer that
// had refused among them.
#[test]
fn an_install_clears_links_admissions_refusals_and_selections() {
    let (mut state, _) = on_topic(picking(1..=3, Some(2)), 5);
    apply(&mut state, accepted(1));
    apply(&mut state, rejected(3));
    apply(&mut state, request(4));
    assert!(is_linked(&state, 1) && is_linked(&state, 4));
    assert_eq!(
        state.upstream.get(&link_key(2)),
        Some(&LinkState::AwaitingAccept)
    );
    assert_eq!(admitted(&state), ids([4]));
    assert_eq!(admitted_count(&state), 1);
    assert_eq!(state.refused_dials, BTreeSet::from([(topic_t(), id(3))]));
    assert_eq!(selected(&state), ids(1..=3));

    let effects = enters(&mut state, 1, 5);

    assert_eq!(dialled(&state, &effects), ids(1..=3), "every pick is asked");
    assert_eq!(effects.len(), 3);
    for n in 1..=3 {
        assert_eq!(
            state.upstream.get(&link_key(n)),
            Some(&LinkState::AwaitingAccept),
            "{n}"
        );
    }
    assert_eq!(state.upstream.len(), 3);
    assert!(state.downstream.is_empty());
    assert!(holds_nothing_for(&state, 4));
    assert!(state.admitted.is_empty());
    assert!(state.admitted_counts.is_empty());
    assert!(state.refused_dials.is_empty());
    assert_eq!(selected(&state), ids(1..=3), "the picks of the new pass");

    // A node that picks nobody in the new epoch holds nothing at all.
    let (mut state, _) = on_topic(strategies(None, None, None), 3);
    apply(&mut state, accepted(1));
    apply(&mut state, rejected(3));
    let alone = cip_install(&mut state, 1, snapshot_of([NODE]));
    assert!(alone.is_empty());
    assert!(state.upstream.is_empty() && state.downstream.is_empty());
    assert!(state.refused_dials.is_empty());
    assert!(state.selected.is_empty());
}

// A topic that has ended is excluded from the epoch it ends at: the node
// drops its subscription and its links for it at that boundary, and keeps
// those of the topics that go on.
#[test]
fn a_topic_that_ends_is_dropped_at_its_last_boundary() {
    let ending = other_topic(0x7a);
    let registries = |ends_at: Option<u64>| {
        cip_snapshot(
            (0..=2).map(|n| (id(n), cip_active([topic_t(), ending.clone()]))),
            [
                (topic_t(), cip_open_topic()),
                (
                    ending.clone(),
                    topic_record(PublicationPolicy::Open, 1, ends_at),
                ),
            ],
        )
    };
    let both = BTreeSet::from([topic_t(), ending.clone()]);
    let mut state = idle();

    // The end is announced for epoch 6: in epoch 5 the topic is live.
    let effects = cip_install(&mut state, 5, registries(Some(6)));
    assert_eq!(state.subscriptions, both);
    assert_eq!(effects.len(), 4);
    assert_eq!(state.upstream.len(), 4);

    let effects = cip_install(&mut state, 6, registries(Some(6)));
    assert_eq!(state.subscriptions, BTreeSet::from([topic_t()]));
    assert!(!state.is_registered(&ending));
    assert!(!state.candidates.contains_key(&ending));
    assert_eq!(dialled(&state, &effects), ids(1..=2));
    assert!(state.upstream.keys().all(|link| link.topic == topic_t()));
    assert_eq!(state.upstream.len(), 2);
}

// A node that has no entry in the snapshot, or whose entry is withdrawing,
// subscribes to nothing and dials nobody. It is in the epoch all the same:
// it knows the topics and the registered nodes.
#[test]
fn a_node_absent_from_the_snapshot_or_withdrawing_has_no_subscriptions() {
    let absent = snapshot_of(1..=3);
    let withdrawing = cip_snapshot(
        [(id(NODE), cip_withdrawing([topic_t()]))]
            .into_iter()
            .chain((1..=3).map(|n| (id(n), cip_active([topic_t()])))),
        [(topic_t(), cip_open_topic())],
    );
    for (registries, registered) in [(absent, false), (withdrawing, true)] {
        let mut state = idle();
        let effects = cip_install(&mut state, 2, registries);
        assert!(effects.is_empty(), "registered: {registered}");
        assert!(state.subscriptions.is_empty());
        assert!(state.candidates.is_empty());
        assert!(state.upstream.is_empty() && state.downstream.is_empty());
        assert!(apply(&mut state, Event::Heartbeat).is_empty());

        assert_eq!(state.epoch_status().phase, EpochPhase::Running);
        assert!(state.is_registered(&topic_t()));
        assert_eq!(state.registered_nodes.contains(&key(NODE)), registered);
        assert_eq!(state.registered_nodes.len(), 3 + usize::from(registered));

        // It is on no topic, so a member's request finds no member in it.
        let before = snapshot(&state);
        assert!(apply(&mut state, valid_at(2, 1, Act::Request)).is_empty());
        assert_eq!(snapshot(&state), before);
    }

    // The control: with an active entry the same node subscribes and
    // dials.
    let mut state = idle();
    let effects = cip_install(&mut state, 2, topic_snapshot(3));
    assert_eq!(state.subscriptions, BTreeSet::from([topic_t()]));
    assert_eq!(dialled(&state, &effects), ids(1..=3));
}

// The first install is the node's readiness; a later one leaves it ready.
#[test]
fn the_first_install_makes_the_node_ready() {
    let mut state = idle_and_quiet();
    assert!(!state.is_synced());
    enters(&mut state, 0, 2);
    assert!(state.is_synced());
    enters(&mut state, 1, 2);
    assert!(state.is_synced());
}

// ---- what an install gives the message path --------------------------------

// On an open topic the keys of the snapshot's node entries may publish,
// the withdrawing entry's among them, and no other key: the registered
// nodes are installed with the snapshot.
#[test]
fn after_an_install_an_open_topic_takes_the_snapshots_node_keys() {
    let registries = cip_snapshot(
        [
            (id(0), cip_active([topic_t()])),
            (id(1), cip_active([topic_t()])),
            (id(2), cip_withdrawing([topic_t()])),
        ],
        [(topic_t(), cip_open_topic())],
    );
    let mut state = idle_and_quiet();
    cip_install(&mut state, 3, registries);

    for (publisher, outcome) in [
        (0, Ok(())),
        (1, Ok(())),
        (2, Ok(())),
        (3, Err(DropCause::PublisherNotAuthorized)),
    ] {
        let message = published(publisher, topic_t(), 0);
        assert_eq!(
            publish_message(&mut state, message).0,
            outcome,
            "{publisher}"
        );
    }
}

// A message is kept for the retention the snapshot states for its topic,
// counted from the index of the installed epoch.
#[test]
fn after_an_install_a_message_is_kept_for_the_snapshots_retention_from_the_epochs_index() {
    let registries = |retention: u64| {
        cip_snapshot(
            [(id(0), cip_active([topic_t()]))],
            [(
                topic_t(),
                topic_record(PublicationPolicy::Open, retention, None),
            )],
        )
    };
    let expiry = |state: &NodeState, message: &SignedMessage| {
        let hash = state
            .profile
            .message_hash(&message.plain)
            .expect("a CIP form");
        let store = &state.recovery.as_ref().expect("a store").store;
        store.expires_at(&hash).map(EpochIndex::get)
    };
    let mut state = idle_and_quiet();

    cip_install(&mut state, 7, registries(3));
    assert_eq!(state.topic_retention(&topic_t()), Some(3));
    let first = published(0, topic_t(), 0);
    assert_eq!(publish_message(&mut state, first.clone()).0, Ok(()));
    assert_eq!(expiry(&state, &first), Some(7 + 3 + 1));

    // The next epoch's snapshot states another retention.
    cip_install(&mut state, 9, registries(5));
    assert_eq!(state.topic_retention(&topic_t()), Some(5));
    let second = published(0, topic_t(), 1);
    assert_eq!(publish_message(&mut state, second.clone()).0, Ok(()));
    assert_eq!(expiry(&state, &second), Some(9 + 5 + 1));
    assert_eq!(expiry(&state, &first), Some(7 + 3 + 1), "kept as it was");
}

// A state of the CIP profile that is in no epoch has no acceptance point:
// there is no epoch to count a retention from. Asked all the same, it
// refuses and touches nothing.
#[test]
fn the_acceptance_point_refuses_a_state_that_is_in_no_epoch() {
    let mut state = idle_and_quiet();
    let message = published(1, topic_t(), 0);
    let hash = state
        .profile
        .message_hash(&message.plain)
        .expect("a CIP form");
    let before = snapshot(&state);
    let mut effects = Vec::new();
    let refused = accept(
        &mut state,
        &message,
        hash.clone(),
        Origin::Local,
        DeliverySource::Publish,
        &mut effects,
    );
    assert_eq!(refused, Err(AcceptRefusal::NotParticipating));
    assert!(effects.is_empty());
    assert_eq!(snapshot(&state), before);
    assert!(state.received.is_empty());

    // The control: in an epoch the same call accepts.
    enters(&mut state, 0, 2);
    let accepted = accept(
        &mut state,
        &message,
        hash,
        Origin::Local,
        DeliverySource::Publish,
        &mut effects,
    );
    assert!(accepted.is_ok());
    assert_eq!(effects.len(), 1);
}

// ---- prepared epochs that are not kept -------------------------------------

/// A state that entered epoch 3 and whose clock is at the first slot of
/// epoch 6, which would install any epoch of the fixtures up to 6 it is
/// handed. It keeps the topology of an epoch that ended for ten epoch
/// lengths, so it holds epoch 3 (`Overrun`) there and later.
fn holding_epoch_3_at_the_start_of_epoch_6() -> NodeState {
    let mut state = state_under(holding(10), strategies(None, None, None));
    enters(&mut state, 3, 2);
    apply(&mut state, tick(cip_epoch_start(6).0));
    assert_eq!(
        phase_of(&state),
        EpochPhase::Overrun {
            since: cip_epoch_start(4)
        },
        "fixture"
    );
    state
}

/// Hand `inputs` to the state of [`holding_epoch_3_at_the_start_of_epoch_6`]
/// and require that it is dropped: nothing changes, then or when the clock
/// moves on.
fn is_dropped(inputs: EpochInputs, what: &str) {
    let mut state = holding_epoch_3_at_the_start_of_epoch_6();
    let before = snapshot(&state);

    assert!(apply(&mut state, prepared(inputs)).is_empty(), "{what}");
    assert_eq!(snapshot(&state), before, "{what}");

    // Not kept for later either: when the clock has moved on, the node is
    // still in the epoch it was in.
    let later = cip_epoch_start(7).0 + 1;
    apply(&mut state, tick(later));
    assert_eq!(index_of(&state), Some(3), "{what}");
    assert_eq!(state.epoch_context().map(|c| c.index.get()), Some(3));
}

// The control of the tests below: inputs with none of the faults are
// installed by the same state at the same slot.
#[test]
fn prepared_inputs_of_a_later_epoch_whose_slot_has_come_are_installed() {
    let mut state = holding_epoch_3_at_the_start_of_epoch_6();

    let effects = apply(&mut state, prepared(cip_inputs(5, topic_snapshot(2))));
    assert_eq!(index_of(&state), Some(5));
    assert_eq!(dialled(&state, &effects), ids(1..=2));
}

// Inputs whose snapshot is of another deployment than the node's are
// dropped.
#[test]
fn inputs_of_another_deployment_are_dropped() {
    let mut hash = *cip_deployment().as_bytes();
    hash[0] ^= 0x80;
    let mut registries = topic_snapshot(2);
    registries.deployment = DeploymentId::from_script_hash(hash);
    is_dropped(cip_inputs(5, registries), "another deployment");
}

// Inputs of an epoch that has no slot are dropped: the epoch must start
// before it ends.
#[test]
fn inputs_whose_start_is_not_before_their_end_are_dropped() {
    let start = cip_epoch_start(5);
    for end in [start, Slot(start.0 - 1), Slot(0)] {
        let mut inputs = cip_inputs(5, topic_snapshot(2));
        inputs.end_slot = end;
        is_dropped(inputs, "no slot");
    }
}

// Inputs for the epoch the node is in, or for an earlier one, are dropped:
// an epoch is installed once and the node never goes back.
#[test]
fn inputs_whose_index_is_not_above_the_current_one_are_dropped() {
    for index in [3, 2, 0] {
        // Another snapshot than the one the node is in, so that keeping it
        // would show.
        is_dropped(cip_inputs(index, topic_snapshot(1)), "not ahead");
    }
}

// Randomness of no bytes is refused as well, where the bytes become a
// value: the type of the inputs' field has none of no bytes, and the test
// of that is with the type (`randomness_rejects_zero_and_sixty_five_bytes`,
// `src/epoch/context.rs`).

// ---- which prepared epoch is installed, and when ---------------------------

// A prepared epoch waits for its first slot: it is installed by the tick
// that tells it, not before, and inputs that arrive after their first slot
// are installed on arrival.
#[test]
fn a_prepared_epoch_is_installed_when_its_first_slot_comes() {
    let mut state = idle();
    let start = cip_epoch_start(2).0;
    assert!(apply(&mut state, prepared(cip_inputs(2, topic_snapshot(2)))).is_empty());
    for slot in [0, 1, start - 1] {
        assert!(apply(&mut state, tick(slot)).is_empty());
        assert_eq!(index_of(&state), None, "slot {slot}");
        assert_eq!(state.epoch_context(), None);
    }
    let effects = apply(&mut state, tick(start));
    assert_eq!(index_of(&state), Some(2));
    assert_eq!(dialled(&state, &effects), ids(1..=2));

    // Late inputs: the clock is past their first slot.
    let effects = apply(&mut state, prepared(cip_inputs(1, topic_snapshot(2))));
    assert!(effects.is_empty(), "behind the node");
    apply(&mut state, tick(cip_epoch_start(4).0 + 7));
    let effects = apply(&mut state, prepared(cip_inputs(4, topic_snapshot(2))));
    assert_eq!(index_of(&state), Some(4));
    assert_eq!(dialled(&state, &effects), ids(1..=2));
}

// With two prepared epochs already started the later one is installed, and
// the earlier one is let go: the node never installs it afterwards.
#[test]
fn of_two_prepared_epochs_that_have_started_the_later_is_installed() {
    let mut state = idle();
    assert!(apply(&mut state, prepared(cip_inputs(1, topic_snapshot(1)))).is_empty());
    assert!(apply(&mut state, prepared(cip_inputs(2, topic_snapshot(2)))).is_empty());
    assert!(apply(&mut state, prepared(cip_inputs(3, topic_snapshot(3)))).is_empty());

    // A slot in epoch 2: epochs 1 and 2 have started, 3 has not.
    let effects = apply(&mut state, tick(cip_epoch_start(2).0 + 40));
    assert_eq!(index_of(&state), Some(2));
    assert_eq!(
        dialled(&state, &effects),
        ids(1..=2),
        "the members of epoch 2"
    );
    assert_eq!(state.epoch_status().start_slot, Some(cip_epoch_start(2)));

    // Epoch 1 was let go with that install. At the next tick it would be
    // the one prepared epoch that has started: the node installs nothing
    // and is still in epoch 2.
    let effects = apply(&mut state, tick(cip_epoch_start(2).0 + 41));
    assert_eq!(index_of(&state), Some(2));
    assert_eq!(state.epoch_status().start_slot, Some(cip_epoch_start(2)));
    assert_eq!(
        dialled(&state, &effects),
        ids(1..=2),
        "the dial pass due at that slot is of epoch 2"
    );

    // Epoch 3 is still prepared, and is installed in its turn.
    let effects = apply(&mut state, tick(cip_epoch_start(3).0));
    assert_eq!(index_of(&state), Some(3));
    assert_eq!(dialled(&state, &effects), ids(1..=3));
}

// Inputs for an epoch that is already prepared take the place of the ones
// kept: the reader sends an epoch again when it has rebuilt it.
#[test]
fn inputs_for_a_prepared_index_replace_the_ones_kept() {
    let mut state = idle();
    apply(&mut state, prepared(cip_inputs(2, topic_snapshot(1))));
    apply(&mut state, prepared(cip_inputs(2, topic_snapshot(3))));
    let effects = apply(&mut state, tick(cip_epoch_start(2).0));
    assert_eq!(dialled(&state, &effects), ids(1..=3));
}

// A state keeps four prepared epochs, the ones with the greatest indexes:
// a fifth lets go of the smallest, whatever the order of arrival.
#[test]
fn beyond_four_prepared_epochs_the_smallest_index_is_let_go() {
    for order in [[1, 2, 3, 4, 5], [5, 4, 3, 2, 1], [3, 1, 5, 2, 4]] {
        let mut state = idle();
        for index in order {
            let inputs = cip_inputs(index, topic_snapshot(1));
            assert!(apply(&mut state, prepared(inputs)).is_empty());
        }
        // Epoch 1 was let go: its first slot installs nothing.
        assert!(apply(&mut state, tick(cip_epoch_start(1).0)).is_empty());
        assert_eq!(index_of(&state), None, "{order:?}");
        // The four others are kept, and installed each in its turn.
        for index in 2..=5 {
            apply(&mut state, tick(cip_epoch_start(index).0));
            assert_eq!(index_of(&state), Some(index), "{order:?}");
        }
    }

    // The control: four are all kept, and sending one of them again lets
    // go of none.
    let mut state = idle();
    for index in [1, 2, 3, 4, 3] {
        let inputs = cip_inputs(index, topic_snapshot(1));
        assert!(apply(&mut state, prepared(inputs)).is_empty());
    }
    for index in 1..=4 {
        apply(&mut state, tick(cip_epoch_start(index).0));
        assert_eq!(index_of(&state), Some(index));
    }
}

// A state that is in an epoch keeps the inputs of the four after it. When
// those of the fifth come before it is told a slot of the next epoch, the
// next one is let go: the node keeps its epoch past the end, for one epoch
// length, and goes on with the one after. A reader that prepares four
// epochs ahead and polls in a new epoch before the slot is told does this.
#[test]
fn a_fifth_prepared_epoch_before_the_next_has_started_costs_the_next_one() {
    let in_epoch_1_with_four_prepared = || {
        let mut state = idle();
        apply(&mut state, prepared(cip_inputs(1, topic_snapshot(1))));
        apply(&mut state, tick(cip_epoch_start(1).0));
        for index in 2..=5 {
            apply(&mut state, prepared(cip_inputs(index, topic_snapshot(1))));
        }
        assert_eq!(index_of(&state), Some(1));
        assert_eq!(phase_of(&state), EpochPhase::Running);
        state
    };

    let mut state = in_epoch_1_with_four_prepared();
    apply(&mut state, prepared(cip_inputs(6, topic_snapshot(1))));
    // Epoch 2 was let go: at its first slot the node is still in epoch 1,
    // past the end, and stays there to the last slot of epoch 2.
    let held = EpochPhase::Overrun {
        since: cip_epoch_start(2),
    };
    apply(&mut state, tick(cip_epoch_start(2).0));
    assert_eq!((index_of(&state), phase_of(&state)), (Some(1), held));
    apply(&mut state, tick(cip_epoch_start(3).0 - 1));
    assert_eq!((index_of(&state), phase_of(&state)), (Some(1), held));
    // The four others are kept, and installed each in its turn.
    for index in 3..=6 {
        apply(&mut state, tick(cip_epoch_start(index).0));
        assert_eq!(
            (index_of(&state), phase_of(&state)),
            (Some(index), EpochPhase::Running)
        );
    }

    // The control: the same inputs after the first slot of epoch 2 was
    // told let go of nothing, and no epoch is kept past its end.
    let mut state = in_epoch_1_with_four_prepared();
    apply(&mut state, tick(cip_epoch_start(2).0));
    apply(&mut state, prepared(cip_inputs(6, topic_snapshot(1))));
    for index in 2..=6 {
        apply(&mut state, tick(cip_epoch_start(index).0));
        assert_eq!(
            (index_of(&state), phase_of(&state)),
            (Some(index), EpochPhase::Running)
        );
    }
}

/// One step of an interleaving of the two events the engine is fed.
#[derive(Clone, Debug)]
enum Fed {
    /// The slot clock tells this slot.
    Tick(u64),
    /// The reader hands over the epoch `index`, covering `len` slots from
    /// `start`, for the node's deployment or for another.
    Inputs {
        index: u64,
        start: u64,
        len: u64,
        own_deployment: bool,
    },
}

fn fed() -> impl Strategy<Value = Fed> {
    prop_oneof![
        2 => (0..90u64).prop_map(Fed::Tick),
        3 => (0..9u64, 0..80u64, 0..4u64, proptest::bool::weighted(0.9)).prop_map(
            |(index, start, len, own_deployment)| Fed::Inputs {
                index,
                start,
                len,
                own_deployment,
            }
        ),
    ]
}

/// What the engine must hold after each event, written apart from it: the
/// slot, the installed epoch (its index, first slot and the slot after its
/// last), the phase, and the prepared epochs with their first and end
/// slots. The settings are the default ones: hold for one epoch length.
#[derive(Debug)]
struct Engine {
    now: u64,
    current: Option<(u64, u64, u64)>,
    phase: EpochPhase,
    prepared: Vec<(u64, u64, u64)>,
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            now: 0,
            current: None,
            phase: EpochPhase::Idle,
            prepared: Vec::new(),
        }
    }
}

impl Engine {
    fn index(&self) -> Option<u64> {
        self.current.map(|(index, _, _)| index)
    }

    fn feed(&mut self, step: &Fed) {
        match *step {
            Fed::Tick(slot) => self.now = self.now.max(slot),
            Fed::Inputs {
                index,
                start,
                len,
                own_deployment,
            } => {
                let ahead = self.index().is_none_or(|current| index > current);
                if !(own_deployment && len > 0 && ahead) {
                    // Dropped: nothing is done, not even what the slot
                    // makes due.
                    return;
                }
                self.prepared.retain(|(kept, _, _)| *kept != index);
                self.prepared.push((index, start, start + len));
                self.prepared.sort_unstable();
                while self.prepared.len() > 4 {
                    self.prepared.remove(0);
                }
            }
        }
        // The greatest prepared index whose first slot has passed.
        let due = self
            .prepared
            .iter()
            .filter(|(_, start, _)| *start <= self.now)
            .max()
            .copied();
        if let Some(epoch) = due {
            self.current = Some(epoch);
            self.phase = EpochPhase::Running;
            self.prepared.retain(|(kept, _, _)| *kept > epoch.0);
        }
        // An epoch that ended, the one just installed among them, is held
        // for one epoch length, and then the node stops.
        if let (Some((_, start, end)), EpochPhase::Running | EpochPhase::Overrun { .. }) =
            (self.current, self.phase)
        {
            if self.now >= end + (end - start) {
                self.phase = EpochPhase::Stopped {
                    since: Slot(self.now),
                };
            } else if self.now >= end && self.phase == EpochPhase::Running {
                self.phase = EpochPhase::Overrun { since: Slot(end) };
            }
        }
    }
}

proptest! {
    // For any interleaving of ticks and inputs, valid or not, the index of
    // the node's epoch never decreases, and is at every step the greatest
    // prepared index whose first slot has passed.
    #[test]
    fn the_index_never_decreases_and_is_the_greatest_prepared_one_that_has_started(
        steps in proptest::collection::vec(fed(), 1..80),
    ) {
        let mut state = idle_and_quiet();
        let mut model = Engine::default();
        let mut last = None;
        for step in &steps {
            let event = match *step {
                Fed::Tick(slot) => tick(slot),
                Fed::Inputs { index, start, len, own_deployment } => {
                    let mut registries = cip_snapshot([], []);
                    if !own_deployment {
                        registries.deployment = DeploymentId::from_script_hash([0x0d; 28]);
                    }
                    let mut inputs = cip_inputs(index, registries);
                    inputs.start_slot = Slot(start);
                    inputs.end_slot = Slot(start + len);
                    prepared(inputs)
                }
            };
            prop_assert!(apply(&mut state, event).is_empty(), "nobody to dial");
            model.feed(step);

            let status = state.epoch_status();
            let index = status.index.map(EpochIndex::get);
            prop_assert_eq!(index, model.index(), "after {:?}", step);
            prop_assert!(index >= last, "the index went back after {:?}", step);
            last = index;
            prop_assert_eq!(status.now, Slot(model.now));
            prop_assert_eq!(status.phase, model.phase, "after {:?}", step);
            let in_epoch = matches!(model.phase, EpochPhase::Running | EpochPhase::Overrun { .. });
            prop_assert_eq!(
                state.epoch_context().map(|context| context.index.get()),
                model.index().filter(|_| in_epoch)
            );
        }
    }
}

// ---- the dial retries ------------------------------------------------------

/// The slots, counted from the install, at which the clock's tick made the
/// node dial, over `slots` slots after the install. A pass asks both peers,
/// neither of which ever answers.
fn retry_slots(state: &mut NodeState, installed_at: u64, slots: u64) -> Vec<u64> {
    let mut passes = Vec::new();
    for offset in 1..=slots {
        let effects = beside_catch_up(apply(state, tick(installed_at + offset)));
        if !effects.is_empty() {
            assert_eq!(dialled(state, &effects), ids(1..=2), "offset {offset}");
            passes.push(offset);
        }
    }
    passes
}

// After the install's own pass the node dials again 1, 2, 4, 8 and 16
// slots apart, and then every 30 slots, for as long as the epoch lasts.
#[test]
fn the_dial_pass_is_repeated_at_1_2_4_8_16_and_then_every_30_slots() {
    let mut state = idle();
    let install = enters(&mut state, 1, 2);
    assert_eq!(dialled(&state, &install), ids(1..=2));

    let start = cip_epoch_start(1).0;
    assert_eq!(
        retry_slots(&mut state, start, 160),
        [1, 3, 7, 15, 31, 61, 91, 121, 151]
    );

    // The next install starts over.
    let install = enters(&mut state, 3, 2);
    assert_eq!(dialled(&state, &install), ids(1..=2));
    let start = cip_epoch_start(3).0;
    assert_eq!(retry_slots(&mut state, start, 40), [1, 3, 7, 15, 31]);
}

// The interval after the first retries is the configured one; an interval
// of zero is read as one slot.
#[test]
fn the_interval_of_the_later_dial_passes_is_the_configured_one() {
    let with_interval = |redial_interval_slots: u64| EpochConfig {
        degraded_policy: DegradedPolicy::Hold,
        redial_interval_slots,
        max_hold_epochs: 1,
        pin: None,
    };
    let start = cip_epoch_start(1).0;

    let mut state = state_under(with_interval(5), strategies(None, None, None));
    enters(&mut state, 1, 2);
    assert_eq!(
        retry_slots(&mut state, start, 50),
        [1, 3, 7, 15, 31, 36, 41, 46]
    );

    let mut state = state_under(with_interval(0), strategies(None, None, None));
    enters(&mut state, 1, 2);
    assert_eq!(
        retry_slots(&mut state, start, 35),
        [1, 3, 7, 15, 31, 32, 33, 34, 35]
    );
    // One slot and not none: the pass of a slot is made once, also when
    // the slot is told again or a prepared epoch arrives in it.
    assert!(beside_catch_up(apply(&mut state, tick(start + 35))).is_empty());
    let ahead = cip_inputs(2, topic_snapshot(2));
    assert!(apply(&mut state, prepared(ahead)).is_empty());

    assert_eq!(EpochConfig::default(), with_interval(30));
}

// A pass is due from its slot on and is made once: a tick that repeats a
// slot dials nothing more, and a clock that jumps makes one pass and
// counts the next gap from the slot it jumped to.
#[test]
fn a_dial_pass_is_made_once_and_the_next_is_counted_from_it() {
    let mut state = idle();
    enters(&mut state, 1, 2);
    let start = cip_epoch_start(1).0;

    // The pass due at +1, made at +1; told again, nothing.
    assert_eq!(apply(&mut state, tick(start + 1)).len(), 2);
    assert!(apply(&mut state, tick(start + 1)).is_empty());
    assert!(apply(&mut state, tick(start)).is_empty(), "an earlier slot");

    // The pass due at +3 is made when the clock jumps to +10; the gap of
    // four that follows is counted from there.
    assert_eq!(apply(&mut state, tick(start + 10)).len(), 2);
    for offset in 11..14 {
        assert!(
            apply(&mut state, tick(start + offset)).is_empty(),
            "{offset}"
        );
    }
    assert_eq!(apply(&mut state, tick(start + 14)).len(), 2);
}

// A repeated pass asks the peers whose dial is still pending and leaves a
// held link and a refused peer alone.
#[test]
fn a_repeated_pass_asks_only_the_peers_that_have_not_answered() {
    let (mut state, _) = on_topic(strategies(None, None, None), 3);
    apply(&mut state, accepted(1));
    apply(&mut state, rejected(2));

    let effects = beside_catch_up(apply(&mut state, tick(1)));
    assert_eq!(dialled(&state, &effects), ids([3]));
    assert!(is_linked(&state, 1));
    assert!(holds_nothing_for(&state, 2));
}

// ---- two nodes whose clocks differ -----------------------------------------

/// Symmetric relay strategies for node `n`, which dials nobody and admits
/// every member.
fn quiet_strategies_of(n: u16) -> NodeStrategies {
    let dial = Selection::new(id(n), [0x33; 32])
        .with_symmetric(true)
        .with_pick_count(Some(0));
    let accept = UnifiedAcceptance::new(id(n)).with_symmetric(true);
    NodeStrategies::relay_only(Arc::new(dial), Arc::new(accept)).with_symmetric_edges(true)
}

/// Deliver to `state` every message `effects` send, as sent by node
/// `from`, and return what the state answers.
fn deliver(state: &mut NodeState, from: u16, effects: Vec<Effect>) -> Vec<Effect> {
    let mut answers = Vec::new();
    for effect in effects {
        let Effect::Send { to, message } = effect else {
            panic!("not a send");
        };
        assert_eq!(to, state.self_id, "sent to the other node");
        answers.extend(apply(
            state,
            Event::MessageReceived {
                from: id(from),
                message,
            },
        ));
    }
    answers
}

// A Request for an epoch its recipient has not installed yet is ignored,
// and the dialler's retry succeeds once the recipient has installed the
// epoch. The recipient is behind in two ways: it has installed no epoch at
// all, or it is still in the epoch before.
#[test]
fn a_request_for_an_epoch_not_yet_installed_is_ignored_and_succeeds_after_the_install() {
    for acceptor_in_the_epoch_before in [false, true] {
        let mut dialler = idle();
        let mut acceptor = cip_state(1, quiet_strategies_of(1));
        if acceptor_in_the_epoch_before {
            assert!(cip_install(&mut acceptor, 0, topic_snapshot(1)).is_empty());
        }

        // The dialler's clock is ahead: it installs epoch 1 and asks.
        let asked = cip_install(&mut dialler, 1, topic_snapshot(1));
        assert_eq!(dialled(&dialler, &asked), ids([1]));
        let before = snapshot(&acceptor);
        assert!(deliver(&mut acceptor, NODE, asked).is_empty());
        assert_eq!(snapshot(&acceptor), before, "ignored, and nothing kept");
        assert_eq!(
            dialler.upstream.get(&link_key(1)),
            Some(&LinkState::AwaitingAccept)
        );

        // The acceptor reaches the boundary a slot later.
        assert!(cip_install(&mut acceptor, 1, topic_snapshot(1)).is_empty());

        // The dialler's first retry, one slot after its install.
        let retried = apply(&mut dialler, tick(cip_epoch_start(1).0 + 1));
        assert_eq!(dialled(&dialler, &retried), ids([1]));
        let answer = deliver(&mut acceptor, NODE, retried);
        assert_eq!(
            link_sends(&acceptor, &answer),
            vec![(id(NODE), Act::Accepted.action())]
        );
        assert!(deliver(&mut dialler, 1, answer).is_empty());

        assert!(is_linked(&dialler, 1));
        let held = LinkKey::new(topic_t(), id(NODE), LinkKind::Relay);
        assert_eq!(acceptor.upstream.get(&held), Some(&LinkState::Active));
        assert_eq!(acceptor.downstream.get(&held), Some(&LinkState::Active));
    }
}

// A link message signed in the epoch before an install changes nothing
// after it and is not reported, whatever its action: the index it carries
// is no longer the node's. In the same state the message of the node's
// epoch does change something.
#[test]
fn a_link_message_of_the_epoch_before_an_install_changes_nothing_after_it() {
    for act in ACTS {
        // The state in which a message of `act` from node 1 changes
        // something, taken into epoch 1.
        let mut state = primed(act);
        enters(&mut state, 1, 3);
        if act == Act::Terminated {
            apply(&mut state, valid_at(1, 1, Act::Request));
            assert!(is_linked(&state, 1));
        }
        let before = snapshot(&state);

        let earlier = delivered(1, link_message(1, act.action(), &Binding::valid()));
        assert!(apply(&mut state, earlier).is_empty(), "{act:?}");
        assert_eq!(snapshot(&state), before, "{act:?}");

        let effects = apply(&mut state, valid_at(1, 1, act));
        assert_ne!(snapshot(&state), before, "{act:?}");
        if act == Act::Request {
            assert!(is_reply(&state, &effects, 1, Act::Accepted));
        }
    }
}

// ---- the two registry modes ------------------------------------------------

/// The four kinds of event a state fed by snapshots ignores, in the forms
/// that would change a state fed by the streams.
fn stream_events() -> Vec<(&'static str, Event)> {
    let registry = |event| Event::TopicRegistryUpdate(event);
    let membership = |event| Event::MembershipUpdate(event);
    let topics =
        |fills: &[u8]| -> BTreeSet<TopicId> { fills.iter().copied().map(other_topic).collect() };
    vec![
        // The stream reads no publishers as an open topic.
        (
            "the topic registered again with no publishers",
            registry(TopicRegistryEvent::Registered {
                topic: topic_t(),
                publishers: BTreeSet::new(),
            }),
        ),
        (
            "the topic registered again for one key",
            registry(TopicRegistryEvent::Registered {
                topic: topic_t(),
                publishers: BTreeSet::from([key(1)]),
            }),
        ),
        (
            "another topic registered",
            registry(TopicRegistryEvent::Registered {
                topic: other_topic(0x78),
                publishers: BTreeSet::new(),
            }),
        ),
        (
            "a publisher added",
            registry(TopicRegistryEvent::PublishersChanged {
                topic: topic_t(),
                added: BTreeSet::from([key(1)]),
                removed: BTreeSet::new(),
            }),
        ),
        (
            "the topic removed",
            registry(TopicRegistryEvent::Removed { topic: topic_t() }),
        ),
        (
            "a node joins the topic",
            membership(MembershipEvent::Joined {
                node: id(9),
                topics: topics(&[0x77]),
            }),
        ),
        (
            "the node's own entry lists other topics",
            membership(MembershipEvent::Joined {
                node: id(NODE),
                topics: topics(&[0x78]),
            }),
        ),
        (
            "a member leaves the topic",
            membership(MembershipEvent::TopicsChanged {
                node: id(1),
                added: BTreeSet::new(),
                removed: topics(&[0x77]),
            }),
        ),
        (
            "the node leaves the topic",
            membership(MembershipEvent::TopicsChanged {
                node: id(NODE),
                added: BTreeSet::new(),
                removed: topics(&[0x77]),
            }),
        ),
        (
            "a member's entry is gone",
            membership(MembershipEvent::Left { node: id(2) }),
        ),
        (
            "the node's own entry is gone",
            membership(MembershipEvent::Left { node: id(NODE) }),
        ),
        ("the readiness signal", Event::Synced),
        ("an epoch nonce", Event::Epoch { nonce: 9 }),
    ]
}

/// The snapshot in which the topic is restricted to nobody and the nodes
/// `0..=3` are active on it.
fn closed_topic_snapshot() -> RegistrySnapshot {
    cip_snapshot(
        (0..=3).map(|n| (id(n), cip_active([topic_t()]))),
        [(
            topic_t(),
            topic_record(PublicationPolicy::Restricted(BTreeSet::new()), 1, None),
        )],
    )
}

// A state fed by snapshots ignores the four events of the registry
// streams: none changes it or has an effect, in an epoch with links, an
// admission, a refusal and selections that the prototype's folds would
// touch.
#[test]
fn a_cip_state_ignores_the_events_of_the_registry_streams() {
    for (what, event) in stream_events() {
        let mut state = cip_state(NODE, picking(1..=2, Some(1)));
        cip_install(&mut state, 0, closed_topic_snapshot());
        apply(&mut state, accepted(1));
        apply(&mut state, rejected(2));
        apply(&mut state, request(3));
        assert_eq!(admitted(&state), ids([3]), "fixture");
        assert_eq!(state.refused_dials.len(), 1, "fixture");
        let before = snapshot(&state);

        assert!(apply(&mut state, event).is_empty(), "{what}");
        assert_eq!(snapshot(&state), before, "{what}");
    }
}

// The topic a snapshot states as restricted to nobody stays so whatever
// the registry stream says of it: after a `Registered` event with no
// publishers, which the stream reads as an open topic, still nobody may
// publish on it.
#[test]
fn a_registered_event_does_not_open_a_topic_the_snapshot_restricts_to_nobody() {
    let mut state = idle_and_quiet();
    cip_install(&mut state, 0, closed_topic_snapshot());
    let nobody = |state: &mut NodeState| {
        for n in 0..=3 {
            assert_eq!(
                state.publisher_standing(&topic_t(), &key(n)),
                Standing::NotInSnapshot,
                "{n}"
            );
        }
        let message = published(1, topic_t(), 0);
        assert_eq!(
            publish_message(state, message).0,
            Err(DropCause::PublisherNotAuthorized)
        );
    };
    nobody(&mut state);

    let opened = Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
        topic: topic_t(),
        publishers: BTreeSet::new(),
    });
    assert!(apply(&mut state, opened).is_empty());
    nobody(&mut state);
    assert_eq!(
        state
            .registered_topics
            .get(&topic_t())
            .map(TopicEntry::policy),
        Some(&PublicationPolicy::Restricted(BTreeSet::new()))
    );

    // The control: the same event opens the topic of a prototype state.
    let mut prototype = node_state("self", HashSet::new());
    prototype.registered_topics.insert(
        topic("t1"),
        TopicEntry::from_policy(PublicationPolicy::Restricted(BTreeSet::new())),
    );
    apply(&mut prototype, reg_open("t1"));
    assert_eq!(
        prototype.publisher_standing(&topic("t1"), &pk(b"anyone")),
        Standing::Authorised
    );
}

// The readiness signal and the membership stream do not make a node that
// has installed no epoch ready, subscribed or dialling.
#[test]
fn the_registry_streams_do_not_bring_an_idle_cip_state_into_an_epoch() {
    let mut state = idle();
    let before = snapshot(&state);
    for (what, event) in stream_events() {
        assert!(apply(&mut state, event).is_empty(), "{what}");
    }
    assert!(apply(&mut state, Event::Heartbeat).is_empty());
    assert_eq!(snapshot(&state), before);
    assert!(!state.is_synced());
    assert_eq!(state.epoch_context(), None);
}

// A state fed by the registry streams ignores the slot clock, the
// prepared epochs, the tip view and the chain reader's status: none
// changes it or has an effect, and the node's epoch stays the one of its
// nonce.
#[test]
fn a_prototype_state_ignores_the_four_events_of_the_epoch_engine() {
    let mut state = node_state("self", HashSet::from([topic("t1")]));
    apply(&mut state, membership_joined("self", ["t1"]));
    apply(&mut state, membership_joined("b", ["t1"]));
    let dial = apply(&mut state, Event::Synced);
    assert_eq!(request_sends(&dial, "self").len(), 1, "fixture");
    let before = snapshot(&state);

    // Inputs a CIP-profile state would install on arrival, and inputs of
    // whatever deployment.
    let mut elsewhere = topic_snapshot(2);
    elsewhere.deployment = DeploymentId::from_script_hash([0; 28]);
    let events = [
        tick(0),
        tick(1),
        tick(1_000),
        prepared(cip_inputs(0, topic_snapshot(2))),
        prepared(cip_inputs(1, elsewhere)),
        tick(u64::MAX),
        tip_view([(0, revoking(topic_t(), 1..=2))]),
        chain(ChainStatus::SnapshotDiverged {
            epoch: EpochIndex::ZERO,
        }),
        chain(ChainStatus::ParameterUnreadable {
            epoch: EpochIndex::new(1),
        }),
        chain(ChainStatus::Unavailable {
            reason: "unreachable".to_owned(),
        }),
    ];
    for event in events {
        assert!(apply(&mut state, event).is_empty());
        assert_eq!(snapshot(&state), before);
    }
    assert_eq!(state.epoch_context(), Some(&EpochContext::prototype(0)));
    assert_eq!(state.epoch_status().now, Slot(0));

    // The heartbeat is the prototype's dial tick as it was.
    let again = apply(&mut state, Event::Heartbeat);
    assert_eq!(request_sends(&again, "self").len(), 1);
}

// ---- degraded mode ---------------------------------------------------------
//
// The node's epoch is the fixtures' epoch 0, slots 0 to 99: its end slot,
// the first slot of epoch 1, is `END`. Nothing is prepared after it unless
// a test prepares it.

/// The slot after the last of the fixtures' epoch 0.
const END: u64 = 100;

/// The engine settings that hold the topology of an ended epoch for
/// `max_hold_epochs` epoch lengths.
fn holding(max_hold_epochs: u64) -> EpochConfig {
    EpochConfig {
        degraded_policy: DegradedPolicy::Hold,
        redial_interval_slots: 30,
        max_hold_epochs,
        pin: None,
    }
}

/// The engine settings that stop the node at the end of its epoch when no
/// next epoch can be installed.
fn stopping() -> EpochConfig {
    EpochConfig {
        degraded_policy: DegradedPolicy::Stop,
        ..EpochConfig::default()
    }
}

/// The chain reader's status as it hands it to the state.
fn chain(status: ChainStatus) -> Event {
    Event::ChainStatus(status)
}

/// A state for the node under test under `config`, in epoch 0 on the topic
/// with the peers 1 to 3, all of which it dialled: node 1 accepted, so the
/// two hold their link; the dials of nodes 2 and 3 are pending.
fn linked_under(config: EpochConfig) -> NodeState {
    let mut state = state_under(config, strategies(None, None, None));
    let dial = enters(&mut state, 0, 3);
    assert_eq!(dialled(&state, &dial), ids(1..=3), "fixture");
    assert!(apply(&mut state, accepted(1)).is_empty(), "fixture");
    assert!(is_linked(&state, 1), "fixture");
    state
}

/// The phase the node reports.
fn phase_of(state: &NodeState) -> EpochPhase {
    state.epoch_status().phase
}

/// Whether the node holds no link and no pending dial, in either
/// direction.
fn holds_no_link(state: &NodeState) -> bool {
    state.upstream.is_empty() && state.downstream.is_empty()
}

/// Require that the node stopped at `since`: it is in no epoch, holds no
/// link, and still reports the epoch it installed last. What it read from
/// that epoch's snapshot (its subscriptions, the topic's members, its
/// readiness) is kept.
fn is_stopped_at(state: &NodeState, since: u64, what: &str) {
    assert_eq!(
        phase_of(state),
        EpochPhase::Stopped { since: Slot(since) },
        "{what}"
    );
    assert_eq!(state.epoch_context(), None, "{what}");
    assert!(holds_no_link(state), "{what}");
    assert_eq!(index_of(state), Some(0), "{what}");
    assert!(state.subscriptions.contains(&topic_t()), "{what}");
    assert_eq!(
        state.candidates.get(&topic_t()),
        Some(&Arc::new(ids(0..=3)))
    );
    assert!(state.is_synced(), "{what}");
}

// When the epoch's end slot comes and nothing is prepared, the node goes
// to `Overrun` and keeps its epoch: the index, the link it holds, the dial
// retries and the message path. The phase counts from the end slot also
// when the clock jumps past it.
#[test]
fn overrun_at_the_end_slot_when_nothing_is_prepared() {
    let mut state = linked_under(EpochConfig::default());
    for slot in 1..END {
        apply(&mut state, tick(slot));
    }
    assert_eq!(phase_of(&state), EpochPhase::Running);

    assert!(apply(&mut state, tick(END)).is_empty());
    assert_eq!(phase_of(&state), EpochPhase::Overrun { since: Slot(END) });
    assert_eq!(state.epoch_context().map(|c| c.index.get()), Some(0));
    assert!(is_linked(&state, 1));

    // The retries of the epoch go on: the pass due 121 slots after the
    // install asks the two peers whose dial is pending.
    for slot in END + 1..END + 21 {
        assert!(apply(&mut state, tick(slot)).is_empty(), "slot {slot}");
    }
    let effects = apply(&mut state, tick(END + 21));
    assert_eq!(dialled(&state, &effects), ids(2..=3));

    // The message path takes a message on the held link.
    let (outcome, _) = receive_message(&mut state, id(1), published(1, topic_t(), 0));
    assert_eq!(outcome, Ok(()));
    assert_eq!(phase_of(&state), EpochPhase::Overrun { since: Slot(END) });

    // A clock that jumps past the end slot: the phase still counts from
    // the end slot.
    let mut state = linked_under(EpochConfig::default());
    apply(&mut state, tick(50));
    apply(&mut state, tick(END + 30));
    assert_eq!(phase_of(&state), EpochPhase::Overrun { since: Slot(END) });
}

// Under the default policy the node keeps the topology of its ended epoch
// for `max_hold_epochs` epoch lengths and then stops: it clears its links
// and is in no epoch. With no epoch length to hold, it stops at the end
// slot; a clock that jumps past the limit stops it at once; a hold that
// the slots cannot express is held without end.
#[test]
fn stopped_after_max_hold_epochs() {
    for hold in [1, 2, 3] {
        let what = format!("held for {hold}");
        let limit = END + hold * 100;
        let mut state = linked_under(holding(hold));
        apply(&mut state, tick(limit - 1));
        assert_eq!(
            phase_of(&state),
            EpochPhase::Overrun { since: Slot(END) },
            "{what}"
        );
        assert!(is_linked(&state, 1), "{what}");

        assert!(apply(&mut state, tick(limit)).is_empty(), "{what}");
        is_stopped_at(&state, limit, &what);
    }

    let mut state = linked_under(holding(0));
    apply(&mut state, tick(END - 1));
    assert_eq!(phase_of(&state), EpochPhase::Running);
    assert!(apply(&mut state, tick(END)).is_empty());
    is_stopped_at(&state, END, "held for none");

    // From inside the epoch to beyond the limit in one tick: the node does
    // not hold for a slot past the limit.
    let mut state = linked_under(holding(1));
    apply(&mut state, tick(50));
    assert!(apply(&mut state, tick(END + 150)).is_empty());
    is_stopped_at(&state, END + 150, "a jump past the limit");

    let mut state = linked_under(holding(u64::MAX));
    apply(&mut state, tick(u64::MAX));
    assert_eq!(phase_of(&state), EpochPhase::Overrun { since: Slot(END) });
}

// Under the `Stop` policy the node stops at the end of its epoch when
// nothing is prepared, and not before.
#[test]
fn the_stop_policy_stops_the_node_at_the_end_of_its_epoch() {
    let mut state = linked_under(stopping());
    apply(&mut state, tick(END - 1));
    assert_eq!(phase_of(&state), EpochPhase::Running);
    assert!(is_linked(&state, 1));

    assert!(apply(&mut state, tick(END)).is_empty());
    is_stopped_at(&state, END, "stop policy");

    // The control: an epoch prepared in time is installed at the end slot,
    // whatever the policy.
    let mut state = linked_under(stopping());
    apply(&mut state, prepared(cip_inputs(1, topic_snapshot(3))));
    let effects = apply(&mut state, tick(END));
    assert_eq!(phase_of(&state), EpochPhase::Running);
    assert_eq!(index_of(&state), Some(1));
    assert_eq!(dialled(&state, &effects), ids(1..=3));
}

// A stopped node takes no part, although it is ready, subscribed and knows
// the topic's members: neither the clock nor a heartbeat makes it dial, it
// remembers no pick, it answers no link message of the epoch it was in,
// and its acceptance point refuses.
#[test]
fn a_stopped_node_dials_nobody_and_answers_no_link_message() {
    let mut state = linked_under(stopping());
    apply(&mut state, tick(END));
    is_stopped_at(&state, END, "fixture");
    // The control: there is somebody to dial.
    assert_eq!(
        state.connection_strategy.expected_links(&state.view()),
        BTreeSet::from([1, 2, 3].map(|n| (id(n), topic_t())))
    );
    let before = snapshot(&state);

    for slot in END + 1..END + 61 {
        assert!(apply(&mut state, tick(slot)).is_empty(), "slot {slot}");
        assert!(
            apply(&mut state, Event::Heartbeat).is_empty(),
            "slot {slot}"
        );
    }
    for act in ACTS {
        assert!(apply(&mut state, valid_at(0, 1, act)).is_empty(), "{act:?}");
    }
    assert_eq!(snapshot(&state), before.with_clock_at(Slot(END + 60)));

    let message = published(1, topic_t(), 0);
    let hash = state
        .profile
        .message_hash(&message.plain)
        .expect("a CIP form");
    let mut effects = Vec::new();
    let refused = accept(
        &mut state,
        &message,
        hash,
        Origin::Local,
        DeliverySource::Publish,
        &mut effects,
    );
    assert_eq!(refused, Err(AcceptRefusal::NotParticipating));
    assert!(effects.is_empty());
}

// Inputs that arrive after their epoch has ended are installed, and the
// rule for an ended epoch applies to them at once: under the `Stop`
// policy, or past the end of the hold, the node stops in the same
// transition and asks nobody for a link; within the hold it is in
// `Overrun` and makes its first dial pass.
#[test]
fn inputs_of_an_epoch_that_has_ended_are_held_or_stopped_at_once() {
    // Epoch 2 covers the slots 200 to 299.
    for (config, at, expected) in [
        (
            stopping(),
            3 * END + 50,
            EpochPhase::Stopped { since: Slot(350) },
        ),
        (
            holding(1),
            3 * END + 50,
            EpochPhase::Overrun { since: Slot(300) },
        ),
        (
            holding(1),
            4 * END + 50,
            EpochPhase::Stopped { since: Slot(450) },
        ),
    ] {
        let what = format!("{config:?} at {at}");
        let mut state = linked_under(config);
        apply(&mut state, tick(at));
        assert!(
            matches!(phase_of(&state), EpochPhase::Stopped { .. }),
            "{what}: fixture"
        );

        let effects = apply(&mut state, prepared(cip_inputs(2, topic_snapshot(3))));
        assert_eq!(index_of(&state), Some(2), "{what}");
        assert_eq!(phase_of(&state), expected, "{what}");
        if matches!(expected, EpochPhase::Stopped { .. }) {
            assert!(effects.is_empty(), "{what}");
            assert!(holds_no_link(&state), "{what}");
            assert_eq!(state.epoch_context(), None, "{what}");
        } else {
            assert_eq!(dialled(&state, &effects), ids(1..=3), "{what}");
            assert_eq!(state.epoch_context().map(|c| c.index.get()), Some(2));
        }
    }
}

/// The two statuses with which the chain reader says that the epoch
/// `epoch` cannot be prepared.
fn unreadable(epoch: u64) -> [ChainStatus; 2] {
    let epoch = EpochIndex::new(epoch);
    [
        ChainStatus::ParameterUnreadable { epoch },
        ChainStatus::ScheduleInconsistent { epoch },
    ]
}

// When the reader says that the next epoch's parameters cannot be read, or
// that its schedule is inconsistent, the node finishes its epoch and stops
// at its end, under the policy that would otherwise hold. It is told the
// status and stores it; until the end slot nothing else changes.
#[test]
fn parameter_unreadable_and_schedule_inconsistent_stop_the_node_at_the_end_of_its_epoch() {
    for status in unreadable(1) {
        let what = format!("{status:?}");
        let mut state = linked_under(holding(5));
        apply(&mut state, tick(50));
        let before = snapshot(&state);
        assert!(
            apply(&mut state, chain(status.clone())).is_empty(),
            "{what}"
        );
        assert_eq!(
            snapshot(&state),
            before.with_chain(status.clone()),
            "{what}"
        );

        apply(&mut state, tick(END - 1));
        assert_eq!(phase_of(&state), EpochPhase::Running, "{what}");
        assert!(is_linked(&state, 1), "{what}");
        assert!(apply(&mut state, tick(END)).is_empty(), "{what}");
        is_stopped_at(&state, END, &what);
        assert_eq!(state.epoch_status().chain, Some(status), "{what}");
    }

    // Told while the node holds an ended epoch, the status stops it at
    // once.
    for status in unreadable(1) {
        let what = format!("{status:?} in overrun");
        let mut state = linked_under(holding(5));
        apply(&mut state, tick(END + 10));
        assert!(matches!(phase_of(&state), EpochPhase::Overrun { .. }));
        assert!(apply(&mut state, chain(status)).is_empty(), "{what}");
        is_stopped_at(&state, END + 10, &what);
    }

    // The control: a status that names the epoch the node is in, or an
    // earlier one, is not about the next epoch, and the node holds.
    for status in unreadable(0) {
        let what = format!("{status:?} of the current epoch");
        let mut state = linked_under(holding(5));
        apply(&mut state, chain(status));
        apply(&mut state, tick(END));
        assert_eq!(
            phase_of(&state),
            EpochPhase::Overrun { since: Slot(END) },
            "{what}"
        );
    }

    // A report of the current epoch after one of the next does not undo
    // the first: the node still stops at its end.
    for (next, current) in unreadable(1).into_iter().zip(unreadable(0)) {
        let what = format!("{next:?} then {current:?}");
        let mut state = linked_under(holding(5));
        apply(&mut state, chain(next));
        apply(&mut state, chain(current));
        apply(&mut state, tick(END));
        is_stopped_at(&state, END, &what);
    }

    // A later epoch than the next: the next one, prepared, is installed
    // and run, and the node stops at its end. The epoch named, prepared
    // before the status, is let go and not installed.
    for status in unreadable(2) {
        let what = format!("{status:?} of the epoch after the next");
        let mut state = linked_under(holding(5));
        apply(&mut state, prepared(cip_inputs(1, topic_snapshot(3))));
        apply(&mut state, prepared(cip_inputs(2, topic_snapshot(3))));
        apply(&mut state, chain(status));
        apply(&mut state, tick(END));
        assert_eq!(phase_of(&state), EpochPhase::Running, "{what}");
        assert_eq!(index_of(&state), Some(1), "{what}");
        apply(&mut state, tick(2 * END));
        assert_eq!(
            phase_of(&state),
            EpochPhase::Stopped {
                since: Slot(2 * END)
            },
            "{what}"
        );
        assert!(holds_no_link(&state), "{what}");
    }
}

// When the reader says that a prepared epoch cannot be prepared, the
// inputs held for it, and for every later epoch, were built before the
// reader re-checked the epoch, and are let go: the node does not derive a
// topology for an epoch whose parameters the reader cannot read. It stops
// at the end of its own epoch. Inputs the reader sends for the epoch after
// the status are kept and installed.
#[test]
fn an_unreadable_status_lets_the_prepared_epochs_from_the_one_named_go() {
    for status in unreadable(1) {
        let what = format!("{status:?}");
        let mut state = linked_under(holding(5));
        apply(&mut state, prepared(cip_inputs(1, topic_snapshot(3))));
        apply(&mut state, prepared(cip_inputs(2, topic_snapshot(3))));
        apply(&mut state, tick(50));
        apply(&mut state, chain(status.clone()));
        assert_eq!(narrowed_epochs(&state), [0], "{what}");

        apply(&mut state, tick(END));
        is_stopped_at(&state, END, &what);
        apply(&mut state, tick(2 * END));
        is_stopped_at(&state, END, &what);

        // Sent again after the status, the inputs are installed in their
        // turn, and the node is no longer bound to stop.
        let mut state = linked_under(holding(5));
        apply(&mut state, prepared(cip_inputs(1, topic_snapshot(3))));
        apply(&mut state, tick(50));
        apply(&mut state, chain(status));
        apply(&mut state, prepared(cip_inputs(1, topic_snapshot(3))));
        apply(&mut state, tick(END));
        assert_eq!(index_of(&state), Some(1), "{what}");
        apply(&mut state, tick(2 * END));
        assert_eq!(
            phase_of(&state),
            EpochPhase::Overrun {
                since: Slot(2 * END)
            },
            "{what}"
        );
    }
}

// When the reader says that the snapshot of the epoch the node is in has
// changed, the node stops at once, in the middle of the epoch or while it
// holds an ended one. Said of an epoch the node neither is in nor
// prepared, the status is stored and changes nothing else.
#[test]
fn snapshot_diverged_for_the_current_epoch_stops_the_node_at_once() {
    let diverged = |epoch: u64| ChainStatus::SnapshotDiverged {
        epoch: EpochIndex::new(epoch),
    };
    let mut state = linked_under(EpochConfig::default());
    apply(&mut state, tick(40));
    assert!(apply(&mut state, chain(diverged(0))).is_empty());
    is_stopped_at(&state, 40, "running");
    assert_eq!(state.epoch_status().chain, Some(diverged(0)));

    let mut state = linked_under(EpochConfig::default());
    apply(&mut state, tick(END + 7));
    assert!(apply(&mut state, chain(diverged(0))).is_empty());
    is_stopped_at(&state, END + 7, "in overrun");

    // Told again, the node stays stopped from when it stopped.
    apply(&mut state, tick(END + 9));
    assert!(apply(&mut state, chain(diverged(0))).is_empty());
    is_stopped_at(&state, END + 7, "told again");

    // An epoch the node does not know: the prepared one is installed in
    // its turn.
    let mut state = linked_under(EpochConfig::default());
    apply(&mut state, prepared(cip_inputs(1, topic_snapshot(3))));
    apply(&mut state, tick(40));
    let before = snapshot(&state);
    assert!(apply(&mut state, chain(diverged(7))).is_empty());
    assert_eq!(snapshot(&state), before.with_chain(diverged(7)));
    apply(&mut state, tick(END));
    assert_eq!(index_of(&state), Some(1));
    assert_eq!(phase_of(&state), EpochPhase::Running);

    // A node in no epoch has no snapshot that could have changed.
    let mut state = idle();
    let before = snapshot(&state);
    assert!(apply(&mut state, chain(diverged(0))).is_empty());
    assert_eq!(snapshot(&state), before.with_chain(diverged(0)));
}

// When the reader says that the snapshot of a prepared epoch has changed,
// the prepared inputs were built from history that is no longer the
// confirmed one, and the reader sends no rebuilt inputs after the status.
// They are let go: the node is not stopped, finishes its epoch and, at its
// end slot, holds it or stops as if nothing had been prepared. Inputs the
// reader sends for the epoch afterwards are kept and installed as any.
#[test]
fn snapshot_diverged_for_a_prepared_epoch_lets_it_go() {
    let diverged = |epoch: u64| ChainStatus::SnapshotDiverged {
        epoch: EpochIndex::new(epoch),
    };
    for (told_at, config, expected) in [
        (40, holding(1), EpochPhase::Overrun { since: Slot(END) }),
        (
            END - 1,
            holding(1),
            EpochPhase::Overrun { since: Slot(END) },
        ),
        (40, stopping(), EpochPhase::Stopped { since: Slot(END) }),
    ] {
        let what = format!("told at {told_at} under {config:?}");
        let mut state = linked_under(config);
        apply(&mut state, prepared(cip_inputs(1, topic_snapshot(3))));
        apply(&mut state, prepared(cip_inputs(2, topic_snapshot(3))));
        apply(&mut state, tick(told_at));
        let before = snapshot(&state);
        assert!(apply(&mut state, chain(diverged(1))).is_empty(), "{what}");
        assert_eq!(snapshot(&state), before.with_chain(diverged(1)), "{what}");
        assert_eq!(narrowed_epochs(&state), [0, 2], "{what}");

        apply(&mut state, tick(END));
        assert_eq!(index_of(&state), Some(0), "{what}");
        assert_eq!(phase_of(&state), expected, "{what}");

        // Epoch 2, of which nothing was said, is installed in its turn.
        apply(&mut state, tick(2 * END));
        assert_eq!(index_of(&state), Some(2), "{what}");
        assert_eq!(phase_of(&state), EpochPhase::Running, "{what}");
    }

    // Inputs for the epoch that arrive after the status are kept.
    let mut state = linked_under(holding(1));
    apply(&mut state, prepared(cip_inputs(1, topic_snapshot(3))));
    apply(&mut state, tick(40));
    apply(&mut state, chain(diverged(1)));
    apply(&mut state, prepared(cip_inputs(1, topic_snapshot(2))));
    let effects = apply(&mut state, tick(END));
    assert_eq!(index_of(&state), Some(1));
    assert_eq!(dialled(&state, &effects), ids(1..=2));

    // A stopped node lets the prepared epoch go as well.
    let mut state = linked_under(stopping());
    apply(&mut state, tick(END));
    apply(&mut state, prepared(cip_inputs(2, topic_snapshot(3))));
    apply(&mut state, chain(diverged(2)));
    apply(&mut state, tick(2 * END));
    is_stopped_at(&state, END, "stopped");
}

// The statuses that say how the reader is doing and nothing about an
// epoch are stored, and change nothing else: in the epoch, while it is
// held, and before the first.
#[test]
fn the_other_chain_statuses_are_stored_and_change_nothing_else() {
    let statuses = [
        ChainStatus::Healthy { horizon: horizon() },
        ChainStatus::Unavailable {
            reason: "connection refused".to_owned(),
        },
        ChainStatus::DeepRollback { height: 12 },
    ];
    for at in [None, Some(40), Some(END + 3)] {
        for status in statuses.clone() {
            let mut state = match at {
                None => idle(),
                Some(slot) => {
                    let mut state = linked_under(EpochConfig::default());
                    apply(&mut state, tick(slot));
                    state
                }
            };
            let before = snapshot(&state);
            assert!(apply(&mut state, chain(status.clone())).is_empty());
            assert_eq!(snapshot(&state), before.with_chain(status), "{at:?}");
        }
    }
}

// A stopped node resumes with the next epoch it can install, whatever
// stopped it: it installs the epoch, dials its members and is in it.
#[test]
fn a_stopped_node_resumes_at_the_next_install() {
    /// What brings a node in epoch 0 to stop.
    type Stopping = fn(&mut NodeState);
    let ways: [(&str, EpochConfig, Stopping); 4] = [
        ("the stop policy", stopping(), |state| {
            apply(state, tick(END));
        }),
        ("the hold expired", holding(1), |state| {
            apply(state, tick(2 * END));
        }),
        ("the next epoch unreadable", holding(5), |state| {
            apply(
                state,
                chain(ChainStatus::ParameterUnreadable {
                    epoch: EpochIndex::new(1),
                }),
            );
            apply(state, tick(END));
        }),
        ("the snapshot diverged", holding(5), |state| {
            apply(state, tick(40));
            apply(
                state,
                chain(ChainStatus::SnapshotDiverged {
                    epoch: EpochIndex::ZERO,
                }),
            );
        }),
    ];
    for (what, config, stop) in ways {
        let mut state = linked_under(config);
        stop(&mut state);
        assert!(
            matches!(phase_of(&state), EpochPhase::Stopped { .. }),
            "{what}"
        );

        // Inputs of an epoch whose first slot has not come wait for it.
        assert!(
            apply(&mut state, prepared(cip_inputs(3, topic_snapshot(2)))).is_empty(),
            "{what}"
        );
        assert!(
            matches!(phase_of(&state), EpochPhase::Stopped { .. }),
            "{what}"
        );
        let effects = apply(&mut state, tick(3 * END));
        assert_eq!(phase_of(&state), EpochPhase::Running, "{what}");
        assert_eq!(index_of(&state), Some(3), "{what}");
        assert_eq!(
            state.epoch_context().map(|c| c.index.get()),
            Some(3),
            "{what}"
        );
        assert_eq!(dialled(&state, &effects), ids(1..=2), "{what}");

        // A link of the new epoch is made as in any epoch.
        apply(&mut state, valid_at(3, 1, Act::Accepted));
        assert!(is_linked(&state, 1), "{what}");
    }

    // Inputs that arrive after their first slot are installed on arrival.
    let mut state = linked_under(stopping());
    apply(&mut state, tick(END));
    apply(&mut state, tick(2 * END + 30));
    let effects = apply(&mut state, prepared(cip_inputs(2, topic_snapshot(3))));
    assert_eq!(phase_of(&state), EpochPhase::Running);
    assert_eq!(dialled(&state, &effects), ids(1..=3));
}

// What the node reports while its epoch runs, while it holds it, and once
// it stopped: the slots it has held the ended epoch for, and the reader's
// status as it last said it.
#[test]
fn epoch_status_reports_overrun_slots_and_the_chain_status() {
    let mut state = linked_under(holding(1));
    let digest = topic_snapshot(3).digest;
    apply(&mut state, tick(50));
    let running = EpochStatus {
        phase: EpochPhase::Running,
        index: Some(EpochIndex::ZERO),
        start_slot: Some(Slot(0)),
        end_slot: Some(Slot(END)),
        snapshot_digest: Some(digest),
        now: Slot(50),
        overrun_slots: None,
        chain: None,
        frozen: None,
    };
    assert_eq!(state.epoch_status(), running);

    let healthy = ChainStatus::Healthy { horizon: horizon() };
    apply(&mut state, chain(healthy.clone()));
    let unavailable = ChainStatus::Unavailable {
        reason: "timed out".to_owned(),
    };
    apply(&mut state, chain(unavailable.clone()));
    assert_eq!(
        state.epoch_status(),
        EpochStatus {
            chain: Some(unavailable.clone()),
            ..running.clone()
        },
        "the last status replaces the one before"
    );

    for (slot, held) in [(END, 0), (END + 1, 1), (END + 37, 37), (2 * END - 1, 99)] {
        apply(&mut state, tick(slot));
        assert_eq!(
            state.epoch_status(),
            EpochStatus {
                phase: EpochPhase::Overrun { since: Slot(END) },
                now: Slot(slot),
                overrun_slots: Some(held),
                chain: Some(unavailable.clone()),
                ..running.clone()
            },
            "slot {slot}"
        );
    }

    apply(&mut state, tick(2 * END));
    apply(&mut state, chain(healthy.clone()));
    assert_eq!(
        state.epoch_status(),
        EpochStatus {
            phase: EpochPhase::Stopped {
                since: Slot(2 * END)
            },
            now: Slot(2 * END),
            overrun_slots: None,
            chain: Some(healthy),
            ..running
        }
    );
}

// ---- the narrowing at the chain tip ----------------------------------------

/// A confirmed block of the reader's, for a tip view or a status.
fn horizon() -> BlockRef {
    BlockRef {
        height: 1,
        slot: Slot(7),
        hash: [0xb1; 32],
    }
}

/// The chain reader's tip view that gives each listed epoch these
/// narrowings.
fn tip_view(epochs: impl IntoIterator<Item = (u64, Narrowings)>) -> Event {
    Event::TipView(Box::new(TipView {
        horizon: horizon(),
        narrowings: epochs
            .into_iter()
            .map(|(index, narrowings)| (EpochIndex::new(index), Arc::new(narrowings)))
            .collect(),
    }))
}

/// A topic restricted to the nodes numbered `listed`.
fn restricted(listed: impl IntoIterator<Item = u16>) -> PublicationPolicy {
    PublicationPolicy::Restricted(listed.into_iter().map(key).collect())
}

/// The narrowing of a topic after the chain confirmed these policy states
/// of it, as the reader accumulates it.
fn narrowed_by(states: &[PublicationPolicy]) -> TipNarrowing {
    let mut narrowing = TipNarrowing::default();
    for policy in states {
        narrowing.observe(policy);
    }
    narrowing
}

/// The narrowings in which `topic` was confirmed as restricted to the nodes
/// numbered `listed`, and no other topic changed.
fn revoking(topic: TopicId, listed: impl IntoIterator<Item = u16>) -> Narrowings {
    Narrowings::from([(topic, narrowed_by(&[restricted(listed)]))])
}

/// The standing of each of the nodes numbered `keys` on `topic`.
fn standings(
    state: &NodeState,
    topic: &TopicId,
    keys: impl IntoIterator<Item = u16>,
) -> Vec<Standing> {
    keys.into_iter()
        .map(|n| state.publisher_standing(topic, &key(n)))
        .collect()
}

use Standing::{Authorised as Ok_, NotInSnapshot as Out, RevokedAtTip as Rev};

/// The epochs whose narrowings the engine holds. What the reader can make
/// a state hold is bounded: the narrowings of the current epoch and the
/// prepared ones, and no others.
fn narrowed_epochs(state: &NodeState) -> Vec<u64> {
    state
        .epoch_state
        .narrowed_epochs()
        .map(EpochIndex::get)
        .collect()
}

/// The topic, open, and a second topic restricted to the nodes 1 and 2;
/// the nodes 0 to 3 are active on both.
fn two_topic_snapshot() -> RegistrySnapshot {
    let u = other_topic(0x78);
    let members: Vec<_> = (0..=3)
        .map(|n| (id(n), cip_active([topic_t(), u.clone()])))
        .collect();
    cip_snapshot(
        members,
        [
            (topic_t(), cip_open_topic()),
            (u, topic_record(restricted([1, 2]), 1, None)),
        ],
    )
}

// A tip view narrows the current epoch further and never widens it: what
// it says of each topic is taken with what the node held, and a topic the
// view does not name keeps its narrowing. A revocation therefore stays in
// force for the rest of the epoch, whatever the reader sends after it.
// The standing `RevokedAtTip` is for a key the snapshot authorises and
// the narrowing does not permit; a key the snapshot does not authorise
// stays `NotInSnapshot`.
#[test]
fn a_tip_view_narrows_the_current_epoch_and_never_widens_it() {
    let u = other_topic(0x78);
    let mut state = idle_and_quiet();
    cip_install(&mut state, 0, two_topic_snapshot());
    assert_eq!(standings(&state, &topic_t(), 1..=4), [Ok_, Ok_, Ok_, Out]);
    assert_eq!(standings(&state, &u, 1..=3), [Ok_, Ok_, Out]);

    let before = snapshot(&state);
    assert!(apply(&mut state, tip_view([(0, revoking(topic_t(), [1, 3, 4]))])).is_empty());
    assert_eq!(standings(&state, &topic_t(), 1..=4), [Ok_, Rev, Ok_, Out]);
    assert_eq!(standings(&state, &u, 1..=3), [Ok_, Ok_, Out]);
    assert_eq!(snapshot(&state), before, "nothing else changes");

    // The next view names the other topic only: the first keeps its
    // narrowing.
    apply(&mut state, tip_view([(0, revoking(u.clone(), [1, 3]))]));
    assert_eq!(standings(&state, &topic_t(), 1..=4), [Ok_, Rev, Ok_, Out]);
    assert_eq!(standings(&state, &u, 1..=3), [Ok_, Rev, Out]);

    // An open state confirmed for the restricted topic narrows it to the
    // node keys as well, and does not undo its list.
    let opened = Narrowings::from([(u.clone(), narrowed_by(&[PublicationPolicy::Open]))]);
    apply(&mut state, tip_view([(0, opened)]));
    assert_eq!(standings(&state, &u, 1..=3), [Ok_, Rev, Out]);
    assert_eq!(standings(&state, &topic_t(), 1..=4), [Ok_, Rev, Ok_, Out]);

    // A view with no narrowing for the epoch, or one that lists the
    // revoked key again, restores nobody.
    apply(&mut state, tip_view([(0, Narrowings::new())]));
    apply(
        &mut state,
        tip_view([(0, revoking(topic_t(), [1, 2, 3, 4]))]),
    );
    assert_eq!(standings(&state, &topic_t(), 1..=4), [Ok_, Rev, Ok_, Out]);
    assert_eq!(standings(&state, &u, 1..=3), [Ok_, Rev, Out]);

    // Two maps for the epoch in one view are both taken.
    apply(
        &mut state,
        tip_view([(0, revoking(topic_t(), [1])), (0, revoking(topic_t(), [3]))]),
    );
    assert_eq!(standings(&state, &topic_t(), 1..=3), [Rev, Rev, Rev]);

    // The next install restores what its snapshot authorises.
    cip_install(&mut state, 1, two_topic_snapshot());
    assert_eq!(standings(&state, &topic_t(), 1..=4), [Ok_, Ok_, Ok_, Out]);
    assert_eq!(standings(&state, &u, 1..=3), [Ok_, Ok_, Out]);
}

// A tip view's narrowings for an epoch that is neither the node's nor
// prepared are ignored, and not kept for later: inputs of such an epoch
// that arrive afterwards bring their own. The view's other epochs are
// taken all the same.
#[test]
fn a_tip_view_is_ignored_for_unknown_epochs() {
    let mut state = idle_and_quiet();
    cip_install(&mut state, 1, topic_snapshot(3));
    apply(&mut state, prepared(cip_inputs(3, topic_snapshot(3))));

    let before = snapshot(&state);
    let view = tip_view([0, 2, 4, 9].map(|epoch| (epoch, revoking(topic_t(), [1]))));
    assert!(apply(&mut state, view).is_empty());
    assert_eq!(snapshot(&state), before);
    assert_eq!(standings(&state, &topic_t(), 1..=3), [Ok_, Ok_, Ok_]);
    assert_eq!(narrowed_epochs(&state), [1, 3], "nothing kept for later");

    // Epochs 2 and 4 are prepared afterwards, with no narrowing, and each
    // epoch is installed in its turn: none of them takes what the view
    // said of it.
    apply(&mut state, prepared(cip_inputs(2, topic_snapshot(3))));
    apply(&mut state, prepared(cip_inputs(4, topic_snapshot(3))));
    for epoch in 2..=4 {
        apply(&mut state, tick(cip_epoch_start(epoch).0));
        assert_eq!(index_of(&state), Some(epoch));
        assert_eq!(
            standings(&state, &topic_t(), 1..=3),
            [Ok_, Ok_, Ok_],
            "epoch {epoch}"
        );
    }

    // A view naming the node's epoch and an unknown one: the first is
    // taken.
    apply(
        &mut state,
        tip_view([
            (4, revoking(topic_t(), [2, 3])),
            (7, revoking(topic_t(), [1])),
        ]),
    );
    assert_eq!(standings(&state, &topic_t(), 1..=3), [Rev, Ok_, Ok_]);

    // A node in no epoch has none to narrow.
    let mut state = idle_and_quiet();
    let before = snapshot(&state);
    assert!(apply(&mut state, tip_view([(0, revoking(topic_t(), [1]))])).is_empty());
    assert_eq!(snapshot(&state), before);
}

// The message of a publisher the tip revoked is dropped with
// `PublisherRevoked`, received on a link or published here, before its
// signature is looked at: a copy with a bad signature is dropped for the
// same cause and does not cost the link it came on.
#[test]
fn a_revoked_publishers_message_is_dropped_with_publisher_revoked() {
    let mut state = linked_under(EpochConfig::default());
    apply(&mut state, tip_view([(0, revoking(topic_t(), [0, 1, 3]))]));

    let revoked = published(2, topic_t(), 0);
    let (outcome, effects) = receive_message(&mut state, id(1), revoked.clone());
    assert_eq!(outcome, Err(DropCause::PublisherRevoked));
    assert!(effects.is_empty());
    assert_eq!(
        publish_message(&mut state, revoked.clone()).0,
        Err(DropCause::PublisherRevoked)
    );
    let effects = apply(
        &mut state,
        Event::MessageReceived {
            from: id(1),
            message: Message::Dissemination(revoked.clone()),
        },
    );
    assert!(effects.is_empty());
    assert!(state.received.is_empty());

    let mut forged = revoked;
    forged.signature = published(3, topic_t(), 0).signature;
    let (outcome, effects) = receive_message(&mut state, id(1), forged);
    assert_eq!(outcome, Err(DropCause::PublisherRevoked));
    assert!(effects.is_empty());
    assert!(is_linked(&state, 1), "the link is kept");

    // The control: a publisher the narrowing permits is taken, on the
    // link and published here.
    let (outcome, _) = receive_message(&mut state, id(1), published(3, topic_t(), 0));
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        publish_message(&mut state, published(0, topic_t(), 0)).0,
        Ok(())
    );
    assert_eq!(state.received.len(), 2);
}

// A publisher removed from the topic's list and listed again in the same
// epoch stays revoked: the grant waits for the next snapshot. The next
// install, whose snapshot authorises it and whose epoch has no
// narrowing, restores it.
#[test]
fn removing_a_publisher_and_listing_it_again_leaves_it_revoked_until_the_next_install() {
    let u = other_topic(0x78);
    let mut state = idle_and_quiet();
    cip_install(&mut state, 0, two_topic_snapshot());
    let mut observed = Vec::new();
    for (policy, expected) in [
        (restricted([1, 2]), [Ok_, Ok_, Out]),
        (restricted([1]), [Ok_, Rev, Out]),
        (restricted([1, 2]), [Ok_, Rev, Out]),
        (restricted([1, 2, 3]), [Ok_, Rev, Out]),
    ] {
        observed.push(policy);
        let narrowings = Narrowings::from([(u.clone(), narrowed_by(&observed))]);
        apply(&mut state, tip_view([(0, narrowings)]));
        assert_eq!(standings(&state, &u, 1..=3), expected, "{observed:?}");
    }

    cip_install(&mut state, 1, two_topic_snapshot());
    assert_eq!(standings(&state, &u, 1..=3), [Ok_, Ok_, Out]);
}

/// A confirmed policy state of a topic, over the nodes 0 to 4.
fn policy_state() -> impl Strategy<Value = PublicationPolicy> {
    prop_oneof![
        1 => Just(PublicationPolicy::Open),
        3 => proptest::collection::btree_set(0..=4u16, 0..=5).prop_map(restricted),
    ]
}

proptest! {
    // For any sequence of policy states the chain confirms for an open
    // topic after the cutoff, each told to the node in a tip view as the
    // reader accumulates it: a key may publish exactly while the snapshot
    // authorises it and every state confirmed so far permits it. Once
    // refused it stays refused for the rest of the epoch, whatever a later
    // state lists, and the next install restores every key the snapshot
    // authorises.
    #[test]
    fn a_publisher_revoked_at_the_tip_stays_revoked_until_the_next_install(
        states in proptest::collection::vec(policy_state(), 1..10),
    ) {
        // The nodes 0 to 3 are registered; node 4 is not.
        let mut state = idle_and_quiet();
        cip_install(&mut state, 0, topic_snapshot(3));
        let mut refused = BTreeSet::new();
        for told in 1..=states.len() {
            let narrowings = Narrowings::from([(topic_t(), narrowed_by(&states[..told]))]);
            prop_assert!(apply(&mut state, tip_view([(0, narrowings)])).is_empty());
            for n in 0..=4u16 {
                let permitted = states[..told].iter().all(|policy| match policy {
                    PublicationPolicy::Open => n <= 3,
                    PublicationPolicy::Restricted(listed) => listed.contains(&key(n)),
                });
                let expected = match (n <= 3, permitted) {
                    (false, _) => Out,
                    (true, true) => Ok_,
                    (true, false) => Rev,
                };
                let standing = state.publisher_standing(&topic_t(), &key(n));
                prop_assert_eq!(standing, expected, "node {} after {:?}", n, &states[..told]);
                if standing != Ok_ {
                    refused.insert(n);
                }
                prop_assert!(
                    standing != Ok_ || !refused.contains(&n),
                    "node {} restored within the epoch", n
                );
            }
        }
        cip_install(&mut state, 1, topic_snapshot(3));
        prop_assert_eq!(standings(&state, &topic_t(), 0..=4), [Ok_, Ok_, Ok_, Ok_, Out]);
    }

    // The same when the views are not cumulative: each tells one state, or
    // none, as a reader that rebuilt its view after a rollback might. A key
    // may publish exactly while every state told so far in the epoch
    // permits it.
    #[test]
    fn a_publisher_revoked_at_the_tip_stays_revoked_whatever_the_later_views_omit(
        views in proptest::collection::vec(proptest::option::of(policy_state()), 1..10),
    ) {
        let mut state = idle_and_quiet();
        cip_install(&mut state, 0, topic_snapshot(3));
        let mut told = Vec::new();
        for view in &views {
            let narrowings = match view {
                Some(policy) => {
                    told.push(policy.clone());
                    Narrowings::from([(topic_t(), narrowed_by(std::slice::from_ref(policy)))])
                }
                None => Narrowings::new(),
            };
            prop_assert!(apply(&mut state, tip_view([(0, narrowings)])).is_empty());
            for n in 0..=4u16 {
                let permitted = told.iter().all(|policy| match policy {
                    PublicationPolicy::Open => n <= 3,
                    PublicationPolicy::Restricted(listed) => listed.contains(&key(n)),
                });
                let expected = match (n <= 3, permitted) {
                    (false, _) => Out,
                    (true, true) => Ok_,
                    (true, false) => Rev,
                };
                prop_assert_eq!(
                    state.publisher_standing(&topic_t(), &key(n)),
                    expected,
                    "node {} after {:?}", n, &told
                );
            }
        }
    }
}

// The narrowings a prepared epoch's inputs carry are in force from its
// install and not before. A tip view for a prepared epoch takes the place
// of what its inputs carried and of an earlier view's, and inputs sent
// again for the epoch take the place of both. The narrowings of an epoch end with it.
#[test]
fn a_prepared_epochs_narrowing_is_in_force_from_its_install() {
    let with_narrowings = |index: u64, narrowings: Narrowings| {
        let mut inputs = cip_inputs(index, topic_snapshot(3));
        inputs.narrowings = Arc::new(narrowings);
        prepared(inputs)
    };
    let mut state = idle_and_quiet();
    cip_install(&mut state, 0, topic_snapshot(3));
    apply(&mut state, with_narrowings(1, revoking(topic_t(), [1, 3])));
    assert_eq!(standings(&state, &topic_t(), 1..=3), [Ok_, Ok_, Ok_]);

    apply(&mut state, tick(cip_epoch_start(1).0));
    assert_eq!(index_of(&state), Some(1));
    assert_eq!(standings(&state, &topic_t(), 1..=3), [Ok_, Rev, Ok_]);

    // Epoch 2, prepared with no narrowing; a tip view narrows it before
    // its install.
    apply(&mut state, with_narrowings(2, Narrowings::new()));
    apply(&mut state, tip_view([(2, revoking(topic_t(), [1, 3]))]));
    // A later view for a prepared epoch takes the place of the earlier:
    // nobody acted on it yet, and the reader rebuilds it from the cutoff.
    apply(&mut state, tip_view([(2, revoking(topic_t(), [1, 2]))]));
    assert_eq!(standings(&state, &topic_t(), 1..=3), [Ok_, Rev, Ok_]);
    apply(&mut state, tick(cip_epoch_start(2).0));
    assert_eq!(
        standings(&state, &topic_t(), 1..=3),
        [Ok_, Ok_, Rev],
        "the view's, and not epoch 1's"
    );

    // Epoch 3: the view first, then inputs sent again.
    apply(&mut state, with_narrowings(3, Narrowings::new()));
    apply(&mut state, tip_view([(3, revoking(topic_t(), [1, 2]))]));
    apply(&mut state, with_narrowings(3, revoking(topic_t(), [2, 3])));
    apply(&mut state, tick(cip_epoch_start(3).0));
    assert_eq!(standings(&state, &topic_t(), 1..=3), [Rev, Ok_, Ok_]);

    // Epoch 4 has none, and none of epoch 3 is left.
    apply(&mut state, with_narrowings(4, Narrowings::new()));
    apply(&mut state, tick(cip_epoch_start(4).0));
    assert_eq!(standings(&state, &topic_t(), 1..=3), [Ok_, Ok_, Ok_]);
    assert_eq!(narrowed_epochs(&state), [4], "those of ended epochs end");

    // Of more than four prepared epochs, the one let go takes its
    // narrowings with it.
    for index in 5..=9 {
        apply(&mut state, with_narrowings(index, revoking(topic_t(), [1])));
    }
    assert_eq!(narrowed_epochs(&state), [4, 6, 7, 8, 9]);
}
