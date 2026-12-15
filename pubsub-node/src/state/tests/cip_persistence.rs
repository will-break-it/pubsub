//! The recovery persistence in the core (appendix D, R15 and R17, 3.2
//! step D, 3.4 step 7, 3.8 steps 1 and 8, 3.10, 3.11): what the
//! transitions ask to be made durable and in which order, and what a
//! state restarted on what was written holds.

use super::cip_message::{
    hash_of, kinds, message, notifications, receive, sign, store, topic_t, NODE,
};
use super::cip_recovery::{
    install, install_effects, node, snapshot_of, snapshot_without, tick_to, START,
};
use super::*;
use crate::recovery::persist::{
    MemoryPersistence, PersistOp, RecoveryPersistence, RestoredRecovery, TrackerSnapshot,
};
use crate::recovery::{PersistenceMode, PublisherCursor, SeqRange, StreamKey};

const REQUEST: u64 = 77;

fn settings(persistence: PersistenceMode) -> RecoveryConfig {
    RecoveryConfig {
        persistence,
        gap_grace_ticks: 0,
        ..RecoveryConfig::default()
    }
}

fn local(payload: &[u8]) -> Event {
    Event::PublishLocal {
        request_id: REQUEST,
        topic: topic_t(),
        publisher: None,
        payload: Arc::from(payload),
        timestamp: Timestamp::from_millis(1_700_000_000_000),
    }
}

fn stream_of(publisher: u16) -> StreamKey {
    StreamKey::of(&message(publisher, 0, b""))
}

/// The operations among `effects`, in order.
fn persisted(effects: &[Effect]) -> Vec<PersistOp> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Persist(op) => Some(op.clone()),
            _ => None,
        })
        .collect()
}

/// What each operation among `effects` is, in order.
fn persisted_kinds(effects: &[Effect]) -> Vec<&'static str> {
    persisted(effects)
        .iter()
        .map(|op| match op {
            PersistOp::PublisherCursor { .. } => "cursor",
            PersistOp::Body { .. } => "body",
            PersistOp::Tracker(_) => "tracker",
            PersistOp::DropBodiesBefore { .. } => "drop",
            PersistOp::Equivocation { .. } => "evidence",
        })
        .collect()
}

/// Applies `event` to `state` and hands every operation it asks for to
/// `kept`, as the shell does; returns the effects.
fn apply_keeping(state: &mut NodeState, kept: &mut MemoryPersistence, event: Event) -> Vec<Effect> {
    let effects = apply(state, event);
    for op in persisted(&effects) {
        kept.apply(op).expect("kept in memory");
    }
    effects
}

/// The node under test, built on what `restored` holds and moved into
/// the epoch [`EPOCH`](super::cip_message::EPOCH) with links with the
/// nodes 1, 2 and 3. Returns what the install told the application.
fn restarted(
    settings: RecoveryConfig,
    restored: RestoredRecovery,
) -> (NodeState, Vec<AppNotification>) {
    let mut state = cip_state_of(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        super::cip_message::strategies_of(NODE),
        CipParts {
            restored,
            ..cip_parts(settings)
        },
    );
    let told = install(&mut state, super::cip_message::EPOCH);
    (state, told)
}

fn next(
    state: &NodeState,
    publisher: u16,
) -> Result<(u64, Option<MessageHash>), crate::recovery::PublishBlocked> {
    state
        .recovery
        .as_ref()
        .expect("a CIP-profile state")
        .next_publication(&stream_of(publisher))
}

// ---- what is asked, in which order ------------------------------------------------------

// A publication asks for its cursor first, ahead of its delivery and its
// sends; a node that keeps bodies asks for the body next. A node that
// keeps nothing asks for nothing.
#[test]
fn a_publications_cursor_is_written_ahead_of_its_delivery_and_its_sends() {
    let mut state = node(settings(PersistenceMode::TrackerOnly));
    let effects = apply(&mut state, local(b"one"));
    assert_eq!(
        kinds(&effects),
        ["persist", "notify", "send", "send", "send", "outcome"]
    );
    let ops = persisted(&effects);
    let [PersistOp::PublisherCursor { stream, cursor }] = ops.as_slice() else {
        panic!("one cursor: {ops:?}");
    };
    assert_eq!(*stream, stream_of(NODE));
    let (sequence, Some(hash)) = next(&state, NODE)
        .map(|(next, parent)| (next - 1, parent))
        .expect("numbered")
    else {
        panic!("the publication is the parent of the next");
    };
    assert_eq!(
        *cursor,
        PublisherCursor {
            sequence,
            hash,
            published_through: Some(sequence),
        }
    );
    assert_eq!(sequence, 0);

    let mut state = node(settings(PersistenceMode::TrackerAndBodies));
    let effects = apply(&mut state, local(b"one"));
    assert_eq!(
        kinds(&effects),
        ["persist", "persist", "notify", "send", "send", "send", "outcome"]
    );
    assert_eq!(persisted_kinds(&effects), ["cursor", "body"]);

    let mut state = node(settings(PersistenceMode::Off));
    let effects = apply(&mut state, local(b"one"));
    assert_eq!(
        kinds(&effects),
        ["notify", "send", "send", "send", "outcome"]
    );
}

// A message a peer brought asks for its body only, and only of a node
// that keeps bodies; one the node refuses asks for nothing.
#[test]
fn a_message_from_a_peer_asks_for_its_body_and_for_no_cursor() {
    let mut state = node(settings(PersistenceMode::TrackerAndBodies));
    let first = message(4, 0, b"first");
    let (outcome, effects) = receive(&mut state, 1, &first);
    assert_eq!(outcome, Ok(()));
    let ops = persisted(&effects);
    assert_eq!(
        ops,
        [PersistOp::Body {
            first_epoch: EpochIndex::new(super::cip_message::EPOCH),
            message: first.clone(),
        }]
    );
    assert_eq!(kinds(&effects)[0], "persist", "ahead of the delivery");
    let (outcome, effects) = receive(&mut state, 2, &first);
    assert!(outcome.is_err());
    assert!(effects.is_empty());

    let mut state = node(settings(PersistenceMode::TrackerOnly));
    let (_, effects) = receive(&mut state, 1, &first);
    assert!(persisted(&effects).is_empty());
}

// The evidence of two contents is asked for once per stream and epoch:
// a second pair on the same stream in the same epoch asks for nothing,
// a pair on another stream does, and so does one in the next epoch.
#[test]
fn the_evidence_of_two_contents_is_written_once_per_stream_and_epoch() {
    let mut state = node(settings(PersistenceMode::TrackerOnly));
    let evidence = |state: &mut NodeState, publisher: u16, sequence: u64| {
        let _ = receive(state, 1, &message(publisher, sequence, b"a"));
        let (outcome, effects) = receive(state, 1, &message(publisher, sequence, b"b"));
        assert_eq!(outcome, Ok(()), "the second content is accepted");
        persisted(&effects)
    };
    let first = evidence(&mut state, 4, 0);
    assert_eq!(
        first,
        [PersistOp::Equivocation {
            epoch: EpochIndex::new(super::cip_message::EPOCH),
            first: message(4, 0, b"a"),
            second: message(4, 0, b"b"),
        }]
    );
    assert!(
        evidence(&mut state, 4, 1).is_empty(),
        "the same stream and epoch"
    );
    assert_eq!(evidence(&mut state, 5, 0).len(), 1, "another stream");

    install(&mut state, super::cip_message::EPOCH + 1);
    assert_eq!(evidence(&mut state, 4, 2).len(), 1, "the next epoch");

    let mut state = node(settings(PersistenceMode::Off));
    assert!(evidence(&mut state, 4, 0).is_empty());
}

// The snapshot is asked for at an install, after a message was accepted
// once the interval has passed, and at shutdown, after the notices; a
// node that keeps bodies asks at an install to drop those that left.
#[test]
fn the_tracker_snapshot_is_written_at_installs_on_the_interval_and_at_shutdown() {
    let mut settings = settings(PersistenceMode::TrackerAndBodies);
    settings.snapshot_interval_ticks = 5;
    let mut state = node(settings);
    let epoch = super::cip_message::EPOCH;

    // Nothing accepted: no tick asks.
    let quiet = apply(&mut state, tick(START + 20));
    assert!(persisted(&quiet).is_empty());

    // The interval since the install's snapshot has passed: the first
    // tick after an acceptance asks.
    let _ = receive(&mut state, 1, &message(4, 0, b"x"));
    let due = apply(&mut state, tick(START + 21));
    let ops = persisted(&due);
    let [PersistOp::Tracker(snapshot)] = ops.as_slice() else {
        panic!("one snapshot: {ops:?}");
    };
    assert_eq!(snapshot.epoch.get(), epoch);
    assert_eq!(snapshot.deployment, cip_deployment());
    assert_eq!(snapshot.streams.len(), 1);
    assert!(
        persisted(&apply(&mut state, tick(START + 22))).is_empty(),
        "nothing since"
    );

    // Then not before the interval has passed again.
    let _ = receive(&mut state, 1, &message(4, 1, b"x"));
    assert!(
        persisted(&apply(&mut state, tick(START + 25))).is_empty(),
        "within the interval"
    );
    assert_eq!(
        persisted_kinds(&apply(&mut state, tick(START + 26))),
        ["tracker"]
    );

    let next = super::cip_message::EPOCH + 1;
    let installed = cip_install(
        &mut state,
        next,
        super::cip_recovery::snapshot_of(&[topic_t()]),
    );
    assert_eq!(persisted_kinds(&installed), ["tracker", "drop"]);
    assert_eq!(
        persisted(&installed)[1],
        PersistOp::DropBodiesBefore {
            first_epoch: EpochIndex::new(epoch)
        }
    );

    let effects = apply(&mut state, Event::Shutdown);
    assert_eq!(kinds(&effects).last(), Some(&"persist"));
    assert_eq!(persisted_kinds(&effects), ["tracker"]);
}

// ---- a restart --------------------------------------------------------------------------

/// A node that accepted messages of node 4 at the sequence numbers 0, 1
/// and 4, published twice and shut down, with what it kept.
fn before_a_restart(persistence: PersistenceMode) -> (NodeState, MemoryPersistence) {
    let mut kept = MemoryPersistence::new();
    let mut state = node(settings(persistence));
    for sequence in [0, 1, 4] {
        let effects = apply_keeping(
            &mut state,
            &mut kept,
            super::cip_message::delivery(1, &message(4, sequence, b"m")),
        );
        assert!(!notifications(&effects).is_empty());
    }
    apply_keeping(&mut state, &mut kept, local(b"one"));
    apply_keeping(&mut state, &mut kept, local(b"two"));
    apply_keeping(&mut state, &mut kept, Event::Shutdown);
    (state, kept)
}

// A node restarted on what it kept knows its streams as it did, says
// nothing of them at its first install, continues its own stream where
// it stood, takes no message it accepted before and takes the ones it
// missed as late fills.
#[test]
fn a_node_restarted_on_what_it_kept_knows_its_streams_and_says_nothing() {
    for persistence in [
        PersistenceMode::TrackerOnly,
        PersistenceMode::TrackerAndBodies,
    ] {
        let (before, kept) = before_a_restart(persistence);
        let (mut after, told) = restarted(settings(persistence), kept.restored());
        assert!(
            told.iter().all(|notification| !matches!(
                notification,
                AppNotification::Delivered(_)
                    | AppNotification::GapDetected { .. }
                    | AppNotification::GapUpdated { .. }
            )),
            "{persistence:?}: {told:?}"
        );
        assert_eq!(
            after.gap_report(&stream_of(4)),
            before.gap_report(&stream_of(4)),
            "{persistence:?}"
        );
        assert_eq!(
            after
                .gap_report(&stream_of(4))
                .iter()
                .map(|gap| (gap.range, gap.declared))
                .collect::<Vec<_>>(),
            [(SeqRange::new(2, 3).expect("a range"), true)]
        );
        assert_eq!(next(&after, NODE), next(&before, NODE), "{persistence:?}");
        assert_eq!(next(&after, NODE).map(|(next, _)| next), Ok(2));

        // Accepted before: not again, whether the body was kept or not.
        let (outcome, effects) = receive(&mut after, 2, &message(4, 1, b"m"));
        assert!(outcome.is_err(), "{persistence:?}");
        assert!(effects.is_empty());
        // Missed: a late fill.
        let (outcome, effects) = receive(&mut after, 2, &message(4, 2, b"m"));
        assert_eq!(outcome, Ok(()));
        let delivered = notifications(&effects)
            .into_iter()
            .find_map(|notification| match notification {
                AppNotification::Delivered(delivery) => Some(delivery.late),
                _ => None,
            });
        assert_eq!(delivered, Some(true), "{persistence:?}");

        // The bodies come back with the bodies only.
        let held = store(&after).contains(&hash_of(&message(4, 4, b"m")));
        assert_eq!(held, persistence == PersistenceMode::TrackerAndBodies);
    }
}

/// The node under test, built on what `restored` holds and moved into
/// the epoch [`EPOCH`](super::cip_message::EPOCH) on the registry
/// `snapshot`, with links with the nodes 1, 2 and 3. Returns every effect
/// of the install.
fn restarted_on(
    settings: RecoveryConfig,
    restored: RestoredRecovery,
    snapshot: RegistrySnapshot,
) -> (NodeState, Vec<Effect>) {
    let mut state = cip_state_of(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        super::cip_message::strategies_of(NODE),
        CipParts {
            restored,
            ..cip_parts(settings)
        },
    );
    let effects = install_effects(&mut state, super::cip_message::EPOCH, snapshot, &[1, 2, 3]);
    (state, effects)
}

// The bodies are held to what the node knows at its first install: a
// body of a topic it no longer subscribes to, one of a publisher that may
// no longer publish and one whose retention has passed are left out. The
// one it takes it takes as a recovered message: what that shows to be
// missing is declared, and nobody is told of it.
#[test]
fn a_restored_body_is_held_to_the_subscriptions_the_publishers_and_the_retention() {
    let epoch = super::cip_message::EPOCH;
    let kept = message(4, 3, b"kept");
    let expired = message(4, 1, b"expired");
    let elsewhere = sign(
        4,
        super::cip_message::plain(4, cip_topic(0x78), 0, b"elsewhere"),
    );
    let unregistered = message(5, 0, b"unregistered");
    let restored = RestoredRecovery {
        tracker: None,
        bodies: vec![
            (EpochIndex::new(epoch - 3), expired.clone()),
            (EpochIndex::new(epoch - 1), kept.clone()),
            (EpochIndex::new(epoch), elsewhere.clone()),
            (EpochIndex::new(epoch), unregistered.clone()),
        ],
        cursors: Vec::new(),
    };
    let (state, effects) = restarted_on(
        settings(PersistenceMode::TrackerAndBodies),
        restored,
        snapshot_without(&[topic_t()], 5),
    );
    assert_eq!(notifications(&effects), Vec::new());
    let store = store(&state);
    assert!(store.contains(&hash_of(&kept)));
    assert!(!store.contains(&hash_of(&expired)));
    assert!(!store.contains(&hash_of(&elsewhere)));
    assert!(!store.contains(&hash_of(&unregistered)));
    assert_eq!(
        state
            .gap_report(&stream_of(4))
            .iter()
            .map(|gap| (gap.range, gap.declared))
            .collect::<Vec<_>>(),
        [(SeqRange::new(0, 2).expect("a range"), true)]
    );
    assert_eq!(state.gap_report(&stream_of(5)), Vec::new());
}

// A body whose fill would make one range more than the stream may track
// is not taken: the store does not hold a body at a position its track
// keeps missing.
#[test]
fn a_restored_body_that_would_split_a_range_past_the_limit_is_left_out() {
    let narrow = RecoveryConfig {
        max_gaps_per_stream: 1,
        ..settings(PersistenceMode::TrackerAndBodies)
    };
    let mut kept = MemoryPersistence::new();
    let mut state = node(narrow.clone());
    for sequence in [0, 4] {
        apply_keeping(
            &mut state,
            &mut kept,
            super::cip_message::delivery(1, &message(4, sequence, b"m")),
        );
    }
    apply_keeping(&mut state, &mut kept, Event::Shutdown);
    let inside = message(4, 2, b"m");
    let mut restored = kept.restored();
    restored
        .bodies
        .push((EpochIndex::new(super::cip_message::EPOCH), inside.clone()));
    let (after, _) = restarted(narrow, restored);
    assert!(!store(&after).contains(&hash_of(&inside)));
    assert_eq!(
        after
            .gap_report(&stream_of(4))
            .iter()
            .map(|gap| gap.range)
            .collect::<Vec<_>>(),
        [SeqRange::new(1, 3).expect("a range")]
    );
}

// A node that keeps no bodies takes none an earlier run kept, and asks at
// its first install that their files be removed; at the next install it
// asks nothing more of them.
#[test]
fn a_node_that_keeps_no_bodies_takes_none_and_removes_them() {
    let (_, kept) = before_a_restart(PersistenceMode::TrackerAndBodies);
    let restored = kept.restored();
    assert!(!restored.bodies.is_empty());
    let (mut state, effects) = restarted_on(
        settings(PersistenceMode::TrackerOnly),
        restored,
        snapshot_of(&[topic_t()]),
    );
    assert!(!store(&state).contains(&hash_of(&message(4, 4, b"m"))));
    assert!(persisted(&effects).contains(&PersistOp::DropBodiesBefore {
        first_epoch: EpochIndex::new(u64::MAX),
    }));
    let next = install_effects(
        &mut state,
        super::cip_message::EPOCH + 1,
        snapshot_of(&[topic_t()]),
        &[1, 2, 3],
    );
    assert_eq!(persisted_kinds(&next), ["tracker"]);
}

// A node that stopped, its epoch over and no next one installed, still
// writes what it tracks at shutdown.
#[test]
fn a_stopped_node_writes_its_snapshot_at_shutdown() {
    let mut state = node(settings(PersistenceMode::TrackerOnly));
    receive(&mut state, 1, &message(4, 0, b"m"))
        .0
        .expect("accepted");
    tick_to(&mut state, START + 100 * CIP_EPOCH_SLOTS);
    assert!(matches!(
        state.epoch_status().phase,
        EpochPhase::Stopped { .. }
    ));
    let effects = apply(&mut state, Event::Shutdown);
    let ops = persisted(&effects);
    let [PersistOp::Tracker(snapshot)] = ops.as_slice() else {
        panic!("one snapshot: {:?}", persisted_kinds(&effects));
    };
    assert_eq!(snapshot.epoch, EpochIndex::new(super::cip_message::EPOCH));
    assert_eq!(
        snapshot
            .streams
            .iter()
            .map(|stream| stream.stream.clone())
            .collect::<Vec<_>>(),
        [stream_of(4)]
    );
}

// A node shut down before its first install after a restart writes no
// snapshot: the tracks it read back wait for that install, and the one
// it holds until then would write over them with nothing.
#[test]
fn a_shutdown_before_the_first_install_keeps_the_snapshot_there() {
    let (_, kept) = before_a_restart(PersistenceMode::TrackerOnly);
    let mut state = cip_state_of(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        super::cip_message::strategies_of(NODE),
        CipParts {
            restored: kept.restored(),
            ..cip_parts(settings(PersistenceMode::TrackerOnly))
        },
    );
    let effects = apply(&mut state, Event::Shutdown);
    assert_eq!(persisted(&effects), Vec::new());
}

// A snapshot of another deployment restores no track.
#[test]
fn a_snapshot_of_another_deployment_restores_nothing() {
    let (_, kept) = before_a_restart(PersistenceMode::TrackerOnly);
    let mut restored = kept.restored();
    let tracker = restored.tracker.take().expect("a snapshot");
    restored.tracker = Some(TrackerSnapshot {
        deployment: DeploymentId::from_script_hash([0x99; DeploymentId::LEN]),
        ..tracker
    });
    let (state, _) = restarted(settings(PersistenceMode::TrackerOnly), restored);
    assert_eq!(state.gap_report(&stream_of(4)), Vec::new());
    // The cursor is not the snapshot's: it stands.
    assert_eq!(next(&state, NODE).map(|(next, _)| next), Ok(2));
}

// A node that keeps nothing asks for nothing, wherever it is.
#[test]
fn a_node_that_keeps_nothing_asks_for_nothing() {
    let mut kept = MemoryPersistence::new();
    let mut state = node(settings(PersistenceMode::Off));
    apply_keeping(
        &mut state,
        &mut kept,
        super::cip_message::delivery(1, &message(4, 0, b"m")),
    );
    apply_keeping(&mut state, &mut kept, local(b"one"));
    tick_to(&mut state, START + 200);
    apply_keeping(&mut state, &mut kept, tick(START + 400));
    install(&mut state, super::cip_message::EPOCH + 1);
    apply_keeping(&mut state, &mut kept, Event::Shutdown);
    assert_eq!(kept.ops(), Vec::new());
}

// After a crash between the acceptance of a second content and the next
// snapshot, a node restarted once the first content has expired refuses a
// third content at the position, as the node that kept running does: the
// second body was written after the first, and is restored as the second.
#[test]
fn a_third_content_is_refused_after_a_restart() {
    let epoch = super::cip_message::EPOCH;
    let config = settings(PersistenceMode::TrackerAndBodies);
    let first = message(4, 0, b"first");
    let second = message(4, 0, b"second");
    let third = message(4, 0, b"third");

    let mut kept = MemoryPersistence::new();
    let mut state = node(config.clone());
    let effects = apply_keeping(
        &mut state,
        &mut kept,
        super::cip_message::delivery(1, &first),
    );
    assert!(
        !notifications(&effects).is_empty(),
        "the first content is accepted"
    );
    for later in [epoch + 1, epoch + 2] {
        let effects = install_effects(&mut state, later, snapshot_of(&[topic_t()]), &[1, 2, 3]);
        for op in persisted(&effects) {
            kept.apply(op).expect("kept in memory");
        }
    }
    let effects = apply_keeping(
        &mut state,
        &mut kept,
        super::cip_message::delivery(1, &second),
    );
    assert!(
        notifications(&effects)
            .iter()
            .any(|n| matches!(n, AppNotification::Equivocation { .. })),
        "the second content is accepted as one"
    );
    // The process ends here, before the next snapshot.
    let restored = kept.restored();
    assert_eq!(restored.bodies.len(), 2, "both bodies were written");

    // The node that kept running holds the ceiling after the first
    // content's body expired.
    install_effects(&mut state, epoch + 3, snapshot_of(&[topic_t()]), &[1, 2, 3]);
    assert!(
        !store(&state).contains(&hash_of(&first)),
        "the first expired"
    );
    assert!(store(&state).contains(&hash_of(&second)));
    let (outcome, _) = receive(&mut state, 2, &third);
    assert_eq!(outcome, Err(DropCause::SequenceConflict), "running node");

    // The node restarted on what it kept.
    let mut after = cip_state_of(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        super::cip_message::strategies_of(NODE),
        CipParts {
            restored,
            ..cip_parts(config)
        },
    );
    install_effects(&mut after, epoch + 3, snapshot_of(&[topic_t()]), &[1, 2, 3]);
    assert!(!store(&after).contains(&hash_of(&first)));
    assert!(store(&after).contains(&hash_of(&second)));
    let (outcome, effects) = receive(&mut after, 2, &third);
    assert_eq!(outcome, Err(DropCause::SequenceConflict), "restarted node");
    assert!(notifications(&effects).is_empty());
}

// A node that crashed after publishing, before its tracker snapshot said
// so, goes on from its cursor and reports no gap in its own stream: it
// published every position up to the cursor itself.
#[test]
fn a_crash_before_the_snapshot_leaves_no_gap_in_the_nodes_own_stream() {
    let mut kept = MemoryPersistence::new();
    let mut state = node(settings(PersistenceMode::TrackerOnly));
    apply_keeping(&mut state, &mut kept, Event::Shutdown);
    let mut state = restarted(settings(PersistenceMode::TrackerOnly), kept.restored()).0;
    for payload in [&b"one"[..], b"two", b"three"] {
        apply_keeping(&mut state, &mut kept, local(payload));
    }
    // The process ends here, before the next snapshot.
    let (mut after, _) = restarted(settings(PersistenceMode::TrackerOnly), kept.restored());
    assert_eq!(next(&after, NODE).map(|(next, _)| next), Ok(3));
    apply_keeping(&mut after, &mut kept, local(b"four"));
    assert_eq!(after.gap_report(&stream_of(NODE)), Vec::new());
}

// The same, when a peer brings the node's own messages back before it
// publishes again: the head first, then one below it. The positions up to
// the cursor are the node's own whatever brought them.
#[test]
fn a_crash_before_the_snapshot_leaves_no_gap_when_a_peer_brings_the_head_first() {
    let mut kept = MemoryPersistence::new();
    let mut state = node(settings(PersistenceMode::TrackerOnly));
    apply_keeping(&mut state, &mut kept, Event::Shutdown);
    let mut state = restarted(settings(PersistenceMode::TrackerOnly), kept.restored()).0;
    let mut published = Vec::new();
    for payload in [&b"one"[..], b"two", b"three"] {
        let effects = apply_keeping(&mut state, &mut kept, local(payload));
        let (_, message) = signed_sends(&effects)
            .into_iter()
            .next()
            .expect("the publication is sent");
        published.push(message);
    }
    // The process ends here, before the next snapshot.
    let (mut after, _) = restarted(settings(PersistenceMode::TrackerOnly), kept.restored());
    apply(&mut after, super::cip_message::delivery(1, &published[2]));
    assert_eq!(after.gap_report(&stream_of(NODE)), Vec::new());
    apply(&mut after, super::cip_message::delivery(2, &published[0]));
    apply_keeping(&mut after, &mut kept, local(b"four"));
    assert_eq!(after.gap_report(&stream_of(NODE)), Vec::new());
}

// A node that followed a head it never held after a round, published
// after it and crashed before its tracker snapshot said so: restarted on
// its cursor, it does not take the positions it followed for its own.
// They are missing after the restart, as they were before it. A cursor
// whose run reaches its last publication leaves no gap, as above.
#[test]
fn a_crash_after_following_a_head_leaves_the_followed_positions_missing() {
    let config = settings(PersistenceMode::TrackerOnly);
    let sixth = message(NODE, 6, b"after the head");
    let missing = |published_through: Option<u64>| {
        let restored = RestoredRecovery {
            cursors: vec![(
                stream_of(NODE),
                PublisherCursor {
                    sequence: 6,
                    hash: hash_of(&sixth),
                    published_through,
                },
            )],
            ..RestoredRecovery::default()
        };
        let (mut after, _) = restarted(config.clone(), restored);
        apply(&mut after, super::cip_message::delivery(1, &sixth));
        after
            .gap_report(&stream_of(NODE))
            .iter()
            .map(|gap| gap.range)
            .collect::<Vec<_>>()
    };
    assert_eq!(missing(Some(0)), [SeqRange::new(1, 5).expect("a range")]);
    assert_eq!(missing(None), [SeqRange::new(0, 5).expect("a range")]);
    assert_eq!(missing(Some(6)), Vec::new());
}
