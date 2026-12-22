//! The acceptance point in full, and what the slot clock, an epoch install
//! and a change of a publisher's standing do to the streams a node tracks.
//!
//! The states here enter their epochs as a node does: each installs an
//! epoch from a snapshot that registers the nodes 0 to 7, all active on
//! the topic, which is open with a retention of [`RETENTION`] epochs
//! ([`node`], [`install`]). The retention a node gives a topic that states
//! none is another, [`UNSTATED_RETENTION`], so that a test that passes read
//! the topic's. An install clears the links, as it does in a
//! node; the fixture then writes active links back into the state, the
//! handshake having its own tests, and has the catch-up round of the
//! install end as answered, the rounds having theirs. Time passes as the
//! slot clock's tick, through `apply`.
//!
//! The messages are those of `cip_message` ([`message`], [`sized`],
//! [`bulk`]), which name no parent, and where a test is about the parent
//! hashes, a chain in which each names the one before ([`chained`]).

use std::collections::BTreeMap;

use proptest::prelude::*;

use super::super::recovery::{accept, Accepted};
use super::super::*;
use super::cip_message::{
    assert_dropped_unchanged, bulk, caught_up, clique_under, flood, forwarded, forwards, hash_of,
    id, key, link, member, message, narrow_streams, notifications, plain, profile, publish,
    receive, sign, sized, smallest_store, spread, store, strategies_of, topic_t, Entry, BULK, CAST,
    EPOCH, NODE,
};
use super::*;
use crate::chain::BlockRef;
use crate::recovery::config::MIN_STREAM_MAX_BYTES;
use crate::recovery::{
    ChainCheck, Delivery, GapEntry, SeqRange, StreamKey, StreamTrack, UnrecoverableReason,
};

// ---- fixtures --------------------------------------------------------------

/// The retention the fixtures' topics state, in epochs.
pub(super) const RETENTION: u64 = 2;

/// The retention the fixtures' nodes give a topic that states none, in
/// epochs. Not the one the topics state.
const UNSTATED_RETENTION: u64 = 5;

/// The first slot of the epoch the states begin in.
pub(super) const START: u64 = EPOCH * CIP_EPOCH_SLOTS;

/// A snapshot that registers the nodes 0 to 7, each active on `topics`,
/// which are open with a retention of [`RETENTION`] epochs.
pub(super) fn snapshot_of(topics: &[TopicId]) -> RegistrySnapshot {
    snapshot_retaining(topics, RETENTION)
}

/// [`snapshot_of`] without the node `absent`: a key it may not publish
/// with on an open topic.
pub(super) fn snapshot_without(topics: &[TopicId], absent: u16) -> RegistrySnapshot {
    cip_snapshot(
        (0..CAST)
            .filter(|n| *n != absent)
            .map(|n| (id(n), cip_active(topics.iter().cloned()))),
        topics.iter().map(|topic| {
            (
                topic.clone(),
                TopicRecord {
                    policy: PublicationPolicy::Open,
                    retention: RETENTION,
                    ends_at: None,
                    schemes: BTreeMap::new(),
                },
            )
        }),
    )
}

/// [`snapshot_of`] with topics that state a retention of `retention`
/// epochs.
fn snapshot_retaining(topics: &[TopicId], retention: u64) -> RegistrySnapshot {
    cip_snapshot(
        (0..CAST).map(|n| (id(n), cip_active(topics.iter().cloned()))),
        topics.iter().map(|topic| {
            (
                topic.clone(),
                TopicRecord {
                    policy: PublicationPolicy::Open,
                    retention,
                    ends_at: None,
                    schemes: BTreeMap::new(),
                },
            )
        }),
    )
}

/// A snapshot in which the topic is registered and no node lists it: the
/// topic has ended for every node that installs it.
fn snapshot_without_the_topic() -> RegistrySnapshot {
    cip_snapshot(
        (0..CAST).map(|n| (id(n), cip_active([]))),
        [(topic_t(), cip_open_topic())],
    )
}

/// [`snapshot_of`] the topic without the node `left_out`: the topic is
/// open, so the node may not publish on it.
pub(super) fn snapshot_leaving_out(left_out: u16) -> RegistrySnapshot {
    cip_snapshot(
        (0..CAST)
            .filter(|n| *n != left_out)
            .map(|n| (id(n), cip_active([topic_t()]))),
        [(
            topic_t(),
            TopicRecord {
                policy: PublicationPolicy::Open,
                retention: RETENTION,
                ends_at: None,
                schemes: BTreeMap::new(),
            },
        )],
    )
}

/// [`snapshot_of`] the topic with the nodes `others` registered beside the
/// nodes 0 to 7, and active on the topic like them.
pub(super) fn snapshot_with(others: impl IntoIterator<Item = PeerId>) -> RegistrySnapshot {
    cip_snapshot(
        (0..CAST)
            .map(id)
            .chain(others)
            .map(|node| (node, cip_active([topic_t()]))),
        [(
            topic_t(),
            TopicRecord {
                policy: PublicationPolicy::Open,
                retention: RETENTION,
                ends_at: None,
                schemes: BTreeMap::new(),
            },
        )],
    )
}

/// Have `state` install the epoch `index` from `snapshot`, and give it
/// active links with the nodes numbered `linked` on every topic it then
/// subscribes to. Returns what the install told the application.
pub(super) fn install_as(
    state: &mut NodeState,
    index: u64,
    snapshot: RegistrySnapshot,
    linked: &[u16],
) -> Vec<AppNotification> {
    notifications(&install_effects(state, index, snapshot, linked))
}

/// [`install_as`], returning every effect of the install.
pub(super) fn install_effects(
    state: &mut NodeState,
    index: u64,
    snapshot: RegistrySnapshot,
    linked: &[u16],
) -> Vec<Effect> {
    let effects = cip_install(state, index, snapshot);
    for topic in state.subscriptions.clone() {
        for peer in linked {
            link(state, &topic, *peer);
        }
        // The fixture answers for the peers it linked: the catch-up round
        // of the install is taken to have ended with an answer, and the
        // node asks nobody (`cip_catch_up` has the rounds).
        caught_up(state, &topic);
    }
    effects
}

/// [`install_as`] for the one topic of these tests and links with the
/// nodes 1, 2 and 3.
pub(super) fn install(state: &mut NodeState, index: u64) -> Vec<AppNotification> {
    install_as(state, index, snapshot_of(&[topic_t()]), &[1, 2, 3])
}

/// Node `n` in the CIP profile under the recovery settings given, in the
/// epoch `index`, with links with the nodes numbered `linked`. Settings
/// that leave the retention of a topic that states none at its default
/// have it at [`UNSTATED_RETENTION`].
fn node_as(n: u16, index: u64, mut settings: RecoveryConfig, linked: &[u16]) -> NodeState {
    assert_ne!(RETENTION, UNSTATED_RETENTION);
    if settings.default_retention_epochs == RecoveryConfig::default().default_retention_epochs {
        settings.default_retention_epochs = UNSTATED_RETENTION;
    }
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(n)),
        strategies_of(n),
        settings,
    );
    install_as(&mut state, index, snapshot_of(&[topic_t()]), linked);
    state
}

/// The node under test in epoch [`EPOCH`], with links with the nodes 1, 2
/// and 3.
pub(super) fn node(settings: RecoveryConfig) -> NodeState {
    node_as(NODE, EPOCH, settings, &[1, 2, 3])
}

/// What the slot clock's tick for `slot` tells the application.
pub(super) fn tick_to(state: &mut NodeState, slot: u64) -> Vec<AppNotification> {
    notifications(&apply(state, tick(slot)))
}

/// `count` messages of node `publisher` from sequence number 0, each
/// naming the one before as its parent.
pub(super) fn chained(publisher: u16, count: u64) -> Vec<SignedMessage> {
    let mut chain: Vec<SignedMessage> = Vec::new();
    for sequence in 0..count {
        let payload = format!("link {sequence}");
        let next = PlainMessage {
            parent_hash: chain.last().map(hash_of),
            ..plain(publisher, topic_t(), sequence, payload.as_bytes())
        };
        chain.push(sign(publisher, next));
    }
    chain
}

/// The stream of node `publisher` on the topic.
fn stream_of(publisher: u16) -> StreamKey {
    StreamKey::of(&message(publisher, 0, b""))
}

fn range(first: u64, last: u64) -> SeqRange {
    SeqRange::new(first, last).expect("a range")
}

/// The delivery of `message` by node `from` in the epoch `epoch`, as the
/// application is told of it.
fn told(message: &SignedMessage, from: u16, epoch: u64, late: bool) -> AppNotification {
    AppNotification::Delivered(Box::new(Delivery {
        message: message.clone(),
        hash: hash_of(message),
        origin: Origin::Peer(id(from)),
        source: DeliverySource::Dissemination,
        late,
        conflicts_with: None,
        first_epoch: EpochIndex::new(epoch),
    }))
}

fn detected(publisher: u16, first: u64, last: u64) -> AppNotification {
    AppNotification::GapDetected {
        stream: stream_of(publisher),
        range: range(first, last),
    }
}

fn unrecoverable(
    publisher: u16,
    first: u64,
    last: u64,
    reason: UnrecoverableReason,
    given_up: bool,
) -> AppNotification {
    AppNotification::GapUnrecoverable {
        stream: stream_of(publisher),
        range: range(first, last),
        reason,
        given_up,
    }
}

/// The missing ranges the node reports for the stream of `publisher`.
fn gaps(state: &NodeState, publisher: u16) -> Vec<GapEntry> {
    state
        .recovery
        .as_ref()
        .expect("a CIP-profile state has its recovery state")
        .tracks
        .get(&stream_of(publisher))
        .map(StreamTrack::report)
        .unwrap_or_default()
}

fn gap(first: u64, last: u64, declared: bool) -> GapEntry {
    GapEntry {
        range: range(first, last),
        declared,
        unrecoverable: None,
    }
}

/// Whether the node tracks the stream of `publisher`.
fn tracked(state: &NodeState, publisher: u16) -> bool {
    state
        .recovery
        .as_ref()
        .expect("a CIP-profile state has its recovery state")
        .tracks
        .get(&stream_of(publisher))
        .is_some()
}

/// Deliver `message` from node `from`: it is accepted, and what the
/// application is told is returned.
fn take(state: &mut NodeState, from: u16, message: &SignedMessage) -> Vec<AppNotification> {
    let (outcome, effects) = receive(state, from, message);
    assert_eq!(outcome, Ok(()));
    let others: Vec<u16> = [1, 2, 3].into_iter().filter(|n| *n != from).collect();
    assert_eq!(forwards(&effects), forwarded(message, &others));
    notifications(&effects)
}

// ---- gaps: the grace period ------------------------------------------------

// A message above the head of its stream shows the positions before it to
// be missing. The application is not told at once: messages overtake one
// another in transit. It is told when the grace period has ended, once.
#[test]
fn a_gap_is_declared_when_its_grace_period_ends() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);

    assert_eq!(
        take(&mut state, 1, &chain[3]),
        vec![told(&chain[3], 1, EPOCH, false)]
    );
    assert_eq!(gaps(&state, 4), vec![gap(0, 2, false)]);

    // The default grace period is two ticks.
    assert_eq!(tick_to(&mut state, START + 1), vec![]);
    assert_eq!(gaps(&state, 4), vec![gap(0, 2, false)]);
    assert_eq!(tick_to(&mut state, START + 2), vec![detected(4, 0, 2)]);
    assert_eq!(gaps(&state, 4), vec![gap(0, 2, true)]);
    assert_eq!(tick_to(&mut state, START + 3), vec![]);
    // The clock does not go back, and a tick told twice declares nothing.
    assert_eq!(tick_to(&mut state, START + 1), vec![]);
    assert_eq!(tick_to(&mut state, START + 3), vec![]);
}

// A gap that closes within the grace period was messages out of order: the
// application is never told of it, and the message that closed it is not
// late.
#[test]
fn a_gap_that_closes_within_the_grace_period_is_never_reported() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 3);

    assert_eq!(
        take(&mut state, 1, &chain[2]),
        vec![told(&chain[2], 1, EPOCH, false)]
    );
    assert_eq!(tick_to(&mut state, START + 1), vec![]);
    assert_eq!(
        take(&mut state, 2, &chain[0]),
        vec![told(&chain[0], 2, EPOCH, false)]
    );
    assert_eq!(gaps(&state, 4), vec![gap(1, 1, false)]);
    assert_eq!(
        take(&mut state, 3, &chain[1]),
        vec![told(&chain[1], 3, EPOCH, false)]
    );
    assert_eq!(gaps(&state, 4), vec![]);
    for slot in 2..8 {
        assert_eq!(tick_to(&mut state, START + slot), vec![]);
    }
}

// What a recovered message shows to be missing is declared at once: it did
// not arrive in transit order, so nothing is waited for.
#[test]
fn a_message_that_recovery_brought_declares_what_it_reveals_at_once() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    let mut effects = Vec::new();

    let accepted = accept(
        &mut state,
        &chain[3],
        hash_of(&chain[3]),
        Origin::Peer(id(1)),
        DeliverySource::Recovery,
        &mut effects,
    );

    assert_eq!(
        accepted,
        Ok(Accepted::Delivered {
            late: false,
            conflicts_with: None
        })
    );
    assert_eq!(
        notifications(&effects),
        vec![
            AppNotification::Delivered(Box::new(Delivery {
                message: chain[3].clone(),
                hash: hash_of(&chain[3]),
                origin: Origin::Peer(id(1)),
                source: DeliverySource::Recovery,
                late: false,
                conflicts_with: None,
                first_epoch: EpochIndex::new(EPOCH),
            })),
            detected(4, 0, 2),
        ]
    );
    assert_eq!(effects.len(), 2, "the acceptance point sends nothing");
    assert_eq!(gaps(&state, 4), vec![gap(0, 2, true)]);
}

// ---- gaps: detected, updated, given up -------------------------------------

// A message for a position the application was told is missing is late.
// With it the application is told what is left of the range, and how the
// parent hashes around the position stand: not all checked while a
// neighbour is missing, verified once both are held and agree.
#[test]
fn a_fill_of_a_declared_gap_is_late_and_updates_the_gap() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    take(&mut state, 1, &chain[3]);
    tick_to(&mut state, START + 1);
    assert_eq!(tick_to(&mut state, START + 2), vec![detected(4, 0, 2)]);
    let updated =
        |before: SeqRange, after: Vec<SeqRange>, chain: ChainCheck| AppNotification::GapUpdated {
            stream: stream_of(4),
            before,
            after,
            chain,
        };

    assert_eq!(
        take(&mut state, 1, &chain[1]),
        vec![
            told(&chain[1], 1, EPOCH, true),
            updated(
                range(0, 2),
                vec![range(0, 0), range(2, 2)],
                ChainCheck::Incomplete
            ),
        ]
    );
    assert_eq!(gaps(&state, 4), vec![gap(0, 0, true), gap(2, 2, true)]);

    assert_eq!(
        take(&mut state, 2, &chain[2]),
        vec![
            told(&chain[2], 2, EPOCH, true),
            updated(range(2, 2), vec![], ChainCheck::Verified),
        ]
    );
    assert_eq!(
        take(&mut state, 3, &chain[0]),
        vec![
            told(&chain[0], 3, EPOCH, true),
            updated(range(0, 0), vec![], ChainCheck::Verified),
        ]
    );
    assert_eq!(gaps(&state, 4), vec![]);
}

// A fill of a gap the application was not yet told of is not late and is
// told as any delivery. What is left of the gap is declared when its grace
// period ends, as the ranges it then is.
#[test]
fn a_fill_of_a_suspected_gap_is_not_late_and_what_is_left_is_declared_later() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    take(&mut state, 1, &chain[3]);

    assert_eq!(
        take(&mut state, 1, &chain[1]),
        vec![told(&chain[1], 1, EPOCH, false)]
    );
    assert_eq!(tick_to(&mut state, START + 1), vec![]);
    assert_eq!(
        tick_to(&mut state, START + 2),
        vec![detected(4, 0, 0), detected(4, 2, 2)]
    );
}

// A fill whose parent does not match is delivered, is reported as a chain
// conflict, and the update of its gap says so: the range is not reported
// as cleanly repaired.
#[test]
fn a_fill_that_names_a_wrong_parent_updates_its_gap_with_a_conflict() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 3);
    take(&mut state, 1, &chain[0]);
    take(&mut state, 1, &chain[2]);
    tick_to(&mut state, START + 2);
    // It names no parent, and sequence number 0 is held.
    let stray = message(4, 1, b"stray");

    assert_eq!(
        take(&mut state, 1, &stray),
        vec![
            told(&stray, 1, EPOCH, true),
            AppNotification::ChainConflict {
                stream: stream_of(4),
                sequence: 1,
                message: hash_of(&stray),
                parent_claimed: None,
                predecessors: vec![hash_of(&chain[0])],
            },
            AppNotification::ChainConflict {
                stream: stream_of(4),
                sequence: 2,
                message: hash_of(&chain[2]),
                parent_claimed: Some(hash_of(&chain[1])),
                predecessors: vec![hash_of(&stray)],
            },
            AppNotification::GapUpdated {
                stream: stream_of(4),
                before: range(1, 1),
                after: vec![],
                chain: ChainCheck::Conflict,
            },
        ]
    );
}

/// The ranges `effects` report as not recovered, with reason and whether
/// they were given up, ascending.
fn not_recovered(told: &[AppNotification]) -> Vec<(u64, u64, UnrecoverableReason, bool)> {
    let mut ranges: Vec<_> = told
        .iter()
        .filter_map(|notification| match notification {
            AppNotification::GapUnrecoverable {
                range,
                reason,
                given_up,
                ..
            } => Some((range.first(), range.last(), *reason, *given_up)),
            _ => None,
        })
        .collect();
    ranges.sort_by_key(|(first, ..)| *first);
    ranges
}

// The node asks for nothing further back than the backfill window. What a
// message shows to be missing beyond it is given up at once, and the
// application is told so. A message for such a position that arrives all
// the same is delivered, once, marked late, and reopens no gap.
#[test]
fn positions_beyond_the_backfill_window_are_given_up_and_delivered_late_once() {
    let mut state = node(RecoveryConfig {
        backfill_window: 4,
        ..RecoveryConfig::default()
    });
    let chain = chained(4, 11);
    take(&mut state, 1, &chain[0]);

    let told_of = take(&mut state, 1, &chain[10]);
    assert_eq!(
        told_of,
        vec![
            told(&chain[10], 1, EPOCH, false),
            unrecoverable(4, 1, 5, UnrecoverableReason::BeyondBackfillWindow, true),
        ]
    );
    assert_eq!(gaps(&state, 4), vec![gap(6, 9, false)]);

    assert_eq!(
        take(&mut state, 2, &chain[3]),
        vec![told(&chain[3], 2, EPOCH, true)]
    );
    assert_eq!(gaps(&state, 4), vec![gap(6, 9, false)]);
    assert_dropped_unchanged(&mut state, 3, &chain[3], DropCause::Duplicate);

    // What is within the window is declared as any gap.
    tick_to(&mut state, START + 1);
    assert_eq!(tick_to(&mut state, START + 2), vec![detected(4, 6, 9)]);
}

// The same where the store does not keep the body of the late message:
// that it was taken is the track's to know. Two bodies fill the stream of
// `narrow_streams`, and what lies more than four positions below them was
// given up. A message for such a position is delivered late and its body
// leaves at once; its copy finds the position settled.
#[test]
fn a_late_message_whose_body_is_not_kept_is_delivered_once() {
    let mut state = node(RecoveryConfig {
        backfill_window: 4,
        ..narrow_streams()
    });
    assert_eq!(
        not_recovered(&take(&mut state, 1, &bulk(4, 100, 0x61))),
        [(0, 95, UnrecoverableReason::BeyondBackfillWindow, true)]
    );
    take(&mut state, 1, &bulk(4, 101, 0x61));

    let late = bulk(4, 7, 0x62);
    assert_eq!(
        take(&mut state, 2, &late),
        vec![told(&late, 2, EPOCH, true)]
    );
    assert!(!store(&state).contains(&hash_of(&late)));
    assert_dropped_unchanged(&mut state, 3, &late, DropCause::Settled);
    assert_dropped_unchanged(&mut state, 1, &late, DropCause::Settled);
}

// A stream has at most as many missing ranges as the settings say. One
// more, and the lowest is given up.
#[test]
fn of_more_gaps_than_a_stream_may_have_the_lowest_is_given_up() {
    let mut state = node(RecoveryConfig {
        max_gaps_per_stream: 2,
        ..RecoveryConfig::default()
    });
    for sequence in [1, 3] {
        let m = message(4, sequence, b"odd");
        assert_eq!(take(&mut state, 1, &m), vec![told(&m, 1, EPOCH, false)]);
    }
    assert_eq!(gaps(&state, 4), vec![gap(0, 0, false), gap(2, 2, false)]);

    let third = message(4, 5, b"odd");
    assert_eq!(
        take(&mut state, 1, &third),
        vec![
            told(&third, 1, EPOCH, false),
            unrecoverable(4, 0, 0, UnrecoverableReason::TooManyGaps, true),
        ]
    );
    assert_eq!(gaps(&state, 4), vec![gap(2, 2, false), gap(4, 4, false)]);

    // A message for the position given up is delivered late. The one after
    // it names no parent, which is now seen.
    let late = message(4, 0, b"even");
    assert_eq!(
        take(&mut state, 1, &late),
        vec![
            told(&late, 1, EPOCH, true),
            AppNotification::ChainConflict {
                stream: stream_of(4),
                sequence: 1,
                message: hash_of(&message(4, 1, b"odd")),
                parent_claimed: None,
                predecessors: vec![hash_of(&late)],
            },
        ]
    );
    assert_eq!(gaps(&state, 4), vec![gap(2, 2, false), gap(4, 4, false)]);
}

// A message for a missing position gives nothing up, whoever brings it
// and in whatever order. One that lies strictly inside a missing range
// makes two ranges of one; where the stream has as many ranges as it
// tracks, such a message is refused and its position stays missing. A
// peer that brings every other message of a range can therefore not make
// the node give up, and later refuse, the messages in between.
//
// The stream tracks four ranges and is met at sequence number 20. Node 1
// brings the odd positions: three are taken and make four ranges, the
// others are refused. Node 2 then brings every message in order: each is
// at the lower end of a range, and all twenty are delivered.
#[test]
fn a_message_inside_a_missing_range_is_refused_where_it_would_make_one_range_too_many() {
    let mut state = node(RecoveryConfig {
        max_gaps_per_stream: 4,
        ..RecoveryConfig::default()
    });
    let chain = chained(4, 21);
    let at = |sequence: usize| chain[sequence].clone();
    take(&mut state, 3, &at(20));
    assert_eq!(gaps(&state, 4), vec![gap(0, 19, false)]);

    for sequence in [1, 3, 5] {
        assert_eq!(
            take(&mut state, 1, &at(sequence)),
            vec![told(&at(sequence), 1, EPOCH, false)]
        );
    }
    let four = vec![
        gap(0, 0, false),
        gap(2, 2, false),
        gap(4, 4, false),
        gap(6, 19, false),
    ];
    assert_eq!(gaps(&state, 4), four);
    for sequence in [7, 9, 11, 13, 15, 17] {
        assert_dropped_unchanged(&mut state, 1, &at(sequence), DropCause::GapLimit);
    }
    assert_eq!(gaps(&state, 4), four);
    // The upper end of the range fits.
    assert_eq!(
        take(&mut state, 1, &at(19)),
        vec![told(&at(19), 1, EPOCH, false)]
    );

    let mut delivered = 0;
    for sequence in (0..19).filter(|sequence| ![1, 3, 5].contains(sequence)) {
        let told_of = take(&mut state, 2, &at(sequence));
        assert_eq!(not_recovered(&told_of), [], "sequence number {sequence}");
        delivered += 1;
    }
    assert_eq!(delivered, 16);
    assert_eq!(gaps(&state, 4), vec![]);
    for slot in 1..4 {
        assert_eq!(tick_to(&mut state, START + slot), vec![]);
    }
}

// The record of the positions a node gave up is bounded: of more ranges
// than a stream may have gaps, the lowest is forgotten. A message for a
// forgotten position is dropped, and so is one for a position accepted
// before whose content the node no longer knows; one for a position still
// remembered as given up is delivered late.
//
// The backfill window is two positions. Sequence numbers 0, 10, 20 and 30
// arrive: each gives up what is more than two below it, 1 to 7, then 8 to
// 17 but for 10, then 18 to 27 but for 20. The record holds two ranges, so
// the lowest, 1 to 9, is forgotten.
#[test]
fn the_record_of_given_up_positions_forgets_its_lowest_range() {
    let mut state = node(RecoveryConfig {
        backfill_window: 2,
        max_gaps_per_stream: 2,
        ..RecoveryConfig::default()
    });
    let beyond = UnrecoverableReason::BeyondBackfillWindow;
    let at = |sequence: u64| message(4, sequence, b"tens");
    take(&mut state, 1, &at(0));

    assert_eq!(
        not_recovered(&take(&mut state, 1, &at(10))),
        [(1, 7, beyond, true)]
    );
    assert_eq!(
        not_recovered(&take(&mut state, 1, &at(20))),
        [(8, 9, beyond, true), (11, 17, beyond, true)]
    );
    assert_eq!(
        not_recovered(&take(&mut state, 1, &at(30))),
        [(18, 19, beyond, true), (21, 27, beyond, true)]
    );
    assert_eq!(gaps(&state, 4), vec![gap(28, 29, false)]);

    // Forgotten: dropped unseen.
    let forgotten = message(4, 5, b"five");
    assert_dropped_unchanged(&mut state, 1, &forgotten, DropCause::Settled);
    // Remembered: delivered late, once.
    for sequence in [12, 22] {
        let remembered = message(4, sequence, b"late");
        assert_eq!(
            take(&mut state, 1, &remembered),
            vec![told(&remembered, 1, EPOCH, true)]
        );
        assert_dropped_unchanged(&mut state, 2, &remembered, DropCause::Duplicate);
    }
    assert_eq!(gaps(&state, 4), vec![gap(28, 29, false)]);
}

// The worked example of the design: retention 2 and one epoch more, so a
// horizon of three epochs. A gap is revealed during epoch 10, when the head
// reaches 50. The install of 11 records that head. The installs of 12 and
// 13 find no head recorded three epochs back. The install of 14 finds the
// one of 11: whatever is still missing at or below 50 is given up, and
// what went missing later is not.
#[test]
fn the_horizon_example_of_the_design() {
    let mut state = node_as(NODE, 10, RecoveryConfig::default(), &[1, 2, 3]);
    for sequence in [48, 50] {
        let m = message(4, sequence, b"ten");
        assert_eq!(take(&mut state, 1, &m), vec![told(&m, 1, 10, false)]);
    }
    tick_to(&mut state, 1001);
    assert_eq!(
        tick_to(&mut state, 1002),
        vec![detected(4, 0, 47), detected(4, 49, 49)]
    );

    assert_eq!(install(&mut state, 11), vec![]);
    assert_eq!(install(&mut state, 12), vec![]);
    let later = message(4, 60, b"twelve");
    assert_eq!(
        take(&mut state, 1, &later),
        vec![told(&later, 1, 12, false)]
    );
    tick_to(&mut state, 1201);
    assert_eq!(tick_to(&mut state, 1202), vec![detected(4, 51, 59)]);
    assert_eq!(install(&mut state, 13), vec![]);

    let horizon = UnrecoverableReason::HorizonPassed;
    assert_eq!(
        install(&mut state, 14),
        vec![
            unrecoverable(4, 0, 47, horizon, true),
            unrecoverable(4, 49, 49, horizon, true),
        ]
    );
    assert_eq!(gaps(&state, 4), vec![gap(51, 59, true)]);

    // A message for a position given up arrives: delivered late, once.
    let old = message(4, 20, b"old");
    assert_eq!(take(&mut state, 1, &old), vec![told(&old, 1, 14, true)]);
    assert_dropped_unchanged(&mut state, 2, &old, DropCause::Duplicate);

    // The head of 12 was 50 as well; the one of 13 was 60.
    assert_eq!(install(&mut state, 15), vec![]);
    assert_eq!(
        install(&mut state, 16),
        vec![unrecoverable(4, 51, 59, horizon, true)]
    );
    assert_eq!(gaps(&state, 4), vec![]);
}

// ---- the parent hashes -----------------------------------------------------

/// The topic of the chain vectors of the design: the bytes 00 to 1f.
fn vector_topic() -> TopicId {
    let mut id = [0_u8; 32];
    for (byte, value) in id.iter_mut().zip(0_u8..) {
        *byte = value;
    }
    TopicId::from_id(id)
}

/// The publisher of the chain vectors: the first test key of RFC 8032.
fn vector_signer() -> Ed25519Signer {
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .expect("hex")
            .try_into()
            .expect("32 bytes");
    Ed25519Signer::from_seed(&seed)
}

/// A message of the chain vectors at `sequence`, signed by their
/// publisher, with its hash.
fn vector(
    sequence: u64,
    parent: Option<&MessageHash>,
    payload: &[u8],
) -> (MessageHash, SignedMessage) {
    let signer = vector_signer();
    let plain = PlainMessage {
        scheme: crate::SignatureScheme::Ed25519,
        topic: vector_topic(),
        publisher_id: signer.public_key().into(),
        parent_hash: parent.cloned(),
        sequence,
        timestamp: Timestamp::from_millis(1_700_000_000_000 + sequence),
        payload: MessagePayload::Opaque(Arc::from(payload)),
    };
    let message = profile()
        .sign_message(&signer, plain)
        .expect("the vectors have a CIP form");
    (hash_of(&message), message)
}

// The chain of the design's vectors, `m0` to `m3`, and its fork, `m1x` and
// `m2x`, through the message path. After `m0` and `m1`, `m2x` names a
// parent the node does not hold at sequence number 1: one chain conflict.
// `m1x` is then the second content of its sequence number, and brings no
// second conflict for `m2x`, whose parent is now held. `m2` is the second
// content of sequence number 2 and `m3` follows it.
#[test]
fn the_chain_vectors_bring_one_conflict_and_the_fork_two_equivocations() {
    let (h0, m0) = vector(0, None, b"m0");
    let (h1, m1) = vector(1, Some(&h0), b"m1");
    let (h2, m2) = vector(2, Some(&h1), b"m2");
    let (h3, m3) = vector(3, Some(&h2), b"m3");
    let (h1x, m1x) = vector(1, Some(&h0), b"m1x");
    let (h2x, m2x) = vector(2, Some(&h1x), b"m2");
    assert_eq!(
        [&h0, &h1, &h2, &h3, &h1x, &h2x].map(|hash| hex::encode(hash.as_bytes())),
        [
            "7b775a03568377bcf60d20f68bac9168a9db0b568e74f7c921bd601394bfae1a",
            "a14cd0e690bbfe1cf8729b4b0dfaa862544723747116be5a5bebe307f1172a4c",
            "c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e",
            "23b1406be2c596b1ab6c64e06cb74d232536ebc6e10bffb191a470cd16695643",
            "f2b8dd0b03dc42f9ad2560f8a0ec5f89b571069caa178824d31ef3f12e8a6983",
            "d6fed38e9de32a47d27b619f92eaf147561a2326b199cc3d0642d19cc30e3134",
        ]
    );

    let publisher: PublicKey = vector_signer().public_key();
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        RecoveryConfig::default(),
    );
    let restricted = TopicRecord {
        policy: PublicationPolicy::Restricted(BTreeSet::from([publisher])),
        retention: RETENTION,
        ends_at: None,
        schemes: BTreeMap::new(),
    };
    install_as(
        &mut state,
        EPOCH,
        cip_snapshot(
            (0..4).map(|n| (id(n), cip_active([vector_topic()]))),
            [(vector_topic(), restricted)],
        ),
        &[1, 2, 3],
    );
    let stream = StreamKey::of(&m0);
    let delivery_of = |message: &SignedMessage, conflicts_with: Option<&MessageHash>| {
        AppNotification::Delivered(Box::new(Delivery {
            message: message.clone(),
            hash: hash_of(message),
            origin: Origin::Peer(id(1)),
            source: DeliverySource::Dissemination,
            late: false,
            conflicts_with: conflicts_with.cloned(),
            first_epoch: EpochIndex::new(EPOCH),
        }))
    };

    assert_eq!(take(&mut state, 1, &m0), vec![delivery_of(&m0, None)]);
    assert_eq!(take(&mut state, 1, &m1), vec![delivery_of(&m1, None)]);
    assert_eq!(
        take(&mut state, 1, &m2x),
        vec![
            delivery_of(&m2x, None),
            AppNotification::ChainConflict {
                stream: stream.clone(),
                sequence: 2,
                message: h2x.clone(),
                parent_claimed: Some(h1x.clone()),
                predecessors: vec![h1.clone()],
            },
        ]
    );
    assert_eq!(
        take(&mut state, 1, &m1x),
        vec![
            delivery_of(&m1x, Some(&h1)),
            AppNotification::Equivocation {
                stream: stream.clone(),
                sequence: 1,
                first: h1.clone(),
                second: h1x,
            },
        ]
    );
    assert_eq!(
        take(&mut state, 1, &m2),
        vec![
            delivery_of(&m2, Some(&h2x)),
            AppNotification::Equivocation {
                stream,
                sequence: 2,
                first: h2x,
                second: h2,
            },
        ]
    );
    assert_eq!(take(&mut state, 1, &m3), vec![delivery_of(&m3, None)]);
}

// A chain delivered in any order of arrival brings no conflict.
#[test]
fn a_correct_chain_brings_no_conflict_in_whatever_order_it_arrives() {
    let chain = chained(4, 5);
    for order in [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0], [2, 0, 4, 1, 3]] {
        let mut state = node(RecoveryConfig::default());
        for index in order {
            let told_of = take(&mut state, 1, &chain[index]);
            assert!(
                !told_of.iter().any(|notification| matches!(
                    notification,
                    AppNotification::ChainConflict { .. }
                )),
                "{order:?}"
            );
        }
    }
}

// ---- the acceptance allowance ----------------------------------------------

/// A message of node `publisher` with the largest payload, accounted at
/// 65,792 bytes: what a stream's allowance regains in a tick.
pub(super) fn largest(publisher: u16, sequence: u64) -> SignedMessage {
    message(
        publisher,
        sequence,
        &vec![0x6c; crate::cip::message::MAX_PAYLOAD_LEN],
    )
}

// A stream's allowance is 1,048,576 bytes: fifteen messages of the largest
// payload and not sixteen. The sixteenth is dropped, and nothing of it is
// kept. A tick later the allowance covers it and the same message is
// accepted; the one after it has to wait in its turn. Another publisher's
// stream has its own allowance.
#[test]
fn a_message_the_allowance_does_not_cover_is_dropped_and_accepted_later() {
    let mut state = node(with_wide_budget(RecoveryConfig::default()));
    for sequence in 0..15 {
        assert_eq!(receive(&mut state, 1, &largest(4, sequence)).0, Ok(()));
    }
    let sixteenth = largest(4, 15);
    assert_dropped_unchanged(&mut state, 1, &sixteenth, DropCause::RateLimited);
    assert_dropped_unchanged(&mut state, 2, &sixteenth, DropCause::RateLimited);

    assert_eq!(receive(&mut state, 1, &largest(5, 0)).0, Ok(()));

    apply(&mut state, tick(START + 1));
    let (outcome, effects) = receive(&mut state, 2, &sixteenth);
    assert_eq!(outcome, Ok(()));
    assert_eq!(forwards(&effects), forwarded(&sixteenth, &[1, 3]));
    assert!(store(&state).contains(&hash_of(&sixteenth)));
    assert_dropped_unchanged(&mut state, 1, &largest(4, 16), DropCause::RateLimited);
    // A small message is covered by what is left.
    assert_eq!(receive(&mut state, 1, &message(4, 16, b"small")).0, Ok(()));

    // The allowance never holds more than its capacity, however long the
    // stream was quiet.
    apply(&mut state, tick(START + 90));
    for sequence in 17..32 {
        assert_eq!(receive(&mut state, 1, &largest(4, sequence)).0, Ok(()));
    }
    assert_dropped_unchanged(&mut state, 1, &largest(4, 32), DropCause::RateLimited);
}

// A message the node refuses takes nothing from its stream's allowance,
// whatever the refusal: a copy of one the node holds, and a message for a
// position that is settled. Fifteen messages of the largest payload leave
// the stream 61,696 bytes; the copies change nothing of that, so a small
// message is still covered and one of the largest still is not.
#[test]
fn a_refused_message_takes_nothing_from_the_allowance() {
    let mut state = node(with_wide_budget(RecoveryConfig::default()));
    let settled = largest(4, 0);
    assert_eq!(receive(&mut state, 1, &settled).0, Ok(()));
    // Its body expires, and the stream regains its whole allowance.
    for later in 1..=RETENTION + 1 {
        install(&mut state, EPOCH + later);
    }
    assert!(!store(&state).contains(&hash_of(&settled)));
    for sequence in 1..16 {
        assert_eq!(receive(&mut state, 1, &largest(4, sequence)).0, Ok(()));
    }

    for _ in 0..4 {
        assert_dropped_unchanged(&mut state, 2, &settled, DropCause::Settled);
        assert_dropped_unchanged(&mut state, 2, &largest(4, 15), DropCause::Duplicate);
    }

    assert_dropped_unchanged(&mut state, 1, &largest(4, 16), DropCause::RateLimited);
    assert_eq!(receive(&mut state, 1, &message(4, 16, b"small")).0, Ok(()));
}

// What a peer brings of a stream's past cannot hold up what the stream
// publishes now. A message for a position the node gave up is accepted
// only while half the allowance is left after it; a message above the
// head may use all of it.
//
// The node meets the stream at sequence number 2000, so everything below
// 976 was given up and is taken, late, when it arrives. Node 1 brings old
// messages of the largest payload: seven are covered and the eighth is
// not. The stream's new messages are still accepted, eight of them at
// once, and then one for every tick, while the old one waits.
#[test]
fn old_messages_leave_half_the_allowance_to_the_head_of_the_stream() {
    let mut state = node(with_wide_budget(RecoveryConfig::default()));
    take(&mut state, 2, &message(4, 2000, b"head"));

    for sequence in 0..7 {
        let old = largest(4, sequence);
        let (outcome, effects) = receive(&mut state, 1, &old);
        assert_eq!(outcome, Ok(()), "sequence number {sequence}");
        assert_eq!(forwards(&effects), forwarded(&old, &[2, 3]));
    }
    let eighth = largest(4, 7);
    assert_dropped_unchanged(&mut state, 1, &eighth, DropCause::RateLimited);

    for sequence in 2001..2009 {
        assert_eq!(receive(&mut state, 2, &largest(4, sequence)).0, Ok(()));
    }
    assert_dropped_unchanged(&mut state, 2, &largest(4, 2009), DropCause::RateLimited);

    for ticks in 1..=20 {
        apply(&mut state, tick(START + ticks));
        assert_dropped_unchanged(&mut state, 1, &eighth, DropCause::RateLimited);
        let new = largest(4, 2008 + ticks);
        assert_eq!(receive(&mut state, 2, &new).0, Ok(()), "tick {ticks}");
    }

    // The stream falls silent: the allowance fills, and above its half
    // the old messages are taken again.
    apply(&mut state, tick(START + 40));
    assert_eq!(receive(&mut state, 1, &eighth).0, Ok(()));
}

// A burst that arrives out of order has the allowance a burst in order
// has. Messages overtake one another in transit, so one that arrives after
// its successor fills a gap the node only suspects, and such a fill may
// use the whole allowance. Fifteen messages of the largest payload are
// accepted in whatever order they come, the sixteenth is not, and nothing
// is left missing.
#[test]
fn a_burst_that_arrives_out_of_order_has_the_whole_allowance() {
    let swapped: Vec<u64> = (0..7)
        .flat_map(|pair| [2 * pair + 1, 2 * pair])
        .chain([14])
        .collect();
    let reversed: Vec<u64> = (0..15).rev().collect();
    let scattered = vec![7, 0, 14, 3, 10, 1, 12, 5, 8, 2, 13, 6, 9, 4, 11];
    for order in [swapped, reversed, scattered] {
        let mut state = node(with_wide_budget(RecoveryConfig::default()));
        for sequence in &order {
            assert_eq!(
                receive(&mut state, 1, &largest(4, *sequence)).0,
                Ok(()),
                "{order:?}, sequence number {sequence}"
            );
        }
        assert_eq!(gaps(&state, 4), vec![], "{order:?}");
        assert_dropped_unchanged(&mut state, 1, &largest(4, 15), DropCause::RateLimited);
    }
}

// A fill has the whole allowance only while its gap is suspected. The
// node meets the stream at sequence number 2000, so the 1024 positions
// below are missing, and for the grace period of two ticks they may be in
// transit: node 1 brings fifteen of them at once, and one more a tick
// later. With the second tick the gap is declared. From then on a message
// for it has to leave half the allowance, so the stream's new messages
// are accepted, one for every tick, and the old one waits until the
// stream falls silent.
#[test]
fn a_fill_leaves_the_reserve_once_its_gap_is_declared() {
    let mut state = node(with_wide_budget(RecoveryConfig::default()));
    take(&mut state, 2, &message(4, 2000, b"head"));
    assert_eq!(gaps(&state, 4), vec![gap(976, 1999, false)]);

    for sequence in 976..991 {
        assert_eq!(
            receive(&mut state, 1, &largest(4, sequence)).0,
            Ok(()),
            "sequence number {sequence}"
        );
    }
    assert_dropped_unchanged(&mut state, 1, &largest(4, 991), DropCause::RateLimited);
    assert_eq!(tick_to(&mut state, START + 1), vec![]);
    let within = largest(4, 991);
    let told_of = take(&mut state, 1, &within);
    assert_eq!(told_of.first(), Some(&told(&within, 1, EPOCH, false)));

    assert_eq!(tick_to(&mut state, START + 2), vec![detected(4, 992, 1999)]);
    let old = largest(4, 992);
    assert_dropped_unchanged(&mut state, 1, &old, DropCause::RateLimited);
    assert_eq!(receive(&mut state, 2, &largest(4, 2001)).0, Ok(()));
    for ticks in 3..=10 {
        apply(&mut state, tick(START + ticks));
        assert_dropped_unchanged(&mut state, 1, &old, DropCause::RateLimited);
        let new = largest(4, 1999 + ticks);
        assert_eq!(receive(&mut state, 2, &new).0, Ok(()), "tick {ticks}");
    }

    apply(&mut state, tick(START + 30));
    let told_of = take(&mut state, 1, &old);
    assert_eq!(told_of.first(), Some(&told(&old, 1, EPOCH, true)));
}

// The allowance is the stream's, whoever brings its messages, and the
// reserve is for what lies above the head the node knows. A node that has
// not met the stream's present cannot tell an old message from a new one:
// node 1 brings the stream from its beginning, in order, sixteen messages
// that take the whole allowance and then one of the largest payload for
// every tick. Each is above the head and is accepted, and the messages
// the publisher sends meanwhile, which node 2 brings, are refused.
//
// That lasts until one new message is accepted. With it the head is where
// the stream is, what node 1 brings next was given up, and a message for
// a position given up leaves the reserve: the new messages are accepted
// from then on, whichever of the two comes first.
#[test]
fn a_stream_met_from_its_beginning_is_held_up_until_a_new_message_is_accepted() {
    let mut state = node(with_wide_budget(RecoveryConfig::default()));
    for sequence in 0..15 {
        assert_eq!(receive(&mut state, 1, &largest(4, sequence)).0, Ok(()));
    }
    // What fifteen leave of the allowance: 61,696 bytes.
    assert_eq!(receive(&mut state, 1, &sized(4, 15, 61_440)).0, Ok(()));
    assert_dropped_unchanged(&mut state, 2, &largest(4, 2000), DropCause::RateLimited);
    assert_dropped_unchanged(
        &mut state,
        2,
        &message(4, 2000, b"new"),
        DropCause::RateLimited,
    );

    for ticks in 1..=20 {
        apply(&mut state, tick(START + ticks));
        let old = largest(4, 15 + ticks);
        assert_eq!(receive(&mut state, 1, &old).0, Ok(()), "tick {ticks}");
        let new = largest(4, 2000 + ticks);
        assert_dropped_unchanged(&mut state, 2, &new, DropCause::RateLimited);
        let small = message(4, 2000 + ticks, b"new");
        assert_dropped_unchanged(&mut state, 2, &small, DropCause::RateLimited);
    }

    // A new message that arrives before the old one of its tick.
    apply(&mut state, tick(START + 21));
    assert_eq!(receive(&mut state, 2, &largest(4, 2021)).0, Ok(()));
    let old = largest(4, 36);
    assert_dropped_unchanged(&mut state, 1, &old, DropCause::RateLimited);
    for ticks in 22..=30 {
        apply(&mut state, tick(START + ticks));
        assert_dropped_unchanged(&mut state, 1, &old, DropCause::RateLimited);
        let new = largest(4, 2000 + ticks);
        assert_eq!(receive(&mut state, 2, &new).0, Ok(()), "tick {ticks}");
    }
}

// The node's own publications are exempt, and take nothing from the
// allowance of the node's stream.
#[test]
fn the_nodes_own_publications_are_exempt_from_the_allowance() {
    let mut state = node(with_wide_budget(RecoveryConfig::default()));
    for sequence in 0..20 {
        let own = largest(NODE, sequence);
        let (outcome, effects) = publish(&mut state, &own);
        assert_eq!(outcome, Ok(()), "sequence number {sequence}");
        assert_eq!(forwards(&effects), forwarded(&own, &[1, 2, 3]));
    }
    // Messages of the same stream that a peer brings have the whole
    // allowance.
    for sequence in 20..35 {
        assert_eq!(receive(&mut state, 1, &largest(NODE, sequence)).0, Ok(()));
    }
    assert_dropped_unchanged(&mut state, 1, &largest(NODE, 35), DropCause::RateLimited);
    // And a publication is still not held to it.
    assert_eq!(publish(&mut state, &largest(NODE, 35)).0, Ok(()));
}

// ---- what the node remembers of the contents of a position -----------------

// The contents a node remembers without a body are those of at most
// sixteen positions of a stream, the highest. Two bodies fill the stream
// of `narrow_streams` at the sequence numbers 100 and 101, so every body
// below leaves in its own insertion. Eighteen such positions are accepted:
// the node remembers what it accepted at the sixteen highest, and of the
// two lowest only that they are accepted.
#[test]
fn the_contents_of_at_most_sixteen_positions_are_remembered_without_a_body() {
    let mut state = node(narrow_streams());
    for sequence in [100, 101] {
        assert_eq!(receive(&mut state, 1, &bulk(4, sequence, 0x61)).0, Ok(()));
    }
    for sequence in 0..18 {
        // The allowance regains one such message per tick.
        apply(&mut state, tick(START + 1 + sequence));
        let first = bulk(4, sequence, 0x62);
        assert_eq!(receive(&mut state, 1, &first).0, Ok(()));
        assert!(!store(&state).contains(&hash_of(&first)));
    }
    assert_eq!(store(&state).len(), 2);

    for sequence in 2..18 {
        assert_dropped_unchanged(
            &mut state,
            2,
            &bulk(4, sequence, 0x62),
            DropCause::Duplicate,
        );
    }
    for sequence in [0, 1] {
        // The same content, and another: the position is accepted, and
        // that is all the node knows.
        assert_dropped_unchanged(&mut state, 2, &bulk(4, sequence, 0x62), DropCause::Settled);
        assert_dropped_unchanged(
            &mut state,
            2,
            &message(4, sequence, b"x"),
            DropCause::Settled,
        );
    }

    // At a remembered position a second content is recognised and a third
    // refused.
    apply(&mut state, tick(START + 30));
    let second = message(4, 17, b"second");
    let (outcome, effects) = receive(&mut state, 1, &second);
    assert_eq!(outcome, Ok(()));
    assert_eq!(
        notifications(&effects),
        vec![
            AppNotification::Delivered(Box::new(Delivery {
                message: second.clone(),
                hash: hash_of(&second),
                origin: Origin::Peer(id(1)),
                source: DeliverySource::Dissemination,
                late: false,
                conflicts_with: Some(hash_of(&bulk(4, 17, 0x62))),
                first_epoch: EpochIndex::new(EPOCH),
            })),
            AppNotification::Equivocation {
                stream: stream_of(4),
                sequence: 17,
                first: hash_of(&bulk(4, 17, 0x62)),
                second: hash_of(&second),
            },
        ]
    );
    assert_eq!(forwards(&effects), forwarded(&second, &[2, 3]));
    // Its body is not kept: the store's slot would record it as the first
    // content of its position.
    assert!(!store(&state).contains(&hash_of(&second)));
    assert!(store(&state).slot_hashes(&stream_of(4), 17).is_empty());
    assert_dropped_unchanged(&mut state, 2, &second, DropCause::Duplicate);
    assert_dropped_unchanged(
        &mut state,
        2,
        &message(4, 17, b"third"),
        DropCause::SequenceConflict,
    );
}

// What the node remembers of the contents of a position it remembers for
// as long as the body would have been held: a message accepted in epoch e
// on a topic with retention R until the install of e + R + 1. After it the
// position is accepted and no more is known of it.
#[test]
fn the_contents_remembered_without_a_body_are_let_go_when_the_body_would_expire() {
    let mut state = node(narrow_streams());
    for sequence in [100, 101] {
        assert_eq!(receive(&mut state, 1, &bulk(4, sequence, 0x61)).0, Ok(()));
    }
    let [first, second] = [0x62, 0x63].map(|fill| bulk(4, 7, fill));
    assert_eq!(receive(&mut state, 1, &first).0, Ok(()));
    assert!(!store(&state).contains(&hash_of(&first)));

    for later in 1..=RETENTION {
        install(&mut state, EPOCH + later);
        assert_dropped_unchanged(&mut state, 1, &first, DropCause::Duplicate);
    }

    install(&mut state, EPOCH + RETENTION + 1);
    assert_dropped_unchanged(&mut state, 1, &first, DropCause::Settled);
    assert_dropped_unchanged(&mut state, 1, &second, DropCause::Settled);
}

// A pair is remembered as long as the later of its two would have been
// held, or until the horizon rule settles the position, whichever comes
// first. The second content arrives two epochs after the first, so the
// first alone would be let go at the install of e + R + 1: the pair is
// still known then, and a third content is refused as beyond it. One
// install later the stream's floor has passed the position.
#[test]
fn a_pair_is_remembered_as_long_as_the_later_of_the_two() {
    let mut state = node(narrow_streams());
    for sequence in [100, 101] {
        assert_eq!(receive(&mut state, 1, &bulk(4, sequence, 0x61)).0, Ok(()));
    }
    let [first, second, third] = [0x62, 0x63, 0x64].map(|fill| bulk(4, 7, fill));
    assert_eq!(receive(&mut state, 1, &first).0, Ok(()));
    install(&mut state, EPOCH + 1);
    install(&mut state, EPOCH + RETENTION);

    let (outcome, effects) = receive(&mut state, 1, &second);
    assert_eq!(outcome, Ok(()));
    assert!(
        notifications(&effects).contains(&AppNotification::Equivocation {
            stream: stream_of(4),
            sequence: 7,
            first: hash_of(&first),
            second: hash_of(&second),
        })
    );

    install(&mut state, EPOCH + RETENTION + 1);
    assert_dropped_unchanged(&mut state, 1, &third, DropCause::SequenceConflict);
    assert_dropped_unchanged(&mut state, 1, &first, DropCause::Duplicate);
    assert_dropped_unchanged(&mut state, 1, &second, DropCause::Duplicate);

    // The head recorded at the install of e + 1 is R + 1 epochs back.
    install(&mut state, EPOCH + RETENTION + 2);
    for settled in [&first, &second, &third] {
        assert_dropped_unchanged(&mut state, 1, settled, DropCause::Settled);
    }
}

// The same where the topic's retention changes between the two contents.
// The first is accepted, and not kept, under a retention of five epochs;
// the second an epoch later under a retention of one. The pair is
// remembered as long as the first would have been held, through epoch
// e + 5, though the second alone would have gone at the install of e + 3.
// The node waits long for a missing position here, so the horizon rule
// does not settle the position before.
#[test]
fn a_pair_outlives_a_second_content_accepted_under_a_shorter_retention() {
    let mut state = node(RecoveryConfig {
        gap_horizon_extra_epochs: 20,
        ..narrow_streams()
    });
    let retaining = |state: &mut NodeState, index: u64, retention: u64| {
        install_as(
            state,
            index,
            snapshot_retaining(&[topic_t()], retention),
            &[1, 2, 3],
        );
    };
    retaining(&mut state, EPOCH + 1, 5);
    for sequence in [100, 101] {
        assert_eq!(receive(&mut state, 1, &bulk(4, sequence, 0x61)).0, Ok(()));
    }
    let [first, second, third] = [0x62, 0x63, 0x64].map(|fill| bulk(4, 7, fill));
    assert_eq!(receive(&mut state, 1, &first).0, Ok(()));
    assert!(!store(&state).contains(&hash_of(&first)));

    retaining(&mut state, EPOCH + 2, 1);
    assert_eq!(receive(&mut state, 1, &second).0, Ok(()));

    for index in EPOCH + 3..=EPOCH + 6 {
        retaining(&mut state, index, 1);
        assert_dropped_unchanged(&mut state, 1, &third, DropCause::SequenceConflict);
        assert_dropped_unchanged(&mut state, 1, &first, DropCause::Duplicate);
        assert_dropped_unchanged(&mut state, 1, &second, DropCause::Duplicate);
    }
    retaining(&mut state, EPOCH + 7, 1);
    for settled in [&first, &second, &third] {
        assert_dropped_unchanged(&mut state, 1, settled, DropCause::Settled);
    }
}

// ---- a publisher that loses its standing -----------------------------------

/// The chain reader's view in which the topic was confirmed as restricted
/// to the nodes numbered `listed` since the cutoff of the epoch `epoch`.
pub(super) fn restricting(epoch: u64, listed: &[u16]) -> Event {
    let mut narrowing = TipNarrowing::default();
    narrowing.observe(&PublicationPolicy::Restricted(
        listed.iter().map(|n| key(*n)).collect(),
    ));
    Event::TipView(Box::new(TipView {
        horizon: BlockRef {
            height: 1,
            slot: Slot(7),
            hash: [0xb1; 32],
        },
        narrowings: vec![(
            EpochIndex::new(epoch),
            Arc::new(Narrowings::from([(topic_t(), narrowing)])),
        )],
    }))
}

// The chain tip revokes a publisher. The node stops asking for what its
// stream misses, and tells the application so once for each range it had
// declared; the ranges stay missing. The bodies it holds of the stream
// stay. Nothing of the stream is accepted or sent on while that lasts.
// With the next epoch the publisher stands again, and what is missing is
// asked for and accepted as before.
#[test]
fn a_publisher_that_loses_its_standing_has_its_gaps_parked_and_its_bodies_kept() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 5);
    take(&mut state, 1, &chain[0]);
    take(&mut state, 1, &chain[3]);
    tick_to(&mut state, START + 1);
    assert_eq!(tick_to(&mut state, START + 2), vec![detected(4, 1, 2)]);
    let other = message(5, 1, b"other");
    take(&mut state, 1, &other);
    tick_to(&mut state, START + 4);
    let not_acceptable = UnrecoverableReason::PublisherNotAcceptable;

    let effects = apply(&mut state, restricting(EPOCH, &[5]));

    assert_eq!(
        notifications(&effects),
        vec![unrecoverable(4, 1, 2, not_acceptable, false)]
    );
    assert_eq!(effects.len(), 1);
    assert_eq!(
        gaps(&state, 4),
        vec![GapEntry {
            range: range(1, 2),
            declared: true,
            unrecoverable: Some(not_acceptable),
        }]
    );
    assert_eq!(gaps(&state, 5), vec![gap(0, 0, true)], "it stands");
    for held in [&chain[0], &chain[3]] {
        assert!(store(&state).contains(&hash_of(held)));
    }

    // Neither a fill nor a new message of the stream is taken.
    assert_dropped_unchanged(&mut state, 1, &chain[1], DropCause::PublisherRevoked);
    assert_dropped_unchanged(&mut state, 1, &chain[4], DropCause::PublisherRevoked);
    // The view told again changes nothing and tells nothing.
    assert!(apply(&mut state, restricting(EPOCH, &[5])).is_empty());
    assert!(apply(&mut state, restricting(EPOCH, &[5, 3])).is_empty());

    // The next epoch's snapshot permits the publisher.
    assert_eq!(install(&mut state, EPOCH + 1), vec![]);
    assert_eq!(gaps(&state, 4), vec![gap(1, 2, true)]);
    assert_eq!(
        take(&mut state, 1, &chain[1]),
        vec![
            told(&chain[1], 1, EPOCH + 1, true),
            AppNotification::GapUpdated {
                stream: stream_of(4),
                before: range(1, 2),
                after: vec![range(2, 2)],
                chain: ChainCheck::Incomplete,
            },
        ]
    );
}

// The same at an install: a publisher the new epoch's snapshot does not
// permit has its gaps set aside, and one a later snapshot permits again
// has them asked for again, of which the application is told nothing.
#[test]
fn a_publisher_the_next_snapshot_leaves_out_has_its_gaps_parked_at_the_install() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    take(&mut state, 1, &chain[0]);
    take(&mut state, 1, &chain[3]);
    tick_to(&mut state, START + 2);
    let not_acceptable = UnrecoverableReason::PublisherNotAcceptable;
    let without_node_4 = snapshot_leaving_out(4);

    assert_eq!(
        install_as(&mut state, EPOCH + 1, without_node_4, &[1, 2, 3]),
        vec![unrecoverable(4, 1, 2, not_acceptable, false)]
    );
    assert_eq!(
        gaps(&state, 4),
        vec![GapEntry {
            range: range(1, 2),
            declared: true,
            unrecoverable: Some(not_acceptable),
        }]
    );
    assert!(store(&state).contains(&hash_of(&chain[0])));
    assert_dropped_unchanged(&mut state, 1, &chain[1], DropCause::PublisherNotAuthorized);

    assert_eq!(install(&mut state, EPOCH + 2), vec![]);
    assert_eq!(gaps(&state, 4), vec![gap(1, 2, true)]);
    assert_eq!(receive(&mut state, 1, &chain[1]).0, Ok(()));
}

// A gap of such a stream that the application was not yet told of is
// declared when its grace period ends, and with it that the node is not
// asking for it.
#[test]
fn a_gap_of_a_revoked_publisher_is_declared_with_its_reason() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    take(&mut state, 1, &chain[3]);

    assert!(apply(&mut state, restricting(EPOCH, &[5])).is_empty());
    assert_eq!(tick_to(&mut state, START + 1), vec![]);
    assert_eq!(
        tick_to(&mut state, START + 2),
        vec![
            detected(4, 0, 2),
            unrecoverable(4, 0, 2, UnrecoverableReason::PublisherNotAcceptable, false),
        ]
    );
}

// A view for an epoch the node is not in changes no standing in the one
// it is in.
#[test]
fn a_view_of_another_epoch_parks_nothing() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    take(&mut state, 1, &chain[3]);
    tick_to(&mut state, START + 2);

    assert!(apply(&mut state, restricting(EPOCH + 1, &[5])).is_empty());
    assert_eq!(gaps(&state, 4), vec![gap(0, 2, true)]);
    assert_eq!(receive(&mut state, 1, &chain[2]).0, Ok(()));
}

// ---- a topic that ends for the node ----------------------------------------

// The node installs an epoch in which it no longer subscribes to the
// topic. The application is told that each gap it knew of is given up, and
// the node tracks the topic's streams no longer. The bodies stay until
// they expire: accepted in epoch e with retention R, through epoch e + R.
#[test]
fn the_bodies_of_an_ended_topic_stay_until_they_expire() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    take(&mut state, 1, &chain[0]);
    take(&mut state, 1, &chain[3]);
    tick_to(&mut state, START + 1);
    assert_eq!(tick_to(&mut state, START + 2), vec![detected(4, 1, 2)]);
    // A gap the application was not told of.
    take(&mut state, 1, &message(5, 1, b"other"));
    let without_the_topic = snapshot_without_the_topic;
    let held = |state: &NodeState| {
        [&chain[0], &chain[3]].map(|message| store(state).contains(&hash_of(message)))
    };

    // The epoch is prepared before its first slot, as a node's is: the
    // tick of that slot installs it, and nothing was declared in between.
    assert!(apply(
        &mut state,
        prepared(cip_inputs(EPOCH + 1, without_the_topic()))
    )
    .is_empty());
    let told_of = tick_to(&mut state, (EPOCH + 1) * CIP_EPOCH_SLOTS);

    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(EPOCH + 1)));
    assert_eq!(
        told_of,
        vec![unrecoverable(
            4,
            1,
            2,
            UnrecoverableReason::TopicEnded,
            true
        )],
        "the gap the application knew of, and not the one it did not"
    );
    // The tracks stay with the bodies, and miss nothing any more.
    assert!(tracked(&state, 4) && tracked(&state, 5));
    assert_eq!((gaps(&state, 4), gaps(&state, 5)), (vec![], vec![]));
    assert_eq!(held(&state), [true, true]);

    assert_eq!(
        install_as(&mut state, EPOCH + 2, without_the_topic(), &[]),
        vec![]
    );
    assert!(tracked(&state, 4) && tracked(&state, 5));
    assert_eq!(held(&state), [true, true]);
    assert_eq!(
        install_as(&mut state, EPOCH + RETENTION + 1, without_the_topic(), &[]),
        vec![]
    );
    assert_eq!(held(&state), [false, false]);
    assert_eq!(store(&state).len(), 0);
    assert!(!tracked(&state, 4) && !tracked(&state, 5));
}

// An epoch installed after its own end stops the node at once, and a
// stopped node asks nobody for a link. What the install did to the node's
// streams the application is told all the same.
#[test]
fn an_install_that_stops_the_node_still_tells_what_became_of_its_gaps() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    take(&mut state, 1, &chain[0]);
    take(&mut state, 1, &chain[3]);
    tick_to(&mut state, START + 2);
    // The clock is far past the next epoch when its inputs arrive.
    apply(&mut state, tick(START + 10 * CIP_EPOCH_SLOTS));

    let effects = apply(
        &mut state,
        prepared(cip_inputs(EPOCH + 1, snapshot_without_the_topic())),
    );

    let status = state.epoch_status();
    assert_eq!(status.index, Some(EpochIndex::new(EPOCH + 1)));
    assert!(matches!(status.phase, EpochPhase::Stopped { .. }));
    assert_eq!(
        notifications(&effects),
        vec![unrecoverable(
            4,
            1,
            2,
            UnrecoverableReason::TopicEnded,
            true
        )]
    );
    assert_eq!(effects.len(), 1, "and nothing else");
}

// A topic the node subscribes to again while it still holds bodies of it
// is not met anew. The node kept the tracks of its streams: what it
// accepted is known, by its hash while the body is held and by its
// position after, and is not delivered a second time. The next message of
// a stream shows nothing below it to be missing that was accepted before.
#[test]
fn a_topic_subscribed_again_knows_what_it_accepted() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 4);
    for known in &chain[..3] {
        take(&mut state, 1, known);
    }
    install_as(&mut state, EPOCH + 1, snapshot_without_the_topic(), &[]);
    assert!(tracked(&state, 4));

    assert_eq!(install(&mut state, EPOCH + 2), vec![]);
    for known in &chain[..3] {
        assert_dropped_unchanged(&mut state, 1, known, DropCause::Duplicate);
    }
    assert_eq!(
        take(&mut state, 1, &chain[3]),
        vec![told(&chain[3], 1, EPOCH + 2, false)]
    );
    for slot in 1..5 {
        let told_of = tick_to(&mut state, (EPOCH + 2) * CIP_EPOCH_SLOTS + slot);
        assert_eq!(told_of, vec![], "nothing is missing");
    }
    assert_eq!(gaps(&state, 4), vec![]);

    // The bodies of epoch e leave at the install of e + R + 1. The
    // positions stay accepted.
    assert_eq!(install(&mut state, EPOCH + RETENTION + 1), vec![]);
    for known in &chain[..3] {
        assert!(!store(&state).contains(&hash_of(known)));
        assert_dropped_unchanged(&mut state, 1, known, DropCause::Settled);
    }
    assert_eq!(gaps(&state, 4), vec![]);
}

// A position that was missing when its topic ended was given up, not
// accepted. When the topic is back a message for it is taken, late, once.
#[test]
fn a_position_missing_when_its_topic_ended_is_taken_late_when_the_topic_is_back() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(4, 5);
    let other = chained(5, 2);
    take(&mut state, 1, &chain[0]);
    take(&mut state, 1, &chain[3]);
    tick_to(&mut state, START + 2);
    take(&mut state, 1, &chain[4]);
    // A range the application is not told of is given up as well: the
    // epoch is prepared before its first slot, and the tick of that slot
    // installs it, so nothing is declared in between.
    take(&mut state, 1, &other[1]);
    assert!(apply(
        &mut state,
        prepared(cip_inputs(EPOCH + 1, snapshot_without_the_topic()))
    )
    .is_empty());

    assert_eq!(
        tick_to(&mut state, (EPOCH + 1) * CIP_EPOCH_SLOTS),
        vec![unrecoverable(
            4,
            1,
            2,
            UnrecoverableReason::TopicEnded,
            true
        )]
    );
    assert_eq!(gaps(&state, 4), vec![]);
    assert_eq!(gaps(&state, 5), vec![]);
    assert_eq!(install(&mut state, EPOCH + 2), vec![]);

    for (publisher, late) in [(4, &chain[1]), (5, &other[0])] {
        assert_eq!(
            take(&mut state, 2, late),
            vec![told(late, 2, EPOCH + 2, true)]
        );
        assert_dropped_unchanged(&mut state, 3, late, DropCause::Duplicate);
        assert_eq!(gaps(&state, publisher), vec![]);
    }
}

// The track of an ended topic's stream stays until every message accepted
// before the end would have expired, whatever the store kept. A message
// whose body the store did not keep is therefore not accepted a second
// time when the topic comes back within the retention. Its position is
// settled: the node no longer knows the content by its hash.
//
// A topic that stays ended beyond that is met anew when it comes back,
// and the same message is then the first of a new stream.
#[test]
fn a_message_the_store_did_not_keep_is_not_accepted_again_when_its_topic_is_back() {
    let mut state = node(narrow_streams());
    for sequence in [100, 101] {
        assert_eq!(receive(&mut state, 1, &bulk(4, sequence, 0x61)).0, Ok(()));
    }
    let unkept = bulk(4, 7, 0x62);
    assert_eq!(receive(&mut state, 1, &unkept).0, Ok(()));
    assert!(!store(&state).contains(&hash_of(&unkept)));

    install_as(&mut state, EPOCH + 1, snapshot_without_the_topic(), &[]);
    install(&mut state, EPOCH + 2);
    assert_dropped_unchanged(&mut state, 1, &unkept, DropCause::Settled);

    // The topic ends again and is still ended when the messages of epoch
    // e would have expired, at the install of e + R + 1: the track goes.
    install_as(
        &mut state,
        EPOCH + RETENTION + 1,
        snapshot_without_the_topic(),
        &[],
    );
    assert!(!tracked(&state, 4));
    assert_eq!(store(&state).len(), 0);

    install(&mut state, EPOCH + RETENTION + 2);
    assert_eq!(
        take(&mut state, 1, &unkept),
        vec![told(&unkept, 1, EPOCH + RETENTION + 2, false)]
    );
}

// The same for a stream the store holds nothing of when its topic ends:
// its track stays until the message would have expired.
#[test]
fn a_stream_with_no_body_is_tracked_through_its_retention_after_its_topic_ended() {
    let three = [topic_t(), cip_topic(0x78), cip_topic(0x79)];
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        smallest_store(),
    );
    install_as(&mut state, EPOCH, snapshot_of(&three), &[1, 2, 3]);
    // Above a third of the store: its topic's share does not keep it.
    let unkept = sized(4, 0, 50_000);
    assert_eq!(receive(&mut state, 1, &unkept).0, Ok(()));
    assert_eq!(store(&state).len(), 0);

    for later in 1..=RETENTION {
        install_as(&mut state, EPOCH + later, snapshot_without_the_topic(), &[]);
        assert!(tracked(&state, 4), "epoch e + {later}");
    }
    install_as(
        &mut state,
        EPOCH + RETENTION + 1,
        snapshot_without_the_topic(),
        &[],
    );
    assert!(!tracked(&state, 4));
}

// A stream the node published on keeps its track for as long as the node
// runs, as the node keeps its place in the stream's numbering: when the
// topic is back after every body has expired, the next publication
// follows the last, nothing below it is missing, and a message the node
// published before is not taken again.
#[test]
fn a_stream_the_node_published_on_is_tracked_when_its_topic_has_ended() {
    let local = |payload: &[u8]| Event::PublishLocal {
        request_id: 7,
        topic: topic_t(),
        publisher: None,
        payload: Arc::from(payload),
        timestamp: Timestamp::from_millis(1_700_000_000_000),
    };
    let accepted_at = |effects: &[Effect]| match effects.last() {
        Some(Effect::PublishOutcome {
            outcome: PublishOutcome::Accepted { sequence, .. },
            ..
        }) => Some(*sequence),
        _ => None,
    };
    let mut state = node(RecoveryConfig::default());
    for (sequence, payload) in [b"one", b"two", b"3rd"].into_iter().enumerate() {
        let effects = apply(&mut state, local(payload));
        assert_eq!(accepted_at(&effects), u64::try_from(sequence).ok());
    }
    let published = match notifications(&apply(&mut state, local(b"4th"))).as_slice() {
        [AppNotification::Delivered(delivery)] => delivery.message.clone(),
        other => panic!("one delivery: {other:?}"),
    };
    // A peer's stream, to compare: it is tracked no longer than its
    // messages would be held.
    assert_eq!(receive(&mut state, 1, &message(4, 0, b"four")).0, Ok(()));

    for later in 1..=RETENTION + 3 {
        install_as(&mut state, EPOCH + later, snapshot_without_the_topic(), &[]);
    }
    assert_eq!(store(&state).len(), 0);
    assert!(tracked(&state, NODE));
    assert!(!tracked(&state, 4));

    let back = EPOCH + RETENTION + 4;
    install(&mut state, back);
    assert_dropped_unchanged(&mut state, 1, &published, DropCause::Settled);
    let effects = apply(&mut state, local(b"5th"));
    assert_eq!(accepted_at(&effects), Some(4));
    let told = notifications(&effects);
    assert!(
        matches!(
            told.as_slice(),
            [AppNotification::Delivered(delivery)]
                if delivery.message.plain.parent_hash == Some(hash_of(&published))
        ),
        "{told:?}"
    );
    // No gap is suspected, and none is declared when the grace period
    // has passed.
    assert_eq!(gaps(&state, NODE), vec![]);
    let slot = back * CIP_EPOCH_SLOTS;
    for later in 1..=4 {
        assert_eq!(tick_to(&mut state, slot + later), vec![]);
    }
    assert_eq!(gaps(&state, NODE), vec![]);
}

// ---- the store at an install -----------------------------------------------

// The store is divided among the topics the node subscribes to in the
// epoch, from the install on and before any of them holds a body. The
// smallest store holds 147,168 bytes. Subscribed to three topics, a body
// of 50,256 bytes is above a topic's share and is not kept; subscribed to
// one, the next is kept; and subscribed to three again, that body is
// above the share and leaves at the install.
#[test]
fn a_topics_share_of_the_store_follows_the_subscriptions_of_the_epoch() {
    let three = [topic_t(), cip_topic(0x78), cip_topic(0x79)];
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        smallest_store(),
    );
    install_as(&mut state, EPOCH, snapshot_of(&three), &[1, 2, 3]);
    let [first, second, third] = [0, 1, 2].map(|sequence| sized(4, sequence, 50_000));
    assert_eq!(take(&mut state, 1, &first).len(), 1);
    assert!(!store(&state).contains(&hash_of(&first)));
    // A body within the share is kept.
    let small = sized(5, 0, 40_000);
    take(&mut state, 1, &small);
    assert!(store(&state).contains(&hash_of(&small)));

    install(&mut state, EPOCH + 1);
    take(&mut state, 1, &second);
    assert!(store(&state).contains(&hash_of(&second)));
    assert!(store(&state).contains(&hash_of(&small)));

    install_as(&mut state, EPOCH + 2, snapshot_of(&three), &[1, 2, 3]);
    assert!(!store(&state).contains(&hash_of(&second)));
    assert!(store(&state).contains(&hash_of(&small)));
    take(&mut state, 1, &third);
    assert!(!store(&state).contains(&hash_of(&third)));
}

// At an install the bodies that expire leave before the store is divided
// anew, so what expires makes room and no body that stays is evicted for
// it. Publisher 4's body of 30,256 bytes expires at the install of
// e + R + 1. Publisher 5's two bodies, 50,512 bytes together, are of the
// epoch before. The install leaves the node two topics, a share of 65,792
// bytes each: the two bodies fit once the third is gone, and would not
// beside it.
#[test]
fn an_install_evicts_what_expired_before_it_divides_the_store() {
    let mut state = node(smallest_store());
    let expiring = sized(4, 0, 30_000);
    take(&mut state, 1, &expiring);
    install(&mut state, EPOCH + 1);
    install(&mut state, EPOCH + RETENTION);
    let staying = [0, 1].map(|sequence| sized(5, sequence, 25_000));
    for body in &staying {
        take(&mut state, 1, body);
    }
    assert_eq!(store(&state).len(), 3);

    install_as(
        &mut state,
        EPOCH + RETENTION + 1,
        snapshot_of(&[topic_t(), cip_topic(0x78)]),
        &[1, 2, 3],
    );

    assert!(!store(&state).contains(&hash_of(&expiring)));
    for body in &staying {
        assert!(store(&state).contains(&hash_of(body)));
    }
}

// ---- the streams a topic may have ------------------------------------------

// A topic has at most as many tracked streams as the settings say. The
// first message of one more is refused while every tracked stream holds a
// body, misses a range or has had a message accepted since the last
// install.
#[test]
fn the_first_message_of_a_stream_beyond_the_limit_is_refused() {
    let mut state = node(RecoveryConfig {
        max_streams_per_topic: 2,
        ..RecoveryConfig::default()
    });
    take(&mut state, 1, &message(4, 0, b"four"));
    take(&mut state, 1, &message(5, 0, b"five"));

    assert_dropped_unchanged(
        &mut state,
        1,
        &message(3, 0, b"three"),
        DropCause::StreamLimit,
    );
    // The streams it tracks go on.
    take(&mut state, 2, &message(4, 1, b"four"));

    // While the bodies are held, an install frees no room.
    for later in 1..=RETENTION {
        install(&mut state, EPOCH + later);
        assert_dropped_unchanged(
            &mut state,
            1,
            &message(3, 0, b"three"),
            DropCause::StreamLimit,
        );
    }
}

// The stream of the node's own key is not held to the limit: no number of
// other publishers keeps the node from publishing, or from learning its
// own earlier messages from a peer. It is tracked beside the streams the
// limit allows, and it never makes room for another, however idle.
#[test]
fn the_nodes_own_stream_is_tracked_beyond_the_limit_and_makes_no_room() {
    let mut state = node(RecoveryConfig {
        max_streams_per_topic: 2,
        ..RecoveryConfig::default()
    });
    take(&mut state, 1, &message(4, 0, b"four"));
    take(&mut state, 1, &message(5, 0, b"five"));

    // A peer brings a message of the node's own.
    let earlier = message(NODE, 0, b"own");
    assert_eq!(
        take(&mut state, 1, &earlier),
        vec![told(&earlier, 1, EPOCH, false)]
    );
    let own = message(NODE, 1, b"own");
    let (outcome, effects) = publish(&mut state, &own);
    assert_eq!(outcome, Ok(()));
    assert_eq!(forwards(&effects), forwarded(&own, &[1, 2, 3]));
    assert!(tracked(&state, NODE) && tracked(&state, 4) && tracked(&state, 5));
    // Another publisher's stream is refused as before.
    assert_dropped_unchanged(
        &mut state,
        1,
        &message(3, 0, b"three"),
        DropCause::StreamLimit,
    );

    // Every body expires: the three streams are idle. Two have to go for
    // one that is new, and the node's own is not one of them.
    for later in 1..=RETENTION + 1 {
        install(&mut state, EPOCH + later);
    }
    assert_eq!(store(&state).len(), 0);
    take(&mut state, 1, &message(3, 0, b"three"));
    assert!(tracked(&state, NODE) && tracked(&state, 3));
    assert!(!tracked(&state, 4) && !tracked(&state, 5));

    // The node's stream goes on where it was: nothing below is missing.
    assert_eq!(publish(&mut state, &message(NODE, 2, b"own")).0, Ok(()));
    assert_eq!(gaps(&state, NODE), vec![]);
    assert_dropped_unchanged(&mut state, 1, &earlier, DropCause::Settled);
}

// A topic above its limit by the node's own stream takes a new stream
// only if enough streams may go. Where they may not, none goes: a refusal
// changes nothing.
#[test]
fn a_topic_that_cannot_make_room_for_a_new_stream_keeps_every_stream() {
    let mut state = node(RecoveryConfig {
        max_streams_per_topic: 2,
        ..RecoveryConfig::default()
    });
    take(&mut state, 1, &message(4, 0, b"four"));
    // A stream that misses a range does not go.
    take(&mut state, 1, &message(5, 1, b"five"));
    assert_eq!(publish(&mut state, &message(NODE, 0, b"own")).0, Ok(()));
    for later in 1..=RETENTION + 1 {
        install(&mut state, EPOCH + later);
    }
    assert_eq!(store(&state).len(), 0);

    // Publisher 4's stream may go, and one is not enough.
    assert_dropped_unchanged(
        &mut state,
        1,
        &message(3, 0, b"three"),
        DropCause::StreamLimit,
    );
    assert!(tracked(&state, 4) && tracked(&state, 5) && tracked(&state, NODE));
}

// Room is made at an install: a stream that then holds no body and misses
// nothing may go, for as long as nothing is accepted on it. The one with
// the lowest head goes first. A stream that went is unknown: its next
// message is the first of a new stream.
#[test]
fn a_stream_idle_since_the_install_makes_room_for_a_new_one() {
    let mut state = node(RecoveryConfig {
        max_streams_per_topic: 2,
        ..RecoveryConfig::default()
    });
    take(&mut state, 1, &message(4, 0, b"four"));
    for sequence in 0..3 {
        take(&mut state, 1, &chained(5, 3)[sequence]);
    }
    // The bodies of epoch e leave at the install of e + R + 1.
    for later in 1..=RETENTION + 1 {
        install(&mut state, EPOCH + later);
    }
    assert_eq!(store(&state).len(), 0);
    let now = EPOCH + RETENTION + 1;

    // Publisher 5's stream is in use again: it stays.
    let next = message(5, 3, b"next");
    assert_eq!(take(&mut state, 1, &next), vec![told(&next, 1, now, false)]);

    let third = message(3, 0, b"three");
    assert_eq!(
        take(&mut state, 1, &third),
        vec![told(&third, 1, now, false)]
    );
    assert!(!tracked(&state, 4), "publisher 4's stream went");
    assert!(tracked(&state, 5) && tracked(&state, 3));

    assert_dropped_unchanged(
        &mut state,
        1,
        &message(2, 0, b"two"),
        DropCause::StreamLimit,
    );
    assert_dropped_unchanged(
        &mut state,
        1,
        &message(4, 1, b"four"),
        DropCause::StreamLimit,
    );
}

// A stream that misses a range is not removed for one that is new.
#[test]
fn a_stream_with_a_gap_does_not_make_room() {
    let mut state = node(RecoveryConfig {
        max_streams_per_topic: 1,
        ..RecoveryConfig::default()
    });
    take(&mut state, 1, &message(4, 1, b"four"));
    install(&mut state, EPOCH + 1);
    install(&mut state, EPOCH + 2);
    install(&mut state, EPOCH + 3);
    assert_eq!(store(&state).len(), 0);
    assert_eq!(gaps(&state, 4), vec![gap(0, 0, true)]);

    assert_dropped_unchanged(
        &mut state,
        1,
        &message(5, 0, b"five"),
        DropCause::StreamLimit,
    );
}

// ---- in a mesh -------------------------------------------------------------

// A new message whose body the topic's share evicts in its own insertion
// crosses a mesh as any message does: each of four nodes that are all
// linked forwards it once, and its returning copies are dropped. So it is
// for a peer's delivery and for a publication of a node's own, and
// whichever publisher's key is the lowest: the store lets go of the stream
// of the lowest key among equals, which decides whose body is kept and
// not which message is forwarded.
#[test]
fn a_message_the_share_evicts_crosses_the_mesh_once_whoever_publishes_it() {
    let mut by_key: Vec<u16> = (0..6).collect();
    by_key.sort_by_key(|n| stream_of(*n).publisher);
    let holders = [by_key[2], by_key[3]];

    for new in [by_key[0], by_key[1], by_key[4], by_key[5]] {
        let mut nodes = clique_under(&smallest_store());
        for holder in holders {
            let (per_round, told) = flood(&mut nodes, 4, 0, &sized(holder, 0, BULK), 6);
            assert_eq!((per_round, told), (vec![1, 3, 6], 4));
        }
        let message = sized(new, 0, BULK);
        // A node of the mesh publishes its own; another's arrives.
        let entry = if new < 4 {
            Entry::Published { at: new }
        } else {
            Entry::Delivered { from: 4, to: 0 }
        };

        let (per_round, told) = spread(&mut nodes, entry, &message, 6);
        assert_eq!(per_round, [1, 3, 6], "publisher {new}");
        assert_eq!(told, 4, "publisher {new}: each of the four once");

        let (per_round, told) = spread(&mut nodes, entry, &message, 6);
        assert_eq!(per_round, [1], "publisher {new}, a second time");
        assert_eq!(told, 0);
        for to in 0..4 {
            let from = if to == 0 { 4 } else { 0 };
            let (per_round, told) = flood(&mut nodes, from, to, &message, 6);
            assert_eq!((per_round, told), (vec![1], 0), "publisher {new}, replayed");
        }
    }
}

/// Four nodes in epoch [`EPOCH`], numbered 0 to 3, each linked with the
/// three others; node 0 also has a link with node 4.
fn mesh(settings: &RecoveryConfig) -> Vec<NodeState> {
    (0..4)
        .map(|n| node_as(n, EPOCH, settings.clone(), &mesh_links(n)))
        .collect()
}

fn mesh_links(n: u16) -> Vec<u16> {
    let mut linked: Vec<u16> = (0..4).filter(|other| *other != n).collect();
    if n == 0 {
        linked.push(4);
    }
    linked
}

/// Have every node of the mesh install the epoch `index`.
fn mesh_install(nodes: &mut [NodeState], index: u64) {
    for (n, node) in (0..).zip(nodes) {
        install_as(node, index, snapshot_of(&[topic_t()]), &mesh_links(n));
    }
}

// The same mesh after the nodes stopped tracking the stream of such a
// message, to make room for another: the message does not circulate. The
// topic tracks three streams. The publishers are none of the four nodes:
// a node's own stream is not held to the limit. Publishers 6 and 7 hold
// the share; publisher 5's message is kept by no store. After an install
// publisher 5's stream is the one that may go, and it goes for publisher
// 4's. Replayed then, the message is the first of a stream there is no
// room for, and is dropped where it arrives. Once the other streams'
// bodies have expired and there is room, it is a new message, accepted
// once more: it crosses the mesh once and stops, as any message does.
#[test]
fn a_message_of_a_stream_that_made_room_does_not_circulate() {
    let settings = RecoveryConfig {
        max_streams_per_topic: 3,
        ..smallest_store()
    };
    let mut nodes = mesh(&settings);
    for publisher in [6, 7] {
        let (per_round, told) = flood(&mut nodes, 4, 0, &sized(publisher, 0, BULK), 6);
        assert_eq!((per_round, told), (vec![1, 3, 6], 4));
    }
    let unkept = sized(5, 0, BULK + 1);
    let (per_round, told) = flood(&mut nodes, 4, 0, &unkept, 6);
    assert_eq!((per_round, told), (vec![1, 3, 6], 4));
    for node in &nodes {
        assert!(!store(node).contains(&hash_of(&unkept)));
    }

    mesh_install(&mut nodes, EPOCH + 1);
    let (per_round, told) = flood(&mut nodes, 4, 0, &unkept, 6);
    assert_eq!((per_round, told), (vec![1], 0), "its stream is tracked");

    let (per_round, told) = flood(&mut nodes, 4, 0, &sized(4, 0, 8), 6);
    assert_eq!((per_round, told), (vec![1, 3, 6], 4));
    for node in &nodes {
        assert!(!tracked(node, 5), "publisher 5's stream made room");
    }
    for to in 0..4 {
        let from = if to == 0 { 4 } else { 0 };
        let (per_round, told) = flood(&mut nodes, from, to, &unkept, 6);
        assert_eq!((per_round, told), (vec![1], 0), "no room for its stream");
    }

    mesh_install(&mut nodes, EPOCH + 2);
    let (per_round, told) = flood(&mut nodes, 4, 0, &unkept, 6);
    assert_eq!((per_round, told), (vec![1], 0), "every stream holds a body");

    // The bodies of publishers 6 and 7 expire: their streams may go.
    mesh_install(&mut nodes, EPOCH + RETENTION + 1);
    let (per_round, told) = flood(&mut nodes, 4, 0, &unkept, 6);
    assert_eq!(per_round, [1, 3, 6], "a new message, and it stops");
    assert_eq!(told, 4);
    let (per_round, told) = flood(&mut nodes, 4, 0, &unkept, 6);
    assert_eq!((per_round, told), (vec![1], 0));
}

// ---- property: once --------------------------------------------------------

/// One step of a script against a node.
#[derive(Clone, Debug)]
enum Step {
    /// Node `from` delivers a message of node `publisher`.
    Receive {
        from: u16,
        publisher: u16,
        sequence: u64,
        content: u8,
        big: bool,
    },
    /// The node publishes a message of its own.
    Publish {
        sequence: u64,
        content: u8,
        big: bool,
    },
    /// The slot clock ticks.
    Tick,
    /// The node installs the next epoch.
    Install,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        12 => (1..4_u16, 4..6_u16, 0..10_u64, 0..3_u8, prop::bool::weighted(0.3)).prop_map(
            |(from, publisher, sequence, content, big)| Step::Receive {
                from,
                publisher,
                sequence,
                content,
                big,
            }
        ),
        3 => (0..10_u64, 0..3_u8, prop::bool::weighted(0.3)).prop_map(|(sequence, content, big)| {
            Step::Publish {
                sequence,
                content,
                big,
            }
        }),
        3 => Just(Step::Tick),
        1 => Just(Step::Install),
    ]
}

/// The payload length of the large messages of the scripts: accounted
/// above a third of the smallest store, so that no share of three keeps
/// one, and a stream of the smallest bound holds two.
const BIG: usize = 50_000;

/// The message of a script step. Each is signed once.
fn scripted(publisher: u16, sequence: u64, content: u8, big: bool) -> SignedMessage {
    type Made = BTreeMap<(u16, u64, u8, bool), SignedMessage>;
    static MADE: std::sync::Mutex<Made> = std::sync::Mutex::new(BTreeMap::new());
    MADE.lock()
        .expect("not poisoned")
        .entry((publisher, sequence, content, big))
        .or_insert_with(|| {
            let len = if big { BIG } else { 16 };
            let plain = plain(publisher, topic_t(), sequence, &vec![content; len]);
            profile()
                .sign_message(&member(publisher).signer, plain)
                .expect("a CIP form")
        })
        .clone()
}

/// The settings a script runs under, and how many topics the node
/// subscribes to: the store is divided among them.
fn settings(choice: u8) -> (RecoveryConfig, Vec<TopicId>) {
    let one = vec![topic_t()];
    let three = vec![topic_t(), cip_topic(0x78), cip_topic(0x79)];
    match choice {
        0 => (RecoveryConfig::default(), one),
        // Streams at their bound.
        1 => (narrow_streams(), one),
        // A topic at its share.
        2 => (smallest_store(), one),
        // Bodies larger than a share.
        3 => (smallest_store(), three),
        // Positions given up, and the record of them at its bound.
        _ => (
            RecoveryConfig {
                backfill_window: 3,
                max_gaps_per_stream: 2,
                store_max_bytes: 3 * MIN_STREAM_MAX_BYTES,
                ..narrow_streams()
            },
            one,
        ),
    }
}

/// A verifier that takes every signature. The scripts are not about
/// signatures, and checking one costs more than the rest of a step.
struct Unchecked;

impl Verifier for Unchecked {
    fn verify(
        &self,
        _key: &PublicKey,
        _msg: &[u8],
        _sig: &crate::crypto::Signature,
    ) -> Result<(), crate::crypto::VerifyError> {
        Ok(())
    }
}

/// What a script found, for the test that the scripts reach the cases.
#[derive(Default)]
struct Seen {
    accepted: usize,
    refused: usize,
    unkept: usize,
    seconds: usize,
    late: usize,
}

/// What a script has seen delivered and sent so far.
#[derive(Default)]
struct Tally {
    seen: Seen,
    delivered: BTreeSet<MessageHash>,
    contents: BTreeMap<(u16, u64), Vec<MessageHash>>,
    sent: BTreeSet<(PeerId, MessageHash)>,
}

impl Tally {
    /// Check the effects of a step that accepted `message`, which node
    /// `from` delivered or the node published, in the epoch `epoch`.
    fn accepted(
        &mut self,
        state: &NodeState,
        message: &SignedMessage,
        from: Option<u16>,
        epoch: u64,
        effects: &[Effect],
    ) -> Result<(), TestCaseError> {
        let hash = hash_of(message);
        let publisher = from.map_or(NODE, |_| {
            (4..6)
                .find(|n| stream_of(*n) == StreamKey::of(message))
                .expect("a publisher of the scripts")
        });
        let position = (publisher, message.plain.sequence);
        self.seen.accepted += 1;

        let told = notifications(effects);
        let deliveries: Vec<&Delivery> = told
            .iter()
            .filter_map(|told| match told {
                AppNotification::Delivered(delivery) => Some(&**delivery),
                _ => None,
            })
            .collect();
        prop_assert_eq!(deliveries.len(), 1, "told of one message");
        prop_assert_eq!(&deliveries[0].message, message);
        prop_assert_eq!(deliveries[0].first_epoch, EpochIndex::new(epoch));
        self.seen.late += usize::from(deliveries[0].late);
        self.seen.unkept += usize::from(!store(state).contains(&hash));
        prop_assert!(
            self.delivered.insert(hash.clone()),
            "delivered a second time"
        );

        let known = self.contents.entry(position).or_default();
        let equivocations = told
            .iter()
            .filter(|told| matches!(told, AppNotification::Equivocation { .. }))
            .count();
        match known.as_slice() {
            [] => {
                prop_assert_eq!(&deliveries[0].conflicts_with, &None);
                prop_assert_eq!(equivocations, 0);
            }
            [first] => {
                self.seen.seconds += 1;
                prop_assert_eq!(deliveries[0].conflicts_with.as_ref(), Some(first));
                let reported = told.contains(&AppNotification::Equivocation {
                    stream: StreamKey::of(message),
                    sequence: position.1,
                    first: first.clone(),
                    second: hash.clone(),
                });
                prop_assert!(reported, "the pair is reported");
                prop_assert_eq!(equivocations, 1);
            }
            _ => prop_assert!(false, "a third content was delivered"),
        }
        known.push(hash.clone());

        let others: Vec<u16> = (1..4).filter(|n| Some(*n) != from).collect();
        prop_assert_eq!(forwards(effects), forwarded(message, &others));
        for (to, _) in signed_sends(effects) {
            prop_assert!(self.sent.insert((to, hash.clone())), "sent a second time");
        }
        Ok(())
    }
}

/// Run `steps` under the settings `choice` and check, at every step and
/// over the whole run:
///
/// - a message is accepted or it is not: accepted, the application is told
///   of it once, in the step's effects, and it is sent once on every link
///   but the one it came on; refused, the step has no effect;
/// - no message is delivered twice, and none is sent twice on a link;
/// - at most two contents are delivered for one topic, publisher and
///   sequence number, the second marked as in conflict with the first and
///   reported.
fn run_script(choice: u8, steps: &[Step]) -> Result<Seen, TestCaseError> {
    let (config, topics) = settings(choice);
    let mut state = cip_state_recovering(
        Arc::new(Unchecked),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        config,
    );
    let mut epoch = EPOCH;
    let mut slot = START;
    install_as(&mut state, epoch, snapshot_of(&topics), &[1, 2, 3]);
    let mut tally = Tally::default();

    for step in steps {
        let (message, from) = match *step {
            Step::Tick => {
                if slot + 1 < (epoch + 1) * CIP_EPOCH_SLOTS {
                    slot += 1;
                }
                let effects = apply(&mut state, tick(slot));
                prop_assert!(signed_sends(&effects).is_empty());
                prop_assert!(!notifications(&effects)
                    .iter()
                    .any(|told| matches!(told, AppNotification::Delivered(_))));
                continue;
            }
            Step::Install => {
                epoch += 1;
                slot = epoch * CIP_EPOCH_SLOTS;
                let told = install_as(&mut state, epoch, snapshot_of(&topics), &[1, 2, 3]);
                prop_assert!(!told
                    .iter()
                    .any(|told| matches!(told, AppNotification::Delivered(_))));
                continue;
            }
            Step::Receive {
                from,
                publisher,
                sequence,
                content,
                big,
            } => (scripted(publisher, sequence, content, big), Some(from)),
            Step::Publish {
                sequence,
                content,
                big,
            } => (scripted(NODE, sequence, content, big), None),
        };
        let recorded = state.received.len();
        let (outcome, effects) = match from {
            Some(from) => receive(&mut state, from, &message),
            None => publish(&mut state, &message),
        };
        if outcome.is_ok() {
            prop_assert_eq!(state.received.len(), recorded + 1);
            tally.accepted(&state, &message, from, epoch, &effects)?;
        } else {
            tally.seen.refused += 1;
            prop_assert!(effects.is_empty(), "a refusal has no effect");
            prop_assert_eq!(state.received.len(), recorded);
        }
    }
    Ok(tally.seen)
}

// The scripts reach what the property is about: messages accepted and
// refused, bodies the store does not keep, second contents, and messages
// for positions that were given up or reported missing.
#[test]
fn a_script_reaches_the_cases_of_the_acceptance_point() {
    let receive = |publisher: u16, sequence: u64, content: u8, big: bool| Step::Receive {
        from: 1,
        publisher,
        sequence,
        content,
        big,
    };
    let steps = [
        receive(4, 1, 0, true),
        receive(4, 2, 0, true),
        receive(4, 0, 0, true),
        receive(4, 0, 1, true),
        receive(4, 0, 2, true),
        receive(4, 9, 0, false),
        Step::Tick,
        Step::Tick,
        receive(4, 7, 0, false),
        receive(4, 4, 0, false),
        receive(4, 0, 0, true),
        Step::Install,
        receive(4, 0, 0, true),
        Step::Publish {
            sequence: 0,
            content: 0,
            big: true,
        },
    ];
    let seen = run_script(4, &steps).expect("the property holds for it");
    assert_eq!(seen.accepted, 8);
    assert_eq!(seen.refused, 3);
    assert!(seen.unkept >= 2);
    assert_eq!(seen.seconds, 1);
    assert_eq!(seen.late, 2);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Every accepted message is notified exactly once, whatever the store
    // keeps: under streams at their bound, a topic at its share, bodies
    // larger than a share, and positions given up.
    #[test]
    fn every_accepted_message_is_notified_exactly_once(
        choice in 0..5_u8,
        steps in prop::collection::vec(step(), 0..60),
    ) {
        run_script(choice, &steps)?;
    }
}
