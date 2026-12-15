//! Sequence tracking: what a node knows of each stream beyond the bodies
//! it holds.
//!
//! The CIP has a node track "received sequence numbers and missing ranges
//! per (topic, publisher)". A [`StreamTrack`] is that record for one
//! stream, and it is also what bounds the node's memory of what it has
//! accepted: the message store forgets a position with its last body, the
//! track does not.
//!
//! # What a track holds
//!
//! - A **floor** and a **head**. Every sequence number from the floor to
//!   the head is either *missing* or *accepted*. Above the head nothing is
//!   known yet. Below the floor a position is *settled*: the node accepted
//!   it or gave it up, and will not accept a first content there again.
//! - The **missing ranges** between the floor and the head. A range
//!   revealed by a live message is *suspected* for a grace period, since
//!   its messages may be in transit, and is *declared* to the application
//!   when the period ends with the range still open. A range revealed by a
//!   recovery answer is declared at once.
//! - The **given-up ranges** below the floor: positions the node stopped
//!   waiting for without ever accepting them. A message for one of them is
//!   still taken, marked late. The record is bounded, and of more ranges
//!   than it holds the lowest is forgotten: its positions are then settled
//!   like any accepted one.
//! - The **contents** of a few positions: the hashes accepted at a
//!   sequence number where the store's slot does not say. That is every
//!   position with two contents, and a first content whose body the store
//!   did not keep. With it a second content is known for what it is and a
//!   third is refused after the bodies are gone.
//! - The stream's **acceptance allowance**, in bytes, refilled per tick.
//! - The head the stream had at the start of each recent epoch, for the
//!   horizon rule.
//!
//! # How the floor rises
//!
//! By three rules, each of which gives up the missing positions it passes
//! ([`TrackEvent::Finalised`]):
//!
//! - **Window.** The floor is never more than `backfill_window` below the
//!   head.
//! - **Horizon.** At the install of an epoch the floor passes the head the
//!   stream had when the epoch `H` installs earlier began: a position that
//!   has been missing for `H` complete epochs is given up.
//! - **Count.** A stream has at most `max_gaps` missing ranges. Where a
//!   message above the head reveals one more, the lowest is given up.
//!
//! A message for a missing position gives nothing up. One that lies
//! strictly inside a range makes two ranges of one, and where that would
//! be one more than the stream tracks the message does not fit
//! ([`StreamTrack::fill_fits`]): the position stays missing. A peer can
//! therefore not make a node give positions up by bringing every other
//! message of a range.
//!
//! Above the head it can. Each message it brings there that skips a
//! position reveals one more range, and of more than `max_gaps` the count
//! rule gives the lowest up: a peer that brings every other message of a
//! publisher's stream ahead of the node's catch-up makes the node give up
//! all but the last `max_gaps` of the positions it skipped. That is the
//! price of a bound on the ranges that does not depend on what peers send:
//! a message above the head is the stream's present, and is not refused
//! for what it reveals. A given-up position is still taken, marked late,
//! while its range is among the `max_gaps` the record of given-up ranges
//! keeps.
//!
//! A topic that ended for the node ends its streams ([`StreamTrack::end`]):
//! the floor passes the head and every missing position is given up.
//!
//! # Bounds
//!
//! Sequence numbers come from publishers, so every collection here has a
//! bound that does not depend on them: the missing ranges and the given-up
//! ranges by `max_gaps`, the contents by [`MAX_CONTENTS_PER_STREAM`], the
//! epoch heads by [`MAX_EPOCH_HEADS`], and the streams of a topic by the
//! caller's limit ([`Tracks::make_room`]). No arithmetic on a sequence
//! number can overflow: it saturates, or is made where the operands are
//! known to be apart.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::config::RecoveryConfig;
use super::persist::{ContentsSnapshot, StreamSnapshot};
use super::types::{GapEntry, SeqRange, StreamKey, Tick, UnrecoverableReason};
use super::{ACCEPT_BUCKET_CAPACITY, ACCEPT_BUCKET_REFILL};
use crate::crypto::MessageHash;
use crate::epoch::EpochIndex;
use crate::message::PublisherId;
use crate::topic::TopicId;

/// The most positions of one stream whose contents a track remembers. Of
/// more, the lowest sequence number is forgotten first.
pub(crate) const MAX_CONTENTS_PER_STREAM: usize = 16;

/// The most epochs whose starting head a track keeps. A horizon of more
/// epochs than this is never reached: such a gap is given up by the window
/// or by the count.
pub(crate) const MAX_EPOCH_HEADS: usize = 256;

/// The settings a track is kept under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TrackLimits {
    /// How far below the head the floor may lie.
    pub(crate) backfill_window: u64,
    /// The most missing ranges, and the most given-up ranges, of a stream.
    pub(crate) max_gaps: usize,
    /// For how many ticks a gap revealed by a live message is suspected
    /// before it is declared. Zero declares at once.
    pub(crate) gap_grace_ticks: u64,
}

impl TrackLimits {
    /// The limits the recovery settings state. A stream tracks at least
    /// one range.
    pub(crate) fn of(config: &RecoveryConfig) -> Self {
        Self {
            backfill_window: config.backfill_window,
            max_gaps: config.max_gaps_per_stream.max(1),
            gap_grace_ticks: config.gap_grace_ticks,
        }
    }
}

/// What a track says of one sequence number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotClass {
    /// The stream has no track.
    New,
    /// Below the floor, and not among the given-up positions the track
    /// remembers: accepted, or given up and forgotten.
    Settled,
    /// Below the floor, in a range the node gave up without ever accepting
    /// it.
    Abandoned,
    /// Above the head.
    Ahead,
    /// In a missing range.
    Missing {
        /// Whether the application was told the range is missing.
        declared: bool,
    },
    /// Between the floor and the head and not missing: accepted.
    Accepted,
}

/// Whether the application was told of a missing range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Declared {
    /// Not yet: the range becomes declared at the first tick at or after
    /// `declare_at` if it is still open.
    Suspected { declare_at: Tick },
    /// It was.
    Declared,
}

/// One missing range of a stream; the key it is held under is its first
/// sequence number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MissingRange {
    /// The last sequence number of the range.
    last: u64,
    declared: Declared,
    /// Why the node is not asking for the range, if it is not.
    parked: Option<UnrecoverableReason>,
}

/// What changed in a stream's missing ranges, for the application.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TrackEvent {
    /// A range was declared missing.
    Detected(SeqRange),
    /// A declared range was filled in part or whole: `before` is replaced
    /// by `after`.
    Updated {
        /// The range as it was declared.
        before: SeqRange,
        /// What is still missing of it, ascending; nothing if it closed.
        after: Vec<SeqRange>,
    },
    /// The node gave these positions up. They need not have been declared.
    Finalised {
        /// The positions given up.
        range: SeqRange,
        /// Which rule gave them up.
        reason: UnrecoverableReason,
    },
    /// The node is not asking for a declared range, which stays missing.
    Parked {
        /// The range.
        range: SeqRange,
        /// Why.
        reason: UnrecoverableReason,
    },
}

/// The hashes accepted at one sequence number, as a track remembers them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Contents {
    first: MessageHash,
    second: Option<MessageHash>,
    /// The epoch at whose install the record is let go: the one at which
    /// the last of the bodies expires, or would have.
    expires_at: EpochIndex,
}

impl Contents {
    /// The hashes, in the order they were accepted: one or two.
    pub(crate) fn hashes(&self) -> Vec<MessageHash> {
        std::iter::once(&self.first)
            .chain(self.second.as_ref())
            .cloned()
            .collect()
    }
}

/// A stream's acceptance allowance: bytes it may still have accepted,
/// regained per tick up to a capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RateBucket {
    /// The bytes left at tick `at`.
    tokens: u64,
    at: Tick,
}

impl RateBucket {
    const fn full(now: Tick) -> Self {
        Self {
            tokens: ACCEPT_BUCKET_CAPACITY,
            at: now,
        }
    }

    /// The bytes the stream may have accepted at `now`.
    fn available(&self, now: Tick) -> u64 {
        let regained = now
            .saturating_sub(self.at)
            .saturating_mul(ACCEPT_BUCKET_REFILL);
        self.tokens
            .saturating_add(regained)
            .min(ACCEPT_BUCKET_CAPACITY)
    }

    /// Take `bytes` from the allowance, down to nothing.
    fn take(&mut self, now: Tick, bytes: u64) {
        self.tokens = self.available(now).saturating_sub(bytes);
        self.at = self.at.max(now);
    }
}

/// What the node knows of one stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StreamTrack {
    floor: u64,
    head: u64,
    /// By first sequence number. The ranges lie between the floor and the
    /// head, the head excluded, and any two are separated by at least one
    /// accepted position.
    missing: BTreeMap<u64, MissingRange>,
    /// The ranges below the floor that were given up without ever being
    /// accepted: first sequence number to last.
    abandoned: BTreeMap<u64, u64>,
    /// The head at the install of each recent epoch, ascending.
    epoch_heads: VecDeque<(EpochIndex, u64)>,
    /// By sequence number, at or above the floor.
    contents: BTreeMap<u64, Contents>,
    bucket: RateBucket,
    /// The epoch at whose install the last of the messages accepted on
    /// the stream expires, or would have, had the store kept it.
    held_until: EpochIndex,
}

impl StreamTrack {
    /// What `track` says of `sequence`; `track` is `None` for a stream the
    /// node does not track.
    pub(crate) fn classify(track: Option<&Self>, sequence: u64) -> SlotClass {
        let Some(track) = track else {
            return SlotClass::New;
        };
        if sequence < track.floor {
            return if containing(&track.abandoned, sequence, |last| *last).is_some() {
                SlotClass::Abandoned
            } else {
                SlotClass::Settled
            };
        }
        if sequence > track.head {
            return SlotClass::Ahead;
        }
        match containing(&track.missing, sequence, |range| range.last) {
            Some((_, range)) => SlotClass::Missing {
                declared: range.declared == Declared::Declared,
            },
            None => SlotClass::Accepted,
        }
    }

    /// The track of a stream whose first accepted message has this
    /// sequence number, with what that reveals: the positions before it
    /// are missing, or given up at once where they lie further below than
    /// the window reaches.
    ///
    /// `immediate` says that the message came in a recovery answer, so
    /// that nothing before it is in transit and the gap is declared at
    /// once.
    pub(crate) fn begin(
        sequence: u64,
        now: Tick,
        immediate: bool,
        limits: &TrackLimits,
    ) -> (Self, Vec<TrackEvent>) {
        let mut track = Self {
            floor: 0,
            head: sequence,
            missing: BTreeMap::new(),
            abandoned: BTreeMap::new(),
            epoch_heads: VecDeque::new(),
            contents: BTreeMap::new(),
            bucket: RateBucket::full(now),
            held_until: EpochIndex::ZERO,
        };
        let revealed = sequence.checked_sub(1).map(|last| (0, last));
        let events = track.reveal(revealed, now, immediate, limits);
        (track, events)
    }

    /// A track that begins at `sequence`, of a stream the node published
    /// every position of up to there itself: nothing below is missing.
    pub(crate) fn begin_published(
        sequence: u64,
        now: Tick,
        limits: &TrackLimits,
    ) -> (Self, Vec<TrackEvent>) {
        let (mut track, _) = Self::begin(0, now, false, limits);
        let events = track.publish_through(sequence, now, limits);
        (track, events)
    }

    /// The node published every position up to `sequence` itself, in
    /// order, as its cursor says: the head moves there, and nothing between
    /// is missing. Nothing changes for a sequence number that is not above
    /// the head.
    pub(crate) fn publish_through(
        &mut self,
        sequence: u64,
        now: Tick,
        limits: &TrackLimits,
    ) -> Vec<TrackEvent> {
        if sequence <= self.head {
            return Vec::new();
        }
        self.head = sequence;
        self.reveal(None, now, false, limits)
    }

    /// Take a message above the head: the head moves to `sequence` and the
    /// positions between are missing. Nothing changes for a sequence
    /// number that is not above the head.
    pub(crate) fn advance(
        &mut self,
        sequence: u64,
        now: Tick,
        immediate: bool,
        limits: &TrackLimits,
    ) -> Vec<TrackEvent> {
        if sequence <= self.head {
            return Vec::new();
        }
        // Above the head, so the head is not the last sequence number.
        let first = self.head.saturating_add(1);
        let revealed = (first < sequence).then(|| (first, sequence.saturating_sub(1)));
        self.head = sequence;
        self.reveal(revealed, now, immediate, limits)
    }

    /// The window rule after the head moved, the range the move revealed,
    /// and the count rule.
    fn reveal(
        &mut self,
        revealed: Option<(u64, u64)>,
        now: Tick,
        immediate: bool,
        limits: &TrackLimits,
    ) -> Vec<TrackEvent> {
        let reason = UnrecoverableReason::BeyondBackfillWindow;
        let mut events = Vec::new();
        let floor = self.head.saturating_sub(limits.backfill_window);
        self.raise_floor(floor, reason, limits, &mut events);
        if let Some((first, last)) = revealed {
            // What the window does not reach is given up without ever
            // having been missing.
            if first < self.floor {
                let below = last.min(self.floor.saturating_sub(1));
                self.abandon(first, below, limits);
                events.extend(
                    SeqRange::new(first, below)
                        .map(|range| TrackEvent::Finalised { range, reason }),
                );
            }
            let first = first.max(self.floor);
            if let Some(range) = SeqRange::new(first, last) {
                let declared = if immediate || limits.gap_grace_ticks == 0 {
                    events.push(TrackEvent::Detected(range));
                    Declared::Declared
                } else {
                    Declared::Suspected {
                        declare_at: now.saturating_add(limits.gap_grace_ticks),
                    }
                };
                self.missing.insert(
                    first,
                    MissingRange {
                        last,
                        declared,
                        parked: None,
                    },
                );
            }
        }
        self.hold_gap_count(limits, &mut events);
        events
    }

    /// The count rule: of more missing ranges than the stream tracks, the
    /// lowest are given up.
    fn hold_gap_count(&mut self, limits: &TrackLimits, events: &mut Vec<TrackEvent>) {
        while self.missing.len() > limits.max_gaps {
            let Some(lowest) = self.missing.first_key_value().map(|(_, range)| range.last) else {
                break;
            };
            // A missing range ends below the head.
            let floor = lowest.saturating_add(1);
            self.raise_floor(floor, UnrecoverableReason::TooManyGaps, limits, events);
        }
    }

    /// Raise the floor to `floor`, giving up for `reason` every missing
    /// position below it. Nothing changes if the floor is there already or
    /// above.
    fn raise_floor(
        &mut self,
        floor: u64,
        reason: UnrecoverableReason,
        limits: &TrackLimits,
        events: &mut Vec<TrackEvent>,
    ) {
        if floor <= self.floor {
            return;
        }
        while let Some(entry) = self.missing.first_entry() {
            let first = *entry.key();
            if first >= floor {
                break;
            }
            let range = entry.remove();
            let given_up = range.last.min(floor.saturating_sub(1));
            if range.last >= floor {
                self.missing.insert(floor, range);
            }
            self.abandon(first, given_up, limits);
            events.extend(
                SeqRange::new(first, given_up).map(|range| TrackEvent::Finalised { range, reason }),
            );
        }
        self.floor = floor;
        self.contents = self.contents.split_off(&floor);
    }

    /// Remember that the positions from `first` to `last` were given up.
    /// They lie above every range the record holds.
    fn abandon(&mut self, first: u64, last: u64, limits: &TrackLimits) {
        let joins = self
            .abandoned
            .last_key_value()
            .filter(|(_, before)| before.checked_add(1) == Some(first))
            .map(|(key, _)| *key);
        self.abandoned.insert(joins.unwrap_or(first), last);
        self.hold_abandoned_count(limits);
    }

    /// Of more given-up ranges than the record holds, the lowest is
    /// forgotten.
    fn hold_abandoned_count(&mut self, limits: &TrackLimits) {
        while self.abandoned.len() > limits.max_gaps {
            self.abandoned.pop_first();
        }
    }

    /// Whether a message at `sequence` can be taken without leaving the
    /// stream more missing ranges than it tracks. A message strictly
    /// inside a missing range makes two ranges of one; one at an end of a
    /// range, or anywhere else, adds none.
    pub(crate) fn fill_fits(&self, sequence: u64, limits: &TrackLimits) -> bool {
        containing(&self.missing, sequence, |range| range.last).is_none_or(|(first, range)| {
            first == sequence || range.last == sequence || self.missing.len() < limits.max_gaps
        })
    }

    /// Take a message at a missing position. Nothing changes, and nothing
    /// is returned, for a sequence number that is not missing and for one
    /// that does not fit ([`StreamTrack::fill_fits`]).
    pub(crate) fn fill(&mut self, sequence: u64, limits: &TrackLimits) -> Vec<TrackEvent> {
        if !self.fill_fits(sequence, limits) {
            return Vec::new();
        }
        let Some((first, range)) = containing(&self.missing, sequence, |range| range.last)
            .map(|(first, range)| (first, *range))
        else {
            return Vec::new();
        };
        self.missing.remove(&first);
        let mut after = Vec::new();
        if let Some(below) = sequence
            .checked_sub(1)
            .and_then(|last| SeqRange::new(first, last))
        {
            self.missing.insert(
                first,
                MissingRange {
                    last: below.last(),
                    ..range
                },
            );
            after.push(below);
        }
        if let Some(above) = sequence
            .checked_add(1)
            .and_then(|start| SeqRange::new(start, range.last))
        {
            self.missing.insert(above.first(), range);
            after.push(above);
        }
        let mut events = Vec::new();
        if range.declared == Declared::Declared {
            events.extend(
                SeqRange::new(first, range.last)
                    .map(|before| TrackEvent::Updated { before, after }),
            );
        }
        events
    }

    /// The stream's topic ended for the node: every missing position is
    /// given up and the floor passes the head, so that nothing is asked
    /// for, a position accepted stays accepted, and a message for a
    /// position given up is still taken should the topic come back.
    /// Returns the ranges the application was told are missing.
    pub(crate) fn end(&mut self, limits: &TrackLimits) -> Vec<SeqRange> {
        let declared = self.declared();
        // The ranges that were not declared are given up without a report.
        let mut unreported = Vec::new();
        self.raise_floor(
            self.head.saturating_add(1),
            UnrecoverableReason::TopicEnded,
            limits,
            &mut unreported,
        );
        declared
    }

    /// Take a message at a given-up position: the position is no longer
    /// one the node would take a message for. Returns whether the track
    /// remembered it as given up.
    pub(crate) fn take_abandoned(&mut self, sequence: u64, limits: &TrackLimits) -> bool {
        let Some((first, last)) =
            containing(&self.abandoned, sequence, |last| *last).map(|(first, last)| (first, *last))
        else {
            return false;
        };
        self.abandoned.remove(&first);
        if let Some(below) = sequence.checked_sub(1).filter(|below| first <= *below) {
            self.abandoned.insert(first, below);
        }
        if let Some(above) = sequence.checked_add(1).filter(|above| *above <= last) {
            self.abandoned.insert(above, last);
        }
        self.hold_abandoned_count(limits);
        true
    }

    /// Declare every suspected range whose grace period has ended by
    /// `now`.
    pub(crate) fn declare_due(&mut self, now: Tick) -> Vec<TrackEvent> {
        let mut events = Vec::new();
        for (first, range) in &mut self.missing {
            let Declared::Suspected { declare_at } = range.declared else {
                continue;
            };
            if declare_at > now {
                continue;
            }
            range.declared = Declared::Declared;
            let Some(declared) = SeqRange::new(*first, range.last) else {
                continue;
            };
            events.push(TrackEvent::Detected(declared));
            if let Some(reason) = range.parked {
                events.push(TrackEvent::Parked {
                    range: declared,
                    reason,
                });
            }
        }
        events
    }

    /// Whether a range of the stream is suspected and not yet declared.
    pub(crate) fn has_suspected(&self) -> bool {
        self.missing
            .values()
            .any(|range| matches!(range.declared, Declared::Suspected { .. }))
    }

    /// The install of the epoch `current`: the horizon rule for a horizon
    /// of `horizon_epochs` epochs, then the head is recorded for the epoch
    /// and the contents whose bodies have expired are let go.
    pub(crate) fn on_epoch(
        &mut self,
        current: EpochIndex,
        horizon_epochs: u64,
        limits: &TrackLimits,
    ) -> Vec<TrackEvent> {
        let mut events = Vec::new();
        let reached = current.get().checked_sub(horizon_epochs).and_then(|limit| {
            self.epoch_heads
                .iter()
                .rposition(|(epoch, _)| epoch.get() <= limit)
        });
        if let Some(at) = reached {
            self.epoch_heads.drain(..at);
            if let Some((_, head)) = self.epoch_heads.front().copied() {
                // The last sequence number has none after it: the floor
                // stays on it, and it classifies as accepted.
                let floor = head.saturating_add(1);
                self.raise_floor(
                    floor,
                    UnrecoverableReason::HorizonPassed,
                    limits,
                    &mut events,
                );
            }
        }
        if self
            .epoch_heads
            .back()
            .is_none_or(|(epoch, _)| *epoch < current)
        {
            self.epoch_heads.push_back((current, self.head));
        }
        while self.epoch_heads.len() > MAX_EPOCH_HEADS {
            self.epoch_heads.pop_front();
        }
        self.contents
            .retain(|_, contents| contents.expires_at > current);
        events
    }

    /// Stop asking for the stream's missing ranges, for `reason`. The
    /// ranges stay missing. Returns a [`TrackEvent::Parked`] for each
    /// declared range that was not parked for this reason already.
    pub(crate) fn park(&mut self, reason: UnrecoverableReason) -> Vec<TrackEvent> {
        let mut events = Vec::new();
        for (first, range) in &mut self.missing {
            if range.parked == Some(reason) {
                continue;
            }
            range.parked = Some(reason);
            if range.declared == Declared::Declared {
                events.extend(
                    SeqRange::new(*first, range.last)
                        .map(|range| TrackEvent::Parked { range, reason }),
                );
            }
        }
        events
    }

    /// Ask again for the ranges parked for `reason`.
    pub(crate) fn unpark(&mut self, reason: UnrecoverableReason) {
        for range in self.missing.values_mut() {
            if range.parked == Some(reason) {
                range.parked = None;
            }
        }
    }

    /// Record how the last pass of requests ended for every range that
    /// begins within `span`: `Some` with why it failed, `None` once the
    /// range made progress. A range stays missing and is asked for again
    /// either way; the record is what the gap report shows. A range that
    /// is set aside because its publisher may not publish keeps that
    /// reason, which stands until the publisher may again.
    pub(crate) fn set_outcome(&mut self, span: SeqRange, outcome: Option<UnrecoverableReason>) {
        for (_, range) in self.missing.range_mut(span.first()..=span.last()) {
            if range.parked != Some(UnrecoverableReason::PublisherNotAcceptable) {
                range.parked = outcome;
            }
        }
    }

    /// The ranges the application was told are missing, ascending.
    pub(crate) fn declared(&self) -> Vec<SeqRange> {
        self.missing
            .iter()
            .filter(|(_, range)| range.declared == Declared::Declared)
            .filter_map(|(first, range)| SeqRange::new(*first, range.last))
            .collect()
    }

    /// How many ranges the application was told are missing.
    fn declared_count(&self) -> usize {
        self.missing
            .values()
            .filter(|range| range.declared == Declared::Declared)
            .count()
    }

    /// The stream's missing ranges, ascending: what the node's requests
    /// for ranges go by, and what its gap report says.
    pub(crate) fn report(&self) -> Vec<GapEntry> {
        self.missing
            .iter()
            .filter_map(|(first, range)| {
                Some(GapEntry {
                    range: SeqRange::new(*first, range.last)?,
                    declared: range.declared == Declared::Declared,
                    unrecoverable: range.parked,
                })
            })
            .collect()
    }

    /// Whether the stream has no missing range.
    fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    /// The hashes the track remembers as accepted at `sequence`, if it
    /// remembers any.
    pub(crate) fn contents(&self, sequence: u64) -> Option<&Contents> {
        self.contents.get(&sequence)
    }

    /// Remember the contents accepted at `sequence`: `first` and, if there
    /// is one, `second`, until the install of `expires_at`. Takes the
    /// place of what was remembered there, and is kept as long as the
    /// later of the two says. A position below the floor is not
    /// remembered, and of more positions than the track remembers the
    /// lowest is forgotten.
    pub(crate) fn remember(
        &mut self,
        sequence: u64,
        first: MessageHash,
        second: Option<MessageHash>,
        expires_at: EpochIndex,
    ) {
        if sequence < self.floor {
            return;
        }
        let expires_at = self
            .contents
            .get(&sequence)
            .map_or(expires_at, |known| known.expires_at.max(expires_at));
        self.contents.insert(
            sequence,
            Contents {
                first,
                second,
                expires_at,
            },
        );
        while self.contents.len() > MAX_CONTENTS_PER_STREAM {
            self.contents.pop_first();
        }
    }

    /// A message was accepted on the stream whose body expires, or would
    /// have, at the install of `expires_at`.
    pub(crate) fn accepted_until(&mut self, expires_at: EpochIndex) {
        self.held_until = self.held_until.max(expires_at);
    }

    /// Whether a message accepted on the stream would still be held in
    /// the epoch `current`, whatever the store kept of it.
    fn within_retention(&self, current: EpochIndex) -> bool {
        self.held_until > current
    }

    /// Whether the stream's allowance at `now` covers a message accounted
    /// at `bytes`.
    pub(crate) fn allows(&self, now: Tick, bytes: u64) -> bool {
        self.bucket.available(now) >= bytes
    }

    /// Take `bytes` from the stream's allowance.
    pub(crate) fn charge(&mut self, now: Tick, bytes: u64) {
        self.bucket.take(now, bytes);
    }

    /// The highest sequence number accepted on the stream.
    pub(crate) fn head(&self) -> u64 {
        self.head
    }

    /// What a snapshot keeps of the track of `stream`: everything but the
    /// acceptance allowance, which a restarted node gives in full, and
    /// what the node is doing about each missing range, which it begins
    /// anew.
    pub(crate) fn snapshot(&self, stream: &StreamKey) -> StreamSnapshot {
        let ranges = |ranges: &mut dyn Iterator<Item = (u64, u64)>| {
            ranges
                .filter_map(|(first, last)| SeqRange::new(first, last))
                .collect()
        };
        StreamSnapshot {
            stream: stream.clone(),
            floor: self.floor,
            head: self.head,
            missing: ranges(
                &mut self
                    .missing
                    .iter()
                    .map(|(first, range)| (*first, range.last)),
            ),
            epoch_heads: self.epoch_heads.iter().copied().collect(),
            abandoned: ranges(&mut self.abandoned.iter().map(|(first, last)| (*first, *last))),
            contents: self
                .contents
                .iter()
                .map(|(sequence, contents)| ContentsSnapshot {
                    sequence: *sequence,
                    first: contents.first.clone(),
                    second: contents.second.clone(),
                    expires_at: contents.expires_at,
                })
                .collect(),
            held_until: self.held_until,
        }
    }

    /// The track a snapshot kept, at `now`, held to `limits`: `None` if
    /// the snapshot is not one a track could have written.
    ///
    /// Every missing range is declared, the application of the node that
    /// wrote the snapshot having been told of it or about to be, and
    /// asked for as one nobody was asked for: what a pass of requests
    /// found was said of the links of a process that has ended. The
    /// allowance is full. Settings that are narrower than those the
    /// snapshot was written under are applied at once, as they would be
    /// at the next message: the window and the count give positions up,
    /// and nobody is told.
    pub(crate) fn restore(
        snapshot: &StreamSnapshot,
        now: Tick,
        limits: &TrackLimits,
    ) -> Option<Self> {
        let StreamSnapshot {
            floor,
            head,
            missing,
            epoch_heads,
            abandoned,
            contents,
            held_until,
            ..
        } = snapshot;
        let (floor, head) = (*floor, *head);
        if floor > head.saturating_add(1) {
            return None;
        }
        // Ascending and apart: between two missing ranges at least one
        // accepted position, between two given-up ranges at least none.
        let apart = |ranges: &[SeqRange], gap: u64| {
            ranges.windows(2).all(|pair| {
                pair[0]
                    .last()
                    .checked_add(gap)
                    .is_some_and(|after| after < pair[1].first())
            })
        };
        let missing_sound = apart(missing, 1)
            && missing
                .iter()
                .all(|range| range.first() >= floor && range.last() < head);
        let abandoned_sound =
            apart(abandoned, 0) && abandoned.iter().all(|range| range.last() < floor);
        let contents_sound = contents
            .windows(2)
            .all(|pair| pair[0].sequence < pair[1].sequence)
            && contents.iter().all(|contents| contents.sequence >= floor);
        let heads_sound = epoch_heads.windows(2).all(|pair| pair[0].0 < pair[1].0);
        if !(missing_sound && abandoned_sound && contents_sound && heads_sound) {
            return None;
        }
        let mut track = Self {
            floor,
            head,
            missing: missing
                .iter()
                .map(|range| {
                    (
                        range.first(),
                        MissingRange {
                            last: range.last(),
                            declared: Declared::Declared,
                            parked: None,
                        },
                    )
                })
                .collect(),
            abandoned: abandoned
                .iter()
                .map(|range| (range.first(), range.last()))
                .collect(),
            epoch_heads: epoch_heads.iter().copied().collect(),
            contents: contents
                .iter()
                .map(|contents| {
                    (
                        contents.sequence,
                        Contents {
                            first: contents.first.clone(),
                            second: contents.second.clone(),
                            expires_at: contents.expires_at,
                        },
                    )
                })
                .collect(),
            bucket: RateBucket::full(now),
            held_until: *held_until,
        };
        let mut untold = Vec::new();
        let window = track.head.saturating_sub(limits.backfill_window);
        track.raise_floor(
            window,
            UnrecoverableReason::BeyondBackfillWindow,
            limits,
            &mut untold,
        );
        track.hold_gap_count(limits, &mut untold);
        track.hold_abandoned_count(limits);
        while track.contents.len() > MAX_CONTENTS_PER_STREAM {
            track.contents.pop_first();
        }
        while track.epoch_heads.len() > MAX_EPOCH_HEADS {
            track.epoch_heads.pop_front();
        }
        Some(track)
    }
}

/// The entry of `ranges` that holds `sequence`: the one with the greatest
/// first sequence number at or below it, if its last, as `last_of` reads
/// it, is at or above.
fn containing<V>(
    ranges: &BTreeMap<u64, V>,
    sequence: u64,
    last_of: impl Fn(&V) -> u64,
) -> Option<(u64, &V)> {
    ranges
        .range(..=sequence)
        .next_back()
        .filter(|(_, value)| last_of(value) >= sequence)
        .map(|(first, value)| (*first, value))
}

/// The tracks of one topic.
#[derive(Default)]
struct TopicTracks {
    streams: BTreeMap<PublisherId, StreamTrack>,
    /// The streams whose track may be removed to make room for a new
    /// stream, by head: those that at the last epoch install had no
    /// missing range and no held body, and on which nothing was accepted
    /// since.
    displaceable: BTreeSet<(u64, PublisherId)>,
    /// The streams with a suspected range.
    suspected: BTreeSet<PublisherId>,
}

impl TopicTracks {
    /// Bring the record of the streams with a suspected range in line
    /// with the track of `publisher` after it changed: `suspected` says
    /// that it has one.
    fn index(&mut self, publisher: &PublisherId, suspected: bool) {
        if suspected {
            self.suspected.insert(publisher.clone());
        } else {
            self.suspected.remove(publisher);
        }
    }
}

/// What became of one stream of a topic that ended for the node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct EndedStream {
    /// The stream's publisher.
    pub(crate) publisher: PublisherId,
    /// The ranges the application was told are missing, now given up.
    pub(crate) declared: Vec<SeqRange>,
    /// The head of the stream, if the node stopped tracking it.
    pub(crate) untracked_at: Option<u64>,
}

/// The tracks of every stream the node knows, by topic.
#[derive(Default)]
pub(crate) struct Tracks {
    topics: BTreeMap<TopicId, TopicTracks>,
    /// The streams whose missing ranges may have changed since they were
    /// last taken ([`Tracks::take_changed`]): each had a missing range
    /// before the change or has one after it. The node's requests for
    /// ranges take them at every look, so that a look reads the tracks
    /// that changed and no other. At most as many as there are tracks.
    changed: BTreeSet<StreamKey>,
}

impl Tracks {
    /// The track of `stream`.
    pub(crate) fn get(&self, stream: &StreamKey) -> Option<&StreamTrack> {
        self.topics
            .get(&stream.topic)?
            .streams
            .get(&stream.publisher)
    }

    /// How many streams are tracked, and how many missing ranges of them
    /// the application was told of. Looks at every track.
    pub(crate) fn counts(&self) -> (usize, usize) {
        self.topics
            .values()
            .flat_map(|tracks| tracks.streams.values())
            .fold((0_usize, 0_usize), |(streams, declared), track| {
                (
                    streams.saturating_add(1),
                    declared.saturating_add(track.declared_count()),
                )
            })
    }

    /// How many streams of `topic` are tracked.
    pub(crate) fn streams_of(&self, topic: &TopicId) -> usize {
        self.topics
            .get(topic)
            .map_or(0, |tracks| tracks.streams.len())
    }

    /// Make sure `topic` can take one more stream within `max_streams`.
    /// Where it is at the limit, or above, the tracks with the lowest
    /// heads among those that may be removed are removed, as many as it
    /// takes. Returns the streams that went, each with its head, or `None`
    /// if there is no room: nothing is removed then.
    ///
    /// A track may be removed only if nothing was accepted on its stream
    /// since the last epoch install ([`Tracks::mark_displaceable`]). A
    /// message the node accepted and sent on in this epoch is therefore
    /// still known when a copy of it comes back.
    pub(crate) fn make_room(
        &mut self,
        topic: &TopicId,
        max_streams: usize,
    ) -> Option<Vec<(PublisherId, u64)>> {
        let Some(tracks) = self.topics.get_mut(topic) else {
            return (max_streams > 0).then(Vec::new);
        };
        let excess = tracks
            .streams
            .len()
            .saturating_add(1)
            .saturating_sub(max_streams);
        if tracks.displaceable.len() < excess {
            return None;
        }
        let mut removed = Vec::new();
        while removed.len() < excess {
            // A track that may go has no missing range: nothing of it
            // is being asked for, and it is not among the changed.
            let (head, publisher) = tracks.displaceable.pop_first()?;
            tracks.streams.remove(&publisher);
            tracks.suspected.remove(&publisher);
            removed.push((publisher, head));
        }
        Some(removed)
    }

    /// Track a stream that was not tracked. The caller made room for it.
    pub(crate) fn insert(&mut self, stream: &StreamKey, track: StreamTrack) {
        let tracks = self.topics.entry(stream.topic.clone()).or_default();
        tracks.index(&stream.publisher, track.has_suspected());
        if !track.is_complete() {
            self.changed.insert(stream.clone());
        }
        tracks.streams.insert(stream.publisher.clone(), track);
    }

    /// Change the track of `stream` for a message accepted on it. From
    /// here on the track is not removed to make room for another, until
    /// the next epoch install says otherwise. `None` if the stream is not
    /// tracked.
    pub(crate) fn accept_on<R>(
        &mut self,
        stream: &StreamKey,
        change: impl FnOnce(&mut StreamTrack) -> R,
    ) -> Option<R> {
        let tracks = self.topics.get_mut(&stream.topic)?;
        let track = tracks.streams.get_mut(&stream.publisher)?;
        tracks
            .displaceable
            .remove(&(track.head, stream.publisher.clone()));
        let had_missing = !track.is_complete();
        let result = change(track);
        let suspected = track.has_suspected();
        if had_missing || !track.is_complete() {
            self.changed.insert(stream.clone());
        }
        tracks.index(&stream.publisher, suspected);
        Some(result)
    }

    /// The streams whose missing ranges may have changed since this was
    /// last asked, in the order of the streams: each had a missing range,
    /// suspected or declared, before a change or has one after it. A
    /// stream that is named may be tracked no longer. A node's requests
    /// for ranges read the tracks of these and of no other stream.
    pub(crate) fn take_changed(&mut self) -> BTreeSet<StreamKey> {
        std::mem::take(&mut self.changed)
    }

    /// Note on the track of `stream` what does not change which of its
    /// positions are missing: how a pass of requests for one of its
    /// ranges ended. Nothing happens for a stream that is not tracked.
    pub(crate) fn note_on(&mut self, stream: &StreamKey, note: impl FnOnce(&mut StreamTrack)) {
        let track = self
            .topics
            .get_mut(&stream.topic)
            .and_then(|tracks| tracks.streams.get_mut(&stream.publisher));
        if let Some(track) = track {
            note(track);
        }
    }

    /// Declare every suspected range whose grace period has ended by
    /// `now`, in the order of the streams.
    pub(crate) fn declare_due(&mut self, now: Tick) -> Vec<(StreamKey, TrackEvent)> {
        let mut events = Vec::new();
        let changed = &mut self.changed;
        for (topic, tracks) in &mut self.topics {
            let TopicTracks {
                streams, suspected, ..
            } = tracks;
            suspected.retain(|publisher| {
                let Some(track) = streams.get_mut(publisher) else {
                    return false;
                };
                let stream = StreamKey {
                    topic: topic.clone(),
                    publisher: publisher.clone(),
                };
                let declared = track.declare_due(now);
                if !declared.is_empty() {
                    changed.insert(stream.clone());
                }
                events.extend(declared.into_iter().map(|event| (stream.clone(), event)));
                track.has_suspected()
            });
        }
        events
    }

    /// Every track, in the order of the streams.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (StreamKey, &StreamTrack)> {
        self.topics.iter().flat_map(|(topic, tracks)| {
            tracks.streams.iter().map(move |(publisher, track)| {
                (
                    StreamKey {
                        topic: topic.clone(),
                        publisher: publisher.clone(),
                    },
                    track,
                )
            })
        })
    }

    /// The topics that have a track.
    pub(crate) fn topics(&self) -> impl Iterator<Item = &TopicId> {
        self.topics.keys()
    }

    /// At the install of `current`: `topic` is not among the node's
    /// subscriptions, so it has ended for the node. Each of its streams
    /// ends ([`StreamTrack::end`]). The node goes on tracking a stream
    /// while a message accepted on it would still be held: until the last
    /// of them expires, whatever the store kept, and while the store, as
    /// `holds_body` says, holds a body of it. Returns, in the order of
    /// their publishers, the streams that had a declared range or went.
    ///
    /// A track that stays knows what the node accepted on its stream, so
    /// that a topic that comes back within its retention is not met anew.
    /// No track of the topic may make room until
    /// [`Tracks::mark_displaceable`] says so again.
    pub(crate) fn end_topic(
        &mut self,
        topic: &TopicId,
        current: EpochIndex,
        limits: &TrackLimits,
        holds_body: impl Fn(&StreamKey) -> bool,
    ) -> Vec<EndedStream> {
        let Some(tracks) = self.topics.get_mut(topic) else {
            return Vec::new();
        };
        let mut ended = Vec::new();
        let changed = &mut self.changed;
        tracks.streams.retain(|publisher, track| {
            let stream = StreamKey {
                topic: topic.clone(),
                publisher: publisher.clone(),
            };
            if !track.is_complete() {
                changed.insert(stream.clone());
            }
            let declared = track.end(limits);
            let kept = track.within_retention(current) || holds_body(&stream);
            if !kept || !declared.is_empty() {
                ended.push(EndedStream {
                    publisher: publisher.clone(),
                    declared,
                    untracked_at: (!kept).then_some(track.head),
                });
            }
            kept
        });
        tracks.suspected.clear();
        tracks.displaceable.clear();
        if tracks.streams.is_empty() {
            self.topics.remove(topic);
        }
        ended
    }

    /// Visit every track, in the order of the streams, for a change that
    /// is not the acceptance of a message.
    ///
    /// Such a change gives a range up, sets one aside or takes one back,
    /// and reveals none: a stream that has a missing range before the
    /// visit is among the changed after it.
    pub(crate) fn for_each(&mut self, mut visit: impl FnMut(&StreamKey, &mut StreamTrack)) {
        for (topic, tracks) in &mut self.topics {
            for (publisher, track) in &mut tracks.streams {
                let stream = StreamKey {
                    topic: topic.clone(),
                    publisher: publisher.clone(),
                };
                if !track.is_complete() {
                    self.changed.insert(stream.clone());
                }
                visit(&stream, track);
                if !track.has_suspected() {
                    tracks.suspected.remove(publisher);
                }
            }
        }
    }

    /// At an epoch install: from here on the tracks that may be removed to
    /// make room are those of the streams that have no missing range and
    /// that `stays` does not keep: it says which streams have a body in
    /// the store, or are the node's own.
    pub(crate) fn mark_displaceable(&mut self, stays: impl Fn(&StreamKey) -> bool) {
        for (topic, tracks) in &mut self.topics {
            tracks.displaceable = tracks
                .streams
                .iter()
                .filter(|(_, track)| track.is_complete())
                .filter(|(publisher, _)| {
                    !stays(&StreamKey {
                        topic: topic.clone(),
                        publisher: (*publisher).clone(),
                    })
                })
                .map(|(publisher, track)| (track.head, publisher.clone()))
                .collect();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{
        Declared, EndedStream, SlotClass, StreamTrack, TrackEvent, TrackLimits, Tracks,
        MAX_CONTENTS_PER_STREAM, MAX_EPOCH_HEADS,
    };
    use crate::crypto::{MessageHash, PublicKey};
    use crate::epoch::EpochIndex;
    use crate::message::PublisherId;
    use crate::recovery::types::{GapEntry, SeqRange, StreamKey, UnrecoverableReason};
    use crate::recovery::{RecoveryConfig, ACCEPT_BUCKET_CAPACITY, ACCEPT_BUCKET_REFILL};
    use crate::topic::TopicId;

    use UnrecoverableReason::{
        BeyondBackfillWindow, HorizonPassed, PublisherNotAcceptable, TooManyGaps,
    };

    /// The tick the tests begin at.
    const NOW: u64 = 100;

    /// The default limits: a window of 1024, 64 ranges, a grace of two
    /// ticks.
    fn limits() -> TrackLimits {
        TrackLimits::of(&RecoveryConfig::default())
    }

    fn range(first: u64, last: u64) -> SeqRange {
        SeqRange::new(first, last).expect("a range")
    }

    fn detected(first: u64, last: u64) -> TrackEvent {
        TrackEvent::Detected(range(first, last))
    }

    fn finalised(first: u64, last: u64, reason: UnrecoverableReason) -> TrackEvent {
        TrackEvent::Finalised {
            range: range(first, last),
            reason,
        }
    }

    fn updated(before: (u64, u64), after: &[(u64, u64)]) -> TrackEvent {
        TrackEvent::Updated {
            before: range(before.0, before.1),
            after: after.iter().map(|(a, b)| range(*a, *b)).collect(),
        }
    }

    fn hash(n: u8) -> MessageHash {
        MessageHash::new([n; 32])
    }

    fn epoch(index: u64) -> EpochIndex {
        EpochIndex::new(index)
    }

    /// What the track says of `sequence`.
    fn class(track: &StreamTrack, sequence: u64) -> SlotClass {
        StreamTrack::classify(Some(track), sequence)
    }

    /// The missing ranges of a track as pairs, with whether each is
    /// declared.
    fn gaps(track: &StreamTrack) -> Vec<(u64, u64, bool)> {
        track
            .report()
            .into_iter()
            .map(|entry| (entry.range.first(), entry.range.last(), entry.declared))
            .collect()
    }

    /// A track begun by a live message at `sequence`.
    fn live(sequence: u64, limits: &TrackLimits) -> (StreamTrack, Vec<TrackEvent>) {
        StreamTrack::begin(sequence, NOW, false, limits)
    }

    // ---- limits ------------------------------------------------------------

    #[test]
    fn the_limits_are_the_settings_and_a_stream_tracks_at_least_one_range() {
        let config = RecoveryConfig {
            backfill_window: 7,
            max_gaps_per_stream: 3,
            gap_grace_ticks: 5,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            TrackLimits::of(&config),
            TrackLimits {
                backfill_window: 7,
                max_gaps: 3,
                gap_grace_ticks: 5,
            }
        );
        let none = RecoveryConfig {
            max_gaps_per_stream: 0,
            ..config
        };
        assert_eq!(TrackLimits::of(&none).max_gaps, 1);
    }

    // ---- classification ----------------------------------------------------

    #[test]
    fn a_stream_without_a_track_is_new_at_every_sequence_number() {
        for sequence in [0, 1, u64::MAX] {
            assert_eq!(StreamTrack::classify(None, sequence), SlotClass::New);
        }
    }

    #[test]
    fn a_first_message_at_zero_reveals_nothing() {
        let (track, events) = live(0, &limits());
        assert!(events.is_empty());
        assert_eq!(class(&track, 0), SlotClass::Accepted);
        assert_eq!(class(&track, 1), SlotClass::Ahead);
        assert!(track.report().is_empty());
        assert!(!track.has_suspected());
    }

    #[test]
    fn every_position_is_of_exactly_one_class() {
        // Window 10. Accepted: 20, 25, 40. The head at 40 puts the floor
        // at 30: 0 to 19 and 21 to 24 were given up, 26 to 29 as well.
        let limits = TrackLimits {
            backfill_window: 10,
            ..limits()
        };
        let (mut track, _) = live(20, &limits);
        track.advance(25, NOW, false, &limits);
        track.advance(40, NOW, false, &limits);

        assert_eq!(class(&track, 0), SlotClass::Abandoned);
        assert_eq!(class(&track, 19), SlotClass::Abandoned);
        assert_eq!(class(&track, 20), SlotClass::Settled, "accepted");
        assert_eq!(class(&track, 21), SlotClass::Abandoned);
        assert_eq!(class(&track, 25), SlotClass::Settled, "accepted");
        assert_eq!(class(&track, 29), SlotClass::Abandoned);
        assert_eq!(class(&track, 30), SlotClass::Missing { declared: false });
        assert_eq!(class(&track, 39), SlotClass::Missing { declared: false });
        assert_eq!(class(&track, 40), SlotClass::Accepted);
        assert_eq!(class(&track, 41), SlotClass::Ahead);
        assert_eq!(class(&track, u64::MAX), SlotClass::Ahead);
    }

    // ---- the grace period --------------------------------------------------

    // A gap revealed by a live message is suspected: nothing is reported
    // until the grace period has ended with the gap still open.
    #[test]
    fn a_gap_revealed_by_a_live_message_is_declared_after_the_grace_period() {
        let (mut track, events) = live(5, &limits());
        assert!(events.is_empty(), "suspected, not declared");
        assert_eq!(gaps(&track), [(0, 4, false)]);
        assert!(track.has_suspected());

        assert!(track.declare_due(NOW).is_empty());
        assert!(track.declare_due(NOW + 1).is_empty());
        assert_eq!(class(&track, 2), SlotClass::Missing { declared: false });

        assert_eq!(track.declare_due(NOW + 2), [detected(0, 4)]);
        assert_eq!(gaps(&track), [(0, 4, true)]);
        assert_eq!(class(&track, 2), SlotClass::Missing { declared: true });
        assert!(!track.has_suspected());
        assert!(track.declare_due(NOW + 3).is_empty(), "declared once");
    }

    // A message that arrives within the grace period fills a suspected
    // position: the application never hears of the gap.
    #[test]
    fn a_gap_that_closes_within_the_grace_period_is_never_reported() {
        let (mut track, _) = live(2, &limits());
        assert!(track.fill(0, &limits()).is_empty());
        assert!(track.fill(1, &limits()).is_empty());
        assert!(track.report().is_empty());
        assert!(track.declare_due(NOW + 10).is_empty());
    }

    #[test]
    fn a_grace_of_zero_ticks_declares_at_once() {
        let limits = TrackLimits {
            gap_grace_ticks: 0,
            ..limits()
        };
        let (mut track, events) = live(3, &limits);
        assert_eq!(events, [detected(0, 2)]);
        assert_eq!(track.advance(6, NOW, false, &limits), [detected(4, 5)]);
        assert_eq!(gaps(&track), [(0, 2, true), (4, 5, true)]);
    }

    // Nothing is in transit behind a message that came in a recovery
    // answer.
    #[test]
    fn a_gap_revealed_by_a_recovery_answer_is_declared_at_once() {
        let (mut track, events) = StreamTrack::begin(3, NOW, true, &limits());
        assert_eq!(events, [detected(0, 2)]);
        assert_eq!(track.advance(6, NOW, true, &limits()), [detected(4, 5)]);
        // A later live message is suspected again; the declared ranges
        // stay declared.
        assert!(track.advance(9, NOW, false, &limits()).is_empty());
        assert_eq!(gaps(&track), [(0, 2, true), (4, 5, true), (7, 8, false)]);
    }

    #[test]
    fn each_suspected_range_is_declared_at_its_own_time() {
        let (mut track, _) = live(2, &limits());
        track.advance(5, NOW + 1, false, &limits());
        assert_eq!(track.declare_due(NOW + 2), [detected(0, 1)]);
        assert!(track.has_suspected());
        assert_eq!(track.declare_due(NOW + 3), [detected(3, 4)]);
    }

    #[test]
    fn a_grace_period_that_ends_beyond_the_last_tick_ends_at_the_last_tick() {
        let limits = TrackLimits {
            gap_grace_ticks: u64::MAX,
            ..limits()
        };
        let (mut track, _) = live(1, &limits);
        assert!(track.declare_due(u64::MAX - 1).is_empty());
        assert_eq!(track.declare_due(u64::MAX), [detected(0, 0)]);
    }

    // ---- advancing ---------------------------------------------------------

    #[test]
    fn the_next_sequence_number_reveals_nothing() {
        let (mut track, _) = live(0, &limits());
        assert!(track.advance(1, NOW, true, &limits()).is_empty());
        assert!(track.advance(2, NOW, true, &limits()).is_empty());
        assert!(track.report().is_empty());
        assert_eq!(class(&track, 2), SlotClass::Accepted);
    }

    #[test]
    fn advancing_to_a_sequence_number_at_or_below_the_head_changes_nothing() {
        let (mut track, _) = StreamTrack::begin(5, NOW, true, &limits());
        let before = track.clone();
        for sequence in [0, 4, 5] {
            assert!(track.advance(sequence, NOW, true, &limits()).is_empty());
        }
        assert_eq!(track, before);
    }

    // ---- filling -----------------------------------------------------------

    #[test]
    fn a_fill_of_a_declared_range_reports_what_is_left_of_it() {
        let (mut track, _) = StreamTrack::begin(6, NOW, true, &limits());
        // In the middle: two parts.
        assert_eq!(
            track.fill(3, &limits()),
            [updated((0, 5), &[(0, 2), (4, 5)])]
        );
        // At an end: one part.
        assert_eq!(track.fill(0, &limits()), [updated((0, 2), &[(1, 2)])]);
        assert_eq!(track.fill(5, &limits()), [updated((4, 5), &[(4, 4)])]);
        // The last position of a range: it closes.
        assert_eq!(track.fill(4, &limits()), [updated((4, 4), &[])]);
        assert_eq!(gaps(&track), [(1, 2, true)]);
        assert_eq!(class(&track, 3), SlotClass::Accepted);
    }

    #[test]
    fn a_fill_of_a_position_that_is_not_missing_changes_nothing() {
        let (mut track, _) = StreamTrack::begin(4, NOW, true, &limits());
        track.fill(2, &limits());
        let before = track.clone();
        for sequence in [2, 4, 5, u64::MAX] {
            assert!(track.fill(sequence, &limits()).is_empty());
        }
        assert_eq!(track, before);
    }

    #[test]
    fn the_parts_of_a_suspected_range_are_declared_when_the_range_was_due() {
        let (mut track, _) = live(5, &limits());
        assert!(track.fill(2, &limits()).is_empty());
        assert_eq!(gaps(&track), [(0, 1, false), (3, 4, false)]);
        assert_eq!(track.declare_due(NOW + 2), [detected(0, 1), detected(3, 4)]);
    }

    // ---- the window --------------------------------------------------------

    // Appendix D 5.3: first contact at sequence number 5000 with a window
    // of 1024.
    #[test]
    fn first_contact_far_above_zero_gives_up_what_the_window_does_not_reach() {
        let (track, events) = StreamTrack::begin(5000, NOW, true, &limits());
        assert_eq!(
            events,
            [
                finalised(0, 3975, BeyondBackfillWindow),
                detected(3976, 4999)
            ]
        );
        assert_eq!(gaps(&track), [(3976, 4999, true)]);
        assert_eq!(class(&track, 3975), SlotClass::Abandoned);
        assert_eq!(class(&track, 3976), SlotClass::Missing { declared: true });
    }

    #[test]
    fn a_head_that_moves_on_gives_up_the_ranges_the_window_leaves_behind() {
        let limits = TrackLimits {
            backfill_window: 10,
            ..limits()
        };
        // Missing: 0 to 3 and 5 to 7, both declared.
        let (mut track, _) = StreamTrack::begin(4, NOW, true, &limits);
        track.advance(8, NOW, true, &limits);

        // The head at 16 puts the floor at 6: the first range goes whole,
        // the second is cut, and the new one is revealed.
        assert_eq!(
            track.advance(16, NOW, true, &limits),
            [
                finalised(0, 3, BeyondBackfillWindow),
                finalised(5, 5, BeyondBackfillWindow),
                detected(9, 15),
            ]
        );
        assert_eq!(gaps(&track), [(6, 7, true), (9, 15, true)]);
        assert_eq!(class(&track, 4), SlotClass::Settled);
        assert_eq!(class(&track, 5), SlotClass::Abandoned);
    }

    // A range cut by the floor keeps what it was: suspected stays
    // suspected. What was given up of it was never reported missing.
    #[test]
    fn a_suspected_range_cut_by_the_window_stays_suspected() {
        let limits = TrackLimits {
            backfill_window: 4,
            ..limits()
        };
        let (mut track, _) = live(3, &limits);
        assert_eq!(
            track.advance(6, NOW, false, &limits),
            [finalised(0, 1, BeyondBackfillWindow)]
        );
        assert_eq!(gaps(&track), [(2, 2, false), (4, 5, false)]);
    }

    #[test]
    fn a_jump_beyond_the_window_gives_up_part_of_what_it_reveals() {
        let limits = TrackLimits {
            backfill_window: 10,
            ..limits()
        };
        let (mut track, _) = live(0, &limits);
        assert_eq!(
            track.advance(100, NOW, true, &limits),
            [finalised(1, 89, BeyondBackfillWindow), detected(90, 99)]
        );
        assert_eq!(class(&track, 0), SlotClass::Settled);
        assert_eq!(class(&track, 50), SlotClass::Abandoned);
    }

    // ---- the count ---------------------------------------------------------

    #[test]
    fn of_more_ranges_than_a_stream_tracks_the_lowest_is_given_up() {
        let limits = TrackLimits {
            max_gaps: 2,
            ..limits()
        };
        let (mut track, _) = StreamTrack::begin(1, NOW, true, &limits);
        track.advance(3, NOW, true, &limits);
        assert_eq!(
            track.advance(5, NOW, true, &limits),
            [detected(4, 4), finalised(0, 0, TooManyGaps)]
        );
        assert_eq!(gaps(&track), [(2, 2, true), (4, 4, true)]);
        // The floor is on the position accepted behind the range.
        assert_eq!(class(&track, 0), SlotClass::Abandoned);
        assert_eq!(class(&track, 1), SlotClass::Accepted);
        assert!(!track.take_abandoned(1, &limits));
    }

    // A fill in the middle of a range makes two of one. Where the stream
    // has as many ranges as it tracks, such a fill does not fit: nothing
    // changes, and nothing is given up for it. A fill at either end of a
    // range fits always.
    #[test]
    fn a_fill_that_would_split_a_range_beyond_the_count_does_not_fit() {
        let limits = TrackLimits {
            max_gaps: 2,
            ..limits()
        };
        let (mut track, _) = StreamTrack::begin(3, NOW, true, &limits);
        track.advance(8, NOW, true, &limits);
        assert_eq!(gaps(&track), [(0, 2, true), (4, 7, true)]);
        let before = track.clone();

        for inside in [1, 5, 6] {
            assert!(!track.fill_fits(inside, &limits));
            assert!(track.fill(inside, &limits).is_empty());
            assert_eq!(track, before);
        }
        for fits in [0, 2, 4, 7, 3, 8, 9] {
            assert!(track.fill_fits(fits, &limits), "{fits}");
        }

        // An end of a range: the range shrinks.
        assert_eq!(track.fill(4, &limits), [updated((4, 7), &[(5, 7)])]);
        assert_eq!(track.fill(2, &limits), [updated((0, 2), &[(0, 1)])]);
        // The lower range closes, and there is room to split the other.
        assert_eq!(track.fill(0, &limits), [updated((0, 1), &[(1, 1)])]);
        assert_eq!(track.fill(1, &limits), [updated((1, 1), &[])]);
        assert_eq!(track.fill(6, &limits), [updated((5, 7), &[(5, 5), (7, 7)])]);
        assert_eq!(gaps(&track), [(5, 5, true), (7, 7, true)]);
    }

    // Every other message of a long missing range, under the default
    // limits: the stream comes to its 64 ranges and stays there. Nothing
    // is given up, the floor does not move, and every position that was
    // not taken is still missing.
    #[test]
    fn every_other_message_of_a_range_gives_nothing_up() {
        let limits = limits();
        let (mut track, _) = StreamTrack::begin(2000, NOW, true, &limits);
        assert_eq!(gaps(&track), [(976, 1999, true)]);
        let floor = track.floor;
        let given_up = track.abandoned.clone();

        let mut taken = Vec::new();
        for sequence in (977..2000).step_by(2) {
            if !track.fill_fits(sequence, &limits) {
                continue;
            }
            let events = track.fill(sequence, &limits);
            assert!(
                events
                    .iter()
                    .all(|event| matches!(event, TrackEvent::Updated { .. })),
                "{events:?}"
            );
            taken.push(sequence);
        }

        // Sixty-three of them split a range. The last of all is the end
        // of one.
        let expected: Vec<u64> = (977..1103).step_by(2).chain([1999]).collect();
        assert_eq!(taken, expected);
        assert_eq!(track.missing.len(), 64);
        assert_eq!((track.floor, &track.abandoned), (floor, &given_up));
        for sequence in 976..2000 {
            let missing = matches!(class(&track, sequence), SlotClass::Missing { .. });
            assert_eq!(missing, !taken.contains(&sequence), "{sequence}");
        }
        // The other half arrives in order: each is at the lower end of a
        // range, so each fits, and the stream ends complete.
        for sequence in 976..2000 {
            if taken.contains(&sequence) {
                continue;
            }
            assert!(track.fill_fits(sequence, &limits), "{sequence}");
            track.fill(sequence, &limits);
        }
        assert_eq!(gaps(&track), []);
    }

    // ---- the horizon -------------------------------------------------------

    // Appendix D 2.5: a retention of two epochs and one more make a
    // horizon of three. The gap is revealed during epoch 10, when the head
    // reaches 50. The install of 11 records that head; the installs of 12
    // and 13 find no epoch old enough; the install of 14 does.
    #[test]
    fn a_position_missing_for_the_horizon_is_given_up_at_the_install_that_reaches_it() {
        let limits = limits();
        let (mut track, _) = StreamTrack::begin(40, NOW, true, &limits);
        track.advance(50, NOW, true, &limits);
        assert_eq!(gaps(&track), [(0, 39, true), (41, 49, true)]);

        for install in [11, 12, 13] {
            assert!(
                track.on_epoch(epoch(install), 3, &limits).is_empty(),
                "the install of {install}"
            );
            // Messages keep arriving: the head moves on.
            track.advance(50 + install, NOW, true, &limits);
        }
        assert_eq!(
            track.on_epoch(epoch(14), 3, &limits),
            [
                finalised(0, 39, HorizonPassed),
                finalised(41, 49, HorizonPassed)
            ]
        );
        // What was revealed after the install of 11 is still asked for.
        assert_eq!(gaps(&track), [(51, 60, true)]);
        assert_eq!(class(&track, 50), SlotClass::Settled);
        assert_eq!(class(&track, 45), SlotClass::Abandoned);
        assert_eq!(class(&track, 51), SlotClass::Missing { declared: true });

        // The install of 15 reaches the head recorded at 12.
        assert_eq!(
            track.on_epoch(epoch(15), 3, &limits),
            [finalised(51, 60, HorizonPassed)]
        );
    }

    #[test]
    fn the_horizon_is_counted_in_epoch_indexes_whatever_was_skipped() {
        let limits = limits();
        let (mut track, _) = StreamTrack::begin(5, NOW, true, &limits);
        assert!(track.on_epoch(epoch(11), 3, &limits).is_empty());
        // Epochs 12 to 19 were never installed.
        assert_eq!(
            track.on_epoch(epoch(20), 3, &limits),
            [finalised(0, 4, HorizonPassed)]
        );
    }

    #[test]
    fn an_install_before_the_horizon_can_be_counted_gives_nothing_up() {
        let limits = limits();
        let (mut track, _) = StreamTrack::begin(5, NOW, true, &limits);
        assert!(track.on_epoch(epoch(0), 3, &limits).is_empty());
        assert!(track.on_epoch(epoch(2), 3, &limits).is_empty());
        assert_eq!(
            track.on_epoch(epoch(3), 3, &limits),
            [finalised(0, 4, HorizonPassed)]
        );
    }

    #[test]
    fn a_stream_with_nothing_missing_is_settled_up_to_its_old_head() {
        let limits = limits();
        let (mut track, _) = live(0, &limits);
        track.advance(1, NOW, false, &limits);
        assert!(track.on_epoch(epoch(1), 1, &limits).is_empty());
        assert!(track.on_epoch(epoch(2), 1, &limits).is_empty());
        // The floor is above the head: every accepted position is
        // settled, and the next one is ahead.
        assert_eq!(class(&track, 1), SlotClass::Settled);
        assert_eq!(class(&track, 2), SlotClass::Ahead);
        assert_eq!(track.advance(4, NOW, true, &limits), [detected(2, 3)]);
        assert_eq!(class(&track, 4), SlotClass::Accepted);
    }

    #[test]
    fn the_same_epoch_installed_twice_records_one_head() {
        let limits = limits();
        let (mut track, _) = live(3, &limits);
        track.on_epoch(epoch(5), 1, &limits);
        let before = track.clone();
        track.on_epoch(epoch(5), 1, &limits);
        assert_eq!(track, before);
    }

    // Under a horizon that is never reached nothing drops the heads, so
    // their number has a bound of its own.
    #[test]
    fn a_track_keeps_a_bounded_number_of_epoch_heads() {
        let limits = limits();
        let (mut track, _) = StreamTrack::begin(5, NOW, true, &limits);
        for install in 0..(MAX_EPOCH_HEADS as u64 + 50) {
            assert!(track.on_epoch(epoch(install), u64::MAX, &limits).is_empty());
            assert!(track.epoch_heads.len() <= MAX_EPOCH_HEADS);
        }
        assert_eq!(track.epoch_heads.len(), MAX_EPOCH_HEADS);
        assert_eq!(
            track.epoch_heads.back(),
            Some(&(epoch(MAX_EPOCH_HEADS as u64 + 49), 5))
        );
    }

    // ---- the given-up positions ---------------------------------------------

    #[test]
    fn a_message_for_a_given_up_position_is_taken_once() {
        let limits = TrackLimits {
            backfill_window: 10,
            ..limits()
        };
        let (mut track, _) = StreamTrack::begin(30, NOW, true, &limits);
        assert_eq!(class(&track, 7), SlotClass::Abandoned);

        assert!(track.take_abandoned(7, &limits));
        assert_eq!(class(&track, 7), SlotClass::Settled);
        assert!(!track.take_abandoned(7, &limits), "taken once");
        // Its neighbours are still given up, and no gap was reopened.
        assert_eq!(class(&track, 6), SlotClass::Abandoned);
        assert_eq!(class(&track, 8), SlotClass::Abandoned);
        assert_eq!(gaps(&track), [(20, 29, true)]);

        // The ends of a range, and a range of one position.
        assert!(track.take_abandoned(0, &limits));
        assert!(track.take_abandoned(6, &limits));
        assert!(track.take_abandoned(19, &limits));
        assert_eq!(class(&track, 1), SlotClass::Abandoned);
        assert_eq!(class(&track, 5), SlotClass::Abandoned);
        assert_eq!(class(&track, 18), SlotClass::Abandoned);
        for taken in [0, 6, 7, 19] {
            assert_eq!(class(&track, taken), SlotClass::Settled);
        }
    }

    #[test]
    fn a_position_that_was_never_given_up_is_not_taken_as_one() {
        let limits = TrackLimits {
            backfill_window: 10,
            ..limits()
        };
        let (mut track, _) = StreamTrack::begin(30, NOW, true, &limits);
        let before = track.clone();
        // Missing, accepted, ahead.
        for sequence in [25, 30, 31] {
            assert!(!track.take_abandoned(sequence, &limits));
        }
        assert_eq!(track, before);
    }

    // The record of given-up ranges holds as many as the stream tracks
    // missing ranges. Beyond that the lowest is forgotten, and a message
    // for one of its positions is settled like any accepted one.
    #[test]
    fn the_record_of_given_up_ranges_forgets_its_lowest() {
        let limits = TrackLimits {
            backfill_window: 2,
            max_gaps: 2,
            ..limits()
        };
        // Odd positions accepted: each even one below is a range of its
        // own, given up as the window passes it.
        let (mut track, _) = StreamTrack::begin(1, NOW, true, &limits);
        for sequence in [3, 5, 7, 9, 11] {
            track.advance(sequence, NOW, true, &limits);
        }
        // The floor is at 9: 0, 2, 4, 6 and 8 were given up, and the
        // record holds the two highest.
        assert_eq!(class(&track, 8), SlotClass::Abandoned);
        assert_eq!(class(&track, 6), SlotClass::Abandoned);
        for forgotten in [0, 2, 4] {
            assert_eq!(class(&track, forgotten), SlotClass::Settled);
            assert!(!track.take_abandoned(forgotten, &limits));
        }
        assert!(track.abandoned.len() <= 2);
    }

    // Taking a message in the middle of a given-up range makes two of
    // one: the bound holds there too.
    #[test]
    fn taking_a_given_up_position_holds_the_bound_of_the_record() {
        let limits = TrackLimits {
            backfill_window: 2,
            max_gaps: 2,
            ..limits()
        };
        let (mut track, _) = StreamTrack::begin(50, NOW, true, &limits);
        track.advance(60, NOW, true, &limits);
        // Given up: 0 to 47 and 51 to 57.
        assert!(track.take_abandoned(54, &limits));
        assert_eq!(track.abandoned.len(), 2);
        assert_eq!(class(&track, 10), SlotClass::Settled, "the lowest went");
        assert_eq!(class(&track, 53), SlotClass::Abandoned);
        assert_eq!(class(&track, 55), SlotClass::Abandoned);
    }

    // What the floor leaves of a range joins what it took before: one
    // range in the record, not two.
    #[test]
    fn the_parts_of_one_range_given_up_at_different_times_are_one_range() {
        let limits = TrackLimits {
            backfill_window: 4,
            max_gaps: 2,
            ..limits()
        };
        let (mut track, _) = StreamTrack::begin(4, NOW, true, &limits);
        track.advance(6, NOW, true, &limits);
        track.advance(7, NOW, true, &limits);
        track.advance(9, NOW, true, &limits);
        // 0 to 3 was given up position by position as the floor rose.
        assert_eq!(track.abandoned.len(), 1);
        for sequence in 0..4 {
            assert_eq!(class(&track, sequence), SlotClass::Abandoned);
        }
    }

    // ---- parking -----------------------------------------------------------

    #[test]
    fn parking_reports_each_declared_range_once_and_shows_in_the_report() {
        let limits = limits();
        let (mut track, _) = StreamTrack::begin(2, NOW, true, &limits);
        track.advance(5, NOW, false, &limits);
        let parked = |first, last| TrackEvent::Parked {
            range: range(first, last),
            reason: PublisherNotAcceptable,
        };

        assert_eq!(track.park(PublisherNotAcceptable), [parked(0, 1)]);
        assert!(track.park(PublisherNotAcceptable).is_empty(), "once");
        assert_eq!(
            track.report(),
            [
                GapEntry {
                    range: range(0, 1),
                    declared: true,
                    unrecoverable: Some(PublisherNotAcceptable),
                },
                GapEntry {
                    range: range(3, 4),
                    declared: false,
                    unrecoverable: Some(PublisherNotAcceptable),
                },
            ]
        );
        // The suspected range is reported as parked when it is declared.
        assert_eq!(track.declare_due(NOW + 2), [detected(3, 4), parked(3, 4)]);
        // The parts of a parked range are parked.
        track.fill(0, &limits);
        assert_eq!(
            track.report()[0].unrecoverable,
            Some(PublisherNotAcceptable)
        );

        track.unpark(PublisherNotAcceptable);
        assert!(track.report().iter().all(|gap| gap.unrecoverable.is_none()));
        assert_eq!(
            track.park(PublisherNotAcceptable),
            [parked(1, 1), parked(3, 4)],
            "parked anew"
        );
    }

    #[test]
    fn unparking_for_another_reason_changes_nothing() {
        let (mut track, _) = StreamTrack::begin(2, NOW, true, &limits());
        track.park(PublisherNotAcceptable);
        let before = track.clone();
        track.unpark(UnrecoverableReason::NoPeers);
        assert_eq!(track, before);
    }

    // How the last pass of requests for a range ended is a note beside
    // the range: it shows in the report and changes nothing else.
    #[test]
    fn the_outcome_of_a_pass_shows_in_the_report_until_it_is_taken_back() {
        use UnrecoverableReason::{NoPeerHadIt, NoPeers};
        let limits = limits();
        let (mut track, _) = StreamTrack::begin(2, NOW, true, &limits);
        track.advance(5, NOW, true, &limits);
        track.advance(9, NOW, false, &limits);
        let outcomes = |track: &StreamTrack| -> Vec<Option<UnrecoverableReason>> {
            track
                .report()
                .into_iter()
                .map(|gap| gap.unrecoverable)
                .collect()
        };
        let untouched = gaps(&track);
        assert_eq!(untouched, [(0, 1, true), (3, 4, true), (6, 8, false)]);

        // The ranges that begin within the span take the outcome.
        track.set_outcome(range(3, 4), Some(NoPeerHadIt));
        assert_eq!(outcomes(&track), [None, Some(NoPeerHadIt), None]);
        track.set_outcome(range(1, 2), Some(NoPeers));
        assert_eq!(
            outcomes(&track),
            [None, Some(NoPeerHadIt), None],
            "no range begins at 1 or 2"
        );
        track.set_outcome(range(0, 8), Some(NoPeers));
        assert_eq!(outcomes(&track), [Some(NoPeers); 3]);
        assert_eq!(gaps(&track), untouched, "what is missing is as it was");
        assert_eq!(class(&track, 0), SlotClass::Missing { declared: true });

        // What is left of a range keeps its outcome, until the range is
        // said to have made progress.
        track.fill(3, &limits);
        assert_eq!(outcomes(&track), [Some(NoPeers); 3]);
        track.set_outcome(range(3, 4), None);
        assert_eq!(outcomes(&track), [Some(NoPeers), None, Some(NoPeers)]);
    }

    // A range that is set aside because its publisher may not publish is
    // not one a pass of requests ended for: it keeps its reason.
    #[test]
    fn the_outcome_of_a_pass_leaves_a_range_of_a_refused_publisher_as_it_is() {
        let (mut track, _) = StreamTrack::begin(2, NOW, true, &limits());
        track.park(PublisherNotAcceptable);
        let before = track.clone();
        track.set_outcome(range(0, 1), Some(UnrecoverableReason::NoPeerHadIt));
        assert_eq!(track, before);
        track.set_outcome(range(0, 1), None);
        assert_eq!(track, before);
    }

    #[test]
    fn the_declared_ranges_are_the_ones_the_application_was_told_of() {
        let (mut track, _) = StreamTrack::begin(2, NOW, true, &limits());
        track.advance(5, NOW, false, &limits());
        assert_eq!(track.declared(), [range(0, 1)]);
    }

    // ---- the contents of a position ----------------------------------------

    #[test]
    fn a_track_remembers_the_contents_of_a_position_in_the_order_accepted() {
        let (mut track, _) = live(9, &limits());
        assert!(track.contents(4).is_none());
        track.remember(4, hash(1), None, epoch(8));
        assert_eq!(
            track.contents(4).map(super::Contents::hashes),
            Some(vec![hash(1)])
        );
        track.remember(4, hash(1), Some(hash(2)), epoch(9));
        assert_eq!(
            track.contents(4).map(super::Contents::hashes),
            Some(vec![hash(1), hash(2)])
        );
        assert!(track.contents(5).is_none());
    }

    // What is remembered of a position is kept as long as the later of
    // what was remembered there before and what takes its place.
    #[test]
    fn the_contents_of_a_position_are_kept_as_long_as_the_later_of_two_expiries() {
        let limits = limits();
        let (mut track, _) = live(9, &limits);
        track.remember(4, hash(1), None, epoch(12));
        track.remember(4, hash(1), Some(hash(2)), epoch(9));
        track.remember(5, hash(1), None, epoch(9));
        track.remember(5, hash(1), Some(hash(2)), epoch(12));

        track.on_epoch(epoch(9), u64::MAX, &limits);
        track.on_epoch(epoch(11), u64::MAX, &limits);
        for sequence in [4, 5] {
            assert_eq!(
                track.contents(sequence).map(super::Contents::hashes),
                Some(vec![hash(1), hash(2)]),
                "{sequence}"
            );
        }
        track.on_epoch(epoch(12), u64::MAX, &limits);
        assert!(track.contents(4).is_none() && track.contents(5).is_none());
    }

    #[test]
    fn of_more_positions_than_a_track_remembers_the_lowest_is_forgotten() {
        let (mut track, _) = live(100, &limits());
        let most = MAX_CONTENTS_PER_STREAM as u64;
        assert_eq!(most, 16);
        for sequence in 0..most {
            track.remember(sequence, hash(1), Some(hash(2)), epoch(9));
        }
        assert!(track.contents(0).is_some());
        track.remember(50, hash(1), Some(hash(2)), epoch(9));
        assert!(track.contents(0).is_none(), "the lowest went");
        assert!(track.contents(1).is_some());
        assert!(track.contents(50).is_some());
        // A position below all that are remembered goes at once.
        track.remember(0, hash(3), None, epoch(9));
        assert!(track.contents(0).is_none());
        assert_eq!(track.contents.len(), MAX_CONTENTS_PER_STREAM);
    }

    #[test]
    fn the_contents_of_a_position_are_forgotten_when_the_floor_passes_it() {
        let limits = TrackLimits {
            backfill_window: 10,
            ..limits()
        };
        let (mut track, _) = live(5, &limits);
        track.remember(5, hash(1), Some(hash(2)), epoch(9));
        track.advance(15, NOW, false, &limits);
        assert!(track.contents(5).is_some(), "the floor is at 5");
        track.advance(16, NOW, false, &limits);
        assert!(track.contents(5).is_none());
        // Below the floor nothing is remembered.
        track.remember(5, hash(1), Some(hash(2)), epoch(9));
        assert!(track.contents(5).is_none());
    }

    #[test]
    fn the_contents_of_a_position_are_forgotten_at_the_install_they_expire_at() {
        let limits = limits();
        let (mut track, _) = live(5, &limits);
        track.remember(4, hash(1), None, epoch(8));
        track.remember(5, hash(1), Some(hash(2)), epoch(9));
        track.on_epoch(epoch(7), u64::MAX, &limits);
        assert!(track.contents(4).is_some());
        track.on_epoch(epoch(8), u64::MAX, &limits);
        assert!(track.contents(4).is_none());
        assert!(track.contents(5).is_some());
        // An install that skipped the epoch itself.
        track.on_epoch(epoch(12), u64::MAX, &limits);
        assert!(track.contents(5).is_none());
    }

    // ---- the acceptance allowance ------------------------------------------

    // The largest accounted message, the largest payload and what a body
    // counts for beyond it, is what one tick gives back.
    #[test]
    fn the_allowance_has_its_capacity_and_regains_one_largest_message_per_tick() {
        assert_eq!(ACCEPT_BUCKET_CAPACITY, 1_048_576);
        assert_eq!(ACCEPT_BUCKET_REFILL, 65_792);
        assert_eq!(
            ACCEPT_BUCKET_REFILL,
            crate::cip::message::MAX_PAYLOAD_LEN as u64 + crate::recovery::STORED_OVERHEAD_BYTES
        );
    }

    #[test]
    fn a_new_stream_has_its_whole_allowance_and_spends_it_message_by_message() {
        let (mut track, _) = live(0, &limits());
        assert!(track.allows(NOW, ACCEPT_BUCKET_CAPACITY));
        assert!(!track.allows(NOW, ACCEPT_BUCKET_CAPACITY + 1));

        track.charge(NOW, 1_000_000);
        assert!(track.allows(NOW, 48_576));
        assert!(!track.allows(NOW, 48_577));
        track.charge(NOW, 48_576);
        assert!(track.allows(NOW, 0));
        assert!(!track.allows(NOW, 1), "empty");
    }

    #[test]
    fn the_allowance_is_regained_per_tick_up_to_its_capacity() {
        let (mut track, _) = live(0, &limits());
        track.charge(NOW, ACCEPT_BUCKET_CAPACITY);
        assert!(!track.allows(NOW, 1));

        assert!(track.allows(NOW + 1, ACCEPT_BUCKET_REFILL));
        assert!(!track.allows(NOW + 1, ACCEPT_BUCKET_REFILL + 1));
        assert!(track.allows(NOW + 3, 3 * ACCEPT_BUCKET_REFILL));
        assert!(!track.allows(NOW + 3, 3 * ACCEPT_BUCKET_REFILL + 1));

        // What is taken at a later tick is taken from what was regained.
        track.charge(NOW + 3, ACCEPT_BUCKET_REFILL);
        assert!(track.allows(NOW + 3, 2 * ACCEPT_BUCKET_REFILL));
        assert!(!track.allows(NOW + 3, 2 * ACCEPT_BUCKET_REFILL + 1));
        assert!(track.allows(NOW + 4, 3 * ACCEPT_BUCKET_REFILL));

        // Never more than the capacity, however long the stream was
        // quiet.
        assert!(track.allows(NOW + 1_000, ACCEPT_BUCKET_CAPACITY));
        assert!(!track.allows(NOW + 1_000, ACCEPT_BUCKET_CAPACITY + 1));
        assert!(track.allows(u64::MAX, ACCEPT_BUCKET_CAPACITY));
        assert!(!track.allows(u64::MAX, ACCEPT_BUCKET_CAPACITY + 1));
    }

    #[test]
    fn a_clock_that_went_back_gives_nothing_back() {
        let (mut track, _) = live(0, &limits());
        track.charge(NOW, ACCEPT_BUCKET_CAPACITY);
        assert!(!track.allows(NOW - 50, 1));
        track.charge(NOW - 50, 0);
        assert!(!track.allows(NOW, 1), "the later tick is the one kept");
    }

    // ---- the ends of the sequence space ------------------------------------

    #[test]
    fn a_first_message_at_the_last_sequence_number_leaves_a_window_below_it() {
        let limits = limits();
        let (mut track, events) = StreamTrack::begin(u64::MAX, NOW, true, &limits);
        assert_eq!(
            events,
            [
                finalised(0, u64::MAX - 1025, BeyondBackfillWindow),
                detected(u64::MAX - 1024, u64::MAX - 1),
            ]
        );
        assert_eq!(class(&track, u64::MAX), SlotClass::Accepted);
        assert_eq!(class(&track, 0), SlotClass::Abandoned);
        assert!(track.advance(u64::MAX, NOW, true, &limits).is_empty());

        // The last position of the range, and of the space.
        assert_eq!(
            track.fill(u64::MAX - 1, &limits),
            [updated(
                (u64::MAX - 1024, u64::MAX - 1),
                &[(u64::MAX - 1024, u64::MAX - 2)]
            )]
        );
        // The horizon cannot put the floor above the last sequence number.
        track.on_epoch(epoch(1), 0, &limits);
        assert_eq!(
            track.on_epoch(epoch(2), 0, &limits),
            [finalised(u64::MAX - 1024, u64::MAX - 2, HorizonPassed)]
        );
        assert_eq!(class(&track, u64::MAX), SlotClass::Accepted);
        assert_eq!(class(&track, u64::MAX - 1), SlotClass::Settled);
    }

    #[test]
    fn a_window_of_every_sequence_number_gives_nothing_up() {
        let limits = TrackLimits {
            backfill_window: u64::MAX,
            ..limits()
        };
        let (track, events) = StreamTrack::begin(u64::MAX, NOW, true, &limits);
        assert_eq!(events, [detected(0, u64::MAX - 1)]);
        assert_eq!(class(&track, 0), SlotClass::Missing { declared: true });
    }

    // ---- the tracks of a node ----------------------------------------------

    fn topic(n: u8) -> TopicId {
        TopicId::from_id([n; 32])
    }

    fn stream(topic_n: u8, publisher_n: u8) -> StreamKey {
        StreamKey {
            topic: topic(topic_n),
            publisher: PublisherId::new(PublicKey::new(vec![publisher_n; 32])),
        }
    }

    /// Track `stream` from a first message at `sequence`, declared at
    /// once.
    /// Whether `topic` has, or makes, room for one more stream.
    fn room(tracks: &mut Tracks, topic: &TopicId, max_streams: usize) -> bool {
        tracks.make_room(topic, max_streams).is_some()
    }

    fn track_from(tracks: &mut Tracks, stream: &StreamKey, sequence: u64) {
        let (track, _) = StreamTrack::begin(sequence, NOW, true, &limits());
        tracks.insert(stream, track);
    }

    #[test]
    fn a_track_is_held_by_its_stream() {
        let mut tracks = Tracks::default();
        assert!(tracks.get(&stream(1, 1)).is_none());
        track_from(&mut tracks, &stream(1, 1), 0);
        track_from(&mut tracks, &stream(1, 2), 4);
        track_from(&mut tracks, &stream(2, 1), 9);

        assert_eq!(
            class(tracks.get(&stream(1, 1)).expect("tracked"), 0),
            SlotClass::Accepted
        );
        assert_eq!(
            class(tracks.get(&stream(1, 2)).expect("tracked"), 5),
            SlotClass::Ahead
        );
        assert_eq!(
            class(tracks.get(&stream(2, 1)).expect("tracked"), 9),
            SlotClass::Accepted
        );
        assert!(tracks.get(&stream(2, 2)).is_none());
        assert_eq!(tracks.streams_of(&topic(1)), 2);
        assert_eq!(tracks.streams_of(&topic(2)), 1);
        assert_eq!(tracks.streams_of(&topic(3)), 0);
        assert_eq!(
            tracks.topics().cloned().collect::<Vec<_>>(),
            [topic(1), topic(2)]
        );
    }

    #[test]
    fn a_change_for_an_accepted_message_reaches_the_track_and_returns_its_result() {
        let mut tracks = Tracks::default();
        track_from(&mut tracks, &stream(1, 1), 0);
        let events = tracks.accept_on(&stream(1, 1), |track| {
            track.advance(3, NOW, true, &limits())
        });
        assert_eq!(events, Some(vec![detected(1, 2)]));
        assert_eq!(tracks.accept_on(&stream(1, 2), |_| ()), None);
        assert_eq!(tracks.accept_on(&stream(2, 1), |_| ()), None);
    }

    /// The streams the tracks name as changed since this was last asked.
    fn changed(tracks: &mut Tracks) -> Vec<StreamKey> {
        tracks.take_changed().into_iter().collect()
    }

    // The streams whose missing ranges changed are known without a walk
    // over every track: the record follows each way a track changes,
    // names a stream that had a missing range or has one, and is empty
    // once it was taken.
    #[test]
    fn the_streams_whose_missing_ranges_changed_are_named_once() {
        let limits = limits();
        let mut tracks = Tracks::default();
        assert!(changed(&mut tracks).is_empty());
        track_from(&mut tracks, &stream(2, 1), 9);
        track_from(&mut tracks, &stream(1, 2), 2);
        track_from(&mut tracks, &stream(1, 1), 0);
        assert_eq!(changed(&mut tracks), [stream(1, 2), stream(2, 1)]);
        assert!(changed(&mut tracks).is_empty(), "taken");

        // A message on a stream without a missing range that leaves it
        // without one.
        tracks.accept_on(&stream(1, 1), |track| track.advance(1, NOW, false, &limits));
        assert!(changed(&mut tracks).is_empty());
        // A message that reveals a range, which is suspected.
        tracks.accept_on(&stream(1, 1), |track| track.advance(3, NOW, false, &limits));
        assert_eq!(changed(&mut tracks), [stream(1, 1)]);
        // The tick that declares it, and a tick that declares nothing.
        assert_eq!(tracks.declare_due(NOW + 100).len(), 1);
        assert_eq!(changed(&mut tracks), [stream(1, 1)]);
        assert!(tracks.declare_due(NOW + 101).is_empty());
        assert!(changed(&mut tracks).is_empty());
        // A message that fills a part of a range, and one that fills the
        // rest of it.
        tracks.accept_on(&stream(1, 2), |track| track.fill(0, &limits));
        assert_eq!(changed(&mut tracks), [stream(1, 2)]);
        tracks.accept_on(&stream(1, 2), |track| track.fill(1, &limits));
        assert_eq!(changed(&mut tracks), [stream(1, 2)]);
        // From here on that stream has no missing range.
        tracks.accept_on(&stream(1, 2), |track| track.advance(3, NOW, false, &limits));
        assert!(changed(&mut tracks).is_empty());
        // A note on a track changes nothing of its ranges.
        tracks.note_on(&stream(1, 1), |track| {
            track.set_outcome(range(2, 2), Some(UnrecoverableReason::NoPeers));
        });
        tracks.note_on(&stream(3, 3), |_| panic!("not tracked"));
        assert!(changed(&mut tracks).is_empty());
        assert_eq!(
            tracks.get(&stream(1, 1)).expect("tracked").report()[0].unrecoverable,
            Some(UnrecoverableReason::NoPeers)
        );
        // A change that is not an acceptance names every stream that had
        // a missing range, whatever became of it.
        tracks.for_each(|key, track| {
            if *key == stream(1, 1) {
                track.end(&limits);
            }
        });
        assert_eq!(changed(&mut tracks), [stream(1, 1), stream(2, 1)]);
        tracks.for_each(|_, _| ());
        assert_eq!(changed(&mut tracks), [stream(2, 1)]);
        // A topic that ends.
        tracks.end_topic(&topic(2), epoch(1), &limits, |_| true);
        assert_eq!(changed(&mut tracks), [stream(2, 1)]);
        assert!(tracks.get(&stream(2, 1)).is_some(), "the track stays");
        tracks.end_topic(&topic(2), epoch(2), &limits, |_| true);
        assert!(changed(&mut tracks).is_empty(), "nothing was missing");
    }

    #[test]
    fn a_topic_below_its_limit_has_room() {
        let mut tracks = Tracks::default();
        assert!(room(&mut tracks, &topic(1), 1), "a topic with no stream");
        assert!(!room(&mut tracks, &topic(1), 0));
        track_from(&mut tracks, &stream(1, 1), 0);
        assert!(room(&mut tracks, &topic(1), 2));
        assert!(room(&mut tracks, &topic(2), 1), "another topic");
        assert_eq!(tracks.streams_of(&topic(1)), 1);
    }

    // Within an epoch a track is never removed: a message accepted and
    // sent on in the epoch is still known when a copy comes back.
    #[test]
    fn a_topic_at_its_limit_has_no_room_until_an_install_says_what_may_go() {
        let mut tracks = Tracks::default();
        track_from(&mut tracks, &stream(1, 1), 0);
        track_from(&mut tracks, &stream(1, 2), 0);
        assert!(!room(&mut tracks, &topic(1), 2));
        assert_eq!(tracks.streams_of(&topic(1)), 2);

        tracks.mark_displaceable(|_| false);
        assert!(room(&mut tracks, &topic(1), 2));
        assert_eq!(tracks.streams_of(&topic(1)), 1);
    }

    #[test]
    fn the_track_that_goes_has_the_lowest_head_and_among_equals_the_lowest_key() {
        let mut tracks = Tracks::default();
        for (publisher, head) in [(1, 7), (2, 3), (3, 3), (4, 9)] {
            let (mut track, _) = live(0, &limits());
            for sequence in 1..=head {
                track.advance(sequence, NOW, false, &limits());
            }
            tracks.insert(&stream(1, publisher), track);
        }
        tracks.mark_displaceable(|_| false);

        assert!(room(&mut tracks, &topic(1), 4));
        assert!(tracks.get(&stream(1, 2)).is_none());
        assert_eq!(tracks.streams_of(&topic(1)), 3);
        // Room for one is room: nothing more goes.
        assert!(room(&mut tracks, &topic(1), 4));
        assert_eq!(tracks.streams_of(&topic(1)), 3);

        track_from(&mut tracks, &stream(1, 5), 0);
        assert!(room(&mut tracks, &topic(1), 4));
        assert!(tracks.get(&stream(1, 3)).is_none());
        assert!(tracks.get(&stream(1, 1)).is_some());
    }

    #[test]
    fn a_track_with_a_missing_range_or_a_held_body_does_not_go() {
        let mut tracks = Tracks::default();
        track_from(&mut tracks, &stream(1, 1), 3);
        track_from(&mut tracks, &stream(1, 2), 0);
        track_from(&mut tracks, &stream(1, 3), 0);
        tracks.mark_displaceable(|held| *held == stream(1, 2));

        assert!(room(&mut tracks, &topic(1), 3));
        assert!(
            tracks.get(&stream(1, 3)).is_none(),
            "nothing missing, no body"
        );
        track_from(&mut tracks, &stream(1, 4), 0);
        assert!(!room(&mut tracks, &topic(1), 3));
        assert!(tracks.get(&stream(1, 1)).is_some(), "a missing range");
        assert!(tracks.get(&stream(1, 2)).is_some(), "a held body");
    }

    #[test]
    fn a_track_a_message_was_accepted_on_since_the_install_does_not_go() {
        let mut tracks = Tracks::default();
        track_from(&mut tracks, &stream(1, 1), 0);
        track_from(&mut tracks, &stream(1, 2), 0);
        tracks.mark_displaceable(|_| false);
        // Whatever the change: the second content of a position moves no
        // head.
        tracks.accept_on(&stream(1, 1), |_| ());
        tracks.accept_on(&stream(1, 2), |track| {
            track.advance(1, NOW, true, &limits())
        });
        assert!(!room(&mut tracks, &topic(1), 2));
        assert_eq!(tracks.streams_of(&topic(1)), 2);

        // The next install frees them again.
        tracks.mark_displaceable(|_| false);
        assert!(room(&mut tracks, &topic(1), 2));
        assert!(tracks.get(&stream(1, 1)).is_none());
    }

    #[test]
    fn a_lower_limit_makes_room_by_as_many_tracks_as_it_takes() {
        let mut tracks = Tracks::default();
        for publisher in 1..=4 {
            track_from(&mut tracks, &stream(1, publisher), 0);
        }
        tracks.mark_displaceable(|_| false);
        assert!(room(&mut tracks, &topic(1), 2));
        assert_eq!(tracks.streams_of(&topic(1)), 1);
    }

    // The streams that went are named, each with its head: the lowest
    // head first.
    #[test]
    fn making_room_names_the_streams_that_went() {
        let mut tracks = Tracks::default();
        track_from(&mut tracks, &stream(1, 1), 0);
        tracks.mark_displaceable(|_| false);
        assert_eq!(
            tracks.make_room(&topic(1), 2),
            Some(vec![]),
            "room as it is"
        );
        track_from(&mut tracks, &stream(1, 2), 0);
        tracks.accept_on(&stream(1, 2), |track| {
            track.advance(1, NOW, true, &limits())
        });
        tracks.mark_displaceable(|_| false);

        assert_eq!(
            tracks.make_room(&topic(1), 1),
            Some(vec![
                (stream(1, 1).publisher, 0),
                (stream(1, 2).publisher, 1)
            ])
        );
        assert_eq!(tracks.streams_of(&topic(1)), 0);
    }

    // Where fewer tracks may go than it takes, none goes: a refusal
    // changes nothing.
    #[test]
    fn a_topic_that_cannot_make_room_keeps_every_track() {
        let mut tracks = Tracks::default();
        for publisher in 1..=3 {
            track_from(&mut tracks, &stream(1, publisher), 0);
        }
        tracks.mark_displaceable(|kept| *kept != stream(1, 2));

        assert_eq!(tracks.make_room(&topic(1), 2), None, "two would have to go");
        assert_eq!(tracks.streams_of(&topic(1)), 3);
        assert_eq!(tracks.make_room(&topic(1), 0), None);
        assert_eq!(tracks.streams_of(&topic(1)), 3);
        // The one that may go still may.
        assert_eq!(
            tracks.make_room(&topic(1), 3),
            Some(vec![(stream(1, 2).publisher, 0)])
        );
    }

    #[test]
    fn what_may_go_is_said_per_topic() {
        let mut tracks = Tracks::default();
        track_from(&mut tracks, &stream(1, 1), 0);
        track_from(&mut tracks, &stream(2, 1), 0);
        tracks.mark_displaceable(|held| held.topic == topic(1));
        assert!(!room(&mut tracks, &topic(1), 1));
        assert!(room(&mut tracks, &topic(2), 1));
        assert!(tracks.get(&stream(1, 1)).is_some());
        assert!(tracks.get(&stream(2, 1)).is_none());
    }

    #[test]
    fn the_suspected_ranges_of_every_stream_are_declared_when_due() {
        let limits = limits();
        let mut tracks = Tracks::default();
        let (early, _) = StreamTrack::begin(2, NOW, false, &limits);
        let (late, _) = StreamTrack::begin(1, NOW + 5, false, &limits);
        tracks.insert(&stream(1, 2), early);
        tracks.insert(&stream(2, 1), late);
        track_from(&mut tracks, &stream(1, 1), 0);
        // A range revealed by an accepted message.
        tracks.accept_on(&stream(1, 1), |track| track.advance(4, NOW, false, &limits));

        assert!(tracks.declare_due(NOW + 1).is_empty());
        assert_eq!(
            tracks.declare_due(NOW + 2),
            [
                (stream(1, 1), detected(1, 3)),
                (stream(1, 2), detected(0, 1)),
            ]
        );
        assert!(tracks.declare_due(NOW + 3).is_empty());
        assert_eq!(
            tracks.declare_due(NOW + 7),
            [(stream(2, 1), detected(0, 0))]
        );
        assert!(tracks.declare_due(u64::MAX).is_empty());
    }

    // A gap that closed, or was given up, within its grace period is not
    // declared, however it went.
    #[test]
    fn a_suspected_range_that_went_is_not_declared() {
        let limits = limits();
        let mut tracks = Tracks::default();
        for publisher in [1, 2, 3] {
            let (track, _) = StreamTrack::begin(1, NOW, false, &limits);
            tracks.insert(&stream(1, publisher), track);
        }
        tracks.accept_on(&stream(1, 1), |track| track.fill(0, &limits));
        tracks.for_each(|key, track| {
            if *key == stream(1, 2) {
                track.on_epoch(epoch(1), 0, &limits);
                track.on_epoch(epoch(2), 0, &limits);
            }
        });
        assert_eq!(
            tracks.declare_due(NOW + 2),
            [(stream(1, 3), detected(0, 0))]
        );
    }

    #[test]
    fn every_track_is_visited_in_the_order_of_the_streams() {
        let mut tracks = Tracks::default();
        for key in [stream(2, 1), stream(1, 2), stream(1, 1)] {
            track_from(&mut tracks, &key, 3);
        }
        let mut seen = Vec::new();
        tracks.for_each(|key, track| {
            seen.push(key.clone());
            track.park(PublisherNotAcceptable);
        });
        assert_eq!(seen, [stream(1, 1), stream(1, 2), stream(2, 1)]);
        for key in &seen {
            let report = tracks.get(key).expect("tracked").report();
            assert_eq!(report[0].unrecoverable, Some(PublisherNotAcceptable));
        }
    }

    // ---- a topic that ended ------------------------------------------------

    // A stream that ends gives up every missing position, declared or
    // not, and names the declared ranges. What was accepted stays
    // accepted, and a message for a position given up is still taken.
    #[test]
    fn a_stream_that_ends_gives_up_what_is_missing_and_keeps_what_it_accepted() {
        let limits = limits();
        let (mut track, _) = StreamTrack::begin(3, NOW, true, &limits);
        track.advance(6, NOW, false, &limits);
        track.remember(6, hash(1), None, epoch(9));
        assert_eq!(gaps(&track), [(0, 2, true), (4, 5, false)]);

        assert_eq!(track.end(&limits), [range(0, 2)]);

        assert_eq!(gaps(&track), []);
        for sequence in [0, 1, 2, 4, 5] {
            assert_eq!(class(&track, sequence), SlotClass::Abandoned);
        }
        for sequence in [3, 6] {
            assert_eq!(class(&track, sequence), SlotClass::Settled);
        }
        assert_eq!(class(&track, 7), SlotClass::Ahead);
        assert!(track.contents(6).is_none(), "the floor passed it");
        // A second time there is nothing to give up.
        let ended = track.clone();
        assert!(track.end(&limits).is_empty());
        assert_eq!(track, ended);

        // The topic is back: the stream goes on above its head.
        assert_eq!(track.advance(9, NOW, true, &limits), [detected(7, 8)]);
        assert!(track.take_abandoned(1, &limits));
        assert_eq!(class(&track, 1), SlotClass::Settled);
    }

    // The streams of a topic that ended: each ends, and those that are
    // not kept go. The ones named had a declared range or went.
    #[test]
    fn a_topic_that_ended_ends_its_streams_and_keeps_the_tracks_it_is_told_to() {
        let mut tracks = Tracks::default();
        track_from(&mut tracks, &stream(1, 3), 0);
        track_from(&mut tracks, &stream(1, 2), 3);
        track_from(&mut tracks, &stream(1, 1), 0);
        track_from(&mut tracks, &stream(2, 1), 2);
        tracks.accept_on(&stream(1, 3), |track| {
            track.advance(2, NOW, false, &limits())
        });
        tracks.mark_displaceable(|_| false);

        let ended = tracks.end_topic(&topic(1), epoch(8), &limits(), |held| *held != stream(1, 1));

        assert_eq!(
            ended,
            [
                EndedStream {
                    publisher: stream(1, 1).publisher,
                    declared: vec![],
                    untracked_at: Some(0),
                },
                EndedStream {
                    publisher: stream(1, 2).publisher,
                    declared: vec![range(0, 2)],
                    untracked_at: None,
                },
            ]
        );
        assert!(tracks.get(&stream(1, 1)).is_none());
        for kept in [stream(1, 2), stream(1, 3)] {
            let track = tracks.get(&kept).expect("kept");
            assert!(track.report().is_empty());
            assert_eq!(class(track, 1), SlotClass::Abandoned);
        }
        assert_eq!(
            tracks
                .get(&stream(2, 1))
                .expect("another topic")
                .report()
                .len(),
            1
        );
        // Nothing of the topic is declared later, and none of its tracks
        // makes room until an install says so.
        assert!(tracks
            .declare_due(u64::MAX)
            .iter()
            .all(|(key, _)| key.topic == topic(2)));
        assert!(!room(&mut tracks, &topic(1), 2));
    }

    // A stream the store holds nothing of stays tracked until the last
    // message accepted on it would have expired. A topic whose last track
    // went is not known any more.
    #[test]
    fn a_stream_of_an_ended_topic_stays_while_what_it_accepted_would_be_held() {
        let mut tracks = Tracks::default();
        track_from(&mut tracks, &stream(1, 1), 0);
        tracks.accept_on(&stream(1, 1), |track| {
            track.accepted_until(epoch(11));
            // An earlier expiry does not shorten it.
            track.accepted_until(epoch(9));
        });
        let end = |tracks: &mut Tracks, current: u64| {
            tracks.end_topic(&topic(1), epoch(current), &limits(), |_| false)
        };

        assert!(end(&mut tracks, 8).is_empty());
        assert!(end(&mut tracks, 10).is_empty());
        assert!(tracks.get(&stream(1, 1)).is_some());

        assert_eq!(
            end(&mut tracks, 11),
            [EndedStream {
                publisher: stream(1, 1).publisher,
                declared: vec![],
                untracked_at: Some(0),
            }]
        );
        assert_eq!(tracks.topics().count(), 0);
        assert!(end(&mut tracks, 12).is_empty());
        // The topic starts anew.
        assert!(room(&mut tracks, &topic(1), 1));
    }

    // ---- the invariants, under any sequence of operations --------------------

    /// One step of a script for a track.
    #[derive(Clone, Debug)]
    enum Op {
        /// A message arrives at this sequence number; `immediate` as a
        /// recovery answer would bring it. If it is taken, the track is
        /// told to remember its content, as the acceptance point does for
        /// a body the store does not keep, until the install of the epoch
        /// `keep` after the current one, and with a second content if
        /// `pair` says so.
        Message {
            sequence: u64,
            immediate: bool,
            keep: u64,
            pair: bool,
        },
        /// The clock moves on by this many ticks.
        Tick(u64),
        /// The epoch after the current one by this many is installed.
        Install(u64),
        /// The publisher loses, or regains, its standing.
        Park(bool),
    }

    /// Sequence numbers within a small space, so that a script fills
    /// gaps, jumps past the window and comes back below the floor. A
    /// script takes them modulo its span: a narrow span keeps them
    /// within the window, where the positions a track remembers the
    /// contents of come to more than it holds.
    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            8 => (0_u64..160, any::<bool>(), 0_u64..12, any::<bool>()).prop_map(
                |(sequence, immediate, keep, pair)| Op::Message {
                    sequence,
                    immediate,
                    keep,
                    pair,
                }
            ),
            2 => (0_u64..4).prop_map(Op::Tick),
            1 => (1_u64..3).prop_map(Op::Install),
            1 => any::<bool>().prop_map(Op::Park),
        ]
    }

    /// What the application knows of a stream from the events alone.
    #[derive(Default)]
    struct Told {
        missing: BTreeSet<u64>,
    }

    impl Told {
        fn fold(&mut self, events: &[TrackEvent]) {
            for event in events {
                match event {
                    TrackEvent::Detected(range) => {
                        for sequence in range.first()..=range.last() {
                            assert!(self.missing.insert(sequence), "declared twice");
                        }
                    }
                    TrackEvent::Updated { before, after } => {
                        for sequence in before.first()..=before.last() {
                            assert!(self.missing.remove(&sequence), "an unknown range");
                        }
                        for range in after {
                            assert!(before.first() <= range.first());
                            assert!(range.last() <= before.last());
                            self.missing.extend(range.first()..=range.last());
                        }
                    }
                    TrackEvent::Finalised { range, .. } => {
                        for sequence in range.first()..=range.last() {
                            self.missing.remove(&sequence);
                        }
                    }
                    TrackEvent::Parked { range, .. } => {
                        for sequence in range.first()..=range.last() {
                            assert!(self.missing.contains(&sequence), "parked, not declared");
                        }
                    }
                }
            }
        }
    }

    /// The invariants of a track.
    fn assert_invariants(track: &StreamTrack, limits: &TrackLimits) {
        // The floor is at most one above the head, and never more than
        // the window below it.
        assert!(track.floor <= track.head.saturating_add(1));
        assert!(track.head.saturating_sub(track.floor) <= limits.backfill_window);
        // Missing ranges: between the floor and the head, ascending, and
        // any two separated by an accepted position.
        assert!(track.missing.len() <= limits.max_gaps);
        let mut after_previous = track.floor;
        for (index, (first, range)) in track.missing.iter().enumerate() {
            assert!(*first <= range.last);
            assert!(range.last < track.head);
            if index == 0 {
                assert!(*first >= after_previous);
            } else {
                assert!(*first > after_previous, "adjacent ranges");
            }
            after_previous = range.last + 1;
        }
        // Given-up ranges: below the floor, ascending, apart.
        assert!(track.abandoned.len() <= limits.max_gaps);
        let mut after_previous = 0;
        for (index, (first, last)) in track.abandoned.iter().enumerate() {
            assert!(first <= last);
            assert!(*last < track.floor);
            if index > 0 {
                assert!(*first > after_previous, "adjacent given-up ranges");
            }
            after_previous = last + 1;
        }
        // Contents: at or above the floor, within the bound.
        assert!(track.contents.len() <= MAX_CONTENTS_PER_STREAM);
        assert!(track
            .contents
            .keys()
            .all(|sequence| *sequence >= track.floor));
        // The epoch heads ascend and never exceed the head.
        assert!(track.epoch_heads.len() <= MAX_EPOCH_HEADS);
        for pair in track.epoch_heads.iter().collect::<Vec<_>>().windows(2) {
            assert!(pair[0].0 < pair[1].0);
            assert!(pair[0].1 <= pair[1].1);
        }
        assert!(track
            .epoch_heads
            .iter()
            .all(|(_, head)| *head <= track.head));
    }

    proptest! {
        // The track is driven as the acceptance point drives it, beside a
        // set of every sequence number accepted. After every step:
        //
        // - the invariants hold;
        // - a sequence number that was accepted is never taken again;
        // - from the floor to the head a position is missing or accepted,
        //   and which it is agrees with the set;
        // - a given-up position was never accepted;
        // - the missing ranges the application was told of, folded from
        //   the events alone, are the declared ranges of the track;
        // - a fill gives no position up, and one that does not fit
        //   changes nothing;
        // - what the track remembers of the contents of a position is of
        //   a position at or above the floor, not yet expired.
        #[test]
        fn a_track_holds_its_invariants_and_takes_no_position_twice(
            window in prop_oneof![3 => 1_u64..40, 1 => Just(64_u64)],
            max_gaps in prop_oneof![3 => 1_usize..5, 1 => Just(64_usize)],
            grace in 0_u64..3,
            horizon in prop_oneof![3 => 0_u64..4, 1 => Just(64_u64)],
            span in prop_oneof![Just(160_u64), Just(32_u64)],
            ops in proptest::collection::vec(op(), 1..120),
        ) {
            let limits = TrackLimits { backfill_window: window, max_gaps, gap_grace_ticks: grace };
            let mut track: Option<StreamTrack> = None;
            let mut accepted = BTreeSet::new();
            let mut told = Told::default();
            let mut now = NOW;
            let mut installed = 0_u64;

            for op in ops {
                match op {
                    Op::Message { sequence, immediate, keep, pair } => {
                        let sequence = sequence % span;
                        let class = StreamTrack::classify(track.as_ref(), sequence);
                        let taken = match (class, track.as_mut()) {
                            (SlotClass::New, None) => {
                                let (begun, events) =
                                    StreamTrack::begin(sequence, now, immediate, &limits);
                                told.fold(&events);
                                track = Some(begun);
                                true
                            }
                            (SlotClass::Ahead, Some(track)) => {
                                told.fold(&track.advance(sequence, now, immediate, &limits));
                                true
                            }
                            (SlotClass::Missing { declared }, Some(track)) => {
                                prop_assert_eq!(declared, told.missing.contains(&sequence));
                                let before = track.clone();
                                let fits = track.fill_fits(sequence, &limits);
                                let events = track.fill(sequence, &limits);
                                prop_assert!(
                                    events
                                        .iter()
                                        .all(|event| matches!(event, TrackEvent::Updated { .. })),
                                    "a fill gave {:?}", events
                                );
                                prop_assert_eq!(
                                    (track.floor, &track.abandoned),
                                    (before.floor, &before.abandoned)
                                );
                                if !fits {
                                    prop_assert_eq!(&*track, &before);
                                    prop_assert_eq!(before.missing.len(), limits.max_gaps);
                                }
                                told.fold(&events);
                                fits
                            }
                            (SlotClass::Abandoned, Some(track)) => {
                                prop_assert!(track.take_abandoned(sequence, &limits));
                                true
                            }
                            (SlotClass::Accepted | SlotClass::Settled, Some(_)) => false,
                            (class, _) => {
                                return Err(TestCaseError::fail(format!("{class:?} for {sequence}")));
                            }
                        };
                        if taken {
                            prop_assert!(accepted.insert(sequence), "{} taken twice", sequence);
                            prop_assert!(!told.missing.contains(&sequence));
                            if let Some(track) = track.as_mut() {
                                let expires_at = epoch(installed + keep);
                                track.remember(sequence, hash(1), pair.then(|| hash(2)), expires_at);
                            }
                        }
                    }
                    Op::Tick(ticks) => {
                        now += ticks;
                        if let Some(track) = track.as_mut() {
                            told.fold(&track.declare_due(now));
                        }
                    }
                    Op::Install(epochs) => {
                        installed += epochs;
                        if let Some(track) = track.as_mut() {
                            told.fold(&track.on_epoch(epoch(installed), horizon, &limits));
                        }
                    }
                    Op::Park(park) => {
                        if let Some(track) = track.as_mut() {
                            if park {
                                told.fold(&track.park(PublisherNotAcceptable));
                            } else {
                                track.unpark(PublisherNotAcceptable);
                            }
                        }
                    }
                }

                let Some(track) = track.as_ref() else { continue };
                assert_invariants(track, &limits);
                for (sequence, contents) in &track.contents {
                    prop_assert!(accepted.contains(sequence));
                    // An install lets go of what expires at it; between
                    // installs an entry may be made that the next lets go.
                    prop_assert!(contents.expires_at.get() >= installed);
                }
                for sequence in &accepted {
                    let class = StreamTrack::classify(Some(track), *sequence);
                    prop_assert!(
                        matches!(class, SlotClass::Accepted | SlotClass::Settled),
                        "{} was accepted and is {:?}", sequence, class
                    );
                }
                for sequence in track.floor..=track.head {
                    let class = StreamTrack::classify(Some(track), sequence);
                    match class {
                        SlotClass::Missing { .. } => prop_assert!(!accepted.contains(&sequence)),
                        SlotClass::Accepted => prop_assert!(accepted.contains(&sequence)),
                        other => prop_assert!(false, "{} is {:?}", sequence, other),
                    }
                }
                for (first, last) in &track.abandoned {
                    for sequence in *first..=*last {
                        prop_assert!(!accepted.contains(&sequence));
                    }
                }
                let declared: BTreeSet<u64> = track
                    .missing
                    .iter()
                    .filter(|(_, range)| range.declared == Declared::Declared)
                    .flat_map(|(first, range)| *first..=range.last)
                    .collect();
                prop_assert_eq!(&told.missing, &declared);
                prop_assert_eq!(
                    track.has_suspected(),
                    track.missing.values().any(|range| range.declared != Declared::Declared)
                );
            }
        }

        // Sequence numbers anywhere in the space, the ends among them: no
        // operation overflows, and the invariants hold.
        #[test]
        fn a_track_holds_its_invariants_at_any_sequence_numbers(
            window in prop_oneof![1_u64..2000, Just(u64::MAX)],
            max_gaps in 1_usize..4,
            sequences in proptest::collection::vec(
                prop_oneof![
                    any::<u64>(),
                    0_u64..5,
                    (0_u64..3000).prop_map(|below| u64::MAX - below),
                ],
                1..40,
            ),
            horizon in 0_u64..3,
        ) {
            let limits = TrackLimits { backfill_window: window, max_gaps, gap_grace_ticks: 0 };
            let mut track: Option<StreamTrack> = None;
            let mut accepted = BTreeSet::new();
            for (step, sequence) in sequences.into_iter().enumerate() {
                let class = StreamTrack::classify(track.as_ref(), sequence);
                let taken = match (class, track.as_mut()) {
                    (SlotClass::New, None) => {
                        track = Some(StreamTrack::begin(sequence, NOW, false, &limits).0);
                        true
                    }
                    (SlotClass::Ahead, Some(track)) => {
                        track.advance(sequence, NOW, false, &limits);
                        true
                    }
                    (SlotClass::Missing { .. }, Some(track)) => {
                        let fits = track.fill_fits(sequence, &limits);
                        track.fill(sequence, &limits);
                        fits
                    }
                    (SlotClass::Abandoned, Some(track)) => track.take_abandoned(sequence, &limits),
                    _ => false,
                };
                if taken {
                    prop_assert!(accepted.insert(sequence));
                    if let Some(track) = track.as_mut() {
                        track.remember(sequence, hash(1), Some(hash(2)), epoch(step as u64 + 2));
                    }
                }
                let Some(track) = track.as_mut() else { continue };
                if step % 5 == 4 {
                    track.on_epoch(epoch(step as u64), horizon, &limits);
                }
                assert_invariants(track, &limits);
                for sequence in &accepted {
                    let class = StreamTrack::classify(Some(track), *sequence);
                    prop_assert!(matches!(class, SlotClass::Accepted | SlotClass::Settled));
                }
            }
        }
    }
}
