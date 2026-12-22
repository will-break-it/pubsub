//! Recovery: the message cache and what is built on it.
//!
//! The CIP has a node cache the messages it accepts for a retention window
//! counted in epochs, and makes that one cache serve duplicate suppression,
//! the two-content ceiling on conflicting publications, and the recovery of
//! messages a node missed. This module holds the parts of that which need no
//! access to the node's state:
//!
//! - [`types`]: what names a stream ([`StreamKey`]), a range of sequence
//!   numbers ([`SeqRange`]), and what the application is told
//!   ([`AppNotification`], through a [`NotificationSink`]).
//! - [`config`]: [`RecoveryConfig`], every setting with its default and the
//!   bounds [`RecoveryConfig::validate`] enforces.
//! - `store`: the message store. Bodies by hash; per stream and sequence
//!   number at most two contents; expiry by epoch; byte bounds per stream and
//!   per topic.
//! - `tracker`: what a node knows of each stream beyond the bodies it
//!   holds. Which positions it accepted, which are missing, which it gave
//!   up; the contents accepted at a few positions whose bodies are gone;
//!   the stream's acceptance allowance.
//! - `budget`: what a node accepts of one topic, over all its
//!   publishers.
//! - `chain`: the parent-hash checks between a message and its
//!   neighbours in the store.
//! - `serve`: what a node answers a request with from its store, and the
//!   allowance a peer draws on when it asks.
//! - [`wire`]: the recovery exchange, the two requests a node sends a
//!   linked peer for messages it missed and the answer to each
//!   ([`RecoveryMessage`]), and their bodies as a session carries them.
//! - `requester`: the node as the one that asks. The catch-up rounds,
//!   in which it asks its peers on a topic for the newest message they
//!   hold of each publisher, and the requests for the ranges it misses;
//!   whom it asks, for which page or which positions, and how many at
//!   once; what it refuses a response for.
//! - `Recovery`: what a node in the CIP profile holds of all this, its
//!   settings, its store, its tracks, what it may still serve, where each
//!   stream it publishes on stands and the last tick it was told. The
//!   acceptance point that reads and writes it, and the handler that
//!   answers a peer's request, are part of the node's state transitions.
//!
//! The constants below are part of the recovery exchange: both ends respect
//! them, so they are not configuration.

mod budget;
mod chain;
pub mod config;
pub mod persist;
mod requester;
mod serve;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "four readers of the store have no caller yet: first_epoch, min_first_epoch, topic_bytes and stream_bytes are read by persistence"
    )
)]
mod store;
mod tracker;
pub mod types;
pub mod wire;

use std::collections::{BTreeMap, BTreeSet};

use crate::cip::message::{MAX_ENCODED_LEN_V2, MAX_PAYLOAD_LEN};
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::MessageHash;
use crate::epoch::EpochIndex;
use crate::profile::DeploymentId;
use crate::topic::TopicId;

pub(crate) use budget::{Claim, Draw, Held, Leave, Publishers, TopicBudget, TopicRates};
pub(crate) use chain::check_edges;
pub use config::{DeliveryRecord, PersistenceMode, RecoveryConfig, RecoveryConfigError};
pub(crate) use persist::{create_private_dir, sync_directory};
pub use persist::{
    FilePersistence, MemoryPersistence, NoPersistence, PersistError, PersistOp,
    RecoveryPersistence, RestoredRecovery, StreamSnapshot, TrackerSnapshot,
};
pub(crate) use requester::{
    bound_below, check_heads, check_run, Allowances, AskLimits, Completed, Gate, Lapse, Neighbours,
    OwnKeys, PageEnd, RangeAsk, RangeOutcome, Requester, Sought,
};
pub(crate) use serve::{
    catch_up_response_bytes, range_response_bytes, serve_heads, serve_range, Charge, PeerClass,
    ServeBudget, ServeLimits,
};
pub(crate) use store::{accounted_size, MessageStore, SlotVerdict};
pub(crate) use tracker::{
    Contents, EndedStream, SlotClass, StreamTrack, TrackEvent, TrackLimits, Tracks,
};
pub use types::{
    AppNotification, ChainCheck, Delivery, DeliverySource, EquivocationEvidence, GapEntry,
    NotificationSink, RecoveryStatus, SeqRange, StreamKey, Tick, UnrecoverableReason,
};
pub use wire::{
    CatchUpRequest, CatchUpResponse, RangeRequest, RangeResponse, RecoveryMessage, ResponseStatus,
};

/// The most sequence numbers one range request may cover.
pub const MAX_RANGE_LEN: u64 = 64;

/// The most messages in the run of a range response, and in its list of
/// conflicting messages.
pub const MAX_RUN_MESSAGES: usize = 64;

/// The most publishers one catch-up response covers. Each may have two
/// conflicting heads, so a response holds at most twice as many messages.
pub const MAX_HEAD_PUBLISHERS: usize = 64;

/// The most messages in one catch-up response: two for each publisher it
/// covers.
pub const MAX_HEAD_MESSAGES: usize = 2 * MAX_HEAD_PUBLISHERS;

/// The most bytes of messages in one response: the sum of the sizes of the
/// messages it carries.
pub const MAX_RESPONSE_BYTES: usize = 262_144;

// A responder must supply both of two conflicting heads, so two messages of
// the largest encoded size, of either version, have to fit one response.
// Checked when the crate is compiled.
const _: () = assert!(2 * MAX_ENCODED_LEN_V2 <= MAX_RESPONSE_BYTES);

/// What a request costs the peer that sends it, in bytes of its serving
/// allowance, before any message is served.
pub const REQUEST_COST_BYTES: u64 = 512;

/// What a stored message counts for beyond its payload, in bytes: the store
/// accounts a message as its payload length plus this.
pub const STORED_OVERHEAD_BYTES: u64 = 256;

/// The signature length that [`STORED_OVERHEAD_BYTES`] covers: an Ed25519
/// signature's. A message with a longer signature counts the difference as
/// well.
pub const COVERED_SIGNATURE_BYTES: u64 = 64;

/// What the largest message of a publisher of `scheme` counts for in the
/// store and in a stream's acceptance allowance: the largest payload with
/// the scheme's signature.
#[must_use]
pub const fn largest_accounted(scheme: SignatureScheme) -> u64 {
    MAX_PAYLOAD_LEN as u64 + STORED_OVERHEAD_BYTES + scheme.signature_len() as u64
        - COVERED_SIGNATURE_BYTES
}

/// What the largest message of any scheme counts for: the largest payload
/// with the longest signature.
pub const LARGEST_ACCOUNTED_BYTES: u64 = MAX_PAYLOAD_LEN as u64
    + STORED_OVERHEAD_BYTES
    + (SignatureScheme::LONGEST_SIGNATURE_LEN as u64 - COVERED_SIGNATURE_BYTES);

/// What the messages of one answer count for at the most: a full response,
/// and the overhead of each message, of which a run and its conflicts have
/// [`MAX_RUN_MESSAGES`] each. The node may ask for that much on a topic at
/// once.
pub(crate) const LARGEST_ANSWER_BYTES: u64 =
    MAX_RESPONSE_BYTES as u64 + 2 * MAX_RUN_MESSAGES as u64 * STORED_OVERHEAD_BYTES;

/// The most bytes of messages one publisher can have accepted on one topic
/// in a burst: the capacity of the stream's acceptance allowance. A message
/// counts as it does in the store (see [`LARGEST_ACCOUNTED_BYTES`]). A
/// constant of the implementation, not a setting.
pub const ACCEPT_BUCKET_CAPACITY: u64 = 1_048_576;

/// The bytes a stream's acceptance allowance regains per tick: one message
/// of the largest payload with an Ed25519 signature. A stream of SLH-DSA
/// messages of the largest payload regains slightly less than one per
/// tick.
pub const ACCEPT_BUCKET_REFILL: u64 = 65_792;

/// The part of a stream's acceptance allowance that is kept from what the
/// node knows to be the stream's past: half of it. A message for a gap the
/// application was told of, for a position the node gave up, or with a
/// second content for an accepted position is accepted only if the
/// allowance covers it and this much more. A message above the stream's
/// head, and one for a gap still in its grace period, may use all of it.
/// A constant of the implementation, not a setting.
pub const ACCEPT_HEAD_RESERVE: u64 = ACCEPT_BUCKET_CAPACITY / 2;

/// The bytes a second of every restricted topic that a session writes
/// before all other published messages (ADR 0074). An alert is small and
/// fits.
pub const PRIORITY_RATE_BYTES: u64 = 16_384;

/// The bytes of a restricted topic that may be written so at once.
pub const PRIORITY_BURST_BYTES: u64 = 131_072;

/// Why the node cannot number its next publication on a stream.
#[derive(Clone, Copy, Debug, thiserror::Error, Eq, PartialEq)]
pub enum PublishBlocked {
    /// The node does not know the last message of the stream yet. It has
    /// not published on the stream in this process, and no catch-up round
    /// on the topic has sufficed: the node has not yet asked its peers
    /// what they hold, or the answers it had were not enough to tell
    /// whether a message under its key exists that it does not hold. That
    /// can be so after a round that peers answered: beside a peer the
    /// round turned to and never heard, or when none of the peers the
    /// node selected itself was heard. Or the node knows that the stream
    /// has messages and does not know the last of them by its hash, and
    /// cannot name the message its next one follows.
    #[error("the node does not know the last message of this stream yet")]
    CatchUpPending,
    /// Somebody else publishes on the stream with the key the node would
    /// sign with, and the node cannot continue it: it holds two different
    /// messages at the head of the stream, or a message above the last
    /// one it published itself.
    #[error("this stream holds messages under the node's key that the node cannot continue")]
    OwnEquivocation,
    /// The stream's last message has the highest sequence number there
    /// is.
    #[error("the sequence numbers of this stream are used up")]
    SequenceExhausted,
}

/// Where a stream the node publishes on stands: the last message the node
/// published on it in this process.
///
/// The next publication on the stream follows it: the next sequence
/// number, with this message as its parent. The hash is kept here because
/// the store may not hold the message: a body the store could not keep is
/// published all the same.
///
/// The cursor also keeps how far the node published every message of the
/// stream itself, from the first, so that the run survives a restart with
/// the cursor: a place the node took up by following a head it never held
/// after a catch-up round ends the run, and the positions it skipped stay
/// missing after a restart as before it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublisherCursor {
    /// The sequence number of the last publication.
    pub sequence: u64,
    /// Its hash.
    pub hash: MessageHash,
    /// The position up to which the node published every message of the
    /// stream itself, from the first: never above `sequence`. `None` for a
    /// stream the node took up after a head it did not publish, before it
    /// published position 0 itself.
    pub published_through: Option<u64>,
}

/// The recovery state of a node: its settings, the message store they
/// bound, and what it tracks of each stream. A node in the CIP profile has
/// one; a node in the prototype profile has none and keeps its set of
/// message hashes.
pub(crate) struct Recovery {
    /// The settings, as validated when the node entered the CIP profile.
    pub(crate) config: RecoveryConfig,
    /// The messages the node has accepted and still holds.
    pub(crate) store: MessageStore,
    /// The streams the node tracks, by topic and publisher.
    pub(crate) tracks: Tracks,
    /// What is left of the budget of each topic that had a message
    /// charged or refused. A topic without an entry has all of it.
    budgets: BTreeMap<TopicId, TopicBudget>,
    /// The streams on which the node took a second content for a position
    /// in the current epoch: it holds the evidence against their
    /// publishers, and takes further conflicts like any other message.
    pub(crate) equivocated: BTreeSet<StreamKey>,
    /// What the node may still serve its peers in this epoch.
    pub(crate) serve: ServeBudget,
    /// The latest tick the slot clock told the node. It never goes back.
    pub(crate) now: Tick,
    /// Where each stream stands that the node published on in this
    /// process under a key it signs with, by stream.
    ///
    /// An entry is made by a publication and stays for as long as the
    /// node runs, also when its topic has ended for the node: a topic that
    /// comes back is published on where the node left it. The stream's
    /// track stays as long ([`end_topic`](Self::end_topic)), so the node
    /// knows what it accepted on a stream it numbers. There is one entry
    /// for each topic and key the node published under, and the keys are
    /// the node's own and the topics those it subscribed to.
    cursors: BTreeMap<StreamKey, PublisherCursor>,
    /// The greatest position of each stream under a key the node signs
    /// with at which it saw a message whose signature verified, accepted
    /// or not, with the contents seen there (two at most are kept).
    ///
    /// The node signed what it saw there, so it numbers above it: a
    /// message the acceptance point refused (for the stream's allowance,
    /// say, which a peer replaying the node's older messages used up) is
    /// as much the node's as one it took.
    own_seen: BTreeMap<StreamKey, OwnSeen>,
    /// The node as the one that asks: its catch-up rounds, the requests
    /// it has pending and the peers it asks nothing more in this epoch.
    pub(crate) requester: Requester,
    /// Whether a message was accepted since the last tracker snapshot was
    /// asked for.
    pub(crate) dirty: bool,
    /// The tick at which the last tracker snapshot was asked for.
    pub(crate) last_snapshot: Tick,
    /// The streams whose evidence of two contents was asked to be written
    /// in an epoch, with the epoch: one record per stream per epoch. Kept
    /// for the current epoch only.
    pub(crate) evidence_logged: BTreeSet<(StreamKey, EpochIndex)>,
    /// What the persistence read back of the tracks and the bodies, until
    /// the first epoch install puts it in place: only then does the node
    /// know its subscriptions and who may publish.
    pub(crate) pending_restore: Option<RestoredRecovery>,
    /// The persistence read back bodies that a node keeping none does not
    /// take: their files are removed at the first install.
    pub(crate) stale_bodies: bool,
}

/// The greatest position of a stream of the node's own at which it saw a
/// message, and what it saw there.
#[derive(Clone, Debug)]
struct OwnSeen {
    sequence: u64,
    hashes: Vec<MessageHash>,
}

impl Recovery {
    /// The recovery state of a node that has accepted nothing, with a store
    /// bounded as `config` says.
    pub(crate) fn new(config: RecoveryConfig) -> Self {
        let store = MessageStore::new(config.store_max_bytes, config.stream_max_bytes);
        let serve = ServeBudget::new(ServeLimits::of(&config));
        Self {
            config,
            store,
            tracks: Tracks::default(),
            budgets: BTreeMap::new(),
            equivocated: BTreeSet::new(),
            serve,
            now: 0,
            cursors: BTreeMap::new(),
            own_seen: BTreeMap::new(),
            requester: Requester::default(),
            dirty: false,
            last_snapshot: 0,
            evidence_logged: BTreeSet::new(),
            pending_restore: None,
            stale_bodies: false,
        }
    }

    /// The recovery state of a node restarted on what its persistence read
    /// back. The cursors take effect at once, so that a stream the node
    /// published on continues where it stood; the tracks and the bodies
    /// wait for the first epoch install. Bodies are taken only by a node
    /// that keeps them (`TrackerAndBodies`): another node's store holds
    /// only what it accepted in this process, as R15 states.
    pub(crate) fn restored(config: RecoveryConfig, restored: RestoredRecovery) -> Self {
        let mut recovery = Self::new(config);
        let RestoredRecovery {
            tracker,
            mut bodies,
            cursors,
        } = restored;
        recovery.cursors = cursors.into_iter().collect();
        if recovery.config.persistence != PersistenceMode::TrackerAndBodies && !bodies.is_empty() {
            bodies.clear();
            recovery.stale_bodies = true;
        }
        if tracker.is_some() || !bodies.is_empty() {
            recovery.pending_restore = Some(RestoredRecovery {
                tracker,
                bodies,
                cursors: Vec::new(),
            });
        }
        recovery
    }

    /// What a tracker snapshot keeps of the node's streams, in the
    /// deployment `deployment` and the epoch `epoch`.
    pub(crate) fn snapshot(&self, deployment: DeploymentId, epoch: EpochIndex) -> TrackerSnapshot {
        TrackerSnapshot {
            deployment,
            epoch,
            streams: self
                .tracks
                .iter()
                .map(|(stream, track)| track.snapshot(&stream))
                .collect(),
        }
    }

    /// The sequence number of the node's next publication on `stream`,
    /// and the hash of the message it follows: `None` for the first of a
    /// stream.
    ///
    /// - A stream the node published on in this process continues after
    ///   its last publication, unless the node has accepted a message of
    ///   the stream above it. That message is not the node's: somebody
    ///   else signs with the key, and a publication numbered after the
    ///   node's own last could be a second content for a position the
    ///   node knows to be taken, which a publisher must not sign
    ///   ([`PublishBlocked::OwnEquivocation`]). A second content at the
    ///   position of the node's last publication does not block: the
    ///   node continues its own. The block ends when a catch-up round on
    ///   the topic has sufficed ([`follow_heads`](Self::follow_heads)).
    /// - For any other stream the node first has to have asked its peers:
    ///   a catch-up round on the topic has to have sufficed in this
    ///   process ([`Gate::Answered`]): the peers the node selected itself
    ///   that the round turned to showed the node what they hold of its
    ///   own streams, and enough peers answered, or one did and every
    ///   peer the round turned to showed as much. Until then the node
    ///   cannot tell a stream it never published on from one it published
    ///   on before it was restarted, and numbers nothing
    ///   ([`PublishBlocked::CatchUpPending`]). A round that ended without
    ///   having sufficed, with answers or without, opens the gate only
    ///   for a node whose operator states that its keys have never
    ///   published in the deployment (`fresh_start`).
    /// - Behind the gate, a stream the node tracks, having accepted
    ///   messages of it from its peers, continues after its head, with
    ///   the message accepted there as the parent. Two messages accepted
    ///   there are a conflict the node cannot continue
    ///   ([`PublishBlocked::OwnEquivocation`]), and a head whose message
    ///   the node no longer knows by its hash has no parent to name
    ///   ([`PublishBlocked::CatchUpPending`]).
    /// - Behind the gate, a stream the node knows nothing of begins at
    ///   sequence number zero.
    ///
    /// Reads the state and changes nothing: a sequence number is taken
    /// when the publication is accepted
    /// ([`note_publication`](Self::note_publication)), and not before.
    pub(crate) fn next_publication(
        &self,
        stream: &StreamKey,
    ) -> Result<(u64, Option<MessageHash>), PublishBlocked> {
        let after = |sequence: u64, hash: MessageHash| {
            sequence
                .checked_add(1)
                .map(|next| (next, Some(hash)))
                .ok_or(PublishBlocked::SequenceExhausted)
        };
        let seen = self.own_seen.get(stream);
        if let Some(cursor) = self.cursors.get(stream) {
            let above = self
                .tracks
                .get(stream)
                .is_some_and(|track| track.head() > cursor.sequence)
                || seen.is_some_and(|seen| seen.sequence > cursor.sequence);
            if above {
                return Err(PublishBlocked::OwnEquivocation);
            }
            return after(cursor.sequence, cursor.hash.clone());
        }
        let asked = match self.requester.gate(&stream.topic) {
            Gate::Answered => true,
            Gate::Unanswered => self.config.fresh_start,
            Gate::Pending => false,
        };
        if !asked {
            return Err(PublishBlocked::CatchUpPending);
        }
        let Some((head, contents)) = self.known_head(stream) else {
            return Ok((0, None));
        };
        match contents.as_slice() {
            [] => Err(PublishBlocked::CatchUpPending),
            [only] => after(head, only.clone()),
            _ => Err(PublishBlocked::OwnEquivocation),
        }
    }

    /// The head of `stream` the node knows, of what it accepted and of
    /// what it saw under its key: the greater, with the contents known
    /// there, both kinds at the same position. `None` for a stream it
    /// knows nothing of.
    fn known_head(&self, stream: &StreamKey) -> Option<(u64, Vec<MessageHash>)> {
        let tracked = self
            .tracks
            .get(stream)
            .map(|track| (track.head(), self.head_contents(stream, track)));
        let seen = self.own_seen.get(stream);
        Some(match (tracked, seen) {
            (None, None) => return None,
            (Some(tracked), None) => tracked,
            (None, Some(seen)) => (seen.sequence, seen.hashes.clone()),
            (Some((head, _)), Some(seen)) if seen.sequence > head => {
                (seen.sequence, seen.hashes.clone())
            }
            (Some((head, mut contents)), Some(seen)) => {
                if seen.sequence == head {
                    for hash in &seen.hashes {
                        if !contents.contains(hash) {
                            contents.push(hash.clone());
                        }
                    }
                }
                (head, contents)
            }
        })
    }

    /// A message at `sequence` of `stream`, a stream under a key the node
    /// signs with, verified: the node numbers above it, accepted or not.
    pub(crate) fn saw_own(&mut self, stream: &StreamKey, sequence: u64, hash: &MessageHash) {
        let seen = self
            .own_seen
            .entry(stream.clone())
            .or_insert_with(|| OwnSeen {
                sequence,
                hashes: Vec::new(),
            });
        if sequence > seen.sequence {
            seen.sequence = sequence;
            seen.hashes.clear();
        }
        if sequence == seen.sequence && seen.hashes.len() < 2 && !seen.hashes.contains(hash) {
            seen.hashes.push(hash.clone());
        }
    }

    /// What was accepted at the head of `stream`, as the acceptance point
    /// reads it: what the track remembers of the position, or else what
    /// the store's slot records.
    fn head_contents(&self, stream: &StreamKey, track: &StreamTrack) -> Vec<MessageHash> {
        let head = track.head();
        track
            .contents(head)
            .map_or_else(|| self.store.slot_hashes(stream, head), Contents::hashes)
    }

    /// A catch-up round on `topic` has sufficed: every
    /// stream of the topic the node numbers, whose head is above the last
    /// message the node published on it, continues after that head, if
    /// the node knows exactly one message there. The head is the greater
    /// of what the node accepted and what it saw under its key, accepted
    /// or not.
    ///
    /// A message under the node's key above its own last publication
    /// blocks the next ([`next_publication`](Self::next_publication)):
    /// the node cannot tell from one message how far the stream reaches.
    /// When it has asked its peers and the round sufficed, it knows the stream's
    /// head as well as a node does that was restarted without its record,
    /// and continues from it as that node would. A head with two messages
    /// stays a block.
    ///
    /// Returns each stream whose place moved, with the sequence number it
    /// moved from and the one it moved to.
    pub(crate) fn follow_heads(&mut self, topic: &TopicId) -> Vec<(StreamKey, u64, u64)> {
        let behind: Vec<(StreamKey, PublisherCursor, u64, MessageHash)> = self
            .cursors
            .iter()
            .filter(|(stream, _)| stream.topic == *topic)
            .filter_map(|(stream, cursor)| {
                let (head, contents) = self.known_head(stream)?;
                if head <= cursor.sequence {
                    return None;
                }
                match contents.as_slice() {
                    [only] => Some((stream.clone(), cursor.clone(), head, only.clone())),
                    _ => None,
                }
            })
            .collect();
        behind
            .into_iter()
            .map(|(stream, cursor, sequence, hash)| {
                // The positions followed are not the node's own: the run
                // stays where it ended.
                let followed = PublisherCursor {
                    sequence,
                    hash,
                    published_through: cursor.published_through,
                };
                self.cursors.insert(stream.clone(), followed);
                (stream, cursor.sequence, sequence)
            })
            .collect()
    }

    /// The node published the message with this hash on `stream`, at
    /// `sequence`: the stream's next publication follows it, unless the
    /// node published at a higher sequence number before. Returns the
    /// stream's new place, if it moved.
    pub(crate) fn note_publication(
        &mut self,
        stream: &StreamKey,
        sequence: u64,
        hash: MessageHash,
    ) -> Option<PublisherCursor> {
        let behind = self
            .cursors
            .get(stream)
            .is_some_and(|cursor| cursor.sequence >= sequence);
        if behind {
            return None;
        }
        // The run of the node's own goes on only from its own last.
        let published_through = match self.cursors.get(stream).map(|c| c.published_through) {
            Some(Some(last)) if last.checked_add(1) == Some(sequence) => Some(sequence),
            Some(run) => run,
            None => (sequence == 0).then_some(0),
        };
        let cursor = PublisherCursor {
            sequence,
            hash,
            published_through,
        };
        self.cursors.insert(stream.clone(), cursor.clone());
        Some(cursor)
    }

    /// At the install of `current`: `topic` has ended for the node
    /// ([`Tracks::end_topic`]). A stream stays tracked while the store
    /// holds a body of it, and for as long as the node runs if the node
    /// published on it in this process: the next publication on such a
    /// stream follows the last, and a track that began anew there would
    /// take every message the node published before for missing.
    pub(crate) fn end_topic(&mut self, topic: &TopicId, current: EpochIndex) -> Vec<EndedStream> {
        let limits = TrackLimits::of(&self.config);
        let Self {
            store,
            tracks,
            cursors,
            budgets,
            ..
        } = self;
        budgets.remove(topic);
        tracks.end_topic(topic, current, &limits, |stream| {
            cursors.contains_key(stream) || store.highest_held(stream, u64::MAX).is_some()
        })
    }

    /// The budget of a topic with these publishers, divided.
    pub(crate) fn topic_rates(&self, publishers: Publishers) -> TopicRates {
        TopicRates::of(self.config.topic_budget(), publishers)
    }

    /// What `read` finds in the budget of `topic`, whose rates are `rates`:
    /// a full one if nothing was charged to it or refused for it yet.
    fn read_budget<T>(
        &self,
        topic: &TopicId,
        rates: &TopicRates,
        read: impl Fn(&TopicBudget) -> T,
    ) -> T {
        self.budgets
            .get(topic)
            .map_or_else(|| read(&TopicBudget::full(self.now, rates)), &read)
    }

    /// What a message on `stream`, accounted at `bytes`, is taken from
    /// now, for what it is to the budget of its topic; `None` if that
    /// does not cover it.
    pub(crate) fn draw_on_topic(
        &self,
        stream: &StreamKey,
        publishers: Publishers,
        bytes: u64,
        claim: Claim,
    ) -> Option<Draw> {
        let rates = self.topic_rates(publishers);
        self.read_budget(&stream.topic, &rates, |budget| {
            budget.draw(self.now, &rates, &stream.publisher, bytes, claim)
        })
    }

    /// How much of `stream` the node may ask for now, whose publisher's
    /// largest message counts for `largest` bytes.
    pub(crate) fn leave_to_ask(
        &self,
        stream: &StreamKey,
        publishers: Publishers,
        largest: u64,
    ) -> Leave {
        // A recovered message is of the stream's past, for which the
        // stream's own allowance keeps its reserve.
        let needed = ACCEPT_HEAD_RESERVE.saturating_add(largest);
        let covered = self
            .tracks
            .get(stream)
            .is_some_and(|track| track.allows(self.now, needed));
        if !covered {
            return Leave::NotStream;
        }
        let rates = self.topic_rates(publishers);
        self.read_budget(&stream.topic, &rates, |budget| {
            budget.leave(self.now, &rates, &stream.publisher, largest)
        })
    }

    /// Take `bytes` from the budget of the topic for a request for
    /// messages of `stream`: from what, for
    /// [`settle_on_topic`](Self::settle_on_topic).
    pub(crate) fn hold_on_topic(
        &mut self,
        stream: &StreamKey,
        publishers: Publishers,
        bytes: u64,
    ) -> Held {
        let rates = self.topic_rates(publishers);
        let now = self.now;
        self.budget_of(&stream.topic, &rates)
            .hold(now, &rates, &stream.publisher, bytes)
    }

    /// The request for messages of `stream` that took `held` has ended, and
    /// the messages it brought count for `used` bytes: what it did not use
    /// goes back. Nothing does for a topic that has ended for the node
    /// since, whose budget went with it.
    pub(crate) fn settle_on_topic(
        &mut self,
        stream: &StreamKey,
        publishers: Publishers,
        held: Held,
        used: u64,
    ) {
        let rates = self.topic_rates(publishers);
        if let Some(budget) = self.budgets.get_mut(&stream.topic) {
            budget.settle(self.now, &rates, &stream.publisher, held, used);
        }
    }

    /// Take an accepted message from the budget of its topic.
    pub(crate) fn charge_topic(
        &mut self,
        stream: &StreamKey,
        publishers: Publishers,
        bytes: u64,
        draw: Draw,
    ) {
        let rates = self.topic_rates(publishers);
        let now = self.now;
        self.budget_of(&stream.topic, &rates)
            .charge(now, &rates, &stream.publisher, bytes, draw);
    }

    /// Count a new message that the budget of its topic did not cover.
    pub(crate) fn refuse_on_topic(&mut self, topic: &TopicId, publishers: Publishers, bytes: u64) {
        let rates = self.topic_rates(publishers);
        let now = self.now;
        self.budget_of(topic, &rates).refuse(now, bytes);
    }

    fn budget_of(&mut self, topic: &TopicId, rates: &TopicRates) -> &mut TopicBudget {
        let now = self.now;
        self.budgets
            .entry(topic.clone())
            .or_insert_with(|| TopicBudget::full(now, rates))
    }

    /// Forget every publisher's allowance that is full again. `publishers`
    /// says who may publish on a topic.
    pub(crate) fn forget_full_allowances(&mut self, publishers: impl Fn(&TopicId) -> Publishers) {
        let whole = self.config.topic_budget();
        for (topic, budget) in &mut self.budgets {
            budget.forget_full(self.now, &TopicRates::of(whole, publishers(topic)));
        }
    }

    /// Have a catch-up round follow on every topic whose budget refused
    /// new messages and has not for as long as a request has: what was
    /// refused last is behind no later message that would show it to be
    /// missing.
    pub(crate) fn look_for_refused(&mut self) {
        let quiet = self.config.request_timeout_ticks;
        for (topic, budget) in &mut self.budgets {
            if budget.refusals_ended(self.now, quiet) {
                self.requester.look_soon(topic);
            }
        }
    }

    /// How many new messages the budget of `topic` did not cover, and
    /// their accounted bytes.
    pub(crate) fn refused_on_topic(&self, topic: &TopicId) -> (u64, u64) {
        self.budgets.get(topic).map_or((0, 0), |budget| {
            (budget.refused_messages, budget.refused_bytes)
        })
    }

    /// The position of `stream` up to which the node published every
    /// message itself, in this process or before it was restarted.
    pub(crate) fn published_through(&self, stream: &StreamKey) -> Option<u64> {
        self.cursors
            .get(stream)
            .and_then(|cursor| cursor.published_through)
    }

    /// Where the stream stands that the node published on, if it did in
    /// this process or before it was restarted.
    #[cfg(test)]
    pub(crate) fn cursor(&self, stream: &StreamKey) -> Option<&PublisherCursor> {
        self.cursors.get(stream)
    }

    /// The node asks nobody on `topic` and numbers its publications as if
    /// a peer had answered it there: for a test about something else,
    /// whose links a fixture wrote into the state.
    #[cfg(test)]
    pub(crate) fn assume_caught_up(&mut self, topic: &TopicId) {
        self.requester.assume_answered(topic, self.now);
    }

    /// The counters of the recovery state, for the status view.
    pub(crate) fn status(&self) -> RecoveryStatus {
        let (streams, declared_gaps) = self.tracks.counts();
        RecoveryStatus {
            streams,
            cached_messages: self.store.len(),
            cached_bytes: self.store.bytes(),
            declared_gaps,
            outstanding_requests: self.requester.outstanding(),
            struck_peers: self.requester.struck_peers(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ACCEPT_BUCKET_REFILL, COVERED_SIGNATURE_BYTES, LARGEST_ACCOUNTED_BYTES,
        MAX_HEAD_PUBLISHERS, MAX_RANGE_LEN, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES,
        REQUEST_COST_BYTES, STORED_OVERHEAD_BYTES,
    };
    use crate::cip::message::{MAX_ENCODED_LEN, MAX_ENCODED_LEN_V2};
    use crate::crypto::scheme::SignatureScheme;
    use crate::crypto::{MessageHash, PublicKey};
    use crate::message::PublisherId;
    use crate::topic::TopicId;

    use super::persist::RestoredRecovery;
    use super::{PublishBlocked, Recovery, RecoveryConfig, StreamKey};

    // A message under the node's key above its last publication blocks
    // the next, whether or not it was accepted. When a round has sufficed
    // the node goes on after the head it saw, if it saw one content there;
    // two stay a block.
    #[test]
    fn a_round_that_sufficed_moves_the_place_to_the_own_head_seen_above_it() {
        let hash = |byte: u8| MessageHash::new([byte; 32]);
        let mut recovery = Recovery::new(RecoveryConfig::default());
        let stream = StreamKey {
            topic: TopicId::from_id([1; 32]),
            publisher: PublisherId::new(PublicKey::new(vec![2; 32])),
        };
        recovery.note_publication(&stream, 0, hash(0));
        recovery.saw_own(&stream, 5, &hash(5));
        assert_eq!(
            recovery.next_publication(&stream),
            Err(PublishBlocked::OwnEquivocation)
        );
        assert_eq!(
            recovery.follow_heads(&stream.topic),
            vec![(stream.clone(), 0, 5)]
        );
        assert_eq!(recovery.next_publication(&stream), Ok((6, Some(hash(5)))));
        // Positions the node took up by following a head are not ones it
        // published: only those up to its own last publication before are.
        assert_eq!(recovery.published_through(&stream), Some(0));
        let written = recovery
            .note_publication(&stream, 6, hash(6))
            .expect("the place moved");
        assert_eq!(recovery.published_through(&stream), Some(0));
        // The cursor written for the publication keeps the run, so a node
        // restarted on it does not take the positions followed for its own.
        assert_eq!(written.published_through, Some(0));
        let restored = Recovery::restored(
            RecoveryConfig::default(),
            RestoredRecovery {
                cursors: vec![(stream.clone(), written)],
                ..RestoredRecovery::default()
            },
        );
        assert_eq!(restored.published_through(&stream), Some(0));

        recovery.saw_own(&stream, 7, &hash(7));
        recovery.saw_own(&stream, 7, &hash(8));
        assert!(recovery.follow_heads(&stream.topic).is_empty());
        assert_eq!(
            recovery.next_publication(&stream),
            Err(PublishBlocked::OwnEquivocation)
        );
    }

    // Both ends of an exchange must hold the same values, so they are
    // written out here a second time.
    #[test]
    fn the_exchange_constants_have_their_values() {
        assert_eq!(MAX_RANGE_LEN, 64);
        assert_eq!(MAX_RUN_MESSAGES, 64);
        assert_eq!(MAX_HEAD_PUBLISHERS, 64);
        assert_eq!(MAX_RESPONSE_BYTES, 262_144);
        assert_eq!(REQUEST_COST_BYTES, 512);
        assert_eq!(STORED_OVERHEAD_BYTES, 256);
    }

    // A run can name as many messages as a request can name sequence
    // numbers, and the largest encoded message is the size the response
    // bound was chosen against.
    #[test]
    fn a_run_covers_a_whole_range_and_the_largest_message_is_65_728_bytes() {
        assert_eq!(u64::try_from(MAX_RUN_MESSAGES), Ok(MAX_RANGE_LEN));
        assert_eq!(MAX_ENCODED_LEN, 65_728);
    }

    // The largest version 2 message: the largest payload with an SLH-DSA
    // signature. Two of them still fit one response, and it counts for its
    // signature beyond an Ed25519 one.
    #[test]
    fn the_largest_version_2_message_is_73_522_bytes_and_counts_73_584() {
        assert_eq!(MAX_ENCODED_LEN_V2, 73_522);
        assert_eq!(MAX_RESPONSE_BYTES - 2 * MAX_ENCODED_LEN_V2, 115_100);
        assert_eq!(COVERED_SIGNATURE_BYTES, 64);
        assert_eq!(LARGEST_ACCOUNTED_BYTES, 73_584);
        assert_eq!(LARGEST_ACCOUNTED_BYTES - ACCEPT_BUCKET_REFILL, 7_856 - 64);
        assert_eq!(
            super::largest_accounted(SignatureScheme::Ed25519),
            ACCEPT_BUCKET_REFILL
        );
        assert_eq!(
            super::largest_accounted(SignatureScheme::SlhDsaSha2_128s),
            LARGEST_ACCOUNTED_BYTES
        );
    }
}
