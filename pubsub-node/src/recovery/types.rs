//! The values recovery shares with the rest of the crate: what names a
//! stream, a range of sequence numbers, and what the application is told.
//!
//! These are plain values. Nothing here decides anything; the acceptance
//! point and the tracker build them, the shell hands them to a
//! [`NotificationSink`].

use crate::crypto::MessageHash;
use crate::epoch::EpochIndex;
use crate::message::{PublisherId, SignedMessage};
use crate::received::Origin;
use crate::topic::TopicId;

/// The core's unit of time: one slot tick.
pub type Tick = u64;

/// One publisher's messages on one topic: the pair the CIP tracks sequence
/// numbers, missing ranges and conflicting publications by.
///
/// Ordered by topic, then by publisher, so the streams of one topic are
/// adjacent and in the order of their publishers' keys.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StreamKey {
    /// The topic.
    pub topic: TopicId,
    /// The publisher whose key signs the stream's messages.
    pub publisher: PublisherId,
}

impl StreamKey {
    /// The stream a message belongs to: its topic and its publisher.
    #[must_use]
    pub fn of(message: &SignedMessage) -> Self {
        Self {
            topic: message.plain.topic.clone(),
            publisher: message.plain.publisher_id.clone(),
        }
    }
}

/// A range of sequence numbers with both ends included.
///
/// A value of this type always holds at least one sequence number: the only
/// way to make one is [`SeqRange::new`], which refuses a first sequence
/// above the last.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SeqRange {
    first: u64,
    last: u64,
}

impl SeqRange {
    /// The range from `first` to `last`, both included, or `None` if `first`
    /// is above `last`.
    #[must_use]
    pub const fn new(first: u64, last: u64) -> Option<Self> {
        if first > last {
            None
        } else {
            Some(Self { first, last })
        }
    }

    /// The lowest sequence number in the range.
    #[must_use]
    pub const fn first(&self) -> u64 {
        self.first
    }

    /// The highest sequence number in the range.
    #[must_use]
    pub const fn last(&self) -> u64 {
        self.last
    }

    /// How many sequence numbers the range holds: at least one. The range of
    /// every sequence number holds one more than a `u64` can say and reports
    /// `u64::MAX`.
    #[must_use]
    #[expect(
        clippy::len_without_is_empty,
        reason = "a range always holds at least one sequence number"
    )]
    pub const fn len(&self) -> u64 {
        self.last.abs_diff(self.first).saturating_add(1)
    }

    /// Whether `sequence` lies in the range.
    #[must_use]
    pub const fn contains(&self, sequence: u64) -> bool {
        self.first <= sequence && sequence <= self.last
    }
}

/// What brought a message to the acceptance point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliverySource {
    /// Published on this node.
    Publish,
    /// Forwarded by a peer on a link.
    Dissemination,
    /// Returned by a peer in answer to a catch-up request.
    CatchUp,
    /// Returned by a peer in answer to a range request.
    Recovery,
}

impl DeliverySource {
    /// Whether the node asked a peer for the message.
    pub(crate) const fn is_recovered(self) -> bool {
        matches!(self, Self::CatchUp | Self::Recovery)
    }
}

/// The state of the parent-hash checks that touch a set of positions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainCheck {
    /// Every neighbour is held and every parent hash matches.
    Verified,
    /// A neighbour is not held, so a check could not be made. This says
    /// nothing against the messages: a missing neighbour does not make a
    /// valid signature invalid.
    Incomplete,
    /// A parent hash does not match the message held before it.
    Conflict,
}

/// Why a missing range was reported as not recovered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnrecoverableReason {
    /// The peers asked in one pass had none of it. An empty answer is not
    /// proof that the messages do not exist.
    NoPeerHadIt,
    /// There was no linked peer to ask, and the links of the epoch had
    /// had the time to form.
    NoPeers,
    /// The publisher is not authorised in the epoch's snapshot, or was
    /// revoked at the chain tip, so its messages would be refused.
    PublisherNotAcceptable,
    /// The positions are older than the backfill window below the stream's
    /// head. The node has stopped asking.
    BeyondBackfillWindow,
    /// The positions stayed missing for as many complete epochs as the node
    /// waits. The node has stopped asking.
    HorizonPassed,
    /// The stream has more missing ranges than the node tracks; the lowest
    /// were given up. The node has stopped asking.
    TooManyGaps,
    /// The topic is no longer subscribed and live. The node has stopped
    /// asking.
    TopicEnded,
}

/// One accepted message as the application receives it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Delivery {
    /// The message.
    pub message: SignedMessage,
    /// The message's hash under the node's profile.
    pub hash: MessageHash,
    /// Where it came from: this node, or the peer that delivered it.
    pub origin: Origin,
    /// What brought it.
    pub source: DeliverySource,
    /// Whether its position had been reported missing before it arrived.
    pub late: bool,
    /// The hash of the other content accepted for the same topic, publisher
    /// and sequence number, if this message is the second.
    pub conflicts_with: Option<MessageHash>,
    /// The epoch in which this node first accepted the message, from which
    /// its retention is counted.
    pub first_epoch: EpochIndex,
}

/// What the node tells its application.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppNotification {
    /// A message was accepted. Sent once per message, on acceptance, in
    /// arrival order, which need not be sequence order.
    Delivered(Box<Delivery>),
    /// The positions in `range` are missing.
    GapDetected {
        /// The stream with the gap.
        stream: StreamKey,
        /// The missing positions.
        range: SeqRange,
    },
    /// Messages arrived for positions reported missing: `before` is replaced
    /// by the ranges in `after`, none if the gap is closed.
    GapUpdated {
        /// The stream with the gap.
        stream: StreamKey,
        /// The range as it was reported.
        before: SeqRange,
        /// What is still missing of it, in ascending order.
        after: Vec<SeqRange>,
        /// The parent-hash checks that touch the filled positions. A range
        /// with a conflict is not reported as cleanly repaired.
        chain: ChainCheck,
    },
    /// A missing range was not recovered.
    GapUnrecoverable {
        /// The stream with the gap.
        stream: StreamKey,
        /// The positions concerned.
        range: SeqRange,
        /// Why.
        reason: UnrecoverableReason,
        /// `false`: the positions are still missing and the node keeps
        /// trying. `true`: the node has stopped asking, and the positions
        /// leave the missing set. Neither says that the messages do not
        /// exist. After `false`, one that arrives is delivered and fills
        /// its position. After `true`, one that arrives is delivered,
        /// marked late, for as long as the node remembers that it gave the
        /// position up; that record is bounded, and a message for a
        /// position it has forgotten is dropped.
        given_up: bool,
    },
    /// A message names a parent that is not the hash of what the node holds
    /// at the sequence number before it. The message was delivered all the
    /// same: its signature is valid.
    ChainConflict {
        /// The stream.
        stream: StreamKey,
        /// The sequence number of the message whose parent does not match.
        sequence: u64,
        /// That message's hash.
        message: MessageHash,
        /// The parent it names; `None` is the zero parent of a first message.
        parent_claimed: Option<MessageHash>,
        /// The hashes held at the sequence number before it; none when the
        /// message has sequence number zero and names a parent.
        predecessors: Vec<MessageHash>,
    },
    /// The publisher signed two different messages for one sequence number.
    /// Both were delivered.
    Equivocation {
        /// The stream.
        stream: StreamKey,
        /// The sequence number both messages carry.
        sequence: u64,
        /// The hash of the content accepted first.
        first: MessageHash,
        /// The hash of the content accepted second.
        second: MessageHash,
    },
    /// A catch-up round on a topic ended. The heads known to `answered` of
    /// the `asked` peers were compared with the node's own; this is not
    /// proof that nothing was missed.
    ///
    /// The counts do not say whether the node numbers its own
    /// publications on the topic now. That takes the word of the peers
    /// the node selected itself, as far as the round turned to them, and
    /// as many answers as a round asks for, or an answer and no peer the
    /// round turned to left unheard. It can come before the round ends,
    /// and a round can end with answers, even with as many as it asks
    /// for, and without it: an application that is refused with
    /// `CatchUpPending` after this notification asks again after the
    /// next.
    CatchUpCompleted {
        /// The topic.
        topic: TopicId,
        /// The epoch the round ran in.
        epoch: EpochIndex,
        /// How many peers were asked. A peer that only said that it is
        /// busy, and was given up, is not counted.
        asked: u8,
        /// How many of them answered: handed over everything they serve.
        answered: u8,
    },
    /// The node entered frozen-snapshot mode: the chain gave no next
    /// epoch, and the node installed a frozen epoch derived from the last
    /// one it gave. About the node, not a topic.
    FrozenEntered {
        /// The frozen epoch installed.
        epoch: EpochIndex,
        /// The digest of the snapshot every frozen epoch carries.
        snapshot_digest: [u8; 32],
        /// Whether the snapshot is the operator's pinned checkpoint.
        pinned: bool,
    },
    /// The node left frozen-snapshot mode: it installed an epoch the chain
    /// gave. About the node, not a topic.
    FrozenLeft {
        /// The epoch installed.
        epoch: EpochIndex,
    },
}

/// One entry of a stream's gap report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GapEntry {
    /// The missing positions.
    pub range: SeqRange,
    /// Whether the application was told ([`AppNotification::GapDetected`]).
    /// A range not yet declared may still be in transit.
    pub declared: bool,
    /// The outcome of the last recovery pass over the range, if one failed.
    pub unrecoverable: Option<UnrecoverableReason>,
}

/// Two messages with one topic, publisher and sequence number and different
/// signed content, in the order the node accepted them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EquivocationEvidence {
    /// The content accepted first.
    pub first: SignedMessage,
    /// The content accepted second.
    pub second: SignedMessage,
}

/// Counters of the recovery state, for the status view.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecoveryStatus {
    /// Streams tracked.
    pub streams: usize,
    /// Messages held in the store.
    pub cached_messages: usize,
    /// Their accounted size in bytes.
    pub cached_bytes: u64,
    /// Missing ranges the application was told of.
    pub declared_gaps: usize,
    /// Requests sent and not yet answered.
    pub outstanding_requests: usize,
    /// Peers that are no longer asked in this epoch.
    pub struck_peers: usize,
}

/// The consumer of notifications, on the shell's side.
///
/// `notify` is called from the node's event loop, once per notification and
/// in the order the core emitted them. It must not block: an implementation
/// that cannot take a notification at once queues or drops it.
pub trait NotificationSink: Send + Sync + 'static {
    /// Take one notification.
    fn notify(&self, notification: AppNotification);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{AppNotification, NotificationSink, SeqRange, StreamKey};
    use crate::crypto::{PublicKey, Signature, Timestamp};
    use crate::message::{MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::topic::TopicId;

    fn stream(topic: u8, publisher: u8) -> StreamKey {
        StreamKey {
            topic: TopicId::from_id([topic; 32]),
            publisher: PublisherId::new(PublicKey::new(vec![publisher; 32])),
        }
    }

    // ---- SeqRange ---------------------------------------------------------

    #[test]
    fn a_range_is_refused_only_when_its_first_is_above_its_last() {
        assert_eq!(SeqRange::new(4, 3), None);
        assert_eq!(SeqRange::new(u64::MAX, 0), None);
        assert_eq!(SeqRange::new(1, 0), None);

        let single = SeqRange::new(7, 7).expect("one sequence number is a range");
        assert_eq!((single.first(), single.last()), (7, 7));
        let wide = SeqRange::new(3, 9).expect("first below last");
        assert_eq!((wide.first(), wide.last()), (3, 9));
    }

    #[test]
    fn a_range_counts_both_of_its_ends() {
        let range = |first, last| SeqRange::new(first, last).expect("a range");
        assert_eq!(range(7, 7).len(), 1);
        assert_eq!(range(0, 63).len(), 64);
        assert_eq!(range(10, 12).len(), 3);
        assert_eq!(range(u64::MAX, u64::MAX).len(), 1);
        assert_eq!(range(1, u64::MAX).len(), u64::MAX);
        // One more than a u64 can say.
        assert_eq!(range(0, u64::MAX).len(), u64::MAX);
    }

    #[test]
    fn a_range_contains_its_ends_and_nothing_outside_them() {
        let range = SeqRange::new(10, 12).expect("a range");
        assert!(!range.contains(9));
        assert!(range.contains(10));
        assert!(range.contains(11));
        assert!(range.contains(12));
        assert!(!range.contains(13));

        let top = SeqRange::new(u64::MAX, u64::MAX).expect("a range");
        assert!(top.contains(u64::MAX));
        assert!(!top.contains(u64::MAX - 1));
        let bottom = SeqRange::new(0, 0).expect("a range");
        assert!(bottom.contains(0));
        assert!(!bottom.contains(1));
    }

    #[test]
    fn ranges_order_by_their_first_then_their_last() {
        let range = |first, last| SeqRange::new(first, last).expect("a range");
        assert!(range(1, 9) < range(2, 3));
        assert!(range(2, 3) < range(2, 4));
    }

    proptest! {
        // Two bounds either way round, and pairs that are equal or adjacent,
        // so the refused side and the edge are both drawn every run.
        #[test]
        fn a_range_exists_iff_first_is_not_above_last_and_holds_what_lies_between(
            (first, last) in prop_oneof![
                (any::<u64>(), any::<u64>()),
                any::<u64>().prop_map(|a| (a, a)),
                (1..=u64::MAX).prop_map(|a| (a, a - 1)),
                (0..u64::MAX).prop_map(|a| (a, a + 1)),
            ],
            probe in any::<u64>(),
        ) {
            match SeqRange::new(first, last) {
                None => prop_assert!(first > last),
                Some(range) => {
                    prop_assert!(first <= last);
                    prop_assert_eq!(range.first(), first);
                    prop_assert_eq!(range.last(), last);
                    let wide = u128::from(last) - u128::from(first) + 1;
                    let expected = u64::try_from(wide).unwrap_or(u64::MAX);
                    prop_assert_eq!(range.len(), expected);
                    prop_assert!(range.len() >= 1);
                    prop_assert_eq!(range.contains(probe), first <= probe && probe <= last);
                    prop_assert!(range.contains(first));
                    prop_assert!(range.contains(last));
                    if first > 0 {
                        prop_assert!(!range.contains(first - 1));
                    }
                    if last < u64::MAX {
                        prop_assert!(!range.contains(last + 1));
                    }
                }
            }
        }
    }

    // ---- StreamKey --------------------------------------------------------

    #[test]
    fn streams_order_by_topic_before_publisher() {
        // The topic decides first, whatever the publishers.
        assert!(stream(1, 9) < stream(2, 0));
        // Within one topic the publishers decide.
        assert!(stream(1, 3) < stream(1, 4));
        assert_eq!(stream(1, 3), stream(1, 3));
    }

    #[test]
    fn the_stream_of_a_message_is_its_topic_and_its_publisher() {
        let message = SignedMessage {
            plain: PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: TopicId::from_id([5; 32]),
                publisher_id: PublisherId::new(PublicKey::new(vec![6; 32])),
                parent_hash: None,
                sequence: 11,
                timestamp: Timestamp::from_millis(0),
                payload: MessagePayload::Ping(1),
            },
            signature: Signature::new(Vec::new()),
        };
        assert_eq!(StreamKey::of(&message), stream(5, 6));
    }

    // ---- NotificationSink -------------------------------------------------

    /// A sink that counts what it is given.
    #[derive(Default)]
    struct Counting(AtomicUsize);

    impl NotificationSink for Counting {
        fn notify(&self, _notification: AppNotification) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // What this pins is decided when the crate is compiled: the trait can
    // be held as a shared trait object, and that object can be called from
    // a thread other than the one that made it, as the shell does from its
    // event loop. Were the trait not object-safe, or not `Send + Sync`, the
    // test would not build. The count shows only that the calls arrived.
    #[test]
    fn a_sink_can_be_held_as_a_shared_trait_object_and_called_from_another_thread() {
        let counting = Arc::new(Counting::default());
        let sink: Arc<dyn NotificationSink> = counting.clone();
        let range = |first, last| SeqRange::new(first, last).expect("a range");

        let detected = AppNotification::GapDetected {
            stream: stream(1, 2),
            range: range(3, 5),
        };
        let updated = AppNotification::GapUpdated {
            stream: stream(1, 2),
            before: range(3, 5),
            after: vec![range(3, 3), range(5, 5)],
            chain: super::ChainCheck::Incomplete,
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                sink.notify(detected);
                sink.notify(updated);
            });
        });

        assert_eq!(counting.0.load(Ordering::SeqCst), 2);
    }
}
