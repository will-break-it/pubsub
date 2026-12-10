//! Where a node's notifications wait for the applications that read them.
//!
//! The node's event loop tells its application what it accepted and what
//! became of its streams by calling a [`NotificationSink`], and must not
//! wait for it. [`NotificationHub`] is the sink of a node that is read
//! through the local interface: it keeps the latest notifications in a
//! ring, gives each a cursor, and wakes whoever waits for the next. The
//! loop pushes and returns; how fast a reader reads is the reader's
//! concern alone.
//!
//! # Cursors
//!
//! The first notification of a process has cursor 1, and each one after
//! it the next number. A reader names the cursor it has read up to and is
//! handed what follows ([`NotificationHub::read_after`]). A reader that
//! always passes on the cursor of the last entry it was handed is handed
//! every notification once, in order, or is told how many it missed: the
//! ring had let them go before the reader came for them.
//!
//! The cursors are those of one process. The hub of each process draws a
//! [`session`](NotificationHub::session) value, so that a reader can tell
//! a node that was started again, whose cursors begin again, from the one
//! it was reading.
//!
//! # Bounds
//!
//! The ring keeps a number of notifications, and of payload bytes between
//! them, and lets the oldest go when either is exceeded. A notification of
//! a message holds the message's payload, which it shares with the node's
//! message store while the store holds the message; the bound on the
//! bytes is what a ring of large messages can hold beyond the store. The
//! newest notification is always kept, whatever its size.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rand::RngCore;
use tokio::sync::watch;

use crate::recovery::{AppNotification, NotificationSink};
use crate::topic::TopicId;

/// The payload bytes a hub made with [`NotificationHub::new`] keeps
/// between its notifications.
pub const DEFAULT_RING_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// The ring of a node's latest notifications, with their cursors.
pub struct NotificationHub {
    ring: Mutex<Ring>,
    /// The cursor of the latest notification, for those who wait for the
    /// next.
    wake: watch::Sender<u64>,
    session: [u8; 8],
}

/// What the hub keeps.
struct Ring {
    capacity: usize,
    max_payload_bytes: usize,
    /// The notifications kept, oldest first, each with the payload bytes
    /// it counts for. The last has the cursor `latest`, and the cursors
    /// are consecutive.
    entries: VecDeque<(Arc<AppNotification>, usize)>,
    /// The payload bytes of `entries`.
    payload_bytes: usize,
    /// The cursor of the latest notification; 0 before the first.
    latest: u64,
    /// The topics a catch-up round has ended on.
    caught_up: BTreeSet<TopicId>,
}

impl Ring {
    /// The cursor of the oldest notification kept, or the one the next
    /// notification will have if none is kept.
    fn oldest(&self) -> u64 {
        let kept = u64::try_from(self.entries.len()).unwrap_or(u64::MAX);
        self.latest.saturating_sub(kept).saturating_add(1)
    }
}

/// The payload bytes a notification counts for in the ring.
fn payload_bytes(notification: &AppNotification) -> usize {
    match notification {
        AppNotification::Delivered(delivery) => delivery.message.plain.payload.opaque_bytes().len(),
        _ => 0,
    }
}

impl NotificationHub {
    /// A hub that keeps the latest `capacity` notifications, one at the
    /// least, and [`DEFAULT_RING_PAYLOAD_BYTES`] of payload.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self::with_payload_bound(capacity, DEFAULT_RING_PAYLOAD_BYTES)
    }

    /// A hub that keeps the latest `capacity` notifications, one at the
    /// least, as long as their payloads are no more than
    /// `max_payload_bytes` together.
    #[must_use]
    pub fn with_payload_bound(capacity: usize, max_payload_bytes: usize) -> Self {
        let (wake, _) = watch::channel(0);
        Self {
            ring: Mutex::new(Ring {
                capacity: capacity.max(1),
                max_payload_bytes,
                entries: VecDeque::new(),
                payload_bytes: 0,
                latest: 0,
                caught_up: BTreeSet::new(),
            }),
            wake,
            session: new_session(),
        }
    }

    /// The ring. A poisoned lock is read all the same: nothing panics
    /// while it is held, and the node's loop, which calls
    /// [`notify`](NotificationSink::notify), must not be made to.
    fn ring(&self) -> MutexGuard<'_, Ring> {
        self.ring.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The value this hub drew when it was made. Two hubs have different
    /// values, but for chance: a reader that sees another value than
    /// before is reading another process, and its cursor is void.
    #[must_use]
    pub fn session(&self) -> [u8; 8] {
        self.session
    }

    /// The cursor of the latest notification; 0 before the first.
    #[must_use]
    pub fn latest_cursor(&self) -> u64 {
        self.ring().latest
    }

    /// The notifications with a cursor above `after`, oldest first, `max`
    /// of them at the most, each with its cursor; and how many
    /// notifications with a cursor above `after` the ring no longer
    /// keeps.
    ///
    /// The entries follow one another without a hole, and the first of
    /// them follows the missed ones: a reader that was handed entries
    /// goes on from the cursor of the last, and one that was handed none
    /// from `after` plus what it missed. An `after` above the latest
    /// cursor is one this hub never gave; it is answered as the latest
    /// would be, with nothing.
    #[must_use]
    pub fn read_after(&self, after: u64, max: usize) -> (Vec<(u64, Arc<AppNotification>)>, u64) {
        let ring = self.ring();
        let oldest = ring.oldest();
        // The first cursor the reader has not seen, and how far below the
        // oldest kept it lies. Above the latest cursor nothing is kept
        // and nothing was missed, whatever `after` is.
        let wanted = after.saturating_add(1);
        let missed = oldest.saturating_sub(wanted);
        let from = wanted.max(oldest);
        let skip = usize::try_from(from - oldest).unwrap_or(usize::MAX);
        let entries = ring
            .entries
            .iter()
            .skip(skip)
            .take(max)
            .zip(from..)
            .map(|((notification, _), cursor)| (cursor, Arc::clone(notification)))
            .collect();
        (entries, missed)
    }

    /// A receiver of the latest cursor, marked changed by every
    /// notification: what a reader that has read everything waits on.
    #[must_use]
    pub fn wake(&self) -> watch::Receiver<u64> {
        self.wake.subscribe()
    }

    /// The topics on which a catch-up round has ended in this process.
    /// There are as many as the topics the node was ever a member of, at
    /// the most.
    #[must_use]
    pub fn caught_up(&self) -> BTreeSet<TopicId> {
        self.ring().caught_up.clone()
    }
}

impl NotificationSink for NotificationHub {
    fn notify(&self, notification: AppNotification) {
        let latest = {
            let mut ring = self.ring();
            if let AppNotification::CatchUpCompleted { topic, .. } = &notification {
                ring.caught_up.insert(topic.clone());
            }
            let bytes = payload_bytes(&notification);
            ring.entries.push_back((Arc::new(notification), bytes));
            ring.payload_bytes = ring.payload_bytes.saturating_add(bytes);
            ring.latest = ring.latest.saturating_add(1);
            // The oldest go while the ring is over either bound, the
            // newest never.
            while ring.entries.len() > 1
                && (ring.entries.len() > ring.capacity
                    || ring.payload_bytes > ring.max_payload_bytes)
            {
                if let Some((_, gone)) = ring.entries.pop_front() {
                    ring.payload_bytes = ring.payload_bytes.saturating_sub(gone);
                }
            }
            ring.latest
        };
        // With the lock released. Nobody is waited for: a receiver holds
        // the number, and reads the ring when it comes to.
        self.wake.send_replace(latest);
    }
}

/// A value for [`NotificationHub::session`]: eight bytes from the system's
/// random source. The value is no secret. If the source fails, the time
/// and the process stand in for it, which still tells two runs of a node
/// apart.
fn new_session() -> [u8; 8] {
    let mut session = [0u8; 8];
    if rand::rngs::OsRng.try_fill_bytes(&mut session).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let low = u64::try_from(nanos & u128::from(u64::MAX)).unwrap_or(0);
        session = (low ^ u64::from(std::process::id()).rotate_left(40)).to_be_bytes();
    }
    session
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{NotificationHub, DEFAULT_RING_PAYLOAD_BYTES};
    use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp};
    use crate::epoch::EpochIndex;
    use crate::message::{MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::received::Origin;
    use crate::recovery::{
        AppNotification, Delivery, DeliverySource, NotificationSink, SeqRange, StreamKey,
    };
    use crate::topic::TopicId;

    fn stream() -> StreamKey {
        StreamKey {
            topic: TopicId::from_id([7; 32]),
            publisher: PublisherId::new(PublicKey::new(vec![9; 32])),
        }
    }

    /// A notification that names `n`, and holds no payload.
    fn numbered(n: u64) -> AppNotification {
        AppNotification::GapDetected {
            stream: stream(),
            range: SeqRange::new(n, n).expect("a range"),
        }
    }

    /// A notification of a message that names `n` and carries `len`
    /// payload bytes.
    fn carrying(n: u64, len: usize) -> AppNotification {
        AppNotification::Delivered(Box::new(Delivery {
            message: SignedMessage {
                plain: PlainMessage {
                    topic: TopicId::from_id([7; 32]),
                    publisher_id: PublisherId::new(PublicKey::new(vec![9; 32])),
                    parent_hash: None,
                    sequence: n,
                    timestamp: Timestamp::from_millis(0),
                    payload: MessagePayload::Opaque(Arc::from(vec![0u8; len])),
                },
                signature: Signature::new(vec![0; 64]),
            },
            hash: MessageHash::new([1; 32]),
            origin: Origin::Local,
            source: DeliverySource::Publish,
            late: false,
            conflicts_with: None,
            first_epoch: EpochIndex::new(0),
        }))
    }

    /// The number a notification of these tests names.
    fn number_of(notification: &AppNotification) -> u64 {
        match notification {
            AppNotification::GapDetected { range, .. } => range.first(),
            AppNotification::Delivered(delivery) => delivery.message.plain.sequence,
            other => panic!("not a notification of these tests: {other:?}"),
        }
    }

    fn caught_up(topic: u8) -> AppNotification {
        AppNotification::CatchUpCompleted {
            topic: TopicId::from_id([topic; 32]),
            epoch: EpochIndex::new(1),
            asked: 2,
            answered: 1,
        }
    }

    #[test]
    fn a_new_hub_holds_nothing_and_its_latest_cursor_is_zero() {
        let hub = NotificationHub::new(4);
        assert_eq!(hub.latest_cursor(), 0);
        assert_eq!(hub.read_after(0, 10), (vec![], 0));
        assert!(hub.caught_up().is_empty());
        assert_eq!(*hub.wake().borrow(), 0);
    }

    #[test]
    fn cursors_begin_at_one_and_a_reader_is_handed_what_follows_its_cursor() {
        let hub = NotificationHub::new(8);
        for n in 1..=5 {
            hub.notify(numbered(n));
        }
        assert_eq!(hub.latest_cursor(), 5);
        let (entries, missed) = hub.read_after(0, 10);
        assert_eq!(missed, 0);
        let read: Vec<(u64, u64)> = entries
            .iter()
            .map(|(cursor, notification)| (*cursor, number_of(notification)))
            .collect();
        assert_eq!(read, vec![(1, 1), (2, 2), (3, 3), (4, 4), (5, 5)]);

        // From a cursor in the middle, and no more than asked for.
        let (entries, missed) = hub.read_after(2, 2);
        assert_eq!(missed, 0);
        let cursors: Vec<u64> = entries.iter().map(|(cursor, _)| *cursor).collect();
        assert_eq!(cursors, vec![3, 4]);
        // At the latest there is nothing to read.
        assert_eq!(hub.read_after(5, 10), (vec![], 0));
        assert_eq!(hub.read_after(0, 0), (vec![], 0));
    }

    #[test]
    fn a_reader_that_fell_behind_is_told_exactly_how_many_it_missed() {
        let hub = NotificationHub::new(3);
        for n in 1..=10 {
            hub.notify(numbered(n));
        }
        // The ring keeps 8, 9 and 10. A reader at 2 missed 3 to 7.
        let (entries, missed) = hub.read_after(2, 10);
        assert_eq!(missed, 5);
        let cursors: Vec<u64> = entries.iter().map(|(cursor, _)| *cursor).collect();
        assert_eq!(cursors, vec![8, 9, 10]);
        // A reader at 7 missed nothing, and one at 6 one.
        assert_eq!(hub.read_after(7, 10).1, 0);
        assert_eq!(hub.read_after(6, 10).1, 1);
        // What was missed is told with the entries or without them.
        assert_eq!(hub.read_after(0, 0), (vec![], 7));
    }

    #[test]
    fn a_cursor_the_hub_never_gave_is_answered_as_the_latest_is() {
        let hub = NotificationHub::new(3);
        hub.notify(numbered(1));
        assert_eq!(hub.read_after(900, 10), (vec![], 0));
        assert_eq!(hub.read_after(u64::MAX, 10), (vec![], 0));
    }

    #[test]
    fn a_hub_of_no_capacity_keeps_one_notification() {
        let hub = NotificationHub::new(0);
        hub.notify(numbered(1));
        hub.notify(numbered(2));
        let (entries, missed) = hub.read_after(0, 10);
        assert_eq!(missed, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, 2);
    }

    #[test]
    fn the_payload_bound_lets_the_oldest_go_and_keeps_the_newest() {
        let hub = NotificationHub::with_payload_bound(100, 250);
        hub.notify(carrying(1, 100));
        hub.notify(carrying(2, 100));
        // 200 bytes: both are kept.
        assert_eq!(hub.read_after(0, 10).0.len(), 2);
        hub.notify(carrying(3, 100));
        // 300 would be over: the oldest went.
        let (entries, missed) = hub.read_after(0, 10);
        assert_eq!(missed, 1);
        let cursors: Vec<u64> = entries.iter().map(|(cursor, _)| *cursor).collect();
        assert_eq!(cursors, vec![2, 3]);
        // One notification larger than the bound is kept all the same,
        // alone.
        hub.notify(carrying(4, 1_000));
        let (entries, missed) = hub.read_after(0, 10);
        assert_eq!(missed, 3);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, 4);
        // Notifications without a payload count for nothing.
        for n in 5..=9 {
            hub.notify(numbered(n));
        }
        assert_eq!(hub.read_after(4, 10).0.len(), 5);
        assert_eq!(hub.read_after(3, 10).1, 1);
    }

    #[test]
    fn the_default_payload_bound_is_that_of_a_few_hundred_largest_messages() {
        // Stated so that a change of the constant is a change of a test.
        assert_eq!(DEFAULT_RING_PAYLOAD_BYTES, 67_108_864);
    }

    #[test]
    fn a_waiter_is_woken_by_each_notification_with_the_latest_cursor() {
        let hub = NotificationHub::new(4);
        let mut wake = hub.wake();
        assert!(!wake.has_changed().expect("the hub lives"));
        hub.notify(numbered(1));
        assert!(wake.has_changed().expect("the hub lives"));
        assert_eq!(*wake.borrow_and_update(), 1);
        assert!(!wake.has_changed().expect("the hub lives"));
        hub.notify(numbered(2));
        hub.notify(numbered(3));
        assert_eq!(*wake.borrow_and_update(), 3);
    }

    #[test]
    fn the_topics_of_ended_catch_up_rounds_are_remembered_once_each() {
        let hub = NotificationHub::new(1);
        hub.notify(caught_up(3));
        hub.notify(numbered(1));
        hub.notify(caught_up(2));
        hub.notify(caught_up(3));
        // The ring kept one notification; the topics are kept apart.
        assert_eq!(
            hub.caught_up().into_iter().collect::<Vec<_>>(),
            vec![TopicId::from_id([2; 32]), TopicId::from_id([3; 32])]
        );
    }

    #[test]
    fn two_hubs_draw_two_sessions() {
        // Eight random bytes: equal by chance once in 2^64.
        assert_ne!(
            NotificationHub::new(1).session(),
            NotificationHub::new(1).session()
        );
        let hub = NotificationHub::new(1);
        assert_eq!(hub.session(), hub.session());
    }

    /// One step of a run of the property below.
    #[derive(Clone, Debug)]
    enum Step {
        /// The node tells a notification with this many payload bytes;
        /// `None` is one without a payload.
        Notify(Option<usize>),
        /// The reader reads, this many entries at the most.
        Read(usize),
        /// Somebody reads once from this cursor, this many at the most.
        Probe(u64, usize),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            4 => prop_oneof![Just(None), (0usize..120).prop_map(Some)].prop_map(Step::Notify),
            2 => (0usize..6).prop_map(Step::Read),
            1 => (0u64..80, 0usize..6).prop_map(|(after, max)| Step::Probe(after, max)),
        ]
    }

    /// What a hub with these bounds keeps of the notifications told so
    /// far, whose payload bytes are `told`: the cursor of the oldest.
    /// Stated apart from the hub: the longest tail of them that is within
    /// both bounds, and one notification at the least.
    fn oldest_kept(told: &[usize], capacity: usize, max_payload_bytes: usize) -> u64 {
        let mut kept = 0usize;
        let mut bytes = 0usize;
        for size in told.iter().rev() {
            let fits = kept < capacity.max(1) && bytes + size <= max_payload_bytes;
            if kept > 0 && !fits {
                break;
            }
            kept += 1;
            bytes += size;
        }
        u64::try_from(told.len() - kept).expect("small") + 1
    }

    proptest! {
        // Whatever the node tells and however the reader reads: the
        // cursors it is handed rise by one from one entry to the next,
        // each entry is the notification that was told under that
        // cursor, none is handed twice, and when the ring let entries go
        // before the reader came for them it is told how many, exactly.
        // At the end the reader has seen or been told missing every
        // notification there was.
        #[test]
        fn a_reader_sees_each_notification_once_in_order_or_its_exact_count_as_missed(
            capacity in 0usize..9,
            max_payload_bytes in prop_oneof![Just(usize::MAX), 0usize..400],
            steps in proptest::collection::vec(step(), 0..120),
        ) {
            let hub = NotificationHub::with_payload_bound(capacity, max_payload_bytes);
            // The payload bytes of each notification told, by cursor less one.
            let mut told: Vec<usize> = Vec::new();
            // The reader: the cursor it has read up to, how many it saw
            // and how many it was told it missed.
            let mut at = 0u64;
            let mut seen = 0u64;
            let mut missed_in_all = 0u64;

            let check = |after: u64,
                             max: usize,
                             told: &[usize]|
             -> Result<(u64, u64, u64), TestCaseError> {
                let latest = u64::try_from(told.len()).expect("small");
                let oldest = oldest_kept(told, capacity, max_payload_bytes);
                let (entries, missed) = hub.read_after(after, max);
                let wanted = after.min(latest) + 1;
                prop_assert_eq!(missed, oldest.saturating_sub(wanted), "the count missed");
                let first = wanted.max(oldest);
                let available = (latest + 1).saturating_sub(first);
                let expected = available.min(u64::try_from(max).expect("small"));
                prop_assert_eq!(u64::try_from(entries.len()).expect("small"), expected);
                for (offset, (cursor, notification)) in entries.iter().enumerate() {
                    let expected = first + u64::try_from(offset).expect("small");
                    prop_assert_eq!(*cursor, expected, "cursors rise by one");
                    prop_assert_eq!(number_of(notification), expected, "the entry of its cursor");
                }
                let last = entries.last().map_or(after.min(latest) + missed, |(cursor, _)| *cursor);
                Ok((last, expected, missed))
            };

            for step in steps {
                match step {
                    Step::Notify(size) => {
                        let n = u64::try_from(told.len()).expect("small") + 1;
                        match size {
                            Some(len) => hub.notify(carrying(n, len)),
                            None => hub.notify(numbered(n)),
                        }
                        told.push(size.unwrap_or(0));
                        prop_assert_eq!(hub.latest_cursor(), n);
                    }
                    Step::Read(max) => {
                        let (last, read, missed) = check(at, max, &told)?;
                        prop_assert!(last >= at, "a reader never goes back");
                        // What lies between where the reader was and
                        // where it is now was seen or missed, all of it.
                        prop_assert_eq!(last - at, read + missed);
                        at = last;
                        seen += read;
                        missed_in_all += missed;
                    }
                    Step::Probe(after, max) => {
                        check(after, max, &told)?;
                    }
                }
            }
            // The reader reads to the end.
            loop {
                let (last, read, missed) = check(at, 3, &told)?;
                prop_assert_eq!(last - at, read + missed);
                at = last;
                seen += read;
                missed_in_all += missed;
                if read == 0 && missed == 0 {
                    break;
                }
            }
            let latest = u64::try_from(told.len()).expect("small");
            prop_assert_eq!(at, latest);
            prop_assert_eq!(seen + missed_in_all, latest);
        }
    }
}
