//! The published messages that wait on one session, by topic (ADR 0074).
//!
//! Each topic has a queue of its own, and the writer takes from them in
//! turn by bytes, so that a topic with much to send does not hold up
//! another. Each topic is paced at the rate at which nodes accept its
//! messages: what goes beyond that would be refused by the peer, or would
//! use up what the peer lets the session send.
//!
//! The first messages a second of every restricted topic are taken before
//! all others ([`PRIORITY_RATE_BYTES`]). An alert is small and fits; a
//! topic that sends more waits its turn with the rest of it. What went
//! first counts for the topic's turn, by as much as may go first at once
//! at the most: the others catch up on that, and not on all the alerts a
//! topic sent while they had nothing to send.
//!
//! All queues have one bound together, on their messages and on their
//! bytes. A message that finds no room pushes out the oldest of the topic
//! that has the most of what ran out. So a flood of tiny messages pushes
//! out its own, and not the few large ones of another topic.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use super::limits::{QueueBound, Rate, TokenBucket};
use crate::network::TopicFlow;
use crate::recovery::{PRIORITY_BURST_BYTES, PRIORITY_RATE_BYTES, STORED_OVERHEAD_BYTES};
use crate::topic::TopicId;

/// The topic of a published message and how its messages are written. A
/// message whose topic has no budget is written as it comes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DataTopic {
    pub(crate) topic: TopicId,
    pub(crate) flow: Option<TopicFlow>,
}

/// The messages of one topic that wait, and what the topic may send now.
struct TopicQueue {
    topic: Option<Arc<DataTopic>>,
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    /// How much the topic was written, against the other topics: the
    /// lowest is next. Never more than [`PRIORITY_BURST_BYTES`] and one
    /// message ahead of the queue's.
    turn: u64,
    pace: Option<TokenBucket>,
    priority: Option<TokenBucket>,
}

impl TopicQueue {
    fn new(topic: Option<Arc<DataTopic>>, now_ms: u64) -> Self {
        let flow = topic.as_ref().and_then(|topic| topic.flow);
        let full = |burst, refill| TokenBucket::new(Rate::per_second(burst, refill), now_ms);
        Self {
            topic,
            frames: VecDeque::new(),
            bytes: 0,
            turn: 0,
            pace: flow.map(|flow| full(flow.burst, flow.rate)),
            priority: flow
                .filter(|flow| flow.restricted)
                .map(|_| full(PRIORITY_BURST_BYTES, PRIORITY_RATE_BYTES)),
        }
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let payload = self.frames.pop_front()?;
        self.bytes = self.bytes.saturating_sub(payload.len());
        Some(payload)
    }

    /// What the topic's next message costs.
    fn next_cost(&self) -> Option<u64> {
        self.frames.front().map(|payload| cost(payload.len()))
    }

    /// Whether nothing would be lost by forgetting the topic.
    fn is_idle(&mut self, now_ms: u64) -> bool {
        let full = |bucket: &mut Option<TokenBucket>| {
            bucket.as_mut().is_none_or(|bucket| bucket.is_full(now_ms))
        };
        self.frames.is_empty() && full(&mut self.pace) && full(&mut self.priority)
    }
}

/// What a message of `len` bytes costs: its bytes, and at least what a
/// message without a payload counts for at the acceptance point. So the
/// rate of a topic bounds how many messages it writes, too.
fn cost(len: usize) -> u64 {
    u64::try_from(len)
        .unwrap_or(u64::MAX)
        .max(STORED_OVERHEAD_BYTES)
}

/// What the writer finds among the published messages.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NextData {
    Payload(Vec<u8>),
    Nothing,
    /// Every topic that has a message waiting has to wait for its pace,
    /// the first of them for so many milliseconds.
    Paced(u64),
}

/// The published messages that wait on one session.
#[derive(Default)]
pub(super) struct DataQueue {
    topics: BTreeMap<Option<TopicId>, TopicQueue>,
    frames: usize,
    bytes: usize,
    /// The turn of the topic written last: a topic that had nothing
    /// waiting begins there, and not with what it did not send before.
    turn: u64,
}

impl DataQueue {
    fn has_room(&self, len: usize, bound: QueueBound) -> bool {
        self.frames < bound.frames
            && self
                .bytes
                .checked_add(len)
                .is_some_and(|bytes| bytes <= bound.bytes)
    }

    /// Adds `payload`, and makes room for it within `bound`. Returns how
    /// many messages were dropped for that. An empty queue takes the
    /// payload whatever the bound says.
    pub(super) fn push(
        &mut self,
        topic: Option<Arc<DataTopic>>,
        payload: Vec<u8>,
        bound: QueueBound,
        now_ms: u64,
    ) -> usize {
        let mut evicted = 0usize;
        while !self.has_room(payload.len(), bound) && self.evict(bound) {
            evicted = evicted.saturating_add(1);
        }
        let key = topic.as_ref().map(|topic| topic.topic.clone());
        if !self.topics.contains_key(&key) {
            self.topics.retain(|_, queue| !queue.is_idle(now_ms));
        }
        let turn = self.turn;
        let queue = self
            .topics
            .entry(key)
            .or_insert_with(|| TopicQueue::new(topic.clone(), now_ms));
        if queue.topic != topic {
            // The topic's budget or its policy is another than before.
            let waiting = std::mem::take(&mut queue.frames);
            *queue = TopicQueue {
                frames: waiting,
                bytes: queue.bytes,
                turn: queue.turn,
                ..TopicQueue::new(topic, now_ms)
            };
        }
        if queue.frames.is_empty() {
            queue.turn = queue.turn.max(turn);
        }
        queue.bytes = queue.bytes.saturating_add(payload.len());
        self.frames = self.frames.saturating_add(1);
        self.bytes = self.bytes.saturating_add(payload.len());
        queue.frames.push_back(payload);
        evicted
    }

    /// Drops the oldest message of the topic with the most messages
    /// waiting when there are as many as `bound` has room for, and of the
    /// one with the most bytes otherwise. `false` when none waits.
    fn evict(&mut self, bound: QueueBound) -> bool {
        let by_number = self.frames >= bound.frames;
        let fullest = self
            .topics
            .values_mut()
            .filter(|queue| !queue.frames.is_empty())
            .max_by_key(|queue| {
                if by_number {
                    queue.frames.len()
                } else {
                    queue.bytes
                }
            });
        let Some(payload) = fullest.and_then(TopicQueue::pop) else {
            return false;
        };
        self.forget(payload.len());
        true
    }

    fn forget(&mut self, len: usize) {
        self.frames = self.frames.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(len);
    }

    /// The next message to write. Without `paced` no topic waits for its
    /// pace: the session is closing and writes what waits.
    pub(super) fn take(&mut self, now_ms: u64, paced: bool) -> NextData {
        let waiting = |queue: &&mut TopicQueue| !queue.frames.is_empty();
        let mut first: Option<(bool, &mut TopicQueue)> = None;
        let mut soonest: Option<u64> = None;
        for queue in self.topics.values_mut().filter(waiting) {
            let Some(cost) = queue.next_cost() else {
                continue;
            };
            let wait_of = |bucket: &mut TokenBucket| bucket.wait(cost, now_ms);
            let priority = queue.priority.as_mut().is_some_and(|b| wait_of(b) == 0);
            let wait = match &mut queue.pace {
                Some(pace) if paced && !priority => wait_of(pace),
                _ => 0,
            };
            if wait > 0 {
                soonest = Some(soonest.map_or(wait, |soonest| soonest.min(wait)));
                continue;
            }
            let before = first.as_ref().is_none_or(|(first_priority, first)| {
                (!priority, queue.turn) < (!first_priority, first.turn)
            });
            if before {
                first = Some((priority, queue));
            }
        }
        let Some((priority, queue)) = first else {
            return soonest.map_or(NextData::Nothing, NextData::Paced);
        };
        let Some(payload) = queue.pop() else {
            return NextData::Nothing;
        };
        let cost = cost(payload.len());
        if let Some(bucket) = queue.priority.as_mut().filter(|_| priority) {
            bucket.drain(cost, now_ms);
        }
        if let Some(pace) = &mut queue.pace {
            pace.drain(cost, now_ms);
        }
        let turn = queue.turn;
        let after = turn.saturating_add(cost);
        if priority {
            // What goes first is not a turn: it does not move the others',
            // and is held against the topic only so far.
            let most = self.turn.saturating_add(PRIORITY_BURST_BYTES);
            queue.turn = after.min(most).max(turn);
        } else {
            queue.turn = after;
            self.turn = self.turn.max(turn);
        }
        self.forget(payload.len());
        NextData::Payload(payload)
    }

    /// Takes every message out: topic by topic, each oldest first.
    pub(super) fn drain(&mut self) -> Vec<(Option<Arc<DataTopic>>, Vec<u8>)> {
        let mut all = Vec::with_capacity(self.frames);
        for (_, queue) in std::mem::take(&mut self.topics) {
            let topic = queue.topic;
            all.extend(queue.frames.into_iter().map(|p| (topic.clone(), p)));
        }
        self.frames = 0;
        self.bytes = 0;
        all
    }

    /// How many messages wait, and their bytes.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> (usize, usize) {
        (self.frames, self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{DataQueue, DataTopic, NextData};
    use crate::network::tcp::limits::QueueBound;
    use crate::network::TopicFlow;
    use crate::topic::TopicId;

    const WIDE: QueueBound = QueueBound {
        frames: 10_000,
        bytes: 100_000_000,
    };

    fn topic(n: u8, restricted: bool) -> Arc<DataTopic> {
        Arc::new(DataTopic {
            topic: TopicId::from_id([n; 32]),
            flow: Some(TopicFlow {
                rate: 262_144,
                burst: 1_048_576,
                restricted,
            }),
        })
    }

    /// A message of `len` bytes that says whose it is.
    fn of(n: u8, len: usize) -> Vec<u8> {
        vec![n; len]
    }

    /// Whose messages are written at `now_ms`, in order.
    fn written(queue: &mut DataQueue, now_ms: u64) -> Vec<usize> {
        std::iter::from_fn(|| match queue.take(now_ms, true) {
            NextData::Payload(payload) => Some(usize::from(payload[0])),
            NextData::Nothing | NextData::Paced(_) => None,
        })
        .collect()
    }

    #[test]
    fn topics_take_turns_by_bytes() {
        let mut queue = DataQueue::default();
        for _ in 0..4 {
            queue.push(Some(topic(1, false)), of(1, 10_000), WIDE, 0);
        }
        for _ in 0..8 {
            queue.push(Some(topic(2, false)), of(2, 5_000), WIDE, 0);
        }
        let order = written(&mut queue, 0);
        // After every six messages each topic has written 20,000 bytes.
        for part in order.chunks(6) {
            assert_eq!(part.iter().filter(|n| **n == 1).count(), 2, "{order:?}");
        }
    }

    // A topic that was quiet takes its turn at once, and has not saved up
    // turns: the topic that was busy meanwhile is not made to wait for it.
    #[test]
    fn a_topic_that_was_quiet_has_no_turns_saved_up() {
        let mut queue = DataQueue::default();
        for _ in 0..40 {
            queue.push(Some(topic(1, false)), of(1, 10_000), WIDE, 0);
        }
        for _ in 0..20 {
            assert!(matches!(queue.take(0, true), NextData::Payload(_)));
        }
        for _ in 0..20 {
            queue.push(Some(topic(2, false)), of(2, 10_000), WIDE, 0);
        }
        let order = written(&mut queue, 0);
        assert!(order[..2].contains(&2) && order[..3].contains(&1));
        assert_eq!(order[..10].iter().filter(|n| **n == 2).count(), 5);
    }

    #[test]
    fn a_topic_is_written_at_its_rate_after_its_burst() {
        let mut queue = DataQueue::default();
        for _ in 0..40 {
            queue.push(Some(topic(1, false)), of(1, 65_536), WIDE, 0);
        }
        assert_eq!(written(&mut queue, 0).len(), 16, "the burst");
        assert_eq!(queue.take(0, true), NextData::Paced(250));
        assert_eq!(queue.take(249, true), NextData::Paced(1));
        assert_eq!(written(&mut queue, 1_000).len(), 4, "a second's rate");
        // Another topic is not held up meanwhile.
        queue.push(Some(topic(2, false)), of(2, 65_536), WIDE, 1_000);
        assert_eq!(written(&mut queue, 1_000), [2]);
        // A session that closes writes what waits.
        let mut rest = 0;
        while let NextData::Payload(_) = queue.take(1_000, false) {
            rest += 1;
        }
        assert_eq!(rest, 20);
    }

    #[test]
    fn a_small_message_of_a_restricted_topic_is_written_before_all_others() {
        let mut queue = DataQueue::default();
        for _ in 0..30 {
            queue.push(Some(topic(1, false)), of(1, 30_000), WIDE, 0);
        }
        queue.push(Some(topic(2, true)), of(2, 400), WIDE, 0);
        assert_eq!(written(&mut queue, 0)[0], 2);
    }

    // The lane holds 128 KiB at once and regains 16 KiB a second. What a
    // restricted topic sends beyond that takes turns like any other.
    #[test]
    fn a_restricted_topic_that_sends_much_is_not_written_first() {
        let mut queue = DataQueue::default();
        for _ in 0..12 {
            queue.push(Some(topic(1, false)), of(1, 32_768), WIDE, 0);
            queue.push(Some(topic(2, true)), of(2, 32_768), WIDE, 0);
        }
        let order = written(&mut queue, 0);
        assert_eq!(order[..4], [2, 2, 2, 2]);
        assert!(order[4..12].contains(&1));
        let mine = order[4..].iter().position(|n| *n == 2);
        assert_eq!(mine, Some(5), "the other catches up first: {order:?}");
    }

    #[test]
    fn a_full_queue_drops_the_oldest_of_the_topic_with_the_most_bytes() {
        let bound = QueueBound {
            frames: 100,
            bytes: 1_000,
        };
        let mut queue = DataQueue::default();
        assert_eq!(queue.push(Some(topic(2, false)), of(2, 100), bound, 0), 0);
        assert_eq!(queue.push(Some(topic(1, false)), of(11, 450), bound, 0), 0);
        assert_eq!(queue.push(Some(topic(1, false)), of(12, 450), bound, 0), 0);
        assert_eq!(queue.push(Some(topic(2, false)), of(2, 100), bound, 0), 1);
        assert_eq!(queue.waiting(), (3, 650));
        let left: Vec<u8> = queue.drain().iter().map(|(_, p)| p[0]).collect();
        assert_eq!(left, [12, 2, 2], "the first of topic 1 went");
    }

    // Many tiny messages leave no room for one more by their number, and
    // hold few bytes. They push out each other, and not the few large
    // messages of another topic, which hold more bytes.
    #[test]
    fn many_tiny_messages_push_out_each_other() {
        let bound = QueueBound {
            frames: 100,
            bytes: 1_000_000,
        };
        let mut queue = DataQueue::default();
        for _ in 0..5 {
            queue.push(Some(topic(2, true)), of(2, 60_000), bound, 0);
        }
        let mut evicted = 0;
        for _ in 0..1_000 {
            evicted += queue.push(Some(topic(1, false)), of(1, 200), bound, 0);
        }
        assert_eq!((evicted, queue.waiting().0), (905, 100));
        // And the other way round: few large ones push out each other, and
        // not the many tiny ones.
        for _ in 0..1_000 {
            queue.push(Some(topic(3, false)), of(3, 60_000), bound, 0);
        }
        let mut left: BTreeMap<u8, usize> = BTreeMap::new();
        for (_, payload) in queue.drain() {
            *left.entry(payload[0]).or_default() += 1;
        }
        assert_eq!(left[&2], 5, "{left:?}");
        assert!(left[&1] >= 80, "{left:?}");
    }

    // A restricted topic that sent small alerts for a day, all of them
    // first, while nobody else had anything to send. Then both topics have
    // much to send: the other catches up on what the lane holds at once,
    // and they take turns from there on.
    #[test]
    fn what_went_first_long_ago_is_not_held_against_a_topic() {
        const LANE: usize = 131_072;
        let after_alerts = |alerts: u64| {
            let mut queue = DataQueue::default();
            let mut now = 0;
            for _ in 0..alerts {
                now += 100;
                queue.push(Some(topic(2, true)), of(2, 1_000), WIDE, now);
                assert_eq!(written(&mut queue, now), [2]);
            }
            for _ in 0..30 {
                queue.push(Some(topic(1, false)), of(1, 20_000), WIDE, now);
                queue.push(Some(topic(2, true)), of(2, 20_000), WIDE, now);
            }
            // The first thirty of them, as a slow connection takes them.
            let mut of_the_second = Vec::new();
            while of_the_second.len() < 30 {
                match queue.take(now, true) {
                    NextData::Payload(payload) => of_the_second.push(payload[0] == 2),
                    NextData::Paced(wait) => now += wait,
                    NextData::Nothing => unreachable!("much waits"),
                }
            }
            of_the_second.iter().filter(|second| **second).count() * 20_000
        };
        let least = 300_000 - LANE / 2 - 20_000;
        for alerts in [0, 100, 1_000, 20_000] {
            let mine = after_alerts(alerts);
            assert!(mine >= least, "{mine} of 600,000 after {alerts} alerts");
        }
    }

    #[test]
    fn what_is_drained_keeps_its_topic_and_a_quiet_topic_is_forgotten() {
        let mut queue = DataQueue::default();
        queue.push(Some(topic(1, true)), of(1, 10), WIDE, 0);
        assert_eq!(queue.drain(), [(Some(topic(1, true)), of(1, 10))]);
        assert_eq!(queue.waiting(), (0, 0));

        for n in 0..=200 {
            // By a minute later the topic before has all its pace back.
            let now = u64::from(n) * 60_000;
            queue.push(Some(topic(n, false)), of(n, 10), WIDE, now);
            assert_eq!(written(&mut queue, now), [usize::from(n)]);
        }
        assert_eq!(queue.topics.len(), 1);
    }

    proptest! {
        // Whatever is offered and taken: the queue stays within its bound,
        // each topic is written in the order offered, and no faster than
        // its rate and its burst with those of the priority lane.
        #[test]
        fn the_queue_keeps_its_bound_each_topics_order_and_its_pace(
            steps in proptest::collection::vec(
                (0u8..4, 1usize..70_000, 0u64..300, 0usize..4),
                1..200,
            ),
        ) {
            let bound = QueueBound { frames: 20, bytes: 400_000 };
            let mut queue = DataQueue::default();
            let mut now = 0u64;
            let mut last: BTreeMap<u8, u32> = BTreeMap::new();
            let mut bytes: BTreeMap<u8, u64> = BTreeMap::new();
            for (number, (n, len, passed, takes)) in (0u32..).zip(steps) {
                now += passed;
                let mut payload = vec![n; len + 5];
                payload[1..5].copy_from_slice(&number.to_be_bytes());
                queue.push(Some(topic(n, n < 2)), payload, bound, now);
                let (frames, held) = queue.waiting();
                prop_assert!(frames <= bound.frames && held <= bound.bytes);
                for _ in 0..takes {
                    let NextData::Payload(payload) = queue.take(now, true) else {
                        break;
                    };
                    let n = payload[0];
                    let number = u32::from_be_bytes(payload[1..5].try_into().expect("four"));
                    let before = last.insert(n, number);
                    prop_assert!(before.is_none_or(|before| before < number));
                    let written = bytes.entry(n).or_default();
                    *written += u64::try_from(payload.len()).expect("small");
                    let most = (1_048_576 + 131_072) * 1_000 + now * (262_144 + 16_384);
                    prop_assert!(*written * 1_000 <= most);
                }
            }
        }
    }
}
