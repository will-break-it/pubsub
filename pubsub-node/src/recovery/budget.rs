//! What a node accepts of one topic, over all its publishers (ADR 0074).
//!
//! Each publisher of a topic has an acceptance allowance of its own, on
//! its stream's track. This is the bound on their sum: without it as many
//! publishers as there are registrations could each stay within their own
//! and together fill every session the node has.
//!
//! # What a message is taken from
//!
//! What a message is to the budget is its [`Claim`].
//!
//! - **A new message on a restricted topic.** Half of the budget is
//!   divided equally among the publishers the topic lists. A message is
//!   taken from its publisher's share if the share covers it, and from
//!   the other half, which all of them have in common, if not. So a
//!   publisher that stays within its share is accepted whatever the
//!   others send.
//! - **A new message on an open topic.** Anyone with a registration could
//!   thin a share out, so there is none: all publishers draw on the whole
//!   budget. What is above half of it anyone may use; of the other half
//!   one publisher has an eighth at once, and an eighth of what the budget
//!   regains. So a publisher that sends much on a quiet topic is heard,
//!   and it takes eight of them to use up what is left for the others.
//! - **An old message nobody asked for.** A link brought it, and the node
//!   knows it to be of its stream's past. It is taken only from what is
//!   above half of what the publishers have in common, and never from a
//!   share: a peer that sends old messages again takes nothing from the
//!   new ones.
//! - **What the node asked for.** It has an allowance of its own beside
//!   the budget, a quarter of it, and what is above half of the common
//!   part. The node asks for as much as these cover
//!   ([`TopicBudget::leave`]), and the request takes at once what its
//!   answer may count for ([`TopicBudget::hold`]). The answer is then
//!   taken whatever is left, and what it did not use goes back
//!   ([`TopicBudget::settle`]). So nothing is fetched to be thrown away;
//!   new messages do not stop recovery, nor recovery new messages; and a
//!   peer that does not answer has cost what one answer costs, which the
//!   allowance regains while the request is pending.
//! - **Evidence.** The first message in an epoch that shows a publisher
//!   to have published two contents at one position is taken whatever is
//!   left. The position is filled, so the node would not ask for the
//!   message later: refused here, the double publication would stay
//!   unseen, and a publisher could see to that with a flood.
//! - **A publication made at the node** draws on nothing.
//!
//! A budget is looked at before a message's signature is verified, and
//! charged only once the message is accepted: nobody uses up the share of
//! a publisher with messages the publisher did not sign.

use std::collections::BTreeMap;

use super::types::Tick;
use super::{LARGEST_ACCOUNTED_BYTES, LARGEST_ANSWER_BYTES, MAX_RANGE_LEN};
use crate::message::PublisherId;

/// The capacity of an allowance and what it regains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BucketRate {
    /// The bytes it holds at most.
    pub(crate) capacity: u64,
    /// The bytes it regains per tick.
    pub(crate) refill: u64,
}

impl BucketRate {
    /// Both, together.
    fn and(self, other: Self) -> Self {
        Self {
            capacity: self.capacity.saturating_add(other.capacity),
            refill: self.refill.saturating_add(other.refill),
        }
    }

    /// So many of it.
    fn times(self, count: u64) -> Self {
        Self {
            capacity: self.capacity.saturating_mul(count),
            refill: self.refill.saturating_mul(count),
        }
    }
}

/// An acceptance allowance: bytes that may still be accepted, regained
/// per tick up to a capacity.
///
/// The rate is not kept here but given with every use: what a publisher's
/// share is depends on how many publishers its topic lists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RateBucket {
    /// The bytes left at tick `at`.
    tokens: u64,
    at: Tick,
}

impl RateBucket {
    pub(crate) const fn full(now: Tick, rate: BucketRate) -> Self {
        Self {
            tokens: rate.capacity,
            at: now,
        }
    }

    /// The bytes that may be accepted at `now`.
    pub(crate) fn available(&self, now: Tick, rate: BucketRate) -> u64 {
        let regained = now.saturating_sub(self.at).saturating_mul(rate.refill);
        self.tokens.saturating_add(regained).min(rate.capacity)
    }

    /// Take `bytes` from the allowance, down to nothing.
    pub(crate) fn take(&mut self, now: Tick, rate: BucketRate, bytes: u64) {
        self.take_above(now, rate, 0, bytes);
    }

    /// Take `bytes` from the allowance, down to `floor`. Returns how many
    /// it did not cover.
    fn take_above(&mut self, now: Tick, rate: BucketRate, floor: u64, bytes: u64) -> u64 {
        let left = self.available(now, rate);
        let taken = left.saturating_sub(floor).min(bytes);
        self.tokens = left.saturating_sub(taken);
        self.at = self.at.max(now);
        bytes.saturating_sub(taken)
    }

    /// Give back `bytes` that were taken and not used: the allowance never
    /// holds more than its capacity for it.
    fn give_back(&mut self, now: Tick, rate: BucketRate, bytes: u64) {
        let left = self.available(now, rate);
        self.tokens = left.saturating_add(bytes).min(rate.capacity);
        self.at = self.at.max(now);
    }
}

/// Who may publish on a topic, as far as its budget depends on it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Publishers {
    /// The topic is open.
    Open,
    /// The topic lists so many.
    Listed(usize),
}

/// Once half of an open topic's budget is used, one publisher may have
/// one part in so many of the other half, and of what the budget regains.
const OPEN_PUBLISHER_PART: u64 = 8;

/// What the node may ask for on a topic, beside the topic's budget: one
/// part in so many of it.
const RECOVERY_PART: u64 = 4;

/// The budget of a topic, divided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TopicRates {
    /// What all publishers have in common.
    pub(crate) common: BucketRate,
    /// Of a restricted topic the share of each publisher, of an open one
    /// what is one publisher's when more than half is used.
    pub(crate) publisher: BucketRate,
    /// What the node may ask for, beside the budget.
    pub(crate) recovery: BucketRate,
    /// How many shares of `publisher` there are beside the common part.
    /// None on an open topic, where `publisher` is a bound within it.
    shares: Option<u64>,
}

impl TopicRates {
    /// The budget `whole` of a topic with these publishers. What is one
    /// publisher's holds a message of the largest size at once, and what
    /// the node may ask for the largest answer.
    pub(crate) fn of(whole: BucketRate, publishers: Publishers) -> Self {
        let part = |of: BucketRate, parts: u64, least: u64| BucketRate {
            capacity: of
                .capacity
                .checked_div(parts)
                .unwrap_or_default()
                .max(least),
            refill: of.refill.checked_div(parts).unwrap_or_default().max(1),
        };
        let recovery = part(whole, RECOVERY_PART, LARGEST_ANSWER_BYTES);
        let half_of_burst = whole.capacity / 2;
        match publishers {
            Publishers::Open => {
                let lower_half = BucketRate {
                    capacity: half_of_burst,
                    ..whole
                };
                Self {
                    common: whole,
                    publisher: part(lower_half, OPEN_PUBLISHER_PART, LARGEST_ACCOUNTED_BYTES),
                    recovery,
                    shares: None,
                }
            }
            Publishers::Listed(count) => {
                let half = BucketRate {
                    capacity: half_of_burst,
                    refill: whole.refill / 2,
                };
                let count = u64::try_from(count).unwrap_or(u64::MAX);
                Self {
                    common: half,
                    publisher: part(half, count, LARGEST_ACCOUNTED_BYTES),
                    recovery,
                    shares: Some(count),
                }
            }
        }
    }

    /// Everything the node may take of the topic: at once, and in a tick
    /// for as long as it goes on. That is what a peer has to be written
    /// of it, and what a session has to be let bring.
    pub(crate) fn total(&self) -> BucketRate {
        self.common
            .and(self.recovery)
            .and(self.publisher.times(self.shares.unwrap_or(0)))
    }

    /// What is above this of the common part is there for what can wait,
    /// too: an old message, an answer, and a publisher of an open topic
    /// beyond its part.
    fn kept(&self) -> u64 {
        self.common.capacity / 2
    }

    /// What is taken from what is one publisher's: its share, or its part
    /// of an open topic's budget, and then from that budget as well.
    fn publishers(&self) -> Draw {
        if self.shares.is_some() {
            Draw::Share
        } else {
            Draw::Both
        }
    }
}

/// What a message is to the budget of its topic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Claim {
    /// A link brought it, and it may be its stream's present.
    Live,
    /// A link brought it, nobody asked for it, and the node knows it to
    /// be of its stream's past.
    Past,
    /// A catch-up round brought it: the newest message a peer holds of
    /// its publisher.
    Head,
    /// It is of a missing range the node asked for.
    Asked,
    /// It is the first in the epoch that shows its publisher to have
    /// published two contents at one position.
    Evidence,
}

/// What an accepted message is taken from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Draw {
    /// The share of its publisher.
    Share,
    /// What the publishers have in common.
    Common,
    /// The whole of an open topic's budget, and its publisher's part of
    /// it.
    Both,
    /// What the node may ask for, and where that does not cover it the
    /// upper half of the common part.
    Recovery,
    /// What the request for it holds.
    Request,
}

/// How much of a stream the node may ask for now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Leave {
    /// So many messages at the most, each of which may count for `each`
    /// bytes.
    Messages {
        /// How many: one at the least.
        most: u64,
        /// What the largest message of the publisher counts for.
        each: u64,
    },
    /// None of this stream.
    NotStream,
    /// None of any stream of its topic.
    NotTopic,
}

/// What a request for a missing range has taken from the budget of its
/// topic: from what the node may ask for and the upper half of the common
/// part, or else from what is its publisher's.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Held {
    /// Of what the node may ask for.
    recovery: u64,
    /// Of the upper half of the common part, what the first did not
    /// cover.
    common: u64,
    /// Of what is its publisher's. On an open topic that is a part of the
    /// common part, and was taken there as well.
    publisher: u64,
}

impl Held {
    /// What the messages of the answer may count for together.
    pub(crate) fn bytes(&self) -> u64 {
        self.recovery
            .saturating_add(self.common)
            .saturating_add(self.publisher)
    }
}

/// What is left of the budget of one topic, and what was refused for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TopicBudget {
    common: RateBucket,
    recovery: RateBucket,
    /// The allowances that are not full. One that is missing is full.
    publishers: BTreeMap<PublisherId, RateBucket>,
    /// How many new messages were refused because the budget did not
    /// cover them.
    pub(crate) refused_messages: u64,
    /// Their accounted bytes.
    pub(crate) refused_bytes: u64,
    /// When the last of them was, until [`refusals_ended`](Self::refusals_ended)
    /// has said that there are no more.
    refused_at: Option<Tick>,
}

impl TopicBudget {
    pub(crate) fn full(now: Tick, rates: &TopicRates) -> Self {
        Self {
            common: RateBucket::full(now, rates.common),
            recovery: RateBucket::full(now, rates.recovery),
            publishers: BTreeMap::new(),
            refused_messages: 0,
            refused_bytes: 0,
            refused_at: None,
        }
    }

    /// What is left at `now` of what is one publisher's.
    fn own(&self, now: Tick, rates: &TopicRates, publisher: &PublisherId) -> u64 {
        self.publishers
            .get(publisher)
            .map_or(rates.publisher.capacity, |bucket| {
                bucket.available(now, rates.publisher)
            })
    }

    /// What a message of `publisher` accounted at `bytes` is taken from
    /// at `now`; `None` if the budget does not cover it.
    pub(crate) fn draw(
        &self,
        now: Tick,
        rates: &TopicRates,
        publisher: &PublisherId,
        bytes: u64,
        claim: Claim,
    ) -> Option<Draw> {
        let common = self.common.available(now, rates.common);
        let spare = common.saturating_sub(rates.kept()) >= bytes;
        let own = || self.own(now, rates, publisher) >= bytes;
        let restricted = rates.shares.is_some();
        match claim {
            Claim::Live if restricted => {
                if own() {
                    Some(Draw::Share)
                } else {
                    (common >= bytes).then_some(Draw::Common)
                }
            }
            Claim::Live => (spare || (common >= bytes && own())).then_some(Draw::Both),
            Claim::Past => spare.then_some(Draw::Common),
            Claim::Head => Some(Draw::Recovery),
            Claim::Asked => Some(Draw::Request),
            Claim::Evidence => Some(rates.publishers()),
        }
    }

    /// Take an accepted message from what [`draw`](Self::draw) said. What
    /// is taken whatever is left takes what there is.
    pub(crate) fn charge(
        &mut self,
        now: Tick,
        rates: &TopicRates,
        publisher: &PublisherId,
        bytes: u64,
        draw: Draw,
    ) {
        match draw {
            Draw::Share => self.take_own(now, rates, publisher, bytes),
            Draw::Common => self.common.take(now, rates.common, bytes),
            Draw::Both => {
                self.common.take(now, rates.common, bytes);
                self.take_own(now, rates, publisher, bytes);
            }
            Draw::Recovery => {
                self.take_asked(now, rates, bytes);
            }
            Draw::Request => {}
        }
    }

    /// Take `bytes` from what is the publisher's.
    fn take_own(&mut self, now: Tick, rates: &TopicRates, publisher: &PublisherId, bytes: u64) {
        self.publishers
            .entry(publisher.clone())
            .or_insert_with(|| RateBucket::full(now, rates.publisher))
            .take(now, rates.publisher, bytes);
    }

    /// Take `bytes` from what the node may ask for, and what that does
    /// not cover from the upper half of the common part: how much from
    /// each.
    fn take_asked(&mut self, now: Tick, rates: &TopicRates, bytes: u64) -> Held {
        let rest = self.recovery.take_above(now, rates.recovery, 0, bytes);
        let beyond = self
            .common
            .take_above(now, rates.common, rates.kept(), rest);
        Held {
            recovery: bytes.saturating_sub(rest),
            common: rest.saturating_sub(beyond),
            publisher: 0,
        }
    }

    /// What is left at `now` of what the node may ask for and of the
    /// upper half of the common part.
    fn askable(&self, now: Tick, rates: &TopicRates) -> u64 {
        let spare = self
            .common
            .available(now, rates.common)
            .saturating_sub(rates.kept());
        self.recovery
            .available(now, rates.recovery)
            .saturating_add(spare)
    }

    /// How much of a stream of `publisher` the node may ask for at `now`.
    /// A message of the publisher counts for `largest` bytes at the most.
    ///
    /// A publisher that had nothing taken lately from what is its own is
    /// not kept waiting by what the node misses of the others: that covers
    /// one message at a time.
    pub(crate) fn leave(
        &self,
        now: Tick,
        rates: &TopicRates,
        publisher: &PublisherId,
        largest: u64,
    ) -> Leave {
        let messages = |most| Leave::Messages {
            most,
            each: largest,
        };
        let left = self.askable(now, rates);
        // No answer brings more than the largest one, however many
        // messages it is of.
        if left >= LARGEST_ANSWER_BYTES {
            return messages(MAX_RANGE_LEN);
        }
        // What is one publisher's of an open topic is a part of what they
        // have in common, and covers nothing where that is used up.
        let covered = rates.shares.is_some() || self.common.available(now, rates.common) >= largest;
        match left.checked_div(largest) {
            Some(most) if most > 0 => messages(most),
            _ if !covered => Leave::NotTopic,
            _ if self.own(now, rates, publisher) >= rates.publisher.capacity => messages(1),
            _ => Leave::NotStream,
        }
    }

    /// A request for messages of `publisher` is made at `now` that
    /// [`leave`](Self::leave) allows, and whose answer may count for
    /// `bytes`: they are taken, and are the answer's.
    pub(crate) fn hold(
        &mut self,
        now: Tick,
        rates: &TopicRates,
        publisher: &PublisherId,
        bytes: u64,
    ) -> Held {
        if self.askable(now, rates) >= bytes {
            return self.take_asked(now, rates, bytes);
        }
        self.charge(now, rates, publisher, bytes, rates.publishers());
        Held {
            publisher: bytes,
            ..Held::default()
        }
    }

    /// The request that took `held` has ended at `now`, and the messages
    /// taken of its answer count for `used` bytes. What it did not use goes
    /// back, what was taken last first. What it brought beyond `held`, the
    /// second contents of positions that have two, is taken from what the
    /// node may ask for.
    pub(crate) fn settle(
        &mut self,
        now: Tick,
        rates: &TopicRates,
        publisher: &PublisherId,
        held: Held,
        used: u64,
    ) {
        let unused = held.bytes().saturating_sub(used);
        let own = unused.min(held.publisher);
        if let Some(bucket) = self.publishers.get_mut(publisher) {
            bucket.give_back(now, rates.publisher, own);
        }
        let unused = unused.saturating_sub(own);
        let common = unused.min(held.common);
        let of_both = if rates.shares.is_none() { own } else { 0 };
        self.common
            .give_back(now, rates.common, common.saturating_add(of_both));
        self.recovery
            .give_back(now, rates.recovery, unused.saturating_sub(common));
        self.take_asked(now, rates, used.saturating_sub(held.bytes()));
    }

    /// Count a new message that was refused at `now`.
    pub(crate) fn refuse(&mut self, now: Tick, bytes: u64) {
        self.refused_messages = self.refused_messages.saturating_add(1);
        self.refused_bytes = self.refused_bytes.saturating_add(bytes);
        self.refused_at = Some(now);
    }

    /// Whether new messages were refused and none for `quiet` ticks now.
    /// Said once: the next time after another refusal.
    pub(crate) fn refusals_ended(&mut self, now: Tick, quiet: u64) -> bool {
        let ended = self
            .refused_at
            .is_some_and(|at| now >= at.saturating_add(quiet));
        if ended {
            self.refused_at = None;
        }
        ended
    }

    /// Forget the allowances that are full again, so that what is kept
    /// follows who published lately and not who ever did.
    pub(crate) fn forget_full(&mut self, now: Tick, rates: &TopicRates) {
        self.publishers
            .retain(|_, bucket| bucket.available(now, rates.publisher) < rates.publisher.capacity);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{BucketRate, Claim, Draw, Held, Leave, Publishers, TopicBudget, TopicRates};
    use crate::crypto::PublicKey;
    use crate::message::PublisherId;
    use crate::recovery::{LARGEST_ACCOUNTED_BYTES, LARGEST_ANSWER_BYTES, MAX_RANGE_LEN};

    const WHOLE: BucketRate = BucketRate {
        capacity: 1_048_576,
        refill: 262_144,
    };

    /// What the largest Ed25519 message counts for.
    const LARGEST: u64 = 65_792;

    fn publisher(n: u8) -> PublisherId {
        PublisherId::new(PublicKey::new(vec![n; 32]))
    }

    /// Take the message if the budget covers it, as the acceptance point
    /// does.
    fn offer(
        budget: &mut TopicBudget,
        now: u64,
        rates: &TopicRates,
        by: u8,
        bytes: u64,
        claim: Claim,
    ) -> Option<Draw> {
        let by = publisher(by);
        let draw = budget.draw(now, rates, &by, bytes, claim)?;
        budget.charge(now, rates, &by, bytes, draw);
        Some(draw)
    }

    /// How many messages of `bytes` the budget takes of publisher `by`
    /// one after the other.
    fn run(budget: &mut TopicBudget, rates: &TopicRates, by: u8, bytes: u64, claim: Claim) -> u64 {
        let taken = |_: &u64| offer(budget, 0, rates, by, bytes, claim).is_some();
        (0..10_000).take_while(taken).count() as u64
    }

    fn leave(budget: &TopicBudget, now: u64, rates: &TopicRates, by: u8) -> Leave {
        budget.leave(now, rates, &publisher(by), LARGEST)
    }

    /// Everybody sends messages of `bytes` until the budget takes none.
    fn flood(budget: &mut TopicBudget, now: u64, rates: &TopicRates, bytes: u64) {
        for by in 1..=20 {
            while offer(budget, now, rates, by, bytes, Claim::Live).is_some() {}
        }
    }

    fn messages(most: u64) -> Leave {
        Leave::Messages {
            most,
            each: LARGEST,
        }
    }

    #[test]
    fn half_of_a_restricted_topics_budget_is_divided_among_its_publishers() {
        let rates = TopicRates::of(WHOLE, Publishers::Listed(4));
        let rate = |capacity, refill| BucketRate { capacity, refill };
        assert_eq!(rates.common, rate(524_288, 131_072));
        assert_eq!(rates.publisher, rate(131_072, 32_768));
        // Beside the budget the node may ask for a quarter of it, and for
        // the largest answer at once.
        assert_eq!(LARGEST_ANSWER_BYTES, 294_912);
        assert_eq!(rates.recovery, rate(294_912, 65_536));
        assert_eq!(
            rates.total(),
            rate(1_048_576 + 294_912, 262_144 + 65_536),
            "the shares, the common half and what recovery brings"
        );
        // A share holds one message of the largest size however many
        // there are, and a list of nobody divides nothing by zero.
        let many = TopicRates::of(WHOLE, Publishers::Listed(64));
        assert_eq!(many.publisher, rate(LARGEST_ACCOUNTED_BYTES, 2_048));
        assert_eq!(
            many.total().capacity,
            524_288 + 294_912 + 64 * LARGEST_ACCOUNTED_BYTES
        );
        let nobody = TopicRates::of(WHOLE, Publishers::Listed(0));
        assert_eq!(nobody.publisher.capacity, LARGEST_ACCOUNTED_BYTES);
        assert_eq!(nobody.total(), rate(524_288 + 294_912, 131_072 + 65_536));
    }

    // On a quiet open topic one publisher may use half of the budget at
    // once, and an eighth of the other half, which is the largest message
    // at the least. The rest is there for the others.
    #[test]
    fn one_publisher_of_an_open_topic_gets_half_of_it_at_once_and_its_part() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        assert_eq!(rates.publisher.capacity, LARGEST_ACCOUNTED_BYTES);
        assert_eq!(rates.publisher.refill, 32_768);
        assert_eq!(rates.total().capacity, 1_048_576 + 294_912);
        let mut budget = TopicBudget::full(0, &rates);
        let alone = run(&mut budget, &rates, 1, 1_024, Claim::Live);
        assert_eq!(alone, 512, "what is above the half");
        // The part was charged beside the half and is used up as well:
        // another publisher has its own.
        let next = run(&mut budget, &rates, 2, 1_024, Claim::Live);
        assert_eq!(next, LARGEST_ACCOUNTED_BYTES / 1_024);
        let others: u64 = (3..=20)
            .map(|by| run(&mut budget, &rates, by, 1_024, Claim::Live))
            .sum();
        assert_eq!(512 + next + others, 1_024, "all together the whole");
    }

    // Seven publishers that send all they can leave room for what others
    // send within their part, at every tick; eight do not.
    #[test]
    fn it_takes_eight_publishers_to_use_an_open_topic_up() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        for hostile in [7, 8] {
            let mut budget = TopicBudget::full(0, &rates);
            let mut heard = 0;
            for now in 0..60 {
                for by in 1..=hostile {
                    while offer(&mut budget, now, &rates, by, 256, Claim::Live).is_some() {}
                }
                heard += u32::from(offer(&mut budget, now, &rates, 99, 556, Claim::Live).is_some());
            }
            if hostile == 7 {
                assert_eq!(heard, 60);
            } else {
                assert!(heard < 20, "{heard} of 60");
            }
        }
    }

    // An old message that a link brought is taken from what is above half
    // of the common part. The new messages of all have the rest, and its
    // publisher all of what is its own.
    #[test]
    fn an_old_message_takes_nothing_from_the_new_ones() {
        for publishers in [Publishers::Open, Publishers::Listed(4)] {
            let rates = TopicRates::of(WHOLE, publishers);
            let mut budget = TopicBudget::full(0, &rates);
            let old = run(&mut budget, &rates, 1, 1_024, Claim::Past);
            assert_eq!(old, rates.common.capacity / 2 / 1_024);
            let own = run(&mut budget, &rates, 1, 1_024, Claim::Live);
            let within = rates.publisher.capacity / 1_024;
            assert!(own >= within, "{publishers:?}: {own}");
        }
    }

    // What a round brought is taken when nothing is left, and takes
    // nothing from new messages: neither from what is kept of the common
    // part nor from a share.
    #[test]
    fn what_a_round_brings_is_taken_and_leaves_the_new_messages_their_part() {
        let rates = TopicRates::of(WHOLE, Publishers::Listed(4));
        let mut budget = TopicBudget::full(0, &rates);
        for _ in 0..1_000 {
            let head = offer(&mut budget, 0, &rates, 1, LARGEST, Claim::Head);
            assert_eq!(head, Some(Draw::Recovery));
        }
        let mut live = |by| offer(&mut budget, 0, &rates, by, LARGEST, Claim::Live);
        assert_eq!(live(1), Some(Draw::Share));
        assert_eq!(live(1), Some(Draw::Common));
        assert_eq!(live(2), Some(Draw::Share));
    }

    // A request takes what its answer may count for when it is made, and
    // the answer nothing more. What the answer did not use goes back, as
    // if no more had been asked for.
    #[test]
    fn an_answer_costs_what_it_brought() {
        for publishers in [Publishers::Open, Publishers::Listed(4)] {
            let rates = TopicRates::of(WHOLE, publishers);
            for used in [0, 1_000, 200_000, LARGEST_ANSWER_BYTES] {
                // The second request is covered in part by the upper half.
                let mut budget = TopicBudget::full(0, &rates);
                budget.hold(0, &rates, &publisher(1), 200_000);
                let mut other = budget.clone();
                let held = budget.hold(0, &rates, &publisher(1), LARGEST_ANSWER_BYTES);
                assert_eq!(held.bytes(), LARGEST_ANSWER_BYTES);
                assert_ne!(budget, other);
                let answer = budget.draw(0, &rates, &publisher(1), used, Claim::Asked);
                assert_eq!(answer, Some(Draw::Request));
                let before = budget.clone();
                budget.charge(0, &rates, &publisher(1), used, Draw::Request);
                assert_eq!(budget, before, "the request has paid for it");
                budget.settle(0, &rates, &publisher(1), held, used);
                other.hold(0, &rates, &publisher(1), used);
                assert_eq!(budget, other, "{publishers:?}, {used} used");
            }
        }
    }

    // What an answer brought beyond what was asked for, the second contents
    // of its positions, is taken from what the node may ask for.
    #[test]
    fn second_contents_in_an_answer_are_paid_for_after_it() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        let mut budget = TopicBudget::full(0, &rates);
        let held = budget.hold(0, &rates, &publisher(1), LARGEST);
        budget.settle(0, &rates, &publisher(1), held, 2 * LARGEST);
        let mut other = TopicBudget::full(0, &rates);
        other.hold(0, &rates, &publisher(1), 2 * LARGEST);
        assert_eq!(budget, other);
    }

    #[test]
    fn evidence_is_taken_when_nothing_is_left() {
        for publishers in [Publishers::Open, Publishers::Listed(2)] {
            let rates = TopicRates::of(WHOLE, publishers);
            let mut budget = TopicBudget::full(0, &rates);
            for by in 1..=20 {
                run(&mut budget, &rates, by, 256, Claim::Live);
            }
            assert_eq!(offer(&mut budget, 0, &rates, 1, 256, Claim::Live), None);
            assert!(offer(&mut budget, 0, &rates, 1, LARGEST, Claim::Evidence).is_some());
        }
    }

    // The node asks for as much as is left: the largest answer while that
    // is covered, then as many messages as are, whatever their size. New
    // messages take nothing from what it has of its own, and that comes
    // back at a quarter of the topic's rate whatever they go on to take.
    #[test]
    fn the_node_asks_for_what_the_budget_covers() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        let mut budget = TopicBudget::full(0, &rates);
        assert_eq!(leave(&budget, 0, &rates, 1), messages(MAX_RANGE_LEN));
        // An allowance of its own, and what is above half of the budget:
        // 819,200 bytes.
        budget.hold(0, &rates, &publisher(1), LARGEST_ANSWER_BYTES);
        assert_eq!(leave(&budget, 0, &rates, 1), messages(MAX_RANGE_LEN));
        budget.hold(0, &rates, &publisher(1), LARGEST_ANSWER_BYTES);
        assert_eq!(leave(&budget, 0, &rates, 1), messages(3));

        let mut budget = TopicBudget::full(0, &rates);
        flood(&mut budget, 0, &rates, 1_024);
        assert_eq!(leave(&budget, 0, &rates, 1), messages(MAX_RANGE_LEN));
        budget.hold(0, &rates, &publisher(1), LARGEST_ANSWER_BYTES);
        assert_eq!(leave(&budget, 0, &rates, 1), Leave::NotTopic);
        for (now, left) in [
            (1, Leave::NotTopic),
            (2, messages(1)),
            (4, messages(3)),
            (5, messages(MAX_RANGE_LEN)),
        ] {
            flood(&mut budget, now, &rates, 1_024);
            assert_eq!(leave(&budget, now, &rates, 1), left, "at {now}");
        }
    }

    // A peer that does not answer keeps the rest of its topic waiting for
    // as long as the allowance needs to regain what its request took, and
    // not until the request runs out. What goes back then is no more than
    // the allowance holds.
    #[test]
    fn a_request_without_an_answer_costs_what_one_answer_does() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        let mut budget = TopicBudget::full(0, &rates);
        flood(&mut budget, 0, &rates, 1_024);
        let silent = budget.hold(0, &rates, &publisher(1), LARGEST_ANSWER_BYTES);
        flood(&mut budget, 5, &rates, 1_024);
        assert_eq!(leave(&budget, 5, &rates, 2), messages(MAX_RANGE_LEN));
        let heard = budget.hold(5, &rates, &publisher(2), LARGEST_ANSWER_BYTES);
        budget.settle(5, &rates, &publisher(2), heard, LARGEST_ANSWER_BYTES);
        flood(&mut budget, 10, &rates, 1_024);
        budget.settle(10, &rates, &publisher(1), silent, 0);
        assert_eq!(leave(&budget, 10, &rates, 2), messages(MAX_RANGE_LEN));
        budget.hold(10, &rates, &publisher(2), LARGEST_ANSWER_BYTES);
        assert_eq!(leave(&budget, 10, &rates, 2), Leave::NotTopic);
    }

    // What the node misses of the others does not keep a listed publisher
    // waiting that had nothing taken from its share: one message of it is
    // asked for at a time, and is taken from the share.
    #[test]
    fn a_listed_publisher_that_was_quiet_does_not_wait_for_the_others() {
        let rates = TopicRates::of(WHOLE, Publishers::Listed(64));
        let mut budget = TopicBudget::full(0, &rates);
        run(&mut budget, &rates, 1, 1_024, Claim::Live);
        budget.hold(0, &rates, &publisher(1), LARGEST_ANSWER_BYTES);
        assert_eq!(leave(&budget, 0, &rates, 1), Leave::NotStream);
        assert_eq!(leave(&budget, 0, &rates, 2), messages(1));

        // The answer brings an alert: the rest of the share is there
        // again, and the next message is asked for once all of it is.
        let held = budget.hold(0, &rates, &publisher(2), LARGEST);
        assert_eq!(held.bytes(), LARGEST);
        assert_eq!(leave(&budget, 0, &rates, 2), Leave::NotStream);
        assert_eq!(leave(&budget, 0, &rates, 3), messages(1));
        budget.settle(0, &rates, &publisher(2), held, 556);
        let left = budget.own(0, &rates, &publisher(2));
        assert_eq!(left, rates.publisher.capacity - 556);
        assert_eq!(leave(&budget, 0, &rates, 2), Leave::NotStream);
        assert_eq!(leave(&budget, 1, &rates, 2), messages(1));
    }

    // Nor does it a publisher of an open topic that was quiet, while
    // there is something left of the budget its part is of.
    #[test]
    fn a_quiet_publisher_of_an_open_topic_waits_only_where_the_budget_is_used_up() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        let mut budget = TopicBudget::full(0, &rates);
        run(&mut budget, &rates, 1, 1_024, Claim::Live);
        budget.hold(0, &rates, &publisher(1), LARGEST_ANSWER_BYTES);
        assert_eq!(leave(&budget, 0, &rates, 1), Leave::NotStream);
        assert_eq!(leave(&budget, 0, &rates, 2), messages(1));
        let common = |budget: &TopicBudget| budget.common.available(0, rates.common);
        let before = common(&budget);
        let held = budget.hold(0, &rates, &publisher(2), LARGEST);
        assert_eq!(common(&budget), before - LARGEST, "its part is of it");
        budget.settle(0, &rates, &publisher(2), held, 556);
        assert_eq!(common(&budget), before - 556);

        flood(&mut budget, 0, &rates, 1_024);
        assert_eq!(leave(&budget, 0, &rates, 99), Leave::NotTopic);
    }

    #[test]
    fn an_allowance_that_is_full_again_is_forgotten() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        let mut budget = TopicBudget::full(0, &rates);
        offer(&mut budget, 0, &rates, 1, 40_000, Claim::Live);
        budget.forget_full(1, &rates);
        assert_eq!(budget.publishers.len(), 1);
        budget.forget_full(2, &rates);
        assert!(budget.publishers.is_empty());
    }

    #[test]
    fn the_end_of_refusals_is_said_once() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        let mut budget = TopicBudget::full(0, &rates);
        assert!(!budget.refusals_ended(100, 10));
        budget.refuse(100, 1_024);
        budget.refuse(105, 1_024);
        assert_eq!((budget.refused_messages, budget.refused_bytes), (2, 2_048));
        assert!(!budget.refusals_ended(114, 10));
        assert!(budget.refusals_ended(115, 10));
        assert!(!budget.refusals_ended(200, 10));
    }

    /// One step of the runs below: how many ticks pass before it, whose
    /// message it is, what it counts for and what it is to the budget. For
    /// [`Claim::Asked`] it is a request for messages of the publisher, or
    /// if one is pending its end, with an answer that counts for as much.
    fn offers() -> impl Strategy<Value = Vec<(u64, u8, u64, Claim)>> {
        let claims = prop_oneof![
            3 => Just(Claim::Live),
            1 => Just(Claim::Past),
            2 => Just(Claim::Asked),
            1 => Just(Claim::Evidence),
        ];
        proptest::collection::vec((0u64..4, 0u8..6, 1u64..=LARGEST, claims), 1..200)
    }

    /// What is left of a listed publisher's share, kept beside the budget
    /// in the tests.
    struct Share {
        rate: BucketRate,
        left: u64,
        at: u64,
    }

    impl Share {
        fn at(&mut self, now: u64) -> &mut u64 {
            let regained = (now - self.at) * self.rate.refill;
            self.left = (self.left + regained).min(self.rate.capacity);
            self.at = now;
            &mut self.left
        }
    }

    proptest! {
        // Whatever is offered, what a topic takes from its first message
        // to any later one stays within its rate and its burst with those
        // of what the node asks for, and one message for each publisher
        // that is evidence against it. That holds whenever the answers
        // come, and also for requests without one. A listed publisher that
        // stays within its share is never refused, whatever the others
        // send, what a peer sends again and what the node asks for of the
        // others.
        #[test]
        fn a_budget_bounds_a_topic_and_keeps_every_share(
            listed in proptest::option::of(1usize..6),
            offers in offers(),
        ) {
            let who = listed.map_or(Publishers::Open, Publishers::Listed);
            let rates = TopicRates::of(WHOLE, who);
            let total = rates.total();
            let mut budget = TopicBudget::full(0, &rates);
            let mut now = 0u64;
            let mut accepted = 0u64;
            let mut convicted: BTreeSet<u8> = BTreeSet::new();
            let mut pending: BTreeMap<u8, Held> = BTreeMap::new();
            // A model of each share, charged for whatever its publisher
            // had taken: a new message within it, evidence, and a request
            // that was made on its word.
            let mut shares: BTreeMap<u8, Share> = BTreeMap::new();
            for (passed, by, bytes, claim) in offers {
                now += passed;
                let by = listed.map_or(by, |count| by % u8::try_from(count).expect("few"));
                let share = shares.entry(by).or_insert(Share {
                    rate: rates.publisher,
                    left: rates.publisher.capacity,
                    at: now,
                });
                let left = share.at(now);
                match claim {
                    Claim::Asked => {
                        if let Some(held) = pending.remove(&by) {
                            let used = bytes.min(held.bytes());
                            budget.settle(now, &rates, &publisher(by), held, used);
                            accepted += used;
                            let back = held.publisher.saturating_sub(used);
                            *left = (*left + back).min(rates.publisher.capacity);
                        } else if let Leave::Messages { most, each } =
                            leave(&budget, now, &rates, by)
                        {
                            let count = 1 + bytes % most;
                            let cost = (count * each).min(LARGEST_ANSWER_BYTES);
                            let held = budget.hold(now, &rates, &publisher(by), cost);
                            prop_assert_eq!(held.bytes(), cost);
                            *left = left.saturating_sub(held.publisher);
                            pending.insert(by, held);
                        }
                    }
                    // One in an epoch.
                    Claim::Evidence if convicted.insert(by) => {
                        prop_assert!(offer(&mut budget, now, &rates, by, bytes, claim).is_some());
                        *left = left.saturating_sub(bytes);
                    }
                    Claim::Past => {
                        let taken = offer(&mut budget, now, &rates, by, bytes, claim);
                        accepted += taken.map_or(0, |_| bytes);
                    }
                    _ => {
                        let taken = offer(&mut budget, now, &rates, by, bytes, Claim::Live);
                        accepted += taken.map_or(0, |_| bytes);
                        if listed.is_some() && *left >= bytes {
                            prop_assert_eq!(taken, Some(Draw::Share));
                            *left -= bytes;
                        }
                    }
                }
                prop_assert!(accepted <= total.capacity + now * total.refill);
                budget.forget_full(now, &rates);
            }
        }

        // Of an open topic one publisher has no more than half of the
        // burst and its part at once, and the topic's rate after that.
        #[test]
        fn one_publisher_of_an_open_topic_stays_within_the_upper_half_and_its_part(
            sizes in proptest::collection::vec((0u64..3, 1u64..=LARGEST), 1..200),
        ) {
            let rates = TopicRates::of(WHOLE, Publishers::Open);
            let mut budget = TopicBudget::full(0, &rates);
            let (mut now, mut accepted) = (0, 0);
            for (passed, bytes) in sizes {
                now += passed;
                if offer(&mut budget, now, &rates, 1, bytes, Claim::Live).is_some() {
                    accepted += bytes;
                }
                let most = WHOLE.capacity / 2 + rates.publisher.capacity;
                prop_assert!(accepted <= most + now * WHOLE.refill);
            }
        }
    }
}
