//! What a node accepts of one topic, over all its publishers (ADR 0074).
//!
//! Each publisher of a topic has an acceptance allowance of its own, on
//! its stream's track. This is the bound on their sum: without it as many
//! publishers as there are registrations could each stay within their own
//! and together fill every session the node has.
//!
//! - **A restricted topic**: half of the budget is divided equally among
//!   the publishers the topic lists. A live message is taken from its
//!   publisher's share if the share covers it, and from the other half,
//!   which all of them have in common, if not. So a publisher that stays
//!   within its share is accepted whatever the others send.
//! - **An open topic**: anyone with a registration could thin a share
//!   out, so there is none. All publishers draw on the whole budget, and
//!   one of them on an eighth of it at most.
//!
//! A message that recovery brought draws on what the publishers have in
//! common and never on a share. A publication made at the node draws on
//! nothing.
//!
//! A budget is looked at before a message's signature is verified, and
//! charged only once the message is accepted: nobody uses up the share of
//! a publisher with messages the publisher did not sign.

use std::collections::BTreeMap;

use super::types::Tick;
use super::LARGEST_ACCOUNTED_BYTES;
use crate::message::PublisherId;

/// The capacity of an allowance and what it regains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BucketRate {
    /// The bytes it holds at most.
    pub(crate) capacity: u64,
    /// The bytes it regains per tick.
    pub(crate) refill: u64,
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
        self.tokens = self.available(now, rate).saturating_sub(bytes);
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

/// The part of an open topic's budget one publisher may use: one in so
/// many.
const OPEN_PUBLISHER_PART: u64 = 8;

/// The budget of a topic, divided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TopicRates {
    /// What all publishers have in common.
    pub(crate) common: BucketRate,
    /// Of a restricted topic the share of each publisher, of an open one
    /// the most one publisher may use.
    pub(crate) publisher: BucketRate,
    /// Whether `publisher` is a share beside the common part, and not a
    /// bound within it.
    shares: bool,
}

impl TopicRates {
    /// The budget `whole` of a topic with these publishers. What is one
    /// publisher's holds a message of the largest size at once.
    pub(crate) fn of(whole: BucketRate, publishers: Publishers) -> Self {
        let part = |of: BucketRate, parts: u64| BucketRate {
            capacity: of
                .capacity
                .checked_div(parts)
                .unwrap_or_default()
                .max(LARGEST_ACCOUNTED_BYTES),
            refill: of.refill.checked_div(parts).unwrap_or_default().max(1),
        };
        match publishers {
            Publishers::Open => Self {
                common: whole,
                publisher: part(whole, OPEN_PUBLISHER_PART),
                shares: false,
            },
            Publishers::Listed(count) => {
                let half = BucketRate {
                    capacity: whole.capacity / 2,
                    refill: whole.refill / 2,
                };
                let count = u64::try_from(count).unwrap_or(u64::MAX);
                Self {
                    common: half,
                    publisher: part(half, count),
                    shares: true,
                }
            }
        }
    }
}

/// What an accepted message is taken from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Draw {
    /// The share of its publisher.
    Share,
    /// What the publishers of a restricted topic have in common.
    Common,
    /// The whole of an open topic's budget, and its publisher's part of
    /// it.
    Both,
}

/// What is left of the budget of one topic, and what was refused for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TopicBudget {
    common: RateBucket,
    /// The allowances that are not full. One that is missing is full.
    publishers: BTreeMap<PublisherId, RateBucket>,
    /// How many messages were refused because the budget did not cover
    /// them.
    pub(crate) refused_messages: u64,
    /// Their accounted bytes.
    pub(crate) refused_bytes: u64,
}

impl TopicBudget {
    pub(crate) fn full(now: Tick, rates: &TopicRates) -> Self {
        Self {
            common: RateBucket::full(now, rates.common),
            publishers: BTreeMap::new(),
            refused_messages: 0,
            refused_bytes: 0,
        }
    }

    /// What a message of `publisher` accounted at `bytes` is taken from
    /// at `now`; `None` if the budget does not cover it. `recovered` says
    /// that recovery brought it.
    pub(crate) fn draw(
        &self,
        now: Tick,
        rates: &TopicRates,
        publisher: &PublisherId,
        bytes: u64,
        recovered: bool,
    ) -> Option<Draw> {
        let common = self.common.available(now, rates.common) >= bytes;
        let own = || {
            self.publishers
                .get(publisher)
                .map_or(rates.publisher.capacity, |bucket| {
                    bucket.available(now, rates.publisher)
                })
                >= bytes
        };
        if rates.shares {
            if !recovered && own() {
                Some(Draw::Share)
            } else {
                common.then_some(Draw::Common)
            }
        } else {
            (common && own()).then_some(Draw::Both)
        }
    }

    /// Take an accepted message from what [`draw`](Self::draw) said.
    pub(crate) fn charge(
        &mut self,
        now: Tick,
        rates: &TopicRates,
        publisher: &PublisherId,
        bytes: u64,
        draw: Draw,
    ) {
        if draw != Draw::Share {
            self.common.take(now, rates.common, bytes);
        }
        if draw != Draw::Common {
            self.publishers
                .entry(publisher.clone())
                .or_insert_with(|| RateBucket::full(now, rates.publisher))
                .take(now, rates.publisher, bytes);
        }
    }

    /// Count a refused message.
    pub(crate) fn refuse(&mut self, bytes: u64) {
        self.refused_messages = self.refused_messages.saturating_add(1);
        self.refused_bytes = self.refused_bytes.saturating_add(bytes);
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
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{BucketRate, Draw, Publishers, TopicBudget, TopicRates};
    use crate::crypto::PublicKey;
    use crate::message::PublisherId;
    use crate::recovery::LARGEST_ACCOUNTED_BYTES;

    const WHOLE: BucketRate = BucketRate {
        capacity: 1_048_576,
        refill: 262_144,
    };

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
        recovered: bool,
    ) -> Option<Draw> {
        let by = publisher(by);
        let draw = budget.draw(now, rates, &by, bytes, recovered)?;
        budget.charge(now, rates, &by, bytes, draw);
        Some(draw)
    }

    #[test]
    fn half_of_a_restricted_topics_budget_is_divided_among_its_publishers() {
        let rates = TopicRates::of(WHOLE, Publishers::Listed(4));
        assert_eq!(
            (rates.common.capacity, rates.common.refill),
            (524_288, 131_072)
        );
        assert_eq!(
            (rates.publisher.capacity, rates.publisher.refill),
            (131_072, 32_768)
        );
        // A share holds one message of the largest size however many
        // there are, and a list of nobody divides nothing by zero.
        let many = TopicRates::of(WHOLE, Publishers::Listed(64));
        assert_eq!(
            (many.publisher.capacity, many.publisher.refill),
            (LARGEST_ACCOUNTED_BYTES, 2_048)
        );
        let nobody = TopicRates::of(WHOLE, Publishers::Listed(0));
        assert_eq!(nobody.publisher.capacity, LARGEST_ACCOUNTED_BYTES);
    }

    #[test]
    fn one_publisher_gets_an_eighth_of_an_open_topic_and_all_together_the_whole() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        let mut budget = TopicBudget::full(0, &rates);
        let mut took = |by, times| {
            (0..times)
                .filter(|_| offer(&mut budget, 0, &rates, by, 1_024, false).is_some())
                .count()
        };
        assert_eq!(took(1, 1_000), 128);
        let others: usize = (2..=20).map(|by| took(by, 1_000)).sum();
        assert_eq!(others, 1_024 - 128);
    }

    #[test]
    fn a_recovered_message_never_draws_on_a_share() {
        let rates = TopicRates::of(WHOLE, Publishers::Listed(2));
        let mut budget = TopicBudget::full(0, &rates);
        while let Some(draw) = offer(&mut budget, 0, &rates, 1, 1_024, true) {
            assert_eq!(draw, Draw::Common);
        }
        assert_eq!(
            offer(&mut budget, 0, &rates, 1, 1_024, false),
            Some(Draw::Share),
            "the share is untouched"
        );
    }

    #[test]
    fn an_allowance_that_is_full_again_is_forgotten() {
        let rates = TopicRates::of(WHOLE, Publishers::Open);
        let mut budget = TopicBudget::full(0, &rates);
        offer(&mut budget, 0, &rates, 1, 40_000, false);
        budget.forget_full(1, &rates);
        assert_eq!(budget.publishers.len(), 1);
        budget.forget_full(2, &rates);
        assert!(budget.publishers.is_empty());
    }

    proptest! {
        // Whatever is offered, what a topic accepts from its first message
        // to any later one stays within its rate, its burst and the bursts
        // of its publishers' shares; and a listed publisher that stayed
        // within its share is never refused.
        #[test]
        fn a_budget_bounds_a_topic_and_keeps_every_share(
            listed in proptest::option::of(1usize..6),
            offers in proptest::collection::vec(
                (0u64..4, 0u8..6, 1u64..=LARGEST_ACCOUNTED_BYTES, any::<bool>()),
                1..200,
            ),
        ) {
            let who = listed.map_or(Publishers::Open, Publishers::Listed);
            let rates = TopicRates::of(WHOLE, who);
            let mut budget = TopicBudget::full(0, &rates);
            let mut now = 0u64;
            let mut accepted = 0u64;
            // A model of each share, charged for every live message the
            // publisher sends within it.
            let mut shares: BTreeMap<u8, (u64, u64)> = BTreeMap::new();
            for (passed, by, bytes, recovered) in offers {
                now += passed;
                let by = listed.map_or(by, |count| by % u8::try_from(count).expect("few"));
                let taken = offer(&mut budget, now, &rates, by, bytes, recovered);
                if taken.is_some() {
                    accepted += bytes;
                }
                if listed.is_some() && !recovered {
                    let share = rates.publisher;
                    let (left, at) = shares.entry(by).or_insert((share.capacity, now));
                    *left = (*left + (now - *at) * share.refill).min(share.capacity);
                    *at = now;
                    if *left >= bytes {
                        prop_assert_eq!(taken, Some(Draw::Share));
                        *left -= bytes;
                    }
                }
                let count = u64::try_from(listed.unwrap_or(0)).expect("few");
                let burst = WHOLE.capacity + count * rates.publisher.capacity;
                prop_assert!(accepted <= burst + now * WHOLE.refill);
                budget.forget_full(now, &rates);
            }
        }
    }
}
