//! How a seam's three numbers are found: the bucket count, the pick count
//! and the admission budget.
//!
//! Each is either **fixed**, the value the seam was built with, whatever
//! the topic, or **looked up** from the topic's population as the CIP has
//! it ("The bucket count", Table 2, and "Small topics"). The selection and
//! acceptance policies hold a rule per number and resolve it for each topic
//! against [`NodeView::population`](crate::strategies::view::NodeView::population).
//!
//! The fixed rules are what the count builders of the two policies set
//! (`with_bucket_count`, `with_pick_count`, `with_gate`, `with_accept_cap`):
//! a fixed rule resolves to its value for every population, so a policy
//! built through them behaves as it did before the rules existed. The
//! looked-up rules are what [`NodeStrategies::cip`](crate::NodeStrategies::cip)
//! builds with.
//!
//! The lookups themselves are [`crate::cip::table2`]; nothing here repeats
//! the table.

use crate::cip::table2;

/// How the bucket count `B` of a gate is found for a topic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BucketRule {
    /// The same count on every topic. `None` is no gate at all: the dial
    /// side keeps every candidate and the acceptance side verifies nothing.
    Fixed(Option<usize>),
    /// The CIP's Table 2, looked up by the topic's population. One bucket,
    /// the gate off, up to 40 active registrations.
    CipTable2,
}

impl BucketRule {
    /// The bucket count for a topic of `population` active registrations,
    /// the evaluating node included.
    #[must_use]
    pub(crate) const fn resolve(self, population: usize) -> Option<usize> {
        match self {
            Self::Fixed(buckets) => buckets,
            Self::CipTable2 => Some(table2::bucket_count(population)),
        }
    }
}

/// How the number of peers a node picks on a topic is found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PickRule {
    /// The same count on every topic. `None` picks every gate survivor.
    Fixed(Option<usize>),
    /// The configured pick count `k`, except on a small topic: where the
    /// gate is off and the node has at most ten peers, it picks every one
    /// of them, so that the topology is complete.
    CipSmallTopic {
        /// The configured pick count.
        k: usize,
    },
}

impl PickRule {
    /// The pick count for a topic of `population` active registrations,
    /// the evaluating node included.
    #[must_use]
    pub(crate) const fn resolve(self, population: usize) -> Option<usize> {
        match self {
            Self::Fixed(picks) => picks,
            Self::CipSmallTopic { k } => Some(table2::effective_pick_count(k, population)),
        }
    }
}

/// How the admission budget of an acceptance policy is found for a topic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapRule {
    /// The same budget on every topic. `None` is unbounded.
    Fixed(Option<usize>),
    /// The configured budget `c`, raised to the number of the node's peers
    /// where the gate is off, so that a node can serve every peer of a
    /// topic that has no gate to thin its requesters.
    CipSmallTopic {
        /// The configured admission budget.
        c: usize,
    },
}

impl CapRule {
    /// The admission budget for a topic of `population` active
    /// registrations, the evaluating node included.
    #[must_use]
    pub(crate) const fn resolve(self, population: usize) -> Option<usize> {
        match self {
            Self::Fixed(cap) => cap,
            Self::CipSmallTopic { c } => Some(table2::effective_cap(c, population)),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BucketRule, CapRule, PickRule};

    /// The CIP's Table 2 at the two ends of every band, written out here a
    /// second time: `(population, B)`.
    const TABLE_2_EDGES: [(usize, usize); 22] = [
        (0, 1),
        (1, 1),
        (2, 1),
        (40, 1),
        (41, 2),
        (80, 2),
        (81, 4),
        (160, 4),
        (161, 8),
        (320, 8),
        (321, 16),
        (640, 16),
        (641, 32),
        (1_293, 32),
        (1_294, 64),
        (2_703, 64),
        (2_704, 128),
        (5_666, 128),
        (5_667, 256),
        (11_880, 256),
        (11_881, 512),
        (usize::MAX, 512),
    ];

    #[test]
    fn the_table_rule_resolves_to_table_2() {
        for (population, buckets) in TABLE_2_EDGES {
            assert_eq!(
                BucketRule::CipTable2.resolve(population),
                Some(buckets),
                "population {population}",
            );
        }
    }

    // The small-topic pick rule: every peer where the node has at most ten
    // of them, the configured count from the twelfth member on. `k` below,
    // at and above the ten peers of the largest complete topic.
    #[test]
    fn the_small_topic_rule_picks_every_peer_up_to_eleven_members() {
        // (k, population, picks)
        let cases = [
            (10, 0, 0),
            (10, 1, 0),
            (10, 2, 1),
            (10, 11, 10),
            (10, 12, 10),
            (10, 40, 10),
            (10, 41, 10),
            (3, 2, 1),
            (3, 5, 4),
            (3, 11, 10),
            (3, 12, 3),
            (3, 40, 3),
            (3, 41, 3),
            (20, 11, 10),
            (20, 12, 20),
            (20, 40, 20),
            (20, 41, 20),
            (20, 12_000, 20),
        ];
        for (k, population, picks) in cases {
            assert_eq!(
                PickRule::CipSmallTopic { k }.resolve(population),
                Some(picks),
                "k {k}, population {population}",
            );
        }
    }

    // The small-topic budget: where the gate is off (up to 40 members) the
    // budget is at least the number of the node's peers; from 41 members on
    // it is the configured value, zero included.
    #[test]
    fn the_small_topic_rule_raises_the_budget_to_every_peer_where_the_gate_is_off() {
        // (c, population, budget)
        let cases = [
            (23, 0, 23),
            (23, 1, 23),
            (23, 24, 23),
            (23, 25, 24),
            (23, 40, 39),
            (23, 41, 23),
            (23, 12_000, 23),
            (0, 0, 0),
            (0, 1, 0),
            (0, 2, 1),
            (0, 40, 39),
            (0, 41, 0),
            (100, 40, 100),
            (100, 41, 100),
        ];
        for (c, population, budget) in cases {
            assert_eq!(
                CapRule::CipSmallTopic { c }.resolve(population),
                Some(budget),
                "c {c}, population {population}",
            );
        }
    }

    proptest! {
        // A fixed rule is its value, whatever the topic: the count builders
        // of the two policies set these, so a policy built through them
        // does not read the population.
        #[test]
        fn a_fixed_rule_resolves_to_its_value_for_any_population(
            value in proptest::option::of(any::<usize>()),
            population in any::<usize>(),
        ) {
            prop_assert_eq!(BucketRule::Fixed(value).resolve(population), value);
            prop_assert_eq!(PickRule::Fixed(value).resolve(population), value);
            prop_assert_eq!(CapRule::Fixed(value).resolve(population), value);
        }

        // The three CIP rules read together. Where the table turns the gate
        // off, the budget covers every peer and is never below the
        // configured one, and the pick count never exceeds the larger of
        // the configured count and the peers of a complete topic. Where the
        // gate is on, both are the configured values.
        #[test]
        fn the_cip_rules_agree_on_where_the_gate_is_off(
            k in 0usize..64,
            c in 0usize..64,
            population in prop_oneof![0usize..200, any::<usize>()],
        ) {
            let buckets = BucketRule::CipTable2.resolve(population).expect("always a count");
            let picks = PickRule::CipSmallTopic { k }.resolve(population).expect("always a count");
            let budget = CapRule::CipSmallTopic { c }.resolve(population).expect("always a count");
            let peers = population.saturating_sub(1);
            prop_assert!(buckets >= 1);
            prop_assert_eq!(buckets == 1, population <= 40);
            if buckets == 1 {
                prop_assert_eq!(budget, c.max(peers));
                prop_assert_eq!(picks, if peers <= 10 { peers } else { k });
            } else {
                prop_assert_eq!(budget, c);
                prop_assert_eq!(picks, k);
            }
        }
    }
}
