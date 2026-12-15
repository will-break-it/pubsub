//! The bucket table and the small-topic rule (CIP, "The bucket count",
//! Table 2, and "Small topics").
//!
//! Every node on a topic looks the bucket count `B` up locally from the
//! topic's population `N_T`: the number of active entries listing the topic
//! at the epoch's snapshot, the evaluating node included. Nodes that used
//! different tables would disagree about which links are legal and refuse
//! each other, so the table is code and not configuration.
//!
//! | Active registrations on the topic | `B` |
//! | ---: | ---: |
//! | up to 40 | 1 (gate off) |
//! | 41 – 80 | 2 |
//! | 81 – 160 | 4 |
//! | 161 – 320 | 8 |
//! | 321 – 640 | 16 |
//! | 641 – 1,293 | 32 |
//! | 1,294 – 2,703 | 64 |
//! | 2,704 – 5,666 | 128 |
//! | 5,667 – 11,880 | 256 |
//! | 11,881 and above | 512 |
//!
//! The CIP's first row is "2 – 40". A population of 0 or 1 has no row; it is
//! given `B = 1` as well, since there is nobody to gate.
//!
//! Where the table turns the gate off, the CIP has a deployment set the
//! serving cap to at least `N_T − 1` and, at about ten participants, raise
//! the pick count until the topology is complete. Here that is a rule of the
//! node and not of the operator: [`effective_cap`] and
//! [`effective_pick_count`].

/// Table 2 as `(largest N_T in the band, B)`, in increasing order. Above the
/// last band `B` is [`TOP_BUCKET_COUNT`].
pub const BANDS: [(usize, usize); 9] = [
    (40, 1),
    (80, 2),
    (160, 4),
    (320, 8),
    (640, 16),
    (1_293, 32),
    (2_703, 64),
    (5_666, 128),
    (11_880, 256),
];

/// The bucket count above the last band of [`BANDS`].
pub const TOP_BUCKET_COUNT: usize = 512;

/// The pick count `k` Table 2 was sized for. The node's pick count is a
/// configured profile value; this is the table's column, for reference.
pub const CANDIDATE_PICK_COUNT: usize = 10;

/// With the gate off, a topic on which a node has at most this many peers is
/// made complete: the node picks every one of them.
pub const SMALL_TOPIC_COMPLETE_PEERS: usize = 10;

/// The bucket count for a topic with `n_t` active registrations, the
/// evaluating node included. 1 means the gate is off.
#[must_use]
pub const fn bucket_count(n_t: usize) -> usize {
    let mut band = 0;
    while band < BANDS.len() {
        let (largest, buckets) = BANDS[band];
        if n_t <= largest {
            return buckets;
        }
        band += 1;
    }
    TOP_BUCKET_COUNT
}

/// The number of peers a node picks: every peer (`n_t − 1`) where the gate
/// is off and the node has at most [`SMALL_TOPIC_COMPLETE_PEERS`] of them,
/// otherwise the configured pick count `k`.
#[must_use]
pub const fn effective_pick_count(k: usize, n_t: usize) -> usize {
    let peers = n_t.saturating_sub(1);
    // With the present table the gate is off for every topic this small; the
    // condition is kept because the rule is stated for the gate being off.
    if gate_is_off(n_t) && peers <= SMALL_TOPIC_COMPLETE_PEERS {
        peers
    } else {
        k
    }
}

/// The admission budget a node applies: `max(c, n_t − 1)` where the gate is
/// off, so that it can serve every peer of a small topic, otherwise the
/// configured budget `c`.
#[must_use]
pub const fn effective_cap(c: usize, n_t: usize) -> usize {
    let peers = n_t.saturating_sub(1);
    if gate_is_off(n_t) && peers > c {
        peers
    } else {
        c
    }
}

/// Whether the table gives a topic of `n_t` registrations one bucket.
const fn gate_is_off(n_t: usize) -> bool {
    bucket_count(n_t) <= 1
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        bucket_count, effective_cap, effective_pick_count, BANDS, CANDIDATE_PICK_COUNT,
        SMALL_TOPIC_COMPLETE_PEERS, TOP_BUCKET_COUNT,
    };

    /// The CIP's Table 2, written out a second time as the document prints
    /// it: first and last population of each closed row, `B`, mask bits.
    const CIP_ROWS: [(usize, usize, usize, u32); 9] = [
        (2, 40, 1, 0),
        (41, 80, 2, 1),
        (81, 160, 4, 2),
        (161, 320, 8, 3),
        (321, 640, 16, 4),
        (641, 1_293, 32, 5),
        (1_294, 2_703, 64, 6),
        (2_704, 5_666, 128, 7),
        (5_667, 11_880, 256, 8),
    ];
    /// The open last row: "11,881 and above", `B` = 512, nine mask bits.
    const CIP_LAST_ROW: (usize, usize, u32) = (11_881, 512, 9);

    /// The bucket count read off [`CIP_ROWS`], independently of the code.
    fn bucket_count_by_row(n_t: usize) -> usize {
        if n_t < 2 {
            return 1;
        }
        CIP_ROWS
            .iter()
            .find(|(first, last, _, _)| (*first..=*last).contains(&n_t))
            .map_or(CIP_LAST_ROW.1, |(_, _, buckets, _)| *buckets)
    }

    // The functions are usable where a constant is required.
    const _: () = assert!(bucket_count(41) == 2);
    const _: () = assert!(effective_pick_count(10, 5) == 4);
    const _: () = assert!(effective_cap(24, 40) == 39);

    #[test]
    fn the_rows_of_the_cips_table() {
        for (first, last, buckets, mask_bits) in CIP_ROWS {
            assert_eq!(bucket_count(first), buckets, "first of the row, {first}");
            assert_eq!(bucket_count(last), buckets, "last of the row, {last}");
            assert_eq!(buckets, 1 << mask_bits);
        }
        let (first, buckets, mask_bits) = CIP_LAST_ROW;
        assert_eq!(bucket_count(first), buckets);
        assert_eq!(bucket_count(usize::MAX), buckets);
        assert_eq!(buckets, 1 << mask_bits);
        assert_eq!(TOP_BUCKET_COUNT, buckets);

        // The rows leave no population out and overlap nowhere.
        for pair in CIP_ROWS.windows(2) {
            assert_eq!(pair[0].1 + 1, pair[1].0);
        }
        assert_eq!(CIP_ROWS[8].1 + 1, CIP_LAST_ROW.0);
    }

    #[test]
    fn bucket_count_at_every_band_edge() {
        let edges = [
            (40, 1, 2),
            (80, 2, 4),
            (160, 4, 8),
            (320, 8, 16),
            (640, 16, 32),
            (1_293, 32, 64),
            (2_703, 64, 128),
            (5_666, 128, 256),
            (11_880, 256, 512),
        ];
        for (edge, at, above) in edges {
            assert_eq!(bucket_count(edge), at, "at {edge}");
            assert_eq!(bucket_count(edge + 1), above, "at {edge} + 1");
        }
    }

    #[test]
    fn a_population_with_no_row_has_the_gate_off() {
        assert_eq!(bucket_count(0), 1);
        assert_eq!(bucket_count(1), 1);
        assert_eq!(bucket_count(2), 1);
    }

    #[test]
    fn the_bands_constant_is_the_table() {
        let from_rows: Vec<(usize, usize)> = CIP_ROWS
            .iter()
            .map(|(_, last, buckets, _)| (*last, *buckets))
            .collect();
        assert_eq!(BANDS.to_vec(), from_rows);
        assert_eq!(CANDIDATE_PICK_COUNT, 10);
    }

    #[test]
    fn bucket_count_follows_the_table_at_every_population() {
        let mut previous = 1;
        for n_t in 0..=13_000 {
            let buckets = bucket_count(n_t);
            assert_eq!(buckets, bucket_count_by_row(n_t), "at {n_t}");
            assert!(buckets.is_power_of_two(), "at {n_t}");
            assert!(
                buckets == previous || buckets == 2 * previous,
                "at {n_t}: {previous} then {buckets}",
            );
            previous = buckets;
        }
        assert_eq!(previous, TOP_BUCKET_COUNT);
    }

    #[test]
    fn small_topic_pick_count_at_the_edges() {
        // (n_t, peers picked with k = 3, with k = 10, with k = 20)
        let cases = [
            (0, 0, 0, 0),
            (1, 0, 0, 0),
            (2, 1, 1, 1),
            (11, 10, 10, 10),
            (12, 3, 10, 20),
            (40, 3, 10, 20),
            (41, 3, 10, 20),
        ];
        for (n_t, with_3, with_10, with_20) in cases {
            assert_eq!(effective_pick_count(3, n_t), with_3, "k = 3, N_T = {n_t}");
            assert_eq!(
                effective_pick_count(10, n_t),
                with_10,
                "k = 10, N_T = {n_t}"
            );
            assert_eq!(
                effective_pick_count(20, n_t),
                with_20,
                "k = 20, N_T = {n_t}"
            );
        }
        assert_eq!(SMALL_TOPIC_COMPLETE_PEERS, 10);
    }

    #[test]
    fn small_topic_cap_at_the_edges() {
        // (n_t, cap with C = 5, with C = 24, with C = 100)
        let cases = [
            (0, 5, 24, 100),
            (1, 5, 24, 100),
            (11, 10, 24, 100),
            (12, 11, 24, 100),
            (26, 25, 25, 100),
            (40, 39, 39, 100),
            (41, 5, 24, 100),
        ];
        for (n_t, with_5, with_24, with_100) in cases {
            assert_eq!(effective_cap(5, n_t), with_5, "C = 5, N_T = {n_t}");
            assert_eq!(effective_cap(24, n_t), with_24, "C = 24, N_T = {n_t}");
            assert_eq!(effective_cap(100, n_t), with_100, "C = 100, N_T = {n_t}");
        }
    }

    /// Populations around the table's range, and any at all.
    fn any_population() -> impl Strategy<Value = usize> {
        prop_oneof![0_usize..=60, 0_usize..=13_000, any::<usize>()]
    }

    /// Pick counts and budgets of the size of a small topic, and any at all.
    fn any_parameter() -> impl Strategy<Value = usize> {
        prop_oneof![0_usize..=60, any::<usize>()]
    }

    proptest! {
        #[test]
        fn bucket_count_is_monotone(a in any_population(), b in any_population()) {
            let (smaller, larger) = (a.min(b), a.max(b));
            prop_assert!(bucket_count(smaller) <= bucket_count(larger));
        }

        #[test]
        fn bucket_count_is_a_power_of_two_within_the_table(n_t in any_population()) {
            let buckets = bucket_count(n_t);
            prop_assert!(buckets.is_power_of_two());
            prop_assert!((1..=TOP_BUCKET_COUNT).contains(&buckets));
            prop_assert_eq!(buckets, bucket_count_by_row(n_t));
        }

        #[test]
        fn with_the_gate_off_the_cap_covers_every_peer(
            c in any_parameter(),
            n_t in any_population(),
        ) {
            let cap = effective_cap(c, n_t);
            prop_assert!(cap >= c);
            if bucket_count(n_t) == 1 {
                prop_assert_eq!(cap, c.max(n_t.saturating_sub(1)));
            } else {
                prop_assert_eq!(cap, c);
            }
        }

        #[test]
        fn a_small_topic_is_complete_and_a_larger_one_keeps_the_pick_count(
            k in any_parameter(),
            n_t in any_population(),
        ) {
            let peers = n_t.saturating_sub(1);
            let picks = effective_pick_count(k, n_t);
            prop_assert!(picks >= k.min(peers));
            if bucket_count(n_t) == 1 && peers <= SMALL_TOPIC_COMPLETE_PEERS {
                prop_assert_eq!(picks, peers);
            } else {
                prop_assert_eq!(picks, k);
            }
        }
    }
}
