//! The relay gate of the evaluated hash baseline (CIP, "The verifiable
//! gate").
//!
//! For a pair of nodes `a`, `b` on topic `T` under the epoch randomness `η`,
//! both ends build the same preimage, `136 + |η|` bytes under the relay tag:
//!
//! | Size | Content |
//! | ---: | --- |
//! | 4 + 20 | `LP("pubsub/gate/relay/v1")` |
//! | 4 + \|η\| | `LP(η)` |
//! | 4 + 32 | `LP(T)` |
//! | 4 + 32 | `LP(the smaller key, by raw bytes)` |
//! | 4 + 32 | `LP(the larger key, by raw bytes)` |
//!
//! The draw is the first eight bytes of the SHA-256 digest of the preimage,
//! read as a big-endian unsigned integer. With a bucket count `B` the pair
//! passes iff `B ≤ 1` or `draw mod B = 0`. Because the keys are sorted before
//! they enter the preimage, both ends compute the same answer and neither
//! can claim a link the other cannot see.

use sha2::{Digest, Sha256};

use super::lp::lp_into;
use super::tags;

/// The preimage without the tag and the randomness: five length prefixes,
/// the topic and the two keys.
const FIXED_LEN: usize = 5 * 4 + 3 * 32;

/// The gate preimage under `tag`: `LP(tag) ‖ LP(η) ‖ LP(T) ‖ LP(min(a, b)) ‖
/// LP(max(a, b))`, the two keys compared as raw bytes.
#[must_use]
pub fn preimage(tag: &[u8], eta: &[u8], topic: &[u8; 32], a: &[u8; 32], b: &[u8; 32]) -> Vec<u8> {
    let (smaller, larger) = if a <= b { (a, b) } else { (b, a) };
    let capacity = FIXED_LEN
        .saturating_add(tag.len())
        .saturating_add(eta.len());
    let mut out = Vec::with_capacity(capacity);
    lp_into(&mut out, tag);
    lp_into(&mut out, eta);
    lp_into(&mut out, topic);
    lp_into(&mut out, smaller);
    lp_into(&mut out, larger);
    out
}

/// The pair's draw under the relay tag: the first eight bytes of
/// `SHA-256(preimage)` as a big-endian `u64`.
#[must_use]
pub fn draw(eta: &[u8], topic: &[u8; 32], a: &[u8; 32], b: &[u8; 32]) -> u64 {
    let digest: [u8; 32] = Sha256::digest(preimage(tags::GATE_RELAY_V1, eta, topic, a, b)).into();
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = digest;
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

/// Whether the pair passes the gate with `buckets` buckets: always if
/// `buckets` is 0 or 1 (the gate is off), otherwise iff the draw is a
/// multiple of `buckets`.
#[must_use]
pub fn holds(eta: &[u8], topic: &[u8; 32], a: &[u8; 32], b: &[u8; 32], buckets: u64) -> bool {
    buckets <= 1 || draw(eta, topic, a, b) % buckets == 0
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{draw, holds, preimage};
    use crate::cip::tags::GATE_RELAY_V1;

    /// Every bucket count of the CIP's Table 2.
    const TABLE_BUCKETS: [u64; 10] = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512];

    // ---- the design's two vectors ----

    /// RFC 8032 test 1's public key.
    const KEY_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    /// RFC 8032 test 2's public key. As raw bytes it sorts before `KEY_1`.
    const KEY_2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const VECTOR_1_PREIMAGE: &str = "000000147075627375622f676174652f72656c61792f7631\
         00000020a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
         00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         000000203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c\
         00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const VECTOR_1_DIGEST: &str =
        "675ba3a2260c7f2a139c6ec94b1e0b1c97a0753c2c70ebeecb86e78f6798eef1";
    const VECTOR_1_DRAW: u64 = 0x675b_a3a2_260c_7f2a;
    const VECTOR_2_DIGEST: &str =
        "a57b5c23f5bcb600f3c99c0b6184f9e50bfbe6ee5f2a47c1e8fc6985db5a0e2d";
    const VECTOR_2_DRAW: u64 = 0xa57b_5c23_f5bc_b600;

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text)
            .expect("test vector is hex")
            .try_into()
            .expect("test vector has its length")
    }

    /// `first`, `first + 1`, … for `N` bytes.
    fn counting<const N: usize>(first: u8) -> [u8; N] {
        let mut out = [0; N];
        for (byte, value) in out.iter_mut().zip(first..) {
            *byte = value;
        }
        out
    }

    fn vector_1_eta() -> [u8; 32] {
        counting(0xa0)
    }

    fn vector_2_eta() -> [u8; 32] {
        let mut eta = [0; 32];
        eta[31] = 0x36;
        eta
    }

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    #[test]
    fn vector_1_preimage_digest_and_draw() {
        let (eta, topic) = (vector_1_eta(), counting::<32>(0x00));
        let (a, b) = (array::<32>(KEY_1), array::<32>(KEY_2));
        let expected = hex::decode(VECTOR_1_PREIMAGE).expect("test vector is hex");
        assert_eq!(expected.len(), 168);

        let bytes = preimage(GATE_RELAY_V1, &eta, &topic, &a, &b);
        assert_eq!(bytes, expected);
        assert_eq!(sha256(&bytes), array::<32>(VECTOR_1_DIGEST));
        assert_eq!(draw(&eta, &topic, &a, &b), VECTOR_1_DRAW);
    }

    #[test]
    fn vector_1_passes_at_one_and_two_buckets_only() {
        let (eta, topic) = (vector_1_eta(), counting::<32>(0x00));
        let (a, b) = (array::<32>(KEY_1), array::<32>(KEY_2));
        for buckets in TABLE_BUCKETS {
            assert_eq!(
                holds(&eta, &topic, &a, &b, buckets),
                buckets <= 2,
                "{buckets} buckets",
            );
            assert_eq!(
                holds(&eta, &topic, &b, &a, buckets),
                buckets <= 2,
                "{buckets} buckets, keys swapped",
            );
        }
    }

    #[test]
    fn vector_2_passes_at_every_table_bucket_count() {
        let (eta, topic) = (vector_2_eta(), counting::<32>(0x00));
        let (a, b) = (array::<32>(KEY_1), array::<32>(KEY_2));

        let bytes = preimage(GATE_RELAY_V1, &eta, &topic, &a, &b);
        assert_eq!(bytes.len(), 168);
        assert_eq!(sha256(&bytes), array::<32>(VECTOR_2_DIGEST));
        assert_eq!(draw(&eta, &topic, &a, &b), VECTOR_2_DRAW);
        for buckets in TABLE_BUCKETS {
            assert!(holds(&eta, &topic, &a, &b, buckets), "{buckets} buckets");
        }
        // The low nine bits of the draw are zero and the tenth is not.
        assert!(!holds(&eta, &topic, &a, &b, 1024));
    }

    #[test]
    fn the_smaller_key_by_raw_bytes_comes_first() {
        let (eta, topic) = (vector_1_eta(), counting::<32>(0x00));
        // Unsigned comparison from the first byte on: `7f…` before `80…`,
        // and a difference in the last byte decides when all others agree.
        let mut low = [0x7f; 32];
        let high = [0x80; 32];
        for (a, b) in [(low, high), (high, low)] {
            let bytes = preimage(GATE_RELAY_V1, &eta, &topic, &a, &b);
            assert_eq!(bytes[100..132], low);
            assert_eq!(bytes[136..168], high);
        }
        low = [0x80; 32];
        low[31] = 0x7f;
        for (a, b) in [(low, high), (high, low)] {
            let bytes = preimage(GATE_RELAY_V1, &eta, &topic, &a, &b);
            assert_eq!(bytes[100..132], low);
            assert_eq!(bytes[136..168], high);
        }
    }

    #[test]
    fn the_tag_is_part_of_the_preimage() {
        let (eta, topic) = (vector_1_eta(), counting::<32>(0x00));
        let (a, b) = (array::<32>(KEY_1), array::<32>(KEY_2));
        let relay = preimage(GATE_RELAY_V1, &eta, &topic, &a, &b);
        let other = preimage(b"pubsub/gate/other/v1", &eta, &topic, &a, &b);
        assert_eq!(relay.len(), other.len());
        assert_ne!(relay, other);
        assert_eq!(&other[4..24], b"pubsub/gate/other/v1");
    }

    // ---- properties ----

    /// The inputs of one gate evaluation: η of 1 to 64 bytes, the topic and
    /// the two keys.
    type Inputs = (Vec<u8>, [u8; 32], [u8; 32], [u8; 32]);

    fn any_inputs() -> impl Strategy<Value = Inputs> {
        (
            proptest::collection::vec(any::<u8>(), 1..=64),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
        )
    }

    proptest! {
        #[test]
        fn preimage_has_the_five_fields_in_order((eta, topic, a, b) in any_inputs()) {
            let bytes = preimage(GATE_RELAY_V1, &eta, &topic, &a, &b);
            prop_assert_eq!(bytes.len(), 136 + eta.len());

            let mut expected = Vec::new();
            let fields: [&[u8]; 5] = [GATE_RELAY_V1, &eta, &topic, (&a).min(&b), (&a).max(&b)];
            for field in fields {
                expected.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
                expected.extend_from_slice(field);
            }
            prop_assert_eq!(bytes, expected);
        }

        #[test]
        fn draw_is_the_first_eight_digest_bytes_big_endian((eta, topic, a, b) in any_inputs()) {
            let digest = sha256(&preimage(GATE_RELAY_V1, &eta, &topic, &a, &b));
            let mut expected = 0_u64;
            for byte in &digest[..8] {
                expected = (expected << 8) | u64::from(*byte);
            }
            prop_assert_eq!(draw(&eta, &topic, &a, &b), expected);
        }

        #[test]
        fn the_gate_is_symmetric_in_its_two_keys(
            (eta, topic, a, b) in any_inputs(),
            buckets in any::<u64>(),
            table_bucket in proptest::sample::select(TABLE_BUCKETS.to_vec()),
        ) {
            prop_assert_eq!(
                preimage(GATE_RELAY_V1, &eta, &topic, &a, &b),
                preimage(GATE_RELAY_V1, &eta, &topic, &b, &a),
            );
            prop_assert_eq!(draw(&eta, &topic, &a, &b), draw(&eta, &topic, &b, &a));
            for buckets in [buckets, buckets % 8, table_bucket] {
                prop_assert_eq!(
                    holds(&eta, &topic, &a, &b, buckets),
                    holds(&eta, &topic, &b, &a, buckets),
                );
            }
        }

        #[test]
        fn zero_or_one_bucket_admits_every_pair((eta, topic, a, b) in any_inputs()) {
            prop_assert!(holds(&eta, &topic, &a, &b, 0));
            prop_assert!(holds(&eta, &topic, &a, &b, 1));
        }

        #[test]
        fn the_pair_passes_iff_the_draw_is_a_multiple_of_the_bucket_count(
            (eta, topic, a, b) in any_inputs(),
            buckets in prop_oneof![2_u64..=1024, 2_u64..],
        ) {
            prop_assert_eq!(
                holds(&eta, &topic, &a, &b, buckets),
                draw(&eta, &topic, &a, &b) % buckets == 0,
            );
        }

        #[test]
        fn for_a_power_of_two_the_gate_is_a_mask_on_the_low_bits(
            (eta, topic, a, b) in any_inputs(),
            bits in 0_u32..64,
        ) {
            let low_bits_are_zero = draw(&eta, &topic, &a, &b).trailing_zeros() >= bits;
            prop_assert_eq!(holds(&eta, &topic, &a, &b, 1 << bits), low_bits_are_zero);
        }

        #[test]
        fn passing_at_twice_the_bucket_count_implies_passing_at_it(
            (eta, topic, a, b) in any_inputs(),
            bits in 0_u32..63,
        ) {
            if holds(&eta, &topic, &a, &b, 2 << bits) {
                prop_assert!(holds(&eta, &topic, &a, &b, 1 << bits));
            }
        }

        #[test]
        fn another_randomness_or_topic_is_another_preimage(
            (eta, topic, a, b) in any_inputs(),
            (other_eta, other_topic, _, _) in any_inputs(),
        ) {
            let bytes = preimage(GATE_RELAY_V1, &eta, &topic, &a, &b);
            prop_assert_eq!(
                bytes == preimage(GATE_RELAY_V1, &other_eta, &topic, &a, &b),
                eta == other_eta,
            );
            prop_assert_eq!(
                bytes == preimage(GATE_RELAY_V1, &eta, &other_topic, &a, &b),
                topic == other_topic,
            );
        }
    }

    /// The properties above run on arbitrary inputs, where a pass at many
    /// bits is rare. This walks one pair through 20,000 randomness values, so
    /// that passes are seen at every bucket count of the table: they nest,
    /// and one evaluation in `B` passes.
    #[test]
    fn one_evaluation_in_b_passes_and_passes_nest() {
        let topic = counting::<32>(0x00);
        let (a, b) = (array::<32>(KEY_1), array::<32>(KEY_2));
        let mut passes = [0_u32; 10];
        for round in 0_u32..20_000 {
            let eta = round.to_be_bytes();
            let mut passed_all_smaller = true;
            for (count, buckets) in passes.iter_mut().zip(TABLE_BUCKETS) {
                let pass = holds(&eta, &topic, &a, &b, buckets);
                assert!(
                    !pass || passed_all_smaller,
                    "round {round}, {buckets} buckets"
                );
                passed_all_smaller = pass;
                *count += u32::from(pass);
            }
        }
        assert_eq!(passes[0], 20_000, "{passes:?}");
        // One pair in `B` passes: each count is within half of 20,000 / B
        // (39 expected at 512 buckets).
        for (count, buckets) in passes.iter().zip(TABLE_BUCKETS) {
            let expected = 20_000 / buckets;
            assert!(
                (expected / 2..=expected * 3 / 2).contains(&u64::from(*count)),
                "{count} passes at {buckets} buckets: {passes:?}",
            );
        }
    }
}
