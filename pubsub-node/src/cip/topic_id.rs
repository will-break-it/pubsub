//! Topic identifier derivation (CIP, "Topic identifier derivation").
//!
//! A topic's identifier is fixed by the transaction that creates it. Its
//! ordinary spending inputs are ordered by their raw 32-byte transaction
//! identifiers, then by output index, and the first in that order seeds the
//! identifier:
//!
//! | Offset | Size | Content |
//! | ---: | ---: | --- |
//! | 0 | 4 + 15 | `LP("pubsub/topic/v1")` |
//! | 19 | 32 | transaction identifier, raw, no length prefix |
//! | 51 | 4 | output index, big-endian |
//!
//! The identifier is `BLAKE2b` with a 32-byte digest over those 55 bytes. A
//! spent output can be consumed only once, so two topics cannot share a
//! seed.

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

use super::lp::lp_into;
use super::tags;

/// The length of the hashed bytes: the length-prefixed tag, the transaction
/// identifier and the index.
const PREIMAGE_LEN: usize = 4 + 15 + 32 + 4;

/// `BLAKE2b` configured for a 32-byte digest.
type Blake2b256 = Blake2b<U32>;

/// A reference to a transaction output: the creating transaction's
/// identifier and the output's index in it.
///
/// The derived order is the CIP's: by the raw bytes of the transaction
/// identifier, then by the index as an unsigned integer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OutputRef {
    /// The raw 32-byte transaction identifier.
    pub tx_id: [u8; 32],
    /// The output index.
    pub index: u32,
}

/// The topic identifier seeded by one output reference.
#[must_use]
pub fn derive(seed: &OutputRef) -> [u8; 32] {
    Blake2b256::digest(preimage(seed)).into()
}

/// The topic identifier of a creating transaction, from its ordinary
/// spending inputs in any order: the smallest input in the CIP's order seeds
/// it. `None` if there is no input.
///
/// The caller passes spending inputs only. Reference inputs and collateral
/// inputs must not be among them.
#[must_use]
pub fn derive_from_inputs(inputs: &[OutputRef]) -> Option<[u8; 32]> {
    inputs.iter().min().map(derive)
}

/// The version 2 identifier of a topic with a post-quantum authority
/// (feature 019, DESIGN, "Identifier and inception"):
///
/// ```text
/// BLAKE2b-256( LP("pubsub/topic/v2") ‖ txid ‖ uint32be(index) ‖ authority_hash )
/// ```
///
/// where `authority_hash` is `BLAKE2b-256` of the authority's
/// `serialiseData` encoding. The identifier binds the authority to the
/// creating transaction. That a topic was created with its authority's
/// consent is shown by the inception event, which this node does not check
/// yet (spec 019, PQ04.4).
#[must_use]
pub fn derive_v2(seed: &OutputRef, authority_hash: &[u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(4 + 15 + 32 + 4 + 32);
    lp_into(&mut preimage, tags::TOPIC_V2);
    preimage.extend_from_slice(&seed.tx_id);
    preimage.extend_from_slice(&seed.index.to_be_bytes());
    preimage.extend_from_slice(authority_hash);
    Blake2b256::digest(preimage).into()
}

/// The 55 bytes that are hashed.
fn preimage(seed: &OutputRef) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREIMAGE_LEN);
    lp_into(&mut out, tags::TOPIC_V1);
    out.extend_from_slice(&seed.tx_id);
    out.extend_from_slice(&seed.index.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{derive, derive_from_inputs, derive_v2, preimage, OutputRef};

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text)
            .expect("test vector is hex")
            .try_into()
            .expect("test vector has its length")
    }

    /// The CIP's vector: the transaction identifier is 31 zero bytes
    /// followed by `01`, the index 0.
    fn cip_seed() -> OutputRef {
        let mut tx_id = [0; 32];
        tx_id[31] = 0x01;
        OutputRef { tx_id, index: 0 }
    }

    /// `00 01 … 1f`.
    fn counting_tx_id() -> [u8; 32] {
        let mut tx_id = [0; 32];
        for (byte, value) in tx_id.iter_mut().zip(0_u8..) {
            *byte = value;
        }
        tx_id
    }

    #[test]
    fn the_cip_vector() {
        let lines = [
            "0000000f7075627375622f746f7069632f7631",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "00000000",
        ];
        let expected = hex::decode(lines.concat()).expect("test vector is hex");
        assert_eq!(expected.len(), 55);
        assert_eq!(preimage(&cip_seed()), expected);
        assert_eq!(
            derive(&cip_seed()),
            array::<32>("852f36c8c08fd0013031bbb81b7bd5ac397393cd784556adf54c506cad41d37a"),
        );
    }

    /// The version 2 vector the contracts pin too
    /// (`contracts/lib/pubsub/preimage.ak`, `topic_id_v2_vector`): the CIP's
    /// seed and the hash of the authority
    /// `C2 [ C0 [4, 00{16} 11{16}], C1 [C0 [4, 22{32}]], C0 [], ab{28} ]`.
    #[test]
    fn the_version_2_vector() {
        let authority_hash =
            array::<32>("eb07f1dffea51128080d163d154a64b38ef52aa20545d5328674c9bb97ce5a77");
        assert_eq!(
            derive_v2(&cip_seed(), &authority_hash),
            array::<32>("4fa991a2bfca88cb7c50d314330e700a532ea6a911bd767c60f7d85ebb530e71"),
        );
    }

    /// A second vector, computed independently for this test, in which no
    /// two bytes of the index are equal: it fixes the index's byte order.
    #[test]
    fn a_vector_with_a_four_byte_index() {
        let seed = OutputRef {
            tx_id: counting_tx_id(),
            index: 0x0102_0304,
        };
        let bytes = preimage(&seed);
        assert_eq!(bytes.len(), 55);
        assert_eq!(bytes[..4], [0, 0, 0, 15]);
        assert_eq!(&bytes[4..19], b"pubsub/topic/v1");
        assert_eq!(bytes[19..51], counting_tx_id());
        assert_eq!(bytes[51..], [0x01, 0x02, 0x03, 0x04]);
        assert_eq!(
            derive(&seed),
            array::<32>("684e739a70a2144b24fecabf1997150b3998d170fb6911dc67a8fdf3a0ebe902"),
        );
    }

    #[test]
    fn inputs_are_ordered_by_transaction_identifier_then_index() {
        let tx = |first: u8, last: u8| {
            let mut tx_id = [0; 32];
            tx_id[0] = first;
            tx_id[31] = last;
            tx_id
        };
        // Ascending in the CIP's order. The first byte of the identifier
        // weighs most and is compared unsigned; the index only decides
        // between outputs of one transaction, and numerically.
        let ascending = [
            OutputRef {
                tx_id: tx(0x00, 0xff),
                index: 9,
            },
            OutputRef {
                tx_id: tx(0x01, 0x00),
                index: 2,
            },
            OutputRef {
                tx_id: tx(0x01, 0x00),
                index: 10,
            },
            OutputRef {
                tx_id: tx(0x01, 0x00),
                index: 256,
            },
            OutputRef {
                tx_id: tx(0x7f, 0x00),
                index: u32::MAX,
            },
            OutputRef {
                tx_id: tx(0x80, 0x00),
                index: 0,
            },
        ];
        for (position, pair) in ascending.windows(2).enumerate() {
            assert!(pair[0] < pair[1], "position {position}");
        }
        for start in 0..ascending.len() {
            let mut inputs = ascending[start..].to_vec();
            assert_eq!(derive_from_inputs(&inputs), Some(derive(&ascending[start])));
            inputs.reverse();
            assert_eq!(derive_from_inputs(&inputs), Some(derive(&ascending[start])));
        }
    }

    #[test]
    fn a_transaction_without_inputs_derives_nothing() {
        assert_eq!(derive_from_inputs(&[]), None);
    }

    #[test]
    fn one_input_is_its_own_seed() {
        assert_eq!(derive_from_inputs(&[cip_seed()]), Some(derive(&cip_seed())));
        assert_eq!(
            derive_from_inputs(&[cip_seed(), cip_seed()]),
            Some(derive(&cip_seed())),
        );
    }

    /// Output references that often share a transaction identifier, so that
    /// the index decides.
    fn any_output_ref() -> impl Strategy<Value = OutputRef> {
        let tx_id = prop_oneof![
            Just([0x00; 32]),
            Just([0x80; 32]),
            Just(counting_tx_id()),
            any::<[u8; 32]>(),
        ];
        let index = prop_oneof![0_u32..4, any::<u32>()];
        (tx_id, index).prop_map(|(tx_id, index)| OutputRef { tx_id, index })
    }

    proptest! {
        #[test]
        fn preimage_is_the_tag_the_identifier_and_the_index(seed in any_output_ref()) {
            let mut expected = vec![0, 0, 0, 15];
            expected.extend_from_slice(b"pubsub/topic/v1");
            expected.extend_from_slice(&seed.tx_id);
            expected.extend_from_slice(&seed.index.to_be_bytes());
            prop_assert_eq!(preimage(&seed), expected);
        }

        #[test]
        fn different_seeds_give_different_identifiers(
            a in any_output_ref(),
            b in any_output_ref(),
        ) {
            prop_assert_eq!(derive(&a) == derive(&b), a == b);
        }

        #[test]
        fn the_order_is_raw_identifier_bytes_then_index(
            a in any_output_ref(),
            b in any_output_ref(),
        ) {
            let key = |output: &OutputRef| (output.tx_id.to_vec(), u64::from(output.index));
            prop_assert_eq!(a.cmp(&b), key(&a).cmp(&key(&b)));
        }

        #[test]
        fn the_smallest_input_seeds_the_identifier_in_any_input_order(
            (inputs, shuffled) in proptest::collection::vec(any_output_ref(), 1..8)
                .prop_flat_map(|inputs| (Just(inputs.clone()), Just(inputs).prop_shuffle())),
        ) {
            let smallest = inputs
                .iter()
                .min_by_key(|output| (output.tx_id.to_vec(), output.index))
                .expect("at least one input");
            prop_assert_eq!(derive_from_inputs(&inputs), Some(derive(smallest)));
            prop_assert_eq!(derive_from_inputs(&shuffled), Some(derive(smallest)));
        }
    }
}
