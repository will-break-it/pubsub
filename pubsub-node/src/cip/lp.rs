//! The length prefix shared by every CIP preimage.
//!
//! `LP(x)` is the length of `x` as a four-byte big-endian unsigned integer,
//! followed by the bytes of `x` (CIP, "Canonical encoding and domain
//! separation"). Fields are joined by plain concatenation, so the prefix is
//! what keeps two different field sequences from producing the same bytes.

/// Appends `LP(x)` to `out`.
///
/// Panics only if `x` is longer than `u32::MAX` bytes. No caller can reach
/// that: every field that enters a preimage is a domain tag, a fixed-size key
/// or identifier, the epoch randomness (at most 64 bytes), or a payload that
/// was bounded when it was decoded.
pub fn lp_into(out: &mut Vec<u8>, x: &[u8]) {
    let len = u32::try_from(x.len()).expect("a length-prefixed field is shorter than 4 GiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(x);
}

/// `LP(x)` as a new vector. See [`lp_into`].
#[must_use]
pub fn lp(x: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(x.len().saturating_add(4));
    lp_into(&mut out, x);
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{lp, lp_into};

    /// Reads back a concatenation of `LP` fields, independently of the code
    /// under test. `None` if the bytes are not such a concatenation.
    fn parse_fields(mut bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
        let mut fields = Vec::new();
        while !bytes.is_empty() {
            let prefix: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
            let len = usize::try_from(u32::from_be_bytes(prefix)).ok()?;
            let end = len.checked_add(4)?;
            fields.push(bytes.get(4..end)?.to_vec());
            bytes = &bytes[end..];
        }
        Some(fields)
    }

    fn concat(fields: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for field in fields {
            lp_into(&mut out, field);
        }
        out
    }

    #[test]
    fn empty_field_is_four_zero_bytes() {
        assert_eq!(lp(b""), [0, 0, 0, 0]);
    }

    #[test]
    fn prefix_is_four_bytes_big_endian() {
        assert_eq!(lp(b"hello"), [0, 0, 0, 5, b'h', b'e', b'l', b'l', b'o']);
        let long = vec![0xab; 0x0001_0203];
        let encoded = lp(&long);
        assert_eq!(encoded[..4], [0x00, 0x01, 0x02, 0x03]);
        assert_eq!(encoded[4..], long[..]);
    }

    #[test]
    fn lp_into_appends_and_keeps_what_was_there() {
        let mut out = vec![0xff];
        lp_into(&mut out, b"a");
        lp_into(&mut out, b"");
        assert_eq!(out, [0xff, 0, 0, 0, 1, b'a', 0, 0, 0, 0]);
    }

    #[test]
    fn moving_a_field_boundary_changes_the_bytes() {
        let split_early = concat(&[b"ab".to_vec(), b"c".to_vec()]);
        let split_late = concat(&[b"a".to_vec(), b"bc".to_vec()]);
        let unsplit = concat(&[b"abc".to_vec()]);
        assert_ne!(split_early, split_late);
        assert_ne!(split_early, unsplit);
        assert_ne!(split_late, unsplit);
    }

    proptest! {
        #[test]
        fn lp_is_the_length_then_the_bytes(x in proptest::collection::vec(any::<u8>(), 0..300)) {
            let encoded = lp(&x);
            prop_assert_eq!(encoded.len(), x.len() + 4);
            prop_assert_eq!(parse_fields(&encoded), Some(vec![x]));
        }

        #[test]
        fn a_field_sequence_reads_back_unchanged(
            fields in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 0..8),
        ) {
            prop_assert_eq!(parse_fields(&concat(&fields)), Some(fields));
        }

        #[test]
        fn different_field_sequences_give_different_bytes(
            left in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..6), 0..5),
            right in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..6), 0..5),
        ) {
            prop_assert_eq!(concat(&left) == concat(&right), left == right);
        }
    }
}
