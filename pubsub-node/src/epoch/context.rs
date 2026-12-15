//! The epoch context: an epoch's index and its randomness.
//!
//! These are plain values with no behaviour beyond construction and access.
//! The state holds one [`EpochContext`] and hands it to the strategy seams
//! through the view; the gate and the pick draw read the randomness from it.
//!
//! The prototype profile's epoch is a bare `u64` nonce. It is carried here as
//! the randomness made of the nonce's eight little-endian bytes
//! ([`EpochRandomness::from_nonce`]), which are the bytes the prototype
//! encodings have always written, at epoch index zero
//! ([`EpochContext::prototype`]).

use std::fmt;

/// Index of a dissemination epoch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct EpochIndex(u64);

impl EpochIndex {
    /// The first epoch.
    pub const ZERO: Self = Self(0);

    /// The epoch with this index.
    #[must_use]
    pub const fn new(index: u64) -> Self {
        Self(index)
    }

    /// The index as a number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The index as eight big-endian bytes, the form byte encodings take it
    /// in.
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    /// The following epoch, or `None` after the last representable one.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

impl fmt::Display for EpochIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The randomness of one epoch: a byte string of 1 to
/// [`MAX_LEN`](Self::MAX_LEN) bytes, held inline.
///
/// A value of this type always holds a length in that range, so code that
/// receives one need not check it again.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct EpochRandomness {
    /// Number of bytes in use; between 1 and `MAX_LEN`.
    len: u8,
    /// The bytes, followed by zeros. Keeping the unused tail at zero is what
    /// makes the derived equality and hash those of the byte string.
    bytes: [u8; Self::MAX_LEN],
}

impl EpochRandomness {
    /// The longest randomness, in bytes.
    pub const MAX_LEN: usize = 64;

    /// The randomness of a prototype-profile epoch: the eight little-endian
    /// bytes of its nonce.
    #[must_use]
    pub fn from_nonce(nonce: u64) -> Self {
        let mut bytes = [0u8; Self::MAX_LEN];
        bytes[..8].copy_from_slice(&nonce.to_le_bytes());
        Self { len: 8, bytes }
    }

    /// The randomness made of `bytes`, or `None` if there are none or more
    /// than [`MAX_LEN`](Self::MAX_LEN).
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > Self::MAX_LEN {
            return None;
        }
        let len = u8::try_from(bytes.len()).ok()?;
        let mut held = [0u8; Self::MAX_LEN];
        held[..bytes.len()].copy_from_slice(bytes);
        Some(Self { len, bytes: held })
    }

    /// The bytes of the randomness.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The nonce this randomness was made from: `Some` exactly when it is
    /// eight bytes long, read little-endian.
    #[must_use]
    pub fn as_nonce(&self) -> Option<u64> {
        <[u8; 8]>::try_from(self.as_bytes())
            .ok()
            .map(u64::from_le_bytes)
    }
}

impl fmt::Debug for EpochRandomness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EpochRandomness(")?;
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// The epoch a node is in: its index and its randomness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochContext {
    /// Which epoch this is.
    pub index: EpochIndex,
    /// The epoch's randomness, which the gate and the pick draw hash.
    pub randomness: EpochRandomness,
}

impl EpochContext {
    /// The context of a prototype-profile node whose epoch nonce is `nonce`:
    /// index zero, with the nonce as the randomness.
    #[must_use]
    pub fn prototype(nonce: u64) -> Self {
        Self {
            index: EpochIndex::ZERO,
            randomness: EpochRandomness::from_nonce(nonce),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    use proptest::prelude::*;

    use super::{EpochContext, EpochIndex, EpochRandomness};

    fn hash_of(value: &EpochRandomness) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    /// Two byte strings in range: unrelated, the same, or one the other with
    /// a zero byte appended.
    fn byte_string_pair() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
        let unrelated = (
            proptest::collection::vec(any::<u8>(), 1..=64),
            proptest::collection::vec(any::<u8>(), 1..=64),
        );
        let same = proptest::collection::vec(any::<u8>(), 1..=64).prop_map(|a| (a.clone(), a));
        let zero_appended = proptest::collection::vec(any::<u8>(), 1..=63).prop_map(|a| {
            let mut longer = a.clone();
            longer.push(0);
            (a, longer)
        });
        prop_oneof![unrelated, same, zero_appended]
    }

    // ---- EpochRandomness --------------------------------------------------

    #[test]
    fn randomness_rejects_zero_and_sixty_five_bytes() {
        assert_eq!(EpochRandomness::from_bytes(&[]), None);
        assert_eq!(EpochRandomness::from_bytes(&[0x11; 65]), None);
    }

    #[test]
    fn randomness_accepts_one_and_sixty_four_bytes() {
        let one = EpochRandomness::from_bytes(&[0x2a]).expect("one byte is in range");
        assert_eq!(one.as_bytes(), &[0x2a]);
        let longest = EpochRandomness::from_bytes(&[0x11; 64]).expect("64 bytes are in range");
        assert_eq!(longest.as_bytes(), &[0x11; 64]);
        assert_eq!(EpochRandomness::MAX_LEN, 64);
    }

    // The byte order, as a literal: the least significant byte comes first.
    #[test]
    fn a_nonce_is_its_eight_little_endian_bytes() {
        let randomness = EpochRandomness::from_nonce(0x0102_0304_0506_0708);
        assert_eq!(
            randomness.as_bytes(),
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01],
        );
        assert_eq!(randomness.as_nonce(), Some(0x0102_0304_0506_0708));
        assert_eq!(EpochRandomness::from_nonce(0).as_bytes(), &[0u8; 8]);
    }

    // A trailing zero byte is part of the value: the inline storage's padding
    // never makes two different byte strings equal.
    #[test]
    fn a_trailing_zero_byte_is_significant() {
        let short = EpochRandomness::from_bytes(&[1]).expect("in range");
        let long = EpochRandomness::from_bytes(&[1, 0]).expect("in range");
        assert_ne!(short, long);
        assert_eq!(short.as_bytes().len(), 1);
        assert_eq!(long.as_bytes().len(), 2);
    }

    #[test]
    fn randomness_debug_is_lowercase_hex() {
        let randomness = EpochRandomness::from_bytes(&[0x00, 0xab, 0xcd, 0x0f]).expect("in range");
        assert_eq!(format!("{randomness:?}"), "EpochRandomness(00abcd0f)");
    }

    proptest! {
        #[test]
        fn a_nonce_round_trips_through_its_bytes(nonce in any::<u64>()) {
            let randomness = EpochRandomness::from_nonce(nonce);
            prop_assert_eq!(randomness.as_nonce(), Some(nonce));
            prop_assert_eq!(randomness.as_bytes(), &nonce.to_le_bytes()[..]);
            let from_bytes = EpochRandomness::from_bytes(&nonce.to_le_bytes()).expect("in range");
            prop_assert_eq!(randomness, from_bytes);
            prop_assert_eq!(hash_of(&randomness), hash_of(&from_bytes));
        }

        #[test]
        fn bytes_in_range_round_trip(bytes in proptest::collection::vec(any::<u8>(), 1..=64)) {
            let randomness = EpochRandomness::from_bytes(&bytes);
            prop_assert_eq!(randomness.map(|r| r.as_bytes().to_vec()), Some(bytes));
        }

        #[test]
        fn longer_byte_strings_are_rejected(
            bytes in proptest::collection::vec(any::<u8>(), 65..=200),
        ) {
            prop_assert_eq!(EpochRandomness::from_bytes(&bytes), None);
        }

        // Only an eight-byte value is a nonce, and it is the little-endian
        // reading of those bytes.
        #[test]
        fn only_eight_bytes_read_as_a_nonce(
            bytes in proptest::collection::vec(any::<u8>(), 1..=64),
        ) {
            let randomness = EpochRandomness::from_bytes(&bytes).expect("in range");
            let expected = <[u8; 8]>::try_from(bytes.as_slice()).ok().map(u64::from_le_bytes);
            prop_assert_eq!(randomness.as_nonce(), expected);
        }

        // Equality is that of the byte string, between strings that are
        // unrelated, the same, or the same up to a trailing zero byte.
        #[test]
        fn equality_follows_the_bytes((a, b) in byte_string_pair()) {
            let ra = EpochRandomness::from_bytes(&a).expect("in range");
            let rb = EpochRandomness::from_bytes(&b).expect("in range");
            prop_assert_eq!(ra == rb, a == b);
        }

        // Two values built separately from the same bytes are equal and hash
        // alike.
        #[test]
        fn the_same_bytes_are_equal_and_hash_alike(
            bytes in proptest::collection::vec(any::<u8>(), 1..=64),
        ) {
            let one = EpochRandomness::from_bytes(&bytes).expect("in range");
            let other = EpochRandomness::from_bytes(&bytes).expect("in range");
            prop_assert_eq!(one, other);
            prop_assert_eq!(hash_of(&one), hash_of(&other));
        }
    }

    // ---- EpochIndex -------------------------------------------------------

    #[test]
    fn checked_next_stops_at_the_last_index() {
        assert_eq!(EpochIndex::new(u64::MAX).checked_next(), None);
        assert_eq!(
            EpochIndex::new(u64::MAX - 1).checked_next(),
            Some(EpochIndex::new(u64::MAX)),
        );
        assert_eq!(EpochIndex::ZERO.checked_next(), Some(EpochIndex::new(1)));
    }

    #[test]
    fn index_bytes_are_big_endian() {
        assert_eq!(
            EpochIndex::new(0x0102_0304_0506_0708).to_be_bytes(),
            [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        );
    }

    #[test]
    fn zero_is_the_default_index() {
        assert_eq!(EpochIndex::ZERO, EpochIndex::new(0));
        assert_eq!(EpochIndex::default(), EpochIndex::ZERO);
        assert_eq!(EpochIndex::ZERO.get(), 0);
    }

    proptest! {
        #[test]
        fn index_round_trips_and_orders_as_its_number(a in any::<u64>(), b in any::<u64>()) {
            prop_assert_eq!(EpochIndex::new(a).get(), a);
            prop_assert_eq!(EpochIndex::new(a).cmp(&EpochIndex::new(b)), a.cmp(&b));
            prop_assert_eq!(EpochIndex::new(a).to_be_bytes(), a.to_be_bytes());
            prop_assert_eq!(EpochIndex::new(a).to_string(), a.to_string());
            prop_assert_eq!(
                EpochIndex::new(a).checked_next().map(EpochIndex::get),
                a.checked_add(1),
            );
        }
    }

    // ---- EpochContext -----------------------------------------------------

    proptest! {
        #[test]
        fn the_prototype_context_is_index_zero_with_the_nonce(nonce in any::<u64>()) {
            let context = EpochContext::prototype(nonce);
            prop_assert_eq!(context.index, EpochIndex::ZERO);
            prop_assert_eq!(context.randomness, EpochRandomness::from_nonce(nonce));
            prop_assert_eq!(context.randomness.as_nonce(), Some(nonce));
        }
    }
}
