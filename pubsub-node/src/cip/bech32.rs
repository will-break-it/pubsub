//! The text form of keys: Bech32 (BIP-173) over 32 bytes.
//!
//! A node identity is displayed as Bech32 under the human-readable prefix
//! `pubsub` (CIP, "Display encoding"). The form is for display and
//! interchange only: every preimage consumes the raw key bytes. The same
//! encoding under another prefix holds a secret seed in a key file, so that a
//! secret cannot be mistaken for a public key by eye or by a parser.
//!
//! A string is the text of 32 bytes under a prefix iff it is at most 90
//! characters (the limit of BIP-173), is well-formed Bech32 with the original
//! Bech32 checksum (a Bech32m string is refused), carries exactly that
//! prefix, holds exactly 32 bytes, and is what those 32 bytes encode to. The
//! last rule refuses non-zero padding bits, which the library passes over, so
//! one key has one lowercase text. As BIP-173 requires, a string entirely in
//! uppercase is read as its lowercase form; mixed case is refused.

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Hrp};
use zeroize::Zeroizing;

use crate::crypto::ed25519::{parse_public_key, Ed25519KeyError};

/// The human-readable prefix of a node identity or publisher key.
pub const NODE_HRP: &str = "pubsub";

/// The number of bytes every text form of this module carries: an Ed25519
/// public key or seed.
pub const DATA_LEN: usize = 32;

/// The longest string this module reads: the limit BIP-173 sets for a
/// Bech32 string. Longer input is refused before it is parsed.
pub const MAX_TEXT_LEN: usize = 90;

/// The characters 32 bytes take, five bits each: 256 bits and four of
/// padding.
const DATA_CHARS: usize = 52;

/// The characters of a Bech32 checksum.
const CHECKSUM_CHARS: usize = 6;

/// Why a string was refused as the text form of a key.
#[derive(Clone, Debug, thiserror::Error, Eq, PartialEq)]
pub enum Bech32Error {
    /// Not well-formed Bech32, a failed checksum (a Bech32m string among
    /// them), mixed case, too long, or not the canonical text of its data.
    #[error("not a valid Bech32 string")]
    Invalid,
    /// Valid Bech32 under another prefix. The prefix found is named only
    /// if it is the crate's other one: the prefix of a string is all of it
    /// before its last `1`, so another can be most of the input, which no
    /// refusal repeats.
    #[error("expected prefix '{expected}', found {}", describe_found(*found))]
    WrongPrefix {
        /// The prefix that was asked for.
        expected: &'static str,
        /// The prefix of the string if it is one of the crate's two,
        /// [`NODE_HRP`] or [`SECRET_HRP`](crate::crypto::keyfile::SECRET_HRP);
        /// `None` for any other.
        found: Option<&'static str>,
    },
    /// Valid Bech32 under the right prefix, holding another number of bytes.
    #[error("expected {expected} bytes of data, found {found}")]
    WrongLength {
        /// The number of bytes that was asked for.
        expected: usize,
        /// The number of bytes the string holds.
        found: usize,
    },
    /// The 32 bytes are not a valid Ed25519 public key.
    #[error(transparent)]
    Key(#[from] Ed25519KeyError),
}

/// The Bech32 text of `data` under the prefix `hrp`, in lowercase.
///
/// Panics if `hrp` is not a valid Bech32 prefix. The function is private to
/// the crate for that reason: its callers pass one of the crate's two
/// prefixes, `pubsub` and `pubsub_sk`, and nothing from outside chooses the
/// prefix. The public way to the text of a key is [`encode_public_key`].
#[must_use]
pub(crate) fn encode(hrp: &'static str, data: &[u8; DATA_LEN]) -> String {
    let parsed = Hrp::parse(hrp).expect("the prefix is a constant and a valid Bech32 prefix");
    // Allocated once, at the final size: the text may be that of a seed, and
    // a buffer that grows leaves its earlier contents behind.
    let mut out = String::with_capacity(hrp.len().saturating_add(1 + DATA_CHARS + CHECKSUM_CHARS));
    // A prefix is at most 83 characters, and 32 bytes add 59: far below the
    // 1023 characters the checksum covers. Writing to a string cannot fail.
    bech32::encode_lower_to_fmt::<Bech32, String>(&mut out, parsed, data)
        .expect("the text of 32 bytes is within the code length");
    out
}

/// The words a refusal uses for the prefix it found.
fn describe_found(found: Option<&'static str>) -> String {
    match found {
        Some(prefix) => format!("'{prefix}'"),
        None => "another".to_owned(),
    }
}

/// Reads the 32 bytes that `text` carries under the prefix `expected_hrp`.
///
/// The rules are those of the module documentation, applied in this order:
/// length of the input, Bech32 form and checksum, prefix, number of bytes,
/// canonical text. Nothing of the input but its prefix enters an error; the
/// prefix of a Bech32 string is everything before its last `1`, which for
/// input that is not the text of a key can be most of it.
///
/// Private to the crate, as [`encode`] is: `expected_hrp` is one of the
/// crate's two prefixes. The public way to read a key is
/// [`decode_public_key`].
pub(crate) fn decode(
    expected_hrp: &'static str,
    text: &str,
) -> Result<[u8; DATA_LEN], Bech32Error> {
    if text.len() > MAX_TEXT_LEN {
        return Err(Bech32Error::Invalid);
    }
    let checked = CheckedHrpstring::new::<Bech32>(text).map_err(|_| Bech32Error::Invalid)?;
    let found = checked.hrp().to_lowercase();
    if found != expected_hrp {
        return Err(Bech32Error::WrongPrefix {
            expected: expected_hrp,
            found: [NODE_HRP, crate::crypto::keyfile::SECRET_HRP]
                .into_iter()
                .find(|known| *known == found),
        });
    }
    // The bytes may be a secret seed, so every copy made here is overwritten
    // when it goes out of scope.
    let mut data = Zeroizing::new([0; DATA_LEN]);
    let mut found = 0_usize;
    for byte in checked.byte_iter() {
        if let Some(slot) = data.get_mut(found) {
            *slot = byte;
        }
        found = found.saturating_add(1);
    }
    if found != DATA_LEN {
        return Err(Bech32Error::WrongLength {
            expected: DATA_LEN,
            found,
        });
    }
    // The library reads the data characters five bits at a time and drops
    // what is left over without looking at it. Encoding the bytes again and
    // comparing leaves one text per value. The prefixes are equal, so the
    // prefix passed on is a valid one.
    let canonical = Zeroizing::new(encode(expected_hrp, &data));
    if !canonical.eq_ignore_ascii_case(text) {
        return Err(Bech32Error::Invalid);
    }
    Ok(*data)
}

/// The display form of a node identity or publisher key: Bech32 under
/// `pubsub`.
#[must_use]
pub fn encode_public_key(key: &[u8; DATA_LEN]) -> String {
    encode(NODE_HRP, key)
}

/// Reads a public key from its display form. The bytes are accepted only if
/// they are a valid Ed25519 public key ([`parse_public_key`]), so a text
/// form never yields a key the node would refuse elsewhere.
pub fn decode_public_key(text: &str) -> Result<[u8; DATA_LEN], Bech32Error> {
    let key = decode(NODE_HRP, text)?;
    parse_public_key(&key)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use bech32::primitives::iter::Fe32IterExt;
    use bech32::{Bech32, Bech32m, Fe32, Hrp};
    use proptest::prelude::*;

    use super::{
        decode, decode_public_key, encode, encode_public_key, Bech32Error, DATA_LEN, MAX_TEXT_LEN,
        NODE_HRP,
    };
    use crate::crypto::ed25519::{Ed25519KeyError, Ed25519Signer};

    /// The prefix of a secret seed in a key file.
    const SECRET_HRP: &str = "pubsub_sk";

    fn array<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text)
            .expect("test vector is hex")
            .try_into()
            .expect("test vector has its length")
    }

    /// RFC 8032 test 1: the seed and its public key.
    fn seed_1() -> [u8; 32] {
        array("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    }
    fn key_1() -> [u8; 32] {
        array("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    }
    /// RFC 8032 test 2's public key.
    fn key_2() -> [u8; 32] {
        array("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    }

    const KEY_1_TEXT: &str = "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7";
    const KEY_2_TEXT: &str = "pubsub184qp0slggwy44y4hp2n56xm7hjwfstx09mzfdrxqe42lz2h5vcxqe3vgyz";
    const SEED_1_TEXT: &str =
        "pubsub_sk1n4smr800l4dxpw5yft6f9mpvc3zyn3tf0vexjxts8wkqx89w0asqd4pt74";

    // The strings below were computed with the reference algorithm of
    // BIP-173 and BIP-350, independently of the library.

    /// Key 1 under `pubsub` with the Bech32m checksum.
    const KEY_1_BECH32M: &str = "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydqqzp6ru";
    /// Key 1 under the prefix `pubsuc`.
    const KEY_1_OTHER_PREFIX: &str =
        "pubsuc16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq24pnmq";
    /// The first 31 bytes of key 1 under `pubsub`.
    const KEY_1_SHORT: &str = "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82yg38mhn";
    /// Key 1 followed by a zero byte, under `pubsub`.
    const KEY_1_LONG: &str = "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydqqevgdc6";
    /// Key 1 under `pubsub` with the lowest of its four padding bits set and
    /// a valid checksum over that.
    const KEY_1_PADDING: &str = "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydpgg9rmv";

    /// The Bech32 text of arbitrary bytes, by the library: the generator of
    /// well-formed strings that the decoder must nevertheless refuse.
    fn library_text(hrp: &str, data: &[u8]) -> String {
        bech32::encode::<Bech32>(Hrp::parse(hrp).expect("valid prefix"), data)
            .expect("within the library's limit")
    }

    // ---- vectors ----

    #[test]
    fn the_public_key_vectors() {
        assert_eq!(encode_public_key(&key_1()), KEY_1_TEXT);
        assert_eq!(KEY_1_TEXT.len(), 65);
        assert_eq!(encode_public_key(&key_2()), KEY_2_TEXT);
        assert_eq!(encode(NODE_HRP, &key_1()), KEY_1_TEXT);
    }

    #[test]
    fn the_secret_seed_vector() {
        assert_eq!(encode(SECRET_HRP, &seed_1()), SEED_1_TEXT);
        assert_eq!(SEED_1_TEXT.len(), 68);
    }

    #[test]
    fn the_vectors_decode() {
        assert_eq!(decode_public_key(KEY_1_TEXT), Ok(key_1()));
        assert_eq!(decode_public_key(KEY_2_TEXT), Ok(key_2()));
        assert_eq!(decode(NODE_HRP, KEY_1_TEXT), Ok(key_1()));
        assert_eq!(decode(SECRET_HRP, SEED_1_TEXT), Ok(seed_1()));
    }

    #[test]
    fn the_node_prefix_is_the_cips() {
        assert_eq!(NODE_HRP, "pubsub");
        assert_eq!(DATA_LEN, 32);
        assert_eq!(MAX_TEXT_LEN, 90);
    }

    // ---- refusals ----

    #[test]
    fn a_bech32m_string_is_rejected() {
        assert_eq!(decode_public_key(KEY_1_BECH32M), Err(Bech32Error::Invalid));
        assert_eq!(decode(NODE_HRP, KEY_1_BECH32M), Err(Bech32Error::Invalid));
        // It is a well-formed Bech32m string of the same key, so the checksum
        // variant is the only reason.
        let hrp = Hrp::parse(NODE_HRP).expect("valid prefix");
        assert_eq!(
            bech32::encode::<Bech32m>(hrp, &key_1()).expect("short enough"),
            KEY_1_BECH32M,
        );
    }

    #[test]
    fn another_prefix_is_rejected() {
        assert_eq!(
            decode_public_key(KEY_1_OTHER_PREFIX),
            Err(Bech32Error::WrongPrefix {
                expected: "pubsub",
                found: None,
            }),
        );
        assert_eq!(KEY_1_OTHER_PREFIX, library_text("pubsuc", &key_1()));
        // The prefix found is the input's own, and no refusal repeats it.
        let shown = decode_public_key(KEY_1_OTHER_PREFIX)
            .expect_err("refused")
            .to_string();
        assert_eq!(shown, "expected prefix 'pubsub', found another");
    }

    #[test]
    fn a_secret_is_not_read_as_a_public_key_nor_the_reverse() {
        assert_eq!(
            decode_public_key(SEED_1_TEXT),
            Err(Bech32Error::WrongPrefix {
                expected: "pubsub",
                found: Some(SECRET_HRP),
            }),
        );
        assert_eq!(
            decode(SECRET_HRP, KEY_1_TEXT),
            Err(Bech32Error::WrongPrefix {
                expected: "pubsub_sk",
                found: Some(NODE_HRP),
            }),
        );
    }

    #[test]
    fn another_length_is_rejected() {
        assert_eq!(
            decode_public_key(KEY_1_SHORT),
            Err(Bech32Error::WrongLength {
                expected: 32,
                found: 31,
            }),
        );
        assert_eq!(
            decode_public_key(KEY_1_LONG),
            Err(Bech32Error::WrongLength {
                expected: 32,
                found: 33,
            }),
        );
        assert_eq!(KEY_1_SHORT, library_text(NODE_HRP, &key_1()[..31]));
        assert_eq!(
            decode(NODE_HRP, &library_text(NODE_HRP, &[])),
            Err(Bech32Error::WrongLength {
                expected: 32,
                found: 0,
            }),
        );
    }

    #[test]
    fn non_zero_padding_is_rejected() {
        assert_eq!(decode_public_key(KEY_1_PADDING), Err(Bech32Error::Invalid));
        // The string is well-formed, has a valid checksum and carries key 1:
        // the same data characters as the vector with one padding bit set.
        let hrp = Hrp::parse(NODE_HRP).expect("valid prefix");
        let data = &KEY_1_TEXT[NODE_HRP.len() + 1..KEY_1_TEXT.len() - 6];
        let mut symbols: Vec<Fe32> = data
            .chars()
            .map(|c| Fe32::from_char(c).expect("a Bech32 character"))
            .collect();
        let last = symbols.pop().expect("52 data characters");
        assert_eq!(last.to_u8() & 0b1111, 0, "the vector's padding is zero");
        symbols.push(Fe32::try_from(last.to_u8() | 1).expect("five bits"));
        let rebuilt: String = symbols
            .into_iter()
            .with_checksum::<Bech32>(&hrp)
            .chars()
            .collect();
        assert_eq!(rebuilt, KEY_1_PADDING);
    }

    #[test]
    fn uppercase_is_read_and_mixed_case_is_rejected() {
        let upper = KEY_1_TEXT.to_uppercase();
        assert_eq!(decode_public_key(&upper), Ok(key_1()));
        assert_eq!(
            decode(SECRET_HRP, &SEED_1_TEXT.to_uppercase()),
            Ok(seed_1()),
        );

        let mixed_prefix = KEY_1_TEXT.replacen("pubsub", "Pubsub", 1);
        assert_eq!(decode_public_key(&mixed_prefix), Err(Bech32Error::Invalid));
        let mixed_data = format!("{}{}", &KEY_1_TEXT[..40], &upper[40..]);
        assert_eq!(decode_public_key(&mixed_data), Err(Bech32Error::Invalid));
        let upper_prefix = format!("PUBSUB{}", &KEY_1_TEXT[6..]);
        assert_eq!(decode_public_key(&upper_prefix), Err(Bech32Error::Invalid));
    }

    #[test]
    fn input_over_the_bech32_limit_is_rejected_unparsed() {
        // 52 bytes under `pubsub` are 97 characters of well-formed Bech32:
        // refused for their length, before the number of bytes is counted.
        let long = library_text(NODE_HRP, &[7; 52]);
        assert_eq!(long.len(), 97);
        assert_eq!(decode(NODE_HRP, &long), Err(Bech32Error::Invalid));
        // The longest prefix that still fits holds 32 bytes within the
        // limit, so the limit refuses no text this module writes.
        let hrp = "p".repeat(MAX_TEXT_LEN - 59);
        let fits = library_text(&hrp, &key_1());
        assert_eq!(fits.len(), MAX_TEXT_LEN);
        let leaked: &'static str = Box::leak(hrp.into_boxed_str());
        assert_eq!(decode(leaked, &fits), Ok(key_1()));
        // A megabyte of input costs nothing.
        assert_eq!(
            decode(NODE_HRP, &"q".repeat(1 << 20)),
            Err(Bech32Error::Invalid),
        );
    }

    #[test]
    fn malformed_strings_are_rejected() {
        for text in [
            "",
            "pubsub",
            "pubsub1",
            "1",
            "pubsub1qqqqqq",
            " pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7",
            "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7 ",
            "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7\n",
            "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx",
            "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kxb",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "pübsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7",
        ] {
            assert_eq!(
                decode_public_key(text),
                Err(Bech32Error::Invalid),
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_text_of_an_invalid_key_is_rejected() {
        let identity = {
            let mut bytes = [0; 32];
            bytes[0] = 1;
            bytes
        };
        let off_curve = {
            let mut bytes = [0; 32];
            bytes[0] = 2;
            bytes
        };
        assert_eq!(
            decode_public_key(&encode_public_key(&identity)),
            Err(Bech32Error::Key(Ed25519KeyError::SmallOrder)),
        );
        assert_eq!(
            decode_public_key(&encode_public_key(&off_curve)),
            Err(Bech32Error::Key(Ed25519KeyError::NotOnCurve)),
        );
        // The same strings are valid text of 32 bytes: only the key check
        // refuses them.
        assert_eq!(
            decode(NODE_HRP, &encode_public_key(&identity)),
            Ok(identity)
        );
        assert_eq!(
            decode(NODE_HRP, &encode_public_key(&off_curve)),
            Ok(off_curve)
        );
    }

    #[test]
    fn errors_name_the_prefix_and_nothing_else_of_the_input() {
        // A secret with its last character changed, and a secret read where
        // a public key is expected: neither error repeats the data part.
        let data = &SEED_1_TEXT[SECRET_HRP.len() + 1..];
        let mut corrupt = SEED_1_TEXT.to_owned();
        corrupt.pop();
        corrupt.push('q');
        for error in [
            decode(SECRET_HRP, &corrupt).expect_err("the checksum fails"),
            decode_public_key(SEED_1_TEXT).expect_err("another prefix"),
            decode(SECRET_HRP, &SEED_1_TEXT[..60]).expect_err("truncated"),
        ] {
            let shown = format!("{error} {error:?}");
            for window in data.as_bytes().windows(6) {
                let window = std::str::from_utf8(window).expect("ASCII");
                assert!(!shown.contains(window), "{shown} repeats {window}");
            }
        }
    }

    // ---- properties ----

    fn any_prefix() -> impl Strategy<Value = &'static str> {
        prop_oneof![Just(NODE_HRP), Just(SECRET_HRP)]
    }

    /// Any character a Bech32 string can hold, in either case, and a few it
    /// cannot.
    fn any_character() -> impl Strategy<Value = char> {
        prop_oneof![
            proptest::sample::select(
                "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
                    .chars()
                    .collect::<Vec<_>>()
            ),
            proptest::sample::select(
                "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
                    .chars()
                    .collect::<Vec<_>>()
            ),
            proptest::sample::select("1bio_ -\u{e9}".chars().collect::<Vec<_>>()),
            any::<char>(),
        ]
    }

    proptest! {
        #[test]
        fn text_round_trips(prefix in any_prefix(), data in any::<[u8; 32]>()) {
            let text = encode(prefix, &data);
            prop_assert_eq!(text.len(), prefix.len() + 1 + 52 + 6);
            prop_assert!(text.len() <= MAX_TEXT_LEN);
            prop_assert!(text.starts_with(prefix));
            prop_assert_eq!(&text, &text.to_lowercase());
            prop_assert_eq!(decode(prefix, &text), Ok(data));
            prop_assert_eq!(decode(prefix, &text.to_uppercase()), Ok(data));
            prop_assert_eq!(text, library_text(prefix, &data));
        }

        #[test]
        fn a_public_key_round_trips(seed in any::<[u8; 32]>()) {
            let key = Ed25519Signer::from_seed(&seed).public_key_bytes();
            prop_assert_eq!(decode_public_key(&encode_public_key(&key)), Ok(key));
        }

        #[test]
        fn a_changed_character_is_rejected(
            prefix in any_prefix(),
            data in any::<[u8; 32]>(),
            at in any::<prop::sample::Index>(),
            replacement in any_character(),
        ) {
            let text = encode(prefix, &data);
            let at = at.index(text.len());
            let original = text[at..].chars().next().expect("ASCII");
            prop_assume!(replacement != original);
            let mut changed = text.clone();
            changed.replace_range(at..=at, &replacement.to_string());
            prop_assert!(decode(prefix, &changed).is_err(), "{} was read", changed);
        }

        #[test]
        fn text_under_one_prefix_is_not_read_under_the_other(data in any::<[u8; 32]>()) {
            prop_assert_eq!(
                decode(SECRET_HRP, &encode(NODE_HRP, &data)),
                Err(Bech32Error::WrongPrefix { expected: SECRET_HRP, found: Some(NODE_HRP) }),
            );
            prop_assert_eq!(
                decode(NODE_HRP, &encode(SECRET_HRP, &data)),
                Err(Bech32Error::WrongPrefix { expected: NODE_HRP, found: Some(SECRET_HRP) }),
            );
        }

        #[test]
        fn data_of_another_length_is_rejected(
            data in proptest::collection::vec(any::<u8>(), 0..=48).prop_filter("not 32", |d| d.len() != 32),
        ) {
            let text = library_text(NODE_HRP, &data);
            prop_assert_eq!(
                decode(NODE_HRP, &text),
                Err(Bech32Error::WrongLength { expected: 32, found: data.len() }),
            );
        }

        #[test]
        fn only_the_canonical_text_is_read(
            data in any::<[u8; 32]>(),
            padding in 1_u8..16,
        ) {
            // Every well-formed string of the same 52 data characters whose
            // four padding bits are not zero.
            let hrp = Hrp::parse(NODE_HRP).expect("valid prefix");
            let text = encode(NODE_HRP, &data);
            let mut symbols: Vec<Fe32> = text[NODE_HRP.len() + 1..text.len() - 6]
                .chars()
                .map(|c| Fe32::from_char(c).expect("a Bech32 character"))
                .collect();
            let last = symbols.pop().expect("52 data characters");
            symbols.push(Fe32::try_from(last.to_u8() | padding).expect("five bits"));
            let padded: String = symbols.into_iter().with_checksum::<Bech32>(&hrp).chars().collect();
            prop_assert_ne!(&padded, &text);
            prop_assert_eq!(decode(NODE_HRP, &padded), Err(Bech32Error::Invalid));
        }

        #[test]
        fn whatever_is_read_is_the_text_of_what_was_read(
            prefix in any_prefix(),
            symbols in proptest::collection::vec(0_u8..32, 52),
            zero_padding in any::<bool>(),
            upper in any::<bool>(),
        ) {
            // Every string that has a chance of being read: the prefix, any
            // 52 data characters and the checksum that fits them, in either
            // case. Half of them with the four padding bits zero, which are
            // the ones `encode` writes.
            let mut symbols = symbols;
            if zero_padding {
                symbols[51] &= 0b1_0000;
            }
            let canonical = symbols[51].trailing_zeros() >= 4;
            let hrp = Hrp::parse(prefix).expect("valid prefix");
            let text: String = symbols
                .into_iter()
                .map(|symbol| Fe32::try_from(symbol).expect("five bits"))
                .with_checksum::<Bech32>(&hrp)
                .chars()
                .collect();
            let text = if upper { text.to_uppercase() } else { text };

            let read = decode(prefix, &text);
            prop_assert_eq!(read.is_ok(), canonical, "{}", text);
            if let Ok(data) = read {
                prop_assert_eq!(text.to_lowercase(), encode(prefix, &data));
            }
        }

        #[test]
        fn arbitrary_text_never_panics(prefix in any_prefix(), text in ".{0,120}") {
            let _ = decode(prefix, &text);
            let _ = decode_public_key(&text);
        }
    }
}
