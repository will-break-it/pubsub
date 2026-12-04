use std::fmt;
use std::str::FromStr;

/// Failure modes returned when a [`TopicId`] is built from text or bytes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TopicIdError {
    #[error("topic id must not be empty")]
    Empty,
    #[error("topic id must not contain a NUL byte")]
    ContainsNul,
    #[error("a topic identifier is 32 bytes; got {got}")]
    WrongIdLength {
        /// The number of bytes that were given.
        got: usize,
    },
    #[error("a topic identifier is 64 hexadecimal characters")]
    InvalidHex,
}

/// Logical identifier of a topic carried on every message.
///
/// A topic is identified in one of two ways, and a value is always exactly
/// one of them:
///
/// - by **name**: non-empty UTF-8 with no internal NUL bytes and no other
///   restriction (whitespace, punctuation, control characters other than NUL
///   and arbitrary Unicode are all permitted). This is what parsing text
///   gives, through [`FromStr`], `TryFrom<String>` and deserialization:
///
///   ```
///   use std::str::FromStr;
///   use pubsub_node::TopicId;
///   let topic = TopicId::from_str("governance/announcements").unwrap();
///   assert_eq!(topic.name(), Some("governance/announcements"));
///   assert_eq!(topic.to_string(), "governance/announcements");
///   ```
///
///   Names are case-sensitive: `TopicId::from_str("T1")` and
///   `TopicId::from_str("t1")` parse to distinct values.
///
/// - by **identifier**: exactly 32 bytes, built with [`TopicId::from_id`],
///   [`TopicId::from_id_slice`] or [`TopicId::from_id_hex`] and printed as
///   64 lowercase hexadecimal characters:
///
///   ```
///   use pubsub_node::TopicId;
///   let topic = TopicId::from_id([0xab; 32]);
///   assert_eq!(topic.id(), Some(&[0xab; 32]));
///   assert_eq!(TopicId::from_id_hex(&topic.to_string()), Ok(topic));
///   ```
///
/// Parsing text never gives an identifier: 64 hexadecimal characters parsed
/// as text are a name of 64 characters, a different topic from the
/// identifier they spell, although the two print alike.
///
/// Every byte encoding of the prototype profile reads a topic through
/// [`TopicId::as_bytes`], which does not say which of the two the topic is.
///
/// The order places every name before every identifier, names among
/// themselves as their strings and identifiers as their bytes.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TopicId(Repr);

/// The two ways a topic is identified. The declaration order is the order
/// of [`TopicId`]: a name sorts before an identifier.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum Repr {
    Name(String),
    Id([u8; TopicId::ID_LEN]),
}

impl TopicId {
    /// The length of a topic identifier, in bytes.
    pub const ID_LEN: usize = 32;

    /// The topic with the identifier `id`.
    #[must_use]
    pub fn from_id(id: [u8; Self::ID_LEN]) -> Self {
        Self(Repr::Id(id))
    }

    /// The topic whose identifier is the bytes of `id`, which must be
    /// exactly [`TopicId::ID_LEN`] of them.
    pub fn from_id_slice(id: &[u8]) -> Result<Self, TopicIdError> {
        <[u8; Self::ID_LEN]>::try_from(id)
            .map(Self::from_id)
            .map_err(|_| TopicIdError::WrongIdLength { got: id.len() })
    }

    /// The topic whose identifier is written in `hex`: exactly 64
    /// hexadecimal characters, lowercase or uppercase, and nothing else.
    pub fn from_id_hex(hex: &str) -> Result<Self, TopicIdError> {
        let digits = hex.as_bytes();
        if digits.len() != 2 * Self::ID_LEN {
            return Err(TopicIdError::InvalidHex);
        }
        let mut id = [0u8; Self::ID_LEN];
        for (byte, pair) in id.iter_mut().zip(digits.chunks_exact(2)) {
            let high = hex_digit(pair[0]).ok_or(TopicIdError::InvalidHex)?;
            let low = hex_digit(pair[1]).ok_or(TopicIdError::InvalidHex)?;
            *byte = (high << 4) | low;
        }
        Ok(Self::from_id(id))
    }

    /// The name, if this topic is identified by one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match &self.0 {
            Repr::Name(name) => Some(name),
            Repr::Id(_) => None,
        }
    }

    /// The 32-byte identifier, if this topic is identified by one.
    #[must_use]
    pub fn id(&self) -> Option<&[u8; Self::ID_LEN]> {
        match &self.0 {
            Repr::Name(_) => None,
            Repr::Id(id) => Some(id),
        }
    }

    /// The bytes every encoder of the prototype profile reads: the UTF-8 of
    /// a name, the 32 bytes of an identifier.
    ///
    /// The bytes do not say which of the two the topic is. A name whose
    /// UTF-8 is exactly 32 bytes and the identifier with those 32 bytes are
    /// different topics with the same bytes here, so an encoding built on
    /// these bytes tells topics apart only among names. An encoder that
    /// needs an identifier asks [`TopicId::id`] and never the length of
    /// these bytes, which a name of 32 bytes would pass.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Repr::Name(name) => name.as_bytes(),
            Repr::Id(id) => id,
        }
    }
}

/// The checks every topic name passes: not empty, no NUL.
fn check_name(name: &str) -> Result<(), TopicIdError> {
    if name.is_empty() {
        return Err(TopicIdError::Empty);
    }
    if name.contains('\0') {
        return Err(TopicIdError::ContainsNul);
    }
    Ok(())
}

/// The value of one hexadecimal digit, lowercase or uppercase.
fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for TopicId {
    /// A name prints as itself, an identifier as 64 lowercase hexadecimal
    /// characters.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Repr::Name(name) => f.write_str(name),
            Repr::Id(id) => id.iter().try_for_each(|byte| write!(f, "{byte:02x}")),
        }
    }
}

impl FromStr for TopicId {
    type Err = TopicIdError;

    /// Parses a topic name. The result is never an identifier.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        check_name(s)?;
        Ok(Self(Repr::Name(s.to_owned())))
    }
}

impl TryFrom<String> for TopicId {
    type Error = TopicIdError;

    /// Takes a topic name. The result is never an identifier.
    fn try_from(s: String) -> Result<Self, Self::Error> {
        check_name(&s)?;
        Ok(Self(Repr::Name(s)))
    }
}

impl<'de> serde::Deserialize<'de> for TopicId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        TopicId::try_from(raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use proptest::prelude::*;
    use serde::de::value::{Error as ValueError, StrDeserializer};
    use serde::de::IntoDeserializer;
    use serde::Deserialize;

    use super::{TopicId, TopicIdError};

    /// Lowercase hex, written independently of the type under test.
    fn hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::new();
        for byte in bytes {
            out.push(char::from(DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// Any string a topic name may be: at least one character, none of them
    /// NUL, otherwise unrestricted.
    fn valid_name() -> impl Strategy<Value = String> {
        proptest::collection::vec(any::<char>().prop_filter("no NUL", |c| *c != '\0'), 1..24)
            .prop_map(|chars| chars.into_iter().collect())
    }

    /// Two names: unrelated, the same, one the start of the other (in
    /// either position), or two that start alike.
    fn name_pair() -> impl Strategy<Value = (String, String)> {
        let unrelated = (valid_name(), valid_name());
        let same = valid_name().prop_map(|a| (a.clone(), a));
        let extended = (valid_name(), valid_name()).prop_map(|(a, suffix)| {
            let longer = format!("{a}{suffix}");
            (a, longer)
        });
        let shortened = (valid_name(), valid_name()).prop_map(|(a, suffix)| {
            let longer = format!("{a}{suffix}");
            (longer, a)
        });
        let common_start = (valid_name(), valid_name(), valid_name())
            .prop_map(|(start, a, b)| (format!("{start}{a}"), format!("{start}{b}")));
        prop_oneof![unrelated, same, extended, shortened, common_start]
    }

    /// Text for the hex parser: anything; 64 hexadecimal digits in either
    /// case; hexadecimal digits a few short of or beyond 64; and 64
    /// characters among which some are almost surely not digits.
    fn hex_like_text() -> impl Strategy<Value = String> {
        prop_oneof![
            any::<String>(),
            "[0-9a-fA-F]{64}",
            "[0-9a-fA-F]{60,68}",
            "[0-9a-fA-Fg-zG-Z ]{64}",
        ]
    }

    fn named(name: &str) -> TopicId {
        TopicId::from_str(name).expect("valid name")
    }

    #[test]
    fn empty_string_is_rejected() {
        assert_eq!(TopicId::from_str(""), Err(TopicIdError::Empty));
        assert_eq!(TopicId::try_from(String::new()), Err(TopicIdError::Empty));
    }

    #[test]
    fn internal_nul_is_rejected() {
        assert_eq!(
            TopicId::from_str("bad\0topic"),
            Err(TopicIdError::ContainsNul),
        );
        assert_eq!(
            TopicId::try_from("bad\0topic".to_owned()),
            Err(TopicIdError::ContainsNul),
        );
    }

    #[test]
    fn ordinary_utf8_is_accepted() {
        let topic = TopicId::from_str("governance/announcements").expect("valid");
        assert_eq!(topic.name(), Some("governance/announcements"));
        assert_eq!(format!("{topic}"), "governance/announcements");
    }

    // The identifier of the CIP's own derivation example, as a fixed case.
    #[test]
    fn an_identifier_is_its_32_bytes_and_prints_as_64_hex_characters() {
        const HEX: &str = "852f36c8c08fd0013031bbb81b7bd5ac397393cd784556adf54c506cad41d37a";
        let topic = TopicId::from_id_hex(HEX).expect("64 hex characters");
        let id = topic.id().expect("an identifier");
        assert_eq!(id[..4], [0x85, 0x2f, 0x36, 0xc8]);
        assert_eq!(id[28..], [0xad, 0x41, 0xd3, 0x7a]);
        assert_eq!(topic.as_bytes(), &id[..]);
        assert_eq!(topic.as_bytes().len(), TopicId::ID_LEN);
        assert_eq!(topic.name(), None);
        assert_eq!(topic.to_string(), HEX);
        assert_eq!(TopicId::from_id(*id), topic);
        assert_eq!(TopicId::from_id_slice(&id[..]), Ok(topic.clone()));
        assert_eq!(
            TopicId::from_id_hex(&HEX.to_uppercase()),
            Ok(topic),
            "uppercase digits name the same identifier",
        );
    }

    #[test]
    fn hex_of_the_wrong_length_is_rejected() {
        let hex = "ab".repeat(32);
        assert!(TopicId::from_id_hex(&hex).is_ok());
        for wrong in [
            "",
            "ab",
            &hex[..62],
            &hex[..63],
            &format!("{hex}a"),
            &format!("{hex}ab"),
        ] {
            assert_eq!(
                TopicId::from_id_hex(wrong),
                Err(TopicIdError::InvalidHex),
                "{} characters",
                wrong.len(),
            );
        }
    }

    #[test]
    fn hex_with_a_character_that_is_not_a_digit_is_rejected() {
        let hex = "0".repeat(64);
        for position in [0, 1, 31, 62, 63] {
            for intruder in ["g", "G", " ", "+", "-", "x", "\0", "/", ":", "@", "`"] {
                let mut text = hex.clone();
                text.replace_range(position..=position, intruder);
                assert_eq!(text.len(), 64);
                assert_eq!(
                    TopicId::from_id_hex(&text),
                    Err(TopicIdError::InvalidHex),
                    "{intruder:?} at {position}",
                );
            }
        }
        // 64 bytes that are not 64 characters: a two-byte character in the
        // place of two digits, at the front, across a pair and at the end.
        for position in [0, 1, 62] {
            let mut text = hex.clone();
            text.replace_range(position..position + 2, "é");
            assert_eq!(text.len(), 64);
            assert_eq!(TopicId::from_id_hex(&text), Err(TopicIdError::InvalidHex));
        }
    }

    #[test]
    fn a_slice_of_the_wrong_length_is_not_an_identifier() {
        for got in [0usize, 1, 28, 31, 33, 64] {
            assert_eq!(
                TopicId::from_id_slice(&vec![7u8; got]),
                Err(TopicIdError::WrongIdLength { got }),
            );
        }
    }

    // Parsing text never yields an identifier, whatever the text looks like:
    // 64 hex digits parsed as a name are a name. The two print alike and are
    // different topics.
    #[test]
    fn a_name_spelled_as_64_hex_digits_is_still_a_name() {
        let hex = "0f".repeat(32);
        let name = named(&hex);
        let id = TopicId::from_id_hex(&hex).expect("64 hex characters");
        assert_eq!(name.name(), Some(hex.as_str()));
        assert_eq!(name.id(), None);
        assert_eq!(name.as_bytes().len(), 64);
        assert_eq!(id.as_bytes().len(), 32);
        assert_ne!(name, id);
        assert_eq!(name.to_string(), id.to_string());
        assert_eq!(TopicId::try_from(hex.clone()), Ok(name.clone()));
        let de: StrDeserializer<'_, ValueError> = hex.as_str().into_deserializer();
        assert_eq!(TopicId::deserialize(de), Ok(name));
    }

    // The bytes an encoder reads do not say which representation they come
    // from: a name of exactly 32 bytes and the identifier with those bytes
    // are different topics with the same bytes, told apart only by `id()`
    // and `name()`.
    #[test]
    fn a_32_byte_name_and_the_identifier_of_its_bytes_differ_but_read_alike() {
        const TEXT: &str = "0123456789abcdef0123456789abcdef";
        assert_eq!(TEXT.len(), TopicId::ID_LEN);
        let name = named(TEXT);
        let id = TopicId::from_id_slice(TEXT.as_bytes()).expect("32 bytes");
        assert_ne!(name, id);
        assert!(name < id);
        assert_eq!(name.as_bytes(), id.as_bytes());
        assert_eq!(name.as_bytes().len(), TopicId::ID_LEN);
        assert_eq!(name.id(), None);
        assert_eq!(id.name(), None);
        assert_eq!(id.id().map(|bytes| &bytes[..]), Some(TEXT.as_bytes()));
        assert_ne!(name.to_string(), id.to_string());
    }

    #[test]
    fn deserializing_applies_the_rules_of_a_name() {
        let empty: StrDeserializer<'_, ValueError> = "".into_deserializer();
        assert!(TopicId::deserialize(empty).is_err());
        let nul: StrDeserializer<'_, ValueError> = "a\0b".into_deserializer();
        assert!(TopicId::deserialize(nul).is_err());
    }

    proptest! {
        // What every encoder of the prototype profile reads for a named
        // topic is the name's UTF-8, and what is printed is the name.
        #[test]
        fn a_name_is_its_utf8_and_prints_as_itself(name in valid_name()) {
            let topic = named(&name);
            prop_assert_eq!(topic.as_bytes(), name.as_bytes());
            prop_assert_eq!(topic.to_string(), name.clone());
            prop_assert_eq!(topic.name(), Some(name.as_str()));
            prop_assert_eq!(topic.id(), None);
            prop_assert_eq!(TopicId::try_from(name.clone()), Ok(topic.clone()));
            let de: StrDeserializer<'_, ValueError> = name.as_str().into_deserializer();
            prop_assert_eq!(TopicId::deserialize(de), Ok(topic));
        }

        // Two names order as their strings do, so a state that holds only
        // names iterates its topics in the order it always did. The pairs
        // include equal names and a name with its own beginning, which two
        // names drawn apart almost never are.
        #[test]
        fn two_names_order_as_their_strings((a, b) in name_pair()) {
            prop_assert_eq!(named(&a).cmp(&named(&b)), a.cmp(&b));
            prop_assert_eq!(named(&a).partial_cmp(&named(&b)), Some(a.cmp(&b)));
            prop_assert_eq!(named(&a) == named(&b), a == b);
        }

        #[test]
        fn every_name_sorts_before_every_identifier(
            name in valid_name(),
            id in any::<[u8; 32]>(),
        ) {
            prop_assert!(named(&name) < TopicId::from_id(id));
            prop_assert!(TopicId::from_id(id) > named(&name));
        }

        #[test]
        fn two_identifiers_order_as_their_bytes(a in any::<[u8; 32]>(), b in any::<[u8; 32]>()) {
            prop_assert_eq!(TopicId::from_id(a).cmp(&TopicId::from_id(b)), a.cmp(&b));
            prop_assert_eq!(TopicId::from_id(a) == TopicId::from_id(b), a == b);
        }

        #[test]
        fn an_identifier_round_trips_through_its_text(id in any::<[u8; 32]>()) {
            let topic = TopicId::from_id(id);
            let text = topic.to_string();
            prop_assert_eq!(&text, &hex(&id));
            prop_assert_eq!(TopicId::from_id_hex(&text), Ok(topic.clone()));
            prop_assert_eq!(TopicId::from_id_hex(&text.to_uppercase()), Ok(topic.clone()));
            prop_assert_eq!(topic.as_bytes(), &id[..]);
            prop_assert_eq!(topic.id(), Some(&id));
            prop_assert_eq!(topic.name(), None);
            prop_assert_eq!(TopicId::from_id_slice(&id), Ok(topic));
        }

        #[test]
        fn only_32_bytes_are_an_identifier(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
            let parsed = TopicId::from_id_slice(&bytes);
            if bytes.len() == 32 {
                let topic = parsed.expect("32 bytes");
                prop_assert_eq!(topic.as_bytes(), &bytes[..]);
            } else {
                prop_assert_eq!(parsed, Err(TopicIdError::WrongIdLength { got: bytes.len() }));
            }
        }

        // Text is either the hex of an identifier, which then prints back as
        // that text in lowercase, or it is refused; it never panics. The
        // text is drawn so that both happen: arbitrary strings are never 64
        // hexadecimal digits.
        #[test]
        fn text_is_an_identifier_only_as_64_hex_digits(text in hex_like_text()) {
            let is_hex = text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit());
            match TopicId::from_id_hex(&text) {
                Ok(topic) => {
                    prop_assert!(is_hex);
                    prop_assert_eq!(topic.to_string(), text.to_lowercase());
                }
                Err(error) => {
                    prop_assert!(!is_hex);
                    prop_assert_eq!(error, TopicIdError::InvalidHex);
                }
            }
        }

        // The same, starting from valid hex with one character replaced, so
        // that the refusal is reached at every position.
        #[test]
        fn one_wrong_character_spoils_the_hex(
            id in any::<[u8; 32]>(),
            position in 0usize..64,
            intruder in any::<char>().prop_filter("not a hex digit", |c| !c.is_ascii_hexdigit()),
        ) {
            let mut text = hex(&id);
            text.replace_range(position..=position, &intruder.to_string());
            prop_assert_eq!(TopicId::from_id_hex(&text), Err(TopicIdError::InvalidHex));
        }
    }
}
