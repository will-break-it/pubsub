use std::fmt;
use std::str::FromStr;

use crate::cip::bech32::{decode_public_key, Bech32Error};
use crate::crypto::ed25519::{parse_public_key, Ed25519KeyError};
use crate::crypto::mock::{derive_public, PUBLIC_SUFFIX};
use crate::crypto::{PrivateKey, PublicKey};

/// Failure modes returned when parsing a [`PeerId`] from a string.
#[derive(Debug, thiserror::Error)]
pub enum PeerIdError {
    #[error("peer id must not be empty")]
    Empty,
    #[error("peer id must not contain internal NUL bytes")]
    ContainsNul,
}

/// Logical identifier of a network participant — a public key.
///
/// The string form is the mock-stage **alias rule**: parsing a string (which
/// must be non-empty UTF-8 with no internal NUL bytes) treats it as an alias
/// and derives the key from it, and [`Display`](fmt::Display) renders the
/// alias back, so config files, fixtures, and logs stay human-legible:
///
/// ```
/// use std::str::FromStr;
/// use pubsub_node::PeerId;
/// let id = PeerId::from_str("node-a").unwrap();
/// assert_eq!(id.to_string(), "node-a");
/// ```
///
/// A key that does not stem from an alias displays as Bech32 under `pubsub`
/// if it is exactly 32 bytes long, the size of an Ed25519 key and the CIP's
/// display form of a node identity, and as lowercase hex otherwise. In the
/// CIP profile an identity is a raw Ed25519 public key, made from untrusted
/// bytes by [`from_ed25519`](Self::from_ed25519) or from its display form by
/// [`from_bech32`](Self::from_bech32).
///
/// The alias rule has one exception, so that what an Ed25519 identity
/// prints as is read back as that identity: a string that is the display
/// form of a valid Ed25519 key (`pubsub1…`, with its checksum) is parsed as
/// that key and not as an alias. A string that is not, a mistyped key among
/// them, is an alias; code that expects a key and must refuse anything else
/// calls [`from_bech32`](Self::from_bech32).
///
/// ```
/// use std::str::FromStr;
/// use pubsub_node::PeerId;
/// let text = "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7";
/// let id = PeerId::from_str(text).unwrap();
/// assert_eq!(id, PeerId::from_bech32(text).unwrap());
/// assert_eq!(id.to_string(), text);
/// ```
///
/// Two ids are equal exactly when their key bytes are equal.
///
/// Uniqueness is enforced per [`Network`](crate::Network) instance — two nodes
/// cannot register the same id on the same network — not globally across all
/// networks.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PeerId(PublicKey);

impl PeerId {
    /// Construct a peer id directly from a public key.
    #[must_use]
    pub fn new(public: PublicKey) -> Self {
        Self(public)
    }

    /// Borrow the inner public key, e.g. to check it against a signer's
    /// identity or to dispatch signature verification.
    #[must_use]
    pub fn as_public_key(&self) -> &PublicKey {
        &self.0
    }

    /// The identity with the given raw Ed25519 public key.
    ///
    /// This is how untrusted bytes become an identity in the CIP profile:
    /// they are accepted only if they are a valid key (32 bytes, a curve
    /// point in its canonical encoding, not of small order).
    pub fn from_ed25519(bytes: &[u8]) -> Result<Self, Ed25519KeyError> {
        parse_public_key(bytes).map(Self)
    }

    /// The identity whose display form is `text`: Bech32 under `pubsub`
    /// over a valid Ed25519 public key.
    pub fn from_bech32(text: &str) -> Result<Self, Bech32Error> {
        decode_public_key(text).map(|key| Self(PublicKey::new(key.to_vec())))
    }

    /// The identity's raw Ed25519 public key: `Some` iff the key is exactly
    /// 32 bytes long, which every identity made by
    /// [`from_ed25519`](Self::from_ed25519) or
    /// [`from_bech32`](Self::from_bech32) is.
    #[must_use]
    pub fn ed25519_bytes(&self) -> Option<&[u8; 32]> {
        self.0.ed25519_bytes()
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // In this order:
        // 1. The alias rule's inverse: a key derived from an alias renders
        //    the alias back.
        // 2. A key of exactly 32 bytes, the size of an Ed25519 key, renders
        //    as Bech32 under `pubsub`.
        // 3. Any other key renders as lowercase hex.
        if let Some(prefix) = self.0.as_bytes().strip_suffix(PUBLIC_SUFFIX) {
            if let Ok(alias) = std::str::from_utf8(prefix) {
                return f.write_str(alias);
            }
        }
        if let Some(text) = self.0.to_bech32() {
            return f.write_str(&text);
        }
        self.0.fmt(f)
    }
}

impl FromStr for PeerId {
    type Err = PeerIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(PeerIdError::Empty);
        }
        if s.contains('\0') {
            return Err(PeerIdError::ContainsNul);
        }
        // The display form of an Ed25519 identity is that identity. Without
        // this, the text a 32-byte key prints as would read back as an alias
        // and so as another key, which prints the same.
        if let Ok(id) = Self::from_bech32(s) {
            return Ok(id);
        }
        Ok(Self(derive_public(&PrivateKey::new(s.as_bytes().to_vec()))))
    }
}

impl serde::Serialize for PeerId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for PeerId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        PeerId::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{PeerId, PeerIdError};
    use crate::cip::bech32::{encode_public_key, Bech32Error};
    use crate::crypto::ed25519::{Ed25519KeyError, Ed25519Signer};
    use crate::crypto::mock::MockCryptoScheme;
    use crate::crypto::PublicKey;
    use proptest::prelude::*;
    use std::str::FromStr;

    #[test]
    fn empty_string_is_rejected() {
        assert!(matches!(PeerId::from_str(""), Err(PeerIdError::Empty)));
    }

    #[test]
    fn internal_nul_is_rejected() {
        assert!(matches!(
            PeerId::from_str("node\0a"),
            Err(PeerIdError::ContainsNul)
        ));
    }

    // R2 / ADR 0017: Display is the inverse of the alias-rule FromStr.
    #[test]
    fn alias_round_trips_through_display() {
        let id = PeerId::from_str("node-a").expect("valid id");
        assert_eq!(id.to_string(), "node-a");
        assert_eq!(
            PeerId::from_str(&id.to_string()).expect("valid id"),
            id,
            "FromStr ∘ Display round-trips for aliases",
        );
    }

    // R2: a key that does not stem from an alias displays as lowercase hex.
    #[test]
    fn non_alias_key_displays_as_hex() {
        let id = PeerId::new(PublicKey::new(vec![0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(id.to_string(), "deadbeef");
    }

    // R2 / R9: the same alias yields the same identity through every
    // construction path — string parsing and the mock keypair factory agree.
    #[test]
    fn construction_paths_agree_on_the_same_alias() {
        let parsed = PeerId::from_str("node-a").expect("valid id");
        let scheme = MockCryptoScheme::with_seed([0u8; 32]);
        let derived = PeerId::new(scheme.keypair_from_alias("node-a").public);
        assert_eq!(parsed, derived);
        assert_ne!(
            parsed,
            PeerId::new(scheme.keypair_from_alias("node-b").public),
            "distinct aliases yield distinct identities",
        );
    }

    // ---- Ed25519 identities (the CIP profile) ----

    /// RFC 8032 test 1's public key and its display form.
    const KEY_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const KEY_1_TEXT: &str = "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7";

    fn key_1() -> Vec<u8> {
        hex::decode(KEY_1).expect("hex")
    }

    #[test]
    fn an_ed25519_identity_displays_as_bech32() {
        let id = PeerId::from_ed25519(&key_1()).expect("a valid key");
        assert_eq!(id.to_string(), KEY_1_TEXT);
        assert_eq!(id.as_public_key().as_bytes(), key_1());
        assert_eq!(
            id.ed25519_bytes().map(|bytes| bytes.to_vec()),
            Some(key_1())
        );
    }

    #[test]
    fn the_display_form_reads_back() {
        let id = PeerId::from_bech32(KEY_1_TEXT).expect("a valid display form");
        assert_eq!(id, PeerId::from_ed25519(&key_1()).expect("a valid key"));
        assert_eq!(PeerId::from_bech32(&id.to_string()), Ok(id));
    }

    // The text an Ed25519 identity prints as is read back as that identity,
    // by every way a string becomes a peer id.
    #[test]
    fn the_display_form_parses_back_to_the_ed25519_identity() {
        let id = PeerId::from_ed25519(&key_1()).expect("a valid key");
        let parsed = PeerId::from_str(KEY_1_TEXT).expect("valid id");
        assert_eq!(parsed, id);
        assert_eq!(parsed.as_public_key().as_bytes(), key_1());
        assert_eq!(
            PeerId::from_str(&id.to_string()).expect("valid id"),
            id,
            "FromStr ∘ Display round-trips for Ed25519 identities",
        );
        // As a decoder of Bech32 must, the text entirely in uppercase is
        // read as the same key.
        assert_eq!(
            PeerId::from_str(&KEY_1_TEXT.to_uppercase()).expect("valid id"),
            id,
        );
    }

    #[test]
    fn an_ed25519_identity_round_trips_through_serde() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Holder {
            peer: PeerId,
        }
        let holder = Holder {
            peer: PeerId::from_ed25519(&key_1()).expect("a valid key"),
        };
        let text = toml::to_string(&holder).expect("serialises");
        assert_eq!(text, format!("peer = \"{KEY_1_TEXT}\"\n"));
        assert_eq!(
            toml::from_str::<Holder>(&text).expect("deserialises"),
            holder
        );

        // An alias identity does as before.
        let alias = Holder {
            peer: PeerId::from_str("node-a").expect("valid id"),
        };
        let text = toml::to_string(&alias).expect("serialises");
        assert_eq!(text, "peer = \"node-a\"\n");
        assert_eq!(
            toml::from_str::<Holder>(&text).expect("deserialises"),
            alias
        );
    }

    /// The key the alias rule derives from `alias`.
    fn alias_key(alias: &str) -> Vec<u8> {
        [alias.as_bytes(), b"_public"].concat()
    }

    // Only the display form of a valid key is read as a key. Everything
    // else is an alias, as before, however much it looks like one.
    #[test]
    fn text_that_is_not_the_display_form_of_a_key_is_an_alias() {
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        let small_order = encode_public_key(&identity);
        let mut damaged = KEY_1_TEXT.to_owned();
        damaged.pop();
        damaged.push('q');
        let mixed_case = KEY_1_TEXT.replacen("pubsub", "Pubsub", 1);
        for alias in [
            "node-a",
            "pubsub",
            "pubsub1",
            "pubsub1qqqqqq",
            KEY_1,
            // A secret seed is not a peer; it stays the alias it always was.
            "pubsub_sk1n4smr800l4dxpw5yft6f9mpvc3zyn3tf0vexjxts8wkqx89w0asqd4pt74",
            // The Bech32m text of key 1, and its text under another prefix.
            "pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydqqzp6ru",
            "pubsuc16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq24pnmq",
            small_order.as_str(),
            damaged.as_str(),
            mixed_case.as_str(),
        ] {
            let id = PeerId::from_str(alias).expect("valid id");
            assert_eq!(id.as_public_key().as_bytes(), alias_key(alias), "{alias}");
            assert_eq!(id.to_string(), alias);
            assert_eq!(id.ed25519_bytes(), None, "{alias}");
        }
    }

    #[test]
    fn from_ed25519_refuses_what_is_not_a_key() {
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        let mut off_curve = [0_u8; 32];
        off_curve[0] = 2;
        let mut non_canonical = [0xff_u8; 32];
        non_canonical[0] = 0xf0;
        non_canonical[31] = 0x7f;
        assert_eq!(
            PeerId::from_ed25519(&identity),
            Err(Ed25519KeyError::SmallOrder),
        );
        assert_eq!(
            PeerId::from_ed25519(&off_curve),
            Err(Ed25519KeyError::NotOnCurve),
        );
        assert_eq!(
            PeerId::from_ed25519(&non_canonical),
            Err(Ed25519KeyError::NonCanonical),
        );
        assert_eq!(
            PeerId::from_ed25519(&key_1()[..31]),
            Err(Ed25519KeyError::WrongLength { got: 31 }),
        );
        // A mock key is not an Ed25519 key.
        let mock = PeerId::from_str("node-a").expect("valid id");
        assert_eq!(
            PeerId::from_ed25519(mock.as_public_key().as_bytes()),
            Err(Ed25519KeyError::WrongLength { got: 13 }),
        );
    }

    #[test]
    fn from_bech32_refuses_what_is_not_a_display_form() {
        assert_eq!(PeerId::from_bech32("node-a"), Err(Bech32Error::Invalid));
        assert_eq!(PeerId::from_bech32(KEY_1), Err(Bech32Error::Invalid));
        assert_eq!(
            PeerId::from_bech32(
                "pubsub_sk1n4smr800l4dxpw5yft6f9mpvc3zyn3tf0vexjxts8wkqx89w0asqd4pt74"
            ),
            Err(Bech32Error::WrongPrefix {
                expected: "pubsub",
                found: "pubsub_sk".to_owned(),
            }),
        );
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        assert_eq!(
            PeerId::from_bech32(&encode_public_key(&identity)),
            Err(Bech32Error::Key(Ed25519KeyError::SmallOrder)),
        );
    }

    #[test]
    fn only_a_32_byte_key_has_ed25519_bytes() {
        assert_eq!(
            PeerId::from_str("node-a")
                .expect("valid id")
                .ed25519_bytes(),
            None,
        );
        for len in [0, 31, 33, 39] {
            assert_eq!(
                PeerId::new(PublicKey::new(vec![7; len])).ed25519_bytes(),
                None
            );
        }
        assert_eq!(
            PeerId::new(PublicKey::new(vec![7; 32])).ed25519_bytes(),
            Some(&[7; 32]),
        );
    }

    // The alias rule is evaluated first, as before: a key that stems from a
    // 25-character alias is 32 bytes long and still displays as the alias.
    #[test]
    fn a_32_byte_alias_key_still_displays_as_its_alias() {
        let alias = "abcdefghijklmnopqrstuvwxy";
        let id = PeerId::from_str(alias).expect("valid id");
        assert_eq!(id.as_public_key().as_bytes().len(), 32);
        assert_eq!(id.to_string(), alias);
        assert_eq!(PeerId::from_str(&id.to_string()).expect("valid id"), id);
    }

    // A 32-byte key that ends in the mock suffix without stemming from an
    // alias (the bytes before the suffix are not UTF-8) is past the alias
    // rule and displays as Bech32.
    #[test]
    fn a_32_byte_key_with_the_suffix_and_no_alias_displays_as_bech32() {
        let mut bytes = [0xff_u8; 32];
        bytes[25..].copy_from_slice(b"_public");
        let id = PeerId::new(PublicKey::new(bytes.to_vec()));
        assert_eq!(id.to_string(), encode_public_key(&bytes));
        assert!(id.to_string().starts_with("pubsub1"));
    }

    // Keys of any other length that stem from no alias display as hex, as
    // before. The 39-byte case is the shape of the experiments' generated
    // keys: 32 drawn bytes and the mock suffix.
    #[test]
    fn keys_of_other_lengths_still_display_as_hex() {
        for len in [1, 31, 33, 64] {
            let id = PeerId::new(PublicKey::new(vec![0xab; len]));
            assert_eq!(id.to_string(), "ab".repeat(len), "{len}");
        }
        let mut generated = vec![0xff_u8; 32];
        generated.extend_from_slice(b"_public");
        let id = PeerId::new(PublicKey::new(generated.clone()));
        assert_eq!(id.to_string(), hex::encode(&generated));
        assert_eq!(id.to_string().len(), 78);
    }

    proptest! {
        #[test]
        fn an_ed25519_identity_round_trips_through_its_display_form(seed in any::<[u8; 32]>()) {
            let key = Ed25519Signer::from_seed(&seed).public_key_bytes();
            // A key that ends in the mock suffix after valid UTF-8 would
            // display as an alias; no generated key does.
            prop_assume!(!key.ends_with(b"_public"));
            let id = PeerId::from_ed25519(&key).expect("a derived key is valid");
            prop_assert_eq!(id.ed25519_bytes(), Some(&key));
            let shown = id.to_string();
            prop_assert_eq!(&shown, &encode_public_key(&key));
            prop_assert_eq!(PeerId::from_bech32(&shown), Ok(id.clone()));
            prop_assert_eq!(PeerId::from_str(&shown).expect("valid id"), id);
        }

        #[test]
        fn a_string_is_a_key_or_an_alias_and_prints_as_itself(
            text in prop_oneof![
                "[a-z0-9_-]{1,40}",
                "pubsub1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{0,60}",
                "\\PC{1,40}",
            ],
        ) {
            prop_assume!(!text.contains('\0'));
            let id = PeerId::from_str(&text).expect("valid id");
            if let Ok(key) = PeerId::from_bech32(&text) {
                prop_assert_eq!(&id, &key);
            } else {
                prop_assert_eq!(id.as_public_key().as_bytes(), alias_key(&text));
                prop_assert_eq!(id.to_string(), text);
            }
        }

        #[test]
        fn from_ed25519_accepts_exactly_what_the_parser_accepts(
            bytes in proptest::collection::vec(any::<u8>(), 0..70),
        ) {
            let parsed = crate::crypto::ed25519::parse_public_key(&bytes);
            prop_assert_eq!(
                PeerId::from_ed25519(&bytes).map(|id| id.as_public_key().clone()),
                parsed,
            );
        }

        #[test]
        fn a_key_that_is_neither_an_alias_nor_32_bytes_displays_as_hex(
            bytes in proptest::collection::vec(any::<u8>(), 0..70),
        ) {
            prop_assume!(bytes.len() != 32 && !bytes.ends_with(b"_public"));
            let id = PeerId::new(PublicKey::new(bytes.clone()));
            prop_assert_eq!(id.to_string(), hex::encode(&bytes));
        }
    }
}
