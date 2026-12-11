//! The signature scheme of a publisher key (Appendix F, F.1; ADR 0065).
//!
//! A publisher key is Ed25519, as every key of version 1 is, or
//! SLH-DSA-SHA2-128s (FIPS 205). Both have a public key of 32 bytes, so the
//! bytes of a key do not say which scheme it is of: the scheme travels with
//! the key, in a restricted topic's publisher list and in a version 2
//! message.
//!
//! The identifier of SLH-DSA-SHA2-128s is the `algId` CIP-0206 assigns it
//! (`0x0004`, read on the CIPs repository at commit
//! `348bf84cfbf3814d8021abcb8d8e942e6a95b9f8`). CIP-0206 assigns none to
//! Ed25519 and reserves `0x0000` as never valid in its own encoding; this
//! implementation uses `0x0000` for Ed25519 in the publisher list only,
//! where no CIP-0206 object is read, and never writes an Ed25519 key as a
//! CIP-0206 object.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use super::{PublicKey, Signature, Verifier};
use crate::cip::bech32::Bech32Error;

/// A signature scheme a publisher key can be of.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
pub enum SignatureScheme {
    /// Ed25519: every node identity, and every publisher key of version 1.
    Ed25519,
    /// SLH-DSA-SHA2-128s (FIPS 205), pure, with an empty context string.
    SlhDsaSha2_128s,
}

impl SignatureScheme {
    /// Every scheme, in the order of their identifiers.
    pub const ALL: [Self; 2] = [Self::Ed25519, Self::SlhDsaSha2_128s];

    /// The length of the longest signature of any scheme, in bytes: the
    /// bound every size limit of a message is stated with.
    pub const LONGEST_SIGNATURE_LEN: usize = Self::SlhDsaSha2_128s.signature_len();

    /// The scheme's identifier: `0x0000` for Ed25519 (this
    /// implementation's), `0x0004` for SLH-DSA-SHA2-128s (CIP-0206's).
    #[must_use]
    pub const fn alg_id(self) -> u16 {
        match self {
            Self::Ed25519 => 0x0000,
            Self::SlhDsaSha2_128s => 0x0004,
        }
    }

    /// The scheme of an identifier; `None` for any identifier this
    /// implementation does not know.
    #[must_use]
    pub fn from_alg_id(id: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|scheme| u64::from(scheme.alg_id()) == id)
    }

    /// The length of a public key of the scheme, in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::SlhDsaSha2_128s => 32,
        }
    }

    /// The length of a signature of the scheme, in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::SlhDsaSha2_128s => 7_856,
        }
    }

    /// The version of the messages a publisher of the scheme sends: 1 for
    /// Ed25519, exactly as before, and 2 for SLH-DSA.
    #[must_use]
    pub const fn message_version(self) -> u8 {
        match self {
            Self::Ed25519 => 1,
            Self::SlhDsaSha2_128s => 2,
        }
    }

    /// The scheme's name in configuration and in what is shown.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
        }
    }

    /// The scheme of a name ([`name`](Self::name)); `None` for any other
    /// text.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|scheme| scheme.name() == name)
    }

    /// Whether this build of the node signs and verifies under the scheme:
    /// Ed25519 always, SLH-DSA with the cargo feature `pq-signatures`.
    #[must_use]
    pub const fn is_built(self) -> bool {
        match self {
            Self::Ed25519 => true,
            Self::SlhDsaSha2_128s => cfg!(feature = "pq-signatures"),
        }
    }
}

/// The version byte of a CIP-0206 object.
const ENVELOPE_VERSION: u8 = 0x01;

/// The kind byte of a CIP-0206 public key.
const ENVELOPE_PUBLIC_KEY: u8 = 0x01;

/// The length of a CIP-0206 object's head: version, identifier, kind.
const ENVELOPE_HEAD_LEN: usize = 4;

/// Why text was refused as a publisher key.
///
/// No error repeats any part of the text.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KeyTextError {
    /// Neither form: not `pubsub1…`, and not hexadecimal digits.
    #[error(
        "not a publisher key: an Ed25519 key is written pubsub1…, a key of another scheme as \
         the hexadecimal digits of its CIP-0206 object"
    )]
    NotAKey,
    /// `pubsub1…` text that is not a valid Ed25519 key.
    #[error("not a valid Ed25519 key: {0}")]
    Ed25519(#[from] Bech32Error),
    /// A CIP-0206 object shorter than its head.
    #[error("the CIP-0206 object is shorter than its four-byte head")]
    Short,
    /// A CIP-0206 object of another version than 1.
    #[error("the CIP-0206 object is not of version 1")]
    Version,
    /// A CIP-0206 object whose identifier is no scheme the node knows.
    /// Identifier 0, which CIP-0206 reserves, is one: an Ed25519 key is
    /// never written as a CIP-0206 object.
    #[error("the CIP-0206 object names a scheme this node does not know")]
    UnknownScheme,
    /// A CIP-0206 object that is not a public key: a signature, or a kind
    /// CIP-0206 does not define.
    #[error("the CIP-0206 object is not a public key")]
    NotAPublicKey,
    /// A CIP-0206 public key whose body is not of its scheme's length.
    #[error("the CIP-0206 public key is not of its scheme's length")]
    Length,
}

/// A publisher key from its text form (Appendix F, F.4): an Ed25519 key as
/// `pubsub1…`, a key of another scheme as the lowercase or uppercase
/// hexadecimal digits of its CIP-0206 object, `01 ‖ algId ‖ 01 ‖ key`.
///
/// # Errors
///
/// [`KeyTextError`] says which rule the text breaks.
pub fn parse_key_text(text: &str) -> Result<(SignatureScheme, PublicKey), KeyTextError> {
    if text.len() > crate::cip::bech32::NODE_HRP.len()
        && text.is_char_boundary(crate::cip::bech32::NODE_HRP.len() + 1)
        && text[..=crate::cip::bech32::NODE_HRP.len()].eq_ignore_ascii_case("pubsub1")
    {
        // A prefix the node does not know is the text's own: it is not
        // repeated.
        let key = crate::cip::bech32::decode_public_key(text).map_err(|error| match error {
            crate::cip::bech32::Bech32Error::WrongPrefix { found, .. }
                if found != crate::cip::bech32::NODE_HRP
                    && found != crate::crypto::keyfile::SECRET_HRP =>
            {
                crate::cip::bech32::Bech32Error::Invalid
            }
            other => other,
        })?;
        return Ok((SignatureScheme::Ed25519, PublicKey::new(key.to_vec())));
    }
    let object = hex::decode(text).map_err(|_| KeyTextError::NotAKey)?;
    let (head, body) = object
        .split_at_checked(ENVELOPE_HEAD_LEN)
        .ok_or(KeyTextError::Short)?;
    let [version, id_high, id_low, kind] = *head else {
        return Err(KeyTextError::Short);
    };
    if version != ENVELOPE_VERSION {
        return Err(KeyTextError::Version);
    }
    let scheme = SignatureScheme::from_alg_id(u64::from(u16::from_be_bytes([id_high, id_low])))
        .filter(|scheme| *scheme != SignatureScheme::Ed25519)
        .ok_or(KeyTextError::UnknownScheme)?;
    if kind != ENVELOPE_PUBLIC_KEY {
        return Err(KeyTextError::NotAPublicKey);
    }
    if body.len() != scheme.public_key_len() {
        return Err(KeyTextError::Length);
    }
    Ok((scheme, PublicKey::new(body.to_vec())))
}

/// The text form of `key` under `scheme` ([`parse_key_text`]): `pubsub1…`
/// for Ed25519, the lowercase hexadecimal digits of the CIP-0206 object
/// otherwise. `None` if the key is not of the scheme's length.
#[must_use]
pub fn key_text(scheme: SignatureScheme, key: &PublicKey) -> Option<String> {
    if key.as_bytes().len() != scheme.public_key_len() {
        return None;
    }
    match scheme {
        SignatureScheme::Ed25519 => key.to_bech32(),
        SignatureScheme::SlhDsaSha2_128s => {
            let mut object = Vec::with_capacity(ENVELOPE_HEAD_LEN + key.as_bytes().len());
            object.push(ENVELOPE_VERSION);
            object.extend_from_slice(&scheme.alg_id().to_be_bytes());
            object.push(ENVELOPE_PUBLIC_KEY);
            object.extend_from_slice(key.as_bytes());
            Some(hex::encode(object))
        }
    }
}

/// Why [`SchemeVerifiers::verify`] refused a signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SchemeVerifyError {
    /// The signature does not verify under the scheme.
    #[error("invalid signature")]
    Invalid,
    /// The node was built without a verifier for the scheme. Nothing is
    /// known of the signature.
    #[error("no verifier for the scheme {0}")]
    NotBuilt(SignatureScheme),
}

/// Verifies under the scheme given: one verifier for each scheme the node
/// was built with (Appendix F, F.1.3). Ed25519's is always there.
#[derive(Clone)]
pub struct SchemeVerifiers {
    ed25519: Arc<dyn Verifier>,
    others: BTreeMap<SignatureScheme, Arc<dyn Verifier>>,
}

impl SchemeVerifiers {
    /// Verifiers with `ed25519` for Ed25519 and none for any other scheme.
    #[must_use]
    pub fn new(ed25519: Arc<dyn Verifier>) -> Self {
        Self {
            ed25519,
            others: BTreeMap::new(),
        }
    }

    /// These verifiers, with `verifier` for `scheme` in place of what was
    /// there.
    #[must_use]
    pub fn with(mut self, scheme: SignatureScheme, verifier: Arc<dyn Verifier>) -> Self {
        match scheme {
            SignatureScheme::Ed25519 => self.ed25519 = verifier,
            other @ SignatureScheme::SlhDsaSha2_128s => {
                self.others.insert(other, verifier);
            }
        }
        self
    }

    /// Whether there is a verifier for `scheme`.
    #[must_use]
    pub fn verifies(&self, scheme: SignatureScheme) -> bool {
        match scheme {
            SignatureScheme::Ed25519 => true,
            other @ SignatureScheme::SlhDsaSha2_128s => self.others.contains_key(&other),
        }
    }

    /// Whether `signature` is `key`'s over `message` under `scheme`.
    ///
    /// # Errors
    ///
    /// [`SchemeVerifyError::NotBuilt`] when there is no verifier for the
    /// scheme, and [`SchemeVerifyError::Invalid`] when the signature does
    /// not verify.
    pub fn verify(
        &self,
        scheme: SignatureScheme,
        key: &PublicKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), SchemeVerifyError> {
        let verifier = match scheme {
            SignatureScheme::Ed25519 => &self.ed25519,
            other @ SignatureScheme::SlhDsaSha2_128s => self
                .others
                .get(&other)
                .ok_or(SchemeVerifyError::NotBuilt(other))?,
        };
        verifier
            .verify(key, message, signature)
            .map_err(|_| SchemeVerifyError::Invalid)
    }
}

impl fmt::Debug for SchemeVerifiers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchemeVerifiers")
            .field("schemes", &self.others.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::{key_text, parse_key_text, KeyTextError, SignatureScheme};
    use crate::crypto::PublicKey;

    const SLH_KEY: [u8; 32] = [0x0d; 32];

    #[test]
    fn names_round_trip_and_nothing_else_is_a_name() {
        for scheme in SignatureScheme::ALL {
            assert_eq!(SignatureScheme::from_name(scheme.name()), Some(scheme));
        }
        for name in ["", "Ed25519", "slh-dsa", "slh-dsa-sha2-128f", " ed25519"] {
            assert_eq!(SignatureScheme::from_name(name), None, "{name:?}");
        }
    }

    #[test]
    fn ed25519_is_always_built_and_slh_dsa_with_the_feature() {
        assert!(SignatureScheme::Ed25519.is_built());
        assert_eq!(
            SignatureScheme::SlhDsaSha2_128s.is_built(),
            cfg!(feature = "pq-signatures")
        );
    }

    #[test]
    fn a_key_text_round_trips_in_both_forms() {
        let ed = crate::Ed25519Signer::from_seed(&[7; 32]).public_key_bytes();
        for (scheme, key) in [
            (SignatureScheme::Ed25519, ed),
            (SignatureScheme::SlhDsaSha2_128s, SLH_KEY),
        ] {
            let key = PublicKey::new(key.to_vec());
            let text = key_text(scheme, &key).expect("a key of the scheme's length");
            assert_eq!(parse_key_text(&text), Ok((scheme, key.clone())));
            assert_eq!(
                parse_key_text(&text.to_uppercase()),
                Ok((scheme, key)),
                "either case"
            );
        }
        let slh = key_text(
            SignatureScheme::SlhDsaSha2_128s,
            &PublicKey::new(SLH_KEY.to_vec()),
        );
        assert_eq!(
            slh.as_deref(),
            Some("010004010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d")
        );
        assert_eq!(
            key_text(
                SignatureScheme::SlhDsaSha2_128s,
                &PublicKey::new(vec![1; 31])
            ),
            None
        );
    }

    #[test]
    fn a_tagged_key_breaking_a_rule_of_cip_0206_is_refused_for_it() {
        let body = "0d".repeat(32);
        let cases = [
            (String::new(), KeyTextError::Short),
            ("010004".to_owned(), KeyTextError::Short),
            (format!("02000401{body}"), KeyTextError::Version),
            (format!("01000001{body}"), KeyTextError::UnknownScheme),
            (format!("017ffe01{body}"), KeyTextError::UnknownScheme),
            (format!("01000101{body}"), KeyTextError::UnknownScheme),
            (format!("01000402{body}"), KeyTextError::NotAPublicKey),
            (format!("01000403{body}"), KeyTextError::NotAPublicKey),
            (format!("01000401{body}0d"), KeyTextError::Length),
            (format!("01000401{}", &body[2..]), KeyTextError::Length),
            ("not hex".to_owned(), KeyTextError::NotAKey),
            ("0100040".to_owned(), KeyTextError::NotAKey),
        ];
        for (text, error) in cases {
            assert_eq!(parse_key_text(&text), Err(error.clone()), "{text:?}");
            assert!(
                !error.to_string().contains(&body),
                "no error repeats the text"
            );
        }
        // A `pubsub1` text is read as Bech32 and refused as such.
        assert!(matches!(
            parse_key_text("pubsub1qqqq"),
            Err(KeyTextError::Ed25519(_))
        ));
        // A prefix the node does not know is not repeated; one it knows
        // is named.
        let hrp = bech32::Hrp::parse("pubsub1secretname").expect("a prefix");
        let other = bech32::encode::<bech32::Bech32>(hrp, &[7; 32]).expect("short enough");
        let refused = parse_key_text(&other).expect_err("another prefix");
        assert_eq!(
            refused,
            KeyTextError::Ed25519(crate::cip::bech32::Bech32Error::Invalid)
        );
        assert!(!refused.to_string().contains("secretname"), "{refused}");
    }

    #[test]
    fn identifiers_round_trip_and_nothing_else_is_known() {
        for scheme in SignatureScheme::ALL {
            assert_eq!(
                SignatureScheme::from_alg_id(u64::from(scheme.alg_id())),
                Some(scheme)
            );
        }
        for id in [1, 2, 3, 5, 0x7ffe, 0xffff, 0x1_0000, 0x1_0004, u64::MAX] {
            assert_eq!(SignatureScheme::from_alg_id(id), None, "{id:#x}");
        }
    }

    #[test]
    fn the_schemes_state_what_app_f_and_cip_0206_give() {
        use SignatureScheme::{Ed25519, SlhDsaSha2_128s};
        assert_eq!((Ed25519.alg_id(), SlhDsaSha2_128s.alg_id()), (0, 4));
        assert_eq!(
            (Ed25519.public_key_len(), SlhDsaSha2_128s.public_key_len()),
            (32, 32)
        );
        assert_eq!(
            (Ed25519.signature_len(), SlhDsaSha2_128s.signature_len()),
            (64, 7_856)
        );
        assert_eq!(
            (Ed25519.message_version(), SlhDsaSha2_128s.message_version()),
            (1, 2)
        );
    }

    #[test]
    fn the_longest_signature_is_the_longest_of_every_scheme() {
        let longest = SignatureScheme::ALL
            .into_iter()
            .map(SignatureScheme::signature_len)
            .max();
        assert_eq!(longest, Some(SignatureScheme::LONGEST_SIGNATURE_LEN));
    }
}
