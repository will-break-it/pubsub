//! Ed25519 keys for the CIP profile: signing, strict verification, and the
//! parser that turns untrusted bytes into a public key.
//!
//! A node identity and a publisher key are raw 32-byte Ed25519 public keys
//! (CIP, "Requirements for identity anchoring"). Two nodes that disagree on
//! whether a key or a signature is valid disagree on which links and messages
//! are legal, so the criteria are fixed here and nowhere else:
//!
//! - A public key is accepted iff it is 32 bytes, decodes to a curve point,
//!   is the canonical encoding of that point, and the point is not of small
//!   order ([`parse_public_key`]).
//! - A signature is accepted iff the key is accepted, the signature is 64
//!   bytes, its scalar is canonical, its point is not of small order, and the
//!   cofactorless verification equation holds (`verify_strict` of
//!   `ed25519-dalek`).
//!
//! Signatures are the deterministic ones of RFC 8032.
//!
//! The secret is a 32-byte seed. It is held in an `ed25519-dalek` signing
//! key, which overwrites itself when dropped; every copy this module makes
//! of the seed, or of anything derived from it without the public key, is
//! held in a buffer that does the same. [`Ed25519Signer`] has no `Display`,
//! no `Clone` and no serialisation, and its `Debug` prints no key material.

use std::fmt;

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{PublicKey, Signature, Signer, Verifier, VerifyError};
use crate::cip::lp::lp_into;
use crate::cip::tags;

/// The length of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// The length of the seed an Ed25519 key pair is derived from.
pub const SEED_LEN: usize = 32;
/// The length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// Why bytes were refused as an Ed25519 public key.
#[derive(Clone, Copy, Debug, thiserror::Error, Eq, PartialEq)]
pub enum Ed25519KeyError {
    /// The input is not 32 bytes.
    #[error("an Ed25519 public key is 32 bytes; got {got}")]
    WrongLength {
        /// The length of the input.
        got: usize,
    },
    /// The bytes decode to no point of the curve.
    #[error("the bytes do not encode a curve point")]
    NotOnCurve,
    /// The bytes decode to a point, but are not the encoding of that point.
    #[error("the public key encoding is not canonical")]
    NonCanonical,
    /// The point is one of the eight points of small order.
    #[error("the public key has small order")]
    SmallOrder,
}

/// The checks of [`parse_public_key`], keeping the decoded point.
fn verifying_key(bytes: &[u8]) -> Result<VerifyingKey, Ed25519KeyError> {
    let bytes: &[u8; PUBLIC_KEY_LEN] = bytes
        .try_into()
        .map_err(|_| Ed25519KeyError::WrongLength { got: bytes.len() })?;
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| Ed25519KeyError::NotOnCurve)?;
    if key.to_edwards().compress().to_bytes() != *bytes {
        return Err(Ed25519KeyError::NonCanonical);
    }
    if key.is_weak() {
        return Err(Ed25519KeyError::SmallOrder);
    }
    Ok(key)
}

/// Parses untrusted bytes as an Ed25519 public key.
///
/// This is the only way bytes from outside become an identity or a publisher
/// key in the CIP profile: registry datums, wire frames, key files and
/// command-line arguments all pass through it. The bytes are accepted iff
/// they are 32 bytes, decode to a curve point, are the canonical encoding of
/// that point (the library accepts encodings whose `y` coordinate is not
/// reduced, and a zero `x` with the sign bit set), and the point is not of
/// small order.
pub fn parse_public_key(bytes: &[u8]) -> Result<PublicKey, Ed25519KeyError> {
    parse_public_key_bytes(bytes).map(|key| PublicKey::new(key.to_vec()))
}

/// [`parse_public_key`], returning the 32 bytes.
pub(crate) fn parse_public_key_bytes(
    bytes: &[u8],
) -> Result<[u8; PUBLIC_KEY_LEN], Ed25519KeyError> {
    verifying_key(bytes).map(|key| key.to_bytes())
}

/// Signs with an Ed25519 key held in memory.
///
/// The seed is overwritten when the signer is dropped. `Debug` prints no key
/// material, and there is no `Display`, `Clone` or serialisation.
pub struct Ed25519Signer {
    key: SigningKey,
}

impl Ed25519Signer {
    /// A fresh key from the operating system's random number generator.
    ///
    /// Panics if the operating system cannot supply randomness, which leaves
    /// nothing a caller could do instead.
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0; SEED_LEN]);
        rand::rngs::OsRng.fill_bytes(seed.as_mut_slice());
        Self::from_seed(&seed)
    }

    /// The key pair derived from `seed`, as RFC 8032 derives it.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
        }
    }

    /// The raw 32 bytes of the public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.key.verifying_key().to_bytes()
    }

    /// The node's private selection secret:
    /// `SHA-256(LP("pubsub-node/selection-secret/v1") ‖ LP(seed))`.
    ///
    /// It seeds the node's private pick order. It depends on the seed alone,
    /// so it is the same after a restart, and it is a secret: whoever holds
    /// it can predict which peers the node picks.
    #[must_use]
    pub fn selection_secret(&self) -> [u8; 32] {
        let tag = tags::SELECTION_SECRET_V1;
        // Sized exactly, so the buffer never moves and leaves no copy of the
        // seed behind.
        let capacity = 4_usize
            .saturating_add(tag.len())
            .saturating_add(4 + SEED_LEN);
        let mut preimage = Zeroizing::new(Vec::with_capacity(capacity));
        lp_into(&mut preimage, tag);
        lp_into(&mut preimage, self.key.as_bytes());
        Sha256::digest(preimage.as_slice()).into()
    }

    /// The seed, for the key-file writer only. The copy is overwritten when
    /// it is dropped.
    pub(crate) fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        Zeroizing::new(self.key.to_bytes())
    }
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519Signer([REDACTED])")
    }
}

impl Signer for Ed25519Signer {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(self.public_key_bytes().to_vec())
    }

    fn sign(&self, msg: &[u8]) -> Signature {
        Signature::new(self.key.sign(msg).to_bytes().to_vec())
    }
}

/// Verifies Ed25519 signatures with the strict criteria of this module.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ed25519Verifier;

impl Verifier for Ed25519Verifier {
    /// `Ok` iff `key` passes [`parse_public_key`], `sig` is 64 bytes, and
    /// strict verification of `sig` over `msg` succeeds.
    fn verify(&self, key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), VerifyError> {
        // The length of the signature first: it costs nothing, and parsing
        // the key is curve arithmetic.
        let sig: &[u8; SIGNATURE_LEN] = sig
            .as_bytes()
            .try_into()
            .map_err(|_| VerifyError::Invalid)?;
        let key = verifying_key(key.as_bytes()).map_err(|_| VerifyError::Invalid)?;
        key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
            .map_err(|_| VerifyError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{
        parse_public_key, Ed25519KeyError, Ed25519Signer, Ed25519Verifier, PUBLIC_KEY_LEN,
        SEED_LEN, SIGNATURE_LEN,
    };
    use crate::cip::message::{self, MessageFields};
    use crate::crypto::{PublicKey, Signature, Signer, Verifier};

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().expect("test vector has its length")
    }

    /// One test of RFC 8032, section 7.1: seed, public key, message,
    /// signature.
    struct Rfc8032 {
        seed: &'static str,
        public: &'static str,
        message: &'static str,
        signature: &'static str,
    }

    const RFC_8032: [Rfc8032; 3] = [
        Rfc8032 {
            seed: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            public: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            message: "",
            signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                        5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        },
        Rfc8032 {
            seed: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            public: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            message: "72",
            signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                        085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        },
        Rfc8032 {
            seed: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            public: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            message: "af82",
            signature: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                        18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        },
    ];

    fn signer(test: &Rfc8032) -> Ed25519Signer {
        Ed25519Signer::from_seed(&array(test.seed))
    }

    fn key(bytes: &[u8]) -> PublicKey {
        PublicKey::new(bytes.to_vec())
    }

    fn verifies(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        Ed25519Verifier
            .verify(&key(public), message, &Signature::new(signature.to_vec()))
            .is_ok()
    }

    // ---- RFC 8032 ----

    #[test]
    fn rfc_8032_public_keys() {
        for test in &RFC_8032 {
            let signer = signer(test);
            assert_eq!(signer.public_key_bytes(), array::<32>(test.public));
            assert_eq!(signer.public_key(), key(&unhex(test.public)));
        }
    }

    #[test]
    fn rfc_8032_signatures() {
        for test in &RFC_8032 {
            let signature = signer(test).sign(&unhex(test.message));
            assert_eq!(signature.as_bytes(), unhex(test.signature));
        }
    }

    #[test]
    fn rfc_8032_signatures_verify() {
        for test in &RFC_8032 {
            assert!(verifies(
                &unhex(test.public),
                &unhex(test.message),
                &unhex(test.signature),
            ));
        }
    }

    #[test]
    fn rfc_8032_signatures_fail_under_the_other_keys_and_messages() {
        for (i, test) in RFC_8032.iter().enumerate() {
            for (j, other) in RFC_8032.iter().enumerate() {
                if i == j {
                    continue;
                }
                let (message, signature) = (unhex(test.message), unhex(test.signature));
                assert!(!verifies(&unhex(other.public), &message, &signature));
                assert!(!verifies(
                    &unhex(test.public),
                    &unhex(other.message),
                    &signature,
                ));
            }
        }
    }

    #[test]
    fn the_lengths_are_those_of_ed25519() {
        assert_eq!((PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN), (32, 32, 64));
        let signer = signer(&RFC_8032[0]);
        assert_eq!(signer.public_key().as_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(signer.sign(b"x").as_bytes().len(), SIGNATURE_LEN);
    }

    // ---- the CIP's message vector, signed ----

    /// The signature of RFC 8032 test 1's key over the 150-byte signature
    /// input of the CIP's message vector
    /// (`docs/cip/message-encoding-vector.md`). The same bytes close the
    /// pinned 186-byte CBOR in `cip::message`.
    const MESSAGE_VECTOR_SIGNATURE: &str =
        "aaa77e66b9002e6623447f1397eb7acb82445af83c364796a39d03ea586be37f\
         370a76a4d3739009b2e20ce6363315ba4bbdbcd29b936b526606aed1f2ed1309";

    fn message_vector_preimage() -> Vec<u8> {
        let fields = MessageFields {
            topic: &array("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            publisher: &array(RFC_8032[0].public),
            parent: &array("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"),
            sequence: 42,
            timestamp_ms: 1_700_000_000_123,
            payload: b"hello",
        };
        message::preimage(&fields)
    }

    #[test]
    fn the_signature_over_the_cip_message_vector() {
        let preimage = message_vector_preimage();
        assert_eq!(preimage.len(), 150);
        let signature = signer(&RFC_8032[0]).sign(&preimage);
        assert_eq!(signature.as_bytes(), unhex(MESSAGE_VECTOR_SIGNATURE));
        assert!(verifies(
            &unhex(RFC_8032[0].public),
            &preimage,
            &unhex(MESSAGE_VECTOR_SIGNATURE),
        ));
    }

    // ---- the public key parser ----

    /// The eight points of small order, each in its canonical encoding.
    const SMALL_ORDER: [&str; 8] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];

    /// Encodings that decode to a point and are not the encoding of that
    /// point: a `y` coordinate of `p + k` in place of `k`, or a zero `x`
    /// with the sign bit set. The first two are points of large order
    /// (`y = 3`), so only the canonical-encoding rule refuses them; the
    /// rest are points of small order.
    const NON_CANONICAL: [&str; 8] = [
        "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];

    /// `y = 2`: no `x` satisfies the curve equation.
    const OFF_CURVE: &str = "0200000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn a_valid_key_parses_to_the_same_bytes() {
        for test in &RFC_8032 {
            let bytes = unhex(test.public);
            assert_eq!(parse_public_key(&bytes), Ok(key(&bytes)));
        }
        // The canonical form of the large-order point behind the first two
        // non-canonical encodings: it is the encoding that is refused, not
        // the point.
        for canonical in [
            "0300000000000000000000000000000000000000000000000000000000000000",
            "0300000000000000000000000000000000000000000000000000000000000080",
        ] {
            assert_eq!(
                parse_public_key(&unhex(canonical)),
                Ok(key(&unhex(canonical)))
            );
        }
    }

    #[test]
    fn a_key_of_another_length_is_rejected() {
        let valid = unhex(RFC_8032[0].public);
        for len in [0, 1, 31] {
            assert_eq!(
                parse_public_key(&valid[..len]),
                Err(Ed25519KeyError::WrongLength { got: len }),
            );
        }
        let mut longer = valid.clone();
        longer.push(0);
        assert_eq!(
            parse_public_key(&longer),
            Err(Ed25519KeyError::WrongLength { got: 33 }),
        );
        assert_eq!(
            parse_public_key(&[valid.clone(), valid].concat()),
            Err(Ed25519KeyError::WrongLength { got: 64 }),
        );
    }

    #[test]
    fn an_off_curve_key_is_rejected() {
        assert_eq!(
            parse_public_key(&unhex(OFF_CURVE)),
            Err(Ed25519KeyError::NotOnCurve),
        );
    }

    #[test]
    fn a_non_canonical_key_is_rejected() {
        for encoding in NON_CANONICAL {
            assert_eq!(
                parse_public_key(&unhex(encoding)),
                Err(Ed25519KeyError::NonCanonical),
                "{encoding}",
            );
        }
    }

    #[test]
    fn the_small_order_points_are_rejected() {
        for encoding in SMALL_ORDER {
            assert_eq!(
                parse_public_key(&unhex(encoding)),
                Err(Ed25519KeyError::SmallOrder),
                "{encoding}",
            );
        }
    }

    #[test]
    fn a_signature_that_fits_the_identity_key_is_rejected() {
        // Under the identity point as the key, the signature (R, S) with R
        // the identity and S zero satisfies the verification equation for
        // every message. It is refused because a key of small order is
        // refused, by the parser and again by strict verification.
        let identity = unhex(SMALL_ORDER[0]);
        let forged = [identity.clone(), vec![0; 32]].concat();
        assert!(!verifies(&identity, b"any message", &forged));
    }

    // What the next test does not show is that the verifier applies the
    // parser's canonical-encoding rule. To show it would take a signature
    // that verifies under a non-canonical encoding of a key of large order.
    // That encoding enters the hash the signature is made over, so such a
    // signature needs the secret of a point with `y < 19`, which nobody has.
    // The rule is tested on the parser; that the verifier parses is read
    // from its code.
    #[test]
    fn another_keys_signature_does_not_verify_under_a_key_the_parser_refuses() {
        let signature = unhex(RFC_8032[0].signature);
        for encoding in SMALL_ORDER.iter().chain(&NON_CANONICAL).chain(&[OFF_CURVE]) {
            assert!(!verifies(&unhex(encoding), b"", &signature), "{encoding}");
        }
        let valid = unhex(RFC_8032[0].public);
        assert!(!verifies(&valid[..31], b"", &signature));
        assert!(!verifies(&[valid, vec![0]].concat(), b"", &signature));
    }

    // ---- strict verification ----

    /// The order of the base point, little-endian.
    const GROUP_ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    /// `signature` with the group order added to its scalar: the same
    /// signature to an implementation that reduces the scalar, and the
    /// malleability strict verification exists to refuse.
    fn malleated(signature: &[u8]) -> Vec<u8> {
        let mut out = signature.to_vec();
        let mut carry = 0_u16;
        for (byte, order) in out[32..].iter_mut().zip(GROUP_ORDER) {
            let sum = u16::from(*byte) + u16::from(order) + carry;
            *byte = sum.to_le_bytes()[0];
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "the test signature's scalar plus the order fits");
        out
    }

    #[test]
    fn a_malleated_signature_is_rejected() {
        let test = &RFC_8032[0];
        let signature = malleated(&unhex(test.signature));
        // Computed independently: the scalar of test 1's signature plus the
        // group order.
        assert_eq!(
            signature,
            unhex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 4c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b"
            ),
        );
        assert!(!verifies(&unhex(test.public), b"", &signature));
        // The unchanged signature verifies, so the scalar is what is refused.
        assert!(verifies(&unhex(test.public), b"", &unhex(test.signature)));
    }

    #[test]
    fn a_signature_with_a_small_order_point_is_rejected() {
        // Computed independently from test 1's seed: the point R is the
        // identity and the scalar is S = H(R ‖ A ‖ M) · a, so that
        // [S]B − [H]A = R. The verification equation holds and the scalar is
        // canonical; a verifier that does not look at the order of R accepts
        // this as a signature by test 1's key.
        let signature = unhex(
            "0100000000000000000000000000000000000000000000000000000000000000\
             ceeca8b762ee441d37b3842b2d2e32d738c37475057b403a630ae08f05977509",
        );
        assert!(!verifies(
            &unhex(RFC_8032[0].public),
            b"small-order R",
            &signature,
        ));
    }

    #[test]
    fn a_signature_of_another_length_is_rejected() {
        let test = &RFC_8032[0];
        let (public, signature) = (unhex(test.public), unhex(test.signature));
        assert!(!verifies(&public, b"", &signature[..63]));
        assert!(!verifies(
            &public,
            b"",
            &[signature.clone(), vec![0]].concat()
        ));
        assert!(!verifies(&public, b"", &[]));
        assert!(verifies(&public, b"", &signature));
    }

    // ---- the signer ----

    #[test]
    fn debug_shows_no_key_material() {
        let test = &RFC_8032[0];
        let signer = signer(test);
        let shown = format!("{signer:?} {signer:#?}");
        assert_eq!(shown, "Ed25519Signer([REDACTED]) Ed25519Signer([REDACTED])");
        // Whatever the format becomes, it must not carry the seed, the
        // selection secret or a list of bytes.
        let lower = shown.to_lowercase();
        for secret in [
            test.seed.to_string(),
            hex::encode(signer.selection_secret()),
        ] {
            assert!(!lower.contains(&secret));
            assert!(!lower.contains(&secret[..8]));
        }
        assert!(!shown.contains(", "));
    }

    #[test]
    fn the_seed_is_what_the_signer_was_made_from() {
        for test in &RFC_8032 {
            assert_eq!(*signer(test).seed(), array::<32>(test.seed));
        }
    }

    #[test]
    fn the_selection_secret_vector() {
        // Computed independently for RFC 8032 test 1's seed.
        assert_eq!(
            signer(&RFC_8032[0]).selection_secret(),
            array::<32>("0bc8589d22f1a4304c04ec8370094a6a47d69d08be1e971e614026f75c56d349"),
        );
    }

    #[test]
    fn the_selection_secret_is_the_tagged_hash_of_the_seed() {
        for test in &RFC_8032 {
            let mut preimage = Vec::new();
            preimage.extend_from_slice(&[0, 0, 0, 31]);
            preimage.extend_from_slice(b"pubsub-node/selection-secret/v1");
            preimage.extend_from_slice(&[0, 0, 0, 32]);
            preimage.extend_from_slice(&unhex(test.seed));
            assert_eq!(preimage.len(), 71);
            let expected: [u8; 32] = Sha256::digest(&preimage).into();
            assert_eq!(signer(test).selection_secret(), expected);
        }
    }

    #[test]
    fn generated_keys_are_distinct_and_sign() {
        let (first, second) = (Ed25519Signer::generate(), Ed25519Signer::generate());
        assert_ne!(first.public_key_bytes(), second.public_key_bytes());
        assert_ne!(*first.seed(), *second.seed());
        assert_ne!(*first.seed(), [0; 32]);
        let signature = first.sign(b"message");
        assert!(verifies(
            &first.public_key_bytes(),
            b"message",
            signature.as_bytes(),
        ));
        assert!(!verifies(
            &second.public_key_bytes(),
            b"message",
            signature.as_bytes(),
        ));
        assert_eq!(
            parse_public_key(&first.public_key_bytes()),
            Ok(first.public_key()),
        );
    }

    /// Fails to compile if the signing key is not overwritten when dropped,
    /// which is so only while `ed25519-dalek` is built with its `zeroize`
    /// feature.
    #[test]
    fn the_signing_key_is_overwritten_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();
    }

    // ---- properties ----

    fn any_message() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(any::<u8>(), 0..200)
    }

    /// 32 bytes that may or may not be a key: any bytes; a `y` coordinate of
    /// `p + k` for `k < 19`, which is every `y` that is not reduced, with
    /// the sign bit either way; and the reduced `y = k` beside them.
    fn any_key_bytes() -> impl Strategy<Value = [u8; 32]> {
        prop_oneof![
            any::<[u8; 32]>(),
            (0_u8..19, any::<bool>()).prop_map(|(k, sign)| {
                let mut bytes = [0xff; 32];
                bytes[0] = 0xed + k;
                bytes[31] = if sign { 0xff } else { 0x7f };
                bytes
            }),
            (0_u8..19, any::<bool>()).prop_map(|(k, sign)| {
                let mut bytes = [0; 32];
                bytes[0] = k;
                bytes[31] = if sign { 0x80 } else { 0 };
                bytes
            }),
        ]
    }

    /// Whether `bytes` are the one encoding of the point they decode to, by
    /// the definition and without the library: `y`, the low 255 bits, is
    /// below `p = 2^255 - 19`, and the sign bit is not set where `x` is zero
    /// (which is where `y` is 1 or `p - 1`).
    fn is_canonical(bytes: &[u8; 32]) -> bool {
        let sign = bytes[31] & 0x80 != 0;
        let mut y = *bytes;
        y[31] &= 0x7f;
        let reduced = !(y[31] == 0x7f && y[1..31].iter().all(|b| *b == 0xff) && y[0] >= 0xed);
        let one = {
            let mut one = [0; 32];
            one[0] = 1;
            one
        };
        let minus_one = {
            let mut minus_one = [0xff; 32];
            minus_one[0] = 0xec;
            minus_one[31] = 0x7f;
            minus_one
        };
        reduced && !(sign && (y == one || y == minus_one))
    }

    /// The signed fields of a published message, owned.
    #[derive(Clone, Debug)]
    struct Fields {
        topic: [u8; 32],
        parent: [u8; 32],
        sequence: u64,
        timestamp_ms: u64,
        payload: Vec<u8>,
    }

    impl Fields {
        fn preimage(&self, publisher: &[u8; 32]) -> Vec<u8> {
            message::preimage(&MessageFields {
                topic: &self.topic,
                publisher,
                parent: &self.parent,
                sequence: self.sequence,
                timestamp_ms: self.timestamp_ms,
                payload: &self.payload,
            })
        }
    }

    fn any_fields() -> impl Strategy<Value = Fields> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<u64>(),
            any::<u64>(),
            proptest::collection::vec(any::<u8>(), 0..64),
        )
            .prop_map(|(topic, parent, sequence, timestamp_ms, payload)| Fields {
                topic,
                parent,
                sequence,
                timestamp_ms,
                payload,
            })
    }

    proptest! {
        #[test]
        fn sign_then_verify_succeeds(seed in any::<[u8; 32]>(), message in any_message()) {
            let signer = Ed25519Signer::from_seed(&seed);
            let signature = signer.sign(&message);
            prop_assert_eq!(signature.as_bytes().len(), SIGNATURE_LEN);
            prop_assert!(verifies(&signer.public_key_bytes(), &message, signature.as_bytes()));
            prop_assert!(Ed25519Verifier.verify(&signer.public_key(), &message, &signature).is_ok());
        }

        #[test]
        fn a_signature_fails_under_any_other_key(
            seed in any::<[u8; 32]>(),
            other in any::<[u8; 32]>(),
            message in any_message(),
        ) {
            prop_assume!(seed != other);
            let signature = Ed25519Signer::from_seed(&seed).sign(&message);
            let other = Ed25519Signer::from_seed(&other).public_key_bytes();
            prop_assert!(!verifies(&other, &message, signature.as_bytes()));
        }

        #[test]
        fn a_signature_fails_over_any_other_message(
            seed in any::<[u8; 32]>(),
            message in any_message(),
            other in any_message(),
        ) {
            prop_assume!(message != other);
            let signer = Ed25519Signer::from_seed(&seed);
            let signature = signer.sign(&message);
            prop_assert!(!verifies(&signer.public_key_bytes(), &other, signature.as_bytes()));
        }

        #[test]
        fn a_changed_signature_bit_fails(
            seed in any::<[u8; 32]>(),
            message in any_message(),
            at in 0_usize..64,
            bit in 0_u32..8,
        ) {
            let signer = Ed25519Signer::from_seed(&seed);
            let mut signature = signer.sign(&message).as_bytes().to_vec();
            signature[at] ^= 1 << bit;
            prop_assert!(!verifies(&signer.public_key_bytes(), &message, &signature));
        }

        #[test]
        fn signing_is_deterministic(seed in any::<[u8; 32]>(), message in any_message()) {
            let signer = Ed25519Signer::from_seed(&seed);
            prop_assert_eq!(signer.sign(&message), signer.sign(&message));
            prop_assert_eq!(
                Ed25519Signer::from_seed(&seed).sign(&message),
                signer.sign(&message),
            );
        }

        #[test]
        fn a_derived_public_key_parses(seed in any::<[u8; 32]>()) {
            let signer = Ed25519Signer::from_seed(&seed);
            prop_assert_eq!(
                parse_public_key(&signer.public_key_bytes()),
                Ok(signer.public_key()),
            );
            prop_assert_eq!(*signer.seed(), seed);
        }

        #[test]
        fn seeds_have_their_own_keys_and_selection_secrets(
            seed in any::<[u8; 32]>(),
            other in any::<[u8; 32]>(),
        ) {
            prop_assume!(seed != other);
            let (signer, other) = (Ed25519Signer::from_seed(&seed), Ed25519Signer::from_seed(&other));
            prop_assert_ne!(signer.public_key_bytes(), other.public_key_bytes());
            prop_assert_ne!(signer.selection_secret(), other.selection_secret());
            prop_assert_ne!(signer.selection_secret(), seed);
        }

        #[test]
        fn a_parsed_key_is_its_own_canonical_encoding(bytes in any_key_bytes()) {
            // About half of all 32-byte strings decode to a point, and so do
            // some of the encodings that are not canonical. Whatever the
            // parser accepts is canonical and returned unchanged; what is
            // not canonical is refused, as that or as off the curve.
            let parsed = parse_public_key(&bytes);
            if is_canonical(&bytes) {
                prop_assert_ne!(&parsed, &Err(Ed25519KeyError::NonCanonical));
            } else {
                prop_assert!(
                    matches!(
                        parsed,
                        Err(Ed25519KeyError::NonCanonical | Ed25519KeyError::NotOnCurve)
                    ),
                    "{:?}",
                    parsed,
                );
            }
            if let Ok(parsed) = parsed {
                prop_assert_eq!(parsed.as_bytes(), &bytes[..]);
            }
        }

        #[test]
        fn untrusted_keys_and_signatures_never_panic(
            public in proptest::collection::vec(any::<u8>(), 0..80),
            message in any_message(),
            signature in proptest::collection::vec(any::<u8>(), 0..140),
        ) {
            let parsed = parse_public_key(&public);
            prop_assert!(public.len() == PUBLIC_KEY_LEN || parsed.is_err());
            // A signature that was not made with the key does not verify.
            prop_assert!(!verifies(&public, &message, &signature));
        }

        #[test]
        fn a_message_signature_binds_every_signed_field(
            seed in any::<[u8; 32]>(),
            fields in any_fields(),
            field in 0_usize..6,
            at in any::<usize>(),
            flip in 1_u8..,
        ) {
            let signer = Ed25519Signer::from_seed(&seed);
            let publisher = signer.public_key_bytes();
            let signature = signer.sign(&fields.preimage(&publisher));
            prop_assert!(verifies(&publisher, &fields.preimage(&publisher), signature.as_bytes()));

            let mut other = fields.clone();
            match field {
                0 => other.topic[at % 32] ^= flip,
                1 => other.parent[at % 32] ^= flip,
                2 => other.sequence ^= u64::from(flip) << (8 * (at % 8)),
                3 => other.timestamp_ms ^= u64::from(flip) << (8 * (at % 8)),
                4 if !other.payload.is_empty() => {
                    let at = at % other.payload.len();
                    other.payload[at] ^= flip;
                }
                _ => other.payload.push(flip),
            }
            prop_assert!(!verifies(&publisher, &other.preimage(&publisher), signature.as_bytes()));
        }
    }
}
