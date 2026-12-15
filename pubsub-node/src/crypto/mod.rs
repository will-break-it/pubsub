//! Crypto trait pair + concrete byte-newtype types per ADR 0009.
//!
//! This module defines the *shape* of the signing / verification surface the
//! node depends on: the [`Signer`] / [`Verifier`] trait pair and the concrete
//! byte-newtype types they operate over ([`PublicKey`], [`PrivateKey`],
//! [`Signature`], [`MessageHash`], [`Timestamp`]). The traits take no type
//! parameters and define no associated types — implementations are stored
//! behind `Arc<dyn Verifier>` on a node.
//!
//! Two implementations live here. [`mock`] is the prototype profile's pair:
//! it mirrors the shape of asymmetric crypto without its security properties,
//! and the experiments run on it. [`ed25519`] is the CIP profile's pair:
//! Ed25519 signing with strict verification, and the parser through which
//! untrusted bytes become a public key.
//!
//! [`keyfile`] reads and writes the files a key is kept in. It performs file
//! I/O and belongs to the shell: nothing in the node's core calls it.

use std::fmt;

pub mod ed25519;
pub mod keyfile;
pub mod mock;
pub mod scheme;
#[cfg(feature = "pq-signatures")]
pub mod slh_dsa;

/// Write `bytes` to `f` as a contiguous lowercase hex string.
fn write_lower_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// An opaque public key.
///
/// The bytes are uninterpreted at this type; concrete [`Signer`] / [`Verifier`]
/// implementations choose how to read them. `Display` renders the bytes as a
/// contiguous lowercase hex string.
///
/// `Ord`/`PartialOrd` order by the raw bytes lexicographically — a stable,
/// arbitrary total order used only to hold keys in ordered collections
/// (e.g. a topic's authorized-publisher `BTreeSet`); it carries no protocol
/// meaning.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Construct a public key from raw bytes. No length constraint is imposed.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The key as the 32 bytes of an Ed25519 public key: `Some` iff the key
    /// is exactly 32 bytes long.
    ///
    /// The length is all this checks. Whether the bytes are a valid key is
    /// decided where they enter, by
    /// [`parse_public_key`](ed25519::parse_public_key).
    #[must_use]
    pub fn ed25519_bytes(&self) -> Option<&[u8; 32]> {
        self.0.as_slice().try_into().ok()
    }

    /// The key's display form, Bech32 under `pubsub`: `Some` iff the key is
    /// exactly 32 bytes long. [`Display`](fmt::Display) stays lowercase hex.
    #[must_use]
    pub fn to_bech32(&self) -> Option<String> {
        self.ed25519_bytes()
            .map(crate::cip::bech32::encode_public_key)
    }
}

impl From<Vec<u8>> for PublicKey {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lower_hex(f, &self.0)
    }
}

/// An opaque private key, shaped for secret discipline.
///
/// Deliberately carries **no** derived `Debug` (the hand-written impl redacts
/// the bytes), **no** `Hash`, and **no** `Display`. There is no operator-facing
/// reason to print a private key; code that attempts `format!("{}", key)` fails
/// to compile.
#[derive(Clone, Eq, PartialEq)]
pub struct PrivateKey(Vec<u8>);

impl PrivateKey {
    /// Construct a private key from raw bytes. No length constraint is imposed.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey([REDACTED])")
    }
}

/// An opaque signature.
///
/// `Display` renders the bytes as a contiguous lowercase hex string. There is
/// no placeholder constructor: a signature is always produced by signing real
/// bytes. Tests that need a deliberately-wrong value construct one directly via
/// [`Signature::new`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// Construct a signature from raw bytes. No length constraint is imposed.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lower_hex(f, &self.0)
    }
}

/// A fixed-width 32-byte content hash.
///
/// `Display` renders the 32 bytes as 64 lowercase hex characters.
///
/// `Ord`/`PartialOrd` order by the bytes, the first byte the most
/// significant. The order holds hashes in ordered collections and carries no
/// protocol meaning.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct MessageHash([u8; 32]);

impl MessageHash {
    /// The all-zero hash, used as the sentinel for an absent parent hash in the
    /// canonical signing-byte encoding.
    pub const ZERO: MessageHash = MessageHash([0u8; 32]);

    /// Construct a hash from a 32-byte array.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Compute the content hash of `plain`: SHA-256 over its canonical signing
    /// bytes.
    ///
    /// Content-anchored — the signature is deliberately excluded from the hash
    /// input, so the hash is stable across signature changes and signing-scheme
    /// migrations. This is the value a subsequent message uses as its
    /// `parent_hash`.
    #[must_use]
    pub fn of(plain: &crate::message::PlainMessage) -> MessageHash {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(plain.signed_bytes());
        MessageHash(digest.into())
    }

    /// Borrow the underlying 32-byte array.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for MessageHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lower_hex(f, &self.0)
    }
}

/// A Unix-epoch millisecond timestamp.
///
/// Advisory only: it is included in the canonical signing bytes so a signature
/// commits to a publication time, but the receive path does not interpret it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Read the system clock, in Unix-epoch milliseconds.
    ///
    /// Returns `Timestamp::from_millis(0)` in the impossible case that the
    /// system clock reports a time before the Unix epoch.
    #[must_use]
    pub fn now() -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        // Saturate rather than truncate: u64 milliseconds covers ~584M years
        // past the epoch, so this branch is unreachable in practice.
        Self(u64::try_from(millis).unwrap_or(u64::MAX))
    }

    /// Construct a timestamp from an explicit millisecond value.
    #[must_use]
    pub fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Return the millisecond value.
    #[must_use]
    pub fn as_millis(&self) -> u64 {
        self.0
    }
}

/// Reasons a [`Verifier::verify`] call can reject a signature.
///
/// Marked `#[non_exhaustive]`: future verifier implementations may distinguish
/// further failure modes without breaking downstream callers. Pattern-matches
/// outside this crate must include a catch-all arm.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// The signature does not match the key and message.
    #[error("invalid signature")]
    Invalid,
}

/// The verifier of each scheme beside Ed25519 this build verifies under:
/// SLH-DSA-SHA2-128s with the cargo feature `pq-signatures`, none
/// without it. What a node of the runtime is given.
#[must_use]
pub fn built_scheme_verifiers() -> Vec<(scheme::SignatureScheme, std::sync::Arc<dyn Verifier>)> {
    #[cfg(feature = "pq-signatures")]
    {
        vec![(
            scheme::SignatureScheme::SlhDsaSha2_128s,
            std::sync::Arc::new(slh_dsa::SlhDsaVerifier),
        )]
    }
    #[cfg(not(feature = "pq-signatures"))]
    {
        Vec::new()
    }
}

/// Produces signatures over arbitrary byte slices.
///
/// Implementations are thread-shareable (`Send + Sync`) and define no
/// associated types per ADR 0009. `sign` does not panic: an Ed25519
/// signer signs on the node's own task, where a panic stops the node. A
/// signer of another scheme signs on a thread of its own, and one that
/// panics there is refused as the node starts, or its publication is
/// refused (`signing_failed`).
pub trait Signer: Send + Sync {
    /// Return the public key matching this signer's secret.
    fn public_key(&self) -> PublicKey;

    /// Sign `msg`, returning the signature. Infallible.
    fn sign(&self, msg: &[u8]) -> Signature;

    /// The scheme the signer signs under. Ed25519 unless the signer says
    /// otherwise: every signer of a node identity is Ed25519.
    fn scheme(&self) -> scheme::SignatureScheme {
        scheme::SignatureScheme::Ed25519
    }
}

/// Verifies signatures against a public key and message.
///
/// Implementations are thread-shareable (`Send + Sync`) so a node can hold one
/// behind `Arc<dyn Verifier>`. Verification is synchronous — the receive path
/// calls it without an intervening `await`.
pub trait Verifier: Send + Sync {
    /// Return `Ok(())` if `sig` is a valid signature by `key` over `msg`;
    /// otherwise return a [`VerifyError`].
    fn verify(&self, key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), VerifyError>;
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{MessageHash, PrivateKey, PublicKey};

    const KEY_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    #[test]
    fn a_32_byte_key_has_ed25519_bytes_and_a_bech32_form() {
        let bytes = hex::decode(KEY_1).expect("hex");
        let key = PublicKey::new(bytes.clone());
        assert_eq!(key.ed25519_bytes().map(|b| b.to_vec()), Some(bytes));
        assert_eq!(
            key.to_bech32().as_deref(),
            Some("pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7"),
        );
        // `Display` is unchanged: hex.
        assert_eq!(key.to_string(), KEY_1);
    }

    #[test]
    fn a_key_of_another_length_has_neither() {
        for len in [0, 1, 31, 33, 39, 64] {
            let key = PublicKey::new(vec![7; len]);
            assert_eq!(key.ed25519_bytes(), None, "{len}");
            assert_eq!(key.to_bech32(), None, "{len}");
        }
    }

    #[test]
    fn private_key_debug_redacts_bytes() {
        let key = PrivateKey::new(vec![1, 2, 3]);
        assert_eq!(format!("{key:?}"), "PrivateKey([REDACTED])");
    }

    // The order holds hashes in ordered collections; it is the order of the
    // bytes, the first byte the most significant.
    #[test]
    fn message_hashes_order_as_their_bytes_first_byte_first() {
        let mut low = [0u8; 32];
        low[31] = 0xff;
        let mut high = [0u8; 32];
        high[0] = 0x01;
        assert!(MessageHash::new(low) < MessageHash::new(high));
        assert!(MessageHash::ZERO < MessageHash::new(low));
    }

    proptest! {
        #[test]
        fn two_message_hashes_compare_as_their_byte_arrays(
            a in any::<[u8; 32]>(),
            b in any::<[u8; 32]>(),
        ) {
            prop_assert_eq!(MessageHash::new(a).cmp(&MessageHash::new(b)), a.cmp(&b));
            prop_assert_eq!(
                MessageHash::new(a).partial_cmp(&MessageHash::new(b)),
                Some(a.cmp(&b))
            );
        }
    }
}
