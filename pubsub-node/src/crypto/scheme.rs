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
    pub fn has(&self, scheme: SignatureScheme) -> bool {
        scheme == SignatureScheme::Ed25519 || self.others.contains_key(&scheme)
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
    use super::SignatureScheme;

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
