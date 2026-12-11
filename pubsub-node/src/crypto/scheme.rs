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
}
