//! SLH-DSA-SHA2-128s (FIPS 205) publisher keys: signing and verification
//! (Appendix F, F.1.3; ADR 0065).
//!
//! Built only with the cargo feature `pq-signatures`. The implementation
//! is the `fips205` crate (ADR 0065 records its version, licence, minimum
//! Rust and audit state), checked by the NIST known-answer vectors in
//! `tests/slh_dsa_vectors.rs`.
//!
//! The choices CIP-0206 fixes for its builtins are the ones made here:
//!
//! - **Pure SLH-DSA with an empty context string.** The message signed is
//!   the message, not a digest of it, and the context `ctx` is `""`.
//! - **The deterministic variant** of signing: the randomiser is
//!   `PK.seed`, so one key signs one message to one signature. CIP-0206's
//!   vectors are made this way, and a node needs no random source to sign.
//!
//! A public key is 32 bytes (`PK.seed ‖ PK.root`); every 32 bytes are one,
//! as FIPS 205 has no invalid public key. A signature is 7,856 bytes. The
//! secret is the FIPS 205 private key, 64 bytes
//! (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`). Reading one recomputes
//! `PK.root` from the seeds, which costs a key generation and refuses a
//! secret whose parts do not belong together.
//!
//! [`SlhDsaSigner`] has no `Display`, no `Clone` and no serialisation, its
//! `Debug` prints no key material, and the key it holds overwrites itself
//! when dropped.

use std::fmt;

use fips205::slh_dsa_sha2_128s as slh;
use fips205::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use zeroize::Zeroizing;

use super::scheme::SignatureScheme;
use super::{PublicKey, Signature, Signer, Verifier, VerifyError};

/// The length of a public key.
pub const PUBLIC_KEY_LEN: usize = slh::PK_LEN;
/// The length of a secret: the FIPS 205 private key.
pub const SECRET_LEN: usize = slh::SK_LEN;
/// The length of a signature.
pub const SIGNATURE_LEN: usize = slh::SIG_LEN;

const _: () = assert!(PUBLIC_KEY_LEN == SignatureScheme::SlhDsaSha2_128s.public_key_len());
const _: () = assert!(SIGNATURE_LEN == SignatureScheme::SlhDsaSha2_128s.signature_len());

/// The context string every signature is made and checked under:
/// CIP-0206's, the empty one.
const CONTEXT: &[u8] = b"";

/// Why bytes were refused as an SLH-DSA secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SlhDsaKeyError {
    /// The secret is not 64 bytes.
    #[error("an SLH-DSA-SHA2-128s secret is {SECRET_LEN} bytes; got {got}")]
    WrongLength {
        /// The length of the input.
        got: usize,
    },
    /// The public half of the secret is not the one its seeds give.
    #[error("the SLH-DSA-SHA2-128s secret is damaged: its public key does not match its seeds")]
    Inconsistent,
    /// The system's random source failed while a key was made.
    #[error("the system's random source failed")]
    Random,
}

/// Signs with an SLH-DSA-SHA2-128s key, deterministically and with an
/// empty context. A signature takes between a tenth of a second and a few
/// seconds: the node never signs with one on its core's task.
pub struct SlhDsaSigner {
    key: slh::PrivateKey,
    public: [u8; PUBLIC_KEY_LEN],
}

impl SlhDsaSigner {
    /// A new key from the system's random source.
    ///
    /// # Errors
    ///
    /// [`SlhDsaKeyError::Random`] if the random source fails.
    pub fn generate() -> Result<Self, SlhDsaKeyError> {
        let (public, key) = slh::KG::try_keygen_with_rng(&mut rand::rngs::OsRng)
            .map_err(|_| SlhDsaKeyError::Random)?;
        Ok(Self {
            key,
            public: public.into_bytes(),
        })
    }

    /// The key whose three seeds these are: FIPS 205's
    /// `slh_keygen_internal`, as the NIST key generation vectors give it.
    #[must_use]
    pub fn from_seeds(sk_seed: &[u8; 16], sk_prf: &[u8; 16], pk_seed: &[u8; 16]) -> Self {
        let (public, key) = slh::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
        Self {
            key,
            public: public.into_bytes(),
        }
    }

    /// The key whose FIPS 205 private key `secret` is.
    ///
    /// # Errors
    ///
    /// [`SlhDsaKeyError::WrongLength`] if `secret` is not 64 bytes, and
    /// [`SlhDsaKeyError::Inconsistent`] if its `PK.root` is not the one
    /// its seeds give.
    pub fn from_secret(secret: &[u8]) -> Result<Self, SlhDsaKeyError> {
        let bytes: Zeroizing<[u8; SECRET_LEN]> = Zeroizing::new(
            secret
                .try_into()
                .map_err(|_| SlhDsaKeyError::WrongLength { got: secret.len() })?,
        );
        let key =
            slh::PrivateKey::try_from_bytes(*bytes).map_err(|_| SlhDsaKeyError::Inconsistent)?;
        let public = key.get_public_key().into_bytes();
        Ok(Self { key, public })
    }

    /// The FIPS 205 private key, in a buffer that is overwritten when it
    /// is dropped: what a secret key file holds.
    #[must_use]
    pub fn secret(&self) -> Zeroizing<[u8; SECRET_LEN]> {
        Zeroizing::new(self.key.clone().into_bytes())
    }

    /// The public key's bytes.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }
}

impl fmt::Debug for SlhDsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaSigner")
            .field("public_key", &hex::encode(self.public))
            .finish_non_exhaustive()
    }
}

impl Signer for SlhDsaSigner {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(self.public.to_vec())
    }

    fn sign(&self, msg: &[u8]) -> Signature {
        // The deterministic variant reads nothing from the random source,
        // and the context is shorter than 256 bytes: neither of the two
        // ways signing can fail is open.
        let signature = self
            .key
            .try_sign_with_rng(&mut rand::rngs::OsRng, msg, CONTEXT, false)
            .expect("deterministic signing with an empty context does not fail");
        Signature::new(signature.to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::SlhDsaSha2_128s
    }
}

/// Verifies SLH-DSA-SHA2-128s signatures: pure, with an empty context. A
/// key of another length than 32 bytes and a signature of another length
/// than 7,856 are refused before anything is computed.
#[derive(Clone, Copy, Debug, Default)]
pub struct SlhDsaVerifier;

impl Verifier for SlhDsaVerifier {
    fn verify(&self, key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), VerifyError> {
        let key: [u8; PUBLIC_KEY_LEN] = key
            .as_bytes()
            .try_into()
            .map_err(|_| VerifyError::Invalid)?;
        let sig: &[u8; SIGNATURE_LEN] = sig
            .as_bytes()
            .try_into()
            .map_err(|_| VerifyError::Invalid)?;
        let key = slh::PublicKey::try_from_bytes(key).map_err(|_| VerifyError::Invalid)?;
        if key.verify(msg, sig, CONTEXT) {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SlhDsaKeyError, SlhDsaSigner, SlhDsaVerifier, SECRET_LEN, SIGNATURE_LEN};
    use crate::crypto::scheme::SignatureScheme;
    use crate::crypto::{PublicKey, Signature, Signer, Verifier};

    fn signer() -> SlhDsaSigner {
        SlhDsaSigner::from_seeds(&[1; 16], &[2; 16], &[3; 16])
    }

    #[test]
    fn a_signature_verifies_and_is_the_same_each_time() {
        let signer = signer();
        let one = signer.sign(b"a message");
        assert_eq!(one.as_bytes().len(), SIGNATURE_LEN);
        assert_eq!(signer.sign(b"a message"), one, "the deterministic variant");
        assert!(SlhDsaVerifier
            .verify(&signer.public_key(), b"a message", &one)
            .is_ok());
        assert_eq!(signer.scheme(), SignatureScheme::SlhDsaSha2_128s);
    }

    #[test]
    fn a_changed_bit_a_short_signature_another_key_or_message_fail() {
        let signer = signer();
        let key = signer.public_key();
        let good = signer.sign(b"a message");
        let mut flipped = good.as_bytes().to_vec();
        flipped[SIGNATURE_LEN / 2] ^= 0x01;
        let truncated = good.as_bytes()[..SIGNATURE_LEN - 1].to_vec();
        let other = SlhDsaSigner::from_seeds(&[4; 16], &[5; 16], &[6; 16]).public_key();
        let refused = [
            (key.clone(), &b"a message"[..], Signature::new(flipped)),
            (key.clone(), &b"a message"[..], Signature::new(truncated)),
            (other, &b"a message"[..], good.clone()),
            (key.clone(), &b"a messagf"[..], good.clone()),
            (
                PublicKey::new(key.as_bytes()[..31].to_vec()),
                &b"a message"[..],
                good,
            ),
        ];
        for (key, message, signature) in refused {
            assert!(SlhDsaVerifier.verify(&key, message, &signature).is_err());
        }
    }

    #[test]
    fn a_secret_round_trips_and_a_damaged_or_short_one_is_refused() {
        let signer = signer();
        let secret = signer.secret();
        let again = SlhDsaSigner::from_secret(&secret[..]).expect("the secret reads back");
        assert_eq!(again.public_key(), signer.public_key());
        assert_eq!(
            SlhDsaSigner::from_secret(&secret[..SECRET_LEN - 1]).err(),
            Some(SlhDsaKeyError::WrongLength {
                got: SECRET_LEN - 1
            })
        );
        let mut damaged = *secret;
        damaged[SECRET_LEN - 1] ^= 0x01;
        assert_eq!(
            SlhDsaSigner::from_secret(&damaged).err(),
            Some(SlhDsaKeyError::Inconsistent)
        );
    }

    #[test]
    fn debug_shows_no_secret() {
        let signer = signer();
        let shown = format!("{signer:?}");
        assert!(shown.contains(&hex::encode(signer.public_key_bytes())));
        assert!(!shown.contains(&hex::encode(&signer.secret()[..16])));
    }
}
