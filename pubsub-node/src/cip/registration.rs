//! The registration proof (CIP, "Registration authorisation and proof of
//! possession").
//!
//! A registration carries a signature by the node identity key over
//!
//! | Offset | Size | Content |
//! | ---: | ---: | --- |
//! | 0 | 4 + 18 | `LP("pubsub/register/v1")` |
//! | 22 | 4 + 32 | `LP(node identity key)` |
//! | 58 | 4 + 28 | `LP(operator)`: the raw hash of the operator's payment credential |
//!
//! 90 bytes. The signature proves that the holder of the node key approved
//! binding the identity to that operator credential; without it, a deposit
//! could be locked against a key its depositor does not hold. It does not
//! prove that the operator authorised the registration: that is a separate
//! check on the registering transaction.

use super::lp::lp_into;
use super::tags;
use crate::crypto::{PublicKey, Signature, Signer, Verifier};

/// The length of the signed bytes.
pub const PREIMAGE_LEN: usize = 90;

/// The length of a registration proof: an Ed25519 signature.
pub const PROOF_LEN: usize = 64;

/// The 90 bytes a registration proof signs: `LP("pubsub/register/v1") ‖
/// LP(node id) ‖ LP(operator)`.
#[must_use]
pub fn proof_preimage(node_id: &[u8; 32], operator: &[u8; 28]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREIMAGE_LEN);
    lp_into(&mut out, tags::REGISTER_V1);
    lp_into(&mut out, node_id);
    lp_into(&mut out, operator);
    out
}

/// The proof that binds the signer's identity to `operator`.
///
/// `None` if the signer's public key is not 32 bytes or its signature not
/// 64, which is so for a signer that is not an Ed25519 one.
#[must_use]
pub fn sign_proof(signer: &dyn Signer, operator: &[u8; 28]) -> Option<[u8; PROOF_LEN]> {
    let key = signer.public_key();
    let node_id: &[u8; 32] = key.as_bytes().try_into().ok()?;
    let signature = signer.sign(&proof_preimage(node_id, operator));
    signature.as_bytes().try_into().ok()
}

/// Whether `proof` is the registration proof of `node_id` for `operator`
/// under `verifier`. A proof of any length but 64 bytes is refused before
/// the verifier sees it.
#[must_use]
pub fn verify_proof(
    verifier: &dyn Verifier,
    node_id: &[u8; 32],
    operator: &[u8; 28],
    proof: &[u8],
) -> bool {
    if proof.len() != PROOF_LEN {
        return false;
    }
    verifier
        .verify(
            &PublicKey::new(node_id.to_vec()),
            &proof_preimage(node_id, operator),
            &Signature::new(proof.to_vec()),
        )
        .is_ok()
}

/// The bytes a registration proof of version 2 signs (spec 019, ADR 0073):
/// `LP("pubsub/register/v2") ‖ LP(deployment) ‖ LP(node id) ‖ LP(operator)
/// ‖ LP(root)`, where `deployment` is the parameter script's hash and
/// `root` the node's post-quantum root key, or empty for none. Naming both
/// keeps a proof from being replayed into another deployment, or under
/// another root.
#[must_use]
pub fn proof_preimage_v2(
    deployment: &[u8; 28],
    node_id: &[u8; 32],
    operator: &[u8; 28],
    root: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREIMAGE_LEN + 32 + 36);
    lp_into(&mut out, tags::REGISTER_V2);
    lp_into(&mut out, deployment);
    lp_into(&mut out, node_id);
    lp_into(&mut out, operator);
    lp_into(&mut out, root.map_or(&[][..], |root| &root[..]));
    out
}

/// The proof of version 2 that binds the signer's identity to `operator`
/// in `deployment`, under `root`. `None` as for [`sign_proof`].
#[must_use]
pub fn sign_proof_v2(
    signer: &dyn Signer,
    deployment: &[u8; 28],
    operator: &[u8; 28],
    root: Option<&[u8; 32]>,
) -> Option<[u8; PROOF_LEN]> {
    let key = signer.public_key();
    let node_id: &[u8; 32] = key.as_bytes().try_into().ok()?;
    let signature = signer.sign(&proof_preimage_v2(deployment, node_id, operator, root));
    signature.as_bytes().try_into().ok()
}

/// Whether `proof` is the registration proof of version 2 of `node_id` for
/// `operator` in `deployment`, under `root`.
#[must_use]
pub fn verify_proof_v2(
    verifier: &dyn Verifier,
    deployment: &[u8; 28],
    node_id: &[u8; 32],
    operator: &[u8; 28],
    root: Option<&[u8; 32]>,
    proof: &[u8],
) -> bool {
    if proof.len() != PROOF_LEN {
        return false;
    }
    verifier
        .verify(
            &PublicKey::new(node_id.to_vec()),
            &proof_preimage_v2(deployment, node_id, operator, root),
            &Signature::new(proof.to_vec()),
        )
        .is_ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        proof_preimage, proof_preimage_v2, sign_proof, sign_proof_v2, verify_proof,
        verify_proof_v2, PREIMAGE_LEN, PROOF_LEN,
    };
    use crate::cip::link::{self, Action};
    use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
    use crate::crypto::mock::MockCryptoScheme;
    use crate::crypto::{PublicKey, Signature, Signer, Verifier, VerifyError};

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().expect("test vector has its length")
    }

    /// `first, first + 1, …`.
    fn counting<const N: usize>(first: u8) -> [u8; N] {
        let mut out = [0; N];
        for (byte, value) in out.iter_mut().zip(first..) {
            *byte = value;
        }
        out
    }

    const SEED_1: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const KEY_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const KEY_2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    /// The vector: the node is RFC 8032 test 1's key, the operator
    /// `e0 e1 … fb`.
    const VECTOR_LINES: [&str; 3] = [
        "000000127075627375622f72656769737465722f7631",
        "00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "0000001ce0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafb",
    ];
    const VECTOR_PROOF: &str = "ceabc60d953f93a083c4ee2a7c2ac79d365c273dbac6e23df88da8017315920e\
         aef7108d60678f12eaf6b94942148cab8b3dca6e6cbd09f7feedde01d35d1006";

    fn vector_operator() -> [u8; 28] {
        counting(0xe0)
    }

    fn signer_1() -> Ed25519Signer {
        Ed25519Signer::from_seed(&array(SEED_1))
    }

    // ---- vector ----

    #[test]
    fn the_preimage_vector() {
        let expected = unhex(&VECTOR_LINES.concat());
        assert_eq!(expected.len(), 90);
        assert_eq!(proof_preimage(&array(KEY_1), &vector_operator()), expected);
        assert_eq!(PREIMAGE_LEN, 90);
    }

    #[test]
    fn the_proof_vector() {
        assert_eq!(
            sign_proof(&signer_1(), &vector_operator()),
            Some(array::<64>(VECTOR_PROOF)),
        );
        assert_eq!(PROOF_LEN, 64);
    }

    #[test]
    fn the_proof_vector_verifies() {
        assert!(verify_proof(
            &Ed25519Verifier,
            &array(KEY_1),
            &vector_operator(),
            &unhex(VECTOR_PROOF),
        ));
    }

    #[test]
    fn fields_sit_at_their_offsets() {
        let (node, operator) = (counting::<32>(0x40), counting::<28>(0x80));
        let bytes = proof_preimage(&node, &operator);
        assert_eq!(bytes.len(), 90);
        assert_eq!(bytes[..4], [0, 0, 0, 18]);
        assert_eq!(&bytes[4..22], b"pubsub/register/v1");
        assert_eq!(bytes[22..26], [0, 0, 0, 32]);
        assert_eq!(bytes[26..58], node);
        assert_eq!(bytes[58..62], [0, 0, 0, 28]);
        assert_eq!(bytes[62..], operator);
    }

    // ---- refusals ----

    #[test]
    fn a_proof_for_another_operator_or_node_is_refused() {
        let proof = unhex(VECTOR_PROOF);
        let mut operator = vector_operator();
        operator[27] ^= 1;
        assert!(!verify_proof(
            &Ed25519Verifier,
            &array(KEY_1),
            &operator,
            &proof
        ));
        assert!(!verify_proof(
            &Ed25519Verifier,
            &array(KEY_2),
            &vector_operator(),
            &proof,
        ));
    }

    #[test]
    fn a_proof_of_another_length_is_refused_unverified() {
        /// Accepts everything, and counts on being asked.
        struct Gullible(std::sync::atomic::AtomicUsize);
        impl Verifier for Gullible {
            fn verify(&self, _: &PublicKey, _: &[u8], _: &Signature) -> Result<(), VerifyError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }
        let gullible = Gullible(std::sync::atomic::AtomicUsize::new(0));
        let proof = unhex(VECTOR_PROOF);
        let (node, operator) = (array(KEY_1), vector_operator());
        for other in [
            &proof[..0],
            &proof[..63],
            &[proof.clone(), vec![0]].concat()[..],
            &vec![0; 1 << 20][..],
        ] {
            assert!(!verify_proof(&gullible, &node, &operator, other));
            assert!(!verify_proof(&Ed25519Verifier, &node, &operator, other));
        }
        assert_eq!(gullible.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        // With 64 bytes the verifier is asked, about the 90 signed bytes.
        assert!(verify_proof(&gullible, &node, &operator, &proof));
        assert_eq!(gullible.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn the_verifier_is_given_the_node_key_the_preimage_and_the_proof() {
        /// Accepts exactly one triple.
        struct Expecting(PublicKey, Vec<u8>, Signature);
        impl Verifier for Expecting {
            fn verify(
                &self,
                key: &PublicKey,
                msg: &[u8],
                sig: &Signature,
            ) -> Result<(), VerifyError> {
                if (key, msg, sig) == (&self.0, &self.1[..], &self.2) {
                    Ok(())
                } else {
                    Err(VerifyError::Invalid)
                }
            }
        }
        let expecting = Expecting(
            PublicKey::new(unhex(KEY_1)),
            unhex(&VECTOR_LINES.concat()),
            Signature::new(unhex(VECTOR_PROOF)),
        );
        assert!(verify_proof(
            &expecting,
            &array(KEY_1),
            &vector_operator(),
            &unhex(VECTOR_PROOF),
        ));
        assert!(!verify_proof(
            &expecting,
            &array(KEY_2),
            &vector_operator(),
            &unhex(VECTOR_PROOF),
        ));
    }

    #[test]
    fn a_signer_that_is_not_an_ed25519_one_gives_no_proof() {
        /// A 32-byte key, and a signature of another length.
        struct ShortSignature;
        impl Signer for ShortSignature {
            fn public_key(&self) -> PublicKey {
                PublicKey::new(vec![7; 32])
            }
            fn sign(&self, _: &[u8]) -> Signature {
                Signature::new(vec![7; 63])
            }
        }

        // The prototype's mock keys are not 32 bytes.
        let scheme = MockCryptoScheme::with_seed([0; 32]);
        let mock = scheme.signer(scheme.keypair_from_alias("node-a").private);
        assert_ne!(mock.public_key().as_bytes().len(), 32);
        assert_eq!(sign_proof(&mock, &vector_operator()), None);
        assert_eq!(sign_proof(&ShortSignature, &vector_operator()), None);
    }

    #[test]
    fn a_link_signature_is_no_registration_proof() {
        // The same key signs both. A handshake signature over bytes that
        // name the same node and carry the operator's bytes as the
        // deployment is not a proof, and the reverse: the tags differ.
        let signer = signer_1();
        let (node, operator) = (array::<32>(KEY_1), vector_operator());
        let handshake = link::preimage_v3(&operator, &node, &node, Action::Request, &node, 0);
        let signature = signer.sign(&handshake);
        assert!(!verify_proof(
            &Ed25519Verifier,
            &node,
            &operator,
            signature.as_bytes(),
        ));
        let proof = sign_proof(&signer, &operator).expect("an Ed25519 signer");
        assert!(Ed25519Verifier
            .verify(
                &PublicKey::new(node.to_vec()),
                &handshake,
                &Signature::new(proof.to_vec()),
            )
            .is_err());
    }

    // ---- properties ----

    proptest! {
        #[test]
        fn the_preimage_is_90_bytes_and_holds_both_fields(
            node in any::<[u8; 32]>(),
            operator in any::<[u8; 28]>(),
        ) {
            let bytes = proof_preimage(&node, &operator);
            prop_assert_eq!(bytes.len(), PREIMAGE_LEN);
            prop_assert_eq!(&bytes[26..58], &node[..]);
            prop_assert_eq!(&bytes[62..], &operator[..]);
        }

        #[test]
        fn a_signed_proof_verifies(seed in any::<[u8; 32]>(), operator in any::<[u8; 28]>()) {
            let signer = Ed25519Signer::from_seed(&seed);
            let proof = sign_proof(&signer, &operator).expect("an Ed25519 signer");
            prop_assert!(verify_proof(
                &Ed25519Verifier,
                &signer.public_key_bytes(),
                &operator,
                &proof,
            ));
            // It is the signer's signature over the 90 bytes.
            let signature = signer.sign(&proof_preimage(&signer.public_key_bytes(), &operator));
            prop_assert_eq!(&proof[..], signature.as_bytes());
        }

        #[test]
        fn a_proof_binds_the_operator_and_the_node(
            seed in any::<[u8; 32]>(),
            other_seed in any::<[u8; 32]>(),
            operator in any::<[u8; 28]>(),
            at in 0_usize..28,
            flip in 1_u8..,
        ) {
            prop_assume!(seed != other_seed);
            let signer = Ed25519Signer::from_seed(&seed);
            let node = signer.public_key_bytes();
            let proof = sign_proof(&signer, &operator).expect("an Ed25519 signer");

            let mut other_operator = operator;
            other_operator[at] ^= flip;
            prop_assert!(!verify_proof(&Ed25519Verifier, &node, &other_operator, &proof));

            let other_node = Ed25519Signer::from_seed(&other_seed).public_key_bytes();
            prop_assert!(!verify_proof(&Ed25519Verifier, &other_node, &operator, &proof));
        }

        #[test]
        fn arbitrary_proofs_never_panic_and_never_verify(
            node in any::<[u8; 32]>(),
            operator in any::<[u8; 28]>(),
            proof in proptest::collection::vec(any::<u8>(), 0..130),
        ) {
            prop_assert!(!verify_proof(&Ed25519Verifier, &node, &operator, &proof));
        }
    }

    /// The version 2 vector the contracts check too
    /// (`contracts/lib/pubsub/cip.test.ak`, `registration_proof_v2_vector`).
    #[test]
    fn version_2_vector() {
        let signer = Ed25519Signer::from_seed(&[0x11; 32]);
        let node_id: [u8; 32] = signer.public_key().as_bytes().try_into().expect("32 bytes");
        let (deployment, operator, root) = ([0xd0; 28], [0x0e; 28], [0x41; 32]);
        let preimage = proof_preimage_v2(&deployment, &node_id, &operator, Some(&root));
        assert_eq!(preimage.len(), 4 + 18 + 4 + 28 + 4 + 32 + 4 + 28 + 4 + 32);
        assert_eq!(
            proof_preimage_v2(&deployment, &node_id, &operator, None).len(),
            126
        );
        let proof = sign_proof_v2(&signer, &deployment, &operator, Some(&root)).expect("signs");
        println!(
            "node {}\nproof {}",
            hex::encode(node_id),
            hex::encode(proof)
        );
        assert!(verify_proof_v2(
            &Ed25519Verifier,
            &deployment,
            &node_id,
            &operator,
            Some(&root),
            &proof
        ));
        // Another deployment, another root, no root or the version 1
        // preimage: the proof does not hold.
        assert!(!verify_proof_v2(
            &Ed25519Verifier,
            &[0xd1; 28],
            &node_id,
            &operator,
            Some(&root),
            &proof
        ));
        assert!(!verify_proof_v2(
            &Ed25519Verifier,
            &deployment,
            &node_id,
            &operator,
            Some(&[0x42; 32]),
            &proof
        ));
        assert!(!verify_proof_v2(
            &Ed25519Verifier,
            &deployment,
            &node_id,
            &operator,
            None,
            &proof
        ));
        assert!(!verify_proof(&Ed25519Verifier, &node_id, &operator, &proof));
    }
}
