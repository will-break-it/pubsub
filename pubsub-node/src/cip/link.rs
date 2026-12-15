//! The signature input of a link handshake message, version 3.
//!
//! The CIP's draft input (`pubsub/link/v2`: emitter, action, topic, epoch)
//! authenticates the emitter, the topic and the epoch, and binds the message
//! neither to its recipient nor to a deployment; the CIP says so, forbids the
//! draft as a deployment handshake, and requires both bindings ("Wire-format
//! status"). Version 3 adds them, under a tag of its own because a change to
//! what a preimage covers must change its version:
//!
//! | Offset | Size | Content |
//! | ---: | ---: | --- |
//! | 0 | 4 + 14 | `LP("pubsub/link/v3")` |
//! | 18 | 4 + 28 | `LP(deployment)`: the script hash of the parameter output |
//! | 50 | 4 + 32 | `LP(emitter key)` |
//! | 86 | 4 + 32 | `LP(recipient key)` |
//! | 122 | 1 | action |
//! | 123 | 4 + 32 | `LP(topic)` |
//! | 159 | 8 | epoch index, big-endian |
//!
//! 167 bytes, signed with Ed25519 by the emitter's identity key. The
//! recipient and the deployment are not transmitted: the verifier builds the
//! input with its own key and its own deployment, so a message made for
//! another node or another deployment fails verification.

use super::lp::lp_into;
use super::tags;

/// The length of the signature input.
pub const PREIMAGE_LEN: usize = 167;

/// What a link handshake message says, and the byte that says it in the
/// signature input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Action {
    /// The emitter asks for a link.
    Request = 0x00,
    /// The emitter grants the link that was asked for.
    Accepted = 0x01,
    /// The emitter ends an established link.
    Terminated = 0x02,
    /// The emitter refuses the link that was asked for.
    Rejected = 0x03,
}

impl Action {
    /// The action a byte stands for, if any.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Request),
            0x01 => Some(Self::Accepted),
            0x02 => Some(Self::Terminated),
            0x03 => Some(Self::Rejected),
            _ => None,
        }
    }

    /// The byte that stands for the action.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self as u8
    }
}

/// The 167 bytes a link handshake message is signed over.
#[must_use]
pub fn preimage_v3(
    deployment: &[u8; 28],
    emitter: &[u8; 32],
    recipient: &[u8; 32],
    action: Action,
    topic: &[u8; 32],
    epoch: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREIMAGE_LEN);
    lp_into(&mut out, tags::LINK_V3);
    lp_into(&mut out, deployment);
    lp_into(&mut out, emitter);
    lp_into(&mut out, recipient);
    out.push(action.byte());
    lp_into(&mut out, topic);
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{preimage_v3, Action, PREIMAGE_LEN};
    use crate::cip::{gate, message, registration};
    use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
    use crate::crypto::{PublicKey, Signature, Signer, Verifier};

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

    /// The arguments of the pinned vector: deployment `c0 … db`, emitter RFC
    /// 8032 test 1's key, recipient test 2's, a Request, topic `00 … 1f`,
    /// epoch 7.
    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Link {
        deployment: [u8; 28],
        emitter: [u8; 32],
        recipient: [u8; 32],
        action: Action,
        topic: [u8; 32],
        epoch: u64,
    }

    impl Link {
        fn vector() -> Self {
            Self {
                deployment: counting(0xc0),
                emitter: array(KEY_1),
                recipient: array(KEY_2),
                action: Action::Request,
                topic: counting(0x00),
                epoch: 7,
            }
        }

        fn preimage(&self) -> Vec<u8> {
            preimage_v3(
                &self.deployment,
                &self.emitter,
                &self.recipient,
                self.action,
                &self.topic,
                self.epoch,
            )
        }
    }

    const VECTOR_LINES: [&str; 7] = [
        "0000000e7075627375622f6c696e6b2f7633",
        "0000001cc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb",
        "00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "000000203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "00",
        "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "0000000000000007",
    ];
    /// The signature of RFC 8032 test 1's key over the vector.
    const VECTOR_SIGNATURE: &str =
        "a5f868aaa85405ee9f1f48a5bdcc263bc2b9568c89793a8c66f9fb848100aac2\
         5ac99af8d69a736c03631db1afc6e67a3278fc9c5f3aa492c979b16ff35bf60a";

    fn verifies(key: &[u8; 32], preimage: &[u8], signature: &[u8]) -> bool {
        Ed25519Verifier
            .verify(
                &PublicKey::new(key.to_vec()),
                preimage,
                &Signature::new(signature.to_vec()),
            )
            .is_ok()
    }

    // ---- vector ----

    #[test]
    fn the_preimage_vector() {
        let expected = unhex(&VECTOR_LINES.concat());
        assert_eq!(expected.len(), 167);
        assert_eq!(Link::vector().preimage(), expected);
        assert_eq!(PREIMAGE_LEN, 167);
    }

    #[test]
    fn the_signature_vector() {
        let signer = Ed25519Signer::from_seed(&array(SEED_1));
        assert_eq!(signer.public_key_bytes(), array::<32>(KEY_1));
        let preimage = Link::vector().preimage();
        assert_eq!(signer.sign(&preimage).as_bytes(), unhex(VECTOR_SIGNATURE));
        assert!(verifies(&array(KEY_1), &preimage, &unhex(VECTOR_SIGNATURE)));
    }

    #[test]
    fn fields_sit_at_their_offsets() {
        // Every field distinct from every other, and no two bytes of the
        // epoch equal, so a swapped pair or a reversed integer shows.
        let link = Link {
            deployment: counting(0x10),
            emitter: counting(0x40),
            recipient: counting(0x80),
            action: Action::Terminated,
            topic: counting(0xc0),
            epoch: 0x0102_0304_0506_0708,
        };
        let bytes = link.preimage();
        assert_eq!(bytes.len(), 167);
        assert_eq!(bytes[..4], [0, 0, 0, 14]);
        assert_eq!(&bytes[4..18], b"pubsub/link/v3");
        assert_eq!(bytes[18..22], [0, 0, 0, 28]);
        assert_eq!(bytes[22..50], link.deployment);
        assert_eq!(bytes[50..54], [0, 0, 0, 32]);
        assert_eq!(bytes[54..86], link.emitter);
        assert_eq!(bytes[86..90], [0, 0, 0, 32]);
        assert_eq!(bytes[90..122], link.recipient);
        assert_eq!(bytes[122], 0x02);
        assert_eq!(bytes[123..127], [0, 0, 0, 32]);
        assert_eq!(bytes[127..159], link.topic);
        assert_eq!(bytes[159..], [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    // ---- the action byte ----

    #[test]
    fn the_action_bytes() {
        let table = [
            (Action::Request, 0x00),
            (Action::Accepted, 0x01),
            (Action::Terminated, 0x02),
            (Action::Rejected, 0x03),
        ];
        for (action, byte) in table {
            assert_eq!(action.byte(), byte);
            assert_eq!(Action::from_byte(byte), Some(action));
            let mut link = Link::vector();
            link.action = action;
            assert_eq!(link.preimage()[122], byte);
        }
    }

    #[test]
    fn every_other_byte_is_no_action() {
        for byte in 0x04..=0xff {
            assert_eq!(Action::from_byte(byte), None, "{byte:#04x}");
        }
    }

    // ---- properties ----

    fn any_action() -> impl Strategy<Value = Action> {
        proptest::sample::select(vec![
            Action::Request,
            Action::Accepted,
            Action::Terminated,
            Action::Rejected,
        ])
    }

    fn any_link() -> impl Strategy<Value = Link> {
        (
            any::<[u8; 28]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any_action(),
            any::<[u8; 32]>(),
            any::<u64>(),
        )
            .prop_map(
                |(deployment, emitter, recipient, action, topic, epoch)| Link {
                    deployment,
                    emitter,
                    recipient,
                    action,
                    topic,
                    epoch,
                },
            )
    }

    /// The fields a single change can hit.
    #[derive(Clone, Copy, Debug)]
    enum Field {
        Deployment,
        Emitter,
        Recipient,
        Action,
        Topic,
        Epoch,
    }

    fn any_field() -> impl Strategy<Value = Field> {
        proptest::sample::select(vec![
            Field::Deployment,
            Field::Emitter,
            Field::Recipient,
            Field::Action,
            Field::Topic,
            Field::Epoch,
        ])
    }

    /// `link` with exactly one field changed. `at` picks the byte and
    /// `flip`, never zero, the bits to invert in it; for the action, `at`
    /// picks one of the three other actions.
    fn changed(link: &Link, field: Field, at: usize, flip: u8) -> Link {
        let mut other = link.clone();
        match field {
            Field::Deployment => other.deployment[at % 28] ^= flip,
            Field::Emitter => other.emitter[at % 32] ^= flip,
            Field::Recipient => other.recipient[at % 32] ^= flip,
            Field::Topic => other.topic[at % 32] ^= flip,
            Field::Epoch => other.epoch ^= u64::from(flip) << (8 * (at % 8)),
            Field::Action => {
                let step = u8::try_from(at % 3).expect("below 3") + 1;
                other.action =
                    Action::from_byte((link.action.byte() + step) % 4).expect("one of the four");
            }
        }
        other
    }

    proptest! {
        #[test]
        fn the_preimage_is_167_bytes(link in any_link()) {
            prop_assert_eq!(link.preimage().len(), PREIMAGE_LEN);
        }

        #[test]
        fn changing_one_field_changes_the_preimage(
            link in any_link(),
            field in any_field(),
            at in any::<usize>(),
            flip in 1_u8..,
        ) {
            let other = changed(&link, field, at, flip);
            prop_assert_ne!(&other, &link);
            prop_assert_ne!(other.preimage(), link.preimage());
        }

        #[test]
        fn links_are_equal_iff_their_preimages_are(left in any_link(), right in any_link()) {
            prop_assert_eq!(left.preimage() == right.preimage(), left == right);
        }

        #[test]
        fn a_signature_binds_every_field(
            seed in any::<[u8; 32]>(),
            link in any_link(),
            field in any_field(),
            at in any::<usize>(),
            flip in 1_u8..,
        ) {
            // A signature made for one recipient, deployment, topic, epoch
            // or action does not verify for another, and neither does it
            // under the emitter's key once the signed emitter differs.
            let signer = Ed25519Signer::from_seed(&seed);
            let key = signer.public_key_bytes();
            let link = Link { emitter: key, ..link };
            let signature = signer.sign(&link.preimage());
            prop_assert!(verifies(&key, &link.preimage(), signature.as_bytes()));

            let other = changed(&link, field, at, flip);
            prop_assert!(!verifies(&key, &other.preimage(), signature.as_bytes()));
        }

        #[test]
        fn preimages_of_different_kinds_never_coincide(
            link in any_link(),
            operator in any::<[u8; 28]>(),
            parent in any::<[u8; 32]>(),
            integers in any::<(u64, u64)>(),
            payload in proptest::collection::vec(any::<u8>(), 0..64),
            eta in proptest::collection::vec(any::<u8>(), 1..=64),
        ) {
            // The same keys and topic in a link message, a registration
            // proof, a published message and a gate preimage. Each begins
            // with its own length-prefixed tag, so none is a prefix of
            // another and a signature over one is never a signature over
            // another.
            let published = message::preimage(&message::MessageFields {
                topic: &link.topic,
                publisher: &link.emitter,
                parent: &parent,
                sequence: integers.0,
                timestamp_ms: integers.1,
                payload: &payload,
            });
            let preimages = [
                link.preimage(),
                registration::proof_preimage(&link.emitter, &operator),
                published,
                gate::preimage(
                    crate::cip::tags::GATE_RELAY_V1,
                    &eta,
                    &link.topic,
                    &link.emitter,
                    &link.recipient,
                ),
            ];
            for (i, left) in preimages.iter().enumerate() {
                for right in &preimages[i + 1..] {
                    prop_assert!(!left.starts_with(right) && !right.starts_with(left));
                }
            }
        }
    }
}
