//! The protocol profile: which byte constructions a node speaks.
//!
//! The node has one core and two profiles. The **prototype** profile is the
//! one the experiments run on: mock signatures, the prototype's own byte
//! encodings and gate tags, a `u64` epoch nonce. The **CIP** profile is the
//! reference implementation of the CIP: Ed25519 keys, 32-byte topic
//! identifiers, and the encodings of [`crate::cip`].
//!
//! [`Profile`] is the adapter between the two: every place where the core
//! must produce bytes that differ between the profiles asks it. The
//! prototype arm delegates to the functions the prototype always had, so its
//! bytes are untouched; the CIP arm converts the core's types to the raw
//! arrays [`crate::cip`] takes and refuses a value that has no CIP form (a
//! topic that is a name, a key that is not 32 bytes). It asks a topic for its
//! identifier and a key for its 32 bytes, and never for the length of
//! whatever bytes they hold: a name of 32 bytes is not an identifier.

use sha2::{Digest, Sha256};

use crate::cip;
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::{MessageHash, Signer};
use crate::message::{PlainMessage, SignedMessage};
use crate::recovery::RecoveryConfigError;

/// Identifies a deployment: the script hash of its parameter output. Nodes
/// of different deployments never share a topology, and the link handshake
/// binds this value so that a signature made in one deployment is refused in
/// another.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DeploymentId([u8; DeploymentId::LEN]);

/// Why text is not a deployment identifier.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum DeploymentIdError {
    /// The text is not exactly 56 hexadecimal characters.
    #[error("a deployment identifier is 56 hexadecimal characters")]
    InvalidHex,
}

impl DeploymentId {
    /// The length of a deployment identifier, in bytes: that of a script
    /// hash.
    pub const LEN: usize = 28;

    /// The deployment whose parameter output is locked by the script with
    /// this hash.
    #[must_use]
    pub const fn from_script_hash(hash: [u8; Self::LEN]) -> Self {
        Self(hash)
    }

    /// The deployment whose identifier is written in `hex`: exactly 56
    /// hexadecimal characters, lowercase or uppercase, and nothing else.
    pub fn from_hex(hex: &str) -> Result<Self, DeploymentIdError> {
        let mut hash = [0u8; Self::LEN];
        hex::decode_to_slice(hex, &mut hash).map_err(|_| DeploymentIdError::InvalidHex)?;
        Ok(Self(hash))
    }

    /// The identifier's 28 bytes, as they enter a preimage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

/// What the CIP profile is bound to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CipProfile {
    /// The deployment the node takes part in.
    pub deployment: DeploymentId,
}

/// Why a node cannot be put in the CIP profile.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum ProfileError {
    /// The node's relay links are not symmetric: it does not speak the
    /// symmetric handshake, or its acceptance strategy counts the links
    /// still open and not the admissions it granted. The CIP has one link
    /// role: a link carries a topic in both directions.
    #[error("the CIP profile requires symmetric relay links")]
    RequiresSymmetricLinks,
    /// The node has a publisher-link strategy. The CIP has no publisher
    /// links.
    #[error("the CIP profile has no publisher links")]
    PublisherLinksUnsupported,
    /// The node's identity is not a valid Ed25519 public key.
    #[error("the node identity is not a valid Ed25519 public key")]
    IdentityNotEd25519,
    /// A recovery setting is out of bounds.
    #[error("the recovery settings are not usable: {0}")]
    Recovery(#[from] RecoveryConfigError),
    /// A publisher key the node is to sign publications with is not a
    /// valid Ed25519 public key.
    #[error("a publisher key the node is to sign with is not a valid Ed25519 public key")]
    LocalKeyNotEd25519,
    /// A publisher key of another scheme the node is to sign with is not of
    /// that scheme's length.
    #[error("a {0} publisher key the node is to sign with is not of that scheme's length")]
    LocalKeyNotOfItsScheme(SignatureScheme),
    /// The node is to sign publications under a scheme it verifies no
    /// signature of: it would refuse each of them.
    #[error("the node is to sign with a {0} key and verifies no {0} signature")]
    LocalSchemeNotVerified(SignatureScheme),
}

/// The byte constructions a node speaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// The prototype's own encodings, with mock signatures: the profile the
    /// experiments run on.
    Prototype,
    /// The CIP's encodings and rules.
    Cip(CipProfile),
}

impl Profile {
    /// The bytes a publisher signs for `plain`, which are also the bytes the
    /// message hash is taken over.
    ///
    /// Prototype: [`PlainMessage::signed_bytes`] for an Ed25519 message,
    /// and `None` for a message of another scheme, which the prototype has
    /// no form for. CIP: the signature input of [`cip::message::preimage`]
    /// for an Ed25519 message and of [`cip::message_v2::preimage`] for
    /// another scheme, and `None` when the message has no CIP form: its
    /// topic is a name and not a 32-byte identifier, its publisher key is
    /// not of its scheme's length, or its payload is longer than
    /// [`cip::message::MAX_PAYLOAD_LEN`].
    pub(crate) fn message_preimage(&self, plain: &PlainMessage) -> Option<Vec<u8>> {
        match self {
            Self::Prototype => {
                (plain.scheme == SignatureScheme::Ed25519).then(|| plain.signed_bytes())
            }
            Self::Cip(_) => {
                let topic = plain.topic.id()?;
                let publisher = plain.publisher_id.as_public_key().ed25519_bytes()?;
                let parent = plain
                    .parent_hash
                    .as_ref()
                    .map_or(&cip::message::ZERO_PARENT, MessageHash::as_bytes);
                let payload = plain.payload.opaque_bytes();
                if payload.len() > cip::message::MAX_PAYLOAD_LEN {
                    return None;
                }
                let fields = cip::message::MessageFields {
                    topic,
                    publisher,
                    parent,
                    sequence: plain.sequence,
                    timestamp_ms: plain.timestamp.as_millis(),
                    payload: &payload,
                };
                Some(match plain.scheme {
                    SignatureScheme::Ed25519 => cip::message::preimage(&fields),
                    scheme @ SignatureScheme::SlhDsaSha2_128s => {
                        cip::message_v2::preimage(&fields, scheme)
                    }
                })
            }
        }
    }

    /// The message hash of a message whose signed bytes are `preimage`:
    /// their SHA-256, in both profiles.
    #[must_use]
    pub(crate) fn hash_preimage(preimage: &[u8]) -> MessageHash {
        MessageHash::new(Sha256::digest(preimage).into())
    }

    /// The hash that identifies `plain` in this profile: of the bytes its
    /// publisher signs, so it does not depend on the signature. `None` when
    /// the message has no form in this profile, which only the CIP profile
    /// can say: its topic must be a 32-byte identifier, its publisher key 32
    /// bytes, and its payload within [`cip::message::MAX_PAYLOAD_LEN`].
    #[must_use]
    pub fn message_hash(&self, plain: &PlainMessage) -> Option<MessageHash> {
        self.message_preimage(plain)
            .map(|preimage| Self::hash_preimage(&preimage))
    }

    /// `plain` signed by `signer` under this profile.
    ///
    /// `None` when `signer` does not hold the key `plain` names as its
    /// publisher or does not sign under the scheme `plain` names, or when
    /// the message has no form in this profile (see
    /// [`message_hash`](Self::message_hash)).
    #[must_use]
    pub fn sign_message(&self, signer: &dyn Signer, plain: PlainMessage) -> Option<SignedMessage> {
        if signer.public_key() != *plain.publisher_id.as_public_key()
            || signer.scheme() != plain.scheme
        {
            return None;
        }
        let preimage = self.message_preimage(&plain)?;
        let signature = signer.sign(&preimage);
        Some(SignedMessage { plain, signature })
    }

    /// The deployment the profile is bound to: `Some` in the CIP profile.
    pub(crate) fn deployment(&self) -> Option<&DeploymentId> {
        match self {
            Self::Prototype => None,
            Self::Cip(cip) => Some(&cip.deployment),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{CipProfile, DeploymentId, DeploymentIdError, Profile};
    use crate::cip::message::{self, MessageFields, MAX_PAYLOAD_LEN, ZERO_PARENT};
    use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
    use crate::crypto::mock::{MockCryptoScheme, TestSigner, TestVerifier};
    use crate::crypto::{MessageHash, PublicKey, Signer, Timestamp, Verifier};
    use crate::message::{MessagePayload, PlainMessage, PublisherId};
    use crate::topic::TopicId;

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().expect("test vector has its length")
    }

    fn cip_profile(fill: u8) -> Profile {
        Profile::Cip(CipProfile {
            deployment: DeploymentId::from_script_hash([fill; DeploymentId::LEN]),
        })
    }

    // ---- the CIP's message vector (docs/cip/message-encoding-vector.md) ----

    const VECTOR_TOPIC: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// The public key of RFC 8032 test 1.
    const VECTOR_PUBLISHER: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    /// The seed of RFC 8032 test 1.
    const VECTOR_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const VECTOR_PARENT: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    const VECTOR_PREIMAGE_LINES: [&str; 7] = [
        "000000117075627375622f6d6573736167652f7631",
        "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        "000000000000002a",
        "0000018bcfe5687b",
        "0000000568656c6c6f",
    ];
    const VECTOR_HASH: &str = "4f2a4f658e6a08030a0cdaa5232e581d7948383257c7ab049e4e6932ac35906c";
    /// The signature of RFC 8032 test 1's key over the vector's preimage.
    const VECTOR_SIGNATURE: &str =
        "aaa77e66b9002e6623447f1397eb7acb82445af83c364796a39d03ea586be37f\
         370a76a4d3739009b2e20ce6363315ba4bbdbcd29b936b526606aed1f2ed1309";

    /// The CIP's message vector as the core holds a message.
    fn vector_message() -> PlainMessage {
        PlainMessage {
            scheme: crate::SignatureScheme::Ed25519,
            topic: TopicId::from_id(array(VECTOR_TOPIC)),
            publisher_id: PublisherId::new(PublicKey::new(unhex(VECTOR_PUBLISHER))),
            parent_hash: Some(MessageHash::new(array(VECTOR_PARENT))),
            sequence: 42,
            timestamp: Timestamp::from_millis(1_700_000_000_123),
            payload: MessagePayload::Opaque(Arc::from(&b"hello"[..])),
        }
    }

    #[test]
    fn the_cip_preimage_of_the_vector_message_is_the_cip_vector() {
        let expected = unhex(&VECTOR_PREIMAGE_LINES.concat());
        assert_eq!(expected.len(), 150);
        assert_eq!(
            cip_profile(7).message_preimage(&vector_message()),
            Some(expected),
        );
    }

    #[test]
    fn the_cip_hash_of_the_vector_message_is_the_cip_vector() {
        assert_eq!(
            cip_profile(7).message_hash(&vector_message()),
            Some(MessageHash::new(array(VECTOR_HASH))),
        );
    }

    #[test]
    fn the_cip_signature_of_the_vector_message_is_the_pinned_one() {
        let signer = Ed25519Signer::from_seed(&array(VECTOR_SEED));
        let envelope = cip_profile(7)
            .sign_message(&signer, vector_message())
            .expect("the vector has a CIP form and the signer holds its key");
        assert_eq!(envelope.plain, vector_message());
        assert_eq!(envelope.signature.as_bytes(), unhex(VECTOR_SIGNATURE));
        let preimage = unhex(&VECTOR_PREIMAGE_LINES.concat());
        assert!(Ed25519Verifier
            .verify(
                envelope.plain.publisher_id.as_public_key(),
                &preimage,
                &envelope.signature,
            )
            .is_ok());
    }

    // A first message has no parent; the CIP writes 32 zero bytes there.
    #[test]
    fn a_cip_message_without_a_parent_carries_the_zero_parent() {
        let mut plain = vector_message();
        plain.parent_hash = None;
        let preimage = cip_profile(7)
            .message_preimage(&plain)
            .expect("the message has a CIP form");
        assert_eq!(preimage[93..125], ZERO_PARENT);
        // Everything else is the vector's.
        let vector = unhex(&VECTOR_PREIMAGE_LINES.concat());
        assert_eq!(preimage[..93], vector[..93]);
        assert_eq!(preimage[125..], vector[125..]);
    }

    // ---- what has no CIP form ----

    /// Every way of asking the profile about `plain` says it has no form.
    fn assert_no_form(profile: Profile, signer: &dyn Signer, plain: &PlainMessage) {
        assert_eq!(profile.message_preimage(plain), None);
        assert_eq!(profile.message_hash(plain), None);
        assert_eq!(profile.sign_message(signer, plain.clone()), None);
    }

    #[test]
    fn a_named_topic_has_no_cip_form() {
        let signer = Ed25519Signer::from_seed(&array(VECTOR_SEED));
        let mut plain = vector_message();
        plain.topic = "prices".parse().expect("valid topic name");
        assert_no_form(cip_profile(7), &signer, &plain);
    }

    // A name whose UTF-8 is exactly 32 bytes is still a name: the profile
    // asks the topic for its identifier, not for the length of its bytes.
    #[test]
    fn a_name_of_32_bytes_has_no_cip_form() {
        let signer = Ed25519Signer::from_seed(&array(VECTOR_SEED));
        let name = "abcdefghijklmnopqrstuvwxyz012345";
        assert_eq!(name.len(), 32);
        let mut plain = vector_message();
        plain.topic = name.parse().expect("valid topic name");
        assert_eq!(plain.topic.as_bytes().len(), 32);
        assert_no_form(cip_profile(7), &signer, &plain);

        // The identifier with those 32 bytes has one.
        plain.topic = TopicId::from_id(name.as_bytes().try_into().expect("32 bytes"));
        assert!(cip_profile(7).message_preimage(&plain).is_some());
    }

    #[test]
    fn a_mock_key_has_no_cip_form() {
        let mut scheme = MockCryptoScheme::with_seed([3; 32]);
        for pair in [
            scheme.generate_keypair(),
            scheme.keypair_from_alias("alice"),
        ] {
            assert_ne!(pair.public.as_bytes().len(), 32);
            let signer = TestSigner::new(pair.private);
            let mut plain = vector_message();
            plain.publisher_id = PublisherId::new(pair.public);
            assert_no_form(cip_profile(7), &signer, &plain);
        }
    }

    #[test]
    fn a_key_of_another_length_has_no_cip_form() {
        let signer = Ed25519Signer::from_seed(&array(VECTOR_SEED));
        for len in [0usize, 1, 31, 33, 64] {
            let mut plain = vector_message();
            plain.publisher_id = PublisherId::new(PublicKey::new(vec![9; len]));
            assert_eq!(cip_profile(7).message_preimage(&plain), None, "{len}");
            assert_eq!(cip_profile(7).message_hash(&plain), None, "{len}");
            assert_eq!(
                cip_profile(7).sign_message(&signer, plain),
                None,
                "{len} bytes",
            );
        }
    }

    // The payload limit of the CIP encoding holds for the signature input
    // too: a message the decoder would refuse has no hash and no signature.
    // The prototype encoding has no such limit.
    #[test]
    fn a_payload_over_the_limit_has_no_cip_form() {
        let signer = Ed25519Signer::from_seed(&array(VECTOR_SEED));
        let mut plain = vector_message();

        plain.payload = MessagePayload::Opaque(Arc::from(vec![0xab; MAX_PAYLOAD_LEN]));
        let preimage = cip_profile(7)
            .message_preimage(&plain)
            .expect("a payload at the limit has a CIP form");
        assert_eq!(preimage.len(), 145 + MAX_PAYLOAD_LEN);

        plain.payload = MessagePayload::Opaque(Arc::from(vec![0xab; MAX_PAYLOAD_LEN + 1]));
        assert_no_form(cip_profile(7), &signer, &plain);
        assert_eq!(
            Profile::Prototype.message_preimage(&plain),
            Some(plain.signed_bytes()),
        );
    }

    // ---- signing ----

    #[test]
    fn a_signer_that_does_not_hold_the_publisher_key_signs_nothing() {
        // RFC 8032 test 2's seed: another key than the vector's publisher.
        let other = Ed25519Signer::from_seed(&array(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        ));
        assert_eq!(cip_profile(7).sign_message(&other, vector_message()), None);

        let scheme = MockCryptoScheme::with_seed([3; 32]);
        let alice = scheme.keypair_from_alias("alice");
        let bob = scheme.keypair_from_alias("bob");
        let mut plain = vector_message();
        plain.publisher_id = PublisherId::new(alice.public);
        assert_eq!(
            Profile::Prototype.sign_message(&TestSigner::new(bob.private), plain.clone()),
            None,
        );
        assert!(Profile::Prototype
            .sign_message(&TestSigner::new(alice.private), plain)
            .is_some());
    }

    #[test]
    fn a_signer_of_another_scheme_than_the_message_names_signs_nothing() {
        let signer = Ed25519Signer::from_seed(&array(VECTOR_SEED));
        let plain = PlainMessage {
            scheme: crate::SignatureScheme::SlhDsaSha2_128s,
            ..vector_message()
        };
        assert_eq!(cip_profile(7).sign_message(&signer, plain), None);
    }

    #[test]
    fn the_prototype_signs_the_prototype_bytes_with_the_mock_signer() {
        let scheme = MockCryptoScheme::with_seed([3; 32]);
        let alice = scheme.keypair_from_alias("alice");
        let signer = TestSigner::new(alice.private);
        let plain = PlainMessage {
            scheme: crate::SignatureScheme::Ed25519,
            topic: "prices".parse().expect("valid topic name"),
            publisher_id: PublisherId::new(alice.public),
            parent_hash: None,
            sequence: 3,
            timestamp: Timestamp::from_millis(77),
            payload: MessagePayload::Ping(9),
        };
        let envelope = Profile::Prototype
            .sign_message(&signer, plain.clone())
            .expect("the prototype signs every message");
        assert_eq!(envelope.plain, plain);
        assert_eq!(envelope.signature, signer.sign(&plain.signed_bytes()));
        assert!(TestVerifier
            .verify(
                plain.publisher_id.as_public_key(),
                &plain.signed_bytes(),
                &envelope.signature,
            )
            .is_ok());
    }

    #[test]
    fn the_hash_of_a_preimage_is_its_sha256() {
        for preimage in [&b""[..], b"abc", &[0u8; 150]] {
            let expected: [u8; 32] = Sha256::digest(preimage).into();
            assert_eq!(Profile::hash_preimage(preimage), MessageHash::new(expected));
        }
        // SHA-256 of the empty string, as a literal.
        assert_eq!(
            Profile::hash_preimage(b"").to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
    }

    // ---- the deployment ----

    #[test]
    fn only_the_cip_profile_names_a_deployment() {
        let deployment = DeploymentId::from_script_hash([0x5a; DeploymentId::LEN]);
        assert_eq!(Profile::Prototype.deployment(), None);
        assert_eq!(
            Profile::Cip(CipProfile { deployment }).deployment(),
            Some(&deployment),
        );
    }

    #[test]
    fn a_deployment_identifier_is_its_28_bytes() {
        let mut hash = [0u8; DeploymentId::LEN];
        for (byte, value) in hash.iter_mut().zip(0x10u8..) {
            *byte = value;
        }
        assert_eq!(DeploymentId::LEN, 28);
        assert_eq!(DeploymentId::from_script_hash(hash).as_bytes(), &hash);
        assert_eq!(
            DeploymentId::from_hex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b"),
            Ok(DeploymentId::from_script_hash(hash)),
        );
        assert_eq!(
            DeploymentId::from_hex("101112131415161718191A1B1C1D1E1F202122232425262728292A2B"),
            Ok(DeploymentId::from_script_hash(hash)),
        );
    }

    #[test]
    fn text_that_is_not_56_hex_digits_is_not_a_deployment_identifier() {
        let good = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b";
        assert!(DeploymentId::from_hex(good).is_ok());
        let cases = [
            String::new(),
            good[..54].to_owned(),
            good[..55].to_owned(),
            format!("{good}0"),
            format!("{good}00"),
            format!(" {good}"),
            format!("{good} "),
            format!("0x{}", &good[..54]),
            good.replacen('1', "g", 1),
            good.replacen('1', "é", 1),
        ];
        for text in cases {
            assert_eq!(
                DeploymentId::from_hex(&text),
                Err(DeploymentIdError::InvalidHex),
                "{text:?}",
            );
        }
    }

    // ---- properties ----

    /// A topic and what it is identified by.
    #[derive(Clone, Debug)]
    enum AnyTopic {
        Name(String),
        Id([u8; 32]),
    }

    impl AnyTopic {
        fn topic(&self) -> TopicId {
            match self {
                Self::Name(name) => name.parse().expect("valid topic name"),
                Self::Id(id) => TopicId::from_id(*id),
            }
        }
    }

    fn any_topic() -> impl Strategy<Value = AnyTopic> {
        prop_oneof![
            "[^\\x00]{1,24}".prop_map(AnyTopic::Name),
            // Names of exactly 32 bytes, which an identifier's bytes equal in
            // length.
            "[a-z0-9]{32}".prop_map(AnyTopic::Name),
            any::<[u8; 32]>().prop_map(AnyTopic::Id),
        ]
    }

    fn any_payload() -> impl Strategy<Value = MessagePayload> {
        prop_oneof![
            any::<u64>().prop_map(MessagePayload::Ping),
            proptest::collection::vec(any::<u8>(), 0..200)
                .prop_map(|bytes| MessagePayload::Opaque(Arc::from(bytes))),
        ]
    }

    fn any_key_bytes() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..48),
            proptest::collection::vec(any::<u8>(), 32..=32),
        ]
    }

    prop_compose! {
        /// A message of any shape: named or identified topic, a key of any
        /// length, either payload.
        fn any_message()(
            topic in any_topic(),
            key in any_key_bytes(),
            parent in proptest::option::of(any::<[u8; 32]>()),
            sequence in any::<u64>(),
            timestamp in any::<u64>(),
            payload in any_payload(),
        ) -> PlainMessage {
            PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: topic.topic(),
                publisher_id: PublisherId::new(PublicKey::new(key)),
                parent_hash: parent.map(MessageHash::new),
                sequence,
                timestamp: Timestamp::from_millis(timestamp),
                payload,
            }
        }
    }

    /// The raw values of a message that has a CIP form.
    #[derive(Clone, Debug)]
    struct CipValues {
        topic: [u8; 32],
        publisher: [u8; 32],
        parent: Option<[u8; 32]>,
        sequence: u64,
        timestamp_ms: u64,
        payload: MessagePayload,
    }

    impl CipValues {
        fn plain(&self) -> PlainMessage {
            PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: TopicId::from_id(self.topic),
                publisher_id: PublisherId::new(PublicKey::new(self.publisher.to_vec())),
                parent_hash: self.parent.map(MessageHash::new),
                sequence: self.sequence,
                timestamp: Timestamp::from_millis(self.timestamp_ms),
                payload: self.payload.clone(),
            }
        }

        /// The payload as the CIP's opaque byte string, written out here: the
        /// bytes of an opaque payload, and for a ping the nine bytes `0x00 ‖
        /// n`, `n` big-endian.
        fn payload_bytes(&self) -> Vec<u8> {
            match &self.payload {
                MessagePayload::Ping(n) => {
                    let mut bytes = vec![0x00];
                    bytes.extend_from_slice(&n.to_be_bytes());
                    bytes
                }
                MessagePayload::Opaque(bytes) => bytes.to_vec(),
            }
        }

        /// The `cip::message` preimage and hash over the raw values.
        fn cip_preimage_and_hash(&self) -> (Vec<u8>, [u8; 32]) {
            let payload = self.payload_bytes();
            let fields = MessageFields {
                topic: &self.topic,
                publisher: &self.publisher,
                parent: self.parent.as_ref().unwrap_or(&ZERO_PARENT),
                sequence: self.sequence,
                timestamp_ms: self.timestamp_ms,
                payload: &payload,
            };
            (message::preimage(&fields), message::hash(&fields))
        }
    }

    prop_compose! {
        fn any_cip_values()(
            topic in any::<[u8; 32]>(),
            publisher in any::<[u8; 32]>(),
            parent in proptest::option::of(any::<[u8; 32]>()),
            sequence in any::<u64>(),
            timestamp_ms in any::<u64>(),
            payload in any_payload(),
        ) -> CipValues {
            CipValues { topic, publisher, parent, sequence, timestamp_ms, payload }
        }
    }

    /// One signed field of a CIP message.
    #[derive(Clone, Copy, Debug)]
    enum Field {
        Topic,
        Parent,
        Sequence,
        Timestamp,
        Payload,
    }

    /// `values` with `field` changed.
    fn changed(values: &CipValues, field: Field) -> CipValues {
        let mut other = values.clone();
        match field {
            Field::Topic => other.topic[0] ^= 1,
            Field::Parent => {
                let mut parent = other.parent.unwrap_or(ZERO_PARENT);
                parent[31] ^= 1;
                other.parent = Some(parent);
            }
            Field::Sequence => other.sequence ^= 1,
            Field::Timestamp => other.timestamp_ms ^= 1,
            Field::Payload => {
                let mut bytes = other.payload_bytes();
                bytes.push(0);
                other.payload = MessagePayload::Opaque(Arc::from(bytes));
            }
        }
        other
    }

    proptest! {
        // The prototype profile's bytes are the prototype's: whatever the
        // message, its preimage is `signed_bytes` and its hash is
        // `MessageHash::of`.
        #[test]
        fn the_prototype_preimage_is_the_signed_bytes(plain in any_message()) {
            prop_assert_eq!(
                Profile::Prototype.message_preimage(&plain),
                Some(plain.signed_bytes()),
            );
            prop_assert_eq!(
                Profile::Prototype.message_hash(&plain),
                Some(MessageHash::of(&plain)),
            );
        }

        // The CIP profile's bytes are `cip::message`'s over the message's raw
        // values, whatever the deployment.
        #[test]
        fn the_cip_preimage_and_hash_are_those_of_cip_message(
            values in any_cip_values(),
            deployment in any::<[u8; 28]>(),
        ) {
            let profile = Profile::Cip(CipProfile {
                deployment: DeploymentId::from_script_hash(deployment),
            });
            let (preimage, hash) = values.cip_preimage_and_hash();
            let plain = values.plain();
            prop_assert_eq!(profile.message_preimage(&plain), Some(preimage.clone()));
            prop_assert_eq!(profile.message_hash(&plain), Some(MessageHash::new(hash)));
            prop_assert_eq!(Profile::hash_preimage(&preimage), MessageHash::new(hash));
        }

        // A message has a CIP form exactly when its topic is an identifier
        // and its publisher key is 32 bytes.
        #[test]
        fn a_message_has_a_cip_form_iff_identifier_topic_and_32_byte_key(plain in any_message()) {
            let has_form = plain.topic.id().is_some()
                && plain.publisher_id.as_public_key().as_bytes().len() == 32;
            prop_assert_eq!(cip_profile(1).message_preimage(&plain).is_some(), has_form);
            prop_assert_eq!(cip_profile(1).message_hash(&plain).is_some(), has_form);
        }

        // Under Ed25519 a message signed through the profile verifies over
        // the profile's preimage, and no longer once a signed field changes.
        #[test]
        fn a_cip_signature_verifies_and_binds_every_field(
            seed in any::<[u8; 32]>(),
            mut values in any_cip_values(),
            field in proptest::sample::select(vec![
                Field::Topic, Field::Parent, Field::Sequence, Field::Timestamp, Field::Payload,
            ]),
        ) {
            let signer = Ed25519Signer::from_seed(&seed);
            values.publisher = signer.public_key_bytes();
            let profile = cip_profile(1);
            let plain = values.plain();
            let envelope = profile.sign_message(&signer, plain.clone());
            prop_assert!(envelope.is_some());
            let envelope = envelope.expect("checked");
            prop_assert_eq!(&envelope.plain, &plain);

            let key = plain.publisher_id.as_public_key();
            let (preimage, _) = values.cip_preimage_and_hash();
            prop_assert!(Ed25519Verifier.verify(key, &preimage, &envelope.signature).is_ok());

            let other = changed(&values, field).plain();
            let other_preimage = profile.message_preimage(&other);
            prop_assert!(other_preimage.is_some());
            prop_assert!(Ed25519Verifier
                .verify(key, &other_preimage.expect("checked"), &envelope.signature)
                .is_err());
        }

        // A signature made under one profile is not one under the other: the
        // two profiles sign different bytes for the same message.
        #[test]
        fn the_two_profiles_sign_different_bytes(values in any_cip_values()) {
            let plain = values.plain();
            prop_assert_ne!(
                Profile::Prototype.message_preimage(&plain),
                cip_profile(1).message_preimage(&plain),
            );
        }

        // Signing leaves the signature to the signer: it is the signer's
        // signature over the profile's preimage, in either profile.
        #[test]
        fn a_prototype_signature_is_the_signers_over_the_signed_bytes(
            mut plain in any_message(),
            alias in "[a-z]{1,12}",
        ) {
            let pair = MockCryptoScheme::with_seed([0; 32]).keypair_from_alias(&alias);
            let signer = TestSigner::new(pair.private);
            plain.publisher_id = PublisherId::new(pair.public);
            let envelope = Profile::Prototype.sign_message(&signer, plain.clone());
            prop_assert_eq!(
                envelope.map(|message| message.signature),
                Some(signer.sign(&plain.signed_bytes())),
            );
        }

        // Text is a deployment identifier exactly as 56 hexadecimal digits,
        // and reads back as the bytes it spells.
        #[test]
        fn a_deployment_identifier_reads_back_from_its_hex(
            hash in any::<[u8; 28]>(),
            upper in any::<bool>(),
        ) {
            let text = if upper { hex::encode_upper(hash) } else { hex::encode(hash) };
            prop_assert_eq!(
                DeploymentId::from_hex(&text),
                Ok(DeploymentId::from_script_hash(hash)),
            );
        }

        #[test]
        fn arbitrary_text_is_a_deployment_identifier_only_as_56_hex_digits(
            text in prop_oneof![
                ".{0,80}",
                "[0-9a-fA-F]{50,62}",
                "[0-9a-fA-Fg-z]{56}",
            ],
        ) {
            let is_hex = text.len() == 56 && text.bytes().all(|b| b.is_ascii_hexdigit());
            prop_assert_eq!(DeploymentId::from_hex(&text).is_ok(), is_hex);
        }
    }
}
