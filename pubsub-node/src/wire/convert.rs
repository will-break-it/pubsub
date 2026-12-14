//! Between the values of the core and the values of the wire.
//!
//! Only values of the CIP profile have an encoding: a message on a topic
//! that is a 32-byte identifier, published under a 32-byte key, with an
//! opaque payload and a signature of its scheme's length (64 bytes for
//! Ed25519, version 1; 7,856 for SLH-DSA, version 2); and the link
//! handshake message
//! of that profile, whose emitter is a valid Ed25519 key. What the
//! prototype profile alone can hold (a named topic, a ping payload, a mock
//! signature, a mock identity, its three connection messages) is refused
//! with [`WireError::NotEncodable`].
//!
//! In the other direction the bytes came from a peer. An identity or an
//! Ed25519 publisher key becomes a value of the core only through the
//! parser of public keys, and a message whose key that parser refuses is
//! refused here. A key of another scheme, and the publisher a range
//! request names, are 32 bytes and nothing more.
//!
//! The four messages of the recovery exchange have an encoding under the
//! same conditions: a topic that is a 32-byte identifier, and for each
//! message they carry what a published message needs. The publisher a
//! range request names is 32 bytes in both directions, and is not parsed:
//! the stream may be of a publisher of another scheme, whose key is not
//! an Ed25519 point. The two bounds of the catch-up
//! exchange, `after` and `next`, are not keys but places in the order of
//! keys, and a requester may name one that is the key of nobody; they are
//! 32 bytes and are not parsed. A recovery message beyond a limit of the
//! exchange is refused in both directions, as its body's reader refuses
//! it.
//!
//! On the way out the two keys are treated differently. The emitter of a
//! link message goes through the same parser, so that a link message this
//! node sends is one its peer's conversion accepts; link messages are few.
//! The publisher key of a published message is looked at for its length
//! only. The core hands a message to a network after it verified the
//! signature, its own publications included, and verification parses the
//! key; parsing it once more for every copy sent would cost about a sixth
//! of a verification each time. So 32 bytes that are not a key, and a mock
//! key that happens to be 32 bytes long, are written if they are handed
//! over, and the peer that reads them refuses the message.

use std::sync::Arc;

use super::{LinkControl, WireError, WireMessage, MAX_MESSAGE_PAYLOAD};
use crate::cip::link::Action;
use crate::cip::message::{DecodedMessage, ZERO_PARENT};
use crate::crypto::ed25519::{parse_public_key, parse_public_key_bytes};
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::PublicKey;
use crate::crypto::{MessageHash, Signature, Timestamp};
use crate::epoch::EpochIndex;
use crate::message::{
    ConnectionAction, LinkMessage, Message, MessagePayload, PlainLink, PlainMessage, PublisherId,
    SignedMessage,
};
use crate::peer::PeerId;
use crate::recovery::wire::{
    CatchUpRequestBody, CatchUpResponseBody, RangeRequestBody, RangeResponseBody,
};
use crate::recovery::{
    CatchUpRequest, CatchUpResponse, RangeRequest, RangeResponse, RecoveryMessage,
};
use crate::topic::TopicId;

const NAMED_TOPIC: WireError = WireError::NotEncodable("the topic is not a 32-byte identifier");
const SIGNATURE_LEN: WireError = WireError::NotEncodable("the signature is not 64 bytes");
const SCHEME_SIGNATURE_LEN: WireError =
    WireError::NotEncodable("the signature is not of its scheme's length");

/// The wire value of a message of the core.
///
/// [`WireError::NotEncodable`] for a value of the prototype profile, for
/// a link message whose emitter is not a valid Ed25519 key and for a range
/// request whose publisher is not 32 bytes; and [`WireError::TooLarge`] for a
/// payload above [`MAX_MESSAGE_PAYLOAD`](super::MAX_MESSAGE_PAYLOAD),
/// also of a message a recovery response carries: neither would a peer
/// accept. A recovery message whose parts all have a wire value and
/// that breaks a rule of the exchange is refused with the error its
/// body's reader has for its encoding. The publisher key of a published
/// message is checked for its length only.
pub(crate) fn to_wire(message: &Message) -> Result<WireMessage, WireError> {
    match message {
        Message::Dissemination(signed) => published_to_wire(signed).map(WireMessage::Dissemination),
        Message::Link(link) => link_to_wire(link).map(WireMessage::Link),
        Message::Recovery(recovery) => recovery_to_wire(recovery),
        Message::RelayConnection(_)
        | Message::PublisherConnection(_)
        | Message::SymmetricConnection(_) => Err(WireError::NotEncodable(
            "a connection message of the prototype",
        )),
    }
}

fn published_to_wire(signed: &SignedMessage) -> Result<DecodedMessage, WireError> {
    let plain = &signed.plain;
    let topic = *plain.topic.id().ok_or(NAMED_TOPIC)?;
    let publisher = *plain
        .publisher_id
        .as_public_key()
        .ed25519_bytes()
        .ok_or(WireError::NotEncodable("the publisher key is not 32 bytes"))?;
    let payload = match &plain.payload {
        MessagePayload::Opaque(bytes) => bytes,
        MessagePayload::Ping(_) => return Err(WireError::NotEncodable("the payload is a ping")),
    };
    let scheme = plain.scheme;
    let signature = signed.signature.as_bytes();
    if signature.len() != scheme.signature_len() {
        return Err(SCHEME_SIGNATURE_LEN);
    }
    check_payload_len(payload.len())?;
    Ok(DecodedMessage {
        topic,
        scheme,
        publisher,
        parent: plain
            .parent_hash
            .as_ref()
            .map_or(ZERO_PARENT, |parent| *parent.as_bytes()),
        sequence: plain.sequence,
        timestamp_ms: plain.timestamp.as_millis(),
        payload: payload.to_vec(),
        signature: signature.to_vec(),
    })
}

fn link_to_wire(link: &LinkMessage) -> Result<LinkControl, WireError> {
    // The check `from_wire` makes of the emitter, so that what is sent is
    // accepted: the length alone would let a mock key of 32 bytes through.
    let emitter = parse_public_key_bytes(link.plain.emitter.as_public_key().as_bytes())
        .map_err(|_| WireError::NotEncodable("the emitter is not a valid Ed25519 key"))?;
    let (action, topic) = match &link.plain.action {
        ConnectionAction::Request { topic } => (Action::Request, topic),
        ConnectionAction::Accepted { topic } => (Action::Accepted, topic),
        ConnectionAction::Terminated { topic } => (Action::Terminated, topic),
        ConnectionAction::Rejected { topic } => (Action::Rejected, topic),
    };
    Ok(LinkControl {
        emitter,
        action,
        topic: *topic.id().ok_or(NAMED_TOPIC)?,
        epoch: link.plain.epoch.get(),
        signature: signature_to_wire(&link.signature)?,
    })
}

/// The wire value of a recovery message, held to the rules of the
/// exchange: what [`decode`](super::decode) would refuse is refused here.
/// Each message of a response is converted first, so one that has no
/// wire value, or a payload over the limit, is refused for that before
/// the body is held to its rules.
fn recovery_to_wire(message: &RecoveryMessage) -> Result<WireMessage, WireError> {
    match message {
        RecoveryMessage::CatchUpRequest(request) => {
            let body = CatchUpRequestBody {
                request_id: request.request_id,
                epoch: request.epoch.get(),
                topic: *request.topic.id().ok_or(NAMED_TOPIC)?,
                after: bound_to_wire(request.after.as_ref())?,
            };
            Ok(WireMessage::CatchUpRequest(body))
        }
        RecoveryMessage::CatchUpResponse(response) => {
            let body = CatchUpResponseBody {
                request_id: response.request_id,
                status: response.status,
                heads: messages_to_wire(&response.heads)?,
                next: bound_to_wire(response.next.as_ref())?,
            };
            body.validate()?;
            Ok(WireMessage::CatchUpResponse(body))
        }
        RecoveryMessage::RangeRequest(request) => {
            // 32 bytes, which need not be an Ed25519 point: the stream may
            // be of a publisher of another scheme, whose key is not one.
            let publisher = *request
                .publisher
                .as_public_key()
                .ed25519_bytes()
                .ok_or(WireError::NotEncodable("the publisher is not 32 bytes"))?;
            let body = RangeRequestBody {
                request_id: request.request_id,
                epoch: request.epoch.get(),
                topic: *request.topic.id().ok_or(NAMED_TOPIC)?,
                publisher,
                first: request.first,
                last: request.last,
            };
            body.validate()?;
            Ok(WireMessage::RangeRequest(body))
        }
        RecoveryMessage::RangeResponse(response) => {
            let body = RangeResponseBody {
                request_id: response.request_id,
                status: response.status,
                run: messages_to_wire(&response.run)?,
                conflicts: messages_to_wire(&response.conflicts)?,
            };
            body.validate()?;
            Ok(WireMessage::RangeResponse(body))
        }
    }
}

fn messages_to_wire(messages: &[SignedMessage]) -> Result<Vec<DecodedMessage>, WireError> {
    messages.iter().map(published_to_wire).collect()
}

/// A bound of the catch-up exchange: 32 bytes, which need not be a key.
fn bound_to_wire(bound: Option<&PublisherId>) -> Result<Option<[u8; 32]>, WireError> {
    bound
        .map(|bound| {
            bound
                .as_public_key()
                .ed25519_bytes()
                .copied()
                .ok_or(WireError::NotEncodable("a paging bound is not 32 bytes"))
        })
        .transpose()
}

fn signature_to_wire(signature: &Signature) -> Result<[u8; 64], WireError> {
    signature.as_bytes().try_into().map_err(|_| SIGNATURE_LEN)
}

fn check_payload_len(len: usize) -> Result<(), WireError> {
    if len > MAX_MESSAGE_PAYLOAD {
        return Err(WireError::TooLarge {
            field: "payload",
            limit: MAX_MESSAGE_PAYLOAD,
            got: len,
        });
    }
    Ok(())
}

/// The message of the core a wire value stands for, in the representation
/// of the CIP profile.
///
/// The emitter of a link message, and the Ed25519 publisher of a
/// published message, also of one a recovery response carries, must be
/// valid Ed25519 public keys, else [`WireError::BadValue`]; the publisher
/// a range request names is any 32 bytes. A recovery body that breaks a rule of the
/// exchange, which [`decode`](super::decode) never yields, is refused
/// with the error its reader has for its encoding. A
/// parent hash of 32 zero bytes is no parent. A payload above
/// [`MAX_MESSAGE_PAYLOAD`](super::MAX_MESSAGE_PAYLOAD), which
/// [`decode`](super::decode) never yields, is [`WireError::TooLarge`].
/// Signatures are not verified here.
pub(crate) fn from_wire(message: WireMessage) -> Result<Message, WireError> {
    match message {
        WireMessage::Dissemination(message) => {
            published_from_wire(message).map(Message::Dissemination)
        }
        WireMessage::Link(link) => link_from_wire(&link).map(Message::Link),
        WireMessage::CatchUpRequest(body) => {
            Ok(recovery(RecoveryMessage::CatchUpRequest(CatchUpRequest {
                request_id: body.request_id,
                epoch: EpochIndex::new(body.epoch),
                topic: TopicId::from_id(body.topic),
                after: body.after.map(bound_from_wire),
            })))
        }
        WireMessage::CatchUpResponse(body) => {
            body.validate()?;
            Ok(recovery(RecoveryMessage::CatchUpResponse(
                CatchUpResponse {
                    request_id: body.request_id,
                    status: body.status,
                    heads: messages_from_wire(body.heads)?,
                    next: body.next.map(bound_from_wire),
                },
            )))
        }
        WireMessage::RangeRequest(body) => {
            body.validate()?;
            // Any 32 bytes, as `to_wire` sends them.
            let publisher = PublicKey::new(body.publisher.to_vec());
            Ok(recovery(RecoveryMessage::RangeRequest(RangeRequest {
                request_id: body.request_id,
                epoch: EpochIndex::new(body.epoch),
                topic: TopicId::from_id(body.topic),
                publisher: PublisherId::new(publisher),
                first: body.first,
                last: body.last,
            })))
        }
        WireMessage::RangeResponse(body) => {
            body.validate()?;
            Ok(recovery(RecoveryMessage::RangeResponse(RangeResponse {
                request_id: body.request_id,
                status: body.status,
                run: messages_from_wire(body.run)?,
                conflicts: messages_from_wire(body.conflicts)?,
            })))
        }
    }
}

fn recovery(message: RecoveryMessage) -> Message {
    Message::Recovery(message)
}

fn messages_from_wire(messages: Vec<DecodedMessage>) -> Result<Vec<SignedMessage>, WireError> {
    messages.into_iter().map(published_from_wire).collect()
}

/// A bound of the catch-up exchange as the core holds it. It is not
/// parsed: a place in the order of keys need not be a key.
fn bound_from_wire(bound: [u8; 32]) -> PublisherId {
    PublisherId::new(PublicKey::new(bound.to_vec()))
}

fn published_from_wire(message: DecodedMessage) -> Result<SignedMessage, WireError> {
    check_payload_len(message.payload.len())?;
    // An Ed25519 key is parsed, as every key of version 1 was. A key of
    // another scheme has its length, which the decoder checked, and is
    // otherwise its verifier's to judge.
    let publisher = match message.scheme {
        SignatureScheme::Ed25519 => parse_public_key(&message.publisher)
            .map_err(|_| WireError::BadValue { field: "publisher" })?,
        SignatureScheme::SlhDsaSha2_128s => PublicKey::new(message.publisher.to_vec()),
    };
    Ok(SignedMessage {
        plain: PlainMessage {
            scheme: message.scheme,
            topic: TopicId::from_id(message.topic),
            publisher_id: PublisherId::new(publisher),
            parent_hash: (message.parent != ZERO_PARENT).then(|| MessageHash::new(message.parent)),
            sequence: message.sequence,
            timestamp: Timestamp::from_millis(message.timestamp_ms),
            payload: MessagePayload::Opaque(Arc::from(message.payload)),
        },
        signature: Signature::new(message.signature),
    })
}

/// The CIP's byte form of a published message, as a body segment and the
/// evidence log of the recovery persistence keep it: its deterministic
/// CBOR, the bytes a session carries for it. Refused as [`to_wire`]
/// refuses the message.
pub(crate) fn published_bytes(signed: &SignedMessage) -> Result<Vec<u8>, WireError> {
    let message = published_to_wire(signed)?;
    Ok(message.encode())
}

/// The published message `bytes` hold, as [`published_bytes`] wrote it:
/// refused as [`from_wire`] refuses a message a peer sent.
pub(crate) fn published_from_bytes(bytes: &[u8]) -> Result<SignedMessage, WireError> {
    published_from_wire(crate::cip::message::decode_cbor(bytes)?)
}

fn link_from_wire(link: &LinkControl) -> Result<LinkMessage, WireError> {
    let emitter = PeerId::from_ed25519(&link.emitter)
        .map_err(|_| WireError::BadValue { field: "emitter" })?;
    let topic = TopicId::from_id(link.topic);
    let action = match link.action {
        Action::Request => ConnectionAction::Request { topic },
        Action::Accepted => ConnectionAction::Accepted { topic },
        Action::Terminated => ConnectionAction::Terminated { topic },
        Action::Rejected => ConnectionAction::Rejected { topic },
    };
    Ok(LinkMessage {
        plain: PlainLink {
            emitter,
            action,
            epoch: EpochIndex::new(link.epoch),
        },
        signature: Signature::new(link.signature.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{from_wire, to_wire};
    use crate::cip::link::Action;
    use crate::cip::message::DecodedMessage;
    use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
    use crate::crypto::scheme::SignatureScheme;
    use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp, Verifier};
    use crate::epoch::EpochIndex;
    use crate::message::{
        ConnectionAction, ConnectionMessage, LinkMessage, Message, MessagePayload, PlainConnection,
        PlainLink, PlainMessage, PublisherId, SignedMessage,
    };
    use crate::peer::PeerId;
    use crate::profile::{CipProfile, DeploymentId, Profile};
    use crate::recovery::wire::tests::{
        chain, longest, on_the_wire, request_vectors, response_vectors, shortest, vector_publisher,
        vector_topic,
    };
    use crate::recovery::wire::{
        CatchUpRequestBody, CatchUpResponseBody, RangeRequestBody, RangeResponseBody,
    };
    use crate::recovery::{
        CatchUpRequest, CatchUpResponse, RangeRequest, RangeResponse, RecoveryMessage,
        ResponseStatus, MAX_HEAD_MESSAGES, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES,
    };
    use crate::topic::TopicId;
    use crate::wire::tests::{
        any_action, any_integer, any_payload, any_signature, array, counting, link_vector,
        message_vector, unhex, DISSEMINATION_VECTOR, KEY_1, KEY_2, LINK_VECTOR,
    };
    use crate::wire::{
        decode, encode, Decoded, LinkControl, WireError, WireMessage, MAX_MESSAGE_PAYLOAD,
    };

    // ---- the vectors, as the core holds them ----

    fn core_message_vector() -> SignedMessage {
        let wire = message_vector();
        SignedMessage {
            plain: PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: TopicId::from_id(counting(0x00)),
                publisher_id: PublisherId::new(PublicKey::new(unhex(KEY_1))),
                parent_hash: Some(MessageHash::new(counting(0x20))),
                sequence: 42,
                timestamp: Timestamp::from_millis(1_700_000_000_123),
                payload: MessagePayload::Opaque(Arc::from(&b"hello"[..])),
            },
            signature: Signature::new(wire.signature.clone()),
        }
    }

    fn core_link_vector() -> LinkMessage {
        LinkMessage {
            plain: PlainLink {
                emitter: PeerId::from_ed25519(&unhex(KEY_1)).expect("a valid key"),
                action: ConnectionAction::Request {
                    topic: TopicId::from_id(counting(0x00)),
                },
                epoch: EpochIndex::new(7),
            },
            signature: Signature::new(link_vector().signature.to_vec()),
        }
    }

    fn as_wire(message: &Message) -> Result<Vec<u8>, WireError> {
        to_wire(message).map(|wire| encode(&wire))
    }

    fn from_bytes(bytes: &[u8]) -> Result<Message, WireError> {
        match decode(bytes)? {
            Decoded::Message(wire) => from_wire(wire),
            Decoded::UnknownKind(kind) => panic!("kind {kind} is not known"),
        }
    }

    #[test]
    fn the_message_vector_of_the_core_is_the_188_bytes() {
        let message = Message::Dissemination(core_message_vector());
        assert_eq!(
            to_wire(&message),
            Ok(WireMessage::Dissemination(message_vector())),
        );
        assert_eq!(as_wire(&message), Ok(unhex(DISSEMINATION_VECTOR)));
        assert_eq!(from_bytes(&unhex(DISSEMINATION_VECTOR)), Ok(message));
    }

    #[test]
    fn a_message_read_from_the_wire_has_the_hash_and_the_signature_of_the_cip_vector() {
        let Ok(Message::Dissemination(signed)) = from_bytes(&unhex(DISSEMINATION_VECTOR)) else {
            panic!("the vector is a dissemination message");
        };
        let profile = Profile::Cip(CipProfile {
            deployment: DeploymentId::from_script_hash([0x11; DeploymentId::LEN]),
        });
        assert_eq!(
            profile.message_hash(&signed.plain),
            Some(MessageHash::new(array(
                "4f2a4f658e6a08030a0cdaa5232e581d7948383257c7ab049e4e6932ac35906c"
            ))),
        );
        let preimage = profile
            .message_preimage(&signed.plain)
            .expect("the vector has a CIP form");
        assert!(Ed25519Verifier
            .verify(
                signed.plain.publisher_id.as_public_key(),
                &preimage,
                &signed.signature,
            )
            .is_ok());
    }

    // A version 2 message crosses the wire as itself, alone and in a
    // response: the scheme, the key and the long signature come back, and
    // the hash is version 2's.
    #[test]
    fn a_version_2_message_crosses_the_wire_alone_and_in_a_response() {
        let wire = crate::recovery::wire::tests::slh(message_vector());
        let core = core_of(&wire);
        assert_eq!(core.plain.scheme, SignatureScheme::SlhDsaSha2_128s);
        assert_eq!(core.signature.as_bytes(), wire.signature.as_slice());
        let profile = Profile::Cip(CipProfile {
            deployment: DeploymentId::from_script_hash([0x11; DeploymentId::LEN]),
        });
        assert_eq!(
            profile.message_hash(&core.plain),
            Some(MessageHash::new(wire.hash()))
        );
        assert_ne!(wire.hash(), message_vector().hash());

        let alone = Message::Dissemination(core.clone());
        assert_eq!(
            to_wire(&alone),
            Ok(WireMessage::Dissemination(wire.clone()))
        );
        assert_eq!(from_bytes(&as_wire(&alone).expect("encodable")), Ok(alone));

        let response = Message::Recovery(RecoveryMessage::RangeResponse(RangeResponse {
            request_id: 9,
            status: ResponseStatus::Complete,
            run: vec![core.clone(), core_of(&longest())],
            conflicts: vec![core],
        }));
        assert_eq!(
            from_bytes(&as_wire(&response).expect("encodable")),
            Ok(response)
        );
    }

    // A core message whose signature is not of its scheme's length has no
    // encoding, under either scheme.
    #[test]
    fn a_signature_of_another_schemes_length_has_no_encoding() {
        let mut slh = core_of(&crate::recovery::wire::tests::slh(message_vector()));
        slh.signature = Signature::new(vec![0x5a; 64]);
        let mut ed25519 = core_message_vector();
        ed25519.signature = Signature::new(vec![0x5a; 7_856]);
        for message in [slh, ed25519] {
            assert_eq!(
                to_wire(&Message::Dissemination(message)),
                Err(WireError::NotEncodable(
                    "the signature is not of its scheme's length"
                ))
            );
        }
    }

    #[test]
    fn the_link_vector_of_the_core_is_the_139_bytes() {
        let message = Message::Link(core_link_vector());
        assert_eq!(to_wire(&message), Ok(WireMessage::Link(link_vector())));
        assert_eq!(as_wire(&message), Ok(unhex(LINK_VECTOR)));
        assert_eq!(from_bytes(&unhex(LINK_VECTOR)), Ok(message));
    }

    #[test]
    fn a_link_message_read_from_the_wire_verifies_for_its_recipient_and_deployment() {
        let Ok(Message::Link(link)) = from_bytes(&unhex(LINK_VECTOR)) else {
            panic!("the vector is a link message");
        };
        let deployment = DeploymentId::from_script_hash(counting(0xc0));
        let recipient = PeerId::from_ed25519(&unhex(KEY_2)).expect("a valid key");
        let preimage = link
            .plain
            .signed_bytes(&deployment, &recipient)
            .expect("the vector has a CIP form");
        assert!(Ed25519Verifier
            .verify(
                link.plain.emitter.as_public_key(),
                &preimage,
                &link.signature,
            )
            .is_ok());
        // For another recipient, or in another deployment, it does not.
        let other = PeerId::from_ed25519(&unhex(KEY_1)).expect("a valid key");
        let elsewhere = DeploymentId::from_script_hash(counting(0xc1));
        for preimage in [
            link.plain.signed_bytes(&deployment, &other),
            link.plain.signed_bytes(&elsewhere, &recipient),
        ] {
            let preimage = preimage.expect("a CIP form");
            assert!(Ed25519Verifier
                .verify(
                    link.plain.emitter.as_public_key(),
                    &preimage,
                    &link.signature,
                )
                .is_err());
        }
    }

    #[test]
    fn each_action_has_its_wire_action() {
        let topic = TopicId::from_id(counting(0x00));
        for (core, wire) in [
            (
                ConnectionAction::Request {
                    topic: topic.clone(),
                },
                Action::Request,
            ),
            (
                ConnectionAction::Accepted {
                    topic: topic.clone(),
                },
                Action::Accepted,
            ),
            (
                ConnectionAction::Terminated {
                    topic: topic.clone(),
                },
                Action::Terminated,
            ),
            (
                ConnectionAction::Rejected {
                    topic: topic.clone(),
                },
                Action::Rejected,
            ),
        ] {
            let mut message = core_link_vector();
            message.plain.action = core;
            let message = Message::Link(message);
            let expected = WireMessage::Link(LinkControl {
                action: wire,
                ..link_vector()
            });
            assert_eq!(to_wire(&message), Ok(expected.clone()));
            assert_eq!(from_wire(expected), Ok(message));
        }
    }

    #[test]
    fn the_epoch_and_the_topic_of_a_link_message_cross_unchanged() {
        let mut message = core_link_vector();
        message.plain.epoch = EpochIndex::new(u64::MAX);
        message.plain.action = ConnectionAction::Accepted {
            topic: TopicId::from_id(counting(0x80)),
        };
        let expected = WireMessage::Link(LinkControl {
            action: Action::Accepted,
            topic: counting(0x80),
            epoch: u64::MAX,
            ..link_vector()
        });
        let message = Message::Link(message);
        assert_eq!(to_wire(&message), Ok(expected.clone()));
        assert_eq!(from_wire(expected), Ok(message));
    }

    // ---- the parent hash ----

    #[test]
    fn a_first_message_carries_the_zero_parent_and_reads_back_without_one() {
        let mut first = core_message_vector();
        first.plain.parent_hash = None;
        let message = Message::Dissemination(first);
        let expected = WireMessage::Dissemination(DecodedMessage {
            parent: [0; 32],
            ..message_vector()
        });
        assert_eq!(to_wire(&message), Ok(expected.clone()));
        assert_eq!(from_wire(expected), Ok(message));
    }

    #[test]
    fn a_parent_of_zero_bytes_reads_back_as_no_parent() {
        // The two are the same message: the signature input holds 32 zero
        // bytes for both.
        let mut zero = core_message_vector();
        zero.plain.parent_hash = Some(MessageHash::ZERO);
        let wire = to_wire(&Message::Dissemination(zero)).expect("a CIP value");
        let mut none = core_message_vector();
        none.plain.parent_hash = None;
        assert_eq!(from_wire(wire), Ok(Message::Dissemination(none)));
    }

    // ---- what has no encoding ----

    fn named(name: &str) -> TopicId {
        TopicId::from_str(name).expect("a valid name")
    }

    fn mock_peer(alias: &str) -> PeerId {
        PeerId::from_str(alias).expect("a valid alias")
    }

    /// An alias of the prototype whose mock key, the alias and `_public`,
    /// has the length of an Ed25519 key.
    const ALIAS_OF_32_BYTES: &str = "aaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn a_mock_key_can_have_the_length_of_an_ed25519_key() {
        let key = mock_peer(ALIAS_OF_32_BYTES);
        assert_eq!(key.as_public_key().as_bytes().len(), 32);
        assert!(key.ed25519_bytes().is_some());
        assert!(PeerId::from_ed25519(key.as_public_key().as_bytes()).is_err());
    }

    fn not_encodable(message: &Message) -> &'static str {
        match to_wire(message) {
            Err(WireError::NotEncodable(what)) => what,
            other => panic!("expected a value without an encoding, got {other:?}"),
        }
    }

    #[test]
    fn the_connection_messages_of_the_prototype_have_no_encoding() {
        // With an identifier topic, an Ed25519 emitter and a 64-byte
        // signature: it is the vocabulary that has no encoding.
        let connection = ConnectionMessage {
            plain: PlainConnection {
                emitter: PeerId::from_ed25519(&unhex(KEY_1)).expect("a valid key"),
                action: ConnectionAction::Request {
                    topic: TopicId::from_id(counting(0x00)),
                },
            },
            signature: Signature::new(vec![0x5a; 64]),
        };
        for message in [
            Message::RelayConnection(connection.clone()),
            Message::PublisherConnection(connection.clone()),
            Message::SymmetricConnection(connection),
        ] {
            assert_eq!(
                not_encodable(&message),
                "a connection message of the prototype"
            );
        }
    }

    #[test]
    fn a_prototype_message_has_no_encoding() {
        let with = |change: fn(&mut SignedMessage)| {
            let mut message = core_message_vector();
            change(&mut message);
            Message::Dissemination(message)
        };
        let cases = [
            (
                with(|m| m.plain.topic = named("t1")),
                "the topic is not a 32-byte identifier",
            ),
            (
                // A name of 32 bytes is still a name.
                with(|m| m.plain.topic = named("0123456789abcdef0123456789abcdef")),
                "the topic is not a 32-byte identifier",
            ),
            (
                with(|m| {
                    m.plain.publisher_id =
                        PublisherId::new(mock_peer("alice").as_public_key().clone());
                }),
                "the publisher key is not 32 bytes",
            ),
            (
                with(|m| m.plain.publisher_id = PublisherId::new(PublicKey::new(vec![0x5a; 33]))),
                "the publisher key is not 32 bytes",
            ),
            (
                with(|m| m.plain.payload = MessagePayload::Ping(7)),
                "the payload is a ping",
            ),
            (
                with(|m| m.signature = Signature::new(b"alice_public:sig".to_vec())),
                "the signature is not of its scheme's length",
            ),
            (
                with(|m| m.signature = Signature::new(vec![0x5a; 65])),
                "the signature is not of its scheme's length",
            ),
            (
                with(|m| m.signature = Signature::new(vec![])),
                "the signature is not of its scheme's length",
            ),
        ];
        for (message, what) in cases {
            assert_eq!(not_encodable(&message), what);
        }
    }

    #[test]
    fn a_prototype_link_message_has_no_encoding() {
        let with = |change: fn(&mut LinkMessage)| {
            let mut message = core_link_vector();
            change(&mut message);
            Message::Link(message)
        };
        let cases = [
            (
                with(|m| m.plain.emitter = mock_peer("alice")),
                "the emitter is not a valid Ed25519 key",
            ),
            (
                // An alias whose mock key is 32 bytes long.
                with(|m| m.plain.emitter = mock_peer(ALIAS_OF_32_BYTES)),
                "the emitter is not a valid Ed25519 key",
            ),
            (
                with(|m| m.plain.emitter = PeerId::new(PublicKey::new(vec![0x5a; 33]))),
                "the emitter is not a valid Ed25519 key",
            ),
            (
                with(|m| m.plain.action = ConnectionAction::Request { topic: named("t1") }),
                "the topic is not a 32-byte identifier",
            ),
            (
                with(|m| m.plain.action = ConnectionAction::Rejected { topic: named("t1") }),
                "the topic is not a 32-byte identifier",
            ),
            (
                with(|m| m.signature = Signature::new(vec![0x5a; 63])),
                "the signature is not 64 bytes",
            ),
        ];
        for (message, what) in cases {
            assert_eq!(not_encodable(&message), what);
        }
    }

    #[test]
    fn a_payload_over_the_limit_is_too_large_in_both_directions() {
        let too_large = WireError::TooLarge {
            field: "payload",
            limit: 65_536,
            got: 65_537,
        };
        let payload = vec![0x5a; MAX_MESSAGE_PAYLOAD + 1];

        let mut message = core_message_vector();
        message.plain.payload = MessagePayload::Opaque(Arc::from(payload.as_slice()));
        assert_eq!(
            to_wire(&Message::Dissemination(message)),
            Err(too_large.clone()),
        );

        let wire = WireMessage::Dissemination(DecodedMessage {
            payload,
            ..message_vector()
        });
        assert_eq!(from_wire(wire), Err(too_large));

        // The limit itself crosses.
        let payload = vec![0x5a; MAX_MESSAGE_PAYLOAD];
        let mut message = core_message_vector();
        message.plain.payload = MessagePayload::Opaque(Arc::from(payload.as_slice()));
        let message = Message::Dissemination(message);
        let wire = to_wire(&message).expect("within the limit");
        assert_eq!(from_wire(wire), Ok(message));
    }

    // ---- keys from a peer ----

    /// Thirty-two bytes that are not a public key: the eight points of
    /// small order, two encodings that are not canonical, and bytes that
    /// are no point of the curve.
    const NOT_KEYS: [&str; 11] = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0200000000000000000000000000000000000000000000000000000000000000",
    ];

    #[test]
    fn an_emitter_that_is_not_a_valid_key_is_refused() {
        for not_a_key in NOT_KEYS {
            let wire = LinkControl {
                emitter: array(not_a_key),
                ..link_vector()
            };
            // The codec carries the 32 bytes: it is the conversion that
            // refuses them.
            let bytes = encode(&WireMessage::Link(wire.clone()));
            assert_eq!(
                decode(&bytes),
                Ok(Decoded::Message(WireMessage::Link(wire.clone())))
            );
            assert_eq!(
                from_wire(WireMessage::Link(wire)),
                Err(WireError::BadValue { field: "emitter" }),
                "{not_a_key}",
            );
        }
    }

    #[test]
    fn a_publisher_that_is_not_a_valid_key_is_refused() {
        for not_a_key in NOT_KEYS {
            let wire = WireMessage::Dissemination(DecodedMessage {
                publisher: array(not_a_key),
                ..message_vector()
            });
            assert_eq!(
                from_wire(wire),
                Err(WireError::BadValue { field: "publisher" }),
                "{not_a_key}",
            );
        }
    }

    // ---- keys on the way out ----

    /// What `from_wire` would refuse is not built: a link message under
    /// 32 bytes that are not a key has no encoding, so a node never sends
    /// what its peer would close the session for.
    #[test]
    fn a_link_message_whose_emitter_is_not_a_valid_key_has_no_encoding() {
        for not_a_key in NOT_KEYS {
            let mut message = core_link_vector();
            message.plain.emitter = PeerId::new(PublicKey::new(unhex(not_a_key)));
            assert_eq!(
                not_encodable(&Message::Link(message)),
                "the emitter is not a valid Ed25519 key",
                "{not_a_key}",
            );
        }
    }

    /// The publisher key is looked at for its length only on the way out.
    /// A message the core hands to a network was verified first, and
    /// verification refuses these bytes, so the case does not arise from
    /// the core; if it did, the peer's conversion would refuse the
    /// message.
    #[test]
    fn a_publisher_key_is_checked_for_its_length_only_on_the_way_out() {
        let mut keys: Vec<Vec<u8>> = NOT_KEYS.iter().map(|key| unhex(key)).collect();
        keys.push(
            mock_peer(ALIAS_OF_32_BYTES)
                .as_public_key()
                .as_bytes()
                .to_vec(),
        );
        for key in keys {
            let mut message = core_message_vector();
            message.plain.publisher_id = PublisherId::new(PublicKey::new(key.clone()));
            let wire = to_wire(&Message::Dissemination(message));
            let expected = DecodedMessage {
                publisher: key.try_into().expect("32 bytes"),
                ..message_vector()
            };
            assert_eq!(wire, Ok(WireMessage::Dissemination(expected.clone())));
            assert_eq!(
                from_wire(WireMessage::Dissemination(expected)),
                Err(WireError::BadValue { field: "publisher" }),
            );
        }
    }

    // ---- the recovery exchange ----

    fn vector_key() -> PublisherId {
        PublisherId::new(PublicKey::new(vector_publisher().to_vec()))
    }

    fn core_catch_up_request(request_id: u64, after: Option<PublisherId>) -> CatchUpRequest {
        CatchUpRequest {
            request_id,
            epoch: EpochIndex::new(12),
            topic: TopicId::from_id(vector_topic()),
            after,
        }
    }

    fn core_range_request(request_id: u64, epoch: u64, first: u64, last: u64) -> RangeRequest {
        RangeRequest {
            request_id,
            epoch: EpochIndex::new(epoch),
            topic: TopicId::from_id(vector_topic()),
            publisher: vector_key(),
            first,
            last,
        }
    }

    /// The four request vectors and the two response vectors, as the core
    /// holds them, in the order of their wire values.
    fn core_recovery_vectors() -> Vec<Message> {
        let [m1, m2, m1x] = chain();
        [
            RecoveryMessage::CatchUpRequest(core_catch_up_request(7, None)),
            RecoveryMessage::CatchUpRequest(core_catch_up_request(8, Some(vector_key()))),
            RecoveryMessage::RangeRequest(core_range_request(9, 12, 1, 2)),
            RecoveryMessage::RangeRequest(core_range_request(1 << 32, 300, 1000, 1063)),
            RecoveryMessage::RangeResponse(RangeResponse {
                request_id: 9,
                status: ResponseStatus::Complete,
                run: vec![m1, m2.clone()],
                conflicts: vec![m1x],
            }),
            RecoveryMessage::CatchUpResponse(CatchUpResponse {
                request_id: 7,
                status: ResponseStatus::Partial,
                heads: vec![m2],
                next: Some(vector_key()),
            }),
        ]
        .map(Message::Recovery)
        .to_vec()
    }

    fn wire_recovery_vectors() -> Vec<WireMessage> {
        request_vectors()
            .into_iter()
            .map(|(message, _)| message)
            .chain(response_vectors())
            .collect()
    }

    #[test]
    fn the_recovery_vectors_of_the_core_are_those_of_the_wire() {
        let core = core_recovery_vectors();
        let wire = wire_recovery_vectors();
        assert_eq!(core.len(), wire.len());
        for (core, wire) in core.into_iter().zip(wire) {
            assert_eq!(to_wire(&core), Ok(wire.clone()));
            assert_eq!(from_wire(wire.clone()), Ok(core.clone()));
            assert_eq!(from_bytes(&encode(&wire)), Ok(core));
        }
    }

    #[test]
    fn a_recovery_message_on_a_named_topic_has_no_encoding() {
        let mut catch_up = core_catch_up_request(7, None);
        catch_up.topic = named("t1");
        let mut range = core_range_request(9, 12, 1, 2);
        range.topic = named("t1");
        let [m1, _, _] = chain();
        let mut on_a_name = m1;
        on_a_name.plain.topic = named("t1");
        for message in [
            RecoveryMessage::CatchUpRequest(catch_up),
            RecoveryMessage::RangeRequest(range),
            RecoveryMessage::RangeResponse(RangeResponse {
                request_id: 9,
                status: ResponseStatus::Complete,
                run: vec![on_a_name.clone()],
                conflicts: vec![],
            }),
            RecoveryMessage::RangeResponse(RangeResponse {
                request_id: 9,
                status: ResponseStatus::Complete,
                run: vec![],
                conflicts: vec![on_a_name.clone()],
            }),
            RecoveryMessage::CatchUpResponse(CatchUpResponse {
                request_id: 7,
                status: ResponseStatus::Complete,
                heads: vec![on_a_name],
                next: None,
            }),
        ] {
            assert_eq!(
                not_encodable(&Message::Recovery(message)),
                "the topic is not a 32-byte identifier",
            );
        }
    }

    #[test]
    fn a_message_a_response_carries_is_held_to_the_rules_of_a_published_one() {
        let [m1, _, _] = chain();
        let heads = |message: SignedMessage| {
            Message::Recovery(RecoveryMessage::CatchUpResponse(CatchUpResponse {
                request_id: 7,
                status: ResponseStatus::Complete,
                heads: vec![message],
                next: None,
            }))
        };
        let mut ping = m1.clone();
        ping.plain.payload = MessagePayload::Ping(7);
        assert_eq!(not_encodable(&heads(ping)), "the payload is a ping");
        let mut short = m1.clone();
        short.signature = Signature::new(vec![0x5a; 63]);
        assert_eq!(
            not_encodable(&heads(short)),
            "the signature is not of its scheme's length"
        );
        let mut large = m1;
        large.plain.payload = MessagePayload::Opaque(Arc::from(vec![0; MAX_MESSAGE_PAYLOAD + 1]));
        assert_eq!(
            to_wire(&heads(large)),
            Err(WireError::TooLarge {
                field: "payload",
                limit: MAX_MESSAGE_PAYLOAD,
                got: MAX_MESSAGE_PAYLOAD + 1,
            }),
        );
    }

    #[test]
    fn a_bound_of_the_catch_up_exchange_need_not_be_a_key() {
        for not_a_key in NOT_KEYS {
            let bytes: [u8; 32] = array(not_a_key);
            let bound = PublisherId::new(PublicKey::new(bytes.to_vec()));
            let request = Message::Recovery(RecoveryMessage::CatchUpRequest(
                core_catch_up_request(7, Some(bound.clone())),
            ));
            let wire = WireMessage::CatchUpRequest(CatchUpRequestBody {
                request_id: 7,
                epoch: 12,
                topic: vector_topic(),
                after: Some(bytes),
            });
            assert_eq!(to_wire(&request), Ok(wire.clone()), "{not_a_key}");
            assert_eq!(from_wire(wire), Ok(request), "{not_a_key}");

            let response = Message::Recovery(RecoveryMessage::CatchUpResponse(CatchUpResponse {
                request_id: 7,
                status: ResponseStatus::Partial,
                heads: vec![],
                next: Some(bound),
            }));
            let wire = WireMessage::CatchUpResponse(CatchUpResponseBody {
                request_id: 7,
                status: ResponseStatus::Partial,
                heads: vec![],
                next: Some(bytes),
            });
            assert_eq!(to_wire(&response), Ok(wire.clone()), "{not_a_key}");
            assert_eq!(from_wire(wire), Ok(response), "{not_a_key}");
        }
    }

    #[test]
    fn a_bound_that_is_not_32_bytes_has_no_encoding() {
        for len in [0, 31, 33] {
            let bound = PublisherId::new(PublicKey::new(vec![0x5a; len]));
            let request =
                RecoveryMessage::CatchUpRequest(core_catch_up_request(7, Some(bound.clone())));
            let response = RecoveryMessage::CatchUpResponse(CatchUpResponse {
                request_id: 7,
                status: ResponseStatus::Partial,
                heads: vec![],
                next: Some(bound),
            });
            for message in [request, response] {
                assert_eq!(
                    not_encodable(&Message::Recovery(message)),
                    "a paging bound is not 32 bytes",
                );
            }
        }
    }

    // The publisher of a range request is any 32 bytes, in both
    // directions: the key of a publisher of another scheme than Ed25519
    // need not be an Ed25519 point, and its stream is asked for like any
    // other. A key of another length has no encoding.
    #[test]
    fn the_publisher_of_a_range_request_is_32_bytes_in_both_directions() {
        for not_a_point in NOT_KEYS {
            let mut request = core_range_request(9, 12, 1, 2);
            request.publisher = PublisherId::new(PublicKey::new(unhex(not_a_point)));
            let message = Message::Recovery(RecoveryMessage::RangeRequest(request));
            assert_eq!(
                from_bytes(&as_wire(&message).expect("encodable")),
                Ok(message),
                "{not_a_point}",
            );
        }
        for len in [0, 31, 33, 64] {
            let mut request = core_range_request(9, 12, 1, 2);
            request.publisher = PublisherId::new(PublicKey::new(vec![0x0a; len]));
            assert_eq!(
                not_encodable(&Message::Recovery(RecoveryMessage::RangeRequest(request))),
                "the publisher is not 32 bytes",
                "{len}",
            );
        }
    }

    #[test]
    fn a_message_of_a_response_under_a_key_that_is_not_one_is_refused() {
        let [m1, _, _] = chain();
        let good = on_the_wire(&m1);
        for not_a_key in NOT_KEYS {
            let bad = DecodedMessage {
                publisher: array(not_a_key),
                ..good.clone()
            };
            for wire in [
                WireMessage::CatchUpResponse(CatchUpResponseBody {
                    request_id: 7,
                    status: ResponseStatus::Complete,
                    heads: vec![good.clone(), bad.clone()],
                    next: None,
                }),
                WireMessage::RangeResponse(RangeResponseBody {
                    request_id: 9,
                    status: ResponseStatus::Complete,
                    run: vec![bad.clone()],
                    conflicts: vec![],
                }),
                WireMessage::RangeResponse(RangeResponseBody {
                    request_id: 9,
                    status: ResponseStatus::Complete,
                    run: vec![good.clone()],
                    conflicts: vec![bad.clone()],
                }),
            ] {
                assert_eq!(
                    from_bytes(&encode(&wire)),
                    Err(WireError::BadValue { field: "publisher" }),
                    "{not_a_key}",
                );
            }
        }
    }

    /// A message of the core whose wire value is `wire`.
    fn core_of(wire: &DecodedMessage) -> SignedMessage {
        match from_wire(WireMessage::Dissemination(wire.clone())) {
            Ok(Message::Dissemination(signed)) => signed,
            other => panic!("a published message under a valid key, got {other:?}"),
        }
    }

    #[test]
    fn a_recovery_message_beyond_a_limit_is_refused_in_both_directions() {
        let one = shortest(1);
        let many = |count: usize| vec![one.clone(); count];
        let core_many = |count: usize| vec![core_of(&one); count];

        // The lists.
        let cases = [
            (
                WireMessage::CatchUpResponse(CatchUpResponseBody {
                    request_id: 7,
                    status: ResponseStatus::Complete,
                    heads: many(MAX_HEAD_MESSAGES + 1),
                    next: None,
                }),
                RecoveryMessage::CatchUpResponse(CatchUpResponse {
                    request_id: 7,
                    status: ResponseStatus::Complete,
                    heads: core_many(MAX_HEAD_MESSAGES + 1),
                    next: None,
                }),
                WireError::TooLarge {
                    field: "heads",
                    limit: MAX_HEAD_MESSAGES,
                    got: MAX_HEAD_MESSAGES + 1,
                },
            ),
            (
                WireMessage::RangeResponse(RangeResponseBody {
                    request_id: 9,
                    status: ResponseStatus::Complete,
                    run: many(MAX_RUN_MESSAGES + 1),
                    conflicts: vec![],
                }),
                RecoveryMessage::RangeResponse(RangeResponse {
                    request_id: 9,
                    status: ResponseStatus::Complete,
                    run: core_many(MAX_RUN_MESSAGES + 1),
                    conflicts: vec![],
                }),
                WireError::TooLarge {
                    field: "run",
                    limit: MAX_RUN_MESSAGES,
                    got: MAX_RUN_MESSAGES + 1,
                },
            ),
            (
                WireMessage::RangeResponse(RangeResponseBody {
                    request_id: 9,
                    status: ResponseStatus::Complete,
                    run: vec![],
                    conflicts: many(MAX_RUN_MESSAGES + 1),
                }),
                RecoveryMessage::RangeResponse(RangeResponse {
                    request_id: 9,
                    status: ResponseStatus::Complete,
                    run: vec![],
                    conflicts: core_many(MAX_RUN_MESSAGES + 1),
                }),
                WireError::TooLarge {
                    field: "conflicts",
                    limit: MAX_RUN_MESSAGES,
                    got: MAX_RUN_MESSAGES + 1,
                },
            ),
            // The bytes: four of the longest message are over the limit.
            (
                WireMessage::CatchUpResponse(CatchUpResponseBody {
                    request_id: 7,
                    status: ResponseStatus::Complete,
                    heads: vec![longest(); 4],
                    next: None,
                }),
                RecoveryMessage::CatchUpResponse(CatchUpResponse {
                    request_id: 7,
                    status: ResponseStatus::Complete,
                    heads: vec![core_of(&longest()); 4],
                    next: None,
                }),
                WireError::TooLarge {
                    field: "embedded messages",
                    limit: MAX_RESPONSE_BYTES,
                    got: 4 * crate::cip::message::MAX_ENCODED_LEN_V2,
                },
            ),
        ];
        for (wire, core, refused) in cases {
            assert_refused_in_both_directions(wire, core, &refused);
        }
    }

    fn assert_refused_in_both_directions(
        wire: WireMessage,
        core: RecoveryMessage,
        refused: &WireError,
    ) {
        assert_eq!(to_wire(&Message::Recovery(core)), Err(refused.clone()));
        assert_eq!(decode(&encode(&wire)), Err(refused.clone()));
        assert_eq!(from_wire(wire), Err(refused.clone()));
    }

    #[test]
    fn a_range_and_a_page_bound_are_held_to_their_rules_in_both_directions() {
        let cases = [
            // A range of 65 sequence numbers, and one that is reversed.
            (
                WireMessage::RangeRequest(RangeRequestBody {
                    request_id: 9,
                    epoch: 12,
                    topic: vector_topic(),
                    publisher: vector_publisher(),
                    first: 1,
                    last: 65,
                }),
                RecoveryMessage::RangeRequest(core_range_request(9, 12, 1, 65)),
                WireError::BadValue { field: "last" },
            ),
            (
                WireMessage::RangeRequest(RangeRequestBody {
                    request_id: 9,
                    epoch: 12,
                    topic: vector_topic(),
                    publisher: vector_publisher(),
                    first: 2,
                    last: 1,
                }),
                RecoveryMessage::RangeRequest(core_range_request(9, 12, 2, 1)),
                WireError::BadValue { field: "last" },
            ),
            // A page that says where the next begins and is not partial,
            // and a partial one that does not.
            (
                WireMessage::CatchUpResponse(CatchUpResponseBody {
                    request_id: 7,
                    status: ResponseStatus::Complete,
                    heads: vec![],
                    next: Some(vector_publisher()),
                }),
                RecoveryMessage::CatchUpResponse(CatchUpResponse {
                    request_id: 7,
                    status: ResponseStatus::Complete,
                    heads: vec![],
                    next: Some(vector_key()),
                }),
                WireError::BadValue { field: "next" },
            ),
            (
                WireMessage::CatchUpResponse(CatchUpResponseBody {
                    request_id: 7,
                    status: ResponseStatus::Partial,
                    heads: vec![],
                    next: None,
                }),
                RecoveryMessage::CatchUpResponse(CatchUpResponse {
                    request_id: 7,
                    status: ResponseStatus::Partial,
                    heads: vec![],
                    next: None,
                }),
                WireError::BadValue { field: "next" },
            ),
        ];
        for (wire, core, refused) in cases {
            assert_refused_in_both_directions(wire, core, &refused);
        }
    }

    // A response that holds nothing, or that is not an answer, carries no
    // message: the node sends no such response and takes none.
    #[test]
    fn a_response_that_carries_nothing_holds_no_message_in_both_directions() {
        let one = shortest(1);
        let refused = WireError::BadValue { field: "status" };
        for status in [ResponseStatus::Empty, ResponseStatus::Busy] {
            let cases = [
                (
                    WireMessage::CatchUpResponse(CatchUpResponseBody {
                        request_id: 7,
                        status,
                        heads: vec![one.clone()],
                        next: None,
                    }),
                    RecoveryMessage::CatchUpResponse(CatchUpResponse {
                        request_id: 7,
                        status,
                        heads: vec![core_of(&one)],
                        next: None,
                    }),
                ),
                (
                    WireMessage::RangeResponse(RangeResponseBody {
                        request_id: 9,
                        status,
                        run: vec![one.clone()],
                        conflicts: vec![],
                    }),
                    RecoveryMessage::RangeResponse(RangeResponse {
                        request_id: 9,
                        status,
                        run: vec![core_of(&one)],
                        conflicts: vec![],
                    }),
                ),
                (
                    WireMessage::RangeResponse(RangeResponseBody {
                        request_id: 9,
                        status,
                        run: vec![],
                        conflicts: vec![one.clone()],
                    }),
                    RecoveryMessage::RangeResponse(RangeResponse {
                        request_id: 9,
                        status,
                        run: vec![],
                        conflicts: vec![core_of(&one)],
                    }),
                ),
            ];
            for (wire, core) in cases {
                assert_refused_in_both_directions(wire, core, &refused);
            }
            // Without a message both are what the node sends.
            for core in [
                RecoveryMessage::CatchUpResponse(CatchUpResponse::without_messages(7, status)),
                RecoveryMessage::RangeResponse(RangeResponse::without_messages(9, status)),
            ] {
                let message = Message::Recovery(core);
                let bytes = as_wire(&message).expect("a response without messages");
                assert_eq!(from_bytes(&bytes), Ok(message));
            }
        }
    }

    // A message of a response is converted before the response is held
    // to its rules: a payload over the limit is refused for the payload,
    // whatever else the response breaks.
    #[test]
    fn a_payload_over_the_limit_in_a_response_is_refused_for_the_payload() {
        let over = SignedMessage {
            plain: PlainMessage {
                payload: MessagePayload::Opaque(vec![0x5a; MAX_MESSAGE_PAYLOAD + 1].into()),
                ..core_of(&shortest(1)).plain
            },
            ..core_of(&shortest(1))
        };
        let refused = Err(WireError::TooLarge {
            field: "payload",
            limit: MAX_MESSAGE_PAYLOAD,
            got: MAX_MESSAGE_PAYLOAD + 1,
        });
        let long = core_of(&longest());
        for response in [
            RecoveryMessage::CatchUpResponse(CatchUpResponse {
                request_id: 7,
                status: ResponseStatus::Complete,
                heads: vec![over.clone()],
                next: None,
            }),
            // Over the bytes of a response, too.
            RecoveryMessage::RangeResponse(RangeResponse {
                request_id: 9,
                status: ResponseStatus::Complete,
                run: vec![long.clone(), long.clone()],
                conflicts: vec![long, over.clone()],
            }),
            // And of a status that carries nothing.
            RecoveryMessage::RangeResponse(RangeResponse {
                request_id: 9,
                status: ResponseStatus::Busy,
                run: vec![over],
                conflicts: vec![],
            }),
        ] {
            assert_eq!(to_wire(&Message::Recovery(response)), refused);
        }
    }

    // ---- properties ----

    fn any_key() -> impl Strategy<Value = [u8; 32]> {
        any::<[u8; 32]>().prop_map(|seed| Ed25519Signer::from_seed(&seed).public_key_bytes())
    }

    fn any_core_action() -> impl Strategy<Value = ConnectionAction> {
        (any_action(), any::<[u8; 32]>()).prop_map(|(action, topic)| {
            let topic = TopicId::from_id(topic);
            match action {
                Action::Request => ConnectionAction::Request { topic },
                Action::Accepted => ConnectionAction::Accepted { topic },
                Action::Terminated => ConnectionAction::Terminated { topic },
                Action::Rejected => ConnectionAction::Rejected { topic },
            }
        })
    }

    /// A message of the CIP profile, as the core holds one.
    fn any_cip_message() -> impl Strategy<Value = Message> {
        let link = (any_key(), any_core_action(), any_integer(), any_signature()).prop_map(
            |(emitter, action, epoch, signature)| {
                Message::Link(LinkMessage {
                    plain: PlainLink {
                        emitter: PeerId::from_ed25519(&emitter).expect("a valid key"),
                        action,
                        epoch: EpochIndex::new(epoch),
                    },
                    signature: Signature::new(signature.to_vec()),
                })
            },
        );
        let published = (
            any::<[u8; 32]>(),
            any_key(),
            // No parent, or one that is not the zero hash.
            proptest::option::of(any::<[u8; 32]>().prop_filter("not zero", |p| *p != [0; 32])),
            any_integer(),
            any_integer(),
            any_payload(),
            any_signature(),
        )
            .prop_map(
                |(topic, publisher, parent, sequence, timestamp, payload, signature)| {
                    Message::Dissemination(SignedMessage {
                        plain: PlainMessage {
                            scheme: crate::SignatureScheme::Ed25519,
                            topic: TopicId::from_id(topic),
                            publisher_id: PublisherId::new(PublicKey::new(publisher.to_vec())),
                            parent_hash: parent.map(MessageHash::new),
                            sequence,
                            timestamp: Timestamp::from_millis(timestamp),
                            payload: MessagePayload::Opaque(Arc::from(payload)),
                        },
                        signature: Signature::new(signature.to_vec()),
                    })
                },
            );
        prop_oneof![
            2 => link.boxed(),
            2 => published.boxed(),
            3 => any_core_recovery().prop_map(Message::Recovery).boxed(),
        ]
    }

    /// A published message under one of two valid keys: deriving a key
    /// for each would cost more than everything else a case does. Now and
    /// then one of an SLH-DSA publisher, whose key is any 32 bytes and
    /// whose signature is the Ed25519 one repeated to its length.
    fn any_published() -> impl Strategy<Value = SignedMessage> {
        (
            any::<[u8; 32]>(),
            prop_oneof![
                3 => prop_oneof![Just(KEY_1), Just(KEY_2)]
                    .prop_map(|key| (SignatureScheme::Ed25519, unhex(key))),
                1 => any::<[u8; 32]>()
                    .prop_map(|key| (SignatureScheme::SlhDsaSha2_128s, key.to_vec())),
            ],
            proptest::option::of(any::<[u8; 32]>().prop_filter("not zero", |p| *p != [0; 32])),
            any_integer(),
            any_integer(),
            any_payload(),
            any_signature(),
        )
            .prop_map(
                |(topic, (scheme, publisher), parent, sequence, timestamp, payload, signature)| {
                    let signature = signature
                        .iter()
                        .copied()
                        .cycle()
                        .take(scheme.signature_len())
                        .collect();
                    SignedMessage {
                        plain: PlainMessage {
                            scheme,
                            topic: TopicId::from_id(topic),
                            publisher_id: PublisherId::new(PublicKey::new(publisher)),
                            parent_hash: parent.map(MessageHash::new),
                            sequence,
                            timestamp: Timestamp::from_millis(timestamp),
                            payload: MessagePayload::Opaque(Arc::from(payload)),
                        },
                        signature: Signature::new(signature),
                    }
                },
            )
    }

    fn any_bound() -> impl Strategy<Value = Option<PublisherId>> {
        proptest::option::of(
            any::<[u8; 32]>().prop_map(|bytes| PublisherId::new(PublicKey::new(bytes.to_vec()))),
        )
    }

    fn any_response_status() -> impl Strategy<Value = ResponseStatus> {
        prop_oneof![
            Just(ResponseStatus::Complete),
            Just(ResponseStatus::Partial),
            Just(ResponseStatus::Empty),
            Just(ResponseStatus::Busy),
        ]
    }

    /// A recovery message within the limits of the exchange, as the core
    /// holds one.
    fn any_core_recovery() -> BoxedStrategy<RecoveryMessage> {
        let catch_up_request = (any_integer(), any_integer(), any::<[u8; 32]>(), any_bound())
            .prop_map(|(request_id, epoch, topic, after)| {
                RecoveryMessage::CatchUpRequest(CatchUpRequest {
                    request_id,
                    epoch: EpochIndex::new(epoch),
                    topic: TopicId::from_id(topic),
                    after,
                })
            });
        let catch_up_response = (
            any_integer(),
            any_response_status(),
            proptest::collection::vec(any_published(), 0..4),
            any::<[u8; 32]>(),
        )
            .prop_map(|(request_id, status, mut heads, next)| {
                let next = (status == ResponseStatus::Partial)
                    .then(|| PublisherId::new(PublicKey::new(next.to_vec())));
                if !status.carries_messages() {
                    heads.clear();
                }
                RecoveryMessage::CatchUpResponse(CatchUpResponse {
                    request_id,
                    status,
                    heads,
                    next,
                })
            });
        let range_request = (
            any_integer(),
            any_integer(),
            any::<[u8; 32]>(),
            prop_oneof![Just(KEY_1), Just(KEY_2)],
            any_integer(),
            0_u64..64,
        )
            .prop_map(|(request_id, epoch, topic, publisher, first, above)| {
                RecoveryMessage::RangeRequest(RangeRequest {
                    request_id,
                    epoch: EpochIndex::new(epoch),
                    topic: TopicId::from_id(topic),
                    publisher: PublisherId::new(PublicKey::new(unhex(publisher))),
                    first,
                    last: first.saturating_add(above),
                })
            });
        let range_response = (
            any_integer(),
            any_response_status(),
            proptest::collection::vec(any_published(), 0..3),
            proptest::collection::vec(any_published(), 0..3),
        )
            .prop_map(|(request_id, status, mut run, mut conflicts)| {
                if !status.carries_messages() {
                    run.clear();
                    conflicts.clear();
                }
                RecoveryMessage::RangeResponse(RangeResponse {
                    request_id,
                    status,
                    run,
                    conflicts,
                })
            });
        prop_oneof![
            catch_up_request.boxed(),
            catch_up_response.boxed(),
            range_request.boxed(),
            range_response.boxed(),
        ]
        .boxed()
    }

    /// A topic of either representation.
    fn any_topic() -> impl Strategy<Value = TopicId> {
        prop_oneof![
            "[a-z0-9]{1,40}".prop_map(|name| named(&name)),
            any::<[u8; 32]>().prop_map(TopicId::from_id),
        ]
    }

    /// Key bytes of any length, half of them 32 long.
    fn any_key_bytes() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..48),
            proptest::collection::vec(any::<u8>(), 32..=32),
        ]
    }

    /// Signature bytes of any length, many of them 64 long and some of
    /// SLH-DSA's length or a byte off it.
    fn any_signature_bytes() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            2 => proptest::collection::vec(any::<u8>(), 0..80),
            2 => proptest::collection::vec(any::<u8>(), 64..=64),
            1 => (7_855_usize..=7_857, any::<u8>()).prop_map(|(len, fill)| vec![fill; len]),
        ]
    }

    /// A dissemination message of any shape the core can hold.
    fn any_core_message() -> impl Strategy<Value = SignedMessage> {
        (
            any_topic(),
            any_key_bytes(),
            proptest::option::of(any::<[u8; 32]>()),
            any::<u64>(),
            any::<u64>(),
            prop_oneof![
                any::<u64>().prop_map(MessagePayload::Ping),
                any_payload().prop_map(|bytes| MessagePayload::Opaque(Arc::from(bytes))),
            ],
            any_signature_bytes(),
            proptest::sample::select(&SignatureScheme::ALL[..]),
        )
            .prop_map(
                |(topic, key, parent, sequence, timestamp, payload, signature, scheme)| {
                    SignedMessage {
                        plain: PlainMessage {
                            scheme,
                            topic,
                            publisher_id: PublisherId::new(PublicKey::new(key)),
                            parent_hash: parent.map(MessageHash::new),
                            sequence,
                            timestamp: Timestamp::from_millis(timestamp),
                            payload,
                        },
                        signature: Signature::new(signature),
                    }
                },
            )
    }

    proptest! {
        #[test]
        fn a_cip_message_crosses_the_wire_unchanged(message in any_cip_message()) {
            let bytes = as_wire(&message);
            prop_assert!(bytes.is_ok());
            prop_assert_eq!(from_bytes(&bytes.expect("checked")), Ok(message));
        }

        #[test]
        fn a_wire_message_with_valid_keys_converts_and_converts_back(
            topic in any::<[u8; 32]>(),
            key in any_key(),
            parent in any::<[u8; 32]>(),
            (sequence, timestamp_ms, epoch) in (any_integer(), any_integer(), any_integer()),
            payload in any_payload(),
            action in any_action(),
            signature in any_signature(),
        ) {
            let published = WireMessage::Dissemination(DecodedMessage {
                topic,
                scheme: crate::SignatureScheme::Ed25519,
                publisher: key,
                parent,
                sequence,
                timestamp_ms,
                payload,
                signature: signature.to_vec(),
            });
            let handshake = WireMessage::Link(LinkControl {
                emitter: key,
                action,
                topic,
                epoch,
                signature,
            });
            // Version 2, under the same key bytes, which need be no point.
            let scheme = SignatureScheme::SlhDsaSha2_128s;
            let published_v2 = WireMessage::Dissemination(DecodedMessage {
                topic,
                scheme,
                publisher: parent,
                parent: key,
                sequence,
                timestamp_ms,
                payload: vec![0x5a; 3],
                signature: vec![0x33; scheme.signature_len()],
            });
            for wire in [published, handshake, published_v2] {
                let core = from_wire(wire.clone());
                prop_assert!(core.is_ok());
                prop_assert_eq!(to_wire(&core.expect("checked")), Ok(wire));
            }
        }

        /// A message of the core has an encoding exactly when it has the
        /// form the CIP profile gives a message, and is not a ping. Of the
        /// publisher key the form is the length, 32 bytes; of the
        /// signature, its scheme's length.
        #[test]
        fn a_message_is_encodable_exactly_when_it_is_a_cip_value(signed in any_core_message()) {
            let plain = &signed.plain;
            let cip_value = plain.topic.id().is_some()
                && plain.publisher_id.as_public_key().as_bytes().len() == 32
                && matches!(plain.payload, MessagePayload::Opaque(_))
                && signed.signature.as_bytes().len() == plain.scheme.signature_len();
            let wire = to_wire(&Message::Dissemination(signed.clone()));
            prop_assert_eq!(wire.is_ok(), cip_value, "{:?}", wire);
            match wire {
                Ok(WireMessage::Dissemination(wire)) => {
                    // The bytes that cross are the bytes the publisher
                    // signed.
                    let profile = Profile::Cip(CipProfile {
                        deployment: DeploymentId::from_script_hash([0; DeploymentId::LEN]),
                    });
                    prop_assert_eq!(profile.message_preimage(plain), Some(wire.preimage()));
                    prop_assert_eq!(wire.scheme, plain.scheme);
                    prop_assert_eq!(wire.signature.as_slice(), signed.signature.as_bytes());
                }
                other => prop_assert!(matches!(other, Err(WireError::NotEncodable(_)))),
            }
        }

        /// A link message of the core has an encoding exactly when its
        /// emitter is a valid key, its topic an identifier and its
        /// signature 64 bytes; and what has one is accepted back.
        #[test]
        fn a_link_message_is_encodable_exactly_when_a_peer_would_accept_it(
            emitter in prop_oneof![
                any_key_bytes(),
                any_key().prop_map(|key| key.to_vec()),
                proptest::sample::select(&NOT_KEYS[..]).prop_map(unhex),
            ],
            topic in any_topic(),
            action in any_action(),
            epoch in any_integer(),
            signature in any_signature_bytes(),
        ) {
            let action = match action {
                Action::Request => ConnectionAction::Request { topic: topic.clone() },
                Action::Accepted => ConnectionAction::Accepted { topic: topic.clone() },
                Action::Terminated => ConnectionAction::Terminated { topic: topic.clone() },
                Action::Rejected => ConnectionAction::Rejected { topic: topic.clone() },
            };
            let cip_value = PeerId::from_ed25519(&emitter).is_ok()
                && topic.id().is_some()
                && signature.len() == 64;
            let message = Message::Link(LinkMessage {
                plain: PlainLink {
                    emitter: PeerId::new(PublicKey::new(emitter)),
                    action,
                    epoch: EpochIndex::new(epoch),
                },
                signature: Signature::new(signature),
            });
            let wire = to_wire(&message);
            prop_assert_eq!(wire.is_ok(), cip_value, "{:?}", wire);
            match wire {
                Ok(wire) => prop_assert_eq!(from_wire(wire), Ok(message)),
                other => prop_assert!(matches!(other, Err(WireError::NotEncodable(_)))),
            }
        }
    }
}
