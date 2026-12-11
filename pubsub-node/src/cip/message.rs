//! The published message: signature input, message hash and CBOR form
//! (CIP, "Messages").
//!
//! Signature input, `145 + |payload|` bytes:
//!
//! | Offset | Size | Content |
//! | ---: | ---: | --- |
//! | 0 | 4 + 17 | `LP("pubsub/message/v1")` |
//! | 21 | 4 + 32 | `LP(topic)` |
//! | 57 | 4 + 32 | `LP(publisher key)` |
//! | 93 | 32 | parent hash, 32 zero bytes for a publisher's first message |
//! | 125 | 8 | sequence, big-endian |
//! | 133 | 8 | timestamp in milliseconds, big-endian |
//! | 141 | 4 + n | `LP(payload)` |
//!
//! The publisher signs these bytes. The message hash is their SHA-256, so it
//! does not depend on the signature.
//!
//! CBOR form, deterministic: an array of seven items (`87`); topic, publisher
//! key and parent hash as 32-byte strings (`58 20`); sequence and timestamp
//! as unsigned integers in their shortest form; the payload as a
//! definite-length byte string; the signature as a 64-byte string (`58 40`).
//!
//! That is version 1, the CIP's, which an Ed25519 publisher sends. A
//! publisher of another signature scheme sends version 2
//! ([`message_v2`](super::message_v2)): an array of eight items, the
//! scheme's identifier after the topic, and a signature of the scheme's
//! length. [`decode_cbor`] reads both and tells them apart by the array
//! head; a [`DecodedMessage`] states its scheme, and with it its version.

use std::convert::Infallible;

use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use super::lp::lp_into;
use super::message_v2;
use super::tags;
use crate::crypto::scheme::SignatureScheme;

/// The largest payload this implementation publishes, forwards or decodes.
/// The CIP states no limit; this one is the reference implementation's own.
pub const MAX_PAYLOAD_LEN: usize = 65_536;

/// The CBOR bytes around the payload at their widest: the array head, three
/// 32-byte strings, two nine-byte integers, the five-byte head of a
/// maximum-length payload and the 64-byte signature.
const MAX_OVERHEAD: usize = 1 + 3 * 34 + 9 + 9 + 5 + 66;

/// The longest CBOR encoding of a version 1 message whose payload is within
/// [`MAX_PAYLOAD_LEN`]: 65,728 bytes.
pub const MAX_ENCODED_LEN: usize = MAX_PAYLOAD_LEN + MAX_OVERHEAD;

/// The longest CBOR encoding of any message, of either version, whose
/// payload is within [`MAX_PAYLOAD_LEN`]: that of version 2 under
/// SLH-DSA-SHA2-128s, 73,522 bytes. Every bound of the node that holds a
/// whole encoded message is stated in this one.
pub const MAX_ENCODED_LEN_V2: usize = message_v2::MAX_ENCODED_LEN;

/// The parent hash of a publisher's first message on a topic.
pub const ZERO_PARENT: [u8; 32] = [0; 32];

/// The length of the signature input without the payload bytes.
const PREIMAGE_FIXED_LEN: usize = 145;

/// The signed fields of a message, borrowed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageFields<'a> {
    /// The raw 32-byte topic identifier.
    pub topic: &'a [u8; 32],
    /// The publisher's raw 32-byte public key.
    pub publisher: &'a [u8; 32],
    /// The hash of the publisher's previous message on the topic,
    /// [`ZERO_PARENT`] if this is the first.
    pub parent: &'a [u8; 32],
    /// The publisher's sequence number on the topic.
    pub sequence: u64,
    /// The publisher's wall clock in milliseconds. Signed, never interpreted.
    pub timestamp_ms: u64,
    /// The payload, opaque to the protocol.
    pub payload: &'a [u8],
}

/// The bytes the publisher signs and recipients verify.
#[must_use]
pub fn preimage(fields: &MessageFields<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREIMAGE_FIXED_LEN.saturating_add(fields.payload.len()));
    lp_into(&mut out, tags::MESSAGE_V1);
    lp_into(&mut out, fields.topic);
    lp_into(&mut out, fields.publisher);
    out.extend_from_slice(fields.parent);
    out.extend_from_slice(&fields.sequence.to_be_bytes());
    out.extend_from_slice(&fields.timestamp_ms.to_be_bytes());
    lp_into(&mut out, fields.payload);
    out
}

/// The message hash: SHA-256 of [`preimage`]. The signature is not part of
/// it, so two copies that differ only in signature bytes have the same hash.
#[must_use]
pub fn hash(fields: &MessageFields<'_>) -> [u8; 32] {
    Sha256::digest(preimage(fields)).into()
}

/// The deterministic CBOR encoding of a version 1 message with its
/// signature.
///
/// The payload is encoded whatever its length; [`decode_cbor`] is where the
/// limit is enforced.
#[must_use]
pub fn encode_cbor(fields: &MessageFields<'_>, signature: &[u8; 64]) -> Vec<u8> {
    encode_v1(fields, signature)
}

/// [`encode_cbor`] over a signature of any length, which is written as it
/// is: [`decode_cbor`] refuses one that is not 64 bytes.
fn encode_v1(fields: &MessageFields<'_>, signature: &[u8]) -> Vec<u8> {
    let capacity = MAX_OVERHEAD.saturating_add(fields.payload.len());
    let mut encoder = Encoder::new(Vec::with_capacity(capacity));
    write_items(&mut encoder, fields, signature).expect("writing into a Vec does not fail");
    encoder.into_writer()
}

/// Writes the seven items. The library writes every integer and length in
/// its shortest form, which is the deterministic encoding.
fn write_items(
    encoder: &mut Encoder<Vec<u8>>,
    fields: &MessageFields<'_>,
    signature: &[u8],
) -> Result<(), minicbor::encode::Error<Infallible>> {
    encoder
        .array(7)?
        .bytes(fields.topic)?
        .bytes(fields.publisher)?
        .bytes(fields.parent)?
        .u64(fields.sequence)?
        .u64(fields.timestamp_ms)?
        .bytes(fields.payload)?
        .bytes(signature)?;
    Ok(())
}

/// A message decoded from its CBOR form, owned, of either version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedMessage {
    /// The raw 32-byte topic identifier.
    pub topic: [u8; 32],
    /// The publisher's signature scheme, which the encoding states: Ed25519
    /// for version 1, the identifier in the message for version 2.
    pub scheme: SignatureScheme,
    /// The publisher's raw public key, of its scheme's length (32 bytes for
    /// both schemes). Not checked to be a key: authorisation rejects
    /// unknown keys and the verifier invalid ones.
    pub publisher: [u8; 32],
    /// The hash of the publisher's previous message.
    pub parent: [u8; 32],
    /// The publisher's sequence number.
    pub sequence: u64,
    /// The publisher's wall clock in milliseconds.
    pub timestamp_ms: u64,
    /// The payload, at most [`MAX_PAYLOAD_LEN`] bytes.
    pub payload: Vec<u8>,
    /// The publisher's signature over the message's signature input
    /// ([`DecodedMessage::preimage`]), of its scheme's length. Not verified
    /// here.
    pub signature: Vec<u8>,
}

impl DecodedMessage {
    /// The signed fields, borrowed from this message.
    #[must_use]
    pub fn fields(&self) -> MessageFields<'_> {
        MessageFields {
            topic: &self.topic,
            publisher: &self.publisher,
            parent: &self.parent,
            sequence: self.sequence,
            timestamp_ms: self.timestamp_ms,
            payload: &self.payload,
        }
    }

    /// The bytes the publisher signed: version 1's for Ed25519, version
    /// 2's for another scheme.
    #[must_use]
    pub fn preimage(&self) -> Vec<u8> {
        match self.scheme {
            SignatureScheme::Ed25519 => preimage(&self.fields()),
            scheme @ SignatureScheme::SlhDsaSha2_128s => {
                message_v2::preimage(&self.fields(), scheme)
            }
        }
    }

    /// The message hash: SHA-256 of [`preimage`](Self::preimage).
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.preimage()).into()
    }

    /// The deterministic CBOR encoding of the message, in the version its
    /// scheme has. The signature is written as it is: [`decode_cbor`]
    /// refuses one that is not of the scheme's length.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self.scheme {
            SignatureScheme::Ed25519 => encode_v1(&self.fields(), &self.signature),
            scheme @ SignatureScheme::SlhDsaSha2_128s => {
                message_v2::encode_cbor(&self.fields(), scheme, &self.signature)
            }
        }
    }
}

/// Why bytes were refused as a message.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum MessageDecodeError {
    /// Not the seven items of a message, each of its type and size, and
    /// nothing else.
    #[error("not a well-formed message encoding")]
    Malformed,
    /// The payload is longer than [`MAX_PAYLOAD_LEN`].
    #[error("payload is {got} bytes; the limit is {max}")]
    PayloadTooLarge {
        /// The payload length found.
        got: usize,
        /// The limit, [`MAX_PAYLOAD_LEN`].
        max: usize,
    },
    /// Well-formed, but not the one encoding [`encode_cbor`] gives its
    /// content.
    #[error("the encoding is not in deterministic form")]
    NotDeterministic,
}

/// Decodes a message of either version from untrusted bytes, strictly.
///
/// The number of items says the version: an array of eight is version 2
/// (`message_v2::decode`), and anything else is read as version 1. An
/// input longer than [`MAX_ENCODED_LEN_V2`] is
/// [`Malformed`](MessageDecodeError::Malformed) either way.
///
/// Of version 1, accepted are exactly the outputs of [`encode_cbor`] for
/// payloads of at most [`MAX_PAYLOAD_LEN`] bytes. In order: the
/// outer item must be a definite-length array of seven; topic, publisher and
/// parent must be byte strings of exactly 32 bytes; sequence and timestamp
/// unsigned integers; the payload a definite-length byte string, and one
/// longer than the limit is
/// [`PayloadTooLarge`](MessageDecodeError::PayloadTooLarge) before any of it
/// is copied; the signature a byte string of exactly 64 bytes; nothing may
/// follow; and encoding the result again must give the input, else
/// [`NotDeterministic`](MessageDecodeError::NotDeterministic). That last
/// rule refuses every non-shortest integer or length.
///
/// The signature is not verified and the publisher key is not checked to be
/// a curve point.
pub fn decode_cbor(bytes: &[u8]) -> Result<DecodedMessage, MessageDecodeError> {
    // The versions differ in the number of items: eight is version 2,
    // anything else is read as version 1 and refused there as it always
    // was. A wider head of either is read and then refused as not
    // deterministic. Both are read up to the longest message of either
    // version, so that a version 1 payload over the limit is too large
    // however far over it is.
    if bytes.len() > MAX_ENCODED_LEN_V2 {
        return Err(MessageDecodeError::Malformed);
    }
    if array_len(bytes) == Some(8) {
        return message_v2::decode(bytes);
    }
    let (fields, signature) = parse(bytes)?;
    if encode_cbor(&fields, signature) != bytes {
        return Err(MessageDecodeError::NotDeterministic);
    }
    Ok(DecodedMessage::owned(
        &fields,
        SignatureScheme::Ed25519,
        signature,
    ))
}

/// The number of items of the definite-length array that `bytes` begin
/// with, in a head of any width; `None` if they begin with anything else.
/// Read by hand, so that a refusal asks for nothing: the CBOR library
/// writes a text into the error of an item of the wrong type.
fn array_len(bytes: &[u8]) -> Option<u64> {
    let (&first, rest) = bytes.split_first()?;
    let width = match first {
        0x80..=0x97 => return Some(u64::from(first - 0x80)),
        0x98 => 1,
        0x99 => 2,
        0x9a => 4,
        0x9b => 8,
        _ => return None,
    };
    let argument = rest.get(..width)?;
    Some(
        argument
            .iter()
            .fold(0, |value, byte| (value << 8) | u64::from(*byte)),
    )
}

impl DecodedMessage {
    /// The message of `fields`, `scheme` and `signature`, copied.
    pub(super) fn owned(
        fields: &MessageFields<'_>,
        scheme: SignatureScheme,
        signature: &[u8],
    ) -> Self {
        Self {
            topic: *fields.topic,
            scheme,
            publisher: *fields.publisher,
            parent: *fields.parent,
            sequence: fields.sequence,
            timestamp_ms: fields.timestamp_ms,
            payload: fields.payload.to_vec(),
            signature: signature.to_vec(),
        }
    }
}

/// Reads the seven items and checks every size, borrowing from the input:
/// nothing is copied or allocated here, so no check comes after an
/// allocation that untrusted bytes could size.
fn parse(bytes: &[u8]) -> Result<(MessageFields<'_>, &[u8; 64]), MessageDecodeError> {
    let mut decoder = Decoder::new(bytes);
    // `None` is an indefinite-length array.
    if decoder.array().map_err(malformed)? != Some(7) {
        return Err(MessageDecodeError::Malformed);
    }
    let topic = fixed_bytes::<32>(&mut decoder)?;
    let publisher = fixed_bytes::<32>(&mut decoder)?;
    let parent = fixed_bytes::<32>(&mut decoder)?;
    let sequence = decoder.u64().map_err(malformed)?;
    let timestamp_ms = decoder.u64().map_err(malformed)?;
    let payload = decoder.bytes().map_err(malformed)?;
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(MessageDecodeError::PayloadTooLarge {
            got: payload.len(),
            max: MAX_PAYLOAD_LEN,
        });
    }
    let signature = fixed_bytes::<64>(&mut decoder)?;
    if decoder.position() != bytes.len() {
        return Err(MessageDecodeError::Malformed);
    }
    let fields = MessageFields {
        topic,
        publisher,
        parent,
        sequence,
        timestamp_ms,
        payload,
    };
    Ok((fields, signature))
}

/// A definite-length byte string of exactly `N` bytes.
pub(super) fn fixed_bytes<'b, const N: usize>(
    decoder: &mut Decoder<'b>,
) -> Result<&'b [u8; N], MessageDecodeError> {
    let bytes = decoder.bytes().map_err(malformed)?;
    bytes.try_into().map_err(|_| MessageDecodeError::Malformed)
}

/// Every failure of the CBOR library is the same answer to the sender.
pub(super) fn malformed(_: minicbor::decode::Error) -> MessageDecodeError {
    MessageDecodeError::Malformed
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use crate::crypto::scheme::SignatureScheme;

    use super::{
        decode_cbor, hash, preimage, DecodedMessage, MessageDecodeError, MAX_ENCODED_LEN,
        MAX_ENCODED_LEN_V2, MAX_PAYLOAD_LEN, ZERO_PARENT,
    };

    // ---- the CIP's message vector (docs/cip/message-encoding-vector.md) ----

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
    const VECTOR_CBOR: &str =
        "875820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\
         5820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
         182a1b0000018bcfe5687b4568656c6c6f\
         5840aaa77e66b9002e6623447f1397eb7acb82445af83c364796a39d03ea586be37f\
         370a76a4d3739009b2e20ce6363315ba4bbdbcd29b936b526606aed1f2ed1309";

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().expect("test vector has its length")
    }

    fn vector() -> DecodedMessage {
        DecodedMessage {
            scheme: SignatureScheme::Ed25519,
            topic: array("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            publisher: array("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
            parent: array("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"),
            sequence: 42,
            timestamp_ms: 1_700_000_000_123,
            payload: b"hello".to_vec(),
            signature: array::<64>(VECTOR_SIGNATURE).to_vec(),
        }
    }

    fn encode(message: &DecodedMessage) -> Vec<u8> {
        message.encode()
    }

    #[test]
    fn preimage_is_the_cip_vector() {
        let expected = unhex(&VECTOR_PREIMAGE_LINES.concat());
        assert_eq!(expected.len(), 150);
        assert_eq!(preimage(&vector().fields()), expected);
    }

    #[test]
    fn hash_is_the_cip_vector() {
        assert_eq!(hash(&vector().fields()), array::<32>(VECTOR_HASH));
    }

    #[test]
    fn cbor_is_the_pinned_vector() {
        let expected = unhex(VECTOR_CBOR);
        assert_eq!(expected.len(), 186);
        assert_eq!(encode(&vector()), expected);
    }

    #[test]
    fn the_pinned_cbor_decodes_to_the_vector() {
        assert_eq!(decode_cbor(&unhex(VECTOR_CBOR)), Ok(vector()));
    }

    #[test]
    fn preimage_fields_sit_at_their_offsets() {
        let message = vector();
        let bytes = preimage(&message.fields());
        assert_eq!(bytes[0..4], [0, 0, 0, 17]);
        assert_eq!(&bytes[4..21], b"pubsub/message/v1");
        assert_eq!(bytes[21..25], [0, 0, 0, 32]);
        assert_eq!(bytes[25..57], message.topic);
        assert_eq!(bytes[57..61], [0, 0, 0, 32]);
        assert_eq!(bytes[61..93], message.publisher);
        assert_eq!(bytes[93..125], message.parent);
        assert_eq!(bytes[125..133], 42_u64.to_be_bytes());
        assert_eq!(bytes[133..141], 1_700_000_000_123_u64.to_be_bytes());
        assert_eq!(bytes[141..145], [0, 0, 0, 5]);
        assert_eq!(&bytes[145..], b"hello");
    }

    #[test]
    fn a_first_message_carries_the_zero_parent() {
        let mut message = vector();
        message.parent = ZERO_PARENT;
        let bytes = preimage(&message.fields());
        assert_eq!(bytes[93..125], [0_u8; 32]);
        assert_eq!(decode_cbor(&encode(&message)), Ok(message));
    }

    // ---- a reference encoder, written from RFC 8949 and not from the code ----

    /// The head of a CBOR item in its shortest form.
    fn head(major: u8, value: u64) -> Vec<u8> {
        let width = match value {
            0..=23 => 0,
            24..=0xff => 1,
            0x100..=0xffff => 2,
            0x1_0000..=0xffff_ffff => 4,
            _ => 8,
        };
        head_of_width(major, value, width)
    }

    /// The head of a CBOR item with its argument in `width` bytes, shortest
    /// or not. `width` 0 puts the value in the initial byte.
    fn head_of_width(major: u8, value: u64, width: usize) -> Vec<u8> {
        let (info, argument) = match width {
            0 => (u8::try_from(value).expect("fits the initial byte"), vec![]),
            1 => (24, value.to_be_bytes()[7..].to_vec()),
            2 => (25, value.to_be_bytes()[6..].to_vec()),
            4 => (26, value.to_be_bytes()[4..].to_vec()),
            8 => (27, value.to_be_bytes().to_vec()),
            _ => panic!("no such head width"),
        };
        assert!(info < 28 && (width > 0 || value < 24));
        let mut out = vec![(major << 5) | info];
        out.extend_from_slice(&argument);
        out
    }

    const UNSIGNED: u8 = 0;
    const NEGATIVE: u8 = 1;
    const BYTES: u8 = 2;
    const TEXT: u8 = 3;
    const ARRAY: u8 = 4;
    const TAG: u8 = 6;

    fn bytes_item(content: &[u8]) -> Vec<u8> {
        let mut out = head(BYTES, content.len() as u64);
        out.extend_from_slice(content);
        out
    }

    /// The eight items of an encoding (array head, then the seven fields),
    /// each as raw CBOR, so that a test can replace one and leave the rest
    /// canonical.
    #[derive(Clone, Debug)]
    struct Items {
        array: Vec<u8>,
        topic: Vec<u8>,
        publisher: Vec<u8>,
        parent: Vec<u8>,
        sequence: Vec<u8>,
        timestamp: Vec<u8>,
        payload: Vec<u8>,
        signature: Vec<u8>,
    }

    impl Items {
        fn of(message: &DecodedMessage) -> Self {
            Self {
                array: head(ARRAY, 7),
                topic: bytes_item(&message.topic),
                publisher: bytes_item(&message.publisher),
                parent: bytes_item(&message.parent),
                sequence: head(UNSIGNED, message.sequence),
                timestamp: head(UNSIGNED, message.timestamp_ms),
                payload: bytes_item(&message.payload),
                signature: bytes_item(&message.signature),
            }
        }

        fn concat(&self) -> Vec<u8> {
            [
                &self.array,
                &self.topic,
                &self.publisher,
                &self.parent,
                &self.sequence,
                &self.timestamp,
                &self.payload,
                &self.signature,
            ]
            .into_iter()
            .flatten()
            .copied()
            .collect()
        }
    }

    /// The vector's encoding with one item replaced.
    fn vector_with(change: impl FnOnce(&mut Items)) -> Vec<u8> {
        let mut items = Items::of(&vector());
        change(&mut items);
        items.concat()
    }

    #[test]
    fn the_reference_encoder_reproduces_the_pinned_vector() {
        assert_eq!(Items::of(&vector()).concat(), unhex(VECTOR_CBOR));
    }

    // ---- strictness ----

    #[test]
    fn a_non_shortest_integer_is_rejected() {
        // The design's case: 42 written in two bytes, `19 00 2a`.
        let wide = vector_with(|items| items.sequence = head_of_width(UNSIGNED, 42, 2));
        assert_eq!(wide[103..106], [0x19, 0x00, 0x2a]);
        assert_eq!(
            decode_cbor(&wide),
            Err(MessageDecodeError::NotDeterministic)
        );

        for width in [1, 2, 4, 8] {
            let wide = vector_with(|items| items.sequence = head_of_width(UNSIGNED, 7, width));
            assert_eq!(
                decode_cbor(&wide),
                Err(MessageDecodeError::NotDeterministic),
                "sequence 7 in {width} bytes",
            );
        }
        let wide = vector_with(|items| items.timestamp = head_of_width(UNSIGNED, 0xffff, 4));
        assert_eq!(
            decode_cbor(&wide),
            Err(MessageDecodeError::NotDeterministic)
        );
    }

    #[test]
    fn a_non_shortest_length_is_rejected() {
        let message = vector();
        let wide_string = |content: &[u8], width: usize| {
            let mut out = head_of_width(BYTES, content.len() as u64, width);
            out.extend_from_slice(content);
            out
        };
        let cases = [
            vector_with(|items| items.array = head_of_width(ARRAY, 7, 1)),
            vector_with(|items| items.topic = wide_string(&message.topic, 2)),
            vector_with(|items| items.publisher = wide_string(&message.publisher, 4)),
            vector_with(|items| items.parent = wide_string(&message.parent, 8)),
            vector_with(|items| items.payload = wide_string(&message.payload, 1)),
            vector_with(|items| items.signature = wide_string(&message.signature, 2)),
        ];
        for (case, bytes) in cases.iter().enumerate() {
            assert_eq!(
                decode_cbor(bytes),
                Err(MessageDecodeError::NotDeterministic),
                "case {case}",
            );
        }
    }

    #[test]
    fn an_indefinite_length_array_is_rejected() {
        // `9f`, the seven items, and the break `ff`.
        let mut bytes = vector_with(|items| items.array = vec![0x9f]);
        bytes.push(0xff);
        assert_eq!(decode_cbor(&bytes), Err(MessageDecodeError::Malformed));

        // The same without the break: refused as an array of the wrong kind,
        // not as a well-formed message in another encoding.
        let unterminated = vector_with(|items| items.array = vec![0x9f]);
        assert_eq!(
            decode_cbor(&unterminated),
            Err(MessageDecodeError::Malformed)
        );
    }

    #[test]
    fn an_indefinite_length_byte_string_is_rejected() {
        // `5f` chunk… `ff`: the same payload bytes, in one chunk.
        let bytes = vector_with(|items| {
            let mut chunked = vec![0x5f];
            chunked.extend_from_slice(&items.payload);
            chunked.push(0xff);
            items.payload = chunked;
        });
        assert_eq!(decode_cbor(&bytes), Err(MessageDecodeError::Malformed));
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        for trailer in [&[0x00_u8][..], &[0xff], &[0x40], &[0xf6, 0xf6]] {
            let mut bytes = unhex(VECTOR_CBOR);
            bytes.extend_from_slice(trailer);
            assert_eq!(decode_cbor(&bytes), Err(MessageDecodeError::Malformed));
        }
    }

    #[test]
    fn an_array_of_another_length_is_rejected() {
        // Eight items: the array says eight and an eighth item follows.
        let mut eight = vector_with(|items| items.array = head(ARRAY, 8));
        eight.push(0x00);
        assert_eq!(decode_cbor(&eight), Err(MessageDecodeError::Malformed));

        // Six items: the array says six and the signature is left out.
        let six = vector_with(|items| {
            items.array = head(ARRAY, 6);
            items.signature = vec![];
        });
        assert_eq!(decode_cbor(&six), Err(MessageDecodeError::Malformed));

        // The head says eight, seven follow.
        let short = vector_with(|items| items.array = head(ARRAY, 8));
        assert_eq!(decode_cbor(&short), Err(MessageDecodeError::Malformed));

        assert_eq!(
            decode_cbor(&head(ARRAY, 0)),
            Err(MessageDecodeError::Malformed)
        );
    }

    #[test]
    fn a_fixed_size_field_of_another_size_is_rejected() {
        let cases = [
            vector_with(|items| items.topic = bytes_item(&[0; 33])),
            vector_with(|items| items.topic = bytes_item(&[0; 31])),
            vector_with(|items| items.topic = bytes_item(&[])),
            vector_with(|items| items.publisher = bytes_item(&[0; 33])),
            vector_with(|items| items.publisher = bytes_item(&[0; 31])),
            vector_with(|items| items.parent = bytes_item(&[0; 33])),
            vector_with(|items| items.parent = bytes_item(&[0; 31])),
            vector_with(|items| items.signature = bytes_item(&[0; 65])),
            vector_with(|items| items.signature = bytes_item(&[0; 63])),
        ];
        for (case, bytes) in cases.iter().enumerate() {
            assert_eq!(
                decode_cbor(bytes),
                Err(MessageDecodeError::Malformed),
                "case {case}"
            );
        }
    }

    #[test]
    fn an_item_of_another_type_is_rejected() {
        let message = vector();
        let text_item = |content: &[u8]| {
            let mut out = head(TEXT, content.len() as u64);
            out.extend_from_slice(content);
            out
        };
        let tagged = |item: &[u8]| {
            let mut out = head(TAG, 24);
            out.extend_from_slice(item);
            out
        };
        let cases = [
            // The outer item is not an array.
            bytes_item(&unhex(VECTOR_CBOR)),
            vector_with(|items| items.array = head(5, 7)),
            // A text string where a byte string is required.
            vector_with(|items| items.topic = text_item(&[b'a'; 32])),
            vector_with(|items| items.payload = text_item(&message.payload)),
            vector_with(|items| items.signature = text_item(&[b'a'; 64])),
            // A negative integer, a byte string, a float where an unsigned
            // integer is required.
            vector_with(|items| items.sequence = head(NEGATIVE, 41)),
            vector_with(|items| items.timestamp = bytes_item(&[0; 8])),
            vector_with(|items| items.sequence = vec![0xfa, 0x42, 0x28, 0x00, 0x00]),
            // A tag in front of an otherwise valid item.
            vector_with(|items| items.publisher = tagged(&items.publisher.clone())),
            vector_with(|items| items.sequence = tagged(&items.sequence.clone())),
            // An integer where a byte string is required.
            vector_with(|items| items.parent = head(UNSIGNED, 32)),
        ];
        for (case, bytes) in cases.iter().enumerate() {
            assert_eq!(
                decode_cbor(bytes),
                Err(MessageDecodeError::Malformed),
                "case {case}"
            );
        }
    }

    #[test]
    fn every_truncation_is_rejected() {
        let bytes = unhex(VECTOR_CBOR);
        for len in 0..bytes.len() {
            assert_eq!(
                decode_cbor(&bytes[..len]),
                Err(MessageDecodeError::Malformed),
                "the first {len} bytes",
            );
        }
    }

    // ---- limits ----

    fn message_with_payload_len(len: usize, integers: u64) -> DecodedMessage {
        DecodedMessage {
            sequence: integers,
            timestamp_ms: integers,
            payload: vec![0x5a; len],
            ..vector()
        }
    }

    #[test]
    fn the_largest_message_is_exactly_the_encoded_limit() {
        assert_eq!(MAX_PAYLOAD_LEN, 65_536);
        assert_eq!(MAX_ENCODED_LEN, 65_728);
        let largest = message_with_payload_len(MAX_PAYLOAD_LEN, u64::MAX);
        let bytes = encode(&largest);
        assert_eq!(bytes.len(), MAX_ENCODED_LEN);
        assert_eq!(decode_cbor(&bytes), Ok(largest));
    }

    #[test]
    fn an_oversize_payload_is_rejected() {
        // One byte over the limit, in an input still within the encoded
        // limit because its integers are short.
        let over = encode(&message_with_payload_len(MAX_PAYLOAD_LEN + 1, 0));
        assert!(over.len() <= MAX_ENCODED_LEN);
        assert_eq!(
            decode_cbor(&over),
            Err(MessageDecodeError::PayloadTooLarge {
                got: MAX_PAYLOAD_LEN + 1,
                max: MAX_PAYLOAD_LEN,
            }),
        );

        // The largest payload that fits the encoded limit of either version
        // at all: read as version 1, it is too large, not malformed.
        let widest = MAX_ENCODED_LEN_V2 - encode(&message_with_payload_len(0, 0)).len() - 4;
        let over = encode(&message_with_payload_len(widest, 0));
        assert_eq!(over.len(), MAX_ENCODED_LEN_V2);
        assert_eq!(
            decode_cbor(&over),
            Err(MessageDecodeError::PayloadTooLarge {
                got: widest,
                max: MAX_PAYLOAD_LEN,
            }),
        );
    }

    #[test]
    fn an_oversize_payload_is_reported_before_what_follows_it_is_read() {
        // The signature is missing and a stray byte stands in its place: the
        // payload length is what is reported.
        let mut items = Items::of(&message_with_payload_len(MAX_PAYLOAD_LEN + 1, 0));
        items.signature = vec![0xff];
        assert_eq!(
            decode_cbor(&items.concat()),
            Err(MessageDecodeError::PayloadTooLarge {
                got: MAX_PAYLOAD_LEN + 1,
                max: MAX_PAYLOAD_LEN,
            }),
        );
    }

    #[test]
    fn an_input_over_the_encoded_limit_is_rejected_unread() {
        // Over the limit of version 1 but within that of version 2: read,
        // and its payload is what is refused.
        let long = encode(&message_with_payload_len(MAX_PAYLOAD_LEN + 1, u64::MAX));
        assert!(long.len() > MAX_ENCODED_LEN);
        assert_eq!(
            decode_cbor(&long),
            Err(MessageDecodeError::PayloadTooLarge {
                got: MAX_PAYLOAD_LEN + 1,
                max: MAX_PAYLOAD_LEN,
            }),
        );

        // Over the limit of both: refused on its length alone, whatever it
        // holds.
        let widest = MAX_ENCODED_LEN_V2 - encode(&message_with_payload_len(0, 0)).len() - 3;
        let longer = encode(&message_with_payload_len(widest, 0));
        assert_eq!(longer.len(), MAX_ENCODED_LEN_V2 + 1);
        assert_eq!(decode_cbor(&longer), Err(MessageDecodeError::Malformed));
        for first in [0x87, 0x88] {
            let garbage = vec![first; MAX_ENCODED_LEN_V2 + 1];
            assert_eq!(decode_cbor(&garbage), Err(MessageDecodeError::Malformed));
        }
    }

    #[test]
    fn a_declared_length_beyond_the_input_allocates_nothing() {
        // A payload head that announces up to 2^64 − 1 bytes in an input of
        // a few hundred: refused for the bytes that are missing. A decoder
        // that reserved the announced length first would abort here.
        for announced in [u64::MAX, 1 << 62, 1 << 40, u64::from(u32::MAX), 70_000] {
            let bytes = vector_with(|items| items.payload = head_of_width(BYTES, announced, 8));
            assert_eq!(
                decode_cbor(&bytes),
                Err(MessageDecodeError::Malformed),
                "announced {announced}",
            );
            let bytes = vector_with(|items| items.topic = head_of_width(BYTES, announced, 8));
            assert_eq!(decode_cbor(&bytes), Err(MessageDecodeError::Malformed));
            let bytes = vector_with(|items| items.array = head_of_width(ARRAY, announced, 8));
            assert_eq!(decode_cbor(&bytes), Err(MessageDecodeError::Malformed));
        }
    }

    // ---- properties ----

    /// The signature input laid out from the table in the module
    /// documentation, field by field from the message, not through
    /// `fields()`, `preimage` or the length-prefix function. The signature
    /// is not read.
    fn reference_preimage(message: &DecodedMessage) -> Vec<u8> {
        let payload_len = u32::try_from(message.payload.len()).expect("a test payload is short");
        [
            &[0, 0, 0, 17][..],
            b"pubsub/message/v1",
            &[0, 0, 0, 32],
            &message.topic,
            &[0, 0, 0, 32],
            &message.publisher,
            &message.parent,
            &message.sequence.to_be_bytes(),
            &message.timestamp_ms.to_be_bytes(),
            &payload_len.to_be_bytes(),
            &message.payload,
        ]
        .concat()
    }

    fn reference_hash(message: &DecodedMessage) -> [u8; 32] {
        Sha256::digest(reference_preimage(message)).into()
    }

    /// Integers spread over the five CBOR head widths.
    fn any_integer() -> impl Strategy<Value = u64> {
        prop_oneof![
            0_u64..24,
            24_u64..=0xff,
            0x100_u64..=0xffff,
            0x1_0000_u64..=0xffff_ffff,
            0x1_0000_0000_u64..=u64::MAX,
        ]
    }

    /// Payloads over the head widths that stay cheap to generate (the
    /// five-byte head only occurs at the limit and has its own tests).
    fn any_payload() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..24),
            proptest::collection::vec(any::<u8>(), 24..256),
            proptest::collection::vec(any::<u8>(), 256..700),
        ]
    }

    fn any_message() -> impl Strategy<Value = DecodedMessage> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any_integer(),
            any_integer(),
            any_payload(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
        )
            .prop_map(
                |(topic, publisher, parent, sequence, timestamp_ms, payload, r, s)| {
                    let mut signature = [0; 64];
                    signature[..32].copy_from_slice(&r);
                    signature[32..].copy_from_slice(&s);
                    DecodedMessage {
                        topic,
                        scheme: SignatureScheme::Ed25519,
                        publisher,
                        parent,
                        sequence,
                        timestamp_ms,
                        payload,
                        signature: signature.to_vec(),
                    }
                },
            )
    }

    /// The encoding of `message` with the head of one item (0 the array, 1
    /// to 7 the fields in order) written with a `width`-byte argument. Wider
    /// than the shortest form, that is a well-formed encoding which is not
    /// the deterministic one; narrower, the argument is cut and the bytes
    /// say something else.
    fn with_a_head_of_width(message: &DecodedMessage, item: usize, width: usize) -> Vec<u8> {
        let string = |content: &[u8]| {
            let mut out = head_of_width(BYTES, content.len() as u64, width);
            out.extend_from_slice(content);
            out
        };
        let mut items = Items::of(message);
        match item {
            0 => items.array = head_of_width(ARRAY, 7, width),
            1 => items.topic = string(&message.topic),
            2 => items.publisher = string(&message.publisher),
            3 => items.parent = string(&message.parent),
            4 => items.sequence = head_of_width(UNSIGNED, message.sequence, width),
            5 => items.timestamp = head_of_width(UNSIGNED, message.timestamp_ms, width),
            6 => items.payload = string(&message.payload),
            _ => items.signature = string(&message.signature),
        }
        items.concat()
    }

    /// Bytes as a peer might send them, weighted towards inputs that get
    /// past the decoder's first checks. Bytes drawn uniformly are refused at
    /// the array head 255 times in 256, so four of the five kinds start
    /// from something the decoder reads further into.
    fn any_untrusted_bytes() -> impl Strategy<Value = Vec<u8>> {
        let noise = || proptest::collection::vec(any::<u8>(), 0..400);
        let overwrites = proptest::collection::vec((any::<usize>(), any::<u8>()), 1..=8);
        let tail = proptest::collection::vec(any::<u8>(), 0..80);
        let width = prop_oneof![Just(1_usize), Just(2), Just(4), Just(8)];
        prop_oneof![
            // Anything at all.
            1 => noise(),
            // The array head of a message, then anything.
            1 => noise().prop_map(|mut bytes| {
                bytes.insert(0, 0x87);
                bytes
            }),
            // A valid encoding with up to eight bytes overwritten: every
            // item is reached, with a wrong head, length or content
            // somewhere.
            3 => (any_message(), overwrites).prop_map(|(message, overwrites)| {
                let mut bytes = encode(&message);
                for (at, value) in overwrites {
                    let at = at % bytes.len();
                    bytes[at] = value;
                }
                bytes
            }),
            // A valid encoding cut anywhere and continued with anything.
            3 => (any_message(), any::<usize>(), tail).prop_map(|(message, keep, tail)| {
                let mut bytes = encode(&message);
                bytes.truncate(keep % (bytes.len() + 1));
                bytes.extend_from_slice(&tail);
                bytes
            }),
            // A valid encoding with one head in another width: read to the
            // end, and refused only by the comparison with its own encoding.
            2 => (any_message(), 0_usize..8, width)
                .prop_map(|(message, item, width)| with_a_head_of_width(&message, item, width)),
        ]
    }

    /// The signed fields a single change can hit.
    #[derive(Clone, Copy, Debug)]
    enum Field {
        Topic,
        Publisher,
        Parent,
        Sequence,
        Timestamp,
        PayloadByte,
        PayloadLonger,
        PayloadShorter,
    }

    fn any_field() -> impl Strategy<Value = Field> {
        prop_oneof![
            Just(Field::Topic),
            Just(Field::Publisher),
            Just(Field::Parent),
            Just(Field::Sequence),
            Just(Field::Timestamp),
            Just(Field::PayloadByte),
            Just(Field::PayloadLonger),
            Just(Field::PayloadShorter),
        ]
    }

    /// `message` with exactly one signed field changed. `at` picks the byte
    /// and `flip`, never zero, the bits to invert in it.
    fn changed(message: &DecodedMessage, field: Field, at: usize, flip: u8) -> DecodedMessage {
        let mut other = message.clone();
        match field {
            Field::Topic => other.topic[at % 32] ^= flip,
            Field::Publisher => other.publisher[at % 32] ^= flip,
            Field::Parent => other.parent[at % 32] ^= flip,
            Field::Sequence => other.sequence ^= u64::from(flip) << (8 * (at % 8)),
            Field::Timestamp => other.timestamp_ms ^= u64::from(flip) << (8 * (at % 8)),
            Field::PayloadByte if !other.payload.is_empty() => {
                let at = at % other.payload.len();
                other.payload[at] ^= flip;
            }
            Field::PayloadShorter if !other.payload.is_empty() => {
                other.payload.pop();
            }
            Field::PayloadByte | Field::PayloadLonger | Field::PayloadShorter => {
                other.payload.push(flip);
            }
        }
        other
    }

    proptest! {
        #[test]
        fn preimage_is_145_bytes_and_the_payload(message in any_message()) {
            let bytes = preimage(&message.fields());
            prop_assert_eq!(bytes.len(), 145 + message.payload.len());
            prop_assert_eq!(&bytes[145..], &message.payload[..]);
        }

        #[test]
        fn hash_is_sha256_of_the_preimage(message in any_message()) {
            let expected: [u8; 32] = Sha256::digest(preimage(&message.fields())).into();
            prop_assert_eq!(hash(&message.fields()), expected);
        }

        #[test]
        fn changing_one_signed_field_changes_preimage_and_hash(
            message in any_message(),
            field in any_field(),
            at in any::<usize>(),
            flip in 1_u8..,
        ) {
            let other = changed(&message, field, at, flip);
            prop_assert_ne!(preimage(&message.fields()), preimage(&other.fields()));
            prop_assert_ne!(hash(&message.fields()), hash(&other.fields()));
        }

        #[test]
        fn copies_that_differ_only_in_signature_have_one_hash(
            message in any_message(),
            at in 0_usize..64,
            flip in 1_u8..,
        ) {
            // The same signed fields under two signatures, each copy read
            // back from its own bytes: the copies differ, and the hash of
            // either is the hash of what was signed.
            let mut resigned = message.clone();
            resigned.signature[at] ^= flip;
            let (first, second) = (encode(&message), encode(&resigned));
            prop_assert_ne!(&first, &second);
            let first = decode_cbor(&first).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let second = decode_cbor(&second).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_ne!(&first.signature, &second.signature);
            prop_assert_eq!(hash(&first.fields()), reference_hash(&message));
            prop_assert_eq!(hash(&second.fields()), reference_hash(&message));
        }

        #[test]
        fn cbor_round_trips(message in any_message()) {
            let bytes = encode(&message);
            prop_assert!(bytes.len() <= MAX_ENCODED_LEN);
            prop_assert_eq!(decode_cbor(&bytes), Ok(message));
        }

        #[test]
        fn cbor_is_the_reference_encoding(message in any_message()) {
            prop_assert_eq!(encode(&message), Items::of(&message).concat());
        }

        #[test]
        fn a_changed_byte_never_decodes_to_the_same_message(
            message in any_message(),
            at in any::<usize>(),
            flip in 1_u8..,
        ) {
            let original = encode(&message);
            let mut mutated = original.clone();
            let at = at % mutated.len();
            mutated[at] ^= flip;
            match decode_cbor(&mutated) {
                // Accepted: then it is another message, and its own encoding.
                Ok(decoded) => {
                    prop_assert_ne!(&decoded, &message);
                    prop_assert_eq!(encode(&decoded), mutated);
                }
                Err(error) => prop_assert!(matches!(
                    error,
                    MessageDecodeError::Malformed | MessageDecodeError::NotDeterministic
                )),
            }
        }

        #[test]
        fn a_strict_prefix_is_malformed(message in any_message(), keep in any::<usize>()) {
            let bytes = encode(&message);
            let keep = keep % bytes.len();
            prop_assert_eq!(decode_cbor(&bytes[..keep]), Err(MessageDecodeError::Malformed));
        }
    }

    proptest! {
        // Five kinds of input share this property, so it runs four times
        // the default number of cases.
        #![proptest_config(ProptestConfig::with_cases(1024))]

        #[test]
        fn arbitrary_bytes_never_panic(bytes in any_untrusted_bytes()) {
            // Whatever is accepted is the one encoding of what it decodes
            // to; everything else is an error, never a panic.
            if let Ok(decoded) = decode_cbor(&bytes) {
                prop_assert_eq!(encode(&decoded), bytes);
            }
        }
    }
}
