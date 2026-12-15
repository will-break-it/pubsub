//! Version 2 of the published message: a publisher of another signature
//! scheme than Ed25519 (Appendix F, F.3).
//!
//! Signature input, `147 + |payload|` bytes for a scheme whose public key
//! is 32 bytes long, as both schemes' are:
//!
//! | Offset | Size | Content |
//! | ---: | ---: | --- |
//! | 0 | 4 + 17 | `LP("pubsub/message/v2")` |
//! | 21 | 4 + 32 | `LP(topic)` |
//! | 57 | 2 | the scheme's identifier, `alg_id`, big-endian |
//! | 59 | 4 + 32 | `LP(publisher key)` |
//! | 95 | 32 | parent hash, 32 zero bytes for a publisher's first message |
//! | 127 | 8 | sequence, big-endian |
//! | 135 | 8 | timestamp in milliseconds, big-endian |
//! | 143 | 4 + n | `LP(payload)` |
//!
//! The message hash is the SHA-256 of these bytes, as in version 1. The
//! scheme is in the signed bytes, so a signature made under one scheme is
//! not a signature of the same message under another.
//!
//! CBOR form, deterministic: an array of eight items (`88`): topic, `alg_id`
//! as an unsigned integer, publisher key, parent hash, sequence, timestamp,
//! payload, and the signature as a byte string of exactly the scheme's
//! length. Ed25519 has no version 2: a version 2 message that states it is
//! malformed, so every message has exactly one valid encoding.

use std::convert::Infallible;

use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use super::lp::lp_into;
use super::message::{
    fixed_bytes, malformed, DecodedMessage, MessageDecodeError, MessageFields, MAX_PAYLOAD_LEN,
};
use super::tags;
use crate::crypto::scheme::SignatureScheme;

/// The length of a CBOR head for `value`, in its shortest form.
const fn head_len(value: usize) -> usize {
    match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The CBOR bytes around the payload of a version 2 message under `scheme`
/// at their widest: the array head, the topic, the identifier, the key,
/// the parent, two nine-byte integers, the five-byte head of a
/// maximum-length payload and the signature.
const fn overhead(scheme: SignatureScheme) -> usize {
    1 + 34
        + head_len(scheme.alg_id() as usize)
        + head_len(scheme.public_key_len())
        + scheme.public_key_len()
        + 34
        + 9
        + 9
        + 5
        + head_len(scheme.signature_len())
        + scheme.signature_len()
}

/// The bytes the encoding of a message under `scheme` takes beyond the
/// version 1 encoding of the same fields: none for Ed25519; for a
/// version 2 scheme, the identifier and what its signature is longer than
/// an Ed25519 one, heads included. A scheme's keys are 32 bytes, as the
/// decoder requires.
#[must_use]
pub const fn len_beyond_v1(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ed25519 => 0,
        SignatureScheme::SlhDsaSha2_128s => {
            head_len(scheme.alg_id() as usize)
                + head_len(scheme.signature_len())
                + scheme.signature_len()
                - (2 + 64)
        }
    }
}

/// The longest CBOR encoding of a version 2 message whose payload is within
/// [`MAX_PAYLOAD_LEN`]: that of SLH-DSA-SHA2-128s, the one scheme with a
/// version 2, 73,522 bytes.
pub const MAX_ENCODED_LEN: usize = MAX_PAYLOAD_LEN + overhead(SignatureScheme::SlhDsaSha2_128s);

/// The length of the signature input without the payload bytes, for a
/// scheme whose public key is 32 bytes long.
const PREIMAGE_FIXED_LEN: usize = 147;

/// The bytes a version 2 publisher of `scheme` signs and recipients verify.
#[must_use]
pub fn preimage(fields: &MessageFields<'_>, scheme: SignatureScheme) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREIMAGE_FIXED_LEN.saturating_add(fields.payload.len()));
    lp_into(&mut out, tags::MESSAGE_V2);
    lp_into(&mut out, fields.topic);
    out.extend_from_slice(&scheme.alg_id().to_be_bytes());
    lp_into(&mut out, fields.publisher);
    out.extend_from_slice(fields.parent);
    out.extend_from_slice(&fields.sequence.to_be_bytes());
    out.extend_from_slice(&fields.timestamp_ms.to_be_bytes());
    lp_into(&mut out, fields.payload);
    out
}

/// The message hash of a version 2 message: SHA-256 of [`preimage`].
#[must_use]
pub fn hash(fields: &MessageFields<'_>, scheme: SignatureScheme) -> [u8; 32] {
    Sha256::digest(preimage(fields, scheme)).into()
}

/// The deterministic CBOR encoding of a version 2 message. The signature is
/// written as it is, whatever its length, and so is a `scheme` that has no
/// version 2: [`decode_cbor`](super::message::decode_cbor) refuses both.
#[must_use]
pub fn encode_cbor(
    fields: &MessageFields<'_>,
    scheme: SignatureScheme,
    signature: &[u8],
) -> Vec<u8> {
    let capacity = overhead(scheme).saturating_add(fields.payload.len());
    let mut encoder = Encoder::new(Vec::with_capacity(capacity));
    write_items(&mut encoder, fields, scheme, signature).expect("writing into a Vec does not fail");
    encoder.into_writer()
}

fn write_items(
    encoder: &mut Encoder<Vec<u8>>,
    fields: &MessageFields<'_>,
    scheme: SignatureScheme,
    signature: &[u8],
) -> Result<(), minicbor::encode::Error<Infallible>> {
    encoder
        .array(8)?
        .bytes(fields.topic)?
        .u16(scheme.alg_id())?
        .bytes(fields.publisher)?
        .bytes(fields.parent)?
        .u64(fields.sequence)?
        .u64(fields.timestamp_ms)?
        .bytes(fields.payload)?
        .bytes(signature)?;
    Ok(())
}

/// Decodes a version 2 message, strictly; [`decode_cbor`](super::message::decode_cbor)
/// sends here an input that begins with an array of eight items, in a head
/// of any width.
///
/// In order: an input longer than [`MAX_ENCODED_LEN`] is malformed; the
/// outer item must be a definite-length array of eight; the topic a byte
/// string of 32 bytes; the identifier an unsigned integer that names a
/// scheme the node knows and that is not Ed25519; the key a byte string of
/// the scheme's key length, the parent of 32 bytes; sequence and timestamp
/// unsigned integers; the payload a definite-length byte string within
/// [`MAX_PAYLOAD_LEN`], else
/// [`PayloadTooLarge`](MessageDecodeError::PayloadTooLarge); the signature a
/// byte string of exactly the scheme's signature length; nothing may follow;
/// and encoding the result again must give the input, else
/// [`NotDeterministic`](MessageDecodeError::NotDeterministic).
///
/// An identifier the node does not know is malformed: without its scheme the
/// node knows neither the key's length nor the signature's, and cannot
/// verify the message or forward it as anything it has checked.
pub(super) fn decode(bytes: &[u8]) -> Result<DecodedMessage, MessageDecodeError> {
    if bytes.len() > MAX_ENCODED_LEN {
        return Err(MessageDecodeError::Malformed);
    }
    let mut decoder = Decoder::new(bytes);
    if decoder.array().map_err(malformed)? != Some(8) {
        return Err(MessageDecodeError::Malformed);
    }
    let topic = fixed_bytes::<32>(&mut decoder)?;
    let scheme = SignatureScheme::from_alg_id(decoder.u64().map_err(malformed)?)
        .filter(|scheme| *scheme != SignatureScheme::Ed25519)
        .ok_or(MessageDecodeError::Malformed)?;
    // Both schemes have 32-byte keys; a scheme with keys of another length
    // needs `MessageFields` to hold them.
    debug_assert_eq!(scheme.public_key_len(), 32);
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
    let signature = decoder.bytes().map_err(malformed)?;
    if signature.len() != scheme.signature_len() || decoder.position() != bytes.len() {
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
    if encode_cbor(&fields, scheme, signature) != bytes {
        return Err(MessageDecodeError::NotDeterministic);
    }
    Ok(DecodedMessage::owned(&fields, scheme, signature))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{hash, preimage, MAX_ENCODED_LEN};
    use crate::cip::message::{
        decode_cbor, DecodedMessage, MessageDecodeError, MAX_ENCODED_LEN as MAX_ENCODED_LEN_V1,
        MAX_PAYLOAD_LEN,
    };
    use crate::crypto::scheme::SignatureScheme;

    const SLH: SignatureScheme = SignatureScheme::SlhDsaSha2_128s;

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test hex is valid")
    }

    // ---- the version 2 vector, written out byte by byte ----

    const TOPIC: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const KEY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const PARENT: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

    /// A filler signature of the scheme's length: not a signature of
    /// anything, which the codec does not look at.
    fn filler_signature() -> Vec<u8> {
        (0..7_856_u32).map(|i| (i % 251) as u8).collect()
    }

    fn vector() -> DecodedMessage {
        DecodedMessage {
            topic: unhex(TOPIC).try_into().expect("32 bytes"),
            scheme: SLH,
            publisher: unhex(KEY).try_into().expect("32 bytes"),
            parent: unhex(PARENT).try_into().expect("32 bytes"),
            sequence: 42,
            timestamp_ms: 1_700_000_000_123,
            payload: b"hello".to_vec(),
            signature: filler_signature(),
        }
    }

    /// The signature input, line by line as the table of the module gives
    /// it.
    fn vector_preimage() -> Vec<u8> {
        [
            // LP("pubsub/message/v2")
            "00000011",
            "7075627375622f6d6573736167652f7632",
            // LP(topic)
            "00000020",
            TOPIC,
            // alg_id 4, big-endian
            "0004",
            // LP(publisher key)
            "00000020",
            KEY,
            // parent
            PARENT,
            // sequence 42
            "000000000000002a",
            // timestamp 1,700,000,000,123
            "0000018bcfe5687b",
            // LP("hello")
            "00000005",
            "68656c6c6f",
        ]
        .into_iter()
        .flat_map(unhex)
        .collect()
    }

    /// The CBOR form, item by item.
    fn vector_cbor() -> Vec<u8> {
        let items = [
            // array(8)
            "88".to_owned(),
            format!("5820{TOPIC}"),
            // alg_id 4
            "04".to_owned(),
            format!("5820{KEY}"),
            format!("5820{PARENT}"),
            // 42 and 1,700,000,000,123
            "182a".to_owned(),
            "1b0000018bcfe5687b".to_owned(),
            // bytes(5) "hello"
            "4568656c6c6f".to_owned(),
            // bytes(7856)
            "591eb0".to_owned(),
        ];
        let mut bytes: Vec<u8> = items.iter().flat_map(|item| unhex(item)).collect();
        bytes.extend(filler_signature());
        bytes
    }

    #[test]
    fn the_signature_input_is_the_table_of_appendix_f() {
        let message = vector();
        let bytes = preimage(&message.fields(), SLH);
        assert_eq!(bytes, vector_preimage());
        assert_eq!(bytes.len(), 147 + 5);
        // The identifier sits between the topic and the key.
        assert_eq!(bytes[57..59], [0x00, 0x04]);
        assert_eq!(message.preimage(), bytes);
    }

    #[test]
    fn the_message_hash_is_sha_256_of_the_signature_input() {
        let expected = unhex("db0e04f74728c0385bead7e773704883cb27a6a65a9297c6386a5d6e45a145b1");
        let digest: [u8; 32] = Sha256::digest(vector_preimage()).into();
        assert_eq!(digest.to_vec(), expected);
        assert_eq!(hash(&vector().fields(), SLH).to_vec(), expected);
        assert_eq!(vector().hash().to_vec(), expected);
    }

    #[test]
    fn the_cbor_form_is_an_array_of_eight_and_reads_back() {
        let bytes = vector_cbor();
        assert_eq!(bytes.len(), 7_980);
        assert_eq!(vector().encode(), bytes);
        assert_eq!(decode_cbor(&bytes), Ok(vector()));
    }

    // The same fields under version 1: other bytes and another hash, so
    // that a signature under one version is no signature under the other.
    #[test]
    fn the_scheme_is_signed_and_version_1_is_unchanged() {
        let mut v1 = vector();
        v1.scheme = SignatureScheme::Ed25519;
        v1.signature = vec![0; 64];
        assert_eq!(v1.preimage().len(), 145 + 5);
        assert_eq!(
            v1.hash().to_vec(),
            unhex("4f2a4f658e6a08030a0cdaa5232e581d7948383257c7ab049e4e6932ac35906c")
        );
        assert_ne!(v1.hash(), vector().hash());
        assert_eq!(v1.encode()[0], 0x87);
        assert_eq!(decode_cbor(&v1.encode()), Ok(v1));
    }

    #[test]
    fn the_longest_version_2_message_is_exactly_the_limit() {
        assert_eq!(MAX_ENCODED_LEN, 73_522);
        assert_eq!(MAX_ENCODED_LEN - MAX_ENCODED_LEN_V1, 7_856 - 64 + 1 + 1);
        let longest = DecodedMessage {
            sequence: u64::MAX,
            timestamp_ms: u64::MAX,
            payload: vec![0x5a; MAX_PAYLOAD_LEN],
            ..vector()
        };
        let bytes = longest.encode();
        assert_eq!(bytes.len(), MAX_ENCODED_LEN);
        assert_eq!(decode_cbor(&bytes), Ok(longest));
    }

    // ---- what the decoder refuses ----

    /// The vector's items with one replaced, and the signature at its end.
    fn with(replace: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
        let mut items: Vec<Vec<u8>> = vec![
            vec![0x88],
            unhex(&format!("5820{TOPIC}")),
            vec![0x04],
            unhex(&format!("5820{KEY}")),
            unhex(&format!("5820{PARENT}")),
            unhex("182a"),
            unhex("1b0000018bcfe5687b"),
            unhex("4568656c6c6f"),
            [unhex("591eb0"), filler_signature()].concat(),
        ];
        replace(&mut items);
        items.concat()
    }

    fn signature_item(len: usize) -> Vec<u8> {
        let mut item = vec![0x59];
        item.extend_from_slice(&u16::try_from(len).expect("fits").to_be_bytes());
        item.extend(std::iter::repeat_n(0x33, len));
        item
    }

    #[test]
    fn the_items_as_written_are_the_vector() {
        assert_eq!(with(|_| {}), vector_cbor());
    }

    // A version 2 message may not state Ed25519: it would be a second
    // encoding of a version 1 message.
    #[test]
    fn a_version_2_message_that_states_ed25519_is_malformed() {
        for signature in [64, 7_856] {
            let bytes = with(|items| {
                items[2] = vec![0x00];
                items[8] = signature_item(signature);
            });
            assert_eq!(decode_cbor(&bytes), Err(MessageDecodeError::Malformed));
        }
    }

    #[test]
    fn an_identifier_the_node_does_not_know_is_malformed() {
        for id in ["01", "02", "03", "05", "17", "1818", "19ffff", "1a00010004"] {
            let bytes = with(|items| items[2] = unhex(id));
            assert_eq!(
                decode_cbor(&bytes),
                Err(MessageDecodeError::Malformed),
                "{id}"
            );
        }
        // Not an unsigned integer at all.
        for item in ["20", "4104", "f6"] {
            let bytes = with(|items| items[2] = unhex(item));
            assert_eq!(
                decode_cbor(&bytes),
                Err(MessageDecodeError::Malformed),
                "{item}"
            );
        }
    }

    #[test]
    fn a_signature_not_of_the_schemes_length_is_malformed() {
        for len in [0, 64, 7_855, 7_857, 8_000] {
            let bytes = with(|items| items[8] = signature_item(len));
            assert_eq!(
                decode_cbor(&bytes),
                Err(MessageDecodeError::Malformed),
                "{len}"
            );
        }
    }

    // The layout of version 1 with a signature of SLH-DSA's length: seven
    // items, so version 1, whose signature is 64 bytes.
    #[test]
    fn seven_items_with_a_long_signature_are_malformed() {
        let bytes = with(|items| {
            items[0] = vec![0x87];
            items.remove(2);
        });
        assert_eq!(decode_cbor(&bytes), Err(MessageDecodeError::Malformed));
    }

    #[test]
    fn a_wider_head_or_identifier_is_not_deterministic() {
        for (at, item) in [(0, "9808"), (0, "990008"), (2, "1804"), (2, "190004")] {
            let bytes = with(|items| items[at] = unhex(item));
            assert_eq!(
                decode_cbor(&bytes),
                Err(MessageDecodeError::NotDeterministic),
                "{item}"
            );
        }
        let bytes = with(|items| {
            items[8] = [unhex("5a00001eb0"), filler_signature()].concat();
        });
        assert_eq!(
            decode_cbor(&bytes),
            Err(MessageDecodeError::NotDeterministic)
        );
    }

    #[test]
    fn anything_after_the_signature_or_a_missing_item_is_malformed() {
        let mut trailing = vector_cbor();
        trailing.push(0x00);
        assert_eq!(decode_cbor(&trailing), Err(MessageDecodeError::Malformed));
        let short = with(|items| {
            items.pop();
        });
        assert_eq!(decode_cbor(&short), Err(MessageDecodeError::Malformed));
        let cut = &vector_cbor()[..7_979];
        assert_eq!(decode_cbor(cut), Err(MessageDecodeError::Malformed));
    }

    #[test]
    fn an_oversize_payload_is_too_large() {
        let over = DecodedMessage {
            payload: vec![0; MAX_PAYLOAD_LEN + 1],
            ..vector()
        };
        assert_eq!(
            decode_cbor(&over.encode()),
            Err(MessageDecodeError::PayloadTooLarge {
                got: MAX_PAYLOAD_LEN + 1,
                max: MAX_PAYLOAD_LEN,
            })
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        // Every version 2 message reads back as itself, and its hash is
        // that of its own signature input.
        #[test]
        fn every_version_2_message_reads_back(
            topic in any::<[u8; 32]>(),
            publisher in any::<[u8; 32]>(),
            parent in any::<[u8; 32]>(),
            sequence in any::<u64>(),
            timestamp_ms in any::<u64>(),
            payload in prop_oneof![
                3 => proptest::collection::vec(any::<u8>(), 0..300),
                1 => (MAX_PAYLOAD_LEN - 300..=MAX_PAYLOAD_LEN, any::<u8>())
                    .prop_map(|(len, fill)| vec![fill; len]),
            ],
            fill in any::<u8>(),
        ) {
            let message = DecodedMessage {
                topic,
                scheme: SLH,
                publisher,
                parent,
                sequence,
                timestamp_ms,
                payload,
                signature: vec![fill; 7_856],
            };
            let bytes = message.encode();
            prop_assert_eq!(decode_cbor(&bytes), Ok(message.clone()));
            let digest: [u8; 32] = Sha256::digest(message.preimage()).into();
            prop_assert_eq!(message.hash(), digest);
            prop_assert_eq!(message.preimage().len(), 147 + message.payload.len());
        }
    }
}
