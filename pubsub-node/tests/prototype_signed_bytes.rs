//! The prototype profile's signed bytes, as literal vectors.
//!
//! The experiments pin cannot see how a message or a handshake is laid out
//! for signing: a mock signature only ever meets its own verifier, so a
//! layout changed on both sides moves no count in any output file. These
//! vectors are the guard for those bytes.
//!
//! They were taken from the code as it stood while a topic was a bare string
//! and `Ping` was the only payload, and were computed a second time outside
//! the crate (the layouts written out by hand, SHA-256 from another
//! implementation); the two agreed. They are a record of the prototype's
//! bytes and are never edited to follow the code: a change that moves one of
//! them has changed what a prototype node signs, and is itself the defect.
//!
//! One vector is of a later date. The opaque payload did not exist when the
//! others were taken; its vector fixes the encoding it was given (the tag
//! byte `0x01`, then the bytes, inside the payload field) and was computed
//! outside the crate before the encoder was written. Every byte before the
//! payload field is that of the first vector.
//!
//! Covered: the signed bytes of two dissemination messages (every field
//! distinct in every byte; every field at its smallest), their message
//! hashes and mock signatures, and the signed bytes and mock signatures of a
//! handshake for each of the three handshake kinds and each of the four
//! actions. The topic of the first message and of the handshakes holds a
//! two-byte character, so the vectors also say that a topic is signed as its
//! UTF-8.

use std::str::FromStr;
use std::sync::Arc;

use pubsub_node::{
    ConnectionAction, HandshakeKind, MessageHash, MessagePayload, MockCryptoScheme, PeerId,
    PlainConnection, PlainMessage, PublisherId, Signer, Timestamp, TopicId,
};

/// A topic whose name is 14 characters and 15 bytes.
const TOPIC: &str = "weather/zürich";

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("writing to a string cannot fail");
        out
    })
}

fn topic(name: &str) -> TopicId {
    TopicId::from_str(name).expect("valid topic")
}

/// The mock signer whose private key is the alias's bytes.
fn signer(alias: &str) -> impl Signer {
    let scheme = MockCryptoScheme::with_seed([0u8; 32]);
    scheme.signer(scheme.keypair_from_alias(alias).private)
}

/// A message whose every field is distinct in every byte.
fn full_message() -> PlainMessage {
    let mut parent = [0u8; 32];
    for (byte, value) in parent.iter_mut().zip(0xa0u8..) {
        *byte = value;
    }
    PlainMessage {
        scheme: pubsub_node::SignatureScheme::Ed25519,
        topic: topic(TOPIC),
        publisher_id: PublisherId::new(signer("alice").public_key()),
        parent_hash: Some(MessageHash::new(parent)),
        sequence: 0x0102_0304_0506_0708,
        timestamp: Timestamp::from_millis(0x1112_1314_1516_1718),
        payload: MessagePayload::Ping(0x2122_2324_2526_2728),
    }
}

/// The fields of [`full_message`] around the opaque payload `00 ff 10`.
fn opaque_message() -> PlainMessage {
    PlainMessage {
        payload: MessagePayload::Opaque(Arc::from([0x00u8, 0xff, 0x10])),
        ..full_message()
    }
}

/// A message whose every field is at its smallest: no parent, zeros.
fn minimal_message() -> PlainMessage {
    PlainMessage {
        scheme: pubsub_node::SignatureScheme::Ed25519,
        topic: topic("t1"),
        publisher_id: PublisherId::new(signer("a").public_key()),
        parent_hash: None,
        sequence: 0,
        timestamp: Timestamp::from_millis(0),
        payload: MessagePayload::Ping(0),
    }
}

// LP(topic) ‖ LP(publisher key) ‖ parent hash ‖ sequence ‖ timestamp ‖
// LP(0x00 ‖ ping), 96 bytes.
#[test]
fn a_ping_message_signs_the_recorded_bytes() {
    let plain = full_message();
    assert_eq!(
        hex(&plain.signed_bytes()),
        concat!(
            "0000000f",
            "776561746865722f7ac3bc72696368",
            "0000000c",
            "616c6963655f7075626c6963",
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            "0102030405060708",
            "1112131415161718",
            "00000009",
            "00",
            "2122232425262728",
        ),
    );
    assert_eq!(
        hex(MessageHash::of(&plain).as_bytes()),
        "d3acdee8332c555da98187887d6f93dcb3d7a6e54e599c786266d3f03e9982c8",
    );
    assert_eq!(
        hex(signer("alice").sign(&plain.signed_bytes()).as_bytes()),
        "cca842beda854c5282ca6cff2f62a63ccb74c9a7a2bc0b3e969d83bd7a72828b",
    );
}

// An absent parent is signed as 32 zero bytes; 79 bytes in all.
#[test]
fn a_first_ping_message_signs_the_recorded_bytes() {
    let plain = minimal_message();
    assert_eq!(
        hex(&plain.signed_bytes()),
        concat!(
            "00000002",
            "7431",
            "00000008",
            "615f7075626c6963",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000",
            "0000000000000000",
            "00000009",
            "00",
            "0000000000000000",
        ),
    );
    assert_eq!(
        hex(MessageHash::of(&plain).as_bytes()),
        "8d26699a2db4ba8d94affb9c1ef9ab245b4636b4badb207feaab8bcbbf43bc49",
    );
    assert_eq!(
        hex(signer("a").sign(&plain.signed_bytes()).as_bytes()),
        "c9f8ac3457b70fef94858e39e1d799fa2967b587700cf6f7175b48758278ac18",
    );
}

// LP(topic) ‖ LP(publisher key) ‖ parent hash ‖ sequence ‖ timestamp ‖
// LP(0x01 ‖ bytes), 91 bytes.
#[test]
fn an_opaque_message_signs_the_recorded_bytes() {
    let plain = opaque_message();
    assert_eq!(
        hex(&plain.signed_bytes()),
        concat!(
            "0000000f",
            "776561746865722f7ac3bc72696368",
            "0000000c",
            "616c6963655f7075626c6963",
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            "0102030405060708",
            "1112131415161718",
            "00000004",
            "01",
            "00ff10",
        ),
    );
    assert_eq!(
        hex(MessageHash::of(&plain).as_bytes()),
        "8ab5f84607e4deee69d6acc2eb6b4dba5da7bc84feba2b772f2881e84126d8cd",
    );
}

/// Signed bytes and mock signature of the handshake `kind` for each action,
/// in the order Request, Accepted, Terminated, Rejected. The emitter is the
/// alias `a`, the topic is [`TOPIC`].
fn handshake_vectors(kind: HandshakeKind) -> Vec<(String, String)> {
    let actions = [
        ConnectionAction::Request {
            topic: topic(TOPIC),
        },
        ConnectionAction::Accepted {
            topic: topic(TOPIC),
        },
        ConnectionAction::Terminated {
            topic: topic(TOPIC),
        },
        ConnectionAction::Rejected {
            topic: topic(TOPIC),
        },
    ];
    actions
        .into_iter()
        .map(|action| {
            let plain = PlainConnection {
                emitter: PeerId::from_str("a").expect("valid peer"),
                action,
            };
            let bytes = plain.signed_bytes(kind);
            (hex(&bytes), hex(signer("a").sign(&bytes).as_bytes()))
        })
        .collect()
}

fn owned(vectors: &[(&str, &str)]) -> Vec<(String, String)> {
    vectors
        .iter()
        .map(|(bytes, signature)| ((*bytes).to_owned(), (*signature).to_owned()))
        .collect()
}

// LP(emitter key) ‖ action ‖ LP(topic) ‖ kind, 33 bytes; the kind byte of
// the relay handshake is 0x00.
#[test]
fn a_relay_handshake_signs_the_recorded_bytes() {
    assert_eq!(
        handshake_vectors(HandshakeKind::Relay),
        owned(&[
            (
                "00000008615f7075626c6963000000000f776561746865722f7ac3bc7269636800",
                "867803de18baf73e5ed912e105a0baba1ef8a9e65fea155d49260902e66fd8f1",
            ),
            (
                "00000008615f7075626c6963010000000f776561746865722f7ac3bc7269636800",
                "aac6c939391b9b49c4fbae2c36d20fc0c4b55a2dda4f319a7def1e5b195990d3",
            ),
            (
                "00000008615f7075626c6963020000000f776561746865722f7ac3bc7269636800",
                "edc325bace8747a11b9d1ffec78c2caba2c26d00eae1fcdb6feea392dbe4e48c",
            ),
            (
                "00000008615f7075626c6963030000000f776561746865722f7ac3bc7269636800",
                "a68645a5d8c7a60577966778740f7c7a3bd9afc1fd8fd180ea76777ad4448a51",
            ),
        ]),
    );
}

// The kind byte of the publisher handshake is 0x01.
#[test]
fn a_publisher_handshake_signs_the_recorded_bytes() {
    assert_eq!(
        handshake_vectors(HandshakeKind::Publisher),
        owned(&[
            (
                "00000008615f7075626c6963000000000f776561746865722f7ac3bc7269636801",
                "0272d04252021e42889b79cb46eeb375dbb14210218ca77b506fde5fe0c6cc56",
            ),
            (
                "00000008615f7075626c6963010000000f776561746865722f7ac3bc7269636801",
                "09851592b41b28b6e378a7c51591520d0f7d060337e65d92809807735cfc4e71",
            ),
            (
                "00000008615f7075626c6963020000000f776561746865722f7ac3bc7269636801",
                "83c183dec901266e6f4f291917f6c1dcf56e9065186b824360b66dc7858ae2b0",
            ),
            (
                "00000008615f7075626c6963030000000f776561746865722f7ac3bc7269636801",
                "336700f2683b2e22bda24dfcd8ff973759267a35a445fb59e7a42b61cc9e49d4",
            ),
        ]),
    );
}

// The kind byte of the symmetric handshake is 0x02.
#[test]
fn a_symmetric_handshake_signs_the_recorded_bytes() {
    assert_eq!(
        handshake_vectors(HandshakeKind::Symmetric),
        owned(&[
            (
                "00000008615f7075626c6963000000000f776561746865722f7ac3bc7269636802",
                "84a33c58dc0a98e5f053a9ba443530e093d73430a050c5f378d4cb489a835bc1",
            ),
            (
                "00000008615f7075626c6963010000000f776561746865722f7ac3bc7269636802",
                "624eb66a9af391732be885e57fee00a66a7f516e6586871ffbaa1c7ab660e10c",
            ),
            (
                "00000008615f7075626c6963020000000f776561746865722f7ac3bc7269636802",
                "7bb2624d176b7ca644611b28f35bb83a785af46bcedfcd5149a093e83cc166f4",
            ),
            (
                "00000008615f7075626c6963030000000f776561746865722f7ac3bc7269636802",
                "b5b95c1b04f8506441dffc8bcadd826cb647474951e1975f0da015775bdc8c18",
            ),
        ]),
    );
}
