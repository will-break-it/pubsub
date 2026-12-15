use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use crate::cip;
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp};
use crate::epoch::EpochIndex;
use crate::peer::PeerId;
use crate::profile::DeploymentId;
use crate::recovery::RecoveryMessage;
use crate::topic::TopicId;

/// Append `bytes` to `out` as a `u32` big-endian length prefix followed by the
/// bytes themselves — the one length-prefix primitive shared by every
/// `signed_bytes()` encoder (`PlainMessage`, `PlainConnection`) and by the
/// verifiable edge predicate (`strategies::edge`).
///
/// Keeping the canonical byte encoding in a single primitive is what lets a
/// future change touch one place: in particular, **signature domain separation**
/// (a per-message-kind tag so the signature commits to "this is a dissemination
/// message" vs "this is a control message") is deferred to the real-serialization
/// milestone — see `IMPLEMENTATION_NOTES.md` N-016 — and would be introduced here
/// / at each encoder's first write.
pub(crate) fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("field length fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Identifies the entity whose private key signed a message.
///
/// A thin newtype over [`PublicKey`], distinct at the type level from
/// [`PeerId`](crate::PeerId): a `PublisherId` names the originator of a
/// message, whereas a `PeerId` names the network neighbour that forwarded it.
/// The compiler keeps the two roles from being used interchangeably even when
/// they wrap the same bytes.
///
/// `Ord`/`PartialOrd` are those of the key: its raw bytes, lexicographically.
/// The order holds publishers in ordered collections and carries no
/// protocol meaning.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublisherId(PublicKey);

impl PublisherId {
    /// Construct a publisher id from a public key.
    #[must_use]
    pub fn new(public: PublicKey) -> Self {
        Self(public)
    }

    /// Borrow the inner public key, e.g. to dispatch signature verification.
    #[must_use]
    pub fn as_public_key(&self) -> &PublicKey {
        &self.0
    }
}

impl From<PublicKey> for PublisherId {
    fn from(public: PublicKey) -> Self {
        Self(public)
    }
}

impl fmt::Display for PublisherId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The body of a [`Message`].
///
/// The enum is marked `#[non_exhaustive]` so future iterations can add
/// variants without breaking external consumers that match
/// non-exhaustively.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MessagePayload {
    /// A connectivity-probe payload carrying an opaque numeric value.
    Ping(u64),
    /// Application bytes, opaque to the protocol. Shared, because a message
    /// is cloned once per link it is forwarded on.
    Opaque(Arc<[u8]>),
}

/// The 1-byte tag that opens the `Ping` payload in the prototype encoding
/// (see [`PlainMessage::signed_bytes`]).
const PING_PAYLOAD_TAG: u8 = 0x00;

/// The 1-byte tag that opens the `Opaque` payload in the prototype encoding
/// (see [`PlainMessage::signed_bytes`]).
const OPAQUE_PAYLOAD_TAG: u8 = 0x01;

impl MessagePayload {
    /// The payload as one byte string, for an encoding in which a payload
    /// is opaque bytes and nothing else (the CIP's): the bytes of an
    /// `Opaque` payload as they are, and a `Ping(n)` as the nine bytes
    /// `0x00 ‖ n` (`n` big-endian), which is what the prototype encoding
    /// puts in its payload field for it.
    #[must_use]
    pub fn opaque_bytes(&self) -> Cow<'_, [u8]> {
        match self {
            Self::Ping(n) => {
                let mut bytes = Vec::with_capacity(1 + n.to_be_bytes().len());
                bytes.push(PING_PAYLOAD_TAG);
                bytes.extend_from_slice(&n.to_be_bytes());
                Cow::Owned(bytes)
            }
            Self::Opaque(bytes) => Cow::Borrowed(bytes),
        }
    }
}

/// A protocol message exchanged between nodes.
///
/// One dissemination variant plus one connection-control variant **per
/// handshake kind** — the vocabulary names the establishment protocol, so the
/// receive path routes each control message to its handshake's handler
/// without interrogating a kind field (ADR 0034). All variants but
/// [`Recovery`](Self::Recovery) are signed;
/// the handshake kind is bound into the control preimage (see
/// [`PlainConnection::signed_bytes`]), so a message cannot be replayed across
/// vocabularies. The three connection variants are the prototype profile's
/// vocabulary; the CIP profile's link handshake is the one variant
/// [`Link`](Self::Link) and its recovery exchange the one variant
/// [`Recovery`](Self::Recovery), and a node drops the vocabulary of the
/// profile it is not in. The enum is `#[non_exhaustive]` so future protocol-message
/// kinds (peer sampling, registry lookups, …) can be added as sibling
/// variants without breaking external consumers — pattern-matches outside
/// this crate must include a catch-all arm.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Message {
    /// A signed dissemination message: signed-over content plus a signature.
    Dissemination(SignedMessage),
    /// A signed **relay**-handshake control message: the dialer asks to
    /// receive the acceptor's relayed traffic.
    RelayConnection(ConnectionMessage),
    /// A signed **publisher**-handshake control message: the dialer asks to
    /// push its own publications to the acceptor.
    PublisherConnection(ConnectionMessage),
    /// A signed **symmetric**-handshake control message: the dialer asks for
    /// a bidirectional relay-class link — one handshake establishes the link
    /// in both directions on both ends (M4).
    SymmetricConnection(ConnectionMessage),
    /// A signed link-handshake message of the **CIP profile**: the one
    /// handshake that profile has, for its one link role. Its signature
    /// binds the deployment, the emitter, the recipient, the action, the
    /// topic and the epoch (see [`PlainLink::signed_bytes`]).
    Link(LinkMessage),
    /// A message of the recovery exchange of the **CIP profile**: a request
    /// for messages the sender missed, or the answer to one. It carries no
    /// signature of its own: a request is attributed to the peer that
    /// delivered it, and an answer is authenticated by the publishers'
    /// signatures on the messages inside it. A node of the prototype
    /// profile drops it.
    Recovery(RecoveryMessage),
}

impl Message {
    /// Wrap a connection-control message in the variant for its handshake
    /// kind — the single kind→variant mapping.
    #[must_use]
    pub fn connection(kind: HandshakeKind, message: ConnectionMessage) -> Self {
        match kind {
            HandshakeKind::Relay => Self::RelayConnection(message),
            HandshakeKind::Publisher => Self::PublisherConnection(message),
            HandshakeKind::Symmetric => Self::SymmetricConnection(message),
        }
    }

    /// The handshake kind and control content of a connection variant, or
    /// `None` for a dissemination message and for the CIP profile's link
    /// and recovery messages, which have no handshake kind — the variant→kind inverse, used
    /// by tests that assert on emitted control effects and by the
    /// experiments driver's kind-agnostic message routing.
    #[cfg(any(test, feature = "experiments"))]
    pub(crate) fn connection_parts(&self) -> Option<(HandshakeKind, &ConnectionMessage)> {
        match self {
            Self::Dissemination(_) | Self::Link(_) | Self::Recovery(_) => None,
            Self::RelayConnection(m) => Some((HandshakeKind::Relay, m)),
            Self::PublisherConnection(m) => Some((HandshakeKind::Publisher, m)),
            Self::SymmetricConnection(m) => Some((HandshakeKind::Symmetric, m)),
        }
    }
}

/// Which establishment protocol a connection-control message speaks — the
/// message-vocabulary axis (ADR 0034).
///
/// Deliberately distinct from [`LinkKind`](crate::connection_state::LinkKind),
/// which names a **stored link's traffic class**: the two do not map 1:1 —
/// the symmetric handshake is a different establishment protocol for
/// ordinary relay-class links (its accepted links are stored as
/// `LinkKind::Relay` in both directions).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HandshakeKind {
    /// The pull-based relay handshake: the dialer will receive.
    Relay,
    /// The publisher (initiation) handshake: the dialer will send its own
    /// publications.
    Publisher,
    /// The bidirectional handshake (M4): one accept decision establishes the
    /// relay-class link in both directions on both ends.
    Symmetric,
}

impl HandshakeKind {
    /// The 1-byte preimage tag (see [`PlainConnection::signed_bytes`]).
    const fn tag(self) -> u8 {
        match self {
            Self::Relay => 0x00,
            Self::Publisher => 0x01,
            Self::Symmetric => 0x02,
        }
    }
}

/// A complete signed dissemination message: the signed-over [`PlainMessage`]
/// content together with the [`Signature`] over its canonical bytes.
///
/// This is the "envelope" of the staged design — the whole signed message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedMessage {
    /// The signed-over content.
    pub plain: PlainMessage,
    /// The signature over `plain.signed_bytes()`.
    pub signature: Signature,
}

/// The signed-over content of a dissemination message: every envelope field
/// except the signature.
///
/// The canonical signing-byte encoding lives on this type
/// ([`PlainMessage::signed_bytes`]); the signature is produced over those
/// bytes and held alongside in a [`SignedMessage`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlainMessage {
    /// The topic this message is tagged with.
    pub topic: TopicId,
    /// The originator of the message (whose key signs it).
    pub publisher_id: PublisherId,
    /// The publisher's signature scheme. Every message of the prototype
    /// profile, and every message of an Ed25519 publisher, is Ed25519; the
    /// CIP profile writes a message of another scheme as version 2. Not in
    /// the prototype's signed bytes ([`PlainMessage::signed_bytes`]).
    pub scheme: SignatureScheme,
    /// Hash of this publisher's previous message on this topic, if any.
    pub parent_hash: Option<MessageHash>,
    /// Per-publisher monotonic sequence number.
    pub sequence: u64,
    /// Advisory publication timestamp (Unix-epoch milliseconds).
    pub timestamp: Timestamp,
    /// The application payload.
    pub payload: MessagePayload,
}

impl PlainMessage {
    /// Encode the canonical signing bytes for this message.
    ///
    /// This is the single seam over which signatures are produced and verified,
    /// and the input to [`MessageHash::of`]. Any change to the layout is a
    /// protocol change and must update this documentation in the same commit.
    ///
    /// The layout is a hand-rolled, length-prefixed concatenation. There is no
    /// leading version tag. Multi-byte integers are big-endian. Fields, in
    /// order:
    ///
    /// 1. topic — `u32` byte length, then the topic's bytes
    ///    ([`TopicId::as_bytes`]: the UTF-8 of a name, the 32 bytes of an
    ///    identifier).
    /// 2. publisher key — `u32` byte length, then the public-key bytes.
    /// 3. parent hash — exactly 32 bytes; the all-zero [`MessageHash::ZERO`]
    ///    sentinel encodes an absent parent.
    /// 4. sequence — 8 bytes (`u64`).
    /// 5. timestamp — 8 bytes (`u64` milliseconds).
    /// 6. payload — `u32` byte length, then the payload encoding.
    ///
    /// The payload encoding is a 1-byte variant tag followed by the variant's
    /// body. Tags are assigned explicitly (not by declaration order), so future
    /// [`MessagePayload`] variants append new tag values without disturbing the
    /// existing ones:
    ///
    /// - `0x00` — `Ping(n)`: the tag byte then `n` as 8 big-endian bytes.
    /// - `0x01` — `Opaque(bytes)`: the tag byte then the bytes as they are.
    ///
    /// # Panics
    ///
    /// If a length-prefixed field is longer than `u32::MAX` bytes. An
    /// `Opaque` payload is as long as whoever built it allowed, so code that
    /// builds one from bytes it was given bounds the length first.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_len_prefixed(&mut out, self.topic.as_bytes());
        push_len_prefixed(&mut out, self.publisher_id.as_public_key().as_bytes());

        let parent = self.parent_hash.as_ref().unwrap_or(&MessageHash::ZERO);
        out.extend_from_slice(parent.as_bytes());

        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.timestamp.as_millis().to_be_bytes());

        let mut payload_encoded = Vec::new();
        match &self.payload {
            MessagePayload::Ping(n) => {
                payload_encoded.push(PING_PAYLOAD_TAG);
                payload_encoded.extend_from_slice(&n.to_be_bytes());
            }
            MessagePayload::Opaque(bytes) => {
                payload_encoded.push(OPAQUE_PAYLOAD_TAG);
                payload_encoded.extend_from_slice(bytes);
            }
        }
        push_len_prefixed(&mut out, &payload_encoded);

        out
    }
}

/// A complete signed connection-control message: the signed-over
/// [`PlainConnection`] content together with the [`Signature`] over its
/// canonical bytes.
///
/// The sibling of [`SignedMessage`] for the connection-control protocol
/// (ADR 0010 hierarchy, ADR 0017). The emitting node's signer produces the
/// signature; the receiver verifies it against the emitter's key carried
/// inside `plain` — the transport frame's sender is not consulted on this
/// path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionMessage {
    /// The signed-over content.
    pub plain: PlainConnection,
    /// The signature over `plain.signed_bytes()`.
    pub signature: Signature,
}

/// The signed-over content of a connection-control message: the emitting
/// node's identity and the handshake action.
///
/// The handshake kind is **not** a field — it lives on the enclosing
/// [`Message`] variant (the vocabulary) and is bound into the preimage at
/// signing time ([`PlainConnection::signed_bytes`] takes it as a parameter),
/// so the signature still commits emitter, action, topic, and handshake kind
/// together without the kind being representable inconsistently with the
/// variant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlainConnection {
    /// The node that emitted (and signs) this message — the control-path
    /// identity, carried inside the signed content.
    pub emitter: PeerId,
    /// The handshake action and its topic.
    pub action: ConnectionAction,
}

/// A connection-handshake action, each carrying the topic it concerns.
///
/// Marked `#[non_exhaustive]`: a `Rejected` variant arrives with the deny-path
/// package (a ROADMAP-justified forward shape), so external pattern-matches
/// must include a catch-all arm. Tag bytes for the signing encoding are
/// assigned explicitly in [`PlainConnection::signed_bytes`].
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectionAction {
    /// Dialer → acceptor: request an upstream connection on `topic`.
    Request {
        /// The topic the connection is for.
        topic: TopicId,
    },
    /// Acceptor → dialer: accept the requested connection on `topic`.
    Accepted {
        /// The topic the connection is for.
        topic: TopicId,
    },
    /// Either role → counterpart: tear down the connection on `topic`.
    Terminated {
        /// The topic the connection was for.
        topic: TopicId,
    },
    /// Acceptor → dialer: the requested connection on `topic` was refused for
    /// over-capacity (the acceptor is at its inbound bound). Distinct from
    /// `Terminated` (which tears down an *established* link) and from a
    /// misbehaviour severance — a rejection is a normal capacity outcome
    /// (feature 005, ADR 0025).
    Rejected {
        /// The topic the refused connection was for.
        topic: TopicId,
    },
}

impl PlainConnection {
    /// Encode the canonical signing bytes for this control message, for the
    /// handshake `kind` of the enclosing [`Message`] variant.
    ///
    /// Hand-rolled, length-prefixed concatenation in the
    /// [`PlainMessage::signed_bytes`] style. There is no leading version tag.
    /// Multi-byte integers are big-endian. Fields, in order:
    ///
    /// 1. emitter key — `u32` byte length, then the emitter's public-key bytes.
    /// 2. action — a 1-byte tag, then the topic as `u32` byte length + its
    ///    bytes ([`TopicId::as_bytes`]: the UTF-8 of a name, the 32 bytes of
    ///    an identifier). Tags are assigned explicitly so future variants
    ///    append new values without disturbing the existing ones: `0x00`
    ///    Request, `0x01` Accepted, `0x02` Terminated, `0x03` Rejected.
    /// 3. handshake kind — a 1-byte tag: `0x00` Relay, `0x01` Publisher,
    ///    `0x02` Symmetric. Relay and publisher preimages are byte-identical
    ///    to the pre-vocabulary-split kind-field encoding.
    ///
    /// The signature is produced over exactly these bytes, binding emitter
    /// identity, action, topic, and handshake kind together — a control
    /// message cannot be replayed under a different vocabulary. Any layout
    /// change is a protocol change and must update this documentation in the
    /// same commit.
    #[must_use]
    pub fn signed_bytes(&self, kind: HandshakeKind) -> Vec<u8> {
        let (tag, topic) = match &self.action {
            ConnectionAction::Request { topic } => (0x00u8, topic),
            ConnectionAction::Accepted { topic } => (0x01u8, topic),
            ConnectionAction::Terminated { topic } => (0x02u8, topic),
            ConnectionAction::Rejected { topic } => (0x03u8, topic),
        };

        let mut out = Vec::new();
        push_len_prefixed(&mut out, self.emitter.as_public_key().as_bytes());
        out.push(tag);
        push_len_prefixed(&mut out, topic.as_bytes());
        out.push(kind.tag());
        out
    }
}

/// A complete signed link-handshake message of the CIP profile: the
/// signed-over [`PlainLink`] content together with the emitter's
/// [`Signature`] over [`PlainLink::signed_bytes`].
///
/// The recipient and the deployment the signature binds are not carried:
/// the receiver verifies against its own identity and its own deployment, so
/// a message made for another node or another deployment does not verify.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkMessage {
    /// The signed-over content.
    pub plain: PlainLink,
    /// The emitter's signature over the content's signature input.
    pub signature: Signature,
}

/// The signed-over content of a CIP-profile link-handshake message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlainLink {
    /// The node that emitted (and signs) this message.
    pub emitter: PeerId,
    /// The handshake action and its topic.
    pub action: ConnectionAction,
    /// The dissemination epoch the emitter is in. A receiver accepts the
    /// message in that epoch only.
    pub epoch: EpochIndex,
}

impl PlainLink {
    /// The bytes the emitter signs: the link signature input of
    /// [`cip::link::preimage_v3`], for the deployment `deployment` and
    /// addressed to `recipient`.
    ///
    /// `None` when the message has no CIP form: the emitter or the recipient
    /// is not a 32-byte key, or the topic is a name and not a 32-byte
    /// identifier.
    #[must_use]
    pub fn signed_bytes(&self, deployment: &DeploymentId, recipient: &PeerId) -> Option<Vec<u8>> {
        let (action, topic) = match &self.action {
            ConnectionAction::Request { topic } => (cip::link::Action::Request, topic),
            ConnectionAction::Accepted { topic } => (cip::link::Action::Accepted, topic),
            ConnectionAction::Terminated { topic } => (cip::link::Action::Terminated, topic),
            ConnectionAction::Rejected { topic } => (cip::link::Action::Rejected, topic),
        };
        Some(cip::link::preimage_v3(
            deployment.as_bytes(),
            self.emitter.ed25519_bytes()?,
            recipient.ed25519_bytes()?,
            action,
            topic.id()?,
            self.epoch.get(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::str::FromStr;
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{
        ConnectionAction, HandshakeKind, LinkMessage, Message, MessagePayload, PlainConnection,
        PlainLink, PlainMessage, PublisherId,
    };
    use crate::crypto::mock::MockCryptoScheme;
    use crate::crypto::mock::TestVerifier;
    use crate::crypto::{MessageHash, PublicKey, Signature, Signer, Timestamp, Verifier};
    use crate::epoch::EpochIndex;
    use crate::peer::PeerId;
    use crate::profile::DeploymentId;
    use crate::topic::TopicId;

    fn peer(s: &str) -> PeerId {
        PeerId::from_str(s).expect("valid peer id")
    }

    fn topic(s: &str) -> TopicId {
        TopicId::from_str(s).expect("valid topic id")
    }

    // Contracts §1: the signing-byte layout is stable and explicit. The relay
    // preimage is byte-identical to the pre-vocabulary-split encoding.
    #[test]
    fn signed_bytes_layout_is_stable() {
        let plain = PlainConnection {
            emitter: peer("a"),
            action: ConnectionAction::Request { topic: topic("t1") },
        };
        // emitter key = alias bytes + mock public suffix = b"a_public" (len 8);
        // tag 0x00 (Request); topic "t1" (len 2); handshake-kind tag 0x00 (Relay).
        let mut expected = Vec::new();
        expected.extend_from_slice(&8u32.to_be_bytes());
        expected.extend_from_slice(b"a_public");
        expected.push(0x00);
        expected.extend_from_slice(&2u32.to_be_bytes());
        expected.extend_from_slice(b"t1");
        expected.push(0x00);
        assert_eq!(plain.signed_bytes(HandshakeKind::Relay), expected);
    }

    // The action tag distinguishes the action kinds on the wire; the
    // handshake-kind tag distinguishes the three vocabularies for one action.
    #[test]
    fn action_and_handshake_kind_tags_are_distinct() {
        let bytes = |kind, action| {
            PlainConnection {
                emitter: peer("a"),
                action,
            }
            .signed_bytes(kind)
        };
        let req = bytes(
            HandshakeKind::Relay,
            ConnectionAction::Request { topic: topic("t1") },
        );
        let acc = bytes(
            HandshakeKind::Relay,
            ConnectionAction::Accepted { topic: topic("t1") },
        );
        let term = bytes(
            HandshakeKind::Relay,
            ConnectionAction::Terminated { topic: topic("t1") },
        );
        let pub_req = bytes(
            HandshakeKind::Publisher,
            ConnectionAction::Request { topic: topic("t1") },
        );
        let sym_req = bytes(
            HandshakeKind::Symmetric,
            ConnectionAction::Request { topic: topic("t1") },
        );
        assert_ne!(req, acc);
        assert_ne!(acc, term);
        assert_ne!(req, term);
        assert_ne!(req, pub_req);
        assert_ne!(req, sym_req);
        assert_ne!(pub_req, sym_req);
    }

    // An emitter signs its own control message and it verifies under the
    // emitter's key.
    #[test]
    fn sign_verify_round_trip() {
        let scheme = MockCryptoScheme::with_seed([0u8; 32]);
        let kp = scheme.keypair_from_alias("a");
        let signer = scheme.signer(kp.private);
        let plain = PlainConnection {
            emitter: peer("a"),
            action: ConnectionAction::Request { topic: topic("t1") },
        };
        let sig = signer.sign(&plain.signed_bytes(HandshakeKind::Relay));
        assert!(TestVerifier
            .verify(
                plain.emitter.as_public_key(),
                &plain.signed_bytes(HandshakeKind::Relay),
                &sig
            )
            .is_ok());
    }

    // The signature binds emitter, action, topic, and handshake kind —
    // tampering with any one makes the original signature no longer verify.
    #[test]
    fn tamper_on_any_bound_field_breaks_signature() {
        let scheme = MockCryptoScheme::with_seed([0u8; 32]);
        let kp = scheme.keypair_from_alias("a");
        let signer = scheme.signer(kp.private);
        let original = PlainConnection {
            emitter: peer("a"),
            action: ConnectionAction::Request { topic: topic("t1") },
        };
        let sig = signer.sign(&original.signed_bytes(HandshakeKind::Relay));
        let key = original.emitter.as_public_key().clone();

        // Tamper the emitter (the field bound into the bytes).
        let tampered_emitter = PlainConnection {
            emitter: peer("b"),
            ..original.clone()
        };
        assert!(TestVerifier
            .verify(
                &key,
                &tampered_emitter.signed_bytes(HandshakeKind::Relay),
                &sig
            )
            .is_err());

        // Tamper the action.
        let tampered_action = PlainConnection {
            action: ConnectionAction::Accepted { topic: topic("t1") },
            ..original.clone()
        };
        assert!(TestVerifier
            .verify(
                &key,
                &tampered_action.signed_bytes(HandshakeKind::Relay),
                &sig
            )
            .is_err());

        // Tamper the topic.
        let tampered_topic = PlainConnection {
            action: ConnectionAction::Request { topic: topic("t2") },
            ..original.clone()
        };
        assert!(TestVerifier
            .verify(
                &key,
                &tampered_topic.signed_bytes(HandshakeKind::Relay),
                &sig
            )
            .is_err());

        // Re-tag the handshake kind — a control message signed under one
        // vocabulary cannot be replayed under another.
        for kind in [HandshakeKind::Publisher, HandshakeKind::Symmetric] {
            assert!(TestVerifier
                .verify(&key, &original.signed_bytes(kind), &sig)
                .is_err());
        }
    }

    /// The length prefix of the prototype encodings, written out here so
    /// that the expectations below do not go through the encoder they check.
    fn lp(bytes: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(bytes.len())
            .expect("fits")
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(bytes);
        out
    }

    /// The signed bytes of a message, field by field, with the payload field
    /// given as the bytes that go inside its length prefix.
    fn expected_signed_bytes(
        topic: &[u8],
        publisher: &[u8],
        parent: &[u8; 32],
        sequence: u64,
        millis: u64,
        payload_field: &[u8],
    ) -> Vec<u8> {
        let mut out = lp(topic);
        out.extend(lp(publisher));
        out.extend_from_slice(parent);
        out.extend_from_slice(&sequence.to_be_bytes());
        out.extend_from_slice(&millis.to_be_bytes());
        out.extend(lp(payload_field));
        out
    }

    fn message(topic: TopicId, payload: MessagePayload) -> PlainMessage {
        PlainMessage {
            scheme: crate::SignatureScheme::Ed25519,
            topic,
            publisher_id: PublisherId::new(PublicKey::new(b"alice_public".to_vec())),
            parent_hash: Some(MessageHash::new([0xa5; 32])),
            sequence: 0x0102_0304_0506_0708,
            timestamp: Timestamp::from_millis(0x1112_1314_1516_1718),
            payload,
        }
    }

    fn opaque(bytes: &[u8]) -> MessagePayload {
        MessagePayload::Opaque(Arc::from(bytes))
    }

    // An opaque payload is signed as the tag byte 0x01 followed by its
    // bytes, inside the length-prefixed payload field; nothing before that
    // field moves.
    #[test]
    fn an_opaque_payload_signs_as_tag_0x01_then_its_bytes() {
        let plain = message(topic("t1"), opaque(&[0x00, 0xff, 0x10]));
        assert_eq!(
            plain.signed_bytes(),
            expected_signed_bytes(
                b"t1",
                b"alice_public",
                &[0xa5; 32],
                0x0102_0304_0506_0708,
                0x1112_1314_1516_1718,
                &[0x01, 0x00, 0xff, 0x10],
            ),
        );
        assert_eq!(
            plain.signed_bytes()[70..],
            [0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0xff, 0x10],
            "the payload field, length prefix included",
        );
    }

    #[test]
    fn an_empty_opaque_payload_signs_as_the_tag_alone() {
        let plain = message(topic("t1"), opaque(&[]));
        assert_eq!(plain.signed_bytes()[70..], [0x00, 0x00, 0x00, 0x01, 0x01]);
    }

    // The tag keeps the two payload kinds apart: eight opaque bytes that
    // spell a number are not that number's ping, and nine opaque bytes that
    // spell a ping's whole encoding are not that ping.
    #[test]
    fn an_opaque_payload_never_signs_as_a_ping() {
        let n = 0x2122_2324_2526_2728u64;
        let ping = message(topic("t1"), MessagePayload::Ping(n));
        let same_digits = message(topic("t1"), opaque(&n.to_be_bytes()));
        let mut spelled = vec![0x00];
        spelled.extend_from_slice(&n.to_be_bytes());
        let same_encoding = message(topic("t1"), opaque(&spelled));
        assert_ne!(ping.signed_bytes(), same_digits.signed_bytes());
        assert_ne!(ping.signed_bytes(), same_encoding.signed_bytes());
        assert_ne!(MessageHash::of(&ping), MessageHash::of(&same_digits));
        assert_ne!(MessageHash::of(&ping), MessageHash::of(&same_encoding));
    }

    // What a CIP-profile encoder length-prefixes as the payload: the bytes
    // of an opaque payload as they are, and a ping as the nine bytes the
    // prototype encoding gives it.
    #[test]
    fn opaque_bytes_of_each_payload_kind() {
        let bytes = [0xde, 0xad, 0xbe, 0xef];
        let payload = opaque(&bytes);
        let read = payload.opaque_bytes();
        assert_eq!(&*read, &bytes[..]);
        assert!(
            matches!(read, Cow::Borrowed(_)),
            "an opaque payload is read, not copied"
        );
        assert_eq!(&*opaque(&[]).opaque_bytes(), &[0u8; 0][..]);
        assert_eq!(
            &*MessagePayload::Ping(0x2122_2324_2526_2728).opaque_bytes(),
            &[0x00, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28][..],
        );
    }

    // A topic given by its 32-byte identifier is signed as those 32 bytes,
    // length-prefixed like a name, in a message and in a handshake.
    #[test]
    fn an_identifier_topic_signs_as_its_32_bytes() {
        let mut id = [0u8; 32];
        for (byte, value) in id.iter_mut().zip(0x40u8..) {
            *byte = value;
        }
        let by_id = TopicId::from_id(id);

        let plain = message(by_id.clone(), MessagePayload::Ping(7));
        assert_eq!(
            plain.signed_bytes(),
            expected_signed_bytes(
                &id,
                b"alice_public",
                &[0xa5; 32],
                0x0102_0304_0506_0708,
                0x1112_1314_1516_1718,
                &[0x00, 0, 0, 0, 0, 0, 0, 0, 7],
            ),
        );

        let control = PlainConnection {
            emitter: peer("a"),
            action: ConnectionAction::Request { topic: by_id },
        };
        let mut expected = lp(b"a_public");
        expected.push(0x00);
        expected.extend(lp(&id));
        expected.push(0x02);
        assert_eq!(control.signed_bytes(HandshakeKind::Symmetric), expected);
    }

    // The prototype encodings read a topic's bytes and nothing that says
    // which kind of topic it is. A name of exactly 32 bytes and the
    // identifier with those bytes are different topics that sign and hash
    // alike, so these encodings tell topics apart only among names. The
    // prototype profile only ever builds names; an encoding that takes
    // identifiers selects on `TopicId::id`.
    #[test]
    fn a_32_byte_name_signs_as_the_identifier_of_its_bytes() {
        const TEXT: &str = "0123456789abcdef0123456789abcdef";
        let by_name = topic(TEXT);
        let by_id = TopicId::from_id_slice(TEXT.as_bytes()).expect("32 bytes");
        assert_ne!(by_name, by_id);

        let named = message(by_name.clone(), MessagePayload::Ping(7));
        let identified = message(by_id.clone(), MessagePayload::Ping(7));
        assert_ne!(named, identified);
        assert_eq!(named.signed_bytes(), identified.signed_bytes());
        assert_eq!(MessageHash::of(&named), MessageHash::of(&identified));

        let request = |topic| PlainConnection {
            emitter: peer("a"),
            action: ConnectionAction::Request { topic },
        };
        assert_ne!(request(by_name.clone()), request(by_id.clone()));
        for kind in [
            HandshakeKind::Relay,
            HandshakeKind::Publisher,
            HandshakeKind::Symmetric,
        ] {
            assert_eq!(
                request(by_name.clone()).signed_bytes(kind),
                request(by_id.clone()).signed_bytes(kind),
            );
        }
    }

    // ---- the CIP profile's link message ----

    /// `first, first + 1, …`.
    fn counting<const N: usize>(first: u8) -> [u8; N] {
        let mut out = [0; N];
        for (byte, value) in out.iter_mut().zip(first..) {
            *byte = value;
        }
        out
    }

    /// The public keys of RFC 8032 tests 1 and 2.
    const KEY_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const KEY_2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    fn key_peer(hex_key: &str) -> PeerId {
        PeerId::new(PublicKey::new(hex::decode(hex_key).expect("hex")))
    }

    /// The pinned link vector of `cip::link`, field by field: deployment
    /// `c0 … db`, emitter RFC 8032 test 1's key, recipient test 2's, a
    /// Request, topic `00 … 1f`, epoch 7.
    const LINK_VECTOR_LINES: [&str; 7] = [
        "0000000e7075627375622f6c696e6b2f7633",
        "0000001cc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb",
        "00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "000000203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "00",
        "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "0000000000000007",
    ];

    fn vector_deployment() -> DeploymentId {
        DeploymentId::from_script_hash(counting(0xc0))
    }

    fn vector_link() -> PlainLink {
        PlainLink {
            emitter: key_peer(KEY_1),
            action: ConnectionAction::Request {
                topic: TopicId::from_id(counting(0x00)),
            },
            epoch: EpochIndex::new(7),
        }
    }

    // The link message signs the 167 bytes of the pinned vector: the
    // deployment, the emitter, the recipient, the action, the topic and the
    // epoch, each in its place.
    #[test]
    fn a_link_signs_the_pinned_v3_vector() {
        let expected = hex::decode(LINK_VECTOR_LINES.concat()).expect("hex");
        assert_eq!(expected.len(), 167);
        assert_eq!(
            vector_link().signed_bytes(&vector_deployment(), &key_peer(KEY_2)),
            Some(expected),
        );
    }

    // Each of the six inputs reaches the signed bytes at its offset, and the
    // emitter and the recipient are not interchangeable.
    #[test]
    fn every_input_of_a_link_reaches_its_signed_bytes() {
        let base = vector_link()
            .signed_bytes(&vector_deployment(), &key_peer(KEY_2))
            .expect("the vector has a CIP form");
        let changed_at = |other: Option<Vec<u8>>| -> Vec<usize> {
            let other = other.expect("still has a CIP form");
            assert_eq!(other.len(), base.len());
            (0..base.len()).filter(|i| base[*i] != other[*i]).collect()
        };

        let deployment = DeploymentId::from_script_hash(counting(0x10));
        let at = changed_at(vector_link().signed_bytes(&deployment, &key_peer(KEY_2)));
        assert!(
            !at.is_empty() && at.iter().all(|i| (22..50).contains(i)),
            "{at:?}"
        );

        let mut link = vector_link();
        link.emitter = key_peer(KEY_2);
        let at = changed_at(link.signed_bytes(&vector_deployment(), &key_peer(KEY_2)));
        assert!(
            !at.is_empty() && at.iter().all(|i| (54..86).contains(i)),
            "{at:?}"
        );

        let at = changed_at(vector_link().signed_bytes(&vector_deployment(), &key_peer(KEY_1)));
        assert!(
            !at.is_empty() && at.iter().all(|i| (90..122).contains(i)),
            "{at:?}"
        );

        let mut link = vector_link();
        link.action = ConnectionAction::Request {
            topic: TopicId::from_id(counting(0x80)),
        };
        let at = changed_at(link.signed_bytes(&vector_deployment(), &key_peer(KEY_2)));
        assert!(
            !at.is_empty() && at.iter().all(|i| (127..159).contains(i)),
            "{at:?}"
        );

        let mut link = vector_link();
        link.epoch = EpochIndex::new(0x0102_0304_0506_0708);
        let signed = link
            .signed_bytes(&vector_deployment(), &key_peer(KEY_2))
            .expect("still has a CIP form");
        assert_eq!(signed[..159], base[..159]);
        assert_eq!(signed[159..], [1, 2, 3, 4, 5, 6, 7, 8]);

        let swapped = PlainLink {
            emitter: key_peer(KEY_2),
            ..vector_link()
        }
        .signed_bytes(&vector_deployment(), &key_peer(KEY_1));
        assert_ne!(swapped, Some(base));
    }

    // The action is the one byte at offset 122, with the values of the link
    // preimage: Request 0, Accepted 1, Terminated 2, Rejected 3.
    #[test]
    fn each_link_action_signs_as_its_byte() {
        let topic = TopicId::from_id(counting(0x00));
        let table = [
            (
                ConnectionAction::Request {
                    topic: topic.clone(),
                },
                0x00,
            ),
            (
                ConnectionAction::Accepted {
                    topic: topic.clone(),
                },
                0x01,
            ),
            (
                ConnectionAction::Terminated {
                    topic: topic.clone(),
                },
                0x02,
            ),
            (ConnectionAction::Rejected { topic }, 0x03),
        ];
        let base = vector_link()
            .signed_bytes(&vector_deployment(), &key_peer(KEY_2))
            .expect("the vector has a CIP form");
        for (action, byte) in table {
            let link = PlainLink {
                action,
                ..vector_link()
            };
            let signed = link
                .signed_bytes(&vector_deployment(), &key_peer(KEY_2))
                .expect("has a CIP form");
            assert_eq!(signed[122], byte);
            assert_eq!(signed[..122], base[..122]);
            assert_eq!(signed[123..], base[123..]);
        }
    }

    // A link has signed bytes only in the CIP's terms: both keys 32 bytes
    // and the topic an identifier. A name of 32 bytes is not an identifier.
    #[test]
    fn a_link_without_a_cip_form_has_no_signed_bytes() {
        let deployment = vector_deployment();
        let recipient = key_peer(KEY_2);

        for name in ["t1", "0123456789abcdef0123456789abcdef"] {
            let link = PlainLink {
                action: ConnectionAction::Request { topic: topic(name) },
                ..vector_link()
            };
            assert_eq!(link.signed_bytes(&deployment, &recipient), None, "{name}");
        }

        for len in [0, 31, 33, 39] {
            let other = PeerId::new(PublicKey::new(vec![7; len]));
            let link = PlainLink {
                emitter: other.clone(),
                ..vector_link()
            };
            assert_eq!(
                link.signed_bytes(&deployment, &recipient),
                None,
                "emitter {len}"
            );
            assert_eq!(
                vector_link().signed_bytes(&deployment, &other),
                None,
                "recipient {len}",
            );
        }
        let alias = peer("a");
        assert_eq!(vector_link().signed_bytes(&deployment, &alias), None);
    }

    // A link message is not a connection message of any handshake kind.
    #[test]
    fn a_link_message_has_no_connection_parts() {
        let message = Message::Link(LinkMessage {
            plain: vector_link(),
            signature: Signature::new(vec![0; 64]),
        });
        assert!(message.connection_parts().is_none());
    }

    fn valid_name() -> impl Strategy<Value = String> {
        proptest::collection::vec(any::<char>().prop_filter("no NUL", |c| *c != '\0'), 1..16)
            .prop_map(|chars| chars.into_iter().collect())
    }

    proptest! {
        // For any fields and any bytes, the opaque payload is the last
        // field, `LP(0x01 ‖ bytes)`, and the fields before it are the ones a
        // ping message with the same fields signs.
        #[test]
        fn any_opaque_payload_signs_as_tag_0x01_then_its_bytes(
            name in valid_name(),
            key in proptest::collection::vec(any::<u8>(), 0..48),
            parent in proptest::option::of(any::<[u8; 32]>()),
            sequence in any::<u64>(),
            millis in any::<u64>(),
            bytes in proptest::collection::vec(any::<u8>(), 0..300),
            n in any::<u64>(),
        ) {
            let with = |payload| PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: topic(&name),
                publisher_id: PublisherId::new(PublicKey::new(key.clone())),
                parent_hash: parent.map(MessageHash::new),
                sequence,
                timestamp: Timestamp::from_millis(millis),
                payload,
            };
            let opaque_message = with(opaque(&bytes));
            let ping_message = with(MessagePayload::Ping(n));

            let mut field = vec![0x01];
            field.extend_from_slice(&bytes);
            let expected = expected_signed_bytes(
                name.as_bytes(),
                &key,
                &parent.unwrap_or([0u8; 32]),
                sequence,
                millis,
                &field,
            );
            let signed = opaque_message.signed_bytes();
            prop_assert_eq!(&signed, &expected);

            // The ping's own payload field is 13 bytes; all before it is shared.
            let ping_signed = ping_message.signed_bytes();
            let shared = ping_signed.len() - 13;
            prop_assert_eq!(&signed[..shared], &ping_signed[..shared]);
            prop_assert_eq!(&signed[shared..], &lp(&field)[..]);
            prop_assert_ne!(&signed, &ping_signed);

            // Each payload's prototype field is its tag and then, for an
            // opaque payload, exactly the bytes `opaque_bytes` reads; for a
            // ping, `opaque_bytes` is the whole tagged field.
            prop_assert_eq!(&*opaque_message.payload.opaque_bytes(), &bytes[..]);
            let ping_field = ping_message.payload.opaque_bytes();
            let mut tagged = vec![0x00];
            tagged.extend_from_slice(&n.to_be_bytes());
            prop_assert_eq!(&*ping_field, &tagged[..]);
            prop_assert_eq!(&ping_signed[shared..], &lp(&ping_field)[..]);
        }

        // A name is signed as its UTF-8 wherever a topic is signed.
        #[test]
        fn a_named_topic_signs_as_its_utf8(name in valid_name(), n in any::<u64>()) {
            let plain = message(topic(&name), MessagePayload::Ping(n));
            prop_assert_eq!(&plain.signed_bytes()[..4 + name.len()], &lp(name.as_bytes())[..]);

            let control = PlainConnection {
                emitter: peer("a"),
                action: ConnectionAction::Accepted { topic: topic(&name) },
            };
            let mut expected = lp(b"a_public");
            expected.push(0x01);
            expected.extend(lp(name.as_bytes()));
            expected.push(0x01);
            prop_assert_eq!(control.signed_bytes(HandshakeKind::Publisher), expected);
        }
    }

    // The order holds publishers in ordered collections; it is the order of
    // the key's bytes, a shorter key before any key it begins.
    #[test]
    fn publisher_ids_order_as_their_key_bytes() {
        let id = |bytes: &[u8]| PublisherId::new(PublicKey::new(bytes.to_vec()));
        assert!(id(&[0x00, 0xff]) < id(&[0x01, 0x00]));
        assert!(id(&[0x01]) < id(&[0x01, 0x00]));
        assert!(id(&[]) < id(&[0x00]));
    }

    proptest! {
        #[test]
        fn two_publisher_ids_compare_as_their_keys(
            a in proptest::collection::vec(any::<u8>(), 0..40),
            b in proptest::collection::vec(any::<u8>(), 0..40),
        ) {
            let left = PublisherId::new(PublicKey::new(a.clone()));
            let right = PublisherId::new(PublicKey::new(b.clone()));
            prop_assert_eq!(left.cmp(&right), a.cmp(&b));
            prop_assert_eq!(left.partial_cmp(&right), Some(a.cmp(&b)));
        }
    }
}
