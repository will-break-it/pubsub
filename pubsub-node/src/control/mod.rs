//! The local interface of a node, protocol 1: what an application on the
//! node's own machine asks the node, and what the node tells it.
//!
//! Both sides write JSON objects, one to a line, over a Unix socket or a
//! TCP socket on the loopback interface. An application sends a
//! [`Request`] and is answered with one line: the request's own answer
//! ([`Hello`], [`Published`], and so on) or a [`Refusal`]. After
//! `subscribe` and `watch_status` the node goes on writing, one
//! [`StreamEvent`] to a line. `docs/local-interface.md` is the page an
//! application's author reads.
//!
//! This module holds the values of the protocol; [`codec`] the lines they
//! are written as and read from; [`server`] the node's side;
//! [`client`] the application's side, which the `ctl` command and the
//! tests use; [`token`] the file a TCP connection proves itself with.
//!
//! # What a value can hold
//!
//! A [`Request`] is built from a line by [`codec::decode_request`] and by
//! nothing else that reads untrusted bytes. An identifier or a key in it
//! is 32 bytes ([`Hex32`]), a list of topics is no longer than
//! [`MAX_SUBSCRIBE_TOPICS`], and a range of sequence numbers is a
//! [`SeqRange`], which has its ends in order.
//!
//! # Who may connect
//!
//! Whoever reaches the socket can make the node sign with its identity
//! key. A Unix socket is created with mode `0600`. A TCP socket listens
//! on a loopback address only, and a connection to it first proves that
//! it knows the token of the node's token file, which is created with
//! mode `0600` and is never written on a connection ([`token`]).

use std::fmt;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::recovery::SeqRange;

pub mod client;
pub mod codec;
pub mod server;
pub mod token;

pub use client::{ClientError, ControlClient, EventStream, StatusStream};
pub use server::{ControlError, ControlServer, ServerParts, ShellStatus, ShellStatusSource};
pub use token::TokenFileError;

/// The version of the protocol, which `hello` states.
pub const PROTOCOL: u32 = 1;

/// The longest line a request may be, in bytes, without its newline: the
/// longest message there is, of either version, in hexadecimal digits,
/// and the rest of the request.
pub const MAX_REQUEST_LINE: usize = 160_000;

// The longest signed message in hexadecimal, with room for the rest of a
// request, fits a line. Checked when the crate is compiled.
const _: () = assert!(2 * crate::cip::message::MAX_ENCODED_LEN_V2 + 4_096 <= MAX_REQUEST_LINE);

/// How many connections the interface serves at once.
pub const MAX_CONNECTIONS: usize = 64;

/// How many topics a `subscribe` may name.
pub const MAX_SUBSCRIBE_TOPICS: usize = 256;

/// The longest text an `id` may be, in bytes.
pub const MAX_ID_LEN: usize = 128;

/// How many messages one answer to `messages` holds at the most.
pub const MAX_MESSAGES_PER_REQUEST: usize = 64;

/// How many payload bytes the messages of one answer to `messages` hold
/// between them at the most, but for the messages of the first sequence
/// number, which are answered whatever their size.
pub const MAX_MESSAGES_PAYLOAD_BYTES: usize = 1_048_576;

/// The longest line a client reads from a node, in bytes. No line the
/// node writes comes near it: the longest are the answer to `messages`
/// at its bounds, about 2.4 million bytes, and the status of a node with
/// hundreds of topics.
pub const MAX_RESPONSE_LINE: usize = 16 * 1024 * 1024;

/// The refusal codes of the interface itself. A request to publish that
/// the node refuses is answered with the code of its refusal
/// ([`PublishRejection::code`](crate::PublishRejection::code)).
pub mod code {
    /// The line is not a request: not a JSON object, a field missing, of
    /// the wrong form, or one the command does not take.
    pub const BAD_REQUEST: &str = "bad_request";
    /// The request names a command the interface does not have.
    pub const UNKNOWN_COMMAND: &str = "unknown_command";
    /// The interface serves as many connections as it does at once.
    pub const BUSY: &str = "busy";
    /// A TCP connection did not prove that it knows the node's token.
    pub const UNAUTHORIZED: &str = "unauthorized";
    /// The payload is longer than a message may carry.
    pub const PAYLOAD_TOO_LARGE: &str = "payload_too_large";
    /// The node could not answer, for a reason of its own.
    pub const INTERNAL: &str = "internal";
}

// ---- hexadecimal values ------------------------------------------------------------

/// Thirty-two bytes, written as 64 hexadecimal digits: a topic
/// identifier, a key, a hash, a digest. Read with digits of either case,
/// written in lowercase.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hex32(pub [u8; 32]);

impl fmt::Debug for Hex32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hex32({})", hex::encode(self.0))
    }
}

impl Serialize for Hex32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for Hex32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Digits;
        impl Visitor<'_> for Digits {
            type Value = Hex32;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("64 hexadecimal digits")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Hex32, E> {
                let mut bytes = [0u8; 32];
                hex::decode_to_slice(text, &mut bytes)
                    .map_err(|_| E::custom("expected 64 hexadecimal digits"))?;
                Ok(Hex32(bytes))
            }
        }
        deserializer.deserialize_str(Digits)
    }
}

/// Eight bytes, written as 16 hexadecimal digits: the session of a
/// node's process.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hex8(pub [u8; 8]);

impl fmt::Debug for Hex8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hex8({})", hex::encode(self.0))
    }
}

impl Serialize for Hex8 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for Hex8 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Digits;
        impl Visitor<'_> for Digits {
            type Value = Hex8;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("16 hexadecimal digits")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Hex8, E> {
                let mut bytes = [0u8; 8];
                hex::decode_to_slice(text, &mut bytes)
                    .map_err(|_| E::custom("expected 16 hexadecimal digits"))?;
                Ok(Hex8(bytes))
            }
        }
        deserializer.deserialize_str(Digits)
    }
}

/// Bytes, written as hexadecimal digits, two for each byte. Read with
/// digits of either case, written in lowercase. As long as the line it
/// was read from allows, and no longer.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct HexBytes(pub Vec<u8>);

impl fmt::Debug for HexBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The length and not the bytes: a payload is the application's.
        write!(f, "HexBytes({} bytes)", self.0.len())
    }
}

impl Serialize for HexBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Digits;
        impl Visitor<'_> for Digits {
            type Value = HexBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("hexadecimal digits, two for each byte")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<HexBytes, E> {
                hex::decode(text)
                    .map(HexBytes)
                    .map_err(|_| E::custom("expected hexadecimal digits, two for each byte"))
            }
        }
        deserializer.deserialize_str(Digits)
    }
}

// ---- requests ------------------------------------------------------------------------

/// What a request carries to tell its answer from the answers of others:
/// a text of at most [`MAX_ID_LEN`] bytes, or an integer. The answer
/// repeats it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestId {
    /// An integer that is not negative.
    Unsigned(u64),
    /// A negative integer.
    Signed(i64),
    /// A text.
    Text(String),
}

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unsigned(n) => serializer.serialize_u64(*n),
            Self::Signed(n) => serializer.serialize_i64(*n),
            Self::Text(text) => serializer.serialize_str(text),
        }
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Id;
        impl Visitor<'_> for Id {
            type Value = RequestId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a text of at most {MAX_ID_LEN} bytes or an integer")
            }

            fn visit_u64<E: de::Error>(self, n: u64) -> Result<RequestId, E> {
                Ok(RequestId::Unsigned(n))
            }

            fn visit_i64<E: de::Error>(self, n: i64) -> Result<RequestId, E> {
                Ok(u64::try_from(n).map_or(RequestId::Signed(n), RequestId::Unsigned))
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<RequestId, E> {
                if text.len() > MAX_ID_LEN {
                    return Err(E::custom(format_args!(
                        "expected a text of at most {MAX_ID_LEN} bytes or an integer"
                    )));
                }
                Ok(RequestId::Text(text.to_owned()))
            }
        }
        deserializer.deserialize_any(Id)
    }
}

/// The topics a `subscribe` names: at most [`MAX_SUBSCRIBE_TOPICS`]. A
/// longer list is refused as it is read, before it is built.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TopicList(Vec<Hex32>);

impl TopicList {
    /// `topics`, if they are no more than a request may name.
    #[must_use]
    pub fn new(topics: Vec<Hex32>) -> Option<Self> {
        (topics.len() <= MAX_SUBSCRIBE_TOPICS).then_some(Self(topics))
    }

    /// The topics, in the order the request named them.
    #[must_use]
    pub fn as_slice(&self) -> &[Hex32] {
        &self.0
    }

    /// Whether the list names no topic, which asks for all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for TopicList {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TopicList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Topics;
        impl<'de> Visitor<'de> for Topics {
            type Value = TopicList;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a list of at most {MAX_SUBSCRIBE_TOPICS} topics")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<TopicList, A::Error> {
                let mut topics = Vec::new();
                while let Some(topic) = list.next_element::<Hex32>()? {
                    if topics.len() == MAX_SUBSCRIBE_TOPICS {
                        return Err(de::Error::custom(format_args!(
                            "expected a list of at most {MAX_SUBSCRIBE_TOPICS} topics"
                        )));
                    }
                    topics.push(topic);
                }
                Ok(TopicList(topics))
            }
        }
        deserializer.deserialize_seq(Topics)
    }
}

/// What an application asks the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Who the node is, and where its notifications stand.
    Hello,
    /// What the node reports of itself.
    Status,
    /// The same, now and again whenever it changes. The connection
    /// becomes a stream.
    WatchStatus,
    /// Sign `payload` and publish it on `topic`.
    Publish {
        /// The topic to publish on.
        topic: Hex32,
        /// The bytes to publish.
        payload: HexBytes,
        /// The key to publish under, if not the node's identity key.
        publisher: Option<Hex32>,
    },
    /// Publish a message that is signed already.
    PublishSigned {
        /// The message in its CBOR form.
        message: HexBytes,
    },
    /// The node's notifications as they come. The connection becomes a
    /// stream.
    Subscribe {
        /// The topics to be told of; all if none is named.
        topics: TopicList,
        /// The cursor to go on from; the latest if `None`.
        after: Option<u64>,
    },
    /// The ranges the node misses of a stream.
    Gaps {
        /// The stream's topic.
        topic: Hex32,
        /// The stream's publisher.
        publisher: Hex32,
    },
    /// The two messages of one sequence number of a stream, if the node
    /// holds two.
    Equivocation {
        /// The stream's topic.
        topic: Hex32,
        /// The stream's publisher.
        publisher: Hex32,
        /// The sequence number.
        sequence: u64,
    },
    /// The messages the node holds of a stream in a range of sequence
    /// numbers.
    Messages {
        /// The stream's topic.
        topic: Hex32,
        /// The stream's publisher.
        publisher: Hex32,
        /// The sequence numbers asked for.
        range: SeqRange,
    },
    /// Stop the node.
    Shutdown,
}

impl Request {
    /// The request's command, as a line names it.
    #[must_use]
    pub const fn command(&self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Status => "status",
            Self::WatchStatus => "watch_status",
            Self::Publish { .. } => "publish",
            Self::PublishSigned { .. } => "publish_signed",
            Self::Subscribe { .. } => "subscribe",
            Self::Gaps { .. } => "gaps",
            Self::Equivocation { .. } => "equivocation",
            Self::Messages { .. } => "messages",
            Self::Shutdown => "shutdown",
        }
    }
}

// ---- answers --------------------------------------------------------------------------

/// Why the node did not do what a request asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    /// The refusal as a short, stable name: one of [`code`], or the code
    /// of a refused publication.
    pub code: String,
    /// The refusal in a sentence, for a person. It repeats nothing of the
    /// request.
    pub message: String,
}

impl Refusal {
    /// A refusal with this code and sentence.
    #[must_use]
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

/// The answer to `hello`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// The version of the protocol: [`PROTOCOL`].
    pub protocol: u32,
    /// The version of the node's program.
    pub version: String,
    /// The node's identity key.
    pub node_id: Hex32,
    /// The same key in its text form.
    pub node_id_bech32: String,
    /// A value the node's process drew when it started. Another value
    /// than before says that the node was started again and that a
    /// cursor of before names nothing.
    pub session: Hex8,
    /// The digest of the deployment profile the node was configured
    /// with.
    pub profile_digest: Hex32,
    /// The cursor of the node's latest notification; 0 if it has told
    /// none.
    pub cursor: u64,
}

/// The answer to `status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReply {
    /// What the node reports of itself.
    pub status: StatusView,
}

/// The answer to `publish` and `publish_signed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Published {
    /// The message's sequence number.
    pub sequence: u64,
    /// Its hash.
    pub hash: Hex32,
    /// To how many peers the node sent it: the links it holds on the
    /// topic. 0 for a duplicate.
    pub forwarded_to: u32,
    /// Whether the node had accepted exactly this message before, and so
    /// did nothing.
    pub duplicate: bool,
}

/// The answer to `subscribe`, which the stream follows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscribed {
    /// The cursor the stream goes on from: the events that follow have
    /// greater ones. The cursor the request named, or the latest if it
    /// named none or one the node never gave.
    pub cursor: u64,
}

/// The answer that says no more than that the request was taken:
/// `watch_status`, which the stream follows, and `shutdown`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {}

/// One missing range of a stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapView {
    /// The first missing sequence number.
    pub first: u64,
    /// The last.
    pub last: u64,
    /// Whether the application was told of the range (`gap_detected`). A
    /// range not yet told of may be messages still on their way.
    pub declared: bool,
    /// How the node's last attempt to recover the range ended, if it
    /// failed.
    pub unrecoverable: Option<ReasonView>,
}

/// The answer to `gaps`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapsReply {
    /// The stream's missing ranges, in ascending order.
    pub gaps: Vec<GapView>,
}

/// Two messages of one stream and sequence number, in their CBOR form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceView {
    /// The message the node accepted first.
    pub first_hex: HexBytes,
    /// The one it accepted second.
    pub second_hex: HexBytes,
}

/// The answer to `equivocation`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationReply {
    /// The two messages, if the node holds two at the sequence number.
    pub evidence: Option<EvidenceView>,
}

/// The answer to `messages`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagesReply {
    /// The messages the node holds in the range, each in its CBOR form,
    /// in ascending order of their sequence numbers.
    pub messages: Vec<HexBytes>,
    /// The sequence number to ask from for the rest, if the answer ended
    /// before the range did.
    pub next: Option<u64>,
}

// ---- the status ------------------------------------------------------------------------

/// Where a node stands with respect to its dissemination epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhaseView {
    /// The node's process has started and does not know the slot yet.
    Starting,
    /// The node has installed no epoch.
    Idle,
    /// The node is in an epoch.
    Running,
    /// The node keeps the topology of an epoch that ended.
    Overrun,
    /// The node takes no part until it can install an epoch.
    Stopped,
}

/// How a node's chain reader is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainView {
    /// The reader follows the chain.
    Healthy,
    /// The chain source cannot be reached or answers with an error.
    Unavailable,
    /// History the reader took as confirmed changed.
    DeepRollback,
    /// The parameter output could not be read at an epoch's cutoff.
    ParameterUnreadable,
    /// Two readings of the parameters place an epoch at different slots.
    ScheduleInconsistent,
    /// An epoch's snapshot, built again, is not the one given before.
    SnapshotDiverged,
}

/// Who may publish on a topic, in kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyView {
    /// Every registered node.
    Open,
    /// The keys the topic's policy lists.
    Restricted,
}

/// The state of a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkStateView {
    /// The node asked for the link and the peer has not answered.
    AwaitingAccept,
    /// The link is established.
    Active,
}

/// The dissemination epoch a node installed last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochLine {
    /// Which epoch this is.
    pub index: u64,
    /// The epoch's first slot.
    pub start_slot: u64,
    /// The slot after the epoch's last.
    pub end_slot: u64,
    /// The epoch's randomness.
    pub eta: HexBytes,
    /// The digest of the snapshot the epoch was derived from. Two nodes
    /// in one epoch state the same.
    pub snapshot_digest: Hex32,
}

/// What a node in frozen-snapshot mode reports of it. The snapshot is
/// the epoch's own ([`EpochLine::snapshot_digest`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenView {
    /// The first frozen epoch of the run the node is in.
    pub since_epoch: u64,
    /// Whether the node runs on a pinned checkpoint and takes nothing
    /// from the chain.
    pub pinned: bool,
}

/// One link of a node on a topic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkView {
    /// The peer.
    pub peer: Hex32,
    /// The link's state.
    pub state: LinkStateView,
}

/// What a node reports of one topic it is a member of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicView {
    /// The topic.
    pub topic: Hex32,
    /// How many members the topic has, the node among them.
    pub members: u64,
    /// The bucket count of a topic of that size; 1 says that the gate is
    /// off.
    pub bucket_count: u64,
    /// Whether the deployment's profile was computed for a topic of that
    /// size.
    pub population_in_range: bool,
    /// Who may publish on the topic, in kind.
    pub policy: PolicyView,
    /// For how many complete epochs the topic's messages are kept, if
    /// its registration says.
    pub retention: Option<u64>,
    /// The node's links on the topic, in ascending order of the peers.
    pub links: Vec<LinkView>,
    /// How many peers were granted an admission on the topic in this
    /// epoch.
    pub admissions_granted: u64,
    /// Publisher keys the epoch's snapshot permits and the chain tip has
    /// revoked, in ascending order: the first sixteen.
    pub revoked: Vec<Hex32>,
    /// How many such keys there are.
    pub revoked_total: u64,
    /// How many new messages of peers the node refused because the topic's
    /// budget did not cover them, once for each peer that brought one. A
    /// node from before there was a budget does not say, and refused none.
    #[serde(default)]
    pub refused_messages: u64,
    /// Their bytes, as the budget counts them.
    #[serde(default)]
    pub refused_bytes: u64,
}

/// The counters of a node's recovery state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryView {
    /// Streams tracked.
    pub streams: u64,
    /// Messages held.
    pub cached_messages: u64,
    /// Their size in bytes, as the node accounts for it.
    pub cached_bytes: u64,
    /// Missing ranges the application was told of.
    pub declared_gaps: u64,
    /// Requests to peers that are not answered yet.
    pub outstanding_requests: u64,
    /// Peers the node asks nothing more in this epoch.
    pub struck_peers: u64,
}

/// What a node reports of itself through the interface: what its state
/// says ([`CoreStatus`](crate::CoreStatus)), and what only the process
/// around it knows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusView {
    /// The node's identity key.
    pub node_id: Hex32,
    /// Where the node stands with respect to its epochs.
    pub phase: PhaseView,
    /// The epoch the node installed last, if it has installed one.
    pub epoch: Option<EpochLine>,
    /// The greatest slot the node's clock has told.
    pub now_slot: u64,
    /// For how many slots the node has kept an epoch that ended; stated
    /// in the phase `overrun` only.
    pub overrun_slots: Option<u64>,
    /// Whether the node's epoch is a frozen one, derived from the last
    /// epoch the chain gave; `null` on an epoch of the chain.
    pub frozen: Option<FrozenView>,
    /// How the chain reader is doing, once it has said.
    pub chain: Option<ChainView>,
    /// The height of the last confirmed block the reader took in, while
    /// it is `healthy`.
    pub horizon_height: Option<u64>,
    /// Whether the node's own registration is active in the snapshot of
    /// its epoch.
    pub registered: bool,
    /// The topics the node is a member of, in ascending order.
    pub topics: Vec<TopicView>,
    /// The counters of the recovery state.
    pub recovery: Option<RecoveryView>,
    /// Where the node listens for its peers, once it does.
    pub listen: Option<String>,
    /// The peers the node holds a session with, in ascending order.
    pub connected_peers: Vec<Hex32>,
    /// The topics on which a catch-up round has ended in this process,
    /// in ascending order.
    pub caught_up: Vec<Hex32>,
    /// The digest of the deployment profile the node was configured
    /// with.
    pub profile_digest: Hex32,
    /// Whether the node has given up writing its recovery state to disk.
    pub persistence_degraded: bool,
}

// ---- the stream ------------------------------------------------------------------------

/// Where a delivered message came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginView {
    /// Published on this node.
    Local,
    /// Handed over by a peer.
    Peer,
}

/// What brought a delivered message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceView {
    /// A publication on this node.
    Publish,
    /// A peer's forwarding on a link.
    Dissemination,
    /// A peer's answer to a catch-up request.
    CatchUp,
    /// A peer's answer to a request for a range.
    Recovery,
}

/// The state of the parent-hash checks around filled positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainCheckView {
    /// Every neighbour is held and every parent hash matches.
    Verified,
    /// A neighbour is not held, so a check could not be made.
    Incomplete,
    /// A parent hash does not match.
    Conflict,
}

/// Why a missing range was not recovered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonView {
    /// The peers asked had none of it.
    NoPeerHadIt,
    /// There was no linked peer to ask.
    NoPeers,
    /// The publisher's messages would be refused now.
    PublisherNotAcceptable,
    /// The positions are too far below the stream's head.
    BeyondBackfillWindow,
    /// The positions stayed missing for as long as the node waits.
    HorizonPassed,
    /// The stream has more missing ranges than the node tracks.
    TooManyGaps,
    /// The node is no longer a member of the topic.
    TopicEnded,
}

/// A publisher's signature scheme, as the local interface names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchemeView {
    /// Ed25519: every message of version 1.
    #[default]
    #[serde(rename = "ed25519")]
    Ed25519,
    /// SLH-DSA-SHA2-128s: a message of version 2.
    #[serde(rename = "slh-dsa-sha2-128s")]
    SlhDsaSha2_128s,
}

impl From<crate::crypto::scheme::SignatureScheme> for SchemeView {
    fn from(scheme: crate::crypto::scheme::SignatureScheme) -> Self {
        match scheme {
            crate::crypto::scheme::SignatureScheme::Ed25519 => Self::Ed25519,
            crate::crypto::scheme::SignatureScheme::SlhDsaSha2_128s => Self::SlhDsaSha2_128s,
        }
    }
}

/// A message the node accepted, as the stream tells it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageEvent {
    /// The notification's cursor.
    pub cursor: u64,
    /// The message's topic.
    pub topic: Hex32,
    /// Its publisher.
    pub publisher: Hex32,
    /// The scheme the publisher signs under. A node that does not say is
    /// read as saying Ed25519.
    #[serde(default)]
    pub scheme: SchemeView,
    /// Its sequence number.
    pub sequence: u64,
    /// The hash of the publisher's message before it; 64 zeros for a
    /// first message.
    pub parent: Hex32,
    /// The publication time the message states, in milliseconds since
    /// the Unix epoch.
    pub timestamp_ms: u64,
    /// The message's bytes.
    pub payload_hex: HexBytes,
    /// The message's hash.
    pub hash: Hex32,
    /// Whether it was published on this node or handed over by a peer.
    pub origin: OriginView,
    /// The peer that handed it over; `None` for a local one.
    pub from: Option<Hex32>,
    /// What brought it.
    pub source: SourceView,
    /// Whether its position had been reported missing before it came.
    pub late: bool,
    /// The hash of the other message accepted for the same sequence
    /// number, if this one is the second.
    pub conflicts_with: Option<Hex32>,
    /// The epoch in which the node first accepted the message.
    pub first_epoch: u64,
}

/// One line of a stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StreamEvent {
    /// What the node reports of itself (`watch_status`).
    Status {
        /// The status.
        status: Box<StatusView>,
    },
    /// A message was accepted.
    Message(Box<MessageEvent>),
    /// Positions of a stream are missing.
    GapDetected {
        /// The notification's cursor.
        cursor: u64,
        /// The stream's topic.
        topic: Hex32,
        /// The stream's publisher.
        publisher: Hex32,
        /// The first missing sequence number.
        first: u64,
        /// The last.
        last: u64,
    },
    /// Messages came for positions reported missing.
    GapUpdated {
        /// The notification's cursor.
        cursor: u64,
        /// The stream's topic.
        topic: Hex32,
        /// The stream's publisher.
        publisher: Hex32,
        /// The range as it was reported: its first and last sequence
        /// number.
        before: [u64; 2],
        /// What is still missing of it, in ascending order; nothing if
        /// the gap is closed.
        after: Vec<[u64; 2]>,
        /// The parent-hash checks around the filled positions.
        chain: ChainCheckView,
    },
    /// A missing range was not recovered.
    GapUnrecoverable {
        /// The notification's cursor.
        cursor: u64,
        /// The stream's topic.
        topic: Hex32,
        /// The stream's publisher.
        publisher: Hex32,
        /// The first sequence number concerned.
        first: u64,
        /// The last.
        last: u64,
        /// Why.
        reason: ReasonView,
        /// Whether the node has stopped asking for the range.
        given_up: bool,
    },
    /// A message names a parent that is not what the node holds before
    /// it.
    ChainConflict {
        /// The notification's cursor.
        cursor: u64,
        /// The stream's topic.
        topic: Hex32,
        /// The stream's publisher.
        publisher: Hex32,
        /// The sequence number of the message.
        sequence: u64,
        /// The message's hash.
        message: Hex32,
        /// The parent it names; `None` is the zero parent of a first
        /// message.
        parent_claimed: Option<Hex32>,
        /// The hashes the node holds at the sequence number before it.
        predecessors: Vec<Hex32>,
    },
    /// The publisher signed two messages for one sequence number.
    Equivocation {
        /// The notification's cursor.
        cursor: u64,
        /// The stream's topic.
        topic: Hex32,
        /// The stream's publisher.
        publisher: Hex32,
        /// The sequence number.
        sequence: u64,
        /// The hash of the message accepted first.
        first: Hex32,
        /// The hash of the one accepted second.
        second: Hex32,
    },
    /// A catch-up round on a topic ended.
    CatchUpCompleted {
        /// The notification's cursor.
        cursor: u64,
        /// The topic.
        topic: Hex32,
        /// The epoch the round ran in.
        epoch: u64,
        /// How many peers were asked.
        asked: u8,
        /// How many of them answered.
        answered: u8,
    },
    /// The node entered frozen-snapshot mode. About the node: told on
    /// every stream, whatever topics it asked for.
    FrozenEntered {
        /// The notification's cursor.
        cursor: u64,
        /// The frozen epoch installed.
        epoch: u64,
        /// The digest of the snapshot the frozen epochs carry.
        snapshot_digest: Hex32,
        /// Whether that snapshot is the operator's pinned checkpoint.
        pinned: bool,
    },
    /// The node left frozen-snapshot mode: it installed an epoch the
    /// chain gave. Told on every stream.
    FrozenLeft {
        /// The notification's cursor.
        cursor: u64,
        /// The epoch installed.
        epoch: u64,
    },
    /// The subscriber read more slowly than the node told: this many
    /// notifications were let go before it came for them. The stream
    /// goes on with the oldest the node still keeps.
    Lagged {
        /// How many notifications were missed.
        missed: u64,
    },
    /// A notification this version of the protocol has no line for.
    Unknown {
        /// The notification's cursor.
        cursor: u64,
    },
}

impl StreamEvent {
    /// The cursor of the notification the event tells; `None` for an
    /// event that is no notification (`status`, `lagged`).
    #[must_use]
    pub fn cursor(&self) -> Option<u64> {
        match self {
            Self::Status { .. } | Self::Lagged { .. } => None,
            Self::Message(message) => Some(message.cursor),
            Self::GapDetected { cursor, .. }
            | Self::GapUpdated { cursor, .. }
            | Self::GapUnrecoverable { cursor, .. }
            | Self::ChainConflict { cursor, .. }
            | Self::Equivocation { cursor, .. }
            | Self::CatchUpCompleted { cursor, .. }
            | Self::FrozenEntered { cursor, .. }
            | Self::FrozenLeft { cursor, .. }
            | Self::Unknown { cursor } => Some(*cursor),
        }
    }
}
