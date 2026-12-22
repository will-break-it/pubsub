//! The lines of the local interface: how a line is read off a
//! connection, how a request, an answer and a stream event are written
//! as one and read from one, and how the node's own values become the
//! values of the protocol.
//!
//! # Reading untrusted lines
//!
//! A line of a connection is input from outside the program.
//! [`LineReader`] keeps no more of it than the limit it is given and one
//! byte, whatever is sent. [`decode_request`] takes any bytes and gives a
//! [`Request`] or a refusal, and never panics: the bytes are first looked
//! at as JSON without anything being built from them, then read into
//! fields of fixed forms, and a list is refused as it grows past its
//! bound, not after.
//!
//! # What a refusal says
//!
//! A refusal names the fields of the protocol and what was expected of
//! them. It never repeats what the line held: a line that is no request
//! may be something else, sent by mistake.

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

use super::{
    code, ChainCheckView, ChainView, EpochLine, EvidenceView, FrozenView, GapView, Hex32, HexBytes,
    LinkStateView, LinkView, MessageEvent, OriginView, PhaseView, PolicyView, ReasonView,
    RecoveryView, Refusal, Request, RequestId, SourceView, StatusView, StreamEvent, TopicList,
    TopicView, MAX_ID_LEN,
};
use crate::cip::message::{self, DecodedMessage, MAX_PAYLOAD_LEN, ZERO_PARENT};
use crate::connection_state::LinkState;
use crate::crypto::{MessageHash, PublicKey};
use crate::epoch::ChainStatus;
use crate::message::{Message, SignedMessage};
use crate::peer::PeerId;
use crate::received::Origin;
use crate::recovery::{
    AppNotification, ChainCheck, Delivery, DeliverySource, EquivocationEvidence, GapEntry,
    PublishBlocked, SeqRange, StreamKey, UnrecoverableReason,
};
use crate::state::{CoreStatus, EpochPhase, PolicyKind, PublishRejection};
use crate::topic::TopicId;
use crate::wire::convert::{from_wire, to_wire};
use crate::wire::WireMessage;

use super::server::ShellStatus;

// ---- lines ---------------------------------------------------------------------------

/// What [`LineReader::next`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A whole line, without its newline.
    Complete(Vec<u8>),
    /// More bytes than the limit before any newline. The rest of the
    /// line was not read.
    TooLong,
    /// The other side wrote no further whole line: the connection ended,
    /// at once or after bytes that no newline followed.
    End,
}

/// Reads the lines of a connection, each within a limit.
pub struct LineReader<R> {
    inner: BufReader<R>,
    /// What was taken from the connection of a line whose end has not
    /// come yet. Kept here and not in a call of [`next`](Self::next), so
    /// that a call that is dropped loses nothing of the line.
    partial: Vec<u8>,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    /// A reader of the lines of `inner`.
    pub fn new(inner: R) -> Self {
        Self {
            inner: BufReader::new(inner),
            partial: Vec::new(),
        }
    }

    /// The next line, if it is no longer than `limit` bytes without its
    /// newline. No more than `limit` bytes and one are kept for it,
    /// whatever the other side sends, and no more is taken from the
    /// connection than that and what the reader takes at a time.
    ///
    /// A call may be dropped before it returns, as a deadline around it
    /// does: what it took of a line is kept, and the next call goes on
    /// with the same line.
    pub async fn next(&mut self, limit: usize) -> io::Result<Line> {
        let most = limit.saturating_add(1);
        loop {
            let room = most.saturating_sub(self.partial.len());
            if room == 0 {
                self.partial = Vec::new();
                return Ok(Line::TooLong);
            }
            let read = self.inner.fill_buf().await?;
            if read.is_empty() {
                // The end, at once or after bytes that no newline
                // followed.
                self.partial = Vec::new();
                return Ok(Line::End);
            }
            let within = read.get(..room).unwrap_or(read);
            if let Some(at) = within.iter().position(|byte| *byte == b'\n') {
                self.partial
                    .extend_from_slice(within.get(..at).unwrap_or(within));
                self.inner.consume(at.saturating_add(1));
                return Ok(Line::Complete(std::mem::take(&mut self.partial)));
            }
            let taken = within.len();
            self.partial.extend_from_slice(within);
            self.inner.consume(taken);
        }
    }

    /// Resolves when the other side has closed its end, or the
    /// connection failed. What it sends until then is read and dropped.
    pub async fn closed(&mut self) {
        let mut dropped = [0u8; 256];
        loop {
            match self.inner.read(&mut dropped).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }
}

/// `value` as one line of JSON, without a newline.
fn to_line<T: Serialize>(value: &T) -> String {
    // The values of the protocol are structures of numbers, texts and
    // lists, whose serialisation cannot fail. Were one to, the line says
    // so in the protocol's own terms and nothing panics.
    serde_json::to_string(value).unwrap_or_else(|_| {
        r#"{"ok":false,"code":"internal","message":"the answer could not be written"}"#.to_owned()
    })
}

// ---- requests ------------------------------------------------------------------------

/// A request as its line states it: every field any command takes, each
/// in its form.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    #[serde(default)]
    cmd: Option<String>,
    // Read apart, by [`IdOnly`], so that a request with another fault
    // still has its answer named. Here it is only let through.
    #[serde(default)]
    #[allow(dead_code, reason = "the field is accepted here and read by `IdOnly`")]
    id: Option<IgnoredAny>,
    #[serde(default)]
    topic: Option<Hex32>,
    #[serde(default)]
    payload_hex: Option<HexBytes>,
    #[serde(default)]
    publisher: Option<Hex32>,
    #[serde(default)]
    message_hex: Option<HexBytes>,
    #[serde(default)]
    topics: Option<TopicList>,
    #[serde(default)]
    after: Option<u64>,
    #[serde(default)]
    sequence: Option<u64>,
    #[serde(default)]
    first: Option<u64>,
    #[serde(default)]
    last: Option<u64>,
}

impl RawRequest {
    /// Whether every field a command could take was taken.
    fn is_spent(&self) -> bool {
        self.topic.is_none()
            && self.payload_hex.is_none()
            && self.publisher.is_none()
            && self.message_hex.is_none()
            && self.topics.is_none()
            && self.after.is_none()
            && self.sequence.is_none()
            && self.first.is_none()
            && self.last.is_none()
    }
}

/// The `id` of a line, whatever else the line holds.
#[derive(Deserialize)]
struct IdOnly {
    #[serde(default)]
    id: Option<RequestId>,
}

/// The `cmd` of a line, whatever else the line holds.
#[derive(Deserialize)]
struct CommandOnly {
    #[serde(default)]
    cmd: Option<String>,
}

/// The commands of this version of the protocol, as a line names them.
const COMMANDS: [&str; 10] = [
    "hello",
    "status",
    "watch_status",
    "publish",
    "publish_signed",
    "subscribe",
    "gaps",
    "equivocation",
    "messages",
    "shutdown",
];

/// A request as it is written: the fields of its command, in the order
/// the protocol's page lists them.
#[derive(Serialize)]
struct RequestLine<'a> {
    cmd: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a RequestId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    topic: Option<Hex32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_hex: Option<&'a HexBytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    publisher: Option<Hex32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_hex: Option<&'a HexBytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    topics: Option<&'a TopicList>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last: Option<u64>,
}

/// `request` as a line, with `id` if the answer is to repeat one.
#[must_use]
pub fn encode_request(request: &Request, id: Option<&RequestId>) -> String {
    let mut line = RequestLine {
        cmd: request.command(),
        id,
        topic: None,
        payload_hex: None,
        publisher: None,
        message_hex: None,
        topics: None,
        after: None,
        sequence: None,
        first: None,
        last: None,
    };
    match request {
        Request::Hello | Request::Status | Request::WatchStatus | Request::Shutdown => {}
        Request::Publish {
            topic,
            payload,
            publisher,
        } => {
            line.topic = Some(*topic);
            line.payload_hex = Some(payload);
            line.publisher = *publisher;
        }
        Request::PublishSigned { message } => line.message_hex = Some(message),
        Request::Subscribe { topics, after } => {
            line.topics = (!topics.is_empty()).then_some(topics);
            line.after = *after;
        }
        Request::Gaps { topic, publisher } => {
            line.topic = Some(*topic);
            line.publisher = Some(*publisher);
        }
        Request::Equivocation {
            topic,
            publisher,
            sequence,
        } => {
            line.topic = Some(*topic);
            line.publisher = Some(*publisher);
            line.sequence = Some(*sequence);
        }
        Request::Messages {
            topic,
            publisher,
            range,
        } => {
            line.topic = Some(*topic);
            line.publisher = Some(*publisher);
            line.first = Some(range.first());
            line.last = Some(range.last());
        }
    }
    to_line(&line)
}

/// What a line of a connection is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// A request.
    Request {
        /// What the answer is to repeat.
        id: Option<RequestId>,
        /// The request.
        request: Request,
    },
    /// No request, and why.
    Refused {
        /// What the answer is to repeat, if the line said.
        id: Option<RequestId>,
        /// The answer.
        refusal: Refusal,
        /// Whether the connection ends with the answer: the line is not
        /// a JSON object, so what follows it cannot be taken for
        /// requests either.
        close: bool,
    },
}

/// The refusal of a line that is no request.
fn bad_request(message: impl Into<String>) -> Refusal {
    Refusal::new(code::BAD_REQUEST, message)
}

/// The refusal of a request for a command this version does not have.
fn no_such_command() -> Refusal {
    Refusal::new(code::UNKNOWN_COMMAND, "the interface has no such command")
}

/// What a reader's refusal of a line says, without what the line held.
///
/// The reader's sentences that repeat a value state the value first and
/// what was expected after a comma, so what is kept of such a sentence is
/// its part from the last ", expected" on, with the place in the line. A
/// sentence that begins with "expected" is one of the fixed sentences of
/// the protocol's own forms and is kept whole. A field the protocol does
/// not have is told as that, without its name. Any other sentence is not
/// passed on at all.
fn without_the_value(error: &serde_json::Error) -> String {
    const SEPARATOR: &str = ", expected ";
    let sentence = error.to_string();
    if sentence.starts_with("unknown field ") {
        return "the request has a field the protocol does not have".to_owned();
    }
    let expected = if sentence.starts_with("expected ") {
        Some(sentence.as_str())
    } else {
        sentence
            .rfind(SEPARATOR)
            .and_then(|at| sentence.get(at.saturating_add(2)..))
    };
    match expected {
        Some(expected) => format!("a field is not of its form: {expected}"),
        None => format!(
            "a field is stated twice or is not of its form, at column {}",
            error.column()
        ),
    }
}

/// Whether `line` is one JSON object and nothing else. Nothing is built
/// from the line to find out.
fn is_json_object(line: &[u8]) -> bool {
    let first = line.iter().find(|byte| !byte.is_ascii_whitespace());
    first == Some(&b'{') && serde_json::from_slice::<IgnoredAny>(line).is_ok()
}

/// Reads one line of a connection, without its newline, as a request.
/// Total: any bytes are a request or a refusal.
#[must_use]
pub fn decode_request(line: &[u8]) -> Decoded {
    if !is_json_object(line) {
        return Decoded::Refused {
            id: None,
            refusal: bad_request("the line is not a JSON object"),
            close: true,
        };
    }
    let refused = |id, refusal| Decoded::Refused {
        id,
        refusal,
        close: false,
    };
    let id = match serde_json::from_slice::<IdOnly>(line) {
        Ok(read) => read.id,
        Err(_) => {
            return refused(
                None,
                bad_request(format!(
                    "`id` is stated once, and is a text of at most {MAX_ID_LEN} bytes or an integer"
                )),
            )
        }
    };
    // The command is looked at before the other fields are: a line that
    // names a command this version does not have is told that, whatever
    // fields of a later version it carries. A `cmd` that cannot be read
    // here is refused by the reader below, with why.
    if let Ok(CommandOnly { cmd: Some(command) }) = serde_json::from_slice(line) {
        if !COMMANDS.contains(&command.as_str()) {
            return refused(id, no_such_command());
        }
    }
    let mut raw = match serde_json::from_slice::<RawRequest>(line) {
        Ok(raw) => raw,
        Err(error) => return refused(id, bad_request(without_the_value(&error))),
    };
    let Some(command) = raw.cmd.take() else {
        return refused(id, bad_request("`cmd` is missing"));
    };
    match request_of(&command, &mut raw) {
        Ok(request) if raw.is_spent() => Decoded::Request { id, request },
        Ok(request) => refused(
            id,
            bad_request(format!(
                "the request has a field that `{}` does not take",
                request.command()
            )),
        ),
        Err(refusal) => refused(id, refusal),
    }
}

/// The request of the command `command`, from the fields of `raw`, which
/// are taken out as they are used.
fn request_of(command: &str, raw: &mut RawRequest) -> Result<Request, Refusal> {
    fn need<T>(field: Option<T>, name: &str) -> Result<T, Refusal> {
        field.ok_or_else(|| bad_request(format!("`{name}` is missing")))
    }
    Ok(match command {
        "hello" => Request::Hello,
        "status" => Request::Status,
        "watch_status" => Request::WatchStatus,
        "shutdown" => Request::Shutdown,
        "publish" => Request::Publish {
            topic: need(raw.topic.take(), "topic")?,
            payload: need(raw.payload_hex.take(), "payload_hex")?,
            publisher: raw.publisher.take(),
        },
        "publish_signed" => Request::PublishSigned {
            message: need(raw.message_hex.take(), "message_hex")?,
        },
        "subscribe" => Request::Subscribe {
            topics: raw.topics.take().unwrap_or_default(),
            after: raw.after.take(),
        },
        "gaps" => Request::Gaps {
            topic: need(raw.topic.take(), "topic")?,
            publisher: need(raw.publisher.take(), "publisher")?,
        },
        "equivocation" => Request::Equivocation {
            topic: need(raw.topic.take(), "topic")?,
            publisher: need(raw.publisher.take(), "publisher")?,
            sequence: need(raw.sequence.take(), "sequence")?,
        },
        "messages" => {
            let topic = need(raw.topic.take(), "topic")?;
            let publisher = need(raw.publisher.take(), "publisher")?;
            let first = need(raw.first.take(), "first")?;
            let last = need(raw.last.take(), "last")?;
            Request::Messages {
                topic,
                publisher,
                range: SeqRange::new(first, last)
                    .ok_or_else(|| bad_request("`first` is above `last`"))?,
            }
        }
        _ => return Err(no_such_command()),
    })
}

// ---- answers --------------------------------------------------------------------------

/// The answer to a request, as a client reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply<T> {
    /// The `id` the request carried.
    pub id: Option<RequestId>,
    /// What the node answered.
    pub result: Result<T, Refusal>,
}

/// The line of an answer that grants a request: `"ok":true`, the
/// request's `id` if it had one, and the fields of `body`.
#[must_use]
pub fn encode_ok<T: Serialize>(id: Option<&RequestId>, body: &T) -> String {
    let mut line = String::from(r#"{"ok":true"#);
    append(&mut line, id, body);
    line
}

/// The line of an answer that refuses a request.
#[must_use]
pub fn encode_refusal(id: Option<&RequestId>, refusal: &Refusal) -> String {
    let mut line = String::from(r#"{"ok":false"#);
    append(&mut line, id, refusal);
    line
}

/// Ends the object `line` began with the `id` and the fields of `body`,
/// which is written as an object of its own.
fn append<T: Serialize>(line: &mut String, id: Option<&RequestId>, body: &T) {
    if let Some(id) = id {
        line.push_str(r#","id":"#);
        line.push_str(&to_line(id));
    }
    let body = to_line(body);
    // `{...}`: what is between the braces joins the object.
    let fields = body
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or("");
    if !fields.is_empty() {
        line.push(',');
        line.push_str(fields);
    }
    line.push('}');
}

/// Why a line the node wrote could not be read. Says nothing of what the
/// line held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The line is not an answer.
    #[error("the line is not an answer of the protocol")]
    NotAnAnswer,
    /// The answer grants the request, and its fields are not those of
    /// the answer that was expected.
    #[error("the answer does not have the fields of the answer expected")]
    UnexpectedBody,
    /// The line is not a stream event.
    #[error("the line is not a stream event of the protocol")]
    NotAnEvent,
}

/// The fields every answer has, whatever else it has.
#[derive(Deserialize)]
struct Head {
    ok: bool,
    #[serde(default)]
    id: Option<RequestId>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// Reads the line of an answer whose fields, if it grants the request,
/// are those of `T`.
pub fn decode_reply<T: DeserializeOwned>(line: &str) -> Result<Reply<T>, DecodeError> {
    let head: Head = serde_json::from_str(line).map_err(|_| DecodeError::NotAnAnswer)?;
    let result = if head.ok {
        Ok(serde_json::from_str::<T>(line).map_err(|_| DecodeError::UnexpectedBody)?)
    } else {
        Err(Refusal {
            code: head.code.ok_or(DecodeError::NotAnAnswer)?,
            message: head.message.unwrap_or_default(),
        })
    };
    Ok(Reply {
        id: head.id,
        result,
    })
}

/// The answer to a request to publish that the node refused: the code of
/// the refusal and a sentence for it.
#[must_use]
pub fn refusal_of(rejection: &PublishRejection) -> Refusal {
    let message = match rejection {
        PublishRejection::UnsupportedProfile => {
            "the node runs the prototype profile, which takes no such request".to_owned()
        }
        PublishRejection::NotParticipating => {
            "the node is in no dissemination epoch; ask again when its status says `running`"
                .to_owned()
        }
        PublishRejection::PayloadTooLarge { len, max } => {
            format!("the payload is {len} bytes; a message carries at most {max}")
        }
        PublishRejection::NoLocalKey => {
            "the node holds no key file for the publisher key the request names".to_owned()
        }
        PublishRejection::SigningFailed => {
            "signing the message failed; nothing was published".to_owned()
        }
        PublishRejection::Check(_) => {
            "the node's checks of a message refuse this one".to_owned()
        }
        PublishRejection::Blocked(PublishBlocked::CatchUpPending) => {
            "the node does not know the last message of this stream yet; ask again after the next `catch_up_completed` of the topic"
                .to_owned()
        }
        PublishRejection::Blocked(PublishBlocked::OwnEquivocation) => {
            "the stream holds messages under this key that the node cannot continue; asking again does not help"
                .to_owned()
        }
        PublishRejection::Blocked(PublishBlocked::SequenceExhausted) => {
            "the sequence numbers of this stream are used up".to_owned()
        }
        PublishRejection::InvalidSignature => "the message's signature does not verify".to_owned(),
        PublishRejection::SequenceConflict => {
            "the node holds two different messages at this sequence number and takes no third"
                .to_owned()
        }
        PublishRejection::NodeStopped => "the node has stopped".to_owned(),
    };
    Refusal::new(rejection.code(), message)
}

// ---- messages in their CBOR form -------------------------------------------------------

/// `message` in the CBOR form of the CIP; `None` for a message that has
/// none, which a node of the CIP profile never holds.
#[must_use]
pub fn message_to_cbor(message: &SignedMessage) -> Option<Vec<u8>> {
    match to_wire(&Message::Dissemination(message.clone())) {
        Ok(WireMessage::Dissemination(decoded)) => Some(decoded.encode()),
        _ => None,
    }
}

/// The message `bytes` are the CBOR form of, by the strict decoder every
/// message from a peer goes through. The signature is not verified
/// here: the node's message path does that.
pub fn message_from_cbor(bytes: &[u8]) -> Result<SignedMessage, Refusal> {
    let decoded: DecodedMessage = message::decode_cbor(bytes).map_err(|error| match error {
        message::MessageDecodeError::PayloadTooLarge { got, max } => Refusal::new(
            code::PAYLOAD_TOO_LARGE,
            format!("the payload is {got} bytes; a message carries at most {max}"),
        ),
        _ => bad_request("`message_hex` is not a message in its CBOR form"),
    })?;
    match from_wire(WireMessage::Dissemination(decoded)) {
        Ok(Message::Dissemination(signed)) => Ok(signed),
        _ => Err(bad_request(
            "`message_hex` is not a message in its CBOR form",
        )),
    }
}

/// The two messages of an equivocation, each in its CBOR form.
#[must_use]
pub fn evidence_view(evidence: &EquivocationEvidence) -> Option<EvidenceView> {
    Some(EvidenceView {
        first_hex: HexBytes(message_to_cbor(&evidence.first)?),
        second_hex: HexBytes(message_to_cbor(&evidence.second)?),
    })
}

/// A missing range as an answer states it.
#[must_use]
pub fn gap_view(gap: &GapEntry) -> GapView {
    GapView {
        first: gap.range.first(),
        last: gap.range.last(),
        declared: gap.declared,
        unrecoverable: gap.unrecoverable.map(reason_view),
    }
}

// ---- the stream ------------------------------------------------------------------------

/// The names of the events this version of the protocol knows.
const EVENTS: [&str; 12] = [
    "status",
    "message",
    "gap_detected",
    "gap_updated",
    "gap_unrecoverable",
    "chain_conflict",
    "equivocation",
    "catch_up_completed",
    "frozen_entered",
    "frozen_left",
    "lagged",
    "unknown",
];

/// `event` as a line.
#[must_use]
pub fn encode_event(event: &StreamEvent) -> String {
    to_line(event)
}

/// What every stream event states of itself.
#[derive(Deserialize)]
struct EventHead {
    event: String,
    #[serde(default)]
    cursor: Option<u64>,
}

/// Reads the line of a stream event. An event of a name this version
/// does not know is [`StreamEvent::Unknown`], with its cursor, so that a
/// reader of a later node's stream keeps its place.
pub fn decode_event(line: &str) -> Result<StreamEvent, DecodeError> {
    let head: EventHead = serde_json::from_str(line).map_err(|_| DecodeError::NotAnEvent)?;
    if EVENTS.contains(&head.event.as_str()) {
        serde_json::from_str(line).map_err(|_| DecodeError::NotAnEvent)
    } else {
        head.cursor
            .map(|cursor| StreamEvent::Unknown { cursor })
            .ok_or(DecodeError::NotAnEvent)
    }
}

fn hex32_of_topic(topic: &TopicId) -> Option<Hex32> {
    topic.id().copied().map(Hex32)
}

fn hex32_of_key(key: &PublicKey) -> Option<Hex32> {
    key.ed25519_bytes().copied().map(Hex32)
}

fn hex32_of_hash(hash: &MessageHash) -> Hex32 {
    Hex32(*hash.as_bytes())
}

/// The topic and the publisher of a stream, in their 32 bytes.
fn stream_view(stream: &StreamKey) -> Option<(Hex32, Hex32)> {
    Some((
        hex32_of_topic(&stream.topic)?,
        hex32_of_key(stream.publisher.as_public_key())?,
    ))
}

fn pair(range: SeqRange) -> [u64; 2] {
    [range.first(), range.last()]
}

const fn source_view(source: DeliverySource) -> SourceView {
    match source {
        DeliverySource::Publish => SourceView::Publish,
        DeliverySource::Dissemination => SourceView::Dissemination,
        DeliverySource::CatchUp => SourceView::CatchUp,
        DeliverySource::Recovery => SourceView::Recovery,
    }
}

const fn chain_check_view(check: ChainCheck) -> ChainCheckView {
    match check {
        ChainCheck::Verified => ChainCheckView::Verified,
        ChainCheck::Incomplete => ChainCheckView::Incomplete,
        ChainCheck::Conflict => ChainCheckView::Conflict,
    }
}

const fn reason_view(reason: UnrecoverableReason) -> ReasonView {
    match reason {
        UnrecoverableReason::NoPeerHadIt => ReasonView::NoPeerHadIt,
        UnrecoverableReason::NoPeers => ReasonView::NoPeers,
        UnrecoverableReason::PublisherNotAcceptable => ReasonView::PublisherNotAcceptable,
        UnrecoverableReason::BeyondBackfillWindow => ReasonView::BeyondBackfillWindow,
        UnrecoverableReason::HorizonPassed => ReasonView::HorizonPassed,
        UnrecoverableReason::TooManyGaps => ReasonView::TooManyGaps,
        UnrecoverableReason::TopicEnded => ReasonView::TopicEnded,
    }
}

/// The topic a notification is about; `None` for one about the node,
/// which every stream is told.
#[must_use]
pub fn topic_of(notification: &AppNotification) -> Option<&TopicId> {
    match notification {
        AppNotification::Delivered(delivery) => Some(&delivery.message.plain.topic),
        AppNotification::GapDetected { stream, .. }
        | AppNotification::GapUpdated { stream, .. }
        | AppNotification::GapUnrecoverable { stream, .. }
        | AppNotification::ChainConflict { stream, .. }
        | AppNotification::Equivocation { stream, .. } => Some(&stream.topic),
        AppNotification::CatchUpCompleted { topic, .. } => Some(topic),
        AppNotification::FrozenEntered { .. } | AppNotification::FrozenLeft { .. } => None,
    }
}

/// The notification with the cursor `cursor` as the stream tells it:
/// every field of it, each under the protocol's name.
///
/// A notification the protocol has no line for is
/// [`StreamEvent::Unknown`] with its cursor: one about a topic that is
/// not a 32-byte identifier or a key that is not 32 bytes, which a node
/// of the CIP profile tells none of.
#[must_use]
pub fn render(cursor: u64, notification: &AppNotification) -> StreamEvent {
    rendered(cursor, notification).unwrap_or(StreamEvent::Unknown { cursor })
}

/// A delivery as the stream tells it.
fn message_event(cursor: u64, delivery: &Delivery) -> Option<MessageEvent> {
    let plain = &delivery.message.plain;
    let (origin, from) = match &delivery.origin {
        Origin::Local => (OriginView::Local, None),
        Origin::Peer(peer) => (OriginView::Peer, Some(hex32_of_key(peer.as_public_key())?)),
    };
    Some(MessageEvent {
        cursor,
        topic: hex32_of_topic(&plain.topic)?,
        publisher: hex32_of_key(plain.publisher_id.as_public_key())?,
        scheme: plain.scheme.into(),
        sequence: plain.sequence,
        parent: plain
            .parent_hash
            .as_ref()
            .map_or(Hex32(ZERO_PARENT), hex32_of_hash),
        timestamp_ms: plain.timestamp.as_millis(),
        payload_hex: HexBytes(plain.payload.opaque_bytes().into_owned()),
        hash: hex32_of_hash(&delivery.hash),
        origin,
        from,
        source: source_view(delivery.source),
        late: delivery.late,
        conflicts_with: delivery.conflicts_with.as_ref().map(hex32_of_hash),
        first_epoch: delivery.first_epoch.get(),
    })
}

#[allow(clippy::too_many_lines)] // One arm for each notification.
fn rendered(cursor: u64, notification: &AppNotification) -> Option<StreamEvent> {
    Some(match notification {
        AppNotification::Delivered(delivery) => {
            StreamEvent::Message(Box::new(message_event(cursor, delivery)?))
        }
        AppNotification::GapDetected { stream, range } => {
            let (topic, publisher) = stream_view(stream)?;
            StreamEvent::GapDetected {
                cursor,
                topic,
                publisher,
                first: range.first(),
                last: range.last(),
            }
        }
        AppNotification::GapUpdated {
            stream,
            before,
            after,
            chain,
        } => {
            let (topic, publisher) = stream_view(stream)?;
            StreamEvent::GapUpdated {
                cursor,
                topic,
                publisher,
                before: pair(*before),
                after: after.iter().copied().map(pair).collect(),
                chain: chain_check_view(*chain),
            }
        }
        AppNotification::GapUnrecoverable {
            stream,
            range,
            reason,
            given_up,
        } => {
            let (topic, publisher) = stream_view(stream)?;
            StreamEvent::GapUnrecoverable {
                cursor,
                topic,
                publisher,
                first: range.first(),
                last: range.last(),
                reason: reason_view(*reason),
                given_up: *given_up,
            }
        }
        AppNotification::ChainConflict {
            stream,
            sequence,
            message,
            parent_claimed,
            predecessors,
        } => {
            let (topic, publisher) = stream_view(stream)?;
            StreamEvent::ChainConflict {
                cursor,
                topic,
                publisher,
                sequence: *sequence,
                message: hex32_of_hash(message),
                parent_claimed: parent_claimed.as_ref().map(hex32_of_hash),
                predecessors: predecessors.iter().map(hex32_of_hash).collect(),
            }
        }
        AppNotification::Equivocation {
            stream,
            sequence,
            first,
            second,
        } => {
            let (topic, publisher) = stream_view(stream)?;
            StreamEvent::Equivocation {
                cursor,
                topic,
                publisher,
                sequence: *sequence,
                first: hex32_of_hash(first),
                second: hex32_of_hash(second),
            }
        }
        AppNotification::CatchUpCompleted {
            topic,
            epoch,
            asked,
            answered,
        } => StreamEvent::CatchUpCompleted {
            cursor,
            topic: hex32_of_topic(topic)?,
            epoch: epoch.get(),
            asked: *asked,
            answered: *answered,
        },
        AppNotification::FrozenEntered {
            epoch,
            snapshot_digest,
            pinned,
        } => StreamEvent::FrozenEntered {
            cursor,
            epoch: epoch.get(),
            snapshot_digest: Hex32(*snapshot_digest),
            pinned: *pinned,
        },
        AppNotification::FrozenLeft { epoch } => StreamEvent::FrozenLeft {
            cursor,
            epoch: epoch.get(),
        },
    })
}

// ---- the status ------------------------------------------------------------------------

fn wide(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// What the interface shows of a node: what its state reports (`core`),
/// what the process around it knows (`shell`), the topics a catch-up
/// round has ended on (`caught_up`), and the digest of the deployment
/// profile it was configured with.
///
/// While the process says that it is starting and the node has
/// installed no epoch, the phase shown is `starting`. A topic that is
/// not a 32-byte identifier and a key that is not 32 bytes are left out;
/// a node of the CIP profile has neither.
#[must_use]
pub fn status_view(
    core: &CoreStatus,
    shell: &ShellStatus,
    caught_up: &BTreeSet<TopicId>,
    profile_digest: [u8; 32],
) -> StatusView {
    let peer = |peer: &PeerId| hex32_of_key(peer.as_public_key());
    let phase = match core.phase {
        EpochPhase::Idle if shell.starting => PhaseView::Starting,
        EpochPhase::Idle => PhaseView::Idle,
        EpochPhase::Running => PhaseView::Running,
        EpochPhase::Overrun { .. } => PhaseView::Overrun,
        EpochPhase::Stopped { .. } => PhaseView::Stopped,
    };
    let chain = core.chain.as_ref().map(|chain| match chain {
        ChainStatus::Healthy { .. } => ChainView::Healthy,
        ChainStatus::Unavailable { .. } => ChainView::Unavailable,
        ChainStatus::DeepRollback { .. } => ChainView::DeepRollback,
        ChainStatus::ParameterUnreadable { .. } => ChainView::ParameterUnreadable,
        ChainStatus::ScheduleInconsistent { .. } => ChainView::ScheduleInconsistent,
        ChainStatus::SnapshotDiverged { .. } => ChainView::SnapshotDiverged,
    });
    let horizon_height = match &core.chain {
        Some(ChainStatus::Healthy { horizon }) => Some(horizon.height),
        _ => None,
    };
    let topics = core
        .topics
        .iter()
        .filter_map(|topic| {
            Some(TopicView {
                topic: hex32_of_topic(&topic.topic)?,
                members: wide(topic.members),
                bucket_count: wide(topic.bucket_count),
                population_in_range: topic.population_in_range,
                policy: match topic.policy {
                    PolicyKind::Open => PolicyView::Open,
                    PolicyKind::Restricted => PolicyView::Restricted,
                },
                retention: topic.retention,
                links: topic
                    .links
                    .iter()
                    .filter_map(|link| {
                        Some(LinkView {
                            peer: peer(&link.peer)?,
                            state: match link.state {
                                LinkState::AwaitingAccept => LinkStateView::AwaitingAccept,
                                LinkState::Active => LinkStateView::Active,
                            },
                        })
                    })
                    .collect(),
                admissions_granted: wide(topic.admissions_granted),
                revoked: topic.revoked.iter().filter_map(hex32_of_key).collect(),
                revoked_total: wide(topic.revoked_total),
                refused_messages: topic.refused_messages,
                refused_bytes: topic.refused_bytes,
            })
        })
        .collect();
    StatusView {
        node_id: peer(&core.node_id).unwrap_or(Hex32([0; 32])),
        phase,
        epoch: core.epoch.as_ref().map(|epoch| EpochLine {
            index: epoch.index.get(),
            start_slot: epoch.start_slot.0,
            end_slot: epoch.end_slot.0,
            eta: HexBytes(epoch.randomness.as_bytes().to_vec()),
            snapshot_digest: Hex32(epoch.snapshot_digest),
        }),
        now_slot: core.now_slot.0,
        overrun_slots: core.overrun_slots,
        frozen: core.frozen.as_ref().map(|frozen| FrozenView {
            since_epoch: frozen.since_epoch.get(),
            pinned: frozen.pinned,
        }),
        chain,
        horizon_height,
        registered: core.registered,
        topics,
        recovery: core.recovery.as_ref().map(|recovery| RecoveryView {
            streams: wide(recovery.streams),
            cached_messages: wide(recovery.cached_messages),
            cached_bytes: recovery.cached_bytes,
            declared_gaps: wide(recovery.declared_gaps),
            outstanding_requests: wide(recovery.outstanding_requests),
            struck_peers: wide(recovery.struck_peers),
        }),
        listen: shell.listen.map(|listen| listen.to_string()),
        connected_peers: shell.connected_peers.iter().filter_map(peer).collect(),
        caught_up: caught_up.iter().filter_map(hex32_of_topic).collect(),
        profile_digest: Hex32(profile_digest),
        persistence_degraded: shell.persistence_degraded,
    }
}

/// The payload of a request to publish, if it is no longer than a
/// message carries: what the node is handed. Refused here, a payload
/// that is too long never reaches the node.
pub fn payload_of(payload: HexBytes) -> Result<Arc<[u8]>, Refusal> {
    if payload.0.len() > MAX_PAYLOAD_LEN {
        return Err(Refusal::new(
            code::PAYLOAD_TOO_LARGE,
            format!(
                "the payload is {} bytes; a message carries at most {MAX_PAYLOAD_LEN}",
                payload.0.len()
            ),
        ));
    }
    Ok(Arc::from(payload.0))
}

#[cfg(test)]
mod tests;
