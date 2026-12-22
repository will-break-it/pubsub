//! The recovery exchange: what a node asks a linked peer for the messages
//! it missed, and what the peer answers.
//!
//! There are two requests and an answer to each. A **catch-up request**
//! asks for the newest messages of a topic's publishers, a page of
//! publishers at a time; a **range request** asks for a range of one
//! publisher's sequence numbers. None of the four is signed. A request is
//! attributed to the authenticated session it arrives on, and what an
//! answer carries is authenticated by the publishers' signatures on the
//! messages inside it. An answer names neither topic nor publisher: it
//! echoes the request's identifier, and the requester knows what it asked.
//!
//! The module holds the four as the core has them ([`RecoveryMessage`],
//! with the identifiers and messages of the core) and as a session carries
//! them (the four bodies, with raw bytes), kinds 2 to 5 of the wire codec:
//!
//! ```cddl
//! catch_up_request  = [ request_id : uint
//!                     , epoch      : uint               ; the requester's epoch
//!                     , topic      : bytes .size 32
//!                     , after      : null / bytes .size 32 ]  ; publishers above this one
//! catch_up_response = [ request_id : uint
//!                     , status     : 0 / 1 / 2 / 3
//!                     , heads      : [* bytes .cbor message]
//!                     , next       : null / bytes .size 32 ]  ; present iff status = 1
//! range_request     = [ request_id : uint
//!                     , epoch      : uint
//!                     , topic      : bytes .size 32
//!                     , publisher  : bytes .size 32
//!                     , first      : uint               ; included
//!                     , last       : uint ]             ; included; last − first < 64
//! range_response    = [ request_id : uint
//!                     , status     : 0 / 1 / 2 / 3
//!                     , run        : [* bytes .cbor message]
//!                     , conflicts  : [* bytes .cbor message] ]
//! ; status: 0 complete, 1 partial, 2 empty, 3 busy
//! ; heads, run and conflicts are empty if status = 2 or 3
//! ```
//!
//! Each embedded message is a byte string that holds the message's own
//! encoding, the CIP's array of seven
//! ([`cip::message::encode_cbor`](crate::cip::message::encode_cbor)).
//!
//! # Limits
//!
//! They are part of the exchange, the same at both ends: a range request
//! names at most [`MAX_RANGE_LEN`] sequence numbers; `run` and `conflicts`
//! hold at most [`MAX_RUN_MESSAGES`] messages each and `heads` at most
//! [`MAX_HEAD_MESSAGES`]; an embedded message is at most
//! [`MAX_ENCODED_LEN_V2`] bytes, and those of one response
//! [`MAX_RESPONSE_BYTES`] together.
//!
//! The bodies' readers apply every one of them to bytes from a peer before
//! anything is allocated for what the bytes announce: a list is counted
//! against its limit at its head and given room for no more messages than
//! the bytes behind the head can hold, and a message is counted against
//! the response's limit before it is read. A response whose status says
//! that it carries nothing, empty or busy, is refused at the head of a
//! list that announces a message. A body that was built and not read is
//! held to the same rules by its `validate`, in the reader's order: a
//! body that breaks more than one is refused for the same one by both.

use super::{MAX_HEAD_MESSAGES, MAX_RANGE_LEN, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES};
use crate::cip::message::{self, DecodedMessage, MAX_ENCODED_LEN_V2, MAX_PAYLOAD_LEN};
use crate::cip::message_v2;
use crate::crypto::scheme::SignatureScheme;
use crate::epoch::EpochIndex;
use crate::message::{PublisherId, SignedMessage};
use crate::topic::TopicId;
use crate::wire::{
    head_len, write_array, write_bytes, write_null, write_uint, FrameClass, Reader, WireBody,
    WireError,
};

// ---- the values of the core ------------------------------------------------

/// What a response says of the request it answers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ResponseStatus {
    /// Everything asked for is in the response.
    Complete,
    /// The response holds a part of what was asked for. A catch-up
    /// response says where the next page begins, and may itself hold no
    /// message.
    Partial,
    /// The responder holds nothing of what was asked for. That is not
    /// proof that the messages do not exist.
    Empty,
    /// The requester's serving allowance does not cover an answer now.
    /// The response carries nothing; the same request may be sent again
    /// later.
    Busy,
}

impl ResponseStatus {
    /// The number the status is written as.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Complete => 0,
            Self::Partial => 1,
            Self::Empty => 2,
            Self::Busy => 3,
        }
    }

    /// Whether a response of this status may carry messages: a complete
    /// and a partial one. An empty one says the responder holds nothing,
    /// and a busy one that it does not answer now.
    #[must_use]
    pub const fn carries_messages(self) -> bool {
        matches!(self, Self::Complete | Self::Partial)
    }

    /// The status written as `byte`, if there is one.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Complete),
            1 => Some(Self::Partial),
            2 => Some(Self::Empty),
            3 => Some(Self::Busy),
            _ => None,
        }
    }
}

/// A request for the newest messages of a topic's publishers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatchUpRequest {
    /// Chosen by the requester; the response carries it back.
    pub request_id: u64,
    /// The dissemination epoch the requester is in.
    pub epoch: EpochIndex,
    /// The topic.
    pub topic: TopicId,
    /// Where the page begins: the publishers whose keys are above this
    /// one, in the order of their bytes. `None` begins at the lowest key.
    /// A bound, not a publisher: it need not be the key of anyone.
    pub after: Option<PublisherId>,
}

/// The answer to a [`CatchUpRequest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatchUpResponse {
    /// The identifier of the request this answers.
    pub request_id: u64,
    /// What the response says of the request.
    pub status: ResponseStatus,
    /// For each publisher of the page, in the order of their keys, the
    /// message the responder holds at the publisher's highest sequence
    /// number, or the two it holds there.
    pub heads: Vec<SignedMessage>,
    /// Where the next page begins, when the status is
    /// [`ResponseStatus::Partial`]; `None` otherwise. It is the last
    /// publisher the responder looked at for this page, whether the page
    /// holds its head or the responder passed it over. So it is above the
    /// request's `after` and at or above the publisher of the last head,
    /// not always equal to it, and it may come with no head at all. A
    /// bound like [`CatchUpRequest::after`]: it need not be the key of a
    /// publisher the responder serves or the requester knows.
    pub next: Option<PublisherId>,
}

impl CatchUpResponse {
    /// The answer to the request `request_id` that carries no message.
    #[must_use]
    pub const fn without_messages(request_id: u64, status: ResponseStatus) -> Self {
        Self {
            request_id,
            status,
            heads: Vec::new(),
            next: None,
        }
    }
}

/// A request for a range of one publisher's messages on a topic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangeRequest {
    /// Chosen by the requester; the response carries it back.
    pub request_id: u64,
    /// The dissemination epoch the requester is in.
    pub epoch: EpochIndex,
    /// The topic.
    pub topic: TopicId,
    /// The publisher.
    pub publisher: PublisherId,
    /// The lowest sequence number asked for.
    pub first: u64,
    /// The highest sequence number asked for: at least `first`, and less
    /// than [`MAX_RANGE_LEN`] above it.
    pub last: u64,
}

impl RangeRequest {
    /// Whether the range is one a request may name: `first` not above
    /// `last`, and at most [`MAX_RANGE_LEN`] sequence numbers.
    #[must_use]
    pub const fn is_well_formed(&self) -> bool {
        range_is_well_formed(self.first, self.last)
    }
}

/// The answer to a [`RangeRequest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangeResponse {
    /// The identifier of the request this answers.
    pub request_id: u64,
    /// What the response says of the request.
    pub status: ResponseStatus,
    /// Messages at consecutive sequence numbers, in ascending order, each
    /// naming the one before it as its parent.
    pub run: Vec<SignedMessage>,
    /// For the members of `run` at whose sequence number the responder
    /// holds a second content, that content, in ascending order of the
    /// sequence numbers.
    pub conflicts: Vec<SignedMessage>,
}

impl RangeResponse {
    /// The answer to the request `request_id` that carries no message.
    #[must_use]
    pub const fn without_messages(request_id: u64, status: ResponseStatus) -> Self {
        Self {
            request_id,
            status,
            run: Vec::new(),
            conflicts: Vec::new(),
        }
    }
}

/// One message of the recovery exchange, as the core holds it.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryMessage {
    /// A request for the newest messages of a topic's publishers.
    CatchUpRequest(CatchUpRequest),
    /// The answer to one.
    CatchUpResponse(CatchUpResponse),
    /// A request for a range of one publisher's messages.
    RangeRequest(RangeRequest),
    /// The answer to one.
    RangeResponse(RangeResponse),
}

/// Whether `first..=last` is a range a request may name.
const fn range_is_well_formed(first: u64, last: u64) -> bool {
    match last.checked_sub(first) {
        Some(above) => above < MAX_RANGE_LEN,
        None => false,
    }
}

// ---- sizes -----------------------------------------------------------------

/// The bytes of an encoded message that do not depend on its content: the
/// head of the array, three byte strings of 32 bytes and one of 64, each
/// behind a head of two bytes.
const FIXED_LEN: usize = 1 + 3 * 34 + 66;

/// The shortest encoded message: both integers and the length of an empty
/// payload in one byte each.
const SHORTEST_MESSAGE_LEN: usize = FIXED_LEN + 3;

/// The fewest bytes an embedded message takes in a list: the shortest
/// message behind the two-byte head of its byte string.
const SHORTEST_EMBEDDED_LEN: usize = 2 + SHORTEST_MESSAGE_LEN;

/// The length of the CIP encoding of a message under `scheme` with this
/// sequence number, this timestamp and a payload of `payload_len` bytes:
/// what [`DecodedMessage::encode`] would write, found without writing it.
fn encoded_len(
    scheme: SignatureScheme,
    sequence: u64,
    timestamp_ms: u64,
    payload_len: usize,
) -> usize {
    let payload_head = head_len(u64::try_from(payload_len).unwrap_or(u64::MAX));
    FIXED_LEN
        .saturating_add(message_v2::len_beyond_v1(scheme))
        .saturating_add(head_len(sequence))
        .saturating_add(head_len(timestamp_ms))
        .saturating_add(payload_head)
        .saturating_add(payload_len)
}

/// What a message counts for in a response: the length of its encoding,
/// which is the length of the byte string that embeds it.
pub(crate) fn embedded_size(message: &SignedMessage) -> u64 {
    let plain = &message.plain;
    let len = encoded_len(
        plain.scheme,
        plain.sequence,
        plain.timestamp.as_millis(),
        plain.payload.opaque_bytes().len(),
    );
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// [`embedded_size`] for a message as the wire holds it.
fn embedded_len(message: &DecodedMessage) -> usize {
    encoded_len(
        message.scheme,
        message.sequence,
        message.timestamp_ms,
        message.payload.len(),
    )
}

// ---- the bodies ------------------------------------------------------------

/// The field names of the bodies, as an error gives them.
const REQUEST_ID: &str = "request id";
const STATUS: &str = "status";
const MESSAGE: &str = "message";
const MESSAGES: &str = "embedded messages";

/// A catch-up request as the wire holds it, kind 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatchUpRequestBody {
    /// Chosen by the requester; the response carries it back.
    pub request_id: u64,
    /// The index of the dissemination epoch the requester is in.
    pub epoch: u64,
    /// The raw 32-byte topic identifier.
    pub topic: [u8; 32],
    /// The bound above which the page begins, or `None` for the lowest
    /// key: 32 bytes that need not be a key.
    pub after: Option<[u8; 32]>,
}

/// A catch-up response as the wire holds it, kind 3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatchUpResponseBody {
    /// The identifier of the request this answers.
    pub request_id: u64,
    /// What the response says of the request.
    pub status: ResponseStatus,
    /// The newest messages of the page's publishers. Their signatures
    /// were not verified.
    pub heads: Vec<DecodedMessage>,
    /// Where the next page begins: the last publisher the responder
    /// looked at, which is at or above the publisher of the last head and
    /// may come with no head at all. Present exactly when the status is
    /// [`ResponseStatus::Partial`].
    pub next: Option<[u8; 32]>,
}

/// A range request as the wire holds it, kind 4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeRequestBody {
    /// Chosen by the requester; the response carries it back.
    pub request_id: u64,
    /// The index of the dissemination epoch the requester is in.
    pub epoch: u64,
    /// The raw 32-byte topic identifier.
    pub topic: [u8; 32],
    /// The raw 32-byte key of the publisher. It was not checked to be a
    /// key.
    pub publisher: [u8; 32],
    /// The lowest sequence number asked for.
    pub first: u64,
    /// The highest sequence number asked for.
    pub last: u64,
}

/// A range response as the wire holds it, kind 5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeResponseBody {
    /// The identifier of the request this answers.
    pub request_id: u64,
    /// What the response says of the request.
    pub status: ResponseStatus,
    /// The run of messages. Their signatures were not verified, nor that
    /// they are consecutive.
    pub run: Vec<DecodedMessage>,
    /// The second contents at sequence numbers of the run.
    pub conflicts: Vec<DecodedMessage>,
}

impl CatchUpRequestBody {
    /// The number of fields of the body.
    const FIELDS: usize = 4;
}

impl CatchUpResponseBody {
    /// The number of fields of the body.
    const FIELDS: usize = 4;

    /// Whether [`decode`](crate::wire::decode) would accept the body back:
    /// at most [`MAX_HEAD_MESSAGES`] heads, and none unless the status
    /// [carries messages](ResponseStatus::carries_messages); each at most
    /// [`MAX_ENCODED_LEN_V2`] bytes encoded and with a payload within the
    /// limit, together at most [`MAX_RESPONSE_BYTES`]; and `next` present
    /// exactly when the status is [`ResponseStatus::Partial`]. The error
    /// is the one the body's reader has for the encoding.
    pub fn validate(&self) -> Result<(), WireError> {
        let mut total = 0;
        MessageList::heads(self.status).check(&self.heads, &mut total)?;
        check_next(self.status, self.next.is_some())
    }
}

impl RangeRequestBody {
    /// The number of fields of the body.
    const FIELDS: usize = 6;

    /// Whether [`decode`](crate::wire::decode) would accept the body back:
    /// `first` not above `last`, and at most [`MAX_RANGE_LEN`] sequence
    /// numbers.
    pub fn validate(&self) -> Result<(), WireError> {
        if range_is_well_formed(self.first, self.last) {
            Ok(())
        } else {
            Err(WireError::BadValue { field: "last" })
        }
    }
}

impl RangeResponseBody {
    /// The number of fields of the body.
    const FIELDS: usize = 4;

    /// Whether [`decode`](crate::wire::decode) would accept the body back:
    /// at most [`MAX_RUN_MESSAGES`] messages in the run and as many
    /// conflicts, and none unless the status
    /// [carries messages](ResponseStatus::carries_messages); each at most
    /// [`MAX_ENCODED_LEN_V2`] bytes encoded and with a payload within the
    /// limit, together at most [`MAX_RESPONSE_BYTES`]. The error is the
    /// one the body's reader has for the encoding.
    pub fn validate(&self) -> Result<(), WireError> {
        let mut total = 0;
        MessageList::run(self.status).check(&self.run, &mut total)?;
        MessageList::conflicts(self.status).check(&self.conflicts, &mut total)
    }
}

/// `next` is present exactly in a partial response.
fn check_next(status: ResponseStatus, present: bool) -> Result<(), WireError> {
    if present == (status == ResponseStatus::Partial) {
        Ok(())
    } else {
        Err(WireError::BadValue { field: "next" })
    }
}

/// A list of embedded messages of a response: the name an error gives
/// it, the most messages it may hold, and the status of its response.
///
/// [`check`](Self::check) holds a list that was built to the rules, and
/// [`read`](Self::read) one that came from a peer. Both apply them in one
/// order, so that a list that breaks more than one is refused for the
/// same one by both:
///
/// 1. the number of messages against the list's limit;
/// 2. a list of a response that carries nothing holds no message;
/// 3. for each message in turn, the length of its encoding against
///    [`MAX_ENCODED_LEN_V2`]; the bytes of the response so far against
///    [`MAX_RESPONSE_BYTES`]; then what the CIP's decoder requires of
///    the message, of which a message that was built can break one
///    rule, the length of its payload.
#[derive(Clone, Copy)]
struct MessageList {
    field: &'static str,
    limit: usize,
    status: ResponseStatus,
}

impl MessageList {
    /// The heads of a catch-up response of this status.
    const fn heads(status: ResponseStatus) -> Self {
        Self {
            field: "heads",
            limit: MAX_HEAD_MESSAGES,
            status,
        }
    }

    /// The run of a range response of this status.
    const fn run(status: ResponseStatus) -> Self {
        Self {
            field: "run",
            limit: MAX_RUN_MESSAGES,
            status,
        }
    }

    /// The conflicts of a range response of this status.
    const fn conflicts(status: ResponseStatus) -> Self {
        Self {
            field: "conflicts",
            limit: MAX_RUN_MESSAGES,
            status,
        }
    }

    /// The first two rules, of a list of `count` messages.
    fn check_count(self, count: usize) -> Result<(), WireError> {
        if count > self.limit {
            return Err(WireError::TooLarge {
                field: self.field,
                limit: self.limit,
                got: count,
            });
        }
        if count > 0 && !self.status.carries_messages() {
            return Err(WireError::BadValue { field: STATUS });
        }
        Ok(())
    }

    /// The rules, of a list that was built. `total` carries the encoded
    /// bytes of the response from one list to the next.
    fn check(self, messages: &[DecodedMessage], total: &mut usize) -> Result<(), WireError> {
        self.check_count(messages.len())?;
        for message in messages {
            let len = embedded_len(message);
            if len > MAX_ENCODED_LEN_V2 {
                return Err(WireError::TooLarge {
                    field: MESSAGE,
                    limit: MAX_ENCODED_LEN_V2,
                    got: len,
                });
            }
            count_towards_response(total, len)?;
            if message.payload.len() > MAX_PAYLOAD_LEN {
                return Err(WireError::TooLarge {
                    field: "payload",
                    limit: MAX_PAYLOAD_LEN,
                    got: message.payload.len(),
                });
            }
        }
        Ok(())
    }

    /// Reads the list. `total` carries the encoded bytes of the response
    /// from one list to the next.
    ///
    /// Each rule is applied before anything is allocated for what it is
    /// about: the first two at the head of the list, whatever follows
    /// it; the length a message's byte string announces before the bytes
    /// are looked for; the bytes of the response before the message is
    /// read by the CIP's decoder. The list is given room for as many
    /// messages as the head announces, or as the bytes behind it can
    /// hold if that is fewer: no message is shorter than
    /// [`SHORTEST_EMBEDDED_LEN`] bytes, so a list that is read to its end
    /// never needs more.
    fn read(
        self,
        reader: &mut Reader<'_>,
        total: &mut usize,
    ) -> Result<Vec<DecodedMessage>, WireError> {
        let announced = reader.array_up_to(self.field, self.limit)?;
        self.check_count(announced)?;
        let room = announced.min(reader.remaining() / SHORTEST_EMBEDDED_LEN);
        let mut messages = Vec::with_capacity(room);
        for _ in 0..announced {
            let bytes = reader.bytes_up_to(MESSAGE, MAX_ENCODED_LEN_V2)?;
            count_towards_response(total, bytes.len())?;
            messages.push(message::decode_cbor(bytes)?);
        }
        Ok(messages)
    }
}

/// Adds the length of one embedded message to the bytes of its response,
/// and refuses the response once they exceed [`MAX_RESPONSE_BYTES`].
fn count_towards_response(total: &mut usize, len: usize) -> Result<(), WireError> {
    *total = total.saturating_add(len);
    if *total > MAX_RESPONSE_BYTES {
        return Err(WireError::TooLarge {
            field: MESSAGES,
            limit: MAX_RESPONSE_BYTES,
            got: *total,
        });
    }
    Ok(())
}

/// Appends a list of embedded messages: the head of the array, and each
/// message's own encoding as a byte string.
fn write_messages(out: &mut Vec<u8>, messages: &[DecodedMessage]) {
    write_array(out, messages.len());
    for message in messages {
        write_bytes(out, &message.encode());
    }
}

/// Appends a field that may be absent: the 32 bytes, or `null`.
fn write_optional(out: &mut Vec<u8>, bytes: Option<&[u8; 32]>) {
    match bytes {
        Some(bytes) => write_bytes(out, bytes),
        None => write_null(out),
    }
}

/// Reads the status of a response.
fn read_status(reader: &mut Reader<'_>) -> Result<ResponseStatus, WireError> {
    u8::try_from(reader.uint(STATUS)?)
        .ok()
        .and_then(ResponseStatus::from_byte)
        .ok_or(WireError::BadValue { field: STATUS })
}

impl WireBody for CatchUpRequestBody {
    const KIND: u64 = 2;
    const CLASS: FrameClass = FrameClass::RecoveryRequest;

    fn encode_body(&self, out: &mut Vec<u8>) {
        write_array(out, Self::FIELDS);
        write_uint(out, self.request_id);
        write_uint(out, self.epoch);
        write_bytes(out, &self.topic);
        write_optional(out, self.after.as_ref());
    }

    fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(body);
        reader.array("catch-up request", Self::FIELDS)?;
        let request_id = reader.uint(REQUEST_ID)?;
        let epoch = reader.uint("epoch")?;
        let topic = reader.bytes("topic")?;
        let after = reader.null_or_bytes("after")?;
        reader.end()?;
        Ok(Self {
            request_id,
            epoch,
            topic,
            after,
        })
    }
}

impl WireBody for CatchUpResponseBody {
    const KIND: u64 = 3;
    const CLASS: FrameClass = FrameClass::RecoveryResponse;

    /// The lists are written whatever they hold;
    /// [`decode_body`](Self::decode_body) and
    /// [`validate`](Self::validate) are where the limits are applied.
    fn encode_body(&self, out: &mut Vec<u8>) {
        write_array(out, Self::FIELDS);
        write_uint(out, self.request_id);
        write_uint(out, u64::from(self.status.byte()));
        write_messages(out, &self.heads);
        write_optional(out, self.next.as_ref());
    }

    fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(body);
        reader.array("catch-up response", Self::FIELDS)?;
        let request_id = reader.uint(REQUEST_ID)?;
        let status = read_status(&mut reader)?;
        let mut total = 0;
        let heads = MessageList::heads(status).read(&mut reader, &mut total)?;
        let next = reader.null_or_bytes("next")?;
        reader.end()?;
        check_next(status, next.is_some())?;
        Ok(Self {
            request_id,
            status,
            heads,
            next,
        })
    }
}

impl WireBody for RangeRequestBody {
    const KIND: u64 = 4;
    const CLASS: FrameClass = FrameClass::RecoveryRequest;

    /// The range is written whatever it is;
    /// [`decode_body`](Self::decode_body) and
    /// [`validate`](Self::validate) are where it is checked.
    fn encode_body(&self, out: &mut Vec<u8>) {
        write_array(out, Self::FIELDS);
        write_uint(out, self.request_id);
        write_uint(out, self.epoch);
        write_bytes(out, &self.topic);
        write_bytes(out, &self.publisher);
        write_uint(out, self.first);
        write_uint(out, self.last);
    }

    fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(body);
        reader.array("range request", Self::FIELDS)?;
        let request_id = reader.uint(REQUEST_ID)?;
        let epoch = reader.uint("epoch")?;
        let topic = reader.bytes("topic")?;
        let publisher = reader.bytes("publisher")?;
        let first = reader.uint("first")?;
        let last = reader.uint("last")?;
        reader.end()?;
        let request = Self {
            request_id,
            epoch,
            topic,
            publisher,
            first,
            last,
        };
        request.validate()?;
        Ok(request)
    }
}

impl WireBody for RangeResponseBody {
    const KIND: u64 = 5;
    const CLASS: FrameClass = FrameClass::RecoveryResponse;

    /// The lists are written whatever they hold;
    /// [`decode_body`](Self::decode_body) and
    /// [`validate`](Self::validate) are where the limits are applied.
    fn encode_body(&self, out: &mut Vec<u8>) {
        write_array(out, Self::FIELDS);
        write_uint(out, self.request_id);
        write_uint(out, u64::from(self.status.byte()));
        write_messages(out, &self.run);
        write_messages(out, &self.conflicts);
    }

    fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(body);
        reader.array("range response", Self::FIELDS)?;
        let request_id = reader.uint(REQUEST_ID)?;
        let status = read_status(&mut reader)?;
        let mut total = 0;
        let run = MessageList::run(status).read(&mut reader, &mut total)?;
        let conflicts = MessageList::conflicts(status).read(&mut reader, &mut total)?;
        reader.end()?;
        Ok(Self {
            request_id,
            status,
            run,
            conflicts,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use proptest::prelude::*;
    use proptest::sample::Index;
    use sha2::{Digest, Sha256};

    use super::{
        embedded_len, embedded_size, CatchUpRequestBody, CatchUpResponseBody, RangeRequest,
        RangeRequestBody, RangeResponseBody, ResponseStatus, SHORTEST_EMBEDDED_LEN,
        SHORTEST_MESSAGE_LEN,
    };
    use crate::cip::message::{DecodedMessage, MAX_ENCODED_LEN_V2, MAX_PAYLOAD_LEN};
    use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
    use crate::crypto::scheme::SignatureScheme;
    use crate::crypto::{MessageHash, PublicKey, Timestamp, Verifier};
    use crate::epoch::EpochIndex;
    use crate::message::{Message, MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::profile::{CipProfile, DeploymentId, Profile};
    use crate::recovery::{
        MAX_HEAD_MESSAGES, MAX_HEAD_PUBLISHERS, MAX_RANGE_LEN, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES,
    };
    use crate::topic::TopicId;
    use crate::wire::convert::to_wire;
    use crate::wire::tests::{
        any_dissemination, any_integer, array, bytes_of, bytes_with, counting, dissemination_items,
        head, head_of_width, unhex, Item, ARRAY, BODY, BYTES, KEY_1, MAP, NEGATIVE, SEED_1, SIMPLE,
        TAG, TEXT, UNSIGNED,
    };
    use crate::wire::{decode, encode, Decoded, FrameClass, WireBody, WireError, WireMessage};

    // ---- a reference encoder, written from the layouts and not from the code ----

    /// The items of the four bodies, each behind the envelope and its
    /// kind. The status is the number the layout gives it, not
    /// `ResponseStatus::byte`.
    pub(crate) mod recovery_items {
        use super::{
            bytes_of, dissemination_items, CatchUpRequestBody, CatchUpResponseBody, DecodedMessage,
            Item, RangeRequestBody, RangeResponseBody, ResponseStatus, BODY,
        };

        fn status(status: ResponseStatus) -> Item {
            Item::uint(match status {
                ResponseStatus::Complete => 0,
                ResponseStatus::Partial => 1,
                ResponseStatus::Empty => 2,
                ResponseStatus::Busy => 3,
            })
        }

        fn optional(bytes: Option<&[u8; 32]>) -> Item {
            bytes.map_or_else(Item::null, |bytes| Item::bytes(bytes))
        }

        /// A message as a response embeds it: a byte string that holds
        /// the CIP's array of seven.
        pub(crate) fn embedded(message: &DecodedMessage) -> Item {
            Item::bytes(&bytes_of(&dissemination_items(message)[BODY..]))
        }

        fn list(messages: &[DecodedMessage]) -> Vec<Item> {
            let mut items = vec![Item::array(messages.len() as u64)];
            items.extend(messages.iter().map(embedded));
            items
        }

        pub(crate) fn catch_up_request(body: &CatchUpRequestBody) -> Vec<Item> {
            vec![
                Item::array(2),
                Item::uint(2),
                Item::array(4),
                Item::uint(body.request_id),
                Item::uint(body.epoch),
                Item::bytes(&body.topic),
                optional(body.after.as_ref()),
            ]
        }

        pub(crate) fn catch_up_response(body: &CatchUpResponseBody) -> Vec<Item> {
            let mut items = vec![
                Item::array(2),
                Item::uint(3),
                Item::array(4),
                Item::uint(body.request_id),
                status(body.status),
            ];
            items.extend(list(&body.heads));
            items.push(optional(body.next.as_ref()));
            items
        }

        pub(crate) fn range_request(body: &RangeRequestBody) -> Vec<Item> {
            vec![
                Item::array(2),
                Item::uint(4),
                Item::array(6),
                Item::uint(body.request_id),
                Item::uint(body.epoch),
                Item::bytes(&body.topic),
                Item::bytes(&body.publisher),
                Item::uint(body.first),
                Item::uint(body.last),
            ]
        }

        pub(crate) fn range_response(body: &RangeResponseBody) -> Vec<Item> {
            let mut items = vec![
                Item::array(2),
                Item::uint(5),
                Item::array(4),
                Item::uint(body.request_id),
                status(body.status),
            ];
            items.extend(list(&body.run));
            items.extend(list(&body.conflicts));
            items
        }
    }

    use recovery_items::embedded;

    /// The places of the items of the bodies, counted from the envelope.
    const FIELDS: usize = 2;
    const FIRST_FIELD: usize = 3;
    /// The head of the first list of a response, and its first message.
    const FIRST_LIST: usize = 5;
    const FIRST_MESSAGE: usize = 6;

    fn items_of(message: &WireMessage) -> Vec<Item> {
        crate::wire::tests::items_of(message)
    }

    fn decoded(message: &WireMessage) -> Decoded {
        Decoded::Message(message.clone())
    }

    // ---- the vectors of the design ----

    const TOPIC_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    pub(crate) fn vector_topic() -> [u8; 32] {
        counting(0x00)
    }

    pub(crate) fn vector_publisher() -> [u8; 32] {
        array(KEY_1)
    }

    /// The four request vectors: the value, and its body in hexadecimal.
    pub(crate) fn request_vectors() -> Vec<(WireMessage, String)> {
        let topic = format!("5820{TOPIC_HEX}");
        let publisher = format!("5820{KEY_1}");
        vec![
            (
                WireMessage::CatchUpRequest(CatchUpRequestBody {
                    request_id: 7,
                    epoch: 12,
                    topic: vector_topic(),
                    after: None,
                }),
                format!("84070c{topic}f6"),
            ),
            (
                WireMessage::CatchUpRequest(CatchUpRequestBody {
                    request_id: 8,
                    epoch: 12,
                    topic: vector_topic(),
                    after: Some(vector_publisher()),
                }),
                format!("84080c{topic}{publisher}"),
            ),
            (
                WireMessage::RangeRequest(RangeRequestBody {
                    request_id: 9,
                    epoch: 12,
                    topic: vector_topic(),
                    publisher: vector_publisher(),
                    first: 1,
                    last: 2,
                }),
                format!("86090c{topic}{publisher}0102"),
            ),
            (
                WireMessage::RangeRequest(RangeRequestBody {
                    request_id: 1 << 32,
                    epoch: 300,
                    topic: vector_topic(),
                    publisher: vector_publisher(),
                    first: 1000,
                    last: 1063,
                }),
                format!("861b000000010000000019012c{topic}{publisher}1903e8190427"),
            ),
        ]
    }

    #[test]
    fn the_request_vectors_of_the_design() {
        let lengths = [38, 71, 73, 87];
        for ((message, body), len) in request_vectors().into_iter().zip(lengths) {
            let body = unhex(&body);
            assert_eq!(body.len(), len);
            let kind = u8::try_from(message.kind()).expect("a small kind");
            let expected = [vec![0x82, kind], body].concat();
            assert_eq!(encode(&message), expected, "{message:?}");
            assert_eq!(decode(&expected), Ok(decoded(&message)));
        }
    }

    #[test]
    fn the_two_response_vectors_without_a_message() {
        let empty = WireMessage::RangeResponse(RangeResponseBody {
            request_id: 9,
            status: ResponseStatus::Empty,
            run: vec![],
            conflicts: vec![],
        });
        let expected = unhex("82058409028080");
        assert_eq!(encode(&empty), expected);
        assert_eq!(decode(&expected), Ok(decoded(&empty)));

        let busy = WireMessage::CatchUpResponse(CatchUpResponseBody {
            request_id: 7,
            status: ResponseStatus::Busy,
            heads: vec![],
            next: None,
        });
        let expected = unhex("820384070380f6");
        assert_eq!(encode(&busy), expected);
        assert_eq!(decode(&expected), Ok(decoded(&busy)));
    }

    fn vector_profile() -> Profile {
        Profile::Cip(CipProfile {
            deployment: DeploymentId::from_script_hash([0xd1; DeploymentId::LEN]),
        })
    }

    /// A message of the chain vectors, signed by the publisher's key: the
    /// first test key of RFC 8032, whose signatures are the same on every
    /// run.
    fn chain_message(
        sequence: u64,
        parent: Option<&SignedMessage>,
        payload: &[u8],
    ) -> SignedMessage {
        let profile = vector_profile();
        let plain = PlainMessage {
            scheme: crate::SignatureScheme::Ed25519,
            topic: TopicId::from_id(vector_topic()),
            publisher_id: PublisherId::new(PublicKey::new(unhex(KEY_1))),
            parent_hash: parent.map(|parent| {
                profile
                    .message_hash(&parent.plain)
                    .expect("the parent has a CIP form")
            }),
            sequence,
            timestamp: Timestamp::from_millis(1_700_000_000_000 + sequence),
            payload: MessagePayload::Opaque(Arc::from(payload)),
        };
        profile
            .sign_message(&Ed25519Signer::from_seed(&array(SEED_1)), plain)
            .expect("the message has a CIP form")
    }

    /// `m1`, `m2` and `m1x` of the chain vectors.
    pub(crate) fn chain() -> [SignedMessage; 3] {
        let m0 = chain_message(0, None, b"m0");
        let m1 = chain_message(1, Some(&m0), b"m1");
        let m2 = chain_message(2, Some(&m1), b"m2");
        let m1x = chain_message(1, Some(&m0), b"m1x");
        [m1, m2, m1x]
    }

    pub(crate) fn on_the_wire(message: &SignedMessage) -> DecodedMessage {
        match to_wire(&Message::Dissemination(message.clone())) {
            Ok(WireMessage::Dissemination(message)) => message,
            other => panic!("a message of the CIP profile has an encoding, got {other:?}"),
        }
    }

    fn hash_hex(message: &SignedMessage) -> String {
        let hash: MessageHash = vector_profile()
            .message_hash(&message.plain)
            .expect("the message has a CIP form");
        hex::encode(hash.as_bytes())
    }

    #[test]
    fn the_chain_vectors_have_their_hashes_and_signatures_that_verify() {
        let [m1, m2, m1x] = chain();
        assert_eq!(
            [hash_hex(&m1), hash_hex(&m2), hash_hex(&m1x)],
            [
                "a14cd0e690bbfe1cf8729b4b0dfaa862544723747116be5a5bebe307f1172a4c",
                "c6279952e7b1173a0e83fee937a2bf37ae25536710bf4dced5774315a723528e",
                "f2b8dd0b03dc42f9ad2560f8a0ec5f89b571069caa178824d31ef3f12e8a6983",
            ],
        );
        let profile = vector_profile();
        for message in [&m1, &m2, &m1x] {
            let preimage = profile
                .message_preimage(&message.plain)
                .expect("the message has a CIP form");
            assert!(Ed25519Verifier
                .verify(
                    message.plain.publisher_id.as_public_key(),
                    &preimage,
                    &message.signature,
                )
                .is_ok());
        }
        // The signatures are pinned through the digests of the two
        // response vectors; this one is written out.
        assert_eq!(hex::encode(m1.signature.as_bytes()), M1_SIGNATURE);
        let m1 = on_the_wire(&m1);
        assert_eq!(m1.encode().len(), 182);
    }

    /// The signature of the first test key of RFC 8032 over `m1`.
    const M1_SIGNATURE: &str = "3892fe606d339125011b24cc6112f3d672e0682ede44f7209210a9344013ed53\
         5246a1b9d312c4810b7631d9a8f2cc4f611ebaf9c09a555a202f0e67c7c0a408";

    /// The two response vectors: `{ 9, complete, run [m1, m2], conflicts
    /// [m1x] }` and `{ 7, partial, heads [m2], next publisher }`.
    pub(crate) fn response_vectors() -> [WireMessage; 2] {
        let [m1, m2, m1x] = chain().map(|message| on_the_wire(&message));
        [
            WireMessage::RangeResponse(RangeResponseBody {
                request_id: 9,
                status: ResponseStatus::Complete,
                run: vec![m1, m2.clone()],
                conflicts: vec![m1x],
            }),
            WireMessage::CatchUpResponse(CatchUpResponseBody {
                request_id: 7,
                status: ResponseStatus::Partial,
                heads: vec![m2],
                next: Some(vector_publisher()),
            }),
        ]
    }

    /// The SHA-256 of the two response vectors' bodies, with the
    /// signatures of the publisher's key in the place of the filler the
    /// design computed its digests with. The lengths are the design's.
    const RANGE_RESPONSE_DIGEST: &str =
        "2a1273936d35f379bbbc07f562ad153cdf9a12bfa600e2967290142807daa577";
    const CATCH_UP_RESPONSE_DIGEST: &str =
        "b39d1a77a26bf9b6d1bb5924d475784f7c39f36e90f93b4e3dacb6bd2b396f11";

    #[test]
    fn the_response_vectors_with_real_signatures() {
        let pinned = [
            (558, RANGE_RESPONSE_DIGEST),
            (222, CATCH_UP_RESPONSE_DIGEST),
        ];
        for (message, (len, digest)) in response_vectors().into_iter().zip(pinned) {
            let bytes = encode(&message);
            let body = &bytes[2..];
            assert_eq!(body.len(), len);
            assert_eq!(hex::encode(Sha256::digest(body)), digest, "{len} bytes");
            // The bytes are those the layout gives, item by item.
            assert_eq!(bytes, bytes_of(&items_of(&message)));
            assert_eq!(decode(&bytes), Ok(decoded(&message)));
        }
    }

    /// The digests the design gives for the same two responses with 64
    /// bytes `aa` in the place of each signature.
    #[test]
    fn the_response_vectors_of_the_design_with_filler_signatures() {
        let filled = |mut message: DecodedMessage| {
            message.signature = vec![0xaa; 64];
            message
        };
        let pinned = [
            "ef69fa61010a3da7b4b7714d1a5c6040251b9e319fc298e8c94dab851ff2493a",
            "d60457fb198d461e3069df0db6554b5e647ec1ab211dc24dfe4e7206f870fe26",
        ];
        for (message, digest) in response_vectors().into_iter().zip(pinned) {
            let message = match message {
                WireMessage::RangeResponse(mut body) => {
                    body.run = body.run.into_iter().map(filled).collect();
                    body.conflicts = body.conflicts.into_iter().map(filled).collect();
                    WireMessage::RangeResponse(body)
                }
                WireMessage::CatchUpResponse(mut body) => {
                    body.heads = body.heads.into_iter().map(filled).collect();
                    WireMessage::CatchUpResponse(body)
                }
                other => other,
            };
            assert_eq!(hex::encode(Sha256::digest(&encode(&message)[2..])), digest);
        }
    }

    #[test]
    fn the_range_response_vector_item_by_item() {
        let [m1, m2, m1x] = chain().map(|message| on_the_wire(&message));
        let [range, _] = response_vectors();
        let embedded_bytes = |message: &DecodedMessage| {
            let encoded = message.encode();
            // Each is 182 or 183 bytes: a byte string with a two-byte head.
            [
                vec![0x58, u8::try_from(encoded.len()).expect("short")],
                encoded,
            ]
            .concat()
        };
        let expected = [
            unhex("8205"),
            unhex("84"),
            unhex("09"),
            unhex("00"),
            unhex("82"),
            embedded_bytes(&m1),
            embedded_bytes(&m2),
            unhex("81"),
            embedded_bytes(&m1x),
        ]
        .concat();
        assert_eq!(encode(&range), expected);
    }

    #[test]
    fn the_reference_encoder_reproduces_the_request_vectors() {
        for (message, body) in request_vectors() {
            assert_eq!(bytes_of(&items_of(&message))[2..], unhex(&body));
        }
    }

    // ---- kinds, classes, statuses ----

    #[test]
    fn the_bodies_have_their_kinds_and_classes() {
        let [range_response, catch_up_response] = response_vectors();
        let mut requests = request_vectors().into_iter().map(|(message, _)| message);
        let catch_up_request = requests.next().expect("the first vector");
        let range_request = requests.nth(1).expect("the third vector");
        for (message, kind, class) in [
            (catch_up_request, 2, FrameClass::RecoveryRequest),
            (catch_up_response, 3, FrameClass::RecoveryResponse),
            (range_request, 4, FrameClass::RecoveryRequest),
            (range_response, 5, FrameClass::RecoveryResponse),
        ] {
            assert_eq!(message.kind(), kind);
            assert_eq!(message.class(), class);
            assert_eq!(
                encode(&message)[..2],
                [0x82, u8::try_from(kind).expect("small")]
            );
        }
        assert_eq!(<CatchUpRequestBody as WireBody>::KIND, 2);
        assert_eq!(<CatchUpResponseBody as WireBody>::KIND, 3);
        assert_eq!(<RangeRequestBody as WireBody>::KIND, 4);
        assert_eq!(<RangeResponseBody as WireBody>::KIND, 5);
    }

    #[test]
    fn a_body_under_the_kind_of_another_is_refused() {
        // The four fields of a request under the kind of a response: its
        // epoch, 12, is no status.
        let (request, _) = request_vectors().remove(0);
        let mut bytes = encode(&request);
        bytes[1] = 0x03;
        assert_eq!(decode(&bytes), Err(WireError::BadValue { field: "status" }));
        // A link message's body under each of the four kinds.
        let link = &unhex(crate::wire::tests::LINK_VECTOR)[2..];
        for (kind, field, expected) in [
            (2, "catch-up request", 4),
            (3, "catch-up response", 4),
            (4, "range request", 6),
            (5, "range response", 4),
        ] {
            let bytes = [&[0x82, kind][..], link].concat();
            assert_eq!(
                decode(&bytes),
                Err(WireError::BadLength {
                    field,
                    expected,
                    got: 5
                }),
            );
        }
    }

    #[test]
    fn a_status_is_one_of_four_numbers() {
        let statuses = [
            (0, ResponseStatus::Complete),
            (1, ResponseStatus::Partial),
            (2, ResponseStatus::Empty),
            (3, ResponseStatus::Busy),
        ];
        for (byte, status) in statuses {
            assert_eq!(status.byte(), byte);
            assert_eq!(ResponseStatus::from_byte(byte), Some(status));
        }
        for byte in 4..=u8::MAX {
            assert_eq!(ResponseStatus::from_byte(byte), None);
        }
    }

    fn range_response(status: ResponseStatus) -> WireMessage {
        WireMessage::RangeResponse(RangeResponseBody {
            request_id: 9,
            status,
            run: vec![],
            conflicts: vec![],
        })
    }

    fn catch_up_response(status: ResponseStatus, next: Option<[u8; 32]>) -> WireMessage {
        WireMessage::CatchUpResponse(CatchUpResponseBody {
            request_id: 7,
            status,
            heads: vec![],
            next,
        })
    }

    #[test]
    fn a_status_above_three_is_refused() {
        const STATUS: usize = 4;
        let bad = Err(WireError::BadValue { field: "status" });
        for message in [
            range_response(ResponseStatus::Empty),
            catch_up_response(ResponseStatus::Empty, None),
        ] {
            let items = items_of(&message);
            for status in [4, 5, 23, 24, 255, 256, u64::MAX] {
                let bytes = bytes_with(&items, STATUS, &head(UNSIGNED, status));
                assert_eq!(decode(&bytes), bad, "status {status}");
            }
            for status in 0..4 {
                let bytes = bytes_with(&items, STATUS, &head(UNSIGNED, status));
                // 1 is partial, which a catch-up response without `next`
                // is not.
                let partial_without_next =
                    status == 1 && matches!(message, WireMessage::CatchUpResponse(_));
                assert_eq!(
                    decode(&bytes).is_ok(),
                    !partial_without_next,
                    "status {status}"
                );
            }
        }
    }

    // A response that says the responder holds nothing, or that it will
    // not answer now, carries no message: one that does is refused, by
    // the decoder at the head of the list and by `validate`.
    #[test]
    fn an_empty_or_busy_response_carries_no_message() {
        let bad = WireError::BadValue { field: "status" };
        let next = Some(vector_publisher());
        let one = || vec![shortest(1)];
        for status in [
            ResponseStatus::Complete,
            ResponseStatus::Partial,
            ResponseStatus::Empty,
            ResponseStatus::Busy,
        ] {
            let carries = matches!(status, ResponseStatus::Complete | ResponseStatus::Partial);
            assert_eq!(status.carries_messages(), carries);
            let responses = [
                WireMessage::CatchUpResponse(CatchUpResponseBody {
                    request_id: 7,
                    status,
                    heads: one(),
                    next: next.filter(|_| status == ResponseStatus::Partial),
                }),
                WireMessage::RangeResponse(RangeResponseBody {
                    request_id: 9,
                    status,
                    run: one(),
                    conflicts: vec![],
                }),
                WireMessage::RangeResponse(RangeResponseBody {
                    request_id: 9,
                    status,
                    run: vec![],
                    conflicts: one(),
                }),
            ];
            for response in responses {
                let (valid, read) = if carries {
                    (Ok(()), Ok(decoded(&response)))
                } else {
                    (Err(bad.clone()), Err(bad.clone()))
                };
                assert_eq!(validated(&response), valid, "{status:?}");
                assert_eq!(decode(&encode(&response)), read, "{status:?}");
            }
        }
    }

    // The status is held against the number a list announces, before a
    // message is looked for: whatever follows the head, and after the
    // list's own limit.
    #[test]
    fn a_list_of_a_response_that_carries_nothing_is_refused_at_its_head() {
        let bad = Err(WireError::BadValue { field: "status" });
        for status in [ResponseStatus::Empty, ResponseStatus::Busy] {
            for (message, field, limit) in [
                (catch_up_response(status, None), "heads", 128_u64),
                (range_response(status), "run", 64),
            ] {
                let items = items_of(&message);
                let before: Vec<u8> = bytes_of(&items[..FIRST_LIST]);
                for announced in [1, 2, limit] {
                    let bytes = [before.clone(), head(ARRAY, announced)].concat();
                    assert_eq!(decode(&bytes), bad, "{field} of {announced}");
                }
                let bytes = [before.clone(), head(ARRAY, limit + 1)].concat();
                assert!(
                    matches!(decode(&bytes), Err(WireError::TooLarge { field: named, .. }) if named == field)
                );
            }
            // The second list of a range response, behind an empty first.
            let items = items_of(&range_response(status));
            let before = bytes_of(&items[..=FIRST_LIST]);
            let bytes = [before, head(ARRAY, 1)].concat();
            assert_eq!(decode(&bytes), bad);
        }
    }

    #[test]
    fn next_is_present_exactly_in_a_partial_response() {
        let next = Some(vector_publisher());
        let bad = Err(WireError::BadValue { field: "next" });
        for status in [
            ResponseStatus::Complete,
            ResponseStatus::Partial,
            ResponseStatus::Empty,
            ResponseStatus::Busy,
        ] {
            let partial = status == ResponseStatus::Partial;
            let with = catch_up_response(status, next);
            let without = catch_up_response(status, None);
            let (good, refused) = if partial {
                (&with, &without)
            } else {
                (&without, &with)
            };
            assert_eq!(decode(&encode(good)), Ok(decoded(good)), "{status:?}");
            assert_eq!(decode(&encode(refused)), bad, "{status:?}");
            for (message, valid) in [(&with, partial), (&without, !partial)] {
                let WireMessage::CatchUpResponse(body) = message else {
                    unreachable!("built above")
                };
                assert_eq!(body.validate().is_ok(), valid, "{status:?}");
            }
        }
    }

    // ---- the range of a request ----

    fn range(first: u64, last: u64) -> RangeRequestBody {
        RangeRequestBody {
            request_id: 9,
            epoch: 12,
            topic: vector_topic(),
            publisher: vector_publisher(),
            first,
            last,
        }
    }

    #[test]
    fn a_range_is_at_most_64_sequence_numbers_and_not_reversed() {
        assert_eq!(MAX_RANGE_LEN, 64);
        let good = [
            (0, 0),
            (0, 63),
            (5, 5),
            (1000, 1063),
            (u64::MAX, u64::MAX),
            (u64::MAX - 63, u64::MAX),
        ];
        for (first, last) in good {
            let body = range(first, last);
            assert_eq!(body.validate(), Ok(()), "{first}..={last}");
            let message = WireMessage::RangeRequest(body);
            assert_eq!(decode(&encode(&message)), Ok(decoded(&message)));
        }
        let bad = [
            (0, 64),
            (1000, 1064),
            (1, 0),
            (64, 0),
            (u64::MAX, 0),
            (u64::MAX, u64::MAX - 1),
            (0, u64::MAX),
            (u64::MAX - 64, u64::MAX),
        ];
        let refused = WireError::BadValue { field: "last" };
        for (first, last) in bad {
            let body = range(first, last);
            assert_eq!(body.validate(), Err(refused.clone()), "{first}..={last}");
            let bytes = encode(&WireMessage::RangeRequest(body));
            assert_eq!(decode(&bytes), Err(refused.clone()), "{first}..={last}");
        }
    }

    #[test]
    fn a_request_of_the_core_is_well_formed_under_the_same_rule() {
        let request = |first, last| RangeRequest {
            request_id: 1,
            epoch: EpochIndex::new(0),
            topic: TopicId::from_id(vector_topic()),
            publisher: PublisherId::new(PublicKey::new(unhex(KEY_1))),
            first,
            last,
        };
        for (first, last) in [(0, 0), (0, 63), (u64::MAX - 63, u64::MAX)] {
            assert!(request(first, last).is_well_formed(), "{first}..={last}");
        }
        for (first, last) in [(0, 64), (1, 0), (0, u64::MAX), (u64::MAX, 0)] {
            assert!(!request(first, last).is_well_formed(), "{first}..={last}");
        }
    }

    // ---- the limits of a response, each before anything is allocated ----

    /// The shortest message there is, told from the others by `n`.
    pub(crate) fn shortest(n: u8) -> DecodedMessage {
        assert!(n < 24);
        DecodedMessage {
            topic: [0x22; 32],
            scheme: crate::SignatureScheme::Ed25519,
            publisher: vector_publisher(),
            parent: [0x44; 32],
            sequence: u64::from(n),
            timestamp_ms: 0,
            payload: vec![],
            signature: vec![0x33; 64],
        }
    }

    /// A message whose encoding is `len` bytes long.
    fn of_len(len: usize) -> DecodedMessage {
        // Both integers at their widest, and a payload whose length is in
        // three bytes.
        let around = SHORTEST_MESSAGE_LEN + 8 + 8 + 2;
        let payload = len.checked_sub(around).expect("long enough");
        assert!((256..=65_535).contains(&payload));
        let message = DecodedMessage {
            sequence: u64::MAX,
            timestamp_ms: u64::MAX,
            payload: vec![0x5a; payload],
            ..shortest(0)
        };
        assert_eq!(embedded_len(&message), len);
        message
    }

    /// The longest message there is: of version 2, with the longest
    /// signature, the largest payload and the widest integers.
    pub(crate) fn longest() -> DecodedMessage {
        let message = DecodedMessage {
            sequence: u64::MAX,
            timestamp_ms: u64::MAX,
            payload: vec![0x5a; MAX_PAYLOAD_LEN],
            ..slh(shortest(0))
        };
        assert_eq!(embedded_len(&message), MAX_ENCODED_LEN_V2);
        message
    }

    /// `message` as a version 2 message of an SLH-DSA publisher, with a
    /// filler signature of the scheme's length.
    pub(crate) fn slh(message: DecodedMessage) -> DecodedMessage {
        let scheme = SignatureScheme::SlhDsaSha2_128s;
        DecodedMessage {
            scheme,
            signature: vec![0x33; scheme.signature_len()],
            ..message
        }
    }

    fn heads_of(heads: Vec<DecodedMessage>) -> WireMessage {
        WireMessage::CatchUpResponse(CatchUpResponseBody {
            request_id: 7,
            status: ResponseStatus::Complete,
            heads,
            next: None,
        })
    }

    fn run_of(run: Vec<DecodedMessage>, conflicts: Vec<DecodedMessage>) -> WireMessage {
        WireMessage::RangeResponse(RangeResponseBody {
            request_id: 9,
            status: ResponseStatus::Complete,
            run,
            conflicts,
        })
    }

    fn validated(message: &WireMessage) -> Result<(), WireError> {
        match message {
            WireMessage::CatchUpResponse(body) => body.validate(),
            WireMessage::RangeResponse(body) => body.validate(),
            WireMessage::RangeRequest(body) => body.validate(),
            _ => Ok(()),
        }
    }

    #[test]
    fn the_shortest_message_is_172_bytes_and_174_embedded() {
        let message = shortest(0);
        assert_eq!(message.encode().len(), SHORTEST_MESSAGE_LEN);
        assert_eq!(SHORTEST_MESSAGE_LEN, 172);
        assert_eq!(embedded(&message).encoded().len(), SHORTEST_EMBEDDED_LEN);
        assert_eq!(SHORTEST_EMBEDDED_LEN, 174);
    }

    #[test]
    fn the_lists_at_their_limits_are_accepted() {
        assert_eq!(MAX_HEAD_MESSAGES, 2 * MAX_HEAD_PUBLISHERS);
        assert_eq!(MAX_HEAD_MESSAGES, 128);
        assert_eq!(MAX_RUN_MESSAGES, 64);
        let many = |count: usize| -> Vec<DecodedMessage> {
            (0..count)
                .map(|n| shortest(u8::try_from(n % 24).expect("below 24")))
                .collect()
        };
        for message in [
            heads_of(many(MAX_HEAD_MESSAGES)),
            run_of(many(MAX_RUN_MESSAGES), many(MAX_RUN_MESSAGES)),
        ] {
            assert_eq!(validated(&message), Ok(()));
            assert_eq!(decode(&encode(&message)), Ok(decoded(&message)));
        }
    }

    #[test]
    fn a_list_beyond_its_limit_is_refused() {
        let many = |count: usize| vec![shortest(1); count];
        for (message, field, limit) in [
            (heads_of(many(129)), "heads", 128),
            (run_of(many(65), vec![]), "run", 64),
            (run_of(vec![], many(65)), "conflicts", 64),
            (run_of(many(64), many(65)), "conflicts", 64),
        ] {
            let refused = WireError::TooLarge {
                field,
                limit,
                got: limit + 1,
            };
            assert_eq!(validated(&message), Err(refused.clone()));
            assert_eq!(decode(&encode(&message)), Err(refused));
        }
    }

    #[test]
    fn a_list_is_refused_at_its_head_whatever_follows() {
        // The head of the list announces more than the limit, in every
        // width that holds the number, and nothing follows it: the number
        // is refused before an item is looked for.
        let cases = [
            (heads_of(vec![]), "heads", 128_u64),
            (run_of(vec![], vec![]), "run", 64),
        ];
        for (message, field, limit) in cases {
            let items = items_of(&message);
            let before: Vec<u8> = bytes_of(&items[..FIRST_LIST]);
            for announced in [limit + 1, 1000, 1 << 20, 1 << 40, u64::MAX] {
                let bytes = [before.clone(), head(ARRAY, announced)].concat();
                let got = usize::try_from(announced).expect("a 64-bit machine");
                assert_eq!(
                    decode(&bytes),
                    Err(WireError::TooLarge {
                        field,
                        limit: usize::try_from(limit).expect("small"),
                        got,
                    }),
                    "{field} of {announced}",
                );
            }
            // Within the limit, and nothing follows: the input has ended.
            for announced in [1, limit] {
                let bytes = [before.clone(), head(ARRAY, announced)].concat();
                assert_eq!(decode(&bytes), Err(WireError::Truncated));
            }
        }
        // The second list of a range response, behind an empty first.
        let items = items_of(&run_of(vec![], vec![]));
        let before = bytes_of(&items[..=FIRST_LIST]);
        let bytes = [before, head(ARRAY, 65)].concat();
        assert_eq!(
            decode(&bytes),
            Err(WireError::TooLarge {
                field: "conflicts",
                limit: 64,
                got: 65
            }),
        );
    }

    #[test]
    fn an_embedded_message_longer_than_the_longest_is_refused_unread() {
        let items = items_of(&heads_of(vec![shortest(0)]));
        let before = bytes_of(&items[..FIRST_MESSAGE]);
        // The byte string announces a length above the longest message,
        // and the bytes are not there, or are.
        for announced in [MAX_ENCODED_LEN_V2 + 1, 1 << 20, 1 << 40] {
            let refused = Err(WireError::TooLarge {
                field: "message",
                limit: MAX_ENCODED_LEN_V2,
                got: announced,
            });
            let head = head(BYTES, announced as u64);
            let cut = [before.clone(), head.clone()].concat();
            assert_eq!(decode(&cut), refused, "{announced} announced");
            if announced == MAX_ENCODED_LEN_V2 + 1 {
                let whole = [before.clone(), head, vec![0; announced], vec![0xf6]].concat();
                assert_eq!(decode(&whole), refused, "{announced} present");
            }
        }
        // At the limit and cut short: the input has ended.
        let cut = [before, head(BYTES, MAX_ENCODED_LEN_V2 as u64), vec![0; 100]].concat();
        assert_eq!(decode(&cut), Err(WireError::Truncated));
    }

    #[test]
    fn the_longest_message_is_carried() {
        for message in [
            heads_of(vec![longest(), longest()]),
            run_of(vec![longest()], vec![longest()]),
        ] {
            assert_eq!(validated(&message), Ok(()));
            assert_eq!(decode(&encode(&message)), Ok(decoded(&message)));
        }
    }

    #[test]
    fn the_messages_of_a_response_are_at_most_262_144_bytes_together() {
        assert_eq!(MAX_RESPONSE_BYTES, 262_144);
        // Three of the longest and one that fills the rest to the byte.
        let rest = MAX_RESPONSE_BYTES - 3 * MAX_ENCODED_LEN_V2;
        let filling = |last: usize| vec![longest(), longest(), longest(), of_len(last)];
        let split = |last: usize| {
            let mut run = filling(last);
            let conflicts = run.split_off(2);
            run_of(run, conflicts)
        };
        for message in [heads_of(filling(rest)), split(rest)] {
            assert_eq!(validated(&message), Ok(()));
            assert_eq!(decode(&encode(&message)), Ok(decoded(&message)));
        }
        let refused = WireError::TooLarge {
            field: "embedded messages",
            limit: MAX_RESPONSE_BYTES,
            got: MAX_RESPONSE_BYTES + 1,
        };
        for message in [heads_of(filling(rest + 1)), split(rest + 1)] {
            assert_eq!(validated(&message), Err(refused.clone()));
            assert_eq!(decode(&encode(&message)), Err(refused.clone()));
        }
    }

    // A message that breaks more than one limit is refused for the same
    // one by `validate` and by the decoder: its encoded length, then the
    // bytes of the response, then its payload.
    #[test]
    fn a_message_beyond_a_limit_is_refused_alike_by_validate_and_the_decoder() {
        let over = |sequence: u64| DecodedMessage {
            sequence,
            timestamp_ms: sequence,
            payload: vec![0x5a; MAX_PAYLOAD_LEN + 1],
            ..slh(shortest(0))
        };
        let payload = WireError::TooLarge {
            field: "payload",
            limit: MAX_PAYLOAD_LEN,
            got: MAX_PAYLOAD_LEN + 1,
        };
        let message = WireError::TooLarge {
            field: "message",
            limit: MAX_ENCODED_LEN_V2,
            got: MAX_ENCODED_LEN_V2 + 1,
        };
        let together = |got: usize| WireError::TooLarge {
            field: "embedded messages",
            limit: MAX_RESPONSE_BYTES,
            got,
        };
        // With short integers the encoding is within the longest: only
        // the payload is over.
        let narrow = over(0);
        assert!(embedded_len(&narrow) <= MAX_ENCODED_LEN_V2);
        // With the widest integers the encoding is a byte over, too.
        let wide = over(u64::MAX);
        assert_eq!(embedded_len(&wide), MAX_ENCODED_LEN_V2 + 1);
        // Behind three of the longest, the response is over as well.
        let fourth = 3 * MAX_ENCODED_LEN_V2 + embedded_len(&narrow);
        assert!(fourth > MAX_RESPONSE_BYTES);
        let cases = [
            (heads_of(vec![narrow.clone()]), payload.clone()),
            (run_of(vec![narrow.clone()], vec![]), payload.clone()),
            (run_of(vec![shortest(1)], vec![narrow.clone()]), payload),
            (heads_of(vec![wide.clone()]), message.clone()),
            (run_of(vec![], vec![wide.clone()]), message.clone()),
            (
                heads_of(vec![longest(), longest(), longest(), narrow.clone()]),
                together(fourth),
            ),
            (
                run_of(vec![longest(), longest()], vec![longest(), narrow]),
                together(fourth),
            ),
            // The length of the one message comes before the bytes of
            // them all.
            (
                heads_of(vec![longest(), longest(), longest(), wide]),
                message,
            ),
        ];
        for (response, refused) in cases {
            assert_eq!(validated(&response), Err(refused.clone()));
            assert_eq!(decode(&encode(&response)), Err(refused));
        }
    }

    #[test]
    fn a_message_is_counted_before_it_is_read() {
        // Four of the longest: the fourth takes the response over its
        // limit. Its bytes are not a message at all, and it is refused
        // for the limit, not for what it holds.
        let items = items_of(&heads_of(vec![longest(), longest(), longest()]));
        let mut bytes = bytes_of(&items[..FIRST_LIST]);
        bytes.extend(head(ARRAY, 4));
        bytes.extend(bytes_of(&items[FIRST_MESSAGE..FIRST_MESSAGE + 3]));
        bytes.extend(head(BYTES, MAX_ENCODED_LEN_V2 as u64));
        bytes.extend(vec![0xff; MAX_ENCODED_LEN_V2]);
        bytes.push(0xf6);
        assert_eq!(
            decode(&bytes),
            Err(WireError::TooLarge {
                field: "embedded messages",
                limit: MAX_RESPONSE_BYTES,
                got: 4 * MAX_ENCODED_LEN_V2,
            }),
        );
    }

    #[test]
    fn a_list_read_to_its_end_has_room_for_its_messages_and_no_more() {
        for count in [0_usize, 1, 2, 7, 64] {
            let heads = vec![shortest(3); count];
            let message = heads_of(heads);
            let Ok(Decoded::Message(WireMessage::CatchUpResponse(body))) =
                decode(&encode(&message))
            else {
                panic!("a response within its limits");
            };
            assert_eq!(body.heads.len(), count);
            assert_eq!(body.heads.capacity(), count);
        }
    }

    // ---- an embedded message is the CIP's ----

    #[test]
    fn an_embedded_message_is_read_by_the_cip_decoder() {
        let message = shortest(5);
        let items = items_of(&heads_of(vec![message.clone()]));
        let with =
            |content: &[u8]| bytes_with(&items, FIRST_MESSAGE, &Item::bytes(content).encoded());
        let own = dissemination_items(&message);
        let inner =
            |place: usize, replacement: &[u8]| bytes_with(&own, place, replacement)[2..].to_vec();

        // As it is.
        assert!(decode(&with(&bytes_of(&own[BODY..]))).is_ok());
        // Its sequence number in two bytes: not the deterministic form.
        let wider = inner(6, &head_of_width(UNSIGNED, 5, 1));
        assert_eq!(decode(&with(&wider)), Err(WireError::NonCanonical));
        // An array of six.
        let short = inner(BODY, &head(ARRAY, 6));
        assert_eq!(
            decode(&with(&short)),
            Err(WireError::BadType { field: "message" })
        );
        // Bytes behind the message, inside its byte string.
        let trailing = [bytes_of(&own[BODY..]), vec![0x00]].concat();
        assert_eq!(
            decode(&with(&trailing)),
            Err(WireError::BadType { field: "message" })
        );
        // Not CBOR at all, and nothing.
        for content in [&[0xff_u8; 180][..], &[]] {
            assert_eq!(
                decode(&with(content)),
                Err(WireError::BadType { field: "message" })
            );
        }
        // A payload a byte over the limit, in a string within its own.
        let over = DecodedMessage {
            payload: vec![0; MAX_PAYLOAD_LEN + 1],
            ..message
        };
        let over = bytes_of(&dissemination_items(&over)[BODY..]);
        assert!(over.len() <= MAX_ENCODED_LEN_V2);
        assert_eq!(
            decode(&with(&over)),
            Err(WireError::TooLarge {
                field: "payload",
                limit: MAX_PAYLOAD_LEN,
                got: MAX_PAYLOAD_LEN + 1,
            }),
        );
    }

    #[test]
    fn an_embedded_message_is_a_byte_string_and_nothing_else() {
        let message = shortest(5);
        let items = items_of(&heads_of(vec![message.clone()]));
        // The array of seven itself, where its byte string should be.
        let bare = bytes_of(&dissemination_items(&message)[BODY..]);
        assert_eq!(
            decode(&bytes_with(&items, FIRST_MESSAGE, &bare)),
            Err(WireError::BadType { field: "message" }),
        );
        let len = bare.len() as u64;
        for major in [UNSIGNED, NEGATIVE, TEXT, ARRAY, MAP, TAG, SIMPLE] {
            let other = [head(major, len.min(20)), bare.clone()].concat();
            assert_eq!(
                decode(&bytes_with(&items, FIRST_MESSAGE, &other)),
                Err(WireError::BadType { field: "message" }),
                "major type {major}",
            );
        }
        // An indefinite-length byte string.
        let indefinite = [vec![0x5f], embedded(&message).encoded(), vec![0xff]].concat();
        assert_eq!(
            decode(&bytes_with(&items, FIRST_MESSAGE, &indefinite)),
            Err(WireError::BadType { field: "message" }),
        );
    }

    // ---- the fields ----

    /// One message of each kind, with every optional field present and a
    /// message in every list, and the names of its items in an error.
    fn full_messages() -> Vec<(WireMessage, Vec<&'static str>)> {
        let (catch_up_request, _) = request_vectors().remove(1);
        let (range_request, _) = request_vectors().remove(2);
        let [range_response, catch_up_response] = response_vectors();
        vec![
            (
                catch_up_request,
                vec![
                    "envelope",
                    "kind",
                    "catch-up request",
                    "request id",
                    "epoch",
                    "topic",
                    "after",
                ],
            ),
            (
                catch_up_response,
                vec![
                    "envelope",
                    "kind",
                    "catch-up response",
                    "request id",
                    "status",
                    "heads",
                    "message",
                    "next",
                ],
            ),
            (
                range_request,
                vec![
                    "envelope",
                    "kind",
                    "range request",
                    "request id",
                    "epoch",
                    "topic",
                    "publisher",
                    "first",
                    "last",
                ],
            ),
            (
                range_response,
                vec![
                    "envelope",
                    "kind",
                    "range response",
                    "request id",
                    "status",
                    "run",
                    "message",
                    "message",
                    "conflicts",
                    "message",
                ],
            ),
        ]
    }

    #[test]
    fn a_field_of_another_type_is_refused_with_its_name() {
        for (message, names) in full_messages() {
            let items = items_of(&message);
            assert_eq!(items.len(), names.len());
            for place in FIELDS..items.len() {
                let item = &items[place];
                for major in [UNSIGNED, NEGATIVE, BYTES, TEXT, ARRAY, MAP, TAG, SIMPLE] {
                    if major == item.major {
                        continue;
                    }
                    // The same argument under another major type, with
                    // the content it had. A simple value is one byte:
                    // false, where null is not expected either.
                    let replacement = if major == SIMPLE {
                        vec![0xf4]
                    } else {
                        [head(major, item.argument), item.content.clone()].concat()
                    };
                    let bytes = bytes_with(&items, place, &replacement);
                    assert_eq!(
                        decode(&bytes),
                        Err(WireError::BadType {
                            field: names[place]
                        }),
                        "{} as major type {major} in {message:?}",
                        names[place],
                    );
                }
            }
        }
    }

    #[test]
    fn a_body_with_another_number_of_fields_is_refused() {
        for (message, names) in full_messages() {
            let items = items_of(&message);
            let expected = usize::try_from(items[FIELDS].argument).expect("small");
            for got in [0, expected - 1, expected + 1, 23, 24, 1 << 20] {
                let bytes = bytes_with(&items, FIELDS, &head(ARRAY, got as u64));
                assert_eq!(
                    decode(&bytes),
                    Err(WireError::BadLength {
                        field: names[FIELDS],
                        expected,
                        got,
                    }),
                );
            }
            // An array of indefinite length, with its break.
            let indefinite = [bytes_with(&items, FIELDS, &[0x9f]), vec![0xff]].concat();
            assert_eq!(
                decode(&indefinite),
                Err(WireError::BadType {
                    field: names[FIELDS]
                }),
            );
        }
    }

    #[test]
    fn a_topic_a_publisher_and_a_bound_are_32_bytes() {
        for (message, names) in full_messages() {
            let items = items_of(&message);
            assert_eq!(items.len(), names.len());
            for (place, name) in names.iter().enumerate().skip(FIRST_FIELD) {
                if !matches!(*name, "topic" | "publisher" | "after" | "next") {
                    continue;
                }
                for len in [0_usize, 31, 33, 64] {
                    let bytes = bytes_with(&items, place, &Item::bytes(&vec![0x5a; len]).encoded());
                    assert_eq!(
                        decode(&bytes),
                        Err(WireError::BadLength {
                            field: name,
                            expected: 32,
                            got: len,
                        }),
                        "{name} of {len} bytes",
                    );
                }
            }
        }
    }

    #[test]
    fn null_stands_only_where_a_field_may_be_absent_and_is_one_byte() {
        // Null in the place of every item but the two that may be absent.
        for (message, names) in full_messages() {
            let items = items_of(&message);
            assert_eq!(items.len(), names.len());
            for (place, name) in names.iter().enumerate().skip(FIELDS) {
                let bytes = bytes_with(&items, place, &[0xf6]);
                if matches!(*name, "after" | "next") {
                    continue;
                }
                assert_eq!(
                    decode(&bytes),
                    Err(WireError::BadType { field: name }),
                    "{name}",
                );
            }
        }
        // The simple value 22 in two bytes is not well-formed, and
        // undefined, false and a float are not null.
        let (request, _) = request_vectors().remove(0);
        let items = items_of(&request);
        let after = items.len() - 1;
        assert_eq!(items[after].encoded(), [0xf6]);
        for other in [
            &[0xf8, 0x16][..],
            &[0xf7],
            &[0xf4],
            &[0xf9, 0x00, 0x16],
            &[0xf8, 0xf6],
        ] {
            assert_eq!(
                decode(&bytes_with(&items, after, other)),
                Err(WireError::BadType { field: "after" }),
                "{other:02x?}",
            );
        }
    }

    #[test]
    fn every_truncation_is_truncated_and_bytes_behind_a_body_are_refused() {
        for (message, _) in full_messages() {
            let bytes = encode(&message);
            for len in 0..bytes.len() {
                assert_eq!(
                    decode(&bytes[..len]),
                    Err(WireError::Truncated),
                    "the first {len} bytes of {message:?}",
                );
            }
            for behind in [&[0x00][..], &[0xf6], &[0xff, 0xff]] {
                assert_eq!(
                    decode(&[&bytes[..], behind].concat()),
                    Err(WireError::TrailingBytes),
                );
            }
        }
    }

    #[test]
    fn every_wider_integer_and_length_is_refused() {
        for (message, names) in full_messages() {
            let items = items_of(&message);
            for (place, item) in items.iter().enumerate() {
                for width in item.wider_widths() {
                    let bytes = bytes_with(&items, place, &item.at_width(width));
                    assert_eq!(
                        decode(&bytes),
                        Err(WireError::NonCanonical),
                        "{} in {width} bytes",
                        names[place],
                    );
                }
            }
        }
    }

    // ---- what a message counts for ----

    fn core_message(sequence: u64, timestamp: u64, payload: MessagePayload) -> SignedMessage {
        SignedMessage {
            plain: PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: TopicId::from_id(vector_topic()),
                publisher_id: PublisherId::new(PublicKey::new(unhex(KEY_1))),
                parent_hash: None,
                sequence,
                timestamp: Timestamp::from_millis(timestamp),
                payload,
            },
            signature: crate::crypto::Signature::new(vec![0x33; 64]),
        }
    }

    #[test]
    fn a_message_counts_for_the_length_of_its_encoding() {
        let opaque = |len: usize| MessagePayload::Opaque(Arc::from(vec![0x5a; len]));
        for (sequence, timestamp, len, expected) in [
            (0, 0, 0, 172),
            (23, 23, 23, 195),
            (24, 0, 0, 173),
            (0, 24, 0, 173),
            (0, 0, 24, 197),
            (255, 255, 255, 172 + 1 + 1 + 1 + 255),
            (256, 65_536, 256, 172 + 2 + 4 + 2 + 256),
            (u64::MAX, u64::MAX, 65_535, 172 + 8 + 8 + 2 + 65_535),
            (u64::MAX, u64::MAX, 65_536, 65_728),
        ] {
            let message = core_message(sequence, timestamp, opaque(len));
            assert_eq!(
                embedded_size(&message),
                expected,
                "{sequence} {timestamp} {len}"
            );
            let wire = on_the_wire(&message);
            assert_eq!(embedded_len(&wire) as u64, expected);
            assert_eq!(wire.encode().len() as u64, expected);
        }
        // A ping counts as the nine bytes it is signed as.
        assert_eq!(
            embedded_size(&core_message(0, 0, MessagePayload::Ping(7))),
            172 + 9
        );
    }

    // The budget of a topic accounts a message by its payload and not by
    // its encoding. The two differ by no more than the overhead, whatever
    // the message is, so that the messages of an answer never count there
    // for more than `LARGEST_ANSWER_BYTES`.
    #[test]
    fn a_message_is_accounted_at_no_more_than_its_encoding_and_the_overhead() {
        use crate::recovery::{accounted_size, STORED_OVERHEAD_BYTES};
        use crate::SignatureScheme;

        for scheme in [SignatureScheme::Ed25519, SignatureScheme::SlhDsaSha2_128s] {
            for len in [0, 1, 23, 24, 255, 256, 65_535, 65_536] {
                let payload = MessagePayload::Opaque(Arc::from(vec![0x5a; len]));
                // The shortest encoding a message of this length has.
                let mut message = core_message(0, 0, payload);
                message.plain.scheme = scheme;
                message.signature = crate::crypto::Signature::new(vec![0; scheme.signature_len()]);
                let most = embedded_size(&message) + STORED_OVERHEAD_BYTES;
                let counts = accounted_size(&message);
                assert!(counts <= most, "{scheme:?}, {len} bytes: {counts}");
            }
        }
    }

    // ---- properties ----

    fn any_status() -> impl Strategy<Value = ResponseStatus> {
        prop_oneof![
            Just(ResponseStatus::Complete),
            Just(ResponseStatus::Partial),
            Just(ResponseStatus::Empty),
            Just(ResponseStatus::Busy),
        ]
    }

    fn any_messages(most: usize) -> impl Strategy<Value = Vec<DecodedMessage>> {
        proptest::collection::vec(any_dissemination(), 0..=most)
    }

    fn any_catch_up_request() -> impl Strategy<Value = CatchUpRequestBody> {
        (
            any_integer(),
            any_integer(),
            any::<[u8; 32]>(),
            proptest::option::of(any::<[u8; 32]>()),
        )
            .prop_map(|(request_id, epoch, topic, after)| CatchUpRequestBody {
                request_id,
                epoch,
                topic,
                after,
            })
    }

    /// A range request with any two ends.
    fn any_range_request() -> impl Strategy<Value = RangeRequestBody> {
        (
            any_integer(),
            any_integer(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any_integer(),
            prop_oneof![
                3 => (0_u64..64).prop_map(Ok),
                1 => (64_u64..200).prop_map(Ok),
                1 => any_integer().prop_map(Err),
            ],
        )
            .prop_map(|(request_id, epoch, topic, publisher, first, last)| {
                RangeRequestBody {
                    request_id,
                    epoch,
                    topic,
                    publisher,
                    first,
                    last: match last {
                        Ok(above) => first.saturating_add(above),
                        Err(last) => last,
                    },
                }
            })
    }

    /// A catch-up response with or without `next`, whatever its status.
    fn any_catch_up_response() -> impl Strategy<Value = CatchUpResponseBody> {
        (
            any_integer(),
            any_status(),
            any_messages(4),
            proptest::option::of(any::<[u8; 32]>()),
        )
            .prop_map(|(request_id, status, heads, next)| CatchUpResponseBody {
                request_id,
                status,
                heads,
                next,
            })
    }

    fn any_range_response() -> impl Strategy<Value = RangeResponseBody> {
        (
            any_integer(),
            any_status(),
            any_messages(3),
            any_messages(2),
        )
            .prop_map(|(request_id, status, run, conflicts)| RangeResponseBody {
                request_id,
                status,
                run,
                conflicts,
            })
    }

    /// A message with a payload around the longest: the longest but one,
    /// the longest, and one and two bytes over.
    fn any_long_message() -> impl Strategy<Value = DecodedMessage> {
        (
            any_integer(),
            any_integer(),
            MAX_PAYLOAD_LEN - 1..=MAX_PAYLOAD_LEN + 2,
        )
            .prop_map(|(sequence, timestamp_ms, len)| DecodedMessage {
                sequence,
                timestamp_ms,
                payload: vec![0x5a; len],
                ..shortest(0)
            })
    }

    /// A list around a limit: about as many of the shortest message as a
    /// list of the limit `limit` may hold, or up to five messages about
    /// as long as a message may be, four of which a response cannot hold.
    fn any_list_at_a_limit(limit: usize) -> BoxedStrategy<Vec<DecodedMessage>> {
        prop_oneof![
            2 => Just(Vec::new()),
            1 => (limit - 1..=limit + 2).prop_map(|count| vec![shortest(2); count]),
            3 => proptest::collection::vec(any_long_message(), 1..=5),
        ]
        .boxed()
    }

    /// A response of any status whose lists are around their limits, and
    /// beyond them more often than not.
    fn any_response_at_a_limit() -> BoxedStrategy<WireMessage> {
        prop_oneof![
            (
                any_status(),
                any_list_at_a_limit(MAX_HEAD_MESSAGES),
                any::<bool>()
            )
                .prop_map(|(status, heads, next)| {
                    WireMessage::CatchUpResponse(CatchUpResponseBody {
                        request_id: 7,
                        status,
                        heads,
                        next: next.then_some([0x6e; 32]),
                    })
                })
                .boxed(),
            (
                any_status(),
                any_list_at_a_limit(MAX_RUN_MESSAGES),
                any_list_at_a_limit(MAX_RUN_MESSAGES),
            )
                .prop_map(|(status, run, conflicts)| {
                    WireMessage::RangeResponse(RangeResponseBody {
                        request_id: 9,
                        status,
                        run,
                        conflicts,
                    })
                })
                .boxed(),
        ]
        .boxed()
    }

    /// A recovery body of any content, within its limits or not. The
    /// strategies are boxed: side by side, their values are larger than a
    /// test thread's stack takes in an unoptimised build.
    fn any_body() -> BoxedStrategy<WireMessage> {
        prop_oneof![
            any_catch_up_request()
                .prop_map(WireMessage::CatchUpRequest)
                .boxed(),
            any_catch_up_response()
                .prop_map(WireMessage::CatchUpResponse)
                .boxed(),
            any_range_request()
                .prop_map(WireMessage::RangeRequest)
                .boxed(),
            any_range_response()
                .prop_map(WireMessage::RangeResponse)
                .boxed(),
        ]
        .boxed()
    }

    /// A recovery body the decoder accepts.
    pub(crate) fn any_recovery_message() -> BoxedStrategy<WireMessage> {
        any_body()
            .prop_map(|message| match message {
                WireMessage::CatchUpResponse(mut body) => {
                    if body.status == ResponseStatus::Partial {
                        body.next.get_or_insert([0x6e; 32]);
                    } else {
                        body.next = None;
                    }
                    if !body.status.carries_messages() {
                        body.heads.clear();
                    }
                    WireMessage::CatchUpResponse(body)
                }
                WireMessage::RangeResponse(mut body) => {
                    if !body.status.carries_messages() {
                        body.run.clear();
                        body.conflicts.clear();
                    }
                    WireMessage::RangeResponse(body)
                }
                WireMessage::RangeRequest(mut body) => {
                    if !matches!(body.last.checked_sub(body.first), Some(above) if above < 64) {
                        body.last = body.first;
                    }
                    WireMessage::RangeRequest(body)
                }
                other => other,
            })
            .boxed()
    }

    proptest! {
        #[test]
        fn a_recovery_message_decodes_to_itself(message in any_recovery_message()) {
            prop_assert_eq!(validated(&message), Ok(()));
            let bytes = encode(&message);
            prop_assert_eq!(&bytes, &bytes_of(&items_of(&message)));
            prop_assert_eq!(decode(&bytes), Ok(decoded(&message)));
        }

        /// A body that was built is one the decoder accepts back exactly
        /// when `validate` says so, and the two refuse it alike.
        #[test]
        fn validate_and_the_decoder_refuse_the_same_bodies(message in any_body()) {
            let read = decode(&encode(&message));
            match validated(&message) {
                Ok(()) => prop_assert_eq!(read, Ok(decoded(&message))),
                Err(error) => prop_assert_eq!(read, Err(error)),
            }
        }
    }

    proptest! {
        // Each case encodes and reads up to a third of a megabyte.
        #![proptest_config(ProptestConfig::with_cases(96))]

        /// The same of a response around its limits: as many messages as
        /// a list may hold and more, messages as long as a message may be
        /// and longer, more bytes than a response may hold, and a status
        /// that carries nothing with messages behind it. The two name the
        /// same limit, whichever of them the response breaks.
        #[test]
        fn validate_and_the_decoder_refuse_the_same_responses_at_their_limits(
            message in any_response_at_a_limit(),
        ) {
            let bytes = encode(&message);
            prop_assert!(bytes.len() <= crate::wire::MAX_MESSAGE_LEN);
            let read = decode(&bytes);
            match validated(&message) {
                Ok(()) => prop_assert_eq!(read, Ok(decoded(&message))),
                Err(error) => prop_assert_eq!(read, Err(error)),
            }
        }

        /// What a message counts for is the length of its encoding,
        /// whatever its integers and its payload.
        #[test]
        fn the_size_of_a_message_is_the_length_of_its_encoding(message in any_dissemination()) {
            let encoded = message.encode();
            prop_assert_eq!(embedded_len(&message), encoded.len());
            prop_assert_eq!(embedded(&message).encoded().len(), encoded.len() + 2 + usize::from(encoded.len() > 255));
        }

        /// A response with one byte of an embedded message changed, or
        /// one of its lengths, is refused or is another response: the
        /// reader never panics and never reads the same message twice.
        #[test]
        fn a_changed_response_is_refused_or_is_what_was_changed(
            message in any_recovery_message(),
            at in any::<Index>(),
            change in 1_u8..=255,
        ) {
            let mut bytes = encode(&message);
            let at = at.index(bytes.len());
            bytes[at] ^= change;
            match decode(&bytes) {
                Ok(Decoded::Message(read)) => {
                    prop_assert_ne!(&read, &message);
                    prop_assert_eq!(encode(&read), bytes);
                }
                Ok(Decoded::UnknownKind(kind)) => prop_assert!(kind > 5),
                Err(_) => {}
            }
        }
    }
}
