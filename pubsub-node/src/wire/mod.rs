//! The wire codec: the bytes of one protocol message as a session carries
//! it.
//!
//! [`cip`](crate::cip) owns the bytes that are hashed or signed; this module
//! owns the bytes that are transmitted. One protocol message is one CBOR
//! item, an array of a kind and a body:
//!
//! ```cddl
//! protocol_message =
//!     [ 0, message ]          ; dissemination: the CIP's `message` array, unchanged
//!   / [ 1, link_control ]     ; the link handshake
//!   / [ 2, catch_up_request ]   ; kinds 2 to 5: message recovery,
//!   / [ 3, catch_up_response ]  ; laid out in `recovery::wire`
//!   / [ 4, range_request ]
//!   / [ 5, range_response ]
//!   ; any uint is a syntactically valid kind
//!
//! link_control =
//!   [ emitter   : bytes .size 32
//!   , action    : 0 / 1 / 2 / 3      ; Request, Accepted, Terminated, Rejected
//!   , topic     : bytes .size 32
//!   , epoch     : uint
//!   , signature : bytes .size 64     ; over the link signature input; opaque here
//!   ]
//! ```
//!
//! The encoding is deterministic CBOR: arrays and byte strings of definite
//! length, every integer and every length in its shortest form, no tags, no
//! floats, no maps, no text, `null` where a body says a field may be
//! absent, and exactly one item with nothing after it.
//! [`encode`] writes that form and no other. [`decode`] accepts that form
//! and no other: it reads an item whatever the width of its integers, and
//! then requires the bytes it read to be the bytes [`encode`] gives for what
//! it read ([`WireError::NonCanonical`]).
//!
//! A kind this code does not know is not an error. [`decode`] answers
//! [`Decoded::UnknownKind`] once the two-item array head and the kind are
//! read and are in their shortest form; what follows them is not looked at.
//! A node skips such a message, so a kind can be added later without
//! breaking the nodes that do not know it. The body of an existing kind
//! never changes: a changed body is a new kind.
//!
//! The bytes come from a peer. Every length is compared with the bytes
//! that are present before anything is copied; nothing is allocated whose
//! size the input states without the bytes to back it: a list of messages
//! is given room for as many as the bytes behind its head can hold, and
//! for no more than its limit; and no input makes [`decode`] panic.
//!
//! The values of the core and the values of this module meet in one place,
//! the crate's own module `wire::convert`.

use crate::cip::message::{self, DecodedMessage, MessageDecodeError};
use crate::recovery::wire::{
    CatchUpRequestBody, CatchUpResponseBody, RangeRequestBody, RangeResponseBody,
};

pub(crate) mod convert;
pub mod link;

pub use link::LinkControl;

/// The largest payload of a session frame: one type byte and one protocol
/// message. The same in every node of a deployment: a node with a smaller
/// limit would cut larger messages out of everything it forwards.
pub const MAX_FRAME_PAYLOAD: usize = 1_048_576;

/// The longest protocol message: what a frame of [`MAX_FRAME_PAYLOAD`]
/// bytes holds beside its type byte.
pub const MAX_MESSAGE_LEN: usize = MAX_FRAME_PAYLOAD - 1;

/// The largest payload of a published message.
pub const MAX_MESSAGE_PAYLOAD: usize = message::MAX_PAYLOAD_LEN;

/// The largest dissemination message, in its envelope, fits a frame.
const _: () = assert!(2 + message::MAX_ENCODED_LEN_V2 <= MAX_MESSAGE_LEN);

/// What a message is to the session that carries it: the queue it waits in
/// and the limit it counts against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameClass {
    /// Link handshake messages.
    Control,
    /// Published messages.
    Data,
    /// Requests for missed messages.
    RecoveryRequest,
    /// Answers to such requests.
    RecoveryResponse,
}

/// Why bytes were refused as a protocol message, or why a value has no
/// encoding.
///
/// `field` names the part of the message the error is about. For a
/// dissemination message, which [`cip::message`](crate::cip::message)
/// decodes, every failure of structure is [`BadType`](Self::BadType) with
/// the field `message`, and one that is longer than the longest there is
/// is [`TooLarge`](Self::TooLarge) with that field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// The input ends inside an item, or a byte string announces more
    /// bytes than follow.
    #[error("input ended before the item was complete")]
    Truncated,
    /// Bytes follow the one item.
    #[error("bytes after the end of the item")]
    TrailingBytes,
    /// Well-formed, but not the one encoding [`encode`] gives its content:
    /// an integer or a length is not in its shortest form.
    #[error("not in deterministic form")]
    NonCanonical,
    /// An item is not of the type its place requires, or its head is one
    /// this encoding never uses (an indefinite length, a reserved value).
    #[error("unexpected CBOR type for {field}")]
    BadType {
        /// The part of the message.
        field: &'static str,
    },
    /// A byte string or an array does not have the length its place
    /// requires.
    #[error("{field} has length {got}, expected {expected}")]
    BadLength {
        /// The part of the message.
        field: &'static str,
        /// The length required.
        expected: usize,
        /// The length announced.
        got: usize,
    },
    /// An item of the right type holds a value its place does not allow.
    #[error("{field} is out of range")]
    BadValue {
        /// The part of the message.
        field: &'static str,
    },
    /// Larger than a limit: a length in bytes, or, for a list of
    /// messages, their number.
    #[error("{field} is {got}, limit {limit}")]
    TooLarge {
        /// The part of the message.
        field: &'static str,
        /// The limit.
        limit: usize,
        /// The length or the number found.
        got: usize,
    },
    /// A value of the core that has no encoding: a value of the prototype
    /// profile. The text says which.
    #[error("value has no wire encoding in this profile: {0}")]
    NotEncodable(&'static str),
}

impl From<MessageDecodeError> for WireError {
    fn from(error: MessageDecodeError) -> Self {
        match error {
            MessageDecodeError::Malformed => Self::BadType { field: "message" },
            MessageDecodeError::PayloadTooLarge { got, max } => Self::TooLarge {
                field: "payload",
                limit: max,
                got,
            },
            MessageDecodeError::NotDeterministic => Self::NonCanonical,
        }
    }
}

/// The body of one message kind.
///
/// Adding a kind is a type that implements this, a variant of
/// [`WireMessage`], one arm each in [`encode`] and [`decode`], and one in
/// each direction of the conversion from and to the values of the core. No
/// byte of an existing kind changes.
pub trait WireBody: Sized {
    /// The kind number that precedes the body.
    const KIND: u64;
    /// The class of a frame that carries the body.
    const CLASS: FrameClass;

    /// Appends the body item, in deterministic form, to `out`.
    fn encode_body(&self, out: &mut Vec<u8>);

    /// Reads exactly one body item from `body`, which is all the bytes
    /// after the kind. An integer or a length may be in any width here:
    /// [`decode`] compares the bytes with [`encode_body`](Self::encode_body)
    /// of the result and refuses any other form.
    fn decode_body(body: &[u8]) -> Result<Self, WireError>;
}

/// A published message, kind 0: the CIP's `message` array byte for byte.
impl WireBody for DecodedMessage {
    const KIND: u64 = 0;
    const CLASS: FrameClass = FrameClass::Data;

    /// The payload is written whatever its length;
    /// [`decode_body`](Self::decode_body) and the conversion from a value
    /// of the core are where the limit is applied.
    fn encode_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode());
    }

    /// The CIP's decoder, which accepts the deterministic form only.
    ///
    /// A body longer than the longest message there is, which that decoder
    /// answers as malformed without reading it, is
    /// [`TooLarge`](WireError::TooLarge) here: a payload over the limit is
    /// then too large however far over it is, and not only where the
    /// decoder gets as far as the payload.
    fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        if body.len() > message::MAX_ENCODED_LEN_V2 {
            return Err(WireError::TooLarge {
                field: "message",
                limit: message::MAX_ENCODED_LEN_V2,
                got: body.len(),
            });
        }
        Ok(message::decode_cbor(body)?)
    }
}

/// One protocol message, as the wire holds it: raw bytes of fixed sizes,
/// not the identifiers of the core.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireMessage {
    /// A published message.
    Dissemination(DecodedMessage),
    /// A link handshake message.
    Link(LinkControl),
    /// A request for the newest messages of a topic's publishers.
    CatchUpRequest(CatchUpRequestBody),
    /// The answer to one.
    CatchUpResponse(CatchUpResponseBody),
    /// A request for a range of one publisher's messages.
    RangeRequest(RangeRequestBody),
    /// The answer to one.
    RangeResponse(RangeResponseBody),
}

impl WireMessage {
    /// The kind number the message is written under.
    #[must_use]
    pub fn kind(&self) -> u64 {
        match self {
            Self::Dissemination(_) => DecodedMessage::KIND,
            Self::Link(_) => LinkControl::KIND,
            Self::CatchUpRequest(_) => CatchUpRequestBody::KIND,
            Self::CatchUpResponse(_) => CatchUpResponseBody::KIND,
            Self::RangeRequest(_) => RangeRequestBody::KIND,
            Self::RangeResponse(_) => RangeResponseBody::KIND,
        }
    }

    /// The class of a frame that carries the message.
    #[must_use]
    pub fn class(&self) -> FrameClass {
        match self {
            Self::Dissemination(_) => DecodedMessage::CLASS,
            Self::Link(_) => LinkControl::CLASS,
            Self::CatchUpRequest(_) => CatchUpRequestBody::CLASS,
            Self::CatchUpResponse(_) => CatchUpResponseBody::CLASS,
            Self::RangeRequest(_) => RangeRequestBody::CLASS,
            Self::RangeResponse(_) => RangeResponseBody::CLASS,
        }
    }
}

/// What [`decode`] read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// A message of a kind this code knows.
    Message(WireMessage),
    /// A message of the kind given, which this code does not know. Its
    /// body was not read. The message is to be skipped.
    UnknownKind(u64),
}

/// The bytes of `message`: the two-item array head, the kind, the body.
///
/// Every value has an encoding. Whether [`decode`] accepts it back is
/// another matter: a payload above [`MAX_MESSAGE_PAYLOAD`] is written and
/// would be refused, and so is a recovery body beyond one of its limits.
/// The conversion from a value of the core does not build such a value.
#[must_use]
pub fn encode(message: &WireMessage) -> Vec<u8> {
    match message {
        WireMessage::Dissemination(body) => enveloped(body),
        WireMessage::Link(body) => enveloped(body),
        WireMessage::CatchUpRequest(body) => enveloped(body),
        WireMessage::CatchUpResponse(body) => enveloped(body),
        WireMessage::RangeRequest(body) => enveloped(body),
        WireMessage::RangeResponse(body) => enveloped(body),
    }
}

/// The header of kind `B` and the body behind it.
fn enveloped<B: WireBody>(body: &B) -> Vec<u8> {
    let mut out = Vec::new();
    write_array(&mut out, ENVELOPE_LEN);
    write_uint(&mut out, B::KIND);
    body.encode_body(&mut out);
    out
}

/// Reads one protocol message from untrusted bytes.
///
/// Accepted are exactly the outputs of [`encode`] for a payload of at most
/// [`MAX_MESSAGE_PAYLOAD`] bytes and a recovery body within its limits
/// (`recovery::wire`), and, as [`Decoded::UnknownKind`], any
/// bytes that begin with the two-item array head and a kind other than
/// those of [`WireMessage`], both in their shortest form.
///
/// In order: an input longer than [`MAX_MESSAGE_LEN`] is
/// [`TooLarge`](WireError::TooLarge); the outer item must be an array of
/// two; the kind an unsigned integer; both in their shortest form, else
/// [`NonCanonical`](WireError::NonCanonical); then the body is read by its
/// kind and compared with its own encoding.
pub fn decode(bytes: &[u8]) -> Result<Decoded, WireError> {
    if bytes.len() > MAX_MESSAGE_LEN {
        return Err(WireError::TooLarge {
            field: "protocol message",
            limit: MAX_MESSAGE_LEN,
            got: bytes.len(),
        });
    }
    let mut reader = Reader::new(bytes);
    reader.array("envelope", ENVELOPE_LEN)?;
    let kind = reader.uint("kind")?;

    // The header was read in whatever width it came in. The body begins
    // where the header in its shortest form ends, and a header in any
    // other form is refused here, whatever the kind.
    let envelope = shortest_head(ARRAY, ENVELOPE_LEN as u64);
    let kind_head = shortest_head(UNSIGNED, kind);
    let body = bytes
        .strip_prefix(envelope.as_slice())
        .and_then(|rest| rest.strip_prefix(kind_head.as_slice()))
        .ok_or(WireError::NonCanonical)?;

    let message = match kind {
        DecodedMessage::KIND => WireMessage::Dissemination(canonical_body(body)?),
        LinkControl::KIND => WireMessage::Link(canonical_body(body)?),
        CatchUpRequestBody::KIND => WireMessage::CatchUpRequest(canonical_body(body)?),
        CatchUpResponseBody::KIND => WireMessage::CatchUpResponse(canonical_body(body)?),
        RangeRequestBody::KIND => WireMessage::RangeRequest(canonical_body(body)?),
        RangeResponseBody::KIND => WireMessage::RangeResponse(canonical_body(body)?),
        _ => return Ok(Decoded::UnknownKind(kind)),
    };
    Ok(Decoded::Message(message))
}

/// Reads a body and requires it to be the encoding of what was read.
///
/// The buffer the encoding is written to has the length of the body. That
/// is enough: what was read came out of the body, and no form of it is
/// shorter than the one the encoder writes.
fn canonical_body<B: WireBody>(body: &[u8]) -> Result<B, WireError> {
    let value = B::decode_body(body)?;
    let mut encoded = Vec::with_capacity(body.len());
    value.encode_body(&mut encoded);
    if encoded != body {
        return Err(WireError::NonCanonical);
    }
    Ok(value)
}

// ---- the CBOR this codec reads and writes ----

/// The number of items of the outer array: the kind and the body.
const ENVELOPE_LEN: usize = 2;

/// The major types in use: an unsigned integer, a byte string, an array.
const UNSIGNED: u8 = 0;
const BYTES: u8 = 2;
const ARRAY: u8 = 4;

/// The one simple value in use: `null`, for a field that is absent. It is
/// one byte and has no other form.
const NULL: u8 = 0xf6;

/// The head of an item in its shortest form: at most nine bytes, held
/// inline so that writing one allocates nothing.
struct Head {
    bytes: [u8; 9],
    len: usize,
}

impl Head {
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The head of an item of major type `major` with the argument `argument`
/// (the value of an integer, the length of a string or an array), in the
/// fewest bytes that hold it.
fn shortest_head(major: u8, argument: u64) -> Head {
    let argument_bytes = argument.to_be_bytes();
    // The additional information of the initial byte, and how many of the
    // argument's low bytes follow it.
    let (information, width) = match argument {
        0..=23 => (argument_bytes[7], 0),
        24..=0xff => (24, 1),
        0x100..=0xffff => (25, 2),
        0x1_0000..=0xffff_ffff => (26, 4),
        _ => (27, 8),
    };
    let mut bytes = [0; 9];
    bytes[0] = (major << 5) | information;
    bytes[1..=width].copy_from_slice(&argument_bytes[8 - width..]);
    Head {
        bytes,
        len: 1 + width,
    }
}

/// How many bytes the head of an item with the argument `argument` takes
/// in its shortest form.
pub(crate) fn head_len(argument: u64) -> usize {
    shortest_head(UNSIGNED, argument).len
}

/// Appends an unsigned integer.
pub(crate) fn write_uint(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(shortest_head(UNSIGNED, value).as_slice());
}

/// Appends the head of an array of `len` items. The items follow.
pub(crate) fn write_array(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(shortest_head(ARRAY, len as u64).as_slice());
}

/// Appends a byte string.
pub(crate) fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(shortest_head(BYTES, bytes.len() as u64).as_slice());
    out.extend_from_slice(bytes);
}

/// Appends `null`.
pub(crate) fn write_null(out: &mut Vec<u8>) {
    out.push(NULL);
}

/// Reads items from untrusted bytes, in whatever width their heads are
/// written. Nothing is allocated, and no length the bytes state is used
/// before it was compared with the bytes that are there.
pub(crate) struct Reader<'a> {
    /// What has not been read yet.
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// How many bytes have not been read yet.
    pub(crate) fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// The next `N` bytes.
    fn take<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let (taken, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(WireError::Truncated)?;
        self.rest = rest;
        Ok(*taken)
    }

    /// The major type and the argument of the next item's head.
    fn head(&mut self, field: &'static str) -> Result<(u8, u64), WireError> {
        let [initial] = self.take()?;
        let argument = match initial & 0x1f {
            immediate @ 0..=23 => u64::from(immediate),
            24 => u64::from(u8::from_be_bytes(self.take()?)),
            25 => u64::from(u16::from_be_bytes(self.take()?)),
            26 => u64::from(u32::from_be_bytes(self.take()?)),
            27 => u64::from_be_bytes(self.take()?),
            // 28 to 30 are reserved, and 31 is an indefinite length or the
            // break that ends one.
            _ => return Err(WireError::BadType { field }),
        };
        Ok((initial >> 5, argument))
    }

    /// The argument of the next item's head, which must be of `major`.
    fn argument_of(&mut self, major: u8, field: &'static str) -> Result<u64, WireError> {
        let (found, argument) = self.head(field)?;
        if found != major {
            return Err(WireError::BadType { field });
        }
        Ok(argument)
    }

    /// An unsigned integer.
    pub(crate) fn uint(&mut self, field: &'static str) -> Result<u64, WireError> {
        self.argument_of(UNSIGNED, field)
    }

    /// The head of an array of exactly `expected` items. The items follow.
    pub(crate) fn array(&mut self, field: &'static str, expected: usize) -> Result<(), WireError> {
        let got = length(self.argument_of(ARRAY, field)?);
        if got != expected {
            return Err(WireError::BadLength {
                field,
                expected,
                got,
            });
        }
        Ok(())
    }

    /// The head of an array of at most `limit` items: how many it
    /// announces. The items follow. More is [`WireError::TooLarge`],
    /// whatever follows the head.
    pub(crate) fn array_up_to(
        &mut self,
        field: &'static str,
        limit: usize,
    ) -> Result<usize, WireError> {
        let got = length(self.argument_of(ARRAY, field)?);
        if got > limit {
            return Err(WireError::TooLarge { field, limit, got });
        }
        Ok(got)
    }

    /// A byte string of at most `limit` bytes, borrowed from the input.
    /// One that announces more is [`WireError::TooLarge`], whether or not
    /// the bytes follow; one within the limit that announces more bytes
    /// than follow is [`WireError::Truncated`].
    pub(crate) fn bytes_up_to(
        &mut self,
        field: &'static str,
        limit: usize,
    ) -> Result<&'a [u8], WireError> {
        let got = length(self.argument_of(BYTES, field)?);
        if got > limit {
            return Err(WireError::TooLarge { field, limit, got });
        }
        let (taken, rest) = self
            .rest
            .split_at_checked(got)
            .ok_or(WireError::Truncated)?;
        self.rest = rest;
        Ok(taken)
    }

    /// `null`, which is `None`, or a byte string of exactly `N` bytes.
    pub(crate) fn null_or_bytes<const N: usize>(
        &mut self,
        field: &'static str,
    ) -> Result<Option<[u8; N]>, WireError> {
        if let Some((&NULL, rest)) = self.rest.split_first() {
            self.rest = rest;
            return Ok(None);
        }
        self.bytes(field).map(Some)
    }

    /// A byte string of exactly `N` bytes. A string that announces more
    /// bytes than follow is [`WireError::Truncated`], whatever `N` is.
    pub(crate) fn bytes<const N: usize>(
        &mut self,
        field: &'static str,
    ) -> Result<[u8; N], WireError> {
        let got = length(self.argument_of(BYTES, field)?);
        if got > self.rest.len() {
            return Err(WireError::Truncated);
        }
        if got != N {
            return Err(WireError::BadLength {
                field,
                expected: N,
                got,
            });
        }
        self.take()
    }

    /// Nothing may be left.
    pub(crate) fn end(self) -> Result<(), WireError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

/// A length a head states, as a number of bytes or items. One beyond what
/// this machine can address is beyond any input, and reads as the largest
/// length there is.
fn length(argument: u64) -> usize {
    usize::try_from(argument).unwrap_or(usize::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;
    use proptest::sample::Index;

    use super::{
        decode, encode, Decoded, FrameClass, LinkControl, WireBody, WireError, WireMessage,
        MAX_FRAME_PAYLOAD, MAX_MESSAGE_LEN, MAX_MESSAGE_PAYLOAD,
    };
    use crate::cip;
    use crate::cip::link::Action;
    use crate::cip::message::{DecodedMessage, MessageDecodeError};
    use crate::crypto::ed25519::Ed25519Signer;
    use crate::crypto::scheme::SignatureScheme;
    use crate::crypto::Signer;
    use crate::recovery::wire::tests::{any_recovery_message, recovery_items};

    pub(crate) fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    pub(crate) fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().expect("test vector has its length")
    }

    /// `first, first + 1, …`.
    pub(crate) fn counting<const N: usize>(first: u8) -> [u8; N] {
        let mut out = [0; N];
        for (byte, value) in out.iter_mut().zip(first..) {
            *byte = value;
        }
        out
    }

    // ---- a reference encoder, written from RFC 8949 and not from the code ----

    pub(crate) const UNSIGNED: u8 = 0;
    pub(crate) const NEGATIVE: u8 = 1;
    pub(crate) const BYTES: u8 = 2;
    pub(crate) const TEXT: u8 = 3;
    pub(crate) const ARRAY: u8 = 4;
    pub(crate) const MAP: u8 = 5;
    pub(crate) const TAG: u8 = 6;
    pub(crate) const SIMPLE: u8 = 7;

    /// The widths an item's argument can be written in: 0 puts it in the
    /// initial byte.
    pub(crate) const WIDTHS: [usize; 5] = [0, 1, 2, 4, 8];

    /// The least of [`WIDTHS`] that holds `value`.
    pub(crate) fn shortest_width(value: u64) -> usize {
        match value {
            0..=23 => 0,
            24..=0xff => 1,
            0x100..=0xffff => 2,
            0x1_0000..=0xffff_ffff => 4,
            _ => 8,
        }
    }

    /// The head of a CBOR item with its argument in `width` bytes, shortest
    /// or not.
    pub(crate) fn head_of_width(major: u8, value: u64, width: usize) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let (info, argument) = match width {
            0 => (
                u8::try_from(value).expect("fits the initial byte"),
                &bytes[8..],
            ),
            1 => (24, &bytes[7..]),
            2 => (25, &bytes[6..]),
            4 => (26, &bytes[4..]),
            8 => (27, &bytes[..]),
            _ => panic!("no such head width"),
        };
        assert!(info < 28 && (width > 0 || value < 24));
        assert!(width >= shortest_width(value), "the value is cut");
        let mut out = vec![(major << 5) | info];
        out.extend_from_slice(argument);
        out
    }

    /// The head of a CBOR item in its shortest form.
    pub(crate) fn head(major: u8, value: u64) -> Vec<u8> {
        head_of_width(major, value, shortest_width(value))
    }

    /// One item of an encoding: a head, and for a byte string its content.
    /// The items of an array follow its head as items of their own.
    #[derive(Clone, Debug)]
    pub(crate) struct Item {
        pub(crate) major: u8,
        pub(crate) argument: u64,
        pub(crate) content: Vec<u8>,
    }

    impl Item {
        pub(crate) fn uint(value: u64) -> Self {
            Self {
                major: UNSIGNED,
                argument: value,
                content: vec![],
            }
        }

        pub(crate) fn array(len: u64) -> Self {
            Self {
                major: ARRAY,
                argument: len,
                content: vec![],
            }
        }

        pub(crate) fn bytes(content: &[u8]) -> Self {
            Self {
                major: BYTES,
                argument: content.len() as u64,
                content: content.to_vec(),
            }
        }

        /// `null`: the simple value 22.
        pub(crate) fn null() -> Self {
            Self {
                major: SIMPLE,
                argument: 22,
                content: vec![],
            }
        }

        /// The item with its head in `width` bytes.
        pub(crate) fn at_width(&self, width: usize) -> Vec<u8> {
            let mut out = head_of_width(self.major, self.argument, width);
            out.extend_from_slice(&self.content);
            out
        }

        /// The item in deterministic form.
        pub(crate) fn encoded(&self) -> Vec<u8> {
            self.at_width(shortest_width(self.argument))
        }

        /// The widths above the shortest: each gives a well-formed head
        /// that is not the deterministic one. A simple value has none: it
        /// is one byte, and the wider heads of its major type are floats
        /// and a form that is not well-formed for a value below 32.
        pub(crate) fn wider_widths(&self) -> Vec<usize> {
            if self.major == SIMPLE {
                return Vec::new();
            }
            let shortest = shortest_width(self.argument);
            WIDTHS.into_iter().filter(|w| *w > shortest).collect()
        }
    }

    /// The places of the items every message begins with.
    pub(crate) const ENVELOPE: usize = 0;
    pub(crate) const BODY: usize = 2;

    /// The places of the fields of a link message, and their names in an
    /// error.
    pub(crate) const LINK_EMITTER: usize = 3;
    pub(crate) const LINK_ACTION: usize = 4;
    pub(crate) const LINK_TOPIC: usize = 5;
    pub(crate) const LINK_EPOCH: usize = 6;
    pub(crate) const LINK_SIGNATURE: usize = 7;
    pub(crate) const LINK_FIELDS: [&str; 8] = [
        "envelope",
        "kind",
        "link control",
        "emitter",
        "action",
        "topic",
        "epoch",
        "signature",
    ];

    /// The place of the payload of a dissemination message.
    const MESSAGE_PAYLOAD: usize = 8;

    /// The eight items of a link message, laid out from the module
    /// documentation. The action's number is the documentation's, not
    /// `Action::byte`.
    pub(crate) fn link_items(link: &LinkControl) -> Vec<Item> {
        let action = match link.action {
            Action::Request => 0,
            Action::Accepted => 1,
            Action::Terminated => 2,
            Action::Rejected => 3,
        };
        vec![
            Item::array(2),
            Item::uint(1),
            Item::array(5),
            Item::bytes(&link.emitter),
            Item::uint(action),
            Item::bytes(&link.topic),
            Item::uint(link.epoch),
            Item::bytes(&link.signature),
        ]
    }

    /// The ten items of a dissemination message: the envelope, the kind,
    /// and the CIP's array of seven.
    pub(crate) fn dissemination_items(message: &DecodedMessage) -> Vec<Item> {
        // Version 2 names its scheme after the topic.
        let scheme = message.scheme;
        let version_2 = scheme != SignatureScheme::Ed25519;
        let alg_id = version_2.then(|| Item::uint(u64::from(scheme.alg_id())));
        [
            Item::array(2),
            Item::uint(0),
            Item::array(if version_2 { 8 } else { 7 }),
            Item::bytes(&message.topic),
        ]
        .into_iter()
        .chain(alg_id)
        .chain([
            Item::bytes(&message.publisher),
            Item::bytes(&message.parent),
            Item::uint(message.sequence),
            Item::uint(message.timestamp_ms),
            Item::bytes(&message.payload),
            Item::bytes(&message.signature),
        ])
        .collect()
    }

    pub(crate) fn items_of(message: &WireMessage) -> Vec<Item> {
        match message {
            WireMessage::Dissemination(message) => dissemination_items(message),
            WireMessage::Link(link) => link_items(link),
            WireMessage::CatchUpRequest(body) => recovery_items::catch_up_request(body),
            WireMessage::CatchUpResponse(body) => recovery_items::catch_up_response(body),
            WireMessage::RangeRequest(body) => recovery_items::range_request(body),
            WireMessage::RangeResponse(body) => recovery_items::range_response(body),
        }
    }

    /// The items one after another, each in deterministic form.
    pub(crate) fn bytes_of(items: &[Item]) -> Vec<u8> {
        items.iter().flat_map(Item::encoded).collect()
    }

    /// The same with the item at `place` replaced by the bytes given.
    pub(crate) fn bytes_with(items: &[Item], place: usize, replacement: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (at, item) in items.iter().enumerate() {
            if at == place {
                out.extend_from_slice(replacement);
            } else {
                out.extend_from_slice(&item.encoded());
            }
        }
        out
    }

    /// The deterministic header of a message of kind `kind`.
    fn header(kind: u64) -> Vec<u8> {
        [head(ARRAY, 2), head(UNSIGNED, kind)].concat()
    }

    fn link(link: LinkControl) -> Decoded {
        Decoded::Message(WireMessage::Link(link))
    }

    fn dissemination(message: DecodedMessage) -> Decoded {
        Decoded::Message(WireMessage::Dissemination(message))
    }

    const BAD_MESSAGE: WireError = WireError::BadType { field: "message" };

    // ---- vectors ----

    /// RFC 8032 test 1's seed and key, and test 2's key.
    pub(crate) const SEED_1: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    pub(crate) const KEY_1: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    pub(crate) const KEY_2: &str =
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    /// The signature of key 1 over the link signature input for the
    /// deployment `c0 … db`, the emitter key 1, the recipient key 2, a
    /// Request, the topic `00 … 1f` and epoch 7: the pinned vector of
    /// `cip::link`.
    pub(crate) const LINK_SIGNATURE_V3: &str =
        "a5f868aaa85405ee9f1f48a5bdcc263bc2b9568c89793a8c66f9fb848100aac2\
         5ac99af8d69a736c03631db1afc6e67a3278fc9c5f3aa492c979b16ff35bf60a";

    /// That Request as a protocol message.
    pub(crate) const LINK_VECTOR: &str = "8201\
         85\
         5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\
         00\
         5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         07\
         5840a5f868aaa85405ee9f1f48a5bdcc263bc2b9568c89793a8c66f9fb848100aac2\
         5ac99af8d69a736c03631db1afc6e67a3278fc9c5f3aa492c979b16ff35bf60a";

    pub(crate) fn link_vector() -> LinkControl {
        LinkControl {
            emitter: array(KEY_1),
            action: Action::Request,
            topic: counting(0x00),
            epoch: 7,
            signature: array(LINK_SIGNATURE_V3),
        }
    }

    #[test]
    fn the_link_vector_is_139_bytes() {
        // The signature is re-derived from its inputs before it is pinned.
        let preimage = cip::link::preimage_v3(
            &counting(0xc0),
            &array(KEY_1),
            &array(KEY_2),
            Action::Request,
            &counting(0x00),
            7,
        );
        let signer = Ed25519Signer::from_seed(&array(SEED_1));
        assert_eq!(signer.public_key_bytes(), array::<32>(KEY_1));
        assert_eq!(signer.sign(&preimage).as_bytes(), unhex(LINK_SIGNATURE_V3));

        let expected = unhex(LINK_VECTOR);
        assert_eq!(expected.len(), 139);
        assert_eq!(encode(&WireMessage::Link(link_vector())), expected);
        assert_eq!(decode(&expected), Ok(link(link_vector())));
    }

    // The link message of the design's appendix (transport-wire.md,
    // appendix A): the same fields, with the signature the design computed
    // over the CIP's draft input, `pubsub/link/v2`. The codec does not
    // look inside a signature, so the bytes around it are the same.
    #[test]
    fn the_link_vector_of_the_design() {
        let draft_preimage = unhex(
            "0000000e7075627375622f6c696e6b2f7632\
             00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\
             00\
             00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             0000000000000007",
        );
        assert_eq!(draft_preimage.len(), 99);
        let signature = "a5142dea1dc2f41b3b4d6599e7e5f7aaccc7276c2c0cd26efc1865d8afa33d8a\
                         83ce1f1191aebc7d3f4441754e61751f561cd453e516cc5c440fd3e9742c7504";
        let signer = Ed25519Signer::from_seed(&array(SEED_1));
        assert_eq!(signer.sign(&draft_preimage).as_bytes(), unhex(signature));

        let expected = unhex(
            "8201\
             85\
             5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\
             00\
             5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             07\
             5840a5142dea1dc2f41b3b4d6599e7e5f7aaccc7276c2c0cd26efc1865d8afa33d8a\
             83ce1f1191aebc7d3f4441754e61751f561cd453e516cc5c440fd3e9742c7504",
        );
        assert_eq!(expected.len(), 139);
        let message = LinkControl {
            signature: array(signature),
            ..link_vector()
        };
        assert_eq!(encode(&WireMessage::Link(message.clone())), expected);
        assert_eq!(decode(&expected), Ok(link(message)));
    }

    /// The signature of key 1 over the signature input of the CIP's message
    /// vector (docs/cip/message-encoding-vector.md): the pinned vector of
    /// `cip::message`.
    const MESSAGE_SIGNATURE: &str =
        "aaa77e66b9002e6623447f1397eb7acb82445af83c364796a39d03ea586be37f\
         370a76a4d3739009b2e20ce6363315ba4bbdbcd29b936b526606aed1f2ed1309";

    /// The CIP's message vector as a protocol message: `82 00` and the
    /// message array.
    pub(crate) const DISSEMINATION_VECTOR: &str = "8200\
         875820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\
         5820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
         182a1b0000018bcfe5687b4568656c6c6f\
         5840aaa77e66b9002e6623447f1397eb7acb82445af83c364796a39d03ea586be37f\
         370a76a4d3739009b2e20ce6363315ba4bbdbcd29b936b526606aed1f2ed1309";

    pub(crate) fn message_vector() -> DecodedMessage {
        DecodedMessage {
            topic: counting(0x00),
            scheme: SignatureScheme::Ed25519,
            publisher: array(KEY_1),
            parent: counting(0x20),
            sequence: 42,
            timestamp_ms: 1_700_000_000_123,
            payload: b"hello".to_vec(),
            signature: array::<64>(MESSAGE_SIGNATURE).to_vec(),
        }
    }

    #[test]
    fn the_dissemination_vector_is_188_bytes() {
        let vector = message_vector();
        let signer = Ed25519Signer::from_seed(&array(SEED_1));
        assert_eq!(
            signer
                .sign(&cip::message::preimage(&vector.fields()))
                .as_bytes(),
            unhex(MESSAGE_SIGNATURE),
        );

        let expected = unhex(DISSEMINATION_VECTOR);
        assert_eq!(expected.len(), 188);
        assert_eq!(expected[..5], [0x82, 0x00, 0x87, 0x58, 0x20]);
        assert_eq!(
            encode(&WireMessage::Dissemination(vector.clone())),
            expected
        );
        assert_eq!(decode(&expected), Ok(dissemination(vector)));
    }

    #[test]
    fn a_dissemination_body_is_the_cip_encoding_of_the_message() {
        let vector = message_vector();
        let body = vector.encode();
        assert_eq!(body.len(), 186);
        let encoded = encode(&WireMessage::Dissemination(vector));
        assert_eq!(encoded[..2], [0x82, 0x00]);
        assert_eq!(encoded[2..], body);
    }

    #[test]
    fn the_reference_encoder_reproduces_the_vectors() {
        assert_eq!(bytes_of(&link_items(&link_vector())), unhex(LINK_VECTOR));
        assert_eq!(
            bytes_of(&dissemination_items(&message_vector())),
            unhex(DISSEMINATION_VECTOR),
        );
    }

    #[test]
    fn a_message_has_the_kind_and_the_class_of_its_body() {
        let published = WireMessage::Dissemination(message_vector());
        assert_eq!(published.kind(), 0);
        assert_eq!(published.class(), FrameClass::Data);
        assert_eq!(<DecodedMessage as WireBody>::KIND, 0);
        assert_eq!(<DecodedMessage as WireBody>::CLASS, FrameClass::Data);

        let handshake = WireMessage::Link(link_vector());
        assert_eq!(handshake.kind(), 1);
        assert_eq!(handshake.class(), FrameClass::Control);
        assert_eq!(<LinkControl as WireBody>::KIND, 1);
        assert_eq!(<LinkControl as WireBody>::CLASS, FrameClass::Control);
    }

    // ---- unknown kinds ----

    #[test]
    fn a_kind_this_code_does_not_know_is_an_unknown_kind() {
        let link_body = &unhex(LINK_VECTOR)[2..];
        // 6 is the first unassigned kind.
        for kind in [
            6,
            1 << 40,
            7,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            u64::MAX,
        ] {
            let bytes = [header(kind), link_body.to_vec()].concat();
            assert_eq!(
                decode(&bytes),
                Ok(Decoded::UnknownKind(kind)),
                "kind {kind}"
            );
        }
        assert_eq!(header(6), [0x82, 0x06]);
        assert_eq!(header(1 << 40), [0x82, 0x1b, 0, 0, 0x01, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn the_body_of_an_unknown_kind_is_not_read() {
        let bodies: [&[u8]; 9] = [
            // Nothing at all.
            &[],
            // One well-formed item, and two.
            &[0x00],
            &[0x00, 0x00],
            // A byte string that announces more than follows.
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            // An indefinite-length array without its break; a break alone.
            &[0x9f, 0x01],
            &[0xff],
            // Reserved heads.
            &[0x1c],
            &[0x1f, 0x1e, 0x1d],
            // A tag, a map, a float.
            &[0xc2, 0xa1, 0x00, 0xfb, 0x00],
        ];
        for body in bodies {
            for kind in [6, 1 << 40] {
                let bytes = [header(kind), body.to_vec()].concat();
                assert_eq!(
                    decode(&bytes),
                    Ok(Decoded::UnknownKind(kind)),
                    "{body:02x?}"
                );
            }
        }
    }

    #[test]
    fn an_unknown_kind_behind_a_wider_head_is_not_canonical() {
        let body = &unhex(LINK_VECTOR)[2..];
        for kind in [6_u64, 300, 1 << 40] {
            for width in Item::uint(kind).wider_widths() {
                let bytes = [
                    head(ARRAY, 2),
                    head_of_width(UNSIGNED, kind, width),
                    body.to_vec(),
                ]
                .concat();
                assert_eq!(
                    decode(&bytes),
                    Err(WireError::NonCanonical),
                    "kind {kind} in {width} bytes",
                );
            }
            for width in [1, 2, 4, 8] {
                let bytes = [
                    head_of_width(ARRAY, 2, width),
                    head(UNSIGNED, kind),
                    body.to_vec(),
                ]
                .concat();
                assert_eq!(
                    decode(&bytes),
                    Err(WireError::NonCanonical),
                    "kind {kind} behind an array head of {width} bytes",
                );
            }
        }
    }

    // ---- the envelope ----

    #[test]
    fn an_outer_item_that_is_not_an_array_of_two_is_refused() {
        let rest = &unhex(LINK_VECTOR)[1..];
        let envelope = |head: Vec<u8>| decode(&[head, rest.to_vec()].concat());
        let bad_type = Err(WireError::BadType { field: "envelope" });

        for major in [UNSIGNED, NEGATIVE, BYTES, TEXT, MAP, TAG, SIMPLE] {
            assert_eq!(envelope(head(major, 2)), bad_type, "major type {major}");
        }
        // An indefinite-length array, with and without its break.
        assert_eq!(envelope(vec![0x9f]), bad_type);
        let mut closed = [vec![0x9f], rest.to_vec()].concat();
        closed.push(0xff);
        assert_eq!(decode(&closed), bad_type);
        // The three reserved values of the additional information.
        for reserved in [0x9c, 0x9d, 0x9e] {
            assert_eq!(envelope(vec![reserved]), bad_type);
        }

        for len in [0, 1, 3, 23, 24, 1 << 40, u64::MAX] {
            assert_eq!(
                envelope(head(ARRAY, len)),
                Err(WireError::BadLength {
                    field: "envelope",
                    expected: 2,
                    got: usize::try_from(len).expect("a 64-bit target"),
                }),
                "an array of {len}",
            );
        }
    }

    #[test]
    fn a_kind_that_is_not_an_unsigned_integer_is_refused() {
        let body = &unhex(LINK_VECTOR)[2..];
        let bad_type = Err(WireError::BadType { field: "kind" });
        for major in [NEGATIVE, BYTES, TEXT, ARRAY, MAP, TAG, SIMPLE] {
            let bytes = [head(ARRAY, 2), head(major, 1), body.to_vec()].concat();
            assert_eq!(decode(&bytes), bad_type, "major type {major}");
        }
        for reserved in [0x1c, 0x1d, 0x1e, 0x1f] {
            let bytes = [head(ARRAY, 2), vec![reserved], body.to_vec()].concat();
            assert_eq!(decode(&bytes), bad_type, "initial byte {reserved:#04x}");
        }
    }

    // ---- strictness ----

    /// Every head of both vectors, in every width above its shortest.
    #[test]
    fn every_wider_integer_and_length_is_refused() {
        let mut cases = 0;
        for items in [
            link_items(&link_vector()),
            dissemination_items(&message_vector()),
        ] {
            for (place, item) in items.iter().enumerate() {
                for width in item.wider_widths() {
                    let bytes = bytes_with(&items, place, &item.at_width(width));
                    assert_eq!(
                        decode(&bytes),
                        Err(WireError::NonCanonical),
                        "item {place} of {} in {width} bytes",
                        items.len(),
                    );
                    cases += 1;
                }
            }
        }
        // Eight heads and ten, four wider forms each, less the forms that
        // are not wider: one for each of the three byte strings of a link
        // message, one for each of the four of a dissemination message
        // and for its sequence number (42, one byte in its shortest form),
        // and all four for its timestamp (eight bytes).
        assert_eq!(cases, (8 * 4 - 3) + (10 * 4 - 5 - 4));
    }

    #[test]
    fn an_integer_at_each_width_is_accepted_only_in_its_shortest_form() {
        for epoch in [
            0,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            u64::MAX,
        ] {
            let message = LinkControl {
                epoch,
                ..link_vector()
            };
            let items = link_items(&message);
            assert_eq!(decode(&bytes_of(&items)), Ok(link(message.clone())));
            for width in items[LINK_EPOCH].wider_widths() {
                let bytes = bytes_with(&items, LINK_EPOCH, &items[LINK_EPOCH].at_width(width));
                assert_eq!(
                    decode(&bytes),
                    Err(WireError::NonCanonical),
                    "epoch {epoch} in {width} bytes",
                );
            }
        }
    }

    #[test]
    fn an_indefinite_length_is_refused() {
        // `9f`, the items, and the break `ff`; and the same without the
        // break.
        let items = link_items(&link_vector());
        for (place, field) in [(ENVELOPE, "envelope"), (BODY, "link control")] {
            let open = bytes_with(&items, place, &[0x9f]);
            let mut closed = open.clone();
            closed.push(0xff);
            for bytes in [open, closed] {
                assert_eq!(decode(&bytes), Err(WireError::BadType { field }));
            }
        }
        // `5f`, one chunk with the same bytes, `ff`.
        for place in [LINK_EMITTER, LINK_TOPIC, LINK_SIGNATURE] {
            let chunked = [vec![0x5f], items[place].encoded(), vec![0xff]].concat();
            assert_eq!(
                decode(&bytes_with(&items, place, &chunked)),
                Err(WireError::BadType {
                    field: LINK_FIELDS[place]
                }),
            );
        }

        let items = dissemination_items(&message_vector());
        let chunked = [vec![0x5f], items[MESSAGE_PAYLOAD].encoded(), vec![0xff]].concat();
        assert_eq!(
            decode(&bytes_with(&items, MESSAGE_PAYLOAD, &chunked)),
            Err(BAD_MESSAGE),
        );
        let mut open = bytes_with(&items, BODY, &[0x9f]);
        open.push(0xff);
        assert_eq!(decode(&open), Err(BAD_MESSAGE));
    }

    #[test]
    fn trailing_bytes_are_refused() {
        for trailer in [
            &[0x00_u8][..],
            &[0xff],
            &[0x40],
            &[0xf6, 0xf6],
            &[0x82, 0x01],
        ] {
            let mut bytes = unhex(LINK_VECTOR);
            bytes.extend_from_slice(trailer);
            assert_eq!(decode(&bytes), Err(WireError::TrailingBytes));

            // The CIP's decoder has one answer for every failure of
            // structure.
            let mut bytes = unhex(DISSEMINATION_VECTOR);
            bytes.extend_from_slice(trailer);
            assert_eq!(decode(&bytes), Err(BAD_MESSAGE));
        }
        // A whole second message after the first.
        let twice = [unhex(LINK_VECTOR), unhex(LINK_VECTOR)].concat();
        assert_eq!(decode(&twice), Err(WireError::TrailingBytes));
    }

    #[test]
    fn every_truncation_of_a_link_message_is_truncated() {
        let bytes = unhex(LINK_VECTOR);
        for len in 0..bytes.len() {
            assert_eq!(
                decode(&bytes[..len]),
                Err(WireError::Truncated),
                "the first {len} bytes",
            );
        }
        // And with the widest epoch.
        let widest = bytes_of(&link_items(&LinkControl {
            epoch: u64::MAX,
            ..link_vector()
        }));
        assert_eq!(widest.len(), 147);
        for len in 0..widest.len() {
            assert_eq!(decode(&widest[..len]), Err(WireError::Truncated));
        }
    }

    #[test]
    fn every_truncation_of_a_dissemination_message_is_refused() {
        let bytes = unhex(DISSEMINATION_VECTOR);
        // Inside the header the input ends; behind it the body is not a
        // message.
        assert_eq!(decode(&bytes[..0]), Err(WireError::Truncated));
        assert_eq!(decode(&bytes[..1]), Err(WireError::Truncated));
        for len in 2..bytes.len() {
            assert_eq!(
                decode(&bytes[..len]),
                Err(BAD_MESSAGE),
                "the first {len} bytes"
            );
        }
    }

    #[test]
    fn a_declared_length_beyond_the_input_is_truncated() {
        // A head that announces up to 2^64 − 1 bytes in an input of 139. A
        // decoder that reserved the announced length first would abort
        // here.
        let items = link_items(&link_vector());
        for announced in [u64::MAX, 1 << 62, 1 << 40, u64::from(u32::MAX), 70_000, 138] {
            for place in [LINK_EMITTER, LINK_TOPIC, LINK_SIGNATURE] {
                let bytes = bytes_with(&items, place, &head(BYTES, announced));
                assert_eq!(
                    decode(&bytes),
                    Err(WireError::Truncated),
                    "{} of {announced} bytes",
                    LINK_FIELDS[place],
                );
            }
        }
        let items = dissemination_items(&message_vector());
        for announced in [u64::MAX, 1 << 62, 1 << 40, u64::from(u32::MAX), 70_000] {
            let bytes = bytes_with(&items, MESSAGE_PAYLOAD, &head(BYTES, announced));
            assert_eq!(decode(&bytes), Err(BAD_MESSAGE));
        }
    }

    // ---- limits ----

    fn message_with_payload_len(len: usize) -> DecodedMessage {
        DecodedMessage {
            sequence: u64::MAX,
            timestamp_ms: u64::MAX,
            payload: vec![0x5a; len],
            ..message_vector()
        }
    }

    #[test]
    fn the_limits_are_those_of_the_design() {
        assert_eq!(MAX_FRAME_PAYLOAD, 1_048_576);
        assert_eq!(MAX_MESSAGE_LEN, 1_048_575);
        assert_eq!(MAX_MESSAGE_PAYLOAD, 65_536);
    }

    #[test]
    fn the_largest_dissemination_message_round_trips() {
        let largest = message_with_payload_len(MAX_MESSAGE_PAYLOAD);
        let bytes = encode(&WireMessage::Dissemination(largest.clone()));
        assert_eq!(bytes.len(), 2 + cip::message::MAX_ENCODED_LEN);
        assert_eq!(bytes.len(), 65_730);
        assert_eq!(decode(&bytes), Ok(dissemination(largest)));
    }

    #[test]
    fn an_oversize_payload_is_refused() {
        let over = DecodedMessage {
            sequence: 0,
            timestamp_ms: 0,
            ..message_with_payload_len(MAX_MESSAGE_PAYLOAD + 1)
        };
        let bytes = encode(&WireMessage::Dissemination(over));
        assert_eq!(bytes[..2], [0x82, 0x00]);
        assert_eq!(
            decode(&bytes),
            Err(WireError::TooLarge {
                field: "payload",
                limit: 65_536,
                got: 65_537,
            }),
        );
    }

    /// A payload over the limit is too large whatever the widths of the
    /// integers before it, and however far over it is. Where the message
    /// is no longer than the longest there is, the CIP's decoder meets the
    /// payload and names it; a longer one is refused by its length.
    #[test]
    fn an_oversize_payload_is_too_large_at_every_width_and_length() {
        let shortest = |len| DecodedMessage {
            sequence: 0,
            timestamp_ms: 0,
            ..message_with_payload_len(len)
        };
        let payload = |got| WireError::TooLarge {
            field: "payload",
            limit: 65_536,
            got,
        };
        let message = |got| WireError::TooLarge {
            field: "message",
            limit: 73_522,
            got,
        };
        let cases = [
            // The longest body the CIP's decoder reads, the longest message
            // of either version, and one byte more.
            (shortest(73_346), 73_522, payload(73_346)),
            (shortest(73_347), 73_523, message(73_523)),
            // Over the longest message of version 1 and still read.
            (shortest(65_553), 65_729, payload(65_553)),
            (message_with_payload_len(65_537), 65_729, payload(65_537)),
            // One byte over the limit behind integers of nine bytes.
            (message_with_payload_len(73_331), 73_523, message(73_523)),
            (shortest(80_000), 80_176, message(80_176)),
            (message_with_payload_len(80_000), 80_192, message(80_192)),
        ];
        for (over, body_len, expected) in cases {
            let bytes = encode(&WireMessage::Dissemination(over));
            assert_eq!(bytes.len(), 2 + body_len);
            assert_eq!(decode(&bytes), Err(expected), "a body of {body_len} bytes");
        }
    }

    /// A body longer than the longest published message of either version
    /// is refused by its length, whatever it holds: the largest message
    /// with a byte behind it, and bytes that are no message at all.
    #[test]
    fn a_dissemination_body_longer_than_the_longest_message_is_too_large() {
        assert_eq!(cip::message::MAX_ENCODED_LEN_V2, 73_522);
        let too_large = Err(WireError::TooLarge {
            field: "message",
            limit: 73_522,
            got: 73_523,
        });
        let largest =
            crate::recovery::wire::tests::slh(message_with_payload_len(MAX_MESSAGE_PAYLOAD));
        let mut bytes = encode(&WireMessage::Dissemination(largest));
        assert_eq!(bytes.len(), 2 + 73_522);
        bytes.push(0x00);
        assert_eq!(decode(&bytes), too_large);

        // The largest message of version 1 with a byte behind it is read,
        // and is not a message.
        let mut bytes = encode(&WireMessage::Dissemination(message_with_payload_len(
            MAX_MESSAGE_PAYLOAD,
        )));
        bytes.push(0x00);
        assert_eq!(decode(&bytes), Err(BAD_MESSAGE));

        let mut garbage = header(0);
        garbage.resize(2 + 73_523, 0xff);
        assert_eq!(decode(&garbage), too_large);
        // One byte less is read, and is not a message.
        garbage.pop();
        assert_eq!(decode(&garbage), Err(BAD_MESSAGE));
    }

    #[test]
    fn an_input_longer_than_a_frame_holds_is_refused_unread() {
        let too_large = |got| {
            Err(WireError::TooLarge {
                field: "protocol message",
                limit: 1_048_575,
                got,
            })
        };
        // An unknown kind, whose body is not read: the longest that is
        // skipped and the shortest that is refused.
        let mut bytes = header(6);
        bytes.resize(MAX_MESSAGE_LEN, 0);
        assert_eq!(decode(&bytes), Ok(Decoded::UnknownKind(6)));
        bytes.push(0);
        assert_eq!(decode(&bytes), too_large(MAX_MESSAGE_LEN + 1));

        // The length is looked at before the first byte is.
        let garbage = vec![0xff; MAX_MESSAGE_LEN + 1];
        assert_eq!(decode(&garbage), too_large(MAX_MESSAGE_LEN + 1));
        let mut link = unhex(LINK_VECTOR);
        link.resize(2 * MAX_FRAME_PAYLOAD, 0);
        assert_eq!(decode(&link), too_large(2 * MAX_FRAME_PAYLOAD));
    }

    #[test]
    fn a_failure_of_the_cip_decoder_has_its_wire_error() {
        assert_eq!(
            WireError::from(MessageDecodeError::Malformed),
            WireError::BadType { field: "message" },
        );
        assert_eq!(
            WireError::from(MessageDecodeError::PayloadTooLarge { got: 9, max: 7 }),
            WireError::TooLarge {
                field: "payload",
                limit: 7,
                got: 9,
            },
        );
        assert_eq!(
            WireError::from(MessageDecodeError::NotDeterministic),
            WireError::NonCanonical,
        );
    }

    // ---- properties ----

    /// Integers spread over the five widths of a CBOR head.
    pub(crate) fn any_integer() -> impl Strategy<Value = u64> {
        prop_oneof![
            0_u64..24,
            24_u64..=0xff,
            0x100_u64..=0xffff,
            0x1_0000_u64..=0xffff_ffff,
            0x1_0000_0000_u64..=u64::MAX,
        ]
    }

    pub(crate) fn any_signature() -> impl Strategy<Value = [u8; 64]> {
        (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_map(|(r, s)| {
            let mut signature = [0; 64];
            signature[..32].copy_from_slice(&r);
            signature[32..].copy_from_slice(&s);
            signature
        })
    }

    pub(crate) fn any_action() -> impl Strategy<Value = Action> {
        prop_oneof![
            Just(Action::Request),
            Just(Action::Accepted),
            Just(Action::Terminated),
            Just(Action::Rejected),
        ]
    }

    pub(crate) fn any_link() -> impl Strategy<Value = LinkControl> {
        (
            any::<[u8; 32]>(),
            any_action(),
            any::<[u8; 32]>(),
            any_integer(),
            any_signature(),
        )
            .prop_map(|(emitter, action, topic, epoch, signature)| LinkControl {
                emitter,
                action,
                topic,
                epoch,
                signature,
            })
    }

    /// Payloads over the head widths that stay cheap to generate; the
    /// five-byte head only occurs near the limit and has its own tests.
    pub(crate) fn any_payload() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..24),
            proptest::collection::vec(any::<u8>(), 24..256),
            proptest::collection::vec(any::<u8>(), 256..700),
        ]
    }

    pub(crate) fn any_dissemination() -> impl Strategy<Value = DecodedMessage> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any_integer(),
            any_integer(),
            any_payload(),
            any_signature(),
            proptest::bool::weighted(0.25),
        )
            .prop_map(
                |(topic, publisher, parent, sequence, timestamp_ms, payload, signature, v2)| {
                    // Now and then a message of version 2, its signature
                    // the Ed25519 one repeated to the scheme's length.
                    let (scheme, signature) = if v2 {
                        let scheme = SignatureScheme::SlhDsaSha2_128s;
                        let long = signature
                            .iter()
                            .copied()
                            .cycle()
                            .take(scheme.signature_len())
                            .collect();
                        (scheme, long)
                    } else {
                        (SignatureScheme::Ed25519, signature.to_vec())
                    };
                    DecodedMessage {
                        topic,
                        scheme,
                        publisher,
                        parent,
                        sequence,
                        timestamp_ms,
                        payload,
                        signature,
                    }
                },
            )
    }

    pub(crate) fn any_wire_message() -> impl Strategy<Value = WireMessage> {
        prop_oneof![
            any_link().prop_map(WireMessage::Link),
            any_dissemination().prop_map(WireMessage::Dissemination),
            any_recovery_message(),
        ]
    }

    /// Bytes as a peer might send them, weighted towards inputs that get
    /// past the first checks: bytes drawn uniformly are refused at the
    /// first byte 255 times in 256. The valid messages among them are
    /// written by the reference encoder, not by `encode`.
    fn peer_bytes() -> impl Strategy<Value = Vec<u8>> {
        let anything = || proptest::collection::vec(any::<u8>(), 0..400);
        let valid = || any_wire_message().prop_map(|message| bytes_of(&items_of(&message)));
        prop_oneof![
            anything(),
            // A header, and anything behind it.
            (any_integer(), anything()).prop_map(|(kind, rest)| [header(kind), rest].concat()),
            (0_u64..6, anything()).prop_map(|(kind, rest)| [header(kind), rest].concat()),
            // A message with one byte changed.
            (valid(), any::<Index>(), 1_u8..=255).prop_map(|(mut bytes, at, change)| {
                let at = at.index(bytes.len());
                bytes[at] ^= change;
                bytes
            }),
            // A message cut short, or with something behind it.
            (valid(), any::<Index>()).prop_map(|(mut bytes, at)| {
                bytes.truncate(at.index(bytes.len()));
                bytes
            }),
            (valid(), anything()).prop_map(|(bytes, rest)| [bytes, rest].concat()),
            // A message with one head in another width.
            (any_wire_message(), any::<Index>(), 0_usize..5).prop_map(|(message, at, width)| {
                let items = items_of(&message);
                let place = at.index(items.len());
                let width = if items[place].wider_widths().is_empty() {
                    shortest_width(items[place].argument)
                } else {
                    WIDTHS[width].max(shortest_width(items[place].argument))
                };
                bytes_with(&items, place, &items[place].at_width(width))
            }),
            valid(),
        ]
    }

    proptest! {
        #[test]
        fn a_message_decodes_to_itself(message in any_wire_message()) {
            prop_assert_eq!(decode(&encode(&message)), Ok(Decoded::Message(message)));
        }

        #[test]
        fn the_encoding_is_that_of_the_reference_encoder(message in any_wire_message()) {
            prop_assert_eq!(encode(&message), bytes_of(&items_of(&message)));
        }

        /// The canonical form: whatever decodes is what `encode` writes
        /// for it, so no two inputs decode to the same message. And no
        /// input makes the decoder panic.
        #[test]
        fn only_the_encoding_of_a_message_decodes_to_it(bytes in peer_bytes()) {
            match decode(&bytes) {
                Ok(Decoded::Message(message)) => prop_assert_eq!(encode(&message), bytes),
                Ok(Decoded::UnknownKind(kind)) => {
                    prop_assert!(kind > 5);
                    prop_assert!(bytes.starts_with(&header(kind)));
                }
                Err(_) => {}
            }
        }

        #[test]
        fn what_is_decoded_owns_no_more_than_the_input_held(bytes in peer_bytes()) {
            if let Ok(Decoded::Message(WireMessage::Dissemination(message))) = decode(&bytes) {
                prop_assert!(message.payload.len() <= bytes.len());
                prop_assert!(message.payload.capacity() <= bytes.len());
            }
        }

        #[test]
        fn an_unknown_kind_is_skipped_whatever_follows_it(
            kind in any_integer().prop_filter("a kind with a body here", |kind| *kind > 5),
            rest in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            let bytes = [header(kind), rest].concat();
            prop_assert_eq!(decode(&bytes), Ok(Decoded::UnknownKind(kind)));
        }

        #[test]
        fn a_wider_head_is_never_accepted(
            message in any_wire_message(),
            at in any::<Index>(),
            width in 0_usize..5,
        ) {
            let items = items_of(&message);
            let place = at.index(items.len());
            let width = WIDTHS[width];
            prop_assume!(items[place].wider_widths().contains(&width));
            let bytes = bytes_with(&items, place, &items[place].at_width(width));
            prop_assert_eq!(decode(&bytes), Err(WireError::NonCanonical));
        }

        #[test]
        fn a_message_cut_short_is_refused(message in any_wire_message(), at in any::<Index>()) {
            let bytes = bytes_of(&items_of(&message));
            let len = at.index(bytes.len());
            let expected = match message {
                WireMessage::Dissemination(_) if len >= 2 => BAD_MESSAGE,
                _ => WireError::Truncated,
            };
            prop_assert_eq!(decode(&bytes[..len]), Err(expected));
        }

        #[test]
        fn a_message_with_bytes_behind_it_is_refused(
            message in any_wire_message(),
            rest in proptest::collection::vec(any::<u8>(), 1..40),
        ) {
            let expected = match message {
                WireMessage::Dissemination(_) => BAD_MESSAGE,
                _ => WireError::TrailingBytes,
            };
            let bytes = [bytes_of(&items_of(&message)), rest].concat();
            prop_assert_eq!(decode(&bytes), Err(expected));
        }
    }
}
