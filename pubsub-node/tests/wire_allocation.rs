//! What reading a protocol message allocates.
//!
//! The bytes of a protocol message come from a peer, so nothing may be
//! allocated whose size the bytes state. A test that only looks at what
//! the decoder returns cannot see that: an allocation made and dropped on
//! the way leaves no trace, and one of a gigabyte for an input of a hundred
//! bytes succeeds on a machine that hands out memory it has not yet
//! backed. So this test binary measures. Its allocator is the system's,
//! with a counter in front that records what the measuring thread asks
//! for.
//!
//! What it finds, and holds, for a published message and a link message:
//! no request is larger than the input and a fixed reserve of 18 bytes,
//! or than the 32 bytes of the text of an error where that is more; no
//! input costs more than five requests; a message that is accepted costs
//! exactly what its length, its payload's length and its signature's
//! length say, of either version; a message that
//! is read and refused because it is in another form than its encoding
//! costs that one encoding; and what the envelope refuses, or a link
//! message that cannot be read, costs nothing.
//!
//! A recovery request is like a link message. A recovery response carries
//! lists of messages, and holds them in a list of its own: what reading
//! one asks for is bounded by the bytes that are there, not by what they
//! announce. A list is given room for the messages the bytes behind its
//! head can hold, which is at most the input and a sixth of it; each
//! message costs what a published one costs; nothing is asked for a list
//! or a message beyond its limit, or for one the input does not hold; and
//! a response that is accepted costs exactly what its messages say.
//!
//! The counter is the one place in the crate's tests where `unsafe`
//! appears: an allocator cannot be written without it. Every method hands
//! its arguments to the system allocator unchanged.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use proptest::prelude::*;
use proptest::sample::Index;
use pubsub_node::cip::link::Action;
use pubsub_node::cip::message::{
    DecodedMessage, MAX_ENCODED_LEN, MAX_ENCODED_LEN_V2, MAX_PAYLOAD_LEN,
};
use pubsub_node::recovery::wire::{
    CatchUpRequestBody, CatchUpResponseBody, RangeRequestBody, RangeResponseBody,
};
use pubsub_node::recovery::{ResponseStatus, MAX_RESPONSE_BYTES};
use pubsub_node::wire::{
    decode, encode, Decoded, LinkControl, WireError, WireMessage, MAX_MESSAGE_LEN,
    MAX_MESSAGE_PAYLOAD,
};
use pubsub_node::SignatureScheme;

// ---- the instrument ----

struct Counting;

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
    static USAGE: Cell<Usage> = const { Cell::new(Usage::NONE) };
}

/// What a piece of work asked the allocator for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Usage {
    /// The number of requests, a growth of an allocation counting as one.
    requests: usize,
    /// The largest request, in bytes.
    largest: usize,
    /// The sum of all requests, in bytes.
    total: usize,
}

impl Usage {
    const NONE: Self = Self {
        requests: 0,
        largest: 0,
        total: 0,
    };
}

fn record(size: usize) {
    // A thread that is ending has no counters any more, and is not the one
    // being measured.
    let _ = MEASURING.try_with(|measuring| {
        if measuring.get() {
            let _ = USAGE.try_with(|usage| {
                let before = usage.get();
                usage.set(Usage {
                    requests: before.requests + 1,
                    largest: before.largest.max(size),
                    total: before.total.saturating_add(size),
                });
            });
        }
    });
}

// SAFETY: each method passes the arguments it was given to the same method
// of the system allocator and returns what that returns, so the caller's
// obligations are the system allocator's own. `record` touches two
// thread-local cells of plain integers, which are not allocated.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: the caller's contract for `alloc`, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract for `dealloc`, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: the caller's contract for `alloc_zeroed`, passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        // SAFETY: the caller's contract for `realloc`, passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Runs `work` and says what it asked the allocator for, on this thread.
fn measured<T>(work: impl FnOnce() -> T) -> (T, Usage) {
    USAGE.with(|usage| usage.set(Usage::NONE));
    MEASURING.with(|measuring| measuring.set(true));
    let out = work();
    MEASURING.with(|measuring| measuring.set(false));
    (out, USAGE.with(Cell::get))
}

#[test]
fn the_instrument_sees_an_allocation_and_its_size() {
    let ((), usage) = measured(|| ());
    assert_eq!(usage, Usage::NONE);

    let (held, usage) = measured(|| Vec::<u8>::with_capacity(1000));
    assert_eq!(held.capacity(), 1000);
    assert_eq!(
        usage,
        Usage {
            requests: 1,
            largest: 1000,
            total: 1000,
        },
    );

    // Made and dropped inside the work: still seen.
    let ((), usage) = measured(|| drop(vec![0_u8; 300]));
    assert_eq!(usage.requests, 1);
    assert_eq!(usage.largest, 300);

    // A growth is a request of the new size.
    let mut grown = Vec::<u8>::with_capacity(10);
    let ((), usage) = measured(|| grown.reserve_exact(500));
    assert_eq!(usage.requests, 1);
    assert!(usage.largest >= 500);

    // Nothing is counted outside a measurement.
    drop(vec![0_u8; 4096]);
    let ((), usage) = measured(|| ());
    assert_eq!(usage, Usage::NONE);
}

// ---- messages ----

fn link() -> LinkControl {
    LinkControl {
        emitter: [0x11; 32],
        action: Action::Request,
        topic: [0x22; 32],
        epoch: 7,
        signature: [0x33; 64],
    }
}

fn message(payload_len: usize) -> DecodedMessage {
    DecodedMessage {
        topic: [0x22; 32],
        scheme: pubsub_node::SignatureScheme::Ed25519,
        publisher: [0x11; 32],
        parent: [0x44; 32],
        sequence: 42,
        timestamp_ms: 1_700_000_000_123,
        payload: vec![0x5a; payload_len],
        signature: vec![0x33; 64],
    }
}

/// A published message with both integers and the payload's length in
/// their shortest heads, of one byte each.
fn shortest(payload_len: usize) -> DecodedMessage {
    DecodedMessage {
        sequence: 0,
        timestamp_ms: 0,
        ..message(payload_len)
    }
}

/// The bytes of a published message around its payload at their widest:
/// both integers in nine bytes and the payload's length in five. The
/// encoder of the CIP's message reserves as many beside the payload for
/// every message it writes, whatever that message needs.
const WIDEST_AROUND_PAYLOAD: usize = MAX_ENCODED_LEN - MAX_PAYLOAD_LEN;

/// The shortest protocol message that carries a published message: the two
/// bytes of the envelope, and the CIP's array with both integers and the
/// length of an empty payload in one byte each.
const SHORTEST_PUBLISHED: usize = 174;

/// The most one request exceeds the input by, which is what the encoder
/// reserves and the shortest message does not use: eight bytes for each
/// integer and four for the payload's length, less the two bytes of the
/// envelope, which are input and are not encoded again.
const RESERVE: usize = WIDEST_AROUND_PAYLOAD - SHORTEST_PUBLISHED;

/// Reading a message that is accepted makes at most this many requests:
/// the CIP's decoder encodes what it read to compare and copies the
/// payload and the signature, and the envelope encodes the body to
/// compare, into a buffer of the body's length, through the CIP's encoder.
const MOST_REQUESTS: usize = 5;

/// A published message that is refused for its structure may cost one
/// request of this many bytes at most, whatever its length: the CBOR
/// library that reads it puts a short fixed text into the error it
/// returns for an item of the wrong type. For an input of a few bytes that
/// is more than the input and the reserve.
const ERROR_TEXT: usize = 32;

/// What reading an accepted published message of `input_len` bytes with a
/// payload of `payload_len` asks for, exactly: the CIP's decoder encodes
/// what it read into the widest buffer and copies the payload and the
/// signature, once each, into their own lengths; the envelope encodes the
/// body again, through the same encoder, into a buffer of the body's
/// length.
fn usage_of_published(input_len: usize, payload_len: usize) -> Usage {
    usage_of_published_as(input_len, payload_len, SignatureScheme::Ed25519)
}

/// The CBOR bytes around the payload of a message of `scheme` at their
/// widest, which the CIP's encoder reserves for each message it writes.
fn widest_around_payload(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::Ed25519 => WIDEST_AROUND_PAYLOAD,
        SignatureScheme::SlhDsaSha2_128s => WIDEST_AROUND_PAYLOAD_V2,
    }
}

/// [`usage_of_published`] for a message of `scheme`, whose widest buffer
/// and signature are its scheme's.
fn usage_of_published_as(input_len: usize, payload_len: usize, scheme: SignatureScheme) -> Usage {
    let encoded = widest_around_payload(scheme) + payload_len;
    let body = input_len - 2;
    Usage {
        // An empty payload is copied into nothing.
        requests: 4 + usize::from(payload_len > 0),
        largest: encoded,
        total: 2 * encoded + payload_len + scheme.signature_len() + body,
    }
}

#[test]
fn the_reserve_is_what_the_shortest_message_leaves_of_the_widest() {
    assert_eq!(WIDEST_AROUND_PAYLOAD, 192);
    let bytes = encode(&WireMessage::Dissemination(shortest(0)));
    assert_eq!(bytes.len(), SHORTEST_PUBLISHED);
    assert_eq!(RESERVE, 18);
}

// ---- a length the input announces ----

/// A byte-string head that announces `len` bytes, in eight bytes.
fn announcing(len: u64) -> Vec<u8> {
    let mut head = vec![0x5b];
    head.extend_from_slice(&len.to_be_bytes());
    head
}

#[test]
fn a_length_the_input_announces_is_not_allocated() {
    // The link message with one of its byte strings cut off behind a head
    // that announces up to 2^64 − 1 bytes. The offsets are those of the
    // three heads.
    let valid = encode(&WireMessage::Link(link()));
    assert_eq!(valid.len(), 139);
    for announced in [u64::MAX, 1 << 62, 1 << 40, 1 << 30, 16 << 20, 70_000, 200] {
        for offset in [3, 38, 73] {
            let mut bytes = valid[..offset].to_vec();
            bytes.extend_from_slice(&announcing(announced));
            bytes.extend_from_slice(&valid[offset + 2..]);
            let (result, usage) = measured(|| decode(&bytes));
            assert_eq!(result, Err(WireError::Truncated), "{announced} at {offset}");
            assert_eq!(usage, Usage::NONE, "{announced} at {offset}");
        }
    }

    // The same for the payload of a published message, and for its other
    // byte strings.
    let valid = encode(&WireMessage::Dissemination(message(5)));
    assert_eq!(valid.len(), 188);
    for announced in [u64::MAX, 1 << 62, 1 << 40, 1 << 30, 16 << 20, 70_000] {
        for offset in [3, 37, 71, 116, 122] {
            let mut bytes = valid[..offset].to_vec();
            bytes.extend_from_slice(&announcing(announced));
            let (result, usage) = measured(|| decode(&bytes));
            assert_eq!(
                result,
                Err(WireError::BadType { field: "message" }),
                "{announced} at {offset}",
            );
            assert_eq!(usage, Usage::NONE, "{announced} at {offset}");
        }
    }

    // An array head that announces as many items.
    for announced in [u64::MAX, 1 << 40, 70_000] {
        let mut envelope = vec![0x9b];
        envelope.extend_from_slice(&announced.to_be_bytes());
        envelope.extend_from_slice(&valid[1..]);
        let (result, usage) = measured(|| decode(&envelope));
        assert!(matches!(result, Err(WireError::BadLength { .. })));
        assert_eq!(usage, Usage::NONE);
    }
}

#[test]
fn a_payload_over_the_limit_is_not_copied() {
    let widest = |payload_len| DecodedMessage {
        sequence: u64::MAX,
        timestamp_ms: u64::MAX,
        ..message(payload_len)
    };
    let cases = [
        // Within the longest message there is, of either version, where
        // the CIP's decoder meets the payload: by one byte, and by all
        // that fits.
        (shortest(MAX_MESSAGE_PAYLOAD + 1), "payload"),
        (widest(MAX_MESSAGE_PAYLOAD + 1), "payload"),
        (message(70_000), "payload"),
        (shortest(MAX_MESSAGE_PAYLOAD + 7_810), "payload"),
        // Longer than the longest message, where nothing is read.
        (shortest(MAX_MESSAGE_PAYLOAD + 7_811), "message"),
        (widest(MAX_MESSAGE_PAYLOAD + 7_795), "message"),
        (message(80_000), "message"),
    ];
    for (over, field) in cases {
        let payload_len = over.payload.len();
        let bytes = encode(&WireMessage::Dissemination(over));
        let (result, usage) = measured(|| decode(&bytes));
        let expected = match field {
            "payload" => WireError::TooLarge {
                field,
                limit: MAX_MESSAGE_PAYLOAD,
                got: payload_len,
            },
            _ => WireError::TooLarge {
                field,
                limit: MAX_ENCODED_LEN_V2,
                got: bytes.len() - 2,
            },
        };
        assert_eq!(result, Err(expected), "a payload of {payload_len} bytes");
        assert_eq!(usage, Usage::NONE, "a payload of {payload_len} bytes");
    }
}

#[test]
fn an_input_longer_than_a_frame_holds_is_refused_without_allocating() {
    let bytes = vec![0x82; MAX_MESSAGE_LEN + 1];
    let (result, usage) = measured(|| decode(&bytes));
    assert!(matches!(result, Err(WireError::TooLarge { .. })));
    assert_eq!(usage, Usage::NONE);
}

#[test]
fn a_message_of_an_unknown_kind_is_skipped_without_allocating() {
    for len in [0, 1, 200, 70_000, MAX_MESSAGE_LEN - 2] {
        let mut bytes = vec![0x82, 0x06];
        bytes.resize(2 + len, 0x5b);
        let (result, usage) = measured(|| decode(&bytes));
        assert_eq!(result, Ok(Decoded::UnknownKind(6)));
        assert_eq!(usage, Usage::NONE, "a body of {len} bytes");
    }
}

#[test]
fn an_accepted_link_message_costs_its_body_once() {
    let bytes = encode(&WireMessage::Link(link()));
    let (result, usage) = measured(|| decode(&bytes));
    assert_eq!(result, Ok(Decoded::Message(WireMessage::Link(link()))));
    // The body, encoded again to be compared.
    assert_eq!(
        usage,
        Usage {
            requests: 1,
            largest: 137,
            total: 137,
        },
    );
}

/// Decodes the encoding of `message`, which must be accepted, and says how
/// long the encoding is and what reading it asked for.
fn accepted(message: &DecodedMessage) -> (usize, Usage) {
    let bytes = encode(&WireMessage::Dissemination(message.clone()));
    let (result, usage) = measured(|| decode(&bytes));
    assert_eq!(
        result,
        Ok(Decoded::Message(WireMessage::Dissemination(
            message.clone()
        ))),
    );
    (bytes.len(), usage)
}

#[test]
fn an_accepted_message_costs_its_bytes_three_times_and_its_payload_and_signature_once() {
    let widest = |payload_len| DecodedMessage {
        sequence: u64::MAX,
        timestamp_ms: u64::MAX,
        ..message(payload_len)
    };
    let mut messages = Vec::new();
    for len in [0, 1, 5, 23, 24, 255, 256, 1000, 65_535, MAX_MESSAGE_PAYLOAD] {
        messages.extend([shortest(len), message(len), widest(len)]);
    }
    for message in messages {
        let len = message.payload.len();
        let (input, usage) = accepted(&message);
        // Exactly: a second copy of the payload would be one request and
        // `len` bytes more.
        assert_eq!(usage, usage_of_published(input, len), "{len} of {input}");
        assert!(usage.requests <= MOST_REQUESTS, "{usage:?}");
        assert!(usage.largest <= input + RESERVE, "{len} of {input}");
        assert!(usage.total <= MOST_REQUESTS * (input + RESERVE));
    }
}

/// The CBOR bytes around the payload of an SLH-DSA message at their
/// widest, which the CIP's encoder reserves beside its payload.
const WIDEST_AROUND_PAYLOAD_V2: usize = MAX_ENCODED_LEN_V2 - MAX_PAYLOAD_LEN;

/// `message` as a version 2 message of an SLH-DSA publisher.
fn slh_message(message: DecodedMessage) -> DecodedMessage {
    let scheme = SignatureScheme::SlhDsaSha2_128s;
    DecodedMessage {
        scheme,
        signature: vec![0x33; scheme.signature_len()],
        ..message
    }
}

// A version 2 message costs what a version 1 message costs, with its own
// widest buffer and its own signature: up to the largest frame there is.
#[test]
fn an_accepted_version_2_message_costs_the_same_up_to_the_largest_frame() {
    assert_eq!(WIDEST_AROUND_PAYLOAD_V2, 7_986);
    let widest = |payload_len| DecodedMessage {
        sequence: u64::MAX,
        timestamp_ms: u64::MAX,
        ..slh_message(message(payload_len))
    };
    for len in [0, 1, 255, 65_535, MAX_MESSAGE_PAYLOAD] {
        for message in [
            slh_message(shortest(len)),
            slh_message(message(len)),
            widest(len),
        ] {
            let (input, usage) = accepted(&message);
            let encoded = WIDEST_AROUND_PAYLOAD_V2 + len;
            assert_eq!(
                usage,
                Usage {
                    requests: 4 + usize::from(len > 0),
                    largest: encoded,
                    total: 2 * encoded + len + 7_856 + (input - 2),
                },
                "{len} of {input}",
            );
            assert!(usage.requests <= MOST_REQUESTS);
            assert!(usage.total <= MOST_REQUESTS * (input + RESERVE));
        }
    }
    let (input, _) = accepted(&widest(MAX_MESSAGE_PAYLOAD));
    assert_eq!(input, 2 + MAX_ENCODED_LEN_V2);
}

#[test]
fn the_shortest_message_is_where_a_request_exceeds_the_input_most() {
    // Both integers and the payload's length in one byte each: the whole
    // reserve is beyond the input.
    for len in [0, 5, 23] {
        let (input, usage) = accepted(&shortest(len));
        assert_eq!(input, SHORTEST_PUBLISHED + len);
        assert_eq!(usage.largest, input + RESERVE, "a payload of {len}");
    }
    let (input, usage) = accepted(&DecodedMessage {
        sequence: 23,
        timestamp_ms: 23,
        ..message(23)
    });
    assert_eq!(usage.largest, input + RESERVE);

    // Each head that grows takes its bytes out of the reserve.
    let (input, usage) = accepted(&shortest(24));
    assert_eq!(usage.largest, input + RESERVE - 1);
    let (input, usage) = accepted(&DecodedMessage {
        sequence: 24,
        ..shortest(0)
    });
    assert_eq!(usage.largest, input + RESERVE - 1);
    let (input, usage) = accepted(&shortest(1000));
    assert_eq!(usage.largest, input + RESERVE - 2);

    // With every head at its widest the reserve is used up, and the
    // largest request is two bytes short of the input: the envelope.
    let (input, usage) = accepted(&DecodedMessage {
        sequence: u64::MAX,
        timestamp_ms: u64::MAX,
        ..message(MAX_MESSAGE_PAYLOAD)
    });
    assert_eq!(usage.largest, input - 2);
}

#[test]
fn a_refusal_by_the_cip_decoder_costs_at_most_the_text_of_an_error() {
    // An item of the wrong type where the first byte string belongs, and
    // an indefinite-length string there: four bytes of input, and one
    // request for a text longer than the input and the reserve.
    for bytes in [[0x82, 0x00, 0x87, 0x00], [0x82, 0x00, 0x87, 0x5f]] {
        let (result, usage) = measured(|| decode(&bytes));
        assert_eq!(result, Err(WireError::BadType { field: "message" }));
        assert_eq!(usage.requests, 1, "{bytes:02x?}");
        assert!(usage.largest <= ERROR_TEXT, "{usage:?}");
        assert!(usage.largest > bytes.len() + RESERVE, "{usage:?}");
    }
    // The same at the end of a message that is otherwise whole: the text
    // does not grow with the input.
    let valid = encode(&WireMessage::Dissemination(message(1000)));
    let signature_head = valid.len() - 66;
    let mut bytes = valid.clone();
    bytes[signature_head] = 0x00;
    let (result, usage) = measured(|| decode(&bytes));
    assert_eq!(result, Err(WireError::BadType { field: "message" }));
    assert_eq!(usage.requests, 1);
    assert!(usage.largest <= ERROR_TEXT, "{usage:?}");

    // Not every refusal carries a text: an input that ends inside an item
    // costs nothing.
    for len in [2, 3, 4, 40, valid.len() - 1] {
        let (result, usage) = measured(|| decode(&valid[..len]));
        assert_eq!(result, Err(WireError::BadType { field: "message" }));
        assert_eq!(usage, Usage::NONE, "the first {len} bytes");
    }
}

#[test]
fn a_message_in_another_form_than_its_encoding_costs_that_encoding() {
    // A link message with its epoch, 7, in two bytes. It is read, and
    // found by encoding it: one request of the body's length.
    let valid = encode(&WireMessage::Link(link()));
    assert_eq!(valid[72], 0x07);
    let bytes = [&valid[..72], &[0x18, 0x07], &valid[73..]].concat();
    assert_eq!(bytes.len(), 140);
    let (result, usage) = measured(|| decode(&bytes));
    assert_eq!(result, Err(WireError::NonCanonical));
    assert_eq!(
        usage,
        Usage {
            requests: 1,
            largest: 138,
            total: 138,
        },
    );

    // A published message with its sequence number, 0, in two bytes. The
    // CIP's decoder encodes what it read into the widest buffer, and the
    // envelope has nothing left to compare. The input is a byte longer
    // than the shortest, so the request exceeds it by a byte less than
    // the reserve.
    for len in [0, 5, 23, 1000] {
        let valid = encode(&WireMessage::Dissemination(shortest(len)));
        assert_eq!(valid[105], 0x00);
        let bytes = [&valid[..105], &[0x18, 0x00], &valid[106..]].concat();
        let (result, usage) = measured(|| decode(&bytes));
        assert_eq!(result, Err(WireError::NonCanonical), "a payload of {len}");
        let encoded = WIDEST_AROUND_PAYLOAD + len;
        assert_eq!(
            usage,
            Usage {
                requests: 1,
                largest: encoded,
                total: encoded,
            },
            "a payload of {len}",
        );
        assert!(usage.largest < bytes.len() + RESERVE, "a payload of {len}");
    }
    let valid = encode(&WireMessage::Dissemination(shortest(23)));
    let bytes = [&valid[..105], &[0x18, 0x00], &valid[106..]].concat();
    let (_, usage) = measured(|| decode(&bytes));
    assert_eq!(usage.largest, bytes.len() + RESERVE - 1);

    // A header in another form is refused before the body is looked at.
    let valid = encode(&WireMessage::Link(link()));
    for header in [&[0x98, 0x02, 0x01][..], &[0x82, 0x18, 0x01]] {
        let bytes = [header, &valid[2..]].concat();
        let (result, usage) = measured(|| decode(&bytes));
        assert_eq!(result, Err(WireError::NonCanonical));
        assert_eq!(usage, Usage::NONE, "{header:02x?}");
    }
}

// ---- the recovery exchange ----

fn catch_up_request(after: Option<[u8; 32]>) -> WireMessage {
    WireMessage::CatchUpRequest(CatchUpRequestBody {
        request_id: 7,
        epoch: 12,
        topic: [0x22; 32],
        after,
    })
}

fn range_request() -> WireMessage {
    WireMessage::RangeRequest(RangeRequestBody {
        request_id: 9,
        epoch: 12,
        topic: [0x22; 32],
        publisher: [0x11; 32],
        first: 1000,
        last: 1063,
    })
}

fn heads(heads: Vec<DecodedMessage>) -> WireMessage {
    WireMessage::CatchUpResponse(CatchUpResponseBody {
        request_id: 7,
        status: ResponseStatus::Complete,
        heads,
        next: None,
    })
}

fn run(run: Vec<DecodedMessage>, conflicts: Vec<DecodedMessage>) -> WireMessage {
    WireMessage::RangeResponse(RangeResponseBody {
        request_id: 9,
        status: ResponseStatus::Complete,
        run,
        conflicts,
    })
}

/// What a list holds for each of its messages.
const HELD: usize = std::mem::size_of::<DecodedMessage>();

/// The fewest bytes a message takes in a list: the shortest message
/// behind the two-byte head of its byte string.
const SHORTEST_EMBEDDED: usize = SHORTEST_PUBLISHED;

/// What reading an accepted response asks for, exactly, whose lists hold
/// messages with payloads of these lengths and whose encoding is
/// `input_len` bytes: for each list that is not empty, room for its
/// messages; for each message what the CIP's decoder asks, the widest
/// buffer and the payload; and for the comparison the body once and each
/// message once more through the CIP's encoder.
fn usage_of_response(input_len: usize, lists: &[&[usize]]) -> Usage {
    let lists: Vec<Vec<(usize, SignatureScheme)>> = lists
        .iter()
        .map(|list| {
            list.iter()
                .map(|len| (*len, SignatureScheme::Ed25519))
                .collect()
        })
        .collect();
    usage_of_response_as(input_len, &lists)
}

/// [`usage_of_response`] for lists of messages with payloads of these
/// lengths under these schemes.
fn usage_of_response_as(input_len: usize, lists: &[Vec<(usize, SignatureScheme)>]) -> Usage {
    let mut usage = Usage::NONE;
    let mut ask = |size: usize| {
        usage = Usage {
            requests: usage.requests + 1,
            largest: usage.largest.max(size),
            total: usage.total + size,
        };
    };
    for list in lists {
        if !list.is_empty() {
            ask(list.len() * HELD);
        }
        for (payload_len, scheme) in list {
            ask(widest_around_payload(*scheme) + payload_len);
            if *payload_len > 0 {
                ask(*payload_len);
            }
            ask(scheme.signature_len());
        }
    }
    ask(input_len - 2);
    for (payload_len, scheme) in lists.iter().flat_map(|list| list.iter()) {
        ask(widest_around_payload(*scheme) + payload_len);
    }
    usage
}

#[test]
fn a_list_holds_168_bytes_for_a_message_of_174_at_least() {
    // The signature is held apart, in a buffer of its own length.
    assert_eq!(HELD, 168);
    let one = encode(&heads(vec![shortest(0)]));
    let none = encode(&heads(vec![]));
    assert_eq!(one.len() - none.len(), SHORTEST_EMBEDDED);
}

// So the room of a list is at most the input and a sixth of it.
const _: () = assert!(HELD * 6 <= SHORTEST_EMBEDDED * 7);

#[test]
fn an_accepted_recovery_request_costs_its_body_once() {
    for message in [
        catch_up_request(None),
        catch_up_request(Some([0x66; 32])),
        range_request(),
    ] {
        let bytes = encode(&message);
        let (result, usage) = measured(|| decode(&bytes));
        assert_eq!(result, Ok(Decoded::Message(message)));
        let body = bytes.len() - 2;
        assert_eq!(
            usage,
            Usage {
                requests: 1,
                largest: body,
                total: body,
            },
        );
    }
}

#[test]
fn a_recovery_request_that_cannot_be_read_costs_nothing() {
    for message in [catch_up_request(Some([0x66; 32])), range_request()] {
        let valid = encode(&message);
        // Cut short anywhere.
        for len in 0..valid.len() {
            let (result, usage) = measured(|| decode(&valid[..len]));
            assert_eq!(result, Err(WireError::Truncated), "the first {len} bytes");
            assert_eq!(usage, Usage::NONE, "the first {len} bytes");
        }
        // A byte string that announces up to 2^64 − 1 bytes where the
        // topic is.
        for announced in [u64::MAX, 1 << 40, 70_000] {
            let mut bytes = valid[..5].to_vec();
            bytes.extend_from_slice(&announcing(announced));
            bytes.extend_from_slice(&valid[7..]);
            let (result, usage) = measured(|| decode(&bytes));
            assert_eq!(result, Err(WireError::Truncated), "{announced}");
            assert_eq!(usage, Usage::NONE, "{announced}");
        }
    }
    // A range the exchange does not allow is found after the body was
    // read and before it is encoded.
    let bytes = encode(&WireMessage::RangeRequest(RangeRequestBody {
        request_id: 9,
        epoch: 12,
        topic: [0x22; 32],
        publisher: [0x11; 32],
        first: 0,
        last: 64,
    }));
    let (result, usage) = measured(|| decode(&bytes));
    assert_eq!(result, Err(WireError::BadValue { field: "last" }));
    assert_eq!(usage, Usage::NONE);
}

#[test]
fn an_accepted_response_costs_what_its_messages_say() {
    let cases: [(WireMessage, Vec<&[usize]>); 6] = [
        (heads(vec![]), vec![&[]]),
        (run(vec![], vec![]), vec![&[], &[]]),
        (heads(vec![shortest(0)]), vec![&[0]]),
        (
            heads(vec![shortest(5), message(300), shortest(0)]),
            vec![&[5, 300, 0]],
        ),
        (
            run(vec![message(1000), message(0)], vec![shortest(23)]),
            vec![&[1000, 0], &[23]],
        ),
        (
            run(vec![], vec![message(MAX_MESSAGE_PAYLOAD)]),
            vec![&[], &[MAX_MESSAGE_PAYLOAD]],
        ),
    ];
    for (response, lists) in cases {
        let bytes = encode(&response);
        let (result, usage) = measured(|| decode(&bytes));
        assert_eq!(result, Ok(Decoded::Message(response)), "{lists:?}");
        assert_eq!(usage, usage_of_response(bytes.len(), &lists), "{lists:?}");
        assert!(usage.largest <= bytes.len() + bytes.len() / 6, "{lists:?}");
    }

    // Messages of version 2 among them, the largest included: each costs
    // its own widest buffer and its own signature.
    let slh = SignatureScheme::SlhDsaSha2_128s;
    let ed = SignatureScheme::Ed25519;
    let largest = DecodedMessage {
        sequence: u64::MAX,
        timestamp_ms: u64::MAX,
        ..slh_message(message(MAX_MESSAGE_PAYLOAD))
    };
    let response = run(
        vec![slh_message(shortest(0)), message(300)],
        vec![largest, slh_message(message(23))],
    );
    let lists = [
        vec![(0, slh), (300, ed)],
        vec![(MAX_MESSAGE_PAYLOAD, slh), (23, slh)],
    ];
    let bytes = encode(&response);
    let (result, usage) = measured(|| decode(&bytes));
    assert_eq!(result, Ok(Decoded::Message(response)));
    assert_eq!(usage, usage_of_response_as(bytes.len(), &lists));
    assert!(usage.largest <= bytes.len() + bytes.len() / 6);
}

#[test]
fn a_list_that_announces_more_than_its_limit_costs_nothing() {
    // The bytes up to the head of the first list.
    let before_heads = &encode(&heads(vec![]))[..5];
    let before_run = &encode(&run(vec![], vec![]))[..5];
    for (before, limit) in [(before_heads, 128_u64), (before_run, 64)] {
        for announced in [limit + 1, 70_000, 1 << 40, u64::MAX] {
            let mut bytes = before.to_vec();
            bytes.push(0x9b);
            bytes.extend_from_slice(&announced.to_be_bytes());
            // Whether or not messages follow.
            for behind in [0, 3 * SHORTEST_EMBEDDED] {
                let mut bytes = bytes.clone();
                bytes.resize(bytes.len() + behind, 0x58);
                let (result, usage) = measured(|| decode(&bytes));
                assert!(
                    matches!(result, Err(WireError::TooLarge { .. })),
                    "{announced}: {result:?}"
                );
                assert_eq!(usage, Usage::NONE, "{announced}");
            }
        }
    }
}

// A response whose status says that it carries nothing and whose list
// announces messages is refused at the head of the list: no room is made
// for the list and no message is read, however many are announced and
// whether or not they follow.
#[test]
fn a_list_of_a_response_that_carries_nothing_costs_nothing() {
    for status in [ResponseStatus::Empty, ResponseStatus::Busy] {
        let of_status = |message: WireMessage| match message {
            WireMessage::CatchUpResponse(body) => {
                WireMessage::CatchUpResponse(CatchUpResponseBody { status, ..body })
            }
            WireMessage::RangeResponse(body) => {
                WireMessage::RangeResponse(RangeResponseBody { status, ..body })
            }
            other => other,
        };
        // The message itself, the most a list may announce with nothing
        // behind it, and as many of the longest as a response may hold.
        let full = encode(&of_status(heads(vec![message(MAX_MESSAGE_PAYLOAD); 3])));
        let run_full = encode(&of_status(run(
            vec![shortest(0); 64],
            vec![message(MAX_MESSAGE_PAYLOAD); 3],
        )));
        let conflicts_only = encode(&of_status(run(vec![], vec![shortest(0); 64])));
        let mut announced = encode(&of_status(heads(vec![])))[..5].to_vec();
        announced.extend_from_slice(&[0x98, 128]);
        for bytes in [full, run_full, conflicts_only, announced] {
            let (result, usage) = measured(|| decode(&bytes));
            assert_eq!(result, Err(WireError::BadValue { field: "status" }));
            assert_eq!(usage, Usage::NONE);
        }
        // Without a message the response is read, and costs its body.
        let empty = encode(&of_status(run(vec![], vec![])));
        let (result, usage) = measured(|| decode(&empty));
        assert!(result.is_ok());
        assert_eq!(usage.requests, 1);
    }
}

#[test]
fn a_list_is_given_room_for_what_the_bytes_behind_its_head_can_hold() {
    let before = &encode(&heads(vec![]))[..5];
    // 128 messages announced, the most there may be, and behind the head
    // bytes for none, for one and for three, none of them a message.
    for (behind, room) in [
        (0, 0),
        (SHORTEST_EMBEDDED - 1, 0),
        (SHORTEST_EMBEDDED, 1),
        (3 * SHORTEST_EMBEDDED + 100, 3),
    ] {
        let mut bytes = before.to_vec();
        bytes.extend_from_slice(&[0x98, 0x80]);
        bytes.resize(bytes.len() + behind, 0x00);
        let (result, usage) = measured(|| decode(&bytes));
        assert!(result.is_err(), "{behind} bytes behind the head");
        let expected = if room == 0 {
            Usage::NONE
        } else {
            Usage {
                requests: 1,
                largest: room * HELD,
                total: room * HELD,
            }
        };
        assert_eq!(usage, expected, "{behind} bytes behind the head");
        assert!(usage.largest <= bytes.len() + bytes.len() / 6);
    }
}

#[test]
fn an_embedded_length_the_input_announces_is_not_allocated() {
    let valid = encode(&heads(vec![shortest(0), shortest(1)]));
    // The head of the first embedded message is at offset 6.
    assert_eq!(valid[6..8], [0x58, 0xac]);
    for announced in [
        u64::MAX,
        1 << 40,
        16 << 20,
        80_000,
        73_523,
        73_522,
        65_729,
        1000,
    ] {
        let mut bytes = valid[..6].to_vec();
        bytes.extend_from_slice(&announcing(announced));
        bytes.extend_from_slice(&valid[8..]);
        let (result, usage) = measured(|| decode(&bytes));
        let expected = if announced > MAX_ENCODED_LEN_V2 as u64 {
            WireError::TooLarge {
                field: "message",
                limit: MAX_ENCODED_LEN_V2,
                got: usize::try_from(announced).expect("a 64-bit machine"),
            }
        } else {
            WireError::Truncated
        };
        assert_eq!(result, Err(expected), "{announced}");
        // The room of the list, for the two messages that are there, and
        // nothing for the length.
        assert_eq!(
            usage,
            Usage {
                requests: 1,
                largest: 2 * HELD,
                total: 2 * HELD,
            },
            "{announced}",
        );
    }
}

#[test]
fn a_message_that_takes_a_response_over_its_limit_is_not_read() {
    // Three of the longest message and a fourth: the fourth is refused
    // for the limit before anything is asked for it. Of either version,
    // whose longest messages are of their own lengths.
    for (scheme, longest_len) in [
        (SignatureScheme::Ed25519, MAX_ENCODED_LEN),
        (SignatureScheme::SlhDsaSha2_128s, MAX_ENCODED_LEN_V2),
    ] {
        let longest = || {
            let base = message(MAX_MESSAGE_PAYLOAD);
            let base = if scheme == SignatureScheme::Ed25519 {
                base
            } else {
                slh_message(base)
            };
            DecodedMessage {
                sequence: u64::MAX,
                timestamp_ms: u64::MAX,
                ..base
            }
        };
        let within = encode(&heads(vec![longest(), longest(), longest()]));
        let over = encode(&heads(vec![longest(), longest(), longest(), longest()]));
        let (result, usage) = measured(|| decode(&over));
        assert_eq!(
            result,
            Err(WireError::TooLarge {
                field: "embedded messages",
                limit: MAX_RESPONSE_BYTES,
                got: 4 * longest_len,
            }),
        );
        let (_, usage_within) = measured(|| decode(&within));
        // What the three cost when they are read, without the comparison
        // that follows an accepted body, and room for one more.
        let read = usage_of_response_as(within.len(), &[vec![(MAX_MESSAGE_PAYLOAD, scheme); 3]]);
        assert_eq!(usage_within, read, "{scheme:?}");
        let compared = within.len() - 2 + 3 * longest_len;
        assert_eq!(
            usage,
            Usage {
                requests: read.requests - 4,
                largest: longest_len,
                total: read.total - compared + HELD,
            },
            "{scheme:?}",
        );
    }
}

// ---- any bytes ----

/// Integers spread over the five widths of a CBOR head. Drawn uniformly, an
/// integer is in nine bytes all but always.
fn any_integer() -> impl Strategy<Value = u64> {
    prop_oneof![
        0_u64..24,
        24_u64..=0xff,
        0x100_u64..=0xffff,
        0x1_0000_u64..=0xffff_ffff,
        0x1_0000_0000_u64..=u64::MAX,
    ]
}

fn any_message() -> impl Strategy<Value = WireMessage> {
    let any_link = (
        any::<[u8; 32]>(),
        0_u8..4,
        any::<[u8; 32]>(),
        any_integer(),
        any::<[u8; 32]>(),
    )
        .prop_map(|(emitter, action, topic, epoch, half)| {
            let mut signature = [0; 64];
            signature[..32].copy_from_slice(&half);
            WireMessage::Link(LinkControl {
                emitter,
                action: Action::from_byte(action).expect("below four"),
                topic,
                epoch,
                signature,
            })
        });
    let any_published = (
        any::<[u8; 32]>(),
        any_integer(),
        any_integer(),
        // Payloads whose length is in one byte, in two and in three, and
        // now and then one at the limit and beyond it.
        prop_oneof![
            3 => 0_usize..24,
            3 => 24_usize..256,
            2 => 256_usize..600,
            1 => MAX_MESSAGE_PAYLOAD - 2..MAX_MESSAGE_PAYLOAD + 20,
        ],
        any::<u8>(),
    )
        .prop_map(|(topic, sequence, timestamp_ms, len, fill)| {
            WireMessage::Dissemination(DecodedMessage {
                topic,
                sequence,
                timestamp_ms,
                payload: vec![fill; len],
                ..message(0)
            })
        });
    // The messages in which a request exceeds the input most: both
    // integers and the payload's length in one byte each. Drawn head by
    // head, as above, all three are that short in one published message
    // of 75, and with a reserve one byte too small the property passed two
    // runs in three. So they are drawn on their own.
    let any_shortest = (
        any::<[u8; 32]>(),
        0_u64..24,
        0_u64..24,
        0_usize..24,
        any::<u8>(),
    )
        .prop_map(|(topic, sequence, timestamp_ms, len, fill)| {
            WireMessage::Dissemination(DecodedMessage {
                topic,
                sequence,
                timestamp_ms,
                payload: vec![fill; len],
                ..message(0)
            })
        });
    // Version 2: a long signature, and payloads short and at the limit.
    let any_published_v2 = (
        any_integer(),
        any_integer(),
        prop_oneof![3 => 0_usize..300, 1 => MAX_MESSAGE_PAYLOAD - 2..MAX_MESSAGE_PAYLOAD + 20],
        any::<u8>(),
    )
        .prop_map(|(sequence, timestamp_ms, len, fill)| {
            WireMessage::Dissemination(DecodedMessage {
                sequence,
                timestamp_ms,
                payload: vec![fill; len],
                ..slh_message(message(0))
            })
        });
    prop_oneof![
        3 => any_link.boxed(),
        3 => any_published.boxed(),
        1 => any_published_v2.boxed(),
        2 => any_shortest.boxed(),
        3 => any_recovery().boxed(),
    ]
}

/// A recovery message the decoder accepts.
fn any_recovery() -> impl Strategy<Value = WireMessage> {
    let embedded = || {
        (
            any_integer(),
            any_integer(),
            0_usize..300,
            any::<u8>(),
            proptest::bool::weighted(0.2),
        )
            .prop_map(|(sequence, timestamp_ms, len, fill, v2)| {
                let base = if v2 {
                    slh_message(message(0))
                } else {
                    message(0)
                };
                DecodedMessage {
                    sequence,
                    timestamp_ms,
                    payload: vec![fill; len],
                    ..base
                }
            })
    };
    let list = move |most: usize| proptest::collection::vec(embedded(), 0..=most);
    prop_oneof![
        (
            any_integer(),
            any_integer(),
            proptest::option::of(any::<[u8; 32]>())
        )
            .prop_map(|(request_id, epoch, after)| WireMessage::CatchUpRequest(
                CatchUpRequestBody {
                    request_id,
                    epoch,
                    topic: [0x22; 32],
                    after,
                }
            )),
        (any_integer(), any_integer(), any_integer(), 0_u64..64).prop_map(
            |(request_id, epoch, first, above)| WireMessage::RangeRequest(RangeRequestBody {
                request_id,
                epoch,
                topic: [0x22; 32],
                publisher: [0x11; 32],
                first,
                last: first.saturating_add(above),
            })
        ),
        (any_integer(), 0_u8..4, list(4)).prop_map(|(request_id, status, mut heads)| {
            let status = ResponseStatus::from_byte(status).expect("below four");
            if !status.carries_messages() {
                heads.clear();
            }
            WireMessage::CatchUpResponse(CatchUpResponseBody {
                request_id,
                status,
                heads,
                next: (status == ResponseStatus::Partial).then_some([0x66; 32]),
            })
        }),
        (any_integer(), 0_u8..4, list(3), list(2)).prop_map(
            |(request_id, status, mut run, mut conflicts)| {
                let status = ResponseStatus::from_byte(status).expect("below four");
                if !status.carries_messages() {
                    run.clear();
                    conflicts.clear();
                }
                WireMessage::RangeResponse(RangeResponseBody {
                    request_id,
                    status,
                    run,
                    conflicts,
                })
            }
        ),
    ]
}

/// The lengths of the payloads of the messages of each list of an
/// accepted response.
fn payload_lens(message: &WireMessage) -> Vec<Vec<(usize, SignatureScheme)>> {
    let lens = |list: &[DecodedMessage]| list.iter().map(|m| (m.payload.len(), m.scheme)).collect();
    match message {
        WireMessage::CatchUpResponse(body) => vec![lens(&body.heads)],
        WireMessage::RangeResponse(body) => vec![lens(&body.run), lens(&body.conflicts)],
        _ => Vec::new(),
    }
}

/// Bytes as a peer might send them: anything; a header and anything; the
/// first bytes of a published message and a few of any kind, which is
/// where an item of the wrong type is met in a short input; a message as
/// it is, with one byte changed, cut short, with bytes behind it, and with
/// eight bytes in the place of one, which is where a head that announces a
/// great length comes from.
fn peer_bytes() -> impl Strategy<Value = Vec<u8>> {
    let anything = || proptest::collection::vec(any::<u8>(), 0..400);
    let valid = || any_message().prop_map(|message| encode(&message));
    prop_oneof![
        anything(),
        (0_u8..24, anything()).prop_map(|(kind, rest)| [vec![0x82, kind], rest].concat()),
        proptest::collection::vec(any::<u8>(), 0..16).prop_map(|rest| [
            vec![0x82, 0x00, 0x87],
            rest
        ]
        .concat()),
        valid(),
        (valid(), any::<Index>(), 1_u8..=255).prop_map(|(mut bytes, at, change)| {
            let at = at.index(bytes.len());
            bytes[at] ^= change;
            bytes
        }),
        (valid(), any::<Index>()).prop_map(|(mut bytes, at)| {
            bytes.truncate(at.index(bytes.len()));
            bytes
        }),
        (valid(), anything()).prop_map(|(bytes, rest)| [bytes, rest].concat()),
        (valid(), any::<Index>(), 0x58_u8..0x5c, any::<u64>()).prop_map(
            |(bytes, at, head, len)| {
                let at = at.index(bytes.len());
                let mut out = bytes[..at].to_vec();
                out.push(head);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&bytes[at + 1..]);
                out
            }
        ),
    ]
}

proptest! {
    /// No input makes the decoder panic, and none makes it ask for more at
    /// a time than the input's own length and a fixed reserve, or the
    /// fixed text of an error where that is more; five times at most. A
    /// message that is accepted costs exactly what its length, its
    /// payload's and its signature's say. What is refused before a body
    /// was read in full costs nothing, or that text.
    ///
    /// Under the kinds of the two recovery responses the bounds are those
    /// of a list of messages: no request larger than the input and a
    /// sixth of it, or than the input and the reserve where that is more;
    /// for each message the bytes could hold, four requests (three as it
    /// is read, one as it is encoded again to compare), and three beside
    /// them; all of them together at most six times the input and
    /// the text of an error. A response that is accepted costs exactly
    /// what its messages say.
    #[test]
    fn reading_any_bytes_allocates_no_more_than_the_bytes_and_a_reserve_at_a_time(
        bytes in peer_bytes(),
    ) {
        let (result, usage) = measured(|| decode(&bytes));
        if bytes.starts_with(&[0x82, 0x03]) || bytes.starts_with(&[0x82, 0x05]) {
            let len = bytes.len();
            prop_assert!(
                usage.largest <= (len + RESERVE.max(len / 6)).max(ERROR_TEXT),
                "{:?}",
                usage
            );
            prop_assert!(usage.requests <= 3 + 4 * (len / SHORTEST_EMBEDDED), "{:?}", usage);
            prop_assert!(usage.total <= 6 * len + ERROR_TEXT, "{:?}", usage);
            if let Ok(Decoded::Message(message)) = &result {
                prop_assert_eq!(usage, usage_of_response_as(len, &payload_lens(message)));
            }
            return Ok(());
        }
        prop_assert!(usage.requests <= MOST_REQUESTS, "{:?}", usage);
        prop_assert!(
            usage.largest <= (bytes.len() + RESERVE).max(ERROR_TEXT),
            "{:?}",
            usage
        );
        match result {
            Ok(Decoded::Message(WireMessage::Dissemination(message))) => {
                prop_assert_eq!(
                    usage,
                    usage_of_published_as(bytes.len(), message.payload.len(), message.scheme)
                );
                prop_assert!(usage.largest <= bytes.len() + RESERVE, "{:?}", usage);
                prop_assert!(message.payload.capacity() <= bytes.len());
            }
            // A link message or a recovery request: its body, encoded
            // again to be compared.
            Ok(Decoded::Message(_)) => {
                let body = bytes.len() - 2;
                prop_assert_eq!(usage, Usage { requests: 1, largest: body, total: body });
            }
            // A body in another form than its encoding is found by
            // encoding it, once.
            Err(WireError::NonCanonical) => {
                prop_assert!(usage.requests <= 1, "{:?}", usage);
                prop_assert!(usage.largest <= bytes.len() + RESERVE, "{:?}", usage);
            }
            // The body of a published message that the CIP's decoder
            // refused.
            Err(WireError::BadType { field: "message" }) => {
                prop_assert!(usage.requests <= 1, "{:?}", usage);
                prop_assert!(usage.largest <= ERROR_TEXT, "{:?}", usage);
            }
            Ok(Decoded::UnknownKind(_)) | Err(_) => prop_assert_eq!(usage, Usage::NONE),
        }
    }
}
