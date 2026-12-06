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
//! The counter is the one place in the crate's tests where `unsafe`
//! appears: an allocator cannot be written without it. Every method hands
//! its arguments to the system allocator unchanged.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use proptest::prelude::*;
use proptest::sample::Index;
use pubsub_node::cip::link::Action;
use pubsub_node::cip::message::DecodedMessage;
use pubsub_node::wire::{
    decode, encode, Decoded, LinkControl, WireError, WireMessage, MAX_MESSAGE_LEN,
    MAX_MESSAGE_PAYLOAD,
};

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
        publisher: [0x11; 32],
        parent: [0x44; 32],
        sequence: 42,
        timestamp_ms: 1_700_000_000_123,
        payload: vec![0x5a; payload_len],
        signature: [0x33; 64],
    }
}

/// The bytes the encoder of the CIP's message reserves beyond the input a
/// message came in: room for both integers and the payload's length at
/// their widest (9, 9 and 5 bytes), where the shortest message of the same
/// payload has 1, 1 and 1, less the two bytes of the envelope.
const RESERVE: usize = 17;

/// Reading a message that is accepted makes at most this many requests:
/// the CIP's decoder encodes what it read to compare and copies the
/// payload, and the envelope encodes the body to compare, into a buffer of
/// the body's length, through the CIP's encoder.
const MOST_REQUESTS: usize = 4;

/// A published message that is refused for its structure may cost one
/// request of this many bytes at most, whatever its length: the CBOR
/// library that reads it puts a short fixed text into the error it
/// returns for an item of the wrong type.
const ERROR_TEXT: usize = 32;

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
    let bytes = encode(&WireMessage::Dissemination(DecodedMessage {
        sequence: 0,
        timestamp_ms: 0,
        ..message(MAX_MESSAGE_PAYLOAD + 1)
    }));
    let (result, usage) = measured(|| decode(&bytes));
    assert_eq!(
        result,
        Err(WireError::TooLarge {
            field: "payload",
            limit: MAX_MESSAGE_PAYLOAD,
            got: MAX_MESSAGE_PAYLOAD + 1,
        }),
    );
    assert_eq!(usage, Usage::NONE);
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
fn an_accepted_message_costs_no_more_than_its_own_bytes() {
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

    for len in [0, 5, 1000, MAX_MESSAGE_PAYLOAD] {
        let bytes = encode(&WireMessage::Dissemination(message(len)));
        let (result, usage) = measured(|| decode(&bytes));
        assert_eq!(
            result,
            Ok(Decoded::Message(WireMessage::Dissemination(message(len)))),
        );
        assert!(usage.requests <= MOST_REQUESTS, "{usage:?}");
        assert!(usage.largest <= bytes.len() + RESERVE, "{usage:?}");
        // The payload itself is copied once, into exactly its length.
        assert!(usage.total >= len);
        assert!(usage.total <= MOST_REQUESTS * (bytes.len() + RESERVE));
    }
}

// ---- any bytes ----

fn any_message() -> impl Strategy<Value = WireMessage> {
    let any_link = (
        any::<[u8; 32]>(),
        0_u8..4,
        any::<[u8; 32]>(),
        any::<u64>(),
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
        any::<u64>(),
        any::<u64>(),
        // Short payloads mostly, and now and then one at the limit and
        // beyond it.
        prop_oneof![
            8 => 0_usize..600,
            1 => MAX_MESSAGE_PAYLOAD - 2..MAX_MESSAGE_PAYLOAD + 3,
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
    prop_oneof![any_link, any_published]
}

/// Bytes as a peer might send them: anything; a header and anything; a
/// message as it is, with one byte changed, cut short, with bytes behind
/// it, and with eight bytes in the place of one, which is where a head
/// that announces a great length comes from.
fn peer_bytes() -> impl Strategy<Value = Vec<u8>> {
    let anything = || proptest::collection::vec(any::<u8>(), 0..400);
    let valid = || any_message().prop_map(|message| encode(&message));
    prop_oneof![
        anything(),
        (0_u8..24, anything()).prop_map(|(kind, rest)| [vec![0x82, kind], rest].concat()),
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
    /// No input makes the decoder panic, and none makes it ask for more
    /// than the input's own length and a fixed reserve at a time, four
    /// times at most. What is refused before a body was read in full costs
    /// nothing, or the fixed text of an error.
    #[test]
    fn reading_any_bytes_allocates_no_more_than_the_bytes_at_a_time(bytes in peer_bytes()) {
        let (result, usage) = measured(|| decode(&bytes));
        prop_assert!(usage.requests <= MOST_REQUESTS, "{:?}", usage);
        prop_assert!(usage.largest <= bytes.len() + RESERVE, "{:?}", usage);
        prop_assert!(usage.total <= MOST_REQUESTS * (bytes.len() + RESERVE), "{:?}", usage);
        match result {
            Ok(Decoded::Message(WireMessage::Dissemination(message))) => {
                prop_assert!(message.payload.capacity() <= bytes.len());
            }
            Ok(Decoded::Message(_)) => prop_assert_eq!(usage.requests, 1),
            // The one refusal that comes after a body was read in full is
            // of a body in another form than its encoding.
            Err(WireError::NonCanonical) => {}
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
