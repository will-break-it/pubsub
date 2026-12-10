//! The lines of the local interface, read and written.
//!
//! The lines themselves, byte for byte, are pinned by the fixtures of
//! `tests/control_interface.rs`. Here are the properties: what is read
//! is bounded, every line is a request or a refusal, a refusal repeats
//! nothing of its line, and what is written is read back as it was.

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use proptest::prelude::*;
use tokio::io::ReadBuf;

use super::*;
use crate::cip::message::MessageFields;
use crate::control::{Ack, Hex8, Published, Subscribed, MAX_REQUEST_LINE, MAX_SUBSCRIBE_TOPICS};
use crate::crypto::ed25519::Ed25519Signer;
use crate::crypto::{Signature, Timestamp};
use crate::epoch::EpochIndex;
use crate::message::{MessagePayload, PlainMessage, PublisherId};
use crate::profile::{CipProfile, DeploymentId, Profile};

// ---- lines ---------------------------------------------------------------------------

/// A reader that counts the bytes it hands out.
struct Counting<'a> {
    rest: &'a [u8],
    read: Arc<AtomicUsize>,
}

impl AsyncRead for Counting<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let take = self.rest.len().min(buffer.remaining());
        let (now, later) = self.rest.split_at(take);
        buffer.put_slice(now);
        self.rest = later;
        self.read.fetch_add(take, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

async fn lines_of(input: &[u8], limit: usize) -> Vec<Line> {
    let mut reader = LineReader::new(input);
    let mut lines = Vec::new();
    loop {
        let line = reader.next(limit).await.expect("a slice does not fail");
        let last = !matches!(line, Line::Complete(_));
        lines.push(line);
        if last {
            return lines;
        }
    }
}

fn complete(text: &str) -> Line {
    Line::Complete(text.as_bytes().to_vec())
}

#[tokio::test]
async fn lines_are_read_whole_and_without_their_newline() {
    assert_eq!(
        lines_of(b"abc\n\n{\"x\":1}\r\nrest", 100).await,
        vec![
            complete("abc"),
            complete(""),
            complete("{\"x\":1}\r"),
            Line::End
        ]
    );
    assert_eq!(lines_of(b"", 100).await, vec![Line::End]);
    assert_eq!(lines_of(b"\n", 100).await, vec![complete(""), Line::End]);
}

#[tokio::test]
async fn a_line_of_the_limit_is_read_and_one_byte_more_is_too_long() {
    let at_the_limit = format!("{}\n", "a".repeat(10));
    assert_eq!(
        lines_of(at_the_limit.as_bytes(), 10).await,
        vec![complete(&"a".repeat(10)), Line::End]
    );
    let beyond = format!("{}\n", "a".repeat(11));
    assert_eq!(lines_of(beyond.as_bytes(), 10).await, vec![Line::TooLong]);
    // Whether or not a newline ever comes.
    assert_eq!(lines_of(&[b'a'; 11], 10).await, vec![Line::TooLong]);
    // What ends before the limit without a newline is no line.
    assert_eq!(lines_of(&[b'a'; 10], 10).await, vec![Line::End]);
    assert_eq!(lines_of(b"\n", 0).await, vec![complete(""), Line::End]);
    assert_eq!(lines_of(b"a\n", 0).await, vec![Line::TooLong]);
}

#[tokio::test]
async fn a_long_line_is_not_read_to_its_end() {
    let input = vec![b'a'; 4 * 1024 * 1024];
    let read = Arc::new(AtomicUsize::new(0));
    let mut reader = LineReader::new(Counting {
        rest: &input,
        read: Arc::clone(&read),
    });
    assert_eq!(reader.next(100).await.expect("read"), Line::TooLong);
    // The limit, one byte, and what the reader takes from the connection
    // at a time.
    assert!(
        read.load(Ordering::Relaxed) <= 101 + 8 * 1024,
        "{} bytes were read of a line whose limit is 100",
        read.load(Ordering::Relaxed)
    );
}

// ---- requests ------------------------------------------------------------------------

const TOPIC: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn decoded(line: &str) -> Decoded {
    decode_request(line.as_bytes())
}

fn request_of_line(line: &str) -> (Option<RequestId>, Request) {
    match decoded(line) {
        Decoded::Request { id, request } => (id, request),
        refused @ Decoded::Refused { .. } => panic!("{line} was refused: {refused:?}"),
    }
}

/// The refusal of a line the connection survives.
fn refusal_of_line(line: &str) -> (Option<RequestId>, Refusal) {
    match decoded(line) {
        Decoded::Refused {
            id,
            refusal,
            close: false,
        } => (id, refusal),
        other => panic!("{line} was not refused with the connection kept: {other:?}"),
    }
}

#[test]
fn what_is_not_a_json_object_is_refused_and_ends_the_connection() {
    let deep = format!("{{\"id\":{}", "[".repeat(200_000));
    let lines: [&[u8]; 17] = [
        b"",
        b" ",
        b"null",
        b"1",
        b"\"hello\"",
        b"[]",
        b"[{\"cmd\":\"hello\"}]",
        b"{",
        b"{\"cmd\":\"hello\"",
        b"{\"cmd\":\"hello\"}}",
        b"{\"cmd\":\"hello\"} {\"cmd\":\"hello\"}",
        b"{\"cmd\":\"hello\"} x",
        b"hello",
        b"{'cmd':'hello'}",
        b"{\"cmd\":\"hello\",}",
        b"\xff\xfe{\"cmd\":\"hello\"}",
        deep.as_bytes(),
    ];
    for line in lines {
        let Decoded::Refused { id, refusal, close } = decode_request(line) else {
            panic!("a line that is no JSON object was taken for a request");
        };
        assert_eq!(id, None);
        assert_eq!(refusal.code, code::BAD_REQUEST);
        assert_eq!(refusal.message, "the line is not a JSON object");
        assert!(close);
    }
}

// A text that is not UTF-8 is no value of a request, wherever it stands:
// an `id` is repeated in the answer, and a line the node writes is UTF-8.
#[test]
fn no_line_that_is_not_utf8_is_a_request() {
    let lines: [&[u8]; 6] = [
        b"{\"cmd\":\"hello\",\"id\":\"\xff\"}",
        b"{\"cmd\":\"hel\xfflo\"}",
        b"{\"cmd\":\"hello\",\"\xc3\":1}",
        b"{\"cmd\":\"subscribe\",\"topics\":[\"\xff\"]}",
        b"{\"cmd\":\"publish_signed\",\"message_hex\":\"\xe2\x82\"}",
        b"{\"cmd\":\"hello\"}\xff",
    ];
    for line in lines {
        let Decoded::Refused { refusal, .. } = decode_request(line) else {
            panic!("a line that is not UTF-8 was taken for a request");
        };
        assert_eq!(refusal.code, code::BAD_REQUEST);
        assert!(refusal.message.is_ascii(), "{}", refusal.message);
    }
}

#[test]
fn an_object_may_stand_among_spaces() {
    assert_eq!(
        request_of_line(" \t{ \"cmd\" : \"hello\" } \r"),
        (None, Request::Hello)
    );
}

#[test]
fn an_object_that_is_no_request_is_refused_and_the_connection_stays() {
    let no_such = |line: &str| {
        let (_, refusal) = refusal_of_line(line);
        assert_eq!(refusal.code, code::UNKNOWN_COMMAND, "{line}");
    };
    no_such(r#"{"cmd":"launch"}"#);
    no_such(r#"{"cmd":""}"#);
    no_such(r#"{"cmd":"Hello"}"#);
    no_such(r#"{"cmd":"hello "}"#);

    let bad = |line: &str, says: &str| {
        let (_, refusal) = refusal_of_line(line);
        assert_eq!(refusal.code, code::BAD_REQUEST, "{line}");
        assert!(
            refusal.message.contains(says),
            "{line}: {:?} does not say {says:?}",
            refusal.message
        );
    };
    bad("{}", "`cmd` is missing");
    bad(r#"{"id":1}"#, "`cmd` is missing");
    bad(r#"{"cmd":null}"#, "`cmd` is missing");
    bad(r#"{"cmd":7}"#, "expected a string");
    bad(r#"{"cmd":"hello","cmd":"status"}"#, "stated twice");
    bad(r#"{"cmd":"hello","colour":"red"}"#, "expected one of");
    bad(r#"{"cmd":"publish"}"#, "`topic` is missing");
    bad(
        &format!(r#"{{"cmd":"publish","topic":"{TOPIC}"}}"#),
        "`payload_hex` is missing",
    );
    bad(
        r#"{"cmd":"publish","topic":"11","payload_hex":""}"#,
        "expected 64 hexadecimal digits",
    );
    bad(
        &format!(r#"{{"cmd":"publish","topic":"{TOPIC}","payload_hex":"abc"}}"#),
        "expected hexadecimal digits, two for each byte",
    );
    bad(
        &format!(r#"{{"cmd":"publish","topic":"{TOPIC}","payload_hex":"zz"}}"#),
        "expected hexadecimal digits, two for each byte",
    );
    bad(
        &format!(r#"{{"cmd":"publish","topic":"{TOPIC}","payload_hex":"","publisher":"33"}}"#),
        "expected 64 hexadecimal digits",
    );
    bad(r#"{"cmd":"publish_signed"}"#, "`message_hex` is missing");
    bad(r#"{"cmd":"subscribe","topics":"all"}"#, "expected a list");
    bad(r#"{"cmd":"subscribe","after":-1}"#, "expected u64");
    bad(r#"{"cmd":"subscribe","after":1.5}"#, "expected u64");
    bad(r#"{"cmd":"subscribe","after":"7"}"#, "expected u64");
    bad(
        r#"{"cmd":"subscribe","after":18446744073709551616}"#,
        "expected u64",
    );
    bad(
        &format!(r#"{{"cmd":"gaps","topic":"{TOPIC}"}}"#),
        "`publisher` is missing",
    );
    bad(
        &format!(r#"{{"cmd":"equivocation","topic":"{TOPIC}","publisher":"{KEY}"}}"#),
        "`sequence` is missing",
    );
    bad(
        &format!(r#"{{"cmd":"messages","topic":"{TOPIC}","publisher":"{KEY}","first":1}}"#),
        "`last` is missing",
    );
    bad(
        &format!(
            r#"{{"cmd":"messages","topic":"{TOPIC}","publisher":"{KEY}","first":2,"last":1}}"#
        ),
        "`first` is above `last`",
    );
    // A field of another command.
    bad(
        &format!(r#"{{"cmd":"hello","topic":"{TOPIC}"}}"#),
        "a field that `hello` does not take",
    );
    bad(
        r#"{"cmd":"status","after":1}"#,
        "a field that `status` does not take",
    );
    bad(
        &format!(r#"{{"cmd":"subscribe","publisher":"{KEY}"}}"#),
        "a field that `subscribe` does not take",
    );
    bad(
        &format!(r#"{{"cmd":"gaps","topic":"{TOPIC}","publisher":"{KEY}","sequence":1}}"#),
        "a field that `gaps` does not take",
    );
    bad(
        r#"{"cmd":"shutdown","payload_hex":""}"#,
        "a field that `shutdown` does not take",
    );
}

#[test]
fn the_id_of_a_request_is_repeated_whatever_else_is_wrong_with_it() {
    assert_eq!(
        request_of_line(r#"{"id":7,"cmd":"hello"}"#).0,
        Some(RequestId::Unsigned(7))
    );
    assert_eq!(
        request_of_line(r#"{"cmd":"hello","id":-7}"#).0,
        Some(RequestId::Signed(-7))
    );
    assert_eq!(
        request_of_line(r#"{"cmd":"hello","id":"a \"b\" é"}"#).0,
        Some(RequestId::Text("a \"b\" é".to_owned()))
    );
    assert_eq!(request_of_line(r#"{"cmd":"hello","id":null}"#).0, None);
    assert_eq!(
        refusal_of_line(r#"{"id":"r-1","cmd":"launch"}"#).0,
        Some(RequestId::Text("r-1".to_owned()))
    );
    assert_eq!(
        refusal_of_line(r#"{"id":18446744073709551615,"cmd":"publish"}"#).0,
        Some(RequestId::Unsigned(u64::MAX))
    );
    assert_eq!(
        refusal_of_line(r#"{"id":3,"colour":"red"}"#).0,
        Some(RequestId::Unsigned(3))
    );

    // An id that is not of its form is not repeated, and is said.
    let long = format!(r#"{{"id":"{}","cmd":"hello"}}"#, "x".repeat(MAX_ID_LEN + 1));
    let longest = format!(r#"{{"id":"{}","cmd":"hello"}}"#, "x".repeat(MAX_ID_LEN));
    assert!(matches!(decoded(&longest), Decoded::Request { .. }));
    for line in [
        long.as_str(),
        r#"{"id":1.5,"cmd":"hello"}"#,
        r#"{"id":true,"cmd":"hello"}"#,
        r#"{"id":[1],"cmd":"hello"}"#,
        r#"{"id":{"a":1},"cmd":"hello"}"#,
        r#"{"id":1,"id":2,"cmd":"hello"}"#,
        r#"{"id":18446744073709551616,"cmd":"hello"}"#,
    ] {
        let (id, refusal) = refusal_of_line(line);
        assert_eq!(id, None, "{line}");
        assert_eq!(refusal.code, code::BAD_REQUEST);
        assert!(refusal.message.starts_with("`id` is stated once"), "{line}");
    }
}

#[test]
fn a_subscription_names_at_most_256_topics() {
    let naming = |count: usize| {
        let topics = vec![format!("\"{TOPIC}\""); count].join(",");
        format!(r#"{{"cmd":"subscribe","topics":[{topics}]}}"#)
    };
    let (_, request) = request_of_line(&naming(MAX_SUBSCRIBE_TOPICS));
    let Request::Subscribe {
        topics,
        after: None,
    } = request
    else {
        panic!("a subscription");
    };
    assert_eq!(topics.as_slice().len(), MAX_SUBSCRIBE_TOPICS);
    for count in [MAX_SUBSCRIBE_TOPICS + 1, 2_000] {
        let line = naming(count);
        assert!(line.len() <= MAX_REQUEST_LINE);
        let (_, refusal) = refusal_of_line(&line);
        assert_eq!(refusal.code, code::BAD_REQUEST);
        assert!(refusal.message.contains("at most 256 topics"));
    }
    assert_eq!(
        TopicList::new(vec![Hex32([0; 32]); MAX_SUBSCRIBE_TOPICS + 1]),
        None
    );
    // No topic and an empty list both ask for all.
    assert_eq!(
        request_of_line(r#"{"cmd":"subscribe","topics":[]}"#),
        request_of_line(r#"{"cmd":"subscribe"}"#)
    );
}

#[test]
fn digits_of_either_case_are_read_and_lowercase_is_written() {
    let upper = format!(
        r#"{{"cmd":"publish","topic":"{}","payload_hex":"00FFaB"}}"#,
        "AB".repeat(32)
    );
    let (_, request) = request_of_line(&upper);
    assert_eq!(
        request,
        Request::Publish {
            topic: Hex32([0xab; 32]),
            payload: HexBytes(vec![0x00, 0xff, 0xab]),
            publisher: None,
        }
    );
    assert_eq!(
        encode_request(&request, None),
        format!(
            r#"{{"cmd":"publish","topic":"{}","payload_hex":"00ffab"}}"#,
            "ab".repeat(32)
        )
    );
}

fn hex32() -> impl Strategy<Value = Hex32> {
    any::<[u8; 32]>().prop_map(Hex32)
}

fn request_id() -> impl Strategy<Value = Option<RequestId>> {
    prop_oneof![
        Just(None),
        any::<u64>().prop_map(|n| Some(RequestId::Unsigned(n))),
        (i64::MIN..0).prop_map(|n| Some(RequestId::Signed(n))),
        "\\PC{0,32}".prop_map(|text| Some(RequestId::Text(text))),
    ]
}

fn any_request() -> impl Strategy<Value = Request> {
    let bytes = || proptest::collection::vec(any::<u8>(), 0..200).prop_map(HexBytes);
    prop_oneof![
        Just(Request::Hello),
        Just(Request::Status),
        Just(Request::WatchStatus),
        Just(Request::Shutdown),
        (hex32(), bytes(), proptest::option::of(hex32())).prop_map(
            |(topic, payload, publisher)| Request::Publish {
                topic,
                payload,
                publisher
            }
        ),
        bytes().prop_map(|message| Request::PublishSigned { message }),
        (
            proptest::collection::vec(hex32(), 0..5),
            proptest::option::of(any::<u64>())
        )
            .prop_map(|(topics, after)| Request::Subscribe {
                topics: TopicList::new(topics).expect("a few topics"),
                after,
            }),
        (hex32(), hex32()).prop_map(|(topic, publisher)| Request::Gaps { topic, publisher }),
        (hex32(), hex32(), any::<u64>()).prop_map(|(topic, publisher, sequence)| {
            Request::Equivocation {
                topic,
                publisher,
                sequence,
            }
        }),
        (hex32(), hex32(), any::<u64>(), any::<u64>()).prop_map(|(topic, publisher, a, b)| {
            Request::Messages {
                topic,
                publisher,
                range: SeqRange::new(a.min(b), a.max(b)).expect("in order"),
            }
        }),
    ]
}

/// A marker no sentence of the interface contains.
const MARK: &str = "ZQXJ";

/// A value of a line, with the marker somewhere in it.
fn marked_value() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(format!("\"{MARK}\"")),
        Just(format!("\"expected {MARK}\"")),
        Just(format!("\"{MARK} expected\"")),
        Just(format!("[\"{MARK}\"]")),
        Just(format!("{{\"{MARK}\":1}}")),
        Just(format!("{{\"expected\":\"{MARK}\"}}")),
        Just(format!("\"{}{MARK}\"", "ab".repeat(32))),
        Just("77000000000000000000000000".to_owned()),
        Just("-7".to_owned()),
        Just("7.5".to_owned()),
        Just("true".to_owned()),
        Just("null".to_owned()),
        Just(format!("\"{TOPIC}\"")),
    ]
}

fn marked_name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(MARK.to_owned()),
        Just(format!("expected {MARK}")),
        Just("cmd".to_owned()),
        Just("id".to_owned()),
        Just("topic".to_owned()),
        Just("payload_hex".to_owned()),
        Just("publisher".to_owned()),
        Just("message_hex".to_owned()),
        Just("topics".to_owned()),
        Just("after".to_owned()),
        Just("sequence".to_owned()),
        Just("first".to_owned()),
        Just("last".to_owned()),
    ]
}

proptest! {
    #[test]
    fn a_request_is_read_back_from_its_line(request in any_request(), id in request_id()) {
        let line = encode_request(&request, id.as_ref());
        prop_assert!(!line.contains('\n'));
        prop_assert_eq!(decoded(&line), Decoded::Request { id, request });
    }

    #[test]
    fn any_bytes_are_a_request_or_a_refusal(line in proptest::collection::vec(any::<u8>(), 0..300)) {
        // Decoding returns; and what is no object ends the connection.
        let is_object = serde_json::from_slice::<serde_json::Value>(&line)
            .is_ok_and(|value| value.is_object());
        match decode_request(&line) {
            Decoded::Request { .. } => prop_assert!(is_object),
            Decoded::Refused { close, .. } => prop_assert_eq!(close, !is_object),
        }
    }

    #[test]
    fn any_object_is_a_request_or_a_refusal_that_repeats_nothing_of_it(
        fields in proptest::collection::vec((marked_name(), marked_value()), 0..6),
        command in prop_oneof![
            Just("hello"), Just("publish"), Just("subscribe"), Just("messages"), Just(MARK),
        ],
        with_command in any::<bool>(),
    ) {
        let mut members: Vec<String> = fields
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        if with_command {
            members.push(format!("\"cmd\":\"{command}\""));
        }
        let line = format!("{{{}}}", members.join(","));
        match decoded(&line) {
            Decoded::Request { .. } => {}
            Decoded::Refused { refusal, close, .. } => {
                prop_assert!(!close, "an object ended the connection: {}", line);
                prop_assert!(
                    !refusal.message.contains(MARK),
                    "{:?} repeats what {} held",
                    refusal.message,
                    line
                );
                prop_assert!(!refusal.message.contains("7700000"));
                prop_assert!(!refusal.message.contains("abab"));
            }
        }
    }
}

// ---- answers --------------------------------------------------------------------------

#[test]
fn an_answer_is_one_object_with_the_id_of_its_request() {
    assert_eq!(encode_ok(None, &Ack {}), r#"{"ok":true}"#);
    assert_eq!(
        encode_ok(Some(&RequestId::Unsigned(7)), &Ack {}),
        r#"{"ok":true,"id":7}"#
    );
    assert_eq!(
        encode_ok(
            Some(&RequestId::Text("a\"b\n".to_owned())),
            &Subscribed { cursor: 3 }
        ),
        r#"{"ok":true,"id":"a\"b\n","cursor":3}"#
    );
    assert_eq!(
        encode_refusal(
            Some(&RequestId::Signed(-1)),
            &Refusal::new(code::BUSY, "try \"again\"")
        ),
        r#"{"ok":false,"id":-1,"code":"busy","message":"try \"again\""}"#
    );
    assert_eq!(
        encode_refusal(None, &Refusal::new(code::INTERNAL, "")),
        r#"{"ok":false,"code":"internal","message":""}"#
    );
}

#[test]
fn an_answer_is_read_back_and_what_is_no_answer_is_told() {
    let published = Published {
        sequence: 4,
        hash: Hex32([9; 32]),
        forwarded_to: 2,
        duplicate: false,
    };
    let id = RequestId::Text("p".to_owned());
    assert_eq!(
        decode_reply::<Published>(&encode_ok(Some(&id), &published)),
        Ok(Reply {
            id: Some(id.clone()),
            result: Ok(published),
        })
    );
    let refusal = Refusal::new("catch_up_pending", "later");
    assert_eq!(
        decode_reply::<Published>(&encode_refusal(Some(&id), &refusal)),
        Ok(Reply {
            id: Some(id),
            result: Err(refusal),
        })
    );
    assert_eq!(
        decode_reply::<Ack>(r#"{"ok":true}"#),
        Ok(Reply {
            id: None,
            result: Ok(Ack {}),
        })
    );
    // A refusal without a sentence is still a refusal.
    assert_eq!(
        decode_reply::<Ack>(r#"{"ok":false,"code":"busy"}"#),
        Ok(Reply {
            id: None,
            result: Err(Refusal::new("busy", "")),
        })
    );
    for line in [
        "",
        "[]",
        "{}",
        r#"{"ok":"yes"}"#,
        r#"{"ok":false}"#,
        r#"{"event":"lagged","missed":1}"#,
    ] {
        assert_eq!(
            decode_reply::<Ack>(line),
            Err(DecodeError::NotAnAnswer),
            "{line}"
        );
    }
    assert_eq!(
        decode_reply::<Published>(r#"{"ok":true,"sequence":"four"}"#),
        Err(DecodeError::UnexpectedBody)
    );
    assert_eq!(
        decode_reply::<Subscribed>(r#"{"ok":true}"#),
        Err(DecodeError::UnexpectedBody)
    );
}

#[test]
fn a_refused_publication_is_answered_with_its_code_and_a_sentence() {
    use crate::state::DropCause;
    let rejections = [
        PublishRejection::UnsupportedProfile,
        PublishRejection::NotParticipating,
        PublishRejection::PayloadTooLarge {
            len: 70_000,
            max: 65_536,
        },
        PublishRejection::NoLocalKey,
        PublishRejection::Check(DropCause::TopicNotSubscribed),
        PublishRejection::Check(DropCause::PublisherNotAuthorized),
        PublishRejection::Blocked(PublishBlocked::CatchUpPending),
        PublishRejection::Blocked(PublishBlocked::OwnEquivocation),
        PublishRejection::Blocked(PublishBlocked::SequenceExhausted),
        PublishRejection::InvalidSignature,
        PublishRejection::SequenceConflict,
        PublishRejection::NodeStopped,
    ];
    let mut codes = BTreeSet::new();
    for rejection in &rejections {
        let refusal = refusal_of(rejection);
        assert_eq!(refusal.code, rejection.code());
        assert!(refusal.message.len() > 10, "{rejection:?}");
        assert!(!refusal.message.contains('\n'));
        codes.insert(refusal.code);
    }
    assert_eq!(codes.len(), rejections.len(), "each has a code of its own");
    assert_eq!(
        refusal_of(&rejections[2]).message,
        "the payload is 70000 bytes; a message carries at most 65536"
    );
    assert_eq!(
        refusal_of(&rejections[4]).code,
        "topic_not_subscribed".to_owned()
    );
}

#[test]
fn the_longest_answer_to_messages_is_a_line_a_client_reads() {
    use crate::cip::message::MAX_ENCODED_LEN;
    use crate::control::{
        MessagesReply, MAX_MESSAGES_PAYLOAD_BYTES, MAX_MESSAGES_PER_REQUEST, MAX_RESPONSE_LINE,
    };
    // The page at its bounds: the two messages of the first sequence
    // number at the greatest size, then messages up to the count whose
    // payloads fill the bound on the bytes, each with the rest of its
    // encoding.
    let rest = MAX_ENCODED_LEN - MAX_PAYLOAD_LEN;
    let mut sizes = vec![MAX_ENCODED_LEN; 2];
    let others = MAX_MESSAGES_PER_REQUEST - 2;
    sizes.extend(vec![MAX_MESSAGES_PAYLOAD_BYTES / others + rest; others]);
    let reply = MessagesReply {
        messages: sizes
            .into_iter()
            .map(|size| HexBytes(vec![0; size]))
            .collect(),
        next: Some(u64::MAX),
    };
    let line = encode_ok(Some(&RequestId::Text("x".repeat(MAX_ID_LEN))), &reply);
    assert!(line.len() > 2 * MAX_MESSAGES_PAYLOAD_BYTES);
    assert!(4 * line.len() < MAX_RESPONSE_LINE, "{} bytes", line.len());
}

#[test]
fn a_payload_is_handed_on_up_to_the_length_a_message_carries() {
    let longest = payload_of(HexBytes(vec![7; MAX_PAYLOAD_LEN])).expect("the longest payload");
    assert_eq!(longest.len(), MAX_PAYLOAD_LEN);
    assert_eq!(payload_of(HexBytes(Vec::new())).expect("empty").len(), 0);
    let refusal = payload_of(HexBytes(vec![7; MAX_PAYLOAD_LEN + 1])).expect_err("too long");
    assert_eq!(refusal.code, code::PAYLOAD_TOO_LARGE);
    assert_eq!(
        refusal.message,
        "the payload is 65537 bytes; a message carries at most 65536"
    );
}

// ---- messages in their CBOR form -------------------------------------------------------

fn signer(n: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[n; 32])
}

fn key_of(n: u8) -> PublicKey {
    PublicKey::new(signer(n).public_key_bytes().to_vec())
}

fn cip() -> Profile {
    Profile::Cip(CipProfile {
        deployment: DeploymentId::from_script_hash([0x50; 28]),
    })
}

fn plain(
    publisher: u8,
    sequence: u64,
    parent: Option<MessageHash>,
    payload: &[u8],
) -> PlainMessage {
    PlainMessage {
        topic: TopicId::from_id([0x11; 32]),
        publisher_id: PublisherId::new(key_of(publisher)),
        parent_hash: parent,
        sequence,
        timestamp: Timestamp::from_millis(1_796_342_400_123),
        payload: MessagePayload::Opaque(Arc::from(payload)),
    }
}

fn signed(
    publisher: u8,
    sequence: u64,
    parent: Option<MessageHash>,
    payload: &[u8],
) -> SignedMessage {
    cip()
        .sign_message(
            &signer(publisher),
            plain(publisher, sequence, parent, payload),
        )
        .expect("a message with a CIP form")
}

#[test]
fn a_message_is_read_back_from_its_cbor_form() {
    let first = signed(1, 0, None, b"first");
    let parent = cip().message_hash(&first.plain).expect("a hash");
    let second = signed(1, 1, Some(parent), &[0xab; 1_000]);
    for message in [&first, &second] {
        let bytes = message_to_cbor(message).expect("a CBOR form");
        assert_eq!(message_from_cbor(&bytes).as_ref(), Ok(message));
    }
    assert_eq!(
        evidence_view(&EquivocationEvidence {
            first: first.clone(),
            second: second.clone(),
        }),
        Some(EvidenceView {
            first_hex: HexBytes(message_to_cbor(&first).expect("a form")),
            second_hex: HexBytes(message_to_cbor(&second).expect("a form")),
        })
    );
}

#[test]
fn a_message_of_the_prototype_has_no_cbor_form() {
    let named = SignedMessage {
        plain: PlainMessage {
            topic: "a-named-topic".parse().expect("a name"),
            ..plain(1, 0, None, b"x")
        },
        signature: Signature::new(vec![0; 64]),
    };
    assert_eq!(message_to_cbor(&named), None);
    assert_eq!(
        evidence_view(&EquivocationEvidence {
            first: signed(1, 0, None, b"x"),
            second: named,
        }),
        None
    );
}

#[test]
fn bytes_that_are_no_message_are_refused_by_what_they_lack() {
    let good = message_to_cbor(&signed(1, 0, None, b"payload")).expect("a form");
    for bytes in [
        &[][..],
        &[0x80][..],
        &good[..good.len() - 1],
        &[good.as_slice(), &[0]].concat(),
        b"not a message at all",
    ] {
        let refusal = message_from_cbor(bytes).expect_err("no message");
        assert_eq!(refusal.code, code::BAD_REQUEST);
        assert_eq!(
            refusal.message,
            "`message_hex` is not a message in its CBOR form"
        );
    }
    let too_large = message::encode_cbor(
        &MessageFields {
            topic: &[0x11; 32],
            publisher: &signer(1).public_key_bytes(),
            parent: &ZERO_PARENT,
            sequence: 0,
            timestamp_ms: 0,
            payload: &vec![0; MAX_PAYLOAD_LEN + 1],
        },
        &[0; 64],
    );
    let refusal = message_from_cbor(&too_large).expect_err("too large");
    assert_eq!(refusal.code, code::PAYLOAD_TOO_LARGE);
    assert_eq!(
        refusal.message,
        "the payload is 65537 bytes; a message carries at most 65536"
    );
}

// ---- the stream ------------------------------------------------------------------------

fn stream_key(topic: [u8; 32], publisher: u8) -> StreamKey {
    StreamKey {
        topic: TopicId::from_id(topic),
        publisher: PublisherId::new(key_of(publisher)),
    }
}

fn range() -> impl Strategy<Value = SeqRange> {
    (any::<u64>(), any::<u64>())
        .prop_map(|(a, b)| SeqRange::new(a.min(b), a.max(b)).expect("in order"))
}

fn hash() -> impl Strategy<Value = MessageHash> {
    any::<[u8; 32]>().prop_map(MessageHash::new)
}

#[allow(clippy::too_many_lines)] // One strategy for each notification.
fn any_notification() -> impl Strategy<Value = AppNotification> {
    let stream = || (any::<[u8; 32]>(), 1u8..8).prop_map(|(topic, n)| stream_key(topic, n));
    let reason = prop_oneof![
        Just(UnrecoverableReason::NoPeerHadIt),
        Just(UnrecoverableReason::NoPeers),
        Just(UnrecoverableReason::PublisherNotAcceptable),
        Just(UnrecoverableReason::BeyondBackfillWindow),
        Just(UnrecoverableReason::HorizonPassed),
        Just(UnrecoverableReason::TooManyGaps),
        Just(UnrecoverableReason::TopicEnded),
    ];
    let chain = prop_oneof![
        Just(ChainCheck::Verified),
        Just(ChainCheck::Incomplete),
        Just(ChainCheck::Conflict),
    ];
    let source = prop_oneof![
        Just(DeliverySource::Publish),
        Just(DeliverySource::Dissemination),
        Just(DeliverySource::CatchUp),
        Just(DeliverySource::Recovery),
    ];
    prop_oneof![
        (stream(), range())
            .prop_map(|(stream, range)| AppNotification::GapDetected { stream, range }),
        (
            stream(),
            range(),
            proptest::collection::vec(range(), 0..4),
            chain
        )
            .prop_map(|(stream, before, after, chain)| {
                AppNotification::GapUpdated {
                    stream,
                    before,
                    after,
                    chain,
                }
            }),
        (stream(), range(), reason, any::<bool>()).prop_map(|(stream, range, reason, given_up)| {
            AppNotification::GapUnrecoverable {
                stream,
                range,
                reason,
                given_up,
            }
        }),
        (
            stream(),
            any::<u64>(),
            hash(),
            proptest::option::of(hash()),
            proptest::collection::vec(hash(), 0..3)
        )
            .prop_map(
                |(stream, sequence, message, parent_claimed, predecessors)| {
                    AppNotification::ChainConflict {
                        stream,
                        sequence,
                        message,
                        parent_claimed,
                        predecessors,
                    }
                }
            ),
        (stream(), any::<u64>(), hash(), hash()).prop_map(|(stream, sequence, first, second)| {
            AppNotification::Equivocation {
                stream,
                sequence,
                first,
                second,
            }
        }),
        (any::<[u8; 32]>(), any::<u64>(), any::<u8>(), any::<u8>()).prop_map(
            |(topic, epoch, asked, answered)| AppNotification::CatchUpCompleted {
                topic: TopicId::from_id(topic),
                epoch: EpochIndex::new(epoch),
                asked,
                answered,
            }
        ),
        (
            (1u8..8, any::<u64>(), proptest::option::of(hash())),
            proptest::collection::vec(any::<u8>(), 0..64),
            (hash(), proptest::option::of(1u8..8), source),
            (any::<bool>(), proptest::option::of(hash()), any::<u64>()),
        )
            .prop_map(
                |(
                    (publisher, sequence, parent),
                    payload,
                    (hash, from, source),
                    (late, rival, epoch),
                )| {
                    AppNotification::Delivered(Box::new(Delivery {
                        message: SignedMessage {
                            plain: plain(publisher, sequence, parent, &payload),
                            signature: Signature::new(vec![0; 64]),
                        },
                        hash,
                        origin: from
                            .map_or(Origin::Local, |n| Origin::Peer(PeerId::new(key_of(n)))),
                        source,
                        late,
                        conflicts_with: rival,
                        first_epoch: EpochIndex::new(epoch),
                    }))
                }
            ),
    ]
}

proptest! {
    #[test]
    fn a_notification_is_one_line_with_its_cursor_that_is_read_back(
        notification in any_notification(),
        cursor in any::<u64>(),
    ) {
        let event = render(cursor, &notification);
        prop_assert!(!matches!(event, StreamEvent::Unknown { .. }), "{:?} has a line", notification);
        prop_assert_eq!(event.cursor(), Some(cursor));
        let line = encode_event(&event);
        prop_assert!(!line.contains('\n'));
        prop_assert_eq!(decode_event(&line), Ok(event));
        // The line names the topic the notification is about.
        let topic = hex::encode(topic_of(&notification).id().expect("an identifier"));
        prop_assert!(line.contains(&topic));
    }
}

#[test]
fn a_notification_the_protocol_has_no_line_for_is_told_as_unknown_with_its_cursor() {
    let named: TopicId = "a-named-topic".parse().expect("a name");
    let short_key = PublicKey::new(vec![1, 2, 3]);
    let no_line = [
        AppNotification::CatchUpCompleted {
            topic: named.clone(),
            epoch: EpochIndex::new(1),
            asked: 1,
            answered: 1,
        },
        AppNotification::GapDetected {
            stream: StreamKey {
                topic: named,
                publisher: PublisherId::new(key_of(1)),
            },
            range: SeqRange::new(0, 1).expect("in order"),
        },
        AppNotification::Equivocation {
            stream: StreamKey {
                topic: TopicId::from_id([1; 32]),
                publisher: PublisherId::new(short_key.clone()),
            },
            sequence: 0,
            first: MessageHash::new([1; 32]),
            second: MessageHash::new([2; 32]),
        },
        AppNotification::Delivered(Box::new(Delivery {
            message: SignedMessage {
                plain: plain(1, 0, None, b"x"),
                signature: Signature::new(vec![0; 64]),
            },
            hash: MessageHash::new([1; 32]),
            origin: Origin::Peer(PeerId::new(short_key)),
            source: DeliverySource::Dissemination,
            late: false,
            conflicts_with: None,
            first_epoch: EpochIndex::new(0),
        })),
    ];
    for (cursor, notification) in (40u64..).zip(&no_line) {
        let event = render(cursor, notification);
        assert_eq!(event, StreamEvent::Unknown { cursor });
        assert_eq!(
            encode_event(&event),
            format!(r#"{{"event":"unknown","cursor":{cursor}}}"#)
        );
    }
}

#[test]
fn an_event_of_a_name_this_version_does_not_know_is_read_as_unknown() {
    assert_eq!(
        decode_event(r#"{"event":"topic_ended","cursor":12,"topic":"aa","why":["x"]}"#),
        Ok(StreamEvent::Unknown { cursor: 12 })
    );
    assert_eq!(
        decode_event(r#"{"event":"unknown","cursor":13}"#),
        Ok(StreamEvent::Unknown { cursor: 13 })
    );
    assert_eq!(
        decode_event(r#"{"event":"lagged","missed":120}"#),
        Ok(StreamEvent::Lagged { missed: 120 })
    );
    // Without a cursor there is no place to keep, and a known event
    // that lacks a field is not passed off as another.
    for line in [
        r#"{"event":"topic_ended"}"#,
        r#"{"event":"gap_detected","cursor":1}"#,
        r#"{"cursor":1}"#,
        r#"{"ok":true}"#,
        "[]",
        "",
    ] {
        assert_eq!(decode_event(line), Err(DecodeError::NotAnEvent), "{line}");
    }
}

// ---- the status ------------------------------------------------------------------------

fn core(phase: EpochPhase, chain: Option<ChainStatus>) -> CoreStatus {
    CoreStatus {
        node_id: PeerId::new(key_of(1)),
        phase,
        epoch: None,
        now_slot: crate::chain::Slot(0),
        overrun_slots: None,
        chain,
        registered: false,
        topics: Vec::new(),
        recovery: None,
    }
}

#[test]
fn the_phase_is_starting_only_while_the_process_says_so_and_no_epoch_is_installed() {
    use crate::chain::Slot;
    let phases = [
        (EpochPhase::Idle, PhaseView::Idle, PhaseView::Starting),
        (EpochPhase::Running, PhaseView::Running, PhaseView::Running),
        (
            EpochPhase::Overrun { since: Slot(3) },
            PhaseView::Overrun,
            PhaseView::Overrun,
        ),
        (
            EpochPhase::Stopped { since: Slot(3) },
            PhaseView::Stopped,
            PhaseView::Stopped,
        ),
    ];
    for (phase, shown, shown_while_starting) in phases {
        let core = core(phase, None);
        let view = |starting| {
            let shell = ShellStatus {
                starting,
                ..ShellStatus::default()
            };
            status_view(&core, &shell, &BTreeSet::new(), [0; 32]).phase
        };
        assert_eq!(view(false), shown);
        assert_eq!(view(true), shown_while_starting);
    }
}

#[test]
fn the_chain_is_shown_by_its_kind_and_the_height_while_it_is_healthy() {
    use crate::chain::{BlockRef, Slot};
    let reason = format!("{MARK}: https://indexer.example/secret");
    let chains = [
        (None, None, None),
        (
            Some(ChainStatus::Healthy {
                horizon: BlockRef {
                    height: 812,
                    slot: Slot(900),
                    hash: [7; 32],
                },
            }),
            Some(ChainView::Healthy),
            Some(812),
        ),
        (
            Some(ChainStatus::Unavailable { reason }),
            Some(ChainView::Unavailable),
            None,
        ),
        (
            Some(ChainStatus::DeepRollback { height: 5 }),
            Some(ChainView::DeepRollback),
            None,
        ),
        (
            Some(ChainStatus::ParameterUnreadable {
                epoch: EpochIndex::new(2),
            }),
            Some(ChainView::ParameterUnreadable),
            None,
        ),
        (
            Some(ChainStatus::ScheduleInconsistent {
                epoch: EpochIndex::new(2),
            }),
            Some(ChainView::ScheduleInconsistent),
            None,
        ),
        (
            Some(ChainStatus::SnapshotDiverged {
                epoch: EpochIndex::new(2),
            }),
            Some(ChainView::SnapshotDiverged),
            None,
        ),
    ];
    for (chain, shown, height) in chains {
        let view = status_view(
            &core(EpochPhase::Running, chain),
            &ShellStatus::default(),
            &BTreeSet::new(),
            [0; 32],
        );
        assert_eq!(view.chain, shown);
        assert_eq!(view.horizon_height, height);
        // What the chain source said of its trouble is the log's.
        assert!(!to_line(&view).contains(MARK));
    }
}

#[test]
fn a_session_value_is_written_as_sixteen_digits() {
    assert_eq!(
        to_line(&Hex8([0, 1, 2, 3, 0xaa, 0xbb, 0xcc, 0xff])),
        "\"00010203aabbccff\""
    );
    assert_eq!(
        serde_json::from_str::<Hex8>("\"00010203AABBCCFF\"").expect("digits"),
        Hex8([0, 1, 2, 3, 0xaa, 0xbb, 0xcc, 0xff])
    );
    assert!(serde_json::from_str::<Hex8>("\"0001\"").is_err());
}
