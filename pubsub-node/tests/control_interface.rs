//! The local interface of a node, protocol 1, from the application's
//! side of the socket.
//!
//! The first part pins the lines of the protocol against the fixtures
//! of `tests/fixtures/control/`, which were written by hand from the
//! design's examples: every request, every answer, every stream event
//! and the status. The second part talks to nodes of the CIP profile in
//! one process, over the in-memory network, each reading one chain in
//! memory (`common::cip`): a server is bound to a Unix socket in a
//! temporary directory, and a client or a bare connection talks to it.
//!
//! The runtime's clock is paused in every test but those of the TCP
//! socket, so no test waits in real time. A test that expects nothing to
//! come waits a long virtual time for it.

mod common;

use std::collections::BTreeSet;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::cip::{identity, key, signer, start_of, ChainKind, Member, World};
use pubsub_node::chain::{BlockRef, DatumPolicy, Slot};
use pubsub_node::config::{ControlAddr, ControlSection, LoopbackAddr};
use pubsub_node::control::codec::{
    decode_event, decode_reply, decode_request, encode_event, encode_ok, encode_refusal,
    encode_request, message_to_cbor, refusal_of, render, status_view, Decoded, Line, LineReader,
    Reply,
};
use pubsub_node::control::token::{Challenge, Ends, Token};
use pubsub_node::control::{
    code, Ack, ChainView, ClientError, ControlClient, ControlError, ControlServer,
    EquivocationReply, EventStream, EvidenceView, GapView, GapsReply, Hello, Hex32, Hex8, HexBytes,
    LinkStateView, MessageEvent, MessagesReply, OriginView, PhaseView, Published, ReasonView,
    Refusal, Request, RequestId, SchemeView, ServerParts, ShellStatus, SourceView, StatusReply,
    StatusView, StreamEvent, Subscribed, TokenFileError, TopicList, MAX_CONNECTIONS,
    MAX_MESSAGES_PAYLOAD_BYTES, MAX_REQUEST_LINE, MAX_RESPONSE_LINE,
};
use pubsub_node::epoch::ChainStatus;
use pubsub_node::recovery::{Delivery, DeliverySource};
use pubsub_node::runtime::NotificationHub;
use pubsub_node::{
    AppNotification, ChainCheck, CipProfile, CipStrategyParams, CoreStatus, DeploymentId,
    Ed25519Verifier, EpochConfig, EpochIndex, EpochPhase, EpochRandomness, EpochView, ForwardToAll,
    FrozenStatus, InMemoryNetwork, LinkState, LinkStatus, MessageHash, MessagePayload, Node,
    NodeParts, NodeStrategies, NotificationSink, Origin, PeerId, PlainMessage, PolicyKind,
    PopulationRange, PublicKey, PublishBlocked, PublishRejection, PublisherId, RecoveryConfig,
    RecoveryStatus, SeqRange, Signature, SignedMessage, StreamKey, Timestamp, TopicId, TopicStatus,
    UnrecoverableReason,
};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UnixStream};

// ---- the lines of the protocol ----------------------------------------------------------

const T1: [u8; 32] = [0x11; 32];
const T3: [u8; 32] = [0x33; 32];
const K2: [u8; 32] = [0x22; 32];
const K4: [u8; 32] = [0x44; 32];
const H9: [u8; 32] = [0x99; 32];
const HA: [u8; 32] = [0xaa; 32];
const HB: [u8; 32] = [0xbb; 32];
const HC: [u8; 32] = [0xcc; 32];
/// The profile digest the servers of these tests show.
const DIGEST: [u8; 32] = [0xd1; 32];

fn lines(fixture: &'static str) -> Vec<&'static str> {
    fixture.lines().collect()
}

#[allow(clippy::unnecessary_wraps)] // An id as a line's place for it takes one.
fn text(id: &str) -> Option<RequestId> {
    Some(RequestId::Text(id.to_owned()))
}

#[allow(clippy::unnecessary_wraps)] // An id as a line's place for it takes one.
fn number(id: u64) -> Option<RequestId> {
    Some(RequestId::Unsigned(id))
}

#[test]
fn every_request_is_written_as_its_line_and_read_from_it() {
    let requests = [
        (None, Request::Hello),
        (number(1), Request::Status),
        (text("w-1"), Request::WatchStatus),
        (
            number(2),
            Request::Publish {
                topic: Hex32(T1),
                payload: HexBytes(b"hello".to_vec()),
                publisher: None,
            },
        ),
        (
            None,
            Request::Publish {
                topic: Hex32(T1),
                payload: HexBytes(Vec::new()),
                publisher: Some(Hex32(K2)),
            },
        ),
        (
            Some(RequestId::Signed(-3)),
            Request::PublishSigned {
                message: HexBytes(vec![0x86, 0x01]),
            },
        ),
        (
            None,
            Request::Subscribe {
                topics: TopicList::default(),
                after: None,
            },
        ),
        (
            number(4),
            Request::Subscribe {
                topics: TopicList::new(vec![Hex32(T1), Hex32(T3)]).expect("two topics"),
                after: Some(17),
            },
        ),
        (
            None,
            Request::Gaps {
                topic: Hex32(T1),
                publisher: Hex32(K2),
            },
        ),
        (
            None,
            Request::Equivocation {
                topic: Hex32(T1),
                publisher: Hex32(K2),
                sequence: 7,
            },
        ),
        (
            number(5),
            Request::Messages {
                topic: Hex32(T1),
                publisher: Hex32(K2),
                range: SeqRange::new(4, u64::MAX).expect("in order"),
            },
        ),
        (None, Request::Shutdown),
    ];
    let fixture = lines(include_str!("fixtures/control/requests.jsonl"));
    assert_eq!(fixture.len(), requests.len());
    for (line, (id, request)) in fixture.iter().zip(requests) {
        assert_eq!(encode_request(&request, id.as_ref()), *line);
        assert_eq!(
            decode_request(line.as_bytes()),
            Decoded::Request { id, request },
            "{line}"
        );
    }
}

/// The key the fixtures' node has.
fn fixture_node() -> PublicKey {
    PublicKey::new(vec![0x0a; 32])
}

#[test]
#[allow(clippy::too_many_lines)] // One value for each line of the fixture.
fn every_answer_is_written_as_its_line_and_read_from_it() {
    fn check<T>(line: &str, id: Option<RequestId>, result: Result<T, Refusal>)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let written = match &result {
            Ok(body) => encode_ok(id.as_ref(), body),
            Err(refusal) => encode_refusal(id.as_ref(), refusal),
        };
        assert_eq!(written, line);
        assert_eq!(decode_reply::<T>(line), Ok(Reply { id, result }), "{line}");
    }

    let fixture = lines(include_str!("fixtures/control/responses.jsonl"));
    assert_eq!(fixture.len(), 12);
    check(
        fixture[0],
        number(1),
        Ok(Hello {
            protocol: 1,
            version: "0.1.0".to_owned(),
            node_id: Hex32([0x0a; 32]),
            node_id_bech32: fixture_node().to_bech32().expect("32 bytes"),
            session: Hex8([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]),
            profile_digest: Hex32(DIGEST),
            cursor: 23,
        }),
    );
    check(
        fixture[1],
        None,
        Ok(Published {
            sequence: 3,
            hash: Hex32(H9),
            forwarded_to: 2,
            duplicate: false,
        }),
    );
    check(
        fixture[2],
        text("p"),
        Ok(Published {
            sequence: 3,
            hash: Hex32(H9),
            forwarded_to: 0,
            duplicate: true,
        }),
    );
    check(fixture[3], number(4), Ok(Subscribed { cursor: 17 }));
    check(fixture[4], None, Ok(Ack {}));
    check(
        fixture[5],
        None,
        Ok(GapsReply {
            gaps: vec![
                GapView {
                    first: 4,
                    last: 6,
                    declared: true,
                    unrecoverable: None,
                },
                GapView {
                    first: 9,
                    last: 9,
                    declared: false,
                    unrecoverable: Some(ReasonView::NoPeerHadIt),
                },
            ],
        }),
    );
    check(fixture[6], None, Ok(EquivocationReply { evidence: None }));
    check(
        fixture[7],
        None,
        Ok(EquivocationReply {
            evidence: Some(EvidenceView {
                first_hex: HexBytes(vec![0x86, 0x01]),
                second_hex: HexBytes(vec![0x86, 0x02]),
            }),
        }),
    );
    check(
        fixture[8],
        number(5),
        Ok(MessagesReply {
            messages: vec![HexBytes(vec![0x86, 0x01]), HexBytes(vec![0x86, 0x02])],
            next: Some(12),
        }),
    );
    check(
        fixture[9],
        None,
        Ok(MessagesReply {
            messages: Vec::new(),
            next: None,
        }),
    );
    check::<Published>(
        fixture[10],
        number(2),
        Err(refusal_of(&PublishRejection::Blocked(
            PublishBlocked::CatchUpPending,
        ))),
    );
    let Decoded::Refused { refusal, .. } = decode_request(b"[]") else {
        panic!("a list is no request");
    };
    check::<Ack>(fixture[11], None, Err(refusal));
}

fn stream_key(topic: [u8; 32], publisher: [u8; 32]) -> StreamKey {
    StreamKey {
        topic: TopicId::from_id(topic),
        publisher: PublisherId::new(PublicKey::new(publisher.to_vec())),
    }
}

fn peer(key: [u8; 32]) -> PeerId {
    PeerId::new(PublicKey::new(key.to_vec()))
}

fn range(first: u64, last: u64) -> SeqRange {
    SeqRange::new(first, last).expect("in order")
}

/// A delivery of a message with these fields. Its signature is never
/// looked at by what tells it.
#[allow(
    clippy::too_many_arguments,
    reason = "one argument for each field the line of a message states"
)]
fn delivery(
    stream: ([u8; 32], [u8; 32]),
    sequence: u64,
    parent: Option<[u8; 32]>,
    timestamp_ms: u64,
    payload: &[u8],
    hash: [u8; 32],
    origin: Origin,
    rest: (DeliverySource, bool, Option<[u8; 32]>, u64),
) -> AppNotification {
    let (source, late, conflicts_with, first_epoch) = rest;
    AppNotification::Delivered(Box::new(Delivery {
        message: SignedMessage {
            plain: PlainMessage {
                scheme: pubsub_node::SignatureScheme::Ed25519,
                topic: TopicId::from_id(stream.0),
                publisher_id: PublisherId::new(PublicKey::new(stream.1.to_vec())),
                parent_hash: parent.map(MessageHash::new),
                sequence,
                timestamp: Timestamp::from_millis(timestamp_ms),
                payload: MessagePayload::Opaque(Arc::from(payload)),
            },
            signature: Signature::new(vec![0; 64]),
        },
        hash: MessageHash::new(hash),
        origin,
        source,
        late,
        conflicts_with: conflicts_with.map(MessageHash::new),
        first_epoch: EpochIndex::new(first_epoch),
    }))
}

#[test]
#[allow(clippy::too_many_lines)] // One value for each line of the fixture.
fn every_notification_is_told_as_its_line_field_for_field() {
    let stream = || stream_key(T1, K2);
    let unrecoverable = |first, last, reason, given_up| AppNotification::GapUnrecoverable {
        stream: stream(),
        range: range(first, last),
        reason,
        given_up,
    };
    let notifications = vec![
        delivery(
            (T1, K2),
            3,
            Some(HA),
            1_796_342_400_123,
            b"hello",
            H9,
            Origin::Local,
            (DeliverySource::Publish, false, None, 12),
        ),
        delivery(
            (T1, K2),
            0,
            None,
            0,
            b"",
            HB,
            Origin::Peer(peer(K4)),
            (DeliverySource::Recovery, true, Some(HC), 13),
        ),
        delivery(
            (T3, K4),
            1,
            Some(HB),
            1,
            &[0x00, 0xff],
            HC,
            Origin::Peer(peer(K2)),
            (DeliverySource::Dissemination, false, None, 0),
        ),
        delivery(
            (T3, K4),
            u64::MAX,
            Some(HB),
            u64::MAX,
            b"{}",
            HC,
            Origin::Peer(peer(K2)),
            (DeliverySource::CatchUp, false, None, u64::MAX),
        ),
        AppNotification::GapDetected {
            stream: stream(),
            range: range(4, 6),
        },
        AppNotification::GapUpdated {
            stream: stream(),
            before: range(4, 6),
            after: vec![range(5, 5)],
            chain: ChainCheck::Verified,
        },
        AppNotification::GapUpdated {
            stream: stream(),
            before: range(4, 9),
            after: vec![range(4, 4), range(8, 9)],
            chain: ChainCheck::Incomplete,
        },
        AppNotification::GapUpdated {
            stream: stream(),
            before: range(5, 5),
            after: Vec::new(),
            chain: ChainCheck::Conflict,
        },
        unrecoverable(5, 5, UnrecoverableReason::NoPeerHadIt, false),
        unrecoverable(0, 3, UnrecoverableReason::NoPeers, false),
        unrecoverable(0, 3, UnrecoverableReason::PublisherNotAcceptable, false),
        unrecoverable(0, 3, UnrecoverableReason::BeyondBackfillWindow, true),
        unrecoverable(0, 3, UnrecoverableReason::HorizonPassed, true),
        unrecoverable(0, 3, UnrecoverableReason::TooManyGaps, true),
        unrecoverable(0, 3, UnrecoverableReason::TopicEnded, true),
        AppNotification::ChainConflict {
            stream: stream(),
            sequence: 7,
            message: MessageHash::new(H9),
            parent_claimed: Some(MessageHash::new(HA)),
            predecessors: vec![MessageHash::new(HB)],
        },
        AppNotification::ChainConflict {
            stream: stream(),
            sequence: 1,
            message: MessageHash::new(H9),
            parent_claimed: None,
            predecessors: vec![MessageHash::new(HB), MessageHash::new(HC)],
        },
        AppNotification::Equivocation {
            stream: stream(),
            sequence: 7,
            first: MessageHash::new(HA),
            second: MessageHash::new(HB),
        },
        AppNotification::CatchUpCompleted {
            topic: TopicId::from_id(T1),
            epoch: EpochIndex::new(12),
            asked: 3,
            answered: 2,
        },
        AppNotification::FrozenEntered {
            epoch: EpochIndex::new(13),
            snapshot_digest: [0x5d; 32],
            pinned: false,
        },
        AppNotification::FrozenLeft {
            epoch: EpochIndex::new(15),
        },
    ];
    let mut events: Vec<StreamEvent> = (17..)
        .zip(&notifications)
        .map(|(cursor, notification)| render(cursor, notification))
        .collect();
    events.push(StreamEvent::Lagged { missed: 120 });
    // A notification this version has no line for: one about a topic
    // that is a name.
    events.push(render(
        38,
        &AppNotification::CatchUpCompleted {
            topic: "a-named-topic".parse().expect("a name"),
            epoch: EpochIndex::new(1),
            asked: 0,
            answered: 0,
        },
    ));

    let fixture = lines(include_str!("fixtures/control/events.jsonl"));
    assert_eq!(fixture.len(), events.len());
    for (line, event) in fixture.iter().zip(&events) {
        assert_eq!(encode_event(event), *line);
        assert_eq!(decode_event(line).as_ref(), Ok(event), "{line}");
    }
}

#[test]
#[allow(clippy::too_many_lines)] // One line for each field of the status.
fn the_status_is_shown_as_its_line() {
    let core = CoreStatus {
        node_id: PeerId::new(fixture_node()),
        phase: EpochPhase::Overrun { since: Slot(140) },
        epoch: Some(EpochView {
            index: EpochIndex::new(6),
            start_slot: Slot(120),
            end_slot: Slot(140),
            randomness: EpochRandomness::from_bytes(&[0xe7; 32]).expect("32 bytes"),
            snapshot_digest: [0x5d; 32],
        }),
        now_slot: Slot(143),
        overrun_slots: Some(3),
        frozen: None,
        chain: Some(ChainStatus::Healthy {
            horizon: BlockRef {
                height: 812,
                slot: Slot(141),
                hash: [7; 32],
            },
        }),
        registered: true,
        topics: vec![
            TopicStatus {
                topic: TopicId::from_id(T1),
                members: 5,
                bucket_count: 1,
                population_in_range: true,
                policy: PolicyKind::Open,
                retention: Some(3),
                links: vec![
                    LinkStatus {
                        peer: peer(K2),
                        state: LinkState::Active,
                    },
                    LinkStatus {
                        peer: peer(K4),
                        state: LinkState::AwaitingAccept,
                    },
                ],
                admissions_granted: 2,
                revoked: Vec::new(),
                revoked_total: 0,
                refused_messages: 12,
                refused_bytes: 9_000,
            },
            TopicStatus {
                topic: TopicId::from_id(T3),
                members: 4000,
                bucket_count: 16,
                population_in_range: false,
                policy: PolicyKind::Restricted,
                retention: None,
                links: Vec::new(),
                admissions_granted: 0,
                revoked: vec![PublicKey::new(K4.to_vec())],
                revoked_total: 17,
                refused_messages: 0,
                refused_bytes: 0,
            },
        ],
        recovery: Some(RecoveryStatus {
            streams: 2,
            cached_messages: 31,
            cached_bytes: 4096,
            declared_gaps: 1,
            outstanding_requests: 0,
            struck_peers: 0,
        }),
    };
    let shell = ShellStatus {
        starting: false,
        listen: Some("127.0.0.1:4100".parse().expect("an address")),
        connected_peers: BTreeSet::from([peer(K4), peer(K2)]),
        persistence_degraded: true,
    };
    let caught_up = BTreeSet::from([TopicId::from_id(T1)]);
    let status = status_view(&core, &shell, &caught_up, DIGEST);

    let fixture = lines(include_str!("fixtures/control/status.jsonl"));
    assert_eq!(fixture.len(), 4);
    let reply = StatusReply {
        status: status.clone(),
    };
    assert_eq!(encode_ok(number(1).as_ref(), &reply), fixture[0]);
    assert_eq!(
        decode_reply::<StatusReply>(fixture[0]),
        Ok(Reply {
            id: number(1),
            result: Ok(reply),
        })
    );
    let event = StreamEvent::Status {
        status: Box::new(status),
    };
    assert_eq!(encode_event(&event), fixture[1]);
    assert_eq!(decode_event(fixture[1]), Ok(event));

    // A node whose process has just started.
    let starting = status_view(
        &CoreStatus {
            node_id: PeerId::new(fixture_node()),
            phase: EpochPhase::Idle,
            epoch: None,
            now_slot: Slot(0),
            overrun_slots: None,
            frozen: None,
            chain: None,
            registered: false,
            topics: Vec::new(),
            recovery: None,
        },
        &ShellStatus {
            starting: true,
            ..ShellStatus::default()
        },
        &BTreeSet::new(),
        DIGEST,
    );
    assert_eq!(
        encode_ok(None, &StatusReply { status: starting }),
        fixture[2]
    );

    // A node in a frozen epoch, on a checkpoint the operator pinned.
    let frozen = status_view(
        &CoreStatus {
            node_id: PeerId::new(fixture_node()),
            phase: EpochPhase::Running,
            epoch: Some(EpochView {
                index: EpochIndex::new(9),
                start_slot: Slot(180),
                end_slot: Slot(200),
                randomness: EpochRandomness::from_bytes(&[0xe9; 32]).expect("32 bytes"),
                snapshot_digest: [0x5d; 32],
            }),
            now_slot: Slot(185),
            overrun_slots: None,
            frozen: Some(FrozenStatus {
                since_epoch: EpochIndex::new(7),
                snapshot_digest: [0x5d; 32],
                pinned: true,
            }),
            chain: Some(ChainStatus::Unavailable {
                reason: "the indexer does not answer".to_owned(),
            }),
            registered: true,
            topics: Vec::new(),
            recovery: None,
        },
        &ShellStatus::default(),
        &BTreeSet::new(),
        DIGEST,
    );
    assert_eq!(encode_ok(None, &StatusReply { status: frozen }), fixture[3]);
}

// A node from before there was a budget for each topic does not say what it
// refused. Its status is read as one that refused nothing, as an answer and
// as an event: `ctl` and an application may be newer than the node.
#[test]
fn a_status_that_does_not_say_what_was_refused_is_read() {
    let fixture = lines(include_str!("fixtures/control/status.jsonl"));
    let older = |line: &str| {
        let said = r#","refused_messages":12,"refused_bytes":9000}"#;
        let none = r#","refused_messages":0,"refused_bytes":0}"#;
        assert!(line.contains(said) && line.contains(none));
        line.replace(said, "}").replace(none, "}")
    };
    let none_refused = |mut status: StatusView| {
        for topic in &mut status.topics {
            (topic.refused_messages, topic.refused_bytes) = (0, 0);
        }
        status
    };

    let now = decode_reply::<StatusReply>(fixture[0]).expect("a status");
    let before = decode_reply::<StatusReply>(&older(fixture[0])).expect("an older one");
    let now = none_refused(now.result.expect("it was given").status);
    assert_eq!(before.result.expect("it was given").status, now);

    let Ok(StreamEvent::Status { status }) = decode_event(&older(fixture[1])) else {
        panic!("a status");
    };
    assert_eq!(*status, now);
}

// ---- a node behind a socket -------------------------------------------------------------

/// A wait no test should see the end of: the runtime's clock is paused,
/// so it ends as soon as nothing else can happen.
const LONG: Duration = Duration::from_secs(3600);

/// How many slots a wait for a topology or a round is given.
const SOON: u64 = 8;

async fn within<T>(what: &str, wait: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(LONG, wait)
        .await
        .unwrap_or_else(|_| panic!("{what}: nothing came"))
}

/// What the process of a served node says of it, which a test may
/// change.
type Shell = Arc<Mutex<ShellStatus>>;

fn shell() -> Shell {
    Arc::new(Mutex::new(ShellStatus {
        starting: false,
        listen: Some("127.0.0.1:4100".parse().expect("an address")),
        connected_peers: BTreeSet::new(),
        persistence_degraded: false,
    }))
}

fn parts(node: &Node, hub: &Arc<NotificationHub>, shell: &Shell) -> ServerParts {
    let shell = Arc::clone(shell);
    ServerParts {
        node: node.handle(),
        hub: Arc::clone(hub),
        profile_digest: DIGEST,
        shell: Arc::new(move || shell.lock().expect("not poisoned").clone()),
    }
}

fn unix(path: &Path) -> ControlSection {
    ControlSection {
        listen: ControlAddr::Unix(path.to_path_buf()),
        token_file: None,
        notification_buffer: 4096,
    }
}

/// A server for `node` on a Unix socket in a directory of its own.
struct Served {
    server: ControlServer,
    socket: PathBuf,
    shell: Shell,
    _dir: TempDir,
}

async fn serve(node: &Node, hub: &Arc<NotificationHub>) -> Served {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let socket = dir.path().join("control.sock");
    let shell = shell();
    let server = ControlServer::bind(&unix(&socket), parts(node, hub, &shell))
        .await
        .expect("the socket is bound");
    Served {
        server,
        socket,
        shell,
        _dir: dir,
    }
}

async fn serve_member(member: &Member) -> Served {
    serve(&member.node, &member.hub).await
}

impl Served {
    async fn client(&self) -> ControlClient {
        ControlClient::connect(self.server.local_addr(), None)
            .await
            .expect("the socket takes a connection")
    }

    async fn raw(&self) -> Raw<UnixStream> {
        Raw::over(
            UnixStream::connect(&self.socket)
                .await
                .expect("the socket takes a connection"),
        )
    }
}

/// A connection that writes and reads lines as they are.
struct Raw<S> {
    lines: LineReader<tokio::io::ReadHalf<S>>,
    out: tokio::io::WriteHalf<S>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite> Raw<S> {
    fn over(stream: S) -> Self {
        let (read, out) = tokio::io::split(stream);
        Self {
            lines: LineReader::new(read),
            out,
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        // A server that has closed already has written why.
        let _ = self.out.write_all(bytes).await;
        let _ = self.out.flush().await;
    }

    /// The next line; `None` once the server has closed the connection.
    async fn line(&mut self) -> Option<String> {
        match within("a line or the end", self.lines.next(MAX_RESPONSE_LINE)).await {
            Ok(Line::Complete(line)) => Some(String::from_utf8(line).expect("text")),
            Ok(Line::End) | Err(_) => None,
            Ok(Line::TooLong) => panic!("a line beyond the longest the protocol has"),
        }
    }

    async fn refusal(&mut self) -> Refusal {
        let line = self.line().await.expect("an answer");
        decode_reply::<Ack>(&line)
            .expect("an answer of the protocol")
            .result
            .expect_err("a refusal")
    }
}

/// A node of the CIP profile that nothing drives: it is in no epoch.
async fn idle_node() -> (Node, Arc<NotificationHub>) {
    let signer = Arc::new(signer(0));
    let hub = Arc::new(NotificationHub::new(64));
    let strategies = NodeStrategies::cip(CipStrategyParams {
        self_id: identity(0),
        pick_count: 3,
        admission_budget: 3,
        selection_secret: signer.selection_secret(),
    })
    .expect("a pick count of 3");
    let node = Node::from_parts(NodeParts {
        profile: CipProfile {
            deployment: DeploymentId::from_script_hash([0x50; 28]),
        },
        self_id: identity(0),
        network: Arc::new(InMemoryNetwork::new()),
        signer,
        verifier: Arc::new(Ed25519Verifier),
        strategies,
        fanout_strategy: Arc::new(ForwardToAll),
        epoch: EpochConfig::default(),
        recovery: RecoveryConfig::default(),
        notifications: hub.clone(),
        population: PopulationRange::ANY,
        local_signers: Vec::new(),
        scheme_verifiers: Vec::new(),
        persistence: Box::new(pubsub_node::recovery::NoPersistence),
        restored: pubsub_node::recovery::RestoredRecovery::default(),
    })
    .await
    .expect("the parts make a node of the CIP profile");
    (node, hub)
}

/// The three nodes every test of a running deployment runs.
const THREE: [u8; 3] = [0, 1, 2];

/// A world in which the three nodes are registered and run, linked with
/// each other in epoch 0, and each has asked its peers what they hold of
/// the topic, so that it numbers its own publications.
async fn ready() -> World {
    let mut world = linked(DatumPolicy::Open).await;
    caught_up(&mut world).await;
    world
}

/// A world in which the three nodes are registered and run on a topic
/// under `policy`, and have just come to be linked with each other in
/// epoch 0.
async fn linked(policy: DatumPolicy) -> World {
    let mut world = World::new(ChainKind::Memory);
    world.advance_to(1).await;
    world.deploy(policy, &THREE);
    for n in THREE {
        world.start_node(n).await;
    }
    world.advance_to(start_of(0) - 1).await;
    world
        .until("the full mesh of epoch 0", SOON, |world| {
            world.full_mesh(0, &THREE)
        })
        .await;
    world
}

/// Lets slots pass until every node has asked its peers what they hold
/// of the topic.
async fn caught_up(world: &mut World) {
    world
        .until("a catch-up round at every node", SOON, |world| {
            let topic = world.topic();
            THREE
                .iter()
                .all(|n| world.member(*n).hub.caught_up().contains(&topic))
        })
        .await;
}

fn topic_bytes(world: &World) -> [u8; 32] {
    *world.topic().id().expect("a 32-byte identifier")
}

fn key_bytes(n: u8) -> [u8; 32] {
    signer(n).public_key_bytes()
}

/// The next event of a stream.
async fn next(stream: &mut EventStream) -> StreamEvent {
    within("an event", stream.next())
        .await
        .expect("the stream is read")
        .expect("the stream goes on")
}

/// The next message of a stream, passing over what else it tells.
async fn next_message(stream: &mut EventStream) -> MessageEvent {
    loop {
        if let StreamEvent::Message(message) = next(stream).await {
            return *message;
        }
    }
}

/// Whether a stream tells nothing for a long time.
async fn quiet(stream: &mut EventStream) -> bool {
    tokio::time::timeout(LONG, stream.next()).await.is_err()
}

#[tokio::test(start_paused = true)]
async fn hello_says_who_the_node_is_and_where_its_notifications_stand() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    let mut client = served.client().await;
    let hello = within("hello", client.hello()).await.expect("answered");
    assert_eq!(
        hello,
        Hello {
            protocol: 1,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            node_id: Hex32(key_bytes(0)),
            node_id_bech32: key(0).to_bech32().expect("32 bytes"),
            session: Hex8(hub.session()),
            profile_digest: Hex32(DIGEST),
            cursor: 0,
        }
    );
    assert!(hello.node_id_bech32.starts_with("pubsub1"));

    // The cursor is that of the latest notification; another process has
    // another session.
    hub.notify(AppNotification::CatchUpCompleted {
        topic: TopicId::from_id(T1),
        epoch: EpochIndex::new(0),
        asked: 0,
        answered: 0,
    });
    assert_eq!(
        within("hello", client.hello())
            .await
            .expect("answered")
            .cursor,
        1
    );
    let other = serve(&node, &Arc::new(NotificationHub::new(16))).await;
    let again = within("hello", other.client().await.hello())
        .await
        .expect("answered");
    assert_ne!(again.session, hello.session);
    assert_eq!(again.cursor, 0);
}

#[tokio::test(start_paused = true)]
async fn a_publication_is_answered_and_told_as_local_here_and_as_a_peers_there() {
    let world = ready().await;
    let topic = topic_bytes(&world);
    let here = serve_member(world.member(0)).await;
    let there = serve_member(world.member(1)).await;
    let mut local = within("subscribe", here.client().await.subscribe(&[], None))
        .await
        .expect("subscribed");
    let mut remote = within("subscribe", there.client().await.subscribe(&[topic], None))
        .await
        .expect("subscribed");
    let mut client = here.client().await;

    let first = within("publish", client.publish(topic, b"first", None))
        .await
        .expect("published");
    assert_eq!(
        (first.sequence, first.forwarded_to, first.duplicate),
        (0, 2, false)
    );
    let told = next_message(&mut local).await;
    assert_eq!(told.cursor, local.cursor());
    assert_eq!(
        told,
        MessageEvent {
            cursor: told.cursor,
            topic: Hex32(topic),
            publisher: Hex32(key_bytes(0)),
            scheme: SchemeView::Ed25519,
            sequence: 0,
            parent: Hex32([0; 32]),
            timestamp_ms: told.timestamp_ms,
            payload_hex: HexBytes(b"first".to_vec()),
            hash: first.hash,
            origin: OriginView::Local,
            from: None,
            source: SourceView::Publish,
            late: false,
            conflicts_with: None,
            first_epoch: 0,
        }
    );
    // The peer is told the same message, as one a peer handed over.
    let heard = next_message(&mut remote).await;
    assert_eq!(heard.origin, OriginView::Peer);
    assert_eq!(heard.source, SourceView::Dissemination);
    assert!(
        heard.from == Some(Hex32(key_bytes(0))) || heard.from == Some(Hex32(key_bytes(2))),
        "from a peer it is linked with: {:?}",
        heard.from
    );
    assert_eq!(
        (
            heard.hash,
            heard.sequence,
            &heard.payload_hex,
            heard.publisher
        ),
        (first.hash, 0, &told.payload_hex, told.publisher)
    );

    // The next publication follows the first.
    let second = within("publish", client.publish(topic, b"second", None))
        .await
        .expect("published");
    assert_eq!(second.sequence, 1);
    let told = next_message(&mut local).await;
    assert_eq!((told.sequence, told.parent), (1, first.hash));
    assert_eq!(told.origin, OriginView::Local);
    assert_eq!(next_message(&mut remote).await.hash, second.hash);
}

#[tokio::test(start_paused = true)]
async fn a_publication_the_node_refuses_is_answered_with_the_refusal() {
    let world = ready().await;
    let topic = topic_bytes(&world);
    let served = serve_member(world.member(0)).await;
    let mut client = served.client().await;
    let refused = |result: Result<Published, ClientError>| match result {
        Err(ClientError::Refused { code, message }) => {
            assert!(!message.is_empty());
            code
        }
        other => panic!("a refusal: {other:?}"),
    };

    // A topic the node is no member of.
    let answer = within("publish", client.publish([0x77; 32], b"x", None)).await;
    assert_eq!(refused(answer), "topic_not_subscribed");
    // A key the node holds no key file for.
    let answer = within("publish", client.publish(topic, b"x", Some(key_bytes(1)))).await;
    assert_eq!(refused(answer), "no_local_key");
    // A payload one byte longer than a message carries; the longest is
    // published.
    let answer = within("publish", client.publish(topic, &vec![7; 65_537], None)).await;
    assert_eq!(refused(answer), code::PAYLOAD_TOO_LARGE);
    let longest = within("publish", client.publish(topic, &vec![7; 65_536], None))
        .await
        .expect("published");
    assert_eq!(longest.sequence, 0);
    // The connection served every one of them.
    within("hello", client.hello()).await.expect("answered");

    // A node in no epoch.
    let (idle, hub) = idle_node().await;
    let served = serve(&idle, &hub).await;
    let answer = within("publish", served.client().await.publish(topic, b"x", None)).await;
    assert_eq!(refused(answer), "not_participating");
}

// A node that has its links and has not yet asked its peers what they
// hold of its stream does not number a publication: the number could be
// one it has used. It says to ask again, and takes the request when it
// has asked.
#[tokio::test(start_paused = true)]
async fn a_publication_before_the_first_catch_up_round_is_told_to_ask_again() {
    let mut world = linked(DatumPolicy::Open).await;
    let topic = topic_bytes(&world);
    assert!(
        !world.member(0).hub.caught_up().contains(&world.topic()),
        "the round ended with the links: there is no time before it to test"
    );
    let served = serve_member(world.member(0)).await;
    let mut client = served.client().await;

    let answer = within("publish", client.publish(topic, b"early", None)).await;
    let error = answer.expect_err("refused");
    assert_eq!(error.code(), Some("catch_up_pending"));
    assert_eq!(
        refusal_of(&PublishRejection::Blocked(PublishBlocked::CatchUpPending)).code,
        "catch_up_pending"
    );
    // The refusal used no sequence number.
    caught_up(&mut world).await;
    let first = within("publish", client.publish(topic, b"first", None))
        .await
        .expect("published");
    assert_eq!((first.sequence, first.duplicate), (0, false));
    let second = within("publish", client.publish(topic, b"second", None))
        .await
        .expect("published");
    assert_eq!(second.sequence, 1);
    let held = within("messages", client.messages(topic, key_bytes(0), 0, 1))
        .await
        .expect("answered");
    let parents: Vec<Option<MessageHash>> = held
        .messages
        .iter()
        .map(|message| {
            pubsub_node::control::codec::message_from_cbor(&message.0)
                .expect("a message in its CBOR form")
                .plain
                .parent_hash
        })
        .collect();
    assert_eq!(
        parents,
        vec![None, Some(MessageHash::new(first.hash.0))],
        "the second names the first as its parent"
    );
}

// On a topic whose registration lists the keys that may publish, a
// message signed by another key is refused at the interface as it is
// from a peer.
#[tokio::test(start_paused = true)]
async fn a_signed_message_of_a_key_the_topic_does_not_list_is_refused() {
    let listed = BTreeSet::from([key_bytes(0), key_bytes(1)]);
    let mut world = linked(DatumPolicy::restricted_ed25519(listed)).await;
    caught_up(&mut world).await;
    let topic = topic_bytes(&world);
    let served = serve_member(world.member(0)).await;
    let mut client = served.client().await;
    let cbor = |message: &SignedMessage| message_to_cbor(message).expect("a CBOR form");

    // Node 2 is a member and its key is not listed.
    let unlisted = world.message(2, 0, None, b"not listed");
    let answer = within("publish_signed", client.publish_signed(&cbor(&unlisted))).await;
    assert_eq!(
        answer.expect_err("refused").code(),
        Some("publisher_not_authorized")
    );
    // Nothing of it was kept or told.
    assert_eq!(
        within(
            "messages",
            client.messages(topic, key_bytes(2), 0, u64::MAX)
        )
        .await
        .expect("answered")
        .messages,
        Vec::new()
    );
    // The keys that are listed publish: node 1's through a signed
    // message, the node's own through `publish`.
    let listed = world.message(1, 0, None, b"listed");
    let answer = within("publish_signed", client.publish_signed(&cbor(&listed)))
        .await
        .expect("published");
    assert_eq!((answer.sequence, answer.duplicate), (0, false));
    let own = within("publish", client.publish(topic, b"own", None))
        .await
        .expect("published");
    assert_eq!(own.sequence, 0);
    let status = within("status", client.status()).await.expect("answered");
    assert_eq!(
        status.topics.first().map(|topic| topic.policy),
        Some(pubsub_node::control::PolicyView::Restricted)
    );
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)] // One stream, followed from its first message to its evidence.
async fn a_signed_message_is_published_once_and_its_stream_is_answered_for() {
    let world = ready().await;
    let topic = topic_bytes(&world);
    let publisher = key_bytes(2);
    let served = serve_member(world.member(0)).await;
    let mut client = served.client().await;
    let mut stream = within("subscribe", served.client().await.subscribe(&[], None))
        .await
        .expect("subscribed");
    let cbor = |message: &SignedMessage| message_to_cbor(message).expect("a CBOR form");
    let refused = |result: Result<Published, ClientError>| {
        let error = result.expect_err("a refusal");
        error.code().expect("by the node").to_owned()
    };

    // Signed by node 2's key, handed in at node 0.
    let first = world.message(2, 0, None, b"zero");
    let answer = within("publish_signed", client.publish_signed(&cbor(&first)))
        .await
        .expect("published");
    assert_eq!(answer.hash, Hex32(*common::cip::hash_of(&first).as_bytes()));
    assert_eq!((answer.sequence, answer.duplicate), (0, false));
    assert!(answer.forwarded_to >= 1);
    assert_eq!(next_message(&mut stream).await.hash, answer.hash);

    // The same message again changes nothing.
    let again = within("publish_signed", client.publish_signed(&cbor(&first)))
        .await
        .expect("answered");
    assert_eq!(
        again,
        Published {
            sequence: 0,
            hash: answer.hash,
            forwarded_to: 0,
            duplicate: true,
        }
    );

    // A signature that does not verify, and bytes that are no message.
    let mut forged = world.message(2, 1, Some(common::cip::hash_of(&first)), b"one");
    forged.plain.payload = MessagePayload::Opaque(Arc::from(&b"other"[..]));
    let answer = within("publish_signed", client.publish_signed(&cbor(&forged))).await;
    assert_eq!(refused(answer), "invalid_signature");
    let answer = within("publish_signed", client.publish_signed(b"no message")).await;
    assert_eq!(refused(answer), code::BAD_REQUEST);

    // A message further on leaves a gap, which the node reports.
    let parent = MessageHash::new([0xee; 32]);
    let fourth = world.message(2, 3, Some(parent.clone()), b"three");
    within("publish_signed", client.publish_signed(&cbor(&fourth)))
        .await
        .expect("published");
    let gaps = within("gaps", client.gaps(topic, publisher))
        .await
        .expect("answered");
    assert_eq!(
        gaps.iter()
            .map(|gap| (gap.first, gap.last))
            .collect::<Vec<_>>(),
        vec![(1, 2)]
    );
    assert_eq!(
        within("gaps", client.gaps(topic, key_bytes(1)))
            .await
            .expect("answered"),
        Vec::new()
    );

    // Another content for the same sequence number is told with the
    // first, and both are kept as evidence. A third is not taken.
    assert_eq!(
        within("equivocation", client.equivocation(topic, publisher, 3))
            .await
            .expect("answered"),
        None
    );
    let rival = world.message(2, 3, Some(parent.clone()), b"another three");
    let answer = within("publish_signed", client.publish_signed(&cbor(&rival)))
        .await
        .expect("published");
    let told = loop {
        let message = next_message(&mut stream).await;
        if message.hash == answer.hash {
            break message;
        }
    };
    assert_eq!(
        told.conflicts_with,
        Some(Hex32(*common::cip::hash_of(&fourth).as_bytes()))
    );
    assert_eq!(
        within("equivocation", client.equivocation(topic, publisher, 3))
            .await
            .expect("answered"),
        Some(EvidenceView {
            first_hex: HexBytes(cbor(&fourth)),
            second_hex: HexBytes(cbor(&rival)),
        })
    );
    let third = world.message(2, 3, Some(parent), b"a third three");
    let answer = within("publish_signed", client.publish_signed(&cbor(&third))).await;
    assert_eq!(refused(answer), "sequence_conflict");

    // What the node holds of the stream, lowest sequence number first.
    let held = within("messages", client.messages(topic, publisher, 0, u64::MAX))
        .await
        .expect("answered");
    assert_eq!(
        held,
        MessagesReply {
            messages: vec![
                HexBytes(cbor(&first)),
                HexBytes(cbor(&fourth)),
                HexBytes(cbor(&rival)),
            ],
            next: None,
        }
    );
    let held = within("messages", client.messages(topic, publisher, 1, 2))
        .await
        .expect("answered");
    assert_eq!(held.messages, Vec::new());
    assert!(matches!(
        within("messages", client.messages(topic, publisher, 2, 1)).await,
        Err(ClientError::EmptyRange)
    ));
}

#[tokio::test(start_paused = true)]
async fn the_messages_of_a_stream_are_answered_a_page_at_a_time() {
    let world = ready().await;
    let topic = topic_bytes(&world);
    let served = serve_member(world.member(0)).await;
    let mut client = served.client().await;
    // Sixty-six publications of the node's own: two more than a page.
    let mut hashes = Vec::new();
    for sequence in 0..66u64 {
        let payload = format!("message {sequence}");
        let published = within("publish", client.publish(topic, payload.as_bytes(), None))
            .await
            .expect("published");
        assert_eq!(published.sequence, sequence);
        hashes.push(published.hash);
    }
    let held = |page: &MessagesReply| -> Vec<Hex32> {
        page.messages
            .iter()
            .map(|message| {
                let message = pubsub_node::control::codec::message_from_cbor(&message.0)
                    .expect("a message in its CBOR form");
                Hex32(*common::cip::hash_of(&message).as_bytes())
            })
            .collect()
    };

    let first = within(
        "messages",
        client.messages(topic, key_bytes(0), 0, u64::MAX),
    )
    .await
    .expect("answered");
    assert_eq!(held(&first), hashes[..64]);
    assert_eq!(first.next, Some(64));
    let rest = within(
        "messages",
        client.messages(topic, key_bytes(0), 64, u64::MAX),
    )
    .await
    .expect("answered");
    assert_eq!(held(&rest), hashes[64..]);
    assert_eq!(rest.next, None);
    // A range inside the stream is answered whole.
    let some = within("messages", client.messages(topic, key_bytes(0), 10, 12))
        .await
        .expect("answered");
    assert_eq!(held(&some), hashes[10..=12]);
    assert_eq!(some.next, None);
}

// One answer holds a mebibyte of payload at the most, whatever the
// count: eighteen messages of the longest payload are two answers.
#[tokio::test(start_paused = true)]
async fn an_answer_to_messages_holds_a_mebibyte_of_payload_at_the_most() {
    let mut world = ready().await;
    let topic = topic_bytes(&world);
    let served = serve_member(world.member(0)).await;
    let mut client = served.client().await;
    let payload = vec![0xa5; 65_536];
    let longest = MAX_MESSAGES_PAYLOAD_BYTES / payload.len();
    let published = u64::try_from(longest + 2).expect("eighteen");
    for sequence in 0..published {
        // A publisher is allowed one such message for each slot that
        // passes, beyond the first few.
        let next = world.slot() + 1;
        world.advance_to(next).await;
        let answer = within("publish", client.publish(topic, &payload, None))
            .await
            .expect("published");
        assert_eq!(answer.sequence, sequence);
    }
    let payload_of = |page: &MessagesReply| -> usize {
        page.messages
            .iter()
            .map(|message| {
                pubsub_node::control::codec::message_from_cbor(&message.0)
                    .expect("a message in its CBOR form")
                    .plain
                    .payload
                    .opaque_bytes()
                    .len()
            })
            .sum()
    };

    let first = within(
        "messages",
        client.messages(topic, key_bytes(0), 0, u64::MAX),
    )
    .await
    .expect("answered");
    assert_eq!(first.messages.len(), longest);
    assert_eq!(payload_of(&first), MAX_MESSAGES_PAYLOAD_BYTES);
    assert_eq!(first.next, Some(u64::try_from(longest).expect("sixteen")));
    let rest = within(
        "messages",
        client.messages(topic, key_bytes(0), first.next.expect("more"), u64::MAX),
    )
    .await
    .expect("answered");
    assert_eq!(rest.messages.len(), 2);
    assert_eq!(rest.next, None);
}

fn round(topic: [u8; 32], epoch: u64) -> AppNotification {
    AppNotification::CatchUpCompleted {
        topic: TopicId::from_id(topic),
        epoch: EpochIndex::new(epoch),
        asked: 0,
        answered: 0,
    }
}

fn round_event(cursor: u64, topic: [u8; 32], epoch: u64) -> StreamEvent {
    StreamEvent::CatchUpCompleted {
        cursor,
        topic: Hex32(topic),
        epoch,
        asked: 0,
        answered: 0,
    }
}

#[tokio::test(start_paused = true)]
async fn a_subscription_is_told_of_the_topics_it_names_from_the_cursor_it_names() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    // Cursors 1 to 6: the topics T1, T3, T1, T3, T1, T3.
    for epoch in 1..=6 {
        hub.notify(round(if epoch % 2 == 1 { T1 } else { T3 }, epoch));
    }
    let subscribe = |topics: &'static [[u8; 32]], after| {
        let served = &served;
        async move {
            within("subscribe", served.client().await.subscribe(topics, after))
                .await
                .expect("subscribed")
        }
    };

    // Without a cursor: what is told from now on, and nothing of before.
    let mut new = subscribe(&[], None).await;
    assert_eq!(new.cursor(), 6);
    // From a cursor: what follows it, of every topic.
    let mut all = subscribe(&[], Some(2)).await;
    assert_eq!(all.cursor(), 2);
    for cursor in 3..=6 {
        let topic = if cursor % 2 == 1 { T1 } else { T3 };
        assert_eq!(next(&mut all).await, round_event(cursor, topic, cursor));
    }
    // From the beginning, of one topic: the others take their cursors
    // with them.
    let mut one = subscribe(&[T3], Some(0)).await;
    for cursor in [2, 4, 6] {
        assert_eq!(next(&mut one).await, round_event(cursor, T3, cursor));
        assert_eq!(one.cursor(), cursor);
    }
    // A cursor the node never gave names nothing: the answer says where
    // the stream begins.
    let mut beyond = subscribe(&[], Some(1_000)).await;
    assert_eq!(beyond.cursor(), 6);

    hub.notify(round(T1, 7));
    hub.notify(round(T3, 8));
    for stream in [&mut new, &mut all, &mut beyond] {
        assert_eq!(next(stream).await, round_event(7, T1, 7));
        assert_eq!(next(stream).await, round_event(8, T3, 8));
    }
    assert_eq!(next(&mut one).await, round_event(8, T3, 8));

    // A stream that is closed is gone on from by its cursor: nothing
    // twice and nothing left out.
    let stood = one.cursor();
    drop(one);
    hub.notify(round(T3, 9));
    hub.notify(round(T1, 10));
    hub.notify(round(T3, 11));
    let mut resumed = subscribe(&[T3], Some(stood)).await;
    assert_eq!(next(&mut resumed).await, round_event(9, T3, 9));
    assert_eq!(next(&mut resumed).await, round_event(11, T3, 11));
    assert!(quiet(&mut resumed).await);

    // Two topics named, one of them never told of.
    let mut two = subscribe(&[[0x55; 32], T1], Some(8)).await;
    assert_eq!(next(&mut two).await, round_event(10, T1, 10));
    assert!(quiet(&mut two).await);
}

#[tokio::test(start_paused = true)]
async fn a_notification_without_a_line_is_told_as_unknown_and_keeps_its_cursor() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    let mut all = within("subscribe", served.client().await.subscribe(&[], None))
        .await
        .expect("subscribed");
    let mut one = within("subscribe", served.client().await.subscribe(&[T1], None))
        .await
        .expect("subscribed");
    let mut raw = served.raw().await;
    raw.send(b"{\"cmd\":\"subscribe\"}\n").await;
    assert_eq!(
        raw.line().await.as_deref(),
        Some(r#"{"ok":true,"cursor":0}"#)
    );

    hub.notify(AppNotification::CatchUpCompleted {
        topic: "a-named-topic".parse().expect("a name"),
        epoch: EpochIndex::new(1),
        asked: 1,
        answered: 1,
    });
    hub.notify(round(T1, 2));
    assert_eq!(next(&mut all).await, StreamEvent::Unknown { cursor: 1 });
    assert_eq!(all.cursor(), 1);
    assert_eq!(next(&mut all).await, round_event(2, T1, 2));
    assert_eq!(
        raw.line().await.as_deref(),
        Some(r#"{"event":"unknown","cursor":1}"#)
    );
    // It is of no topic a subscription names.
    assert_eq!(next(&mut one).await, round_event(2, T1, 2));
}

#[tokio::test(start_paused = true)]
async fn a_subscriber_that_comes_late_is_told_how_many_notifications_it_missed() {
    let (node, _) = idle_node().await;
    // A ring of sixteen.
    let hub = Arc::new(NotificationHub::new(16));
    let served = serve(&node, &hub).await;
    for epoch in 1..=40 {
        hub.notify(round(T1, epoch));
    }
    for (after, missed, first) in [(0, Some(24), 25), (10, Some(14), 25), (23, Some(1), 25)] {
        let mut stream = within(
            "subscribe",
            served.client().await.subscribe(&[], Some(after)),
        )
        .await
        .expect("subscribed");
        assert_eq!(stream.cursor(), after);
        assert_eq!(
            Some(next(&mut stream).await),
            missed.map(|missed| StreamEvent::Lagged { missed })
        );
        for cursor in first..=40 {
            assert_eq!(next(&mut stream).await.cursor(), Some(cursor));
        }
        assert!(quiet(&mut stream).await);
    }
    // From the oldest the ring still holds on, nothing was missed.
    for after in [24, 30, 39] {
        let mut stream = within(
            "subscribe",
            served.client().await.subscribe(&[], Some(after)),
        )
        .await
        .expect("subscribed");
        for cursor in after + 1..=40 {
            assert_eq!(next(&mut stream).await.cursor(), Some(cursor));
        }
        assert!(quiet(&mut stream).await);
    }
    // What a subscription does not ask for is missed all the same: the
    // count is of the node's notifications, not of the topic's.
    let mut other = within("subscribe", served.client().await.subscribe(&[T3], Some(0)))
        .await
        .expect("subscribed");
    assert_eq!(next(&mut other).await, StreamEvent::Lagged { missed: 24 });
    assert!(quiet(&mut other).await);
}

#[tokio::test(start_paused = true)]
async fn a_subscriber_that_reads_slowly_holds_nothing_back_and_is_told_what_it_missed() {
    let (node, _) = idle_node().await;
    let hub = Arc::new(NotificationHub::new(16));
    let served = serve(&node, &hub).await;
    let mut stream = within("subscribe", served.client().await.subscribe(&[], None))
        .await
        .expect("subscribed");

    // Two hundred messages of 60,000 bytes, told while nobody reads: far
    // more than the socket holds, and than the ring keeps.
    let payload = vec![0x5a; 60_000];
    let told: u64 = 200;
    for sequence in 0..told {
        hub.notify(delivery(
            (T1, K2),
            sequence,
            None,
            0,
            &payload,
            H9,
            Origin::Local,
            (DeliverySource::Publish, false, None, 0),
        ));
        // The server's task runs, and writes while the socket takes it.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // The node's side did not wait for the reader.
    assert_eq!(hub.latest_cursor(), told);

    let mut read = 0u64;
    let mut missed = 0u64;
    let mut lags = 0u32;
    let mut read_before_the_first_lag = 0u64;
    let mut expected = 1u64;
    while stream.cursor() < told {
        match next(&mut stream).await {
            StreamEvent::Lagged { missed: count } => {
                assert!(count > 0);
                if lags == 0 {
                    read_before_the_first_lag = read;
                }
                lags += 1;
                missed += count;
                // Exactly as many cursors are passed over.
                expected += count;
            }
            StreamEvent::Message(message) => {
                assert_eq!(message.cursor, expected, "in order, none twice, none lost");
                assert_eq!(message.sequence + 1, message.cursor);
                assert_eq!(message.payload_hex.0.len(), payload.len());
                expected += 1;
                read += 1;
            }
            other => panic!("a message or a count: {other:?}"),
        }
    }
    assert_eq!(read + missed, told);
    assert!(lags >= 1, "a ring of 16 kept 200 notifications");
    assert!(
        read_before_the_first_lag >= 1,
        "the stream was being read when it fell behind"
    );
    assert!(quiet(&mut stream).await);
}

#[tokio::test(start_paused = true)]
async fn a_line_that_is_no_object_is_refused_and_the_connection_closed() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    for line in ["[]", "hello", "", "{\"cmd\":\"hello\"", "7"] {
        let mut raw = served.raw().await;
        raw.send(format!("{line}\n{{\"cmd\":\"hello\"}}\n").as_bytes())
            .await;
        assert_eq!(
            raw.line().await.as_deref(),
            Some(r#"{"ok":false,"code":"bad_request","message":"the line is not a JSON object"}"#),
            "{line}"
        );
        assert_eq!(raw.line().await, None, "{line}: the connection was kept");
    }
    // An object that is no request is refused and the connection kept.
    let mut raw = served.raw().await;
    raw.send(b"{\"cmd\":\"fly\",\"id\":\"a\"}\n{\"cmd\":\"hello\",\"id\":\"b\"}\n")
        .await;
    assert_eq!(
        raw.line().await.as_deref(),
        Some(
            r#"{"ok":false,"id":"a","code":"unknown_command","message":"the interface has no such command"}"#
        )
    );
    let answer = raw.line().await.expect("served");
    assert!(
        answer.starts_with(r#"{"ok":true,"id":"b","protocol":1,"#),
        "{answer}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_line_longer_than_a_request_may_be_is_refused_and_the_connection_closed() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    let padded = |len: usize| {
        let request = r#"{"cmd":"hello"}"#;
        format!("{request}{}\n", " ".repeat(len - request.len()))
    };
    // The longest line is a request.
    let mut raw = served.raw().await;
    raw.send(padded(MAX_REQUEST_LINE).as_bytes()).await;
    assert!(raw
        .line()
        .await
        .expect("served")
        .starts_with(r#"{"ok":true,"#));
    // One byte more is none, whatever it holds.
    raw.send(padded(MAX_REQUEST_LINE + 1).as_bytes()).await;
    assert_eq!(
        raw.line().await.as_deref(),
        Some(
            r#"{"ok":false,"code":"bad_request","message":"the line is longer than a request may be, 160000 bytes"}"#
        )
    );
    assert_eq!(raw.line().await, None);

    // A line that never ends is refused once it is too long; the rest of
    // it is not waited for.
    let mut raw = served.raw().await;
    raw.send(&vec![b'x'; MAX_REQUEST_LINE + 1]).await;
    assert_eq!(raw.refusal().await.code, code::BAD_REQUEST);
    assert_eq!(raw.line().await, None);
}

#[tokio::test(start_paused = true)]
async fn the_65th_connection_is_told_busy_and_closed() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut client = served.client().await;
        within("hello", client.hello()).await.expect("served");
        held.push(client);
    }

    let mut one_more = served.raw().await;
    let refusal = one_more.refusal().await;
    assert_eq!(refusal.code, code::BUSY);
    assert_eq!(
        refusal.message,
        "the interface serves 64 connections at once; try again"
    );
    assert_eq!(one_more.line().await, None);
    // A client is told the same by its first request.
    let mut client = served.client().await;
    let answer = within("hello", client.hello()).await;
    assert_eq!(answer.expect_err("refused").code(), Some(code::BUSY));
    // The connections that are served are served as before.
    for client in &mut held {
        within("hello", client.hello()).await.expect("served");
    }

    // A connection that ends gives its place to the next.
    held.pop();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut client = served.client().await;
    within("hello", client.hello()).await.expect("served");
    let mut another = served.raw().await;
    assert_eq!(another.refusal().await.code, code::BUSY);
}

// A stream that the application closes gives its place back when it is
// closed, not when the node next has something to write on it.
#[tokio::test(start_paused = true)]
async fn a_stream_that_is_closed_gives_its_place_back_though_nothing_is_told() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    let mut subscribers = Vec::new();
    let mut watchers = Vec::new();
    for _ in 0..MAX_CONNECTIONS / 2 {
        let stream = within("subscribe", served.client().await.subscribe(&[], None))
            .await
            .expect("subscribed");
        subscribers.push(stream);
        let mut stream = within("watch_status", served.client().await.watch_status())
            .await
            .expect("watching");
        within("a status", stream.next())
            .await
            .expect("read")
            .expect("the stream goes on");
        watchers.push(stream);
    }
    let cursor = hub.latest_cursor();
    for _ in 0..2 {
        let mut one_more = served.raw().await;
        assert_eq!(one_more.refusal().await.code, code::BUSY);

        // A subscriber leaves, and nothing is told meanwhile.
        subscribers.pop();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut client = served.client().await;
        within("hello", client.hello()).await.expect("served");
        let mut one_more = served.raw().await;
        assert_eq!(one_more.refusal().await.code, code::BUSY);

        // A watcher leaves, and the status stays as it is.
        watchers.pop();
        tokio::time::sleep(Duration::from_secs(1)).await;
        subscribers.push(
            within("subscribe", served.client().await.subscribe(&[], None))
                .await
                .expect("subscribed"),
        );
        // The connection that said hello ends, and a watcher has its
        // place.
        drop(client);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut stream = within("watch_status", served.client().await.watch_status())
            .await
            .expect("watching");
        within("a status", stream.next())
            .await
            .expect("read")
            .expect("the stream goes on");
        watchers.push(stream);
    }
    assert_eq!(hub.latest_cursor(), cursor, "a notification was told");
}

#[tokio::test(start_paused = true)]
async fn the_socket_is_the_owners_alone_and_is_removed_when_the_server_stops() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    let found = std::fs::symlink_metadata(&served.socket).expect("the socket file");
    assert!(found.file_type().is_socket());
    assert_eq!(found.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        served.server.local_addr(),
        &ControlAddr::Unix(served.socket.clone())
    );

    // A second server does not take the place of the first.
    let error = ControlServer::bind(&unix(&served.socket), parts(&node, &hub, &shell()))
        .await
        .expect_err("the path is taken");
    assert!(matches!(&error, ControlError::SocketExists), "{error:?}");
    within("hello", served.client().await.hello())
        .await
        .expect("the first server serves");

    let Served {
        server: first,
        socket,
        _dir: dir,
        ..
    } = served;
    let mut open = ControlClient::connect(first.local_addr(), None)
        .await
        .expect("connected");
    within("stop", first.stop()).await;
    assert!(!socket.exists(), "the socket file was left");
    // The connections were closed with it.
    assert!(matches!(
        within("hello", open.hello()).await,
        Err(ClientError::Closed | ClientError::Io(_))
    ));

    // What is at the path and is not this server's is left as it is: a
    // file that was there before, and one put there since.
    std::fs::write(&socket, b"not a socket").expect("a file");
    let error = ControlServer::bind(&unix(&socket), parts(&node, &hub, &shell()))
        .await
        .expect_err("the path is taken");
    assert!(matches!(error, ControlError::SocketExists));
    assert_eq!(std::fs::read(&socket).expect("the file"), b"not a socket");
    std::fs::remove_file(&socket).expect("removed");

    let second = ControlServer::bind(&unix(&socket), parts(&node, &hub, &shell()))
        .await
        .expect("bound again");
    std::fs::remove_file(&socket).expect("removed");
    std::fs::write(&socket, b"another's").expect("a file");
    within("stop", second.stop()).await;
    assert_eq!(std::fs::read(&socket).expect("the file"), b"another's");
    std::fs::remove_file(&socket).expect("removed");

    // A server that is dropped leaves no socket either.
    let third = ControlServer::bind(&unix(&socket), parts(&node, &hub, &shell()))
        .await
        .expect("bound again");
    assert!(socket.exists());
    drop(third);
    assert!(!socket.exists());

    // A directory that is not there is an error, and makes nothing.
    let nowhere = dir.path().join("absent").join("control.sock");
    let error = ControlServer::bind(&unix(&nowhere), parts(&node, &hub, &shell()))
        .await
        .expect_err("no such directory");
    assert!(matches!(error, ControlError::Bind { .. }), "{error:?}");
}

#[tokio::test(start_paused = true)]
async fn the_status_is_what_the_node_and_its_process_report() {
    let world = ready().await;
    let member = world.member(0);
    let topic = world.topic();
    let served = serve_member(member).await;
    let mut client = served.client().await;

    let status = within("status", client.status()).await.expect("answered");
    let shell = served.shell.lock().expect("not poisoned").clone();
    assert_eq!(
        status,
        status_view(
            &member.node.status(),
            &shell,
            &member.hub.caught_up(),
            DIGEST
        )
    );
    assert_eq!(status.node_id, Hex32(key_bytes(0)));
    assert_eq!(status.phase, PhaseView::Running);
    let epoch = status.epoch.as_ref().expect("in an epoch");
    assert_eq!((epoch.index, epoch.start_slot), (0, start_of(0)));
    assert_eq!(epoch.eta.0, common::cip::eta_of(0).as_bytes());
    assert_eq!(status.chain, Some(ChainView::Healthy));
    assert!(status.horizon_height.is_some());
    assert!(status.registered);
    assert_eq!(status.overrun_slots, None);
    let [on_topic] = status.topics.as_slice() else {
        panic!("one topic: {:?}", status.topics);
    };
    assert_eq!(on_topic.topic, Hex32(topic_bytes(&world)));
    assert_eq!(on_topic.members, 3);
    assert_eq!(
        on_topic
            .links
            .iter()
            .map(|link| (link.peer, link.state))
            .collect::<Vec<_>>(),
        {
            let mut peers = vec![
                (Hex32(key_bytes(1)), LinkStateView::Active),
                (Hex32(key_bytes(2)), LinkStateView::Active),
            ];
            peers.sort_by_key(|(peer, _)| *peer);
            peers
        }
    );
    assert_eq!(status.caught_up, vec![Hex32(*topic.id().expect("an id"))]);
    assert_eq!(status.listen.as_deref(), Some("127.0.0.1:4100"));
    assert_eq!(status.profile_digest, Hex32(DIGEST));
    assert!(!status.persistence_degraded);

    // What the process says is read when the status is asked for.
    {
        let mut shell = served.shell.lock().expect("not poisoned");
        shell.starting = true;
        shell.connected_peers = BTreeSet::from([identity(2), identity(1)]);
        shell.persistence_degraded = true;
    }
    let status = within("status", client.status()).await.expect("answered");
    // Starting is over once the node is in an epoch, whatever is said.
    assert_eq!(status.phase, PhaseView::Running);
    assert!(status.persistence_degraded);
    let mut peers = vec![Hex32(key_bytes(1)), Hex32(key_bytes(2))];
    peers.sort();
    assert_eq!(status.connected_peers, peers);

    // An idle node whose process is starting.
    let (idle, hub) = idle_node().await;
    let served = serve(&idle, &hub).await;
    assert_eq!(
        within("status", served.client().await.status())
            .await
            .expect("answered")
            .phase,
        PhaseView::Idle
    );
    served.shell.lock().expect("not poisoned").starting = true;
    assert_eq!(
        within("status", served.client().await.status())
            .await
            .expect("answered")
            .phase,
        PhaseView::Starting
    );
}

#[tokio::test(start_paused = true)]
async fn a_watched_status_is_shown_now_and_whenever_it_changes() {
    let world = ready().await;
    let topic = topic_bytes(&world);
    let served = serve_member(world.member(0)).await;
    let mut client = served.client().await;
    let mut watched = within("watch_status", served.client().await.watch_status())
        .await
        .expect("watching");

    let first = within("a status", watched.next())
        .await
        .expect("read")
        .expect("the stream goes on");
    assert_eq!(
        first,
        within("status", client.status()).await.expect("answered")
    );
    let held = first.recovery.as_ref().expect("counters").cached_messages;

    // Nothing changes: nothing is shown.
    assert!(tokio::time::timeout(LONG, watched.next()).await.is_err());

    // What the node's state reports changes.
    within("publish", client.publish(topic, b"one more", None))
        .await
        .expect("published");
    let second = within("a status", watched.next())
        .await
        .expect("read")
        .expect("the stream goes on");
    assert_eq!(
        second.recovery.as_ref().expect("counters").cached_messages,
        held + 1
    );
    assert_eq!(
        second,
        within("status", client.status()).await.expect("answered")
    );

    // What only the process knows changes.
    served
        .shell
        .lock()
        .expect("not poisoned")
        .persistence_degraded = true;
    let third = within("a status", watched.next())
        .await
        .expect("read")
        .expect("the stream goes on");
    assert!(third.persistence_degraded);
    assert_eq!(
        StatusView {
            persistence_degraded: false,
            ..third
        },
        second
    );
    assert!(tokio::time::timeout(LONG, watched.next()).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_request_to_shut_down_is_told_to_whoever_runs_the_node() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    let mut client = served.client().await;
    within("hello", client.hello()).await.expect("answered");
    assert!(
        tokio::time::timeout(LONG, served.server.shutdown_requested())
            .await
            .is_err(),
        "nobody asked"
    );
    within("shutdown", client.shutdown())
        .await
        .expect("answered");
    within("the request is told", served.server.shutdown_requested()).await;
    // Stopping is not the interface's: it serves as before.
    within("hello", client.hello()).await.expect("answered");
    assert!(node.epoch_context().is_none());
}

// Whoever writes the request and closes without reading the answer has
// asked all the same.
#[tokio::test(start_paused = true)]
async fn a_request_to_shut_down_is_told_though_nobody_reads_its_answer() {
    let (node, hub) = idle_node().await;
    let served = serve(&node, &hub).await;
    let mut raw = served.raw().await;
    raw.send(b"{\"cmd\":\"shutdown\"}\n").await;
    drop(raw);
    within("the request is told", served.server.shutdown_requested()).await;
}

// ---- the TCP socket ---------------------------------------------------------------------

/// A wait in real time: the tests of the TCP socket run on the system's
/// clock, since what the loopback interface delivers and when is the
/// system's.
const REAL: Duration = Duration::from_secs(30);

async fn soon<T>(what: &str, wait: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(REAL, wait)
        .await
        .unwrap_or_else(|_| panic!("{what}: nothing came in {REAL:?}"))
}

fn tcp(token_file: &Path) -> ControlSection {
    ControlSection {
        listen: "tcp:127.0.0.1:0".parse().expect("an address"),
        token_file: Some(token_file.to_path_buf()),
        notification_buffer: 4096,
    }
}

/// The challenge a node begins a TCP connection with.
async fn challenge_of(raw: &mut Raw<TcpStream>) -> Challenge {
    let line = soon("a challenge", raw.lines.next(MAX_RESPONSE_LINE))
        .await
        .expect("read");
    let Line::Complete(line) = line else {
        panic!("a challenge: {line:?}");
    };
    let line = String::from_utf8(line).expect("text");
    let digits = line
        .strip_prefix(r#"{"challenge":""#)
        .and_then(|rest| rest.strip_suffix(r#""}"#))
        .unwrap_or_else(|| panic!("a challenge: {line}"));
    Challenge::parse(digits).expect("64 digits")
}

/// The refusal a connection is told and closed after.
async fn refused_and_closed(raw: &mut Raw<TcpStream>) -> Refusal {
    let line = soon("an answer", raw.lines.next(MAX_RESPONSE_LINE))
        .await
        .expect("read");
    let Line::Complete(line) = line else {
        panic!("a refusal: {line:?}");
    };
    let refusal = decode_reply::<Hello>(std::str::from_utf8(&line).expect("text"))
        .expect("an answer")
        .result
        .expect_err("not let in");
    let end = soon("the end", raw.lines.next(MAX_RESPONSE_LINE)).await;
    assert!(matches!(end, Ok(Line::End) | Err(_)), "{end:?}");
    refusal
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("the file")
        .permissions()
        .mode()
        & 0o7777
}

fn private_file(path: &Path, content: &str) {
    std::fs::write(path, content).expect("written");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("mode");
}

#[tokio::test]
async fn a_tcp_connection_is_let_in_by_the_token_of_the_token_file() {
    let (node, hub) = idle_node().await;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token_file = dir.path().join("control.token");
    assert!(!token_file.exists());
    let server = ControlServer::bind(&tcp(&token_file), parts(&node, &hub, &shell()))
        .await
        .expect("bound");

    // The node made the file, for its owner alone: 64 digits and a line
    // feed.
    assert_eq!(mode_of(&token_file), 0o600);
    let content = std::fs::read_to_string(&token_file).expect("the token file");
    let token = content.strip_suffix('\n').expect("a line");
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));

    // The address is the one the system gave.
    let ControlAddr::Tcp(addr) = server.local_addr().clone() else {
        panic!("a TCP address");
    };
    assert!(addr.get().ip().is_loopback());
    assert_ne!(addr.get().port(), 0);

    // With the token.
    let mut client = soon(
        "connect",
        ControlClient::connect(server.local_addr(), Some(&token_file)),
    )
    .await
    .expect("connected");
    let hello = soon("hello", client.hello()).await.expect("let in");
    assert_eq!(hello.node_id, Hex32(key_bytes(0)));
    assert_eq!(hello.protocol, 1);

    // Without a proof: the first line is a request.
    let raw_connection = || async {
        Raw::over(
            soon("connect", TcpStream::connect(addr.get()))
                .await
                .expect("connected"),
        )
    };
    let mut raw = raw_connection().await;
    let asked = challenge_of(&mut raw).await;
    raw.send(b"{\"cmd\":\"hello\"}\n").await;
    let refusal = refused_and_closed(&mut raw).await;
    assert_eq!(refusal.code, code::UNAUTHORIZED);
    assert!(!refusal.message.contains(token));

    // The token itself is no proof, stated as it is or as one.
    for stated in ["token", "proof"] {
        let mut raw = raw_connection().await;
        assert_ne!(challenge_of(&mut raw).await, asked, "a challenge twice");
        raw.send(format!("{{\"{stated}\":\"{token}\"}}\n{{\"cmd\":\"hello\"}}\n").as_bytes())
            .await;
        assert_eq!(refused_and_closed(&mut raw).await.code, code::UNAUTHORIZED);
    }

    // With a wrong one.
    let other_file = dir.path().join("other.token");
    private_file(&other_file, &format!("{}\n", "f".repeat(64)));
    let mut wrong = soon(
        "connect",
        ControlClient::connect(server.local_addr(), Some(&other_file)),
    )
    .await
    .expect("connected");
    let answer = soon("hello", wrong.hello()).await;
    assert_eq!(
        answer.expect_err("not let in").code(),
        Some(code::UNAUTHORIZED)
    );

    // A client that is given no token file does not connect at all.
    let answer = ControlClient::connect(server.local_addr(), None).await;
    assert!(matches!(answer, Err(ClientError::NoTokenFile)));

    // The connection that was let in is served as before.
    soon("hello", client.hello()).await.expect("served");

    // A node started again reads the file and leaves it as it is.
    soon("stop", server.stop()).await;
    let server = ControlServer::bind(&tcp(&token_file), parts(&node, &hub, &shell()))
        .await
        .expect("bound again");
    assert_eq!(
        std::fs::read_to_string(&token_file).expect("the file"),
        content
    );
    let mut client = soon(
        "connect",
        ControlClient::connect(server.local_addr(), Some(&token_file)),
    )
    .await
    .expect("connected");
    soon("hello", client.hello()).await.expect("let in");
}

// A client in another language writes the proof itself: the keyed hash,
// under the token, of the challenge and of the two ends of the
// connection as the socket that connected has them. It is taken on that
// connection, and the proof of any other is not.
#[tokio::test]
async fn a_proof_written_by_hand_is_taken_on_the_connection_it_is_of_and_on_no_other() {
    let (node, hub) = idle_node().await;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token_file = dir.path().join("control.token");
    let server = ControlServer::bind(&tcp(&token_file), parts(&node, &hub, &shell()))
        .await
        .expect("bound");
    let ControlAddr::Tcp(addr) = server.local_addr().clone() else {
        panic!("a TCP address");
    };
    let content = std::fs::read_to_string(&token_file).expect("the token file");
    let token = Token::parse(content.trim_end()).expect("a token");
    let connection_and_ends = || async {
        let stream = soon("connect", TcpStream::connect(addr.get()))
            .await
            .expect("connected");
        let own = stream.local_addr().expect("the socket's own end");
        let nodes = stream.peer_addr().expect("the socket's other end");
        (Raw::over(stream), own, nodes)
    };

    // With the two ends the other way round, or one of them at another
    // port, it is the proof of another connection.
    for which in 0..3 {
        let (mut raw, own, nodes) = connection_and_ends().await;
        let mut elsewhere = own;
        elsewhere.set_port(own.port() ^ 1);
        let not_these = [
            Ends::new(nodes, own),
            Ends::new(elsewhere, nodes),
            Ends::new(own, elsewhere),
        ][which];
        let asked = challenge_of(&mut raw).await;
        let proof = token.proof(&asked, &not_these);
        raw.send(format!("{{\"proof\":\"{proof}\"}}\n{{\"cmd\":\"hello\"}}\n").as_bytes())
            .await;
        assert_eq!(
            refused_and_closed(&mut raw).await.code,
            code::UNAUTHORIZED,
            "ends {which}"
        );
    }

    let (mut raw, own, nodes) = connection_and_ends().await;
    assert_eq!(nodes, addr.get());
    let asked = challenge_of(&mut raw).await;
    let proof = token.proof(&asked, &Ends::new(own, nodes));
    raw.send(format!("{{\"proof\":\"{proof}\"}}\n{{\"cmd\":\"hello\"}}\n").as_bytes())
        .await;
    let line = line_of(&mut raw, "an answer").await;
    assert!(line.starts_with(r#"{"ok":true,"protocol":1,"#), "{line}");
}

#[tokio::test]
async fn a_token_file_that_is_not_the_owners_alone_or_holds_a_key_opens_nothing() {
    let (node, hub) = idle_node().await;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token = "0123456789abcdef".repeat(4);

    let open = dir.path().join("open.token");
    std::fs::write(&open, &token).expect("written");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).expect("mode");
    let error = ControlServer::bind(&tcp(&open), parts(&node, &hub, &shell()))
        .await
        .expect_err("open to others");
    assert!(
        matches!(
            &error,
            ControlError::Token(TokenFileError::Permissions { mode: 0o644, .. })
        ),
        "{error:?}"
    );
    assert!(!error.to_string().contains(&token));

    let key_file = dir.path().join("node.sk");
    let secret = "pubsub_sk1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sm6xqj5";
    private_file(&key_file, &format!("{secret}\n"));
    let error = ControlServer::bind(&tcp(&key_file), parts(&node, &hub, &shell()))
        .await
        .expect_err("a secret key");
    assert!(
        matches!(&error, ControlError::Token(TokenFileError::SecretKey)),
        "{error:?}"
    );
    assert!(!error.to_string().contains("qqqsyqcyq5"));
    // A client does not send one either.
    let server = ControlServer::bind(
        &tcp(&dir.path().join("control.token")),
        parts(&node, &hub, &shell()),
    )
    .await
    .expect("bound");
    let answer = ControlClient::connect(server.local_addr(), Some(&key_file)).await;
    assert!(matches!(
        answer,
        Err(ClientError::Token(TokenFileError::SecretKey))
    ));

    // A TCP address without a token file is no interface.
    let section = ControlSection {
        listen: ControlAddr::Tcp(
            LoopbackAddr::new("127.0.0.1:0".parse().expect("an address")).expect("loopback"),
        ),
        token_file: None,
        notification_buffer: 4096,
    };
    let error = ControlServer::bind(&section, parts(&node, &hub, &shell()))
        .await
        .expect_err("no token file");
    assert!(matches!(error, ControlError::NoTokenFile), "{error:?}");
}

// Any user of the machine can open connections to the port. Those that
// prove nothing take no place of the connections served, so they keep
// nobody out who knows the token, however many they are and however
// often they come again.
#[tokio::test]
async fn tcp_connections_that_prove_nothing_keep_no_client_with_the_token_out() {
    let (node, hub) = idle_node().await;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token_file = dir.path().join("control.token");
    let server = ControlServer::bind(&tcp(&token_file), parts(&node, &hub, &shell()))
        .await
        .expect("bound");
    let ControlAddr::Tcp(addr) = server.local_addr().clone() else {
        panic!("a TCP address");
    };

    let mut silent = Vec::new();
    for round in 0..3 {
        // More than the interface serves at once, each accepted and
        // asked, none answering.
        for _ in 0..MAX_CONNECTIONS + 8 {
            let mut raw = Raw::over(
                soon("connect", TcpStream::connect(addr.get()))
                    .await
                    .expect("connected"),
            );
            challenge_of(&mut raw).await;
            silent.push(raw);
        }
        let mut client = soon(
            "connect",
            ControlClient::connect(server.local_addr(), Some(&token_file)),
        )
        .await
        .expect("connected");
        soon("hello", client.hello())
            .await
            .unwrap_or_else(|error| panic!("round {round}: kept out: {error}"));
    }
}

// Whoever listens on the node's port while the node does not run is
// connected to by the node's clients. What it is told there lets it in
// nowhere: the token does not cross the connection, and the proof it is
// given is of its own challenge and of the connection the client holds
// to it.
#[tokio::test]
async fn what_another_listener_is_told_by_a_client_lets_nobody_in() {
    let (node, hub) = idle_node().await;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token_file = dir.path().join("control.token");
    let token = "0123456789abcdef".repeat(4);
    private_file(&token_file, &format!("{token}\n"));

    // Another listener where the node's client looks for the node.
    let other = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let port = other.local_addr().expect("an address").port();
    let there: ControlAddr = format!("tcp:127.0.0.1:{port}").parse().expect("an address");
    let its_challenge = "5a".repeat(32);
    let listening = {
        let line = format!("{{\"challenge\":\"{its_challenge}\"}}\n");
        tokio::spawn(async move {
            let (stream, _) = other.accept().await.expect("a connection");
            // The two ends of the client's connection, which this side
            // accepted.
            let ends = Ends::new(
                stream.peer_addr().expect("the client's end"),
                stream.local_addr().expect("the listener's end"),
            );
            let mut raw = Raw::over(stream);
            raw.send(line.as_bytes()).await;
            let told = raw.lines.next(MAX_RESPONSE_LINE).await.expect("read");
            let Line::Complete(told) = told else {
                panic!("a line: {told:?}");
            };
            (String::from_utf8(told).expect("text"), ends)
        })
    };
    let client = soon("connect", ControlClient::connect(&there, Some(&token_file)))
        .await
        .expect("connected");
    let (told, ends) = soon("the listener", listening).await.expect("it ran");
    drop(client);
    assert!(!told.contains(&token), "the token was told: {told}");
    // It was told the proof of its own challenge on the connection the
    // client held to it, and nothing else.
    let proof = Token::parse(&token)
        .expect("a token")
        .proof(&Challenge::parse(&its_challenge).expect("64 digits"), &ends);
    assert_eq!(told, format!("{{\"proof\":\"{proof}\"}}"));

    // The node starts, with the token it had.
    let server = ControlServer::bind(&tcp(&token_file), parts(&node, &hub, &shell()))
        .await
        .expect("bound");
    let ControlAddr::Tcp(addr) = server.local_addr().clone() else {
        panic!("a TCP address");
    };
    // What the listener was told, said to the node as it was told and
    // as if it were the token.
    for first in [told.clone(), format!("{{\"token\":\"{proof}\"}}")] {
        let mut raw = Raw::over(
            soon("connect", TcpStream::connect(addr.get()))
                .await
                .expect("connected"),
        );
        assert_ne!(challenge_of(&mut raw).await.as_str(), its_challenge);
        raw.send(format!("{first}\n{{\"cmd\":\"hello\"}}\n").as_bytes())
            .await;
        assert_eq!(refused_and_closed(&mut raw).await.code, code::UNAUTHORIZED);
    }
    // The client that holds the token file is let in as ever.
    let mut client = soon(
        "connect",
        ControlClient::connect(server.local_addr(), Some(&token_file)),
    )
    .await
    .expect("connected");
    soon("hello", client.hello()).await.expect("let in");

    // A listener that asks for something else is told nothing at all.
    let other = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let port = other.local_addr().expect("an address").port();
    let there: ControlAddr = format!("tcp:127.0.0.1:{port}").parse().expect("an address");
    let listening = tokio::spawn(async move {
        let (stream, _) = other.accept().await.expect("a connection");
        let mut raw = Raw::over(stream);
        raw.send(b"{\"token\":\"?\"}\n").await;
        raw.lines.next(MAX_RESPONSE_LINE).await.expect("read")
    });
    let answer = soon("connect", ControlClient::connect(&there, Some(&token_file))).await;
    assert!(
        matches!(answer, Err(ClientError::NoChallenge)),
        "{answer:?}"
    );
    assert_eq!(
        soon("the listener", listening).await.expect("it ran"),
        Line::End
    );
}

/// The next line of a TCP connection, in real time.
async fn line_of(raw: &mut Raw<TcpStream>, what: &str) -> String {
    let line = soon(what, raw.lines.next(MAX_RESPONSE_LINE))
        .await
        .expect("read");
    let Line::Complete(line) = line else {
        panic!("{what}: {line:?}");
    };
    String::from_utf8(line).expect("text")
}

// A listener that took the node's port while the node did not run need
// not let go of a client that came to it. It gives the port up, the node
// starts there, and the listener stands between the two: it hands the
// node's challenge to the client that still waits for one, and the
// client's answer to the node. The answer is of the client's connection
// and none on the listener's, so the listener is not let in.
#[tokio::test]
async fn a_listener_that_passes_the_challenge_on_to_a_waiting_client_is_not_let_in() {
    let (node, hub) = idle_node().await;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let token_file = dir.path().join("control.token");
    private_file(&token_file, &format!("{}\n", "0123456789abcdef".repeat(4)));

    // The port is the listener's until it closes its socket, and anyone's
    // from then until the node has it: taken again if another had it
    // first.
    let mut attempts = 0;
    let (kept, connecting, server) = loop {
        attempts += 1;
        let other = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let port = other.local_addr().expect("an address").port();
        let there: ControlAddr = format!("tcp:127.0.0.1:{port}").parse().expect("an address");
        // The owner's client comes while the node is down, and waits for
        // a challenge.
        let connecting = tokio::spawn({
            let (there, token_file) = (there.clone(), token_file.clone());
            async move { ControlClient::connect(&there, Some(&token_file)).await }
        });
        let (kept, _) = soon("the client", other.accept())
            .await
            .expect("a connection");
        // The listener keeps that connection and gives the port up; the
        // node starts on it, with the token it had.
        drop(other);
        let section = ControlSection {
            listen: there,
            token_file: Some(token_file.clone()),
            notification_buffer: 4096,
        };
        match ControlServer::bind(&section, parts(&node, &hub, &shell())).await {
            Ok(server) => break (kept, connecting, server),
            Err(ControlError::Bind { .. }) if attempts < 8 => connecting.abort(),
            Err(error) => panic!("the node did not start on the port: {error:?}"),
        }
    };
    let ControlAddr::Tcp(addr) = server.local_addr().clone() else {
        panic!("a TCP address");
    };

    // The listener cannot come to the node from the client's end: that
    // port is the client's, and the system has no second connection with
    // the two ends of one that is there. The proof rests on this.
    let clients_end = kept.peer_addr().expect("the client's end");
    let from_the_clients_end = async {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.set_reuseaddr(true)?;
        socket.set_reuseport(true)?;
        socket.bind(clients_end)?;
        socket.connect(addr.get()).await
    };
    let came = soon("the client's port", from_the_clients_end).await;
    assert!(came.is_err(), "a second connection from the client's end");

    // The listener connects to the node and is asked. It asks the client
    // the same, and says to the node what the client answered, with
    // requests of its own after it.
    let mut kept = Raw::over(kept);
    let mut between = Raw::over(
        soon("connect", TcpStream::connect(addr.get()))
            .await
            .expect("connected"),
    );
    let asked = line_of(&mut between, "the node's challenge").await;
    kept.send(format!("{asked}\n").as_bytes()).await;
    let answered = line_of(&mut kept, "the client's answer").await;
    assert!(answered.starts_with(r#"{"proof":""#), "{answered}");
    between
        .send(format!("{answered}\n{{\"cmd\":\"hello\"}}\n{{\"cmd\":\"shutdown\"}}\n").as_bytes())
        .await;
    assert_eq!(
        refused_and_closed(&mut between).await.code,
        code::UNAUTHORIZED
    );
    // Nothing it asked for was done.
    let asked_to_stop =
        tokio::time::timeout(Duration::from_millis(100), server.shutdown_requested()).await;
    assert!(asked_to_stop.is_err(), "the listener stopped the node");

    // The client answered what it took for a node; it cannot tell.
    soon("the client", connecting)
        .await
        .expect("it ran")
        .expect("connected, as far as it can tell");
    // A client that comes to the node itself is let in as ever.
    let mut client = soon(
        "connect",
        ControlClient::connect(server.local_addr(), Some(&token_file)),
    )
    .await
    .expect("connected");
    soon("hello", client.hello()).await.expect("let in");
}

/// What an error says and holds, with what it was made from.
fn all_of(error: &(dyn std::error::Error + 'static)) -> String {
    let mut said = vec![format!("{error} / {error:?}")];
    let mut source = error.source();
    while let Some(inner) = source {
        said.push(format!("{inner} / {inner:?}"));
        source = inner.source();
    }
    said.join(" / ")
}

// The socket's path, the TCP address and the token file's path are values
// of the configuration, and a secret may have been written where a name
// belongs. No refusal repeats one, and the server does not show where it
// listens when it is printed.
#[tokio::test]
async fn no_refusal_to_listen_or_to_connect_repeats_a_path_or_an_address() {
    const MARK: &str = "M4RK-0f-a-path";
    let (node, hub) = idle_node().await;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let marked = dir.path().join(MARK);
    std::fs::create_dir(&marked).expect("a directory");

    let taken = marked.join("taken.sock");
    private_file(&taken, "not a socket");
    let open = marked.join("open.token");
    std::fs::write(&open, "0123456789abcdef".repeat(4)).expect("written");
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).expect("mode");
    let key = marked.join("node.sk");
    private_file(
        &key,
        "pubsub_sk1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sm6xqj5\n",
    );
    let short = marked.join("short.token");
    private_file(&short, "short\n");

    let sections = [
        unix(&taken),
        unix(&marked.join("absent").join("control.sock")),
        tcp(&marked.join("absent").join("control.token")),
        tcp(&open),
        tcp(&key),
        tcp(&short),
    ];
    let mut refusals = Vec::new();
    for section in &sections {
        refusals.push(
            ControlServer::bind(section, parts(&node, &hub, &shell()))
                .await
                .expect_err("nothing to listen on"),
        );
    }
    assert!(
        matches!(refusals.first(), Some(ControlError::SocketExists)),
        "{refusals:?}"
    );
    assert!(
        matches!(refusals.get(1), Some(ControlError::Bind { .. })),
        "{refusals:?}"
    );
    for refusal in &refusals {
        let said = all_of(refusal);
        assert!(!said.contains(MARK), "{said}");
    }

    // A port that is taken.
    let holder = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = holder.local_addr().expect("an address").port();
    let section = ControlSection {
        listen: format!("tcp:127.0.0.1:{port}").parse().expect("an address"),
        token_file: Some(dir.path().join("control.token")),
        notification_buffer: 4096,
    };
    let refusal = ControlServer::bind(&section, parts(&node, &hub, &shell()))
        .await
        .expect_err("the port is taken");
    assert!(matches!(refusal, ControlError::Bind { .. }), "{refusal:?}");
    let said = all_of(&refusal);
    assert!(
        !said.contains(&port.to_string()) && !said.contains("127.0.0.1"),
        "{said}"
    );

    // A server that listens.
    let server = ControlServer::bind(
        &unix(&marked.join("control.sock")),
        parts(&node, &hub, &shell()),
    )
    .await
    .expect("bound");
    let shown = format!("{server:?}");
    assert!(!shown.contains(MARK), "{shown}");

    // A client that cannot connect, or cannot read its token file.
    let nowhere = ControlAddr::Unix(marked.join("nobody.sock"));
    let ControlAddr::Tcp(_) = &section.listen else {
        panic!("a TCP address");
    };
    let attempts = [
        ControlClient::connect(&nowhere, None).await,
        ControlClient::connect(&section.listen, Some(&open)).await,
        ControlClient::connect(&section.listen, Some(&key)).await,
        ControlClient::connect(&section.listen, Some(&marked.join("absent.token"))).await,
    ];
    for attempt in attempts {
        let Err(refusal) = attempt else {
            panic!("connected");
        };
        let said = all_of(&refusal);
        assert!(!said.contains(MARK), "{said}");
    }
}

/// The scheme of a message event: a line that names none is of an
/// Ed25519 message, as every line before the scheme was told; a
/// post-quantum one is named as the node names its scheme.
#[test]
fn the_scheme_of_a_message_line_is_read_and_defaults_to_ed25519() {
    let fixture = lines(include_str!("fixtures/control/events.jsonl"));
    let line = fixture
        .iter()
        .find(|line| line.starts_with(r#"{"event":"message""#))
        .expect("a message line");
    let scheme_of = |line: &str| match decode_event(line) {
        Ok(StreamEvent::Message(event)) => event.scheme,
        other => panic!("not a message event: {other:?}"),
    };
    assert_eq!(scheme_of(line), SchemeView::Ed25519);
    let without = line.replace(r#""scheme":"ed25519","#, "");
    assert_ne!(without, *line);
    assert_eq!(scheme_of(&without), SchemeView::Ed25519);
    let post_quantum = line.replace(r#""scheme":"ed25519""#, r#""scheme":"slh-dsa-sha2-128s""#);
    assert_eq!(scheme_of(&post_quantum), SchemeView::SlhDsaSha2_128s);
    let decoded = decode_event(&post_quantum).expect("a message event");
    assert_eq!(encode_event(&decoded), post_quantum);
    assert!(decode_event(&line.replace("ed25519", "rsa")).is_err());
}
