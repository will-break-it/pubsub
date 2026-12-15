//! The application's side of the local interface: a connection to a
//! node, its requests as functions, and its two streams.
//!
//! The `ctl` command and the tests talk to a node through this, and an
//! application written in Rust may. It reads a node's lines as carefully
//! as the node reads an application's: a line is read up to
//! [`MAX_RESPONSE_LINE`] bytes, and one that is not an answer of the
//! protocol is an error, not a panic.

use std::fmt;
use std::io;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::codec::{decode_event, decode_reply, encode_request, DecodeError, Line, LineReader};
use super::token::{self, Challenge, Ends, Token, TokenFileError};
use super::{
    Ack, EquivocationReply, EvidenceView, GapView, GapsReply, Hello, Hex32, HexBytes,
    MessagesReply, Published, Refusal, Request, RequestId, StatusReply, StatusView, StreamEvent,
    Subscribed, TopicList, MAX_RESPONSE_LINE, MAX_SUBSCRIBE_TOPICS,
};
use crate::config::ControlAddr;
use crate::recovery::SeqRange;

/// Why a request to a node did not end with its answer.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The connection failed.
    #[error("the connection to the node failed: {0}")]
    Io(#[from] io::Error),
    /// The token file could not be read.
    #[error(transparent)]
    Token(#[from] TokenFileError),
    /// The node listens on a TCP address and no token file was named.
    #[error("a TCP address needs the node's token file")]
    NoTokenFile,
    /// The node refused the request.
    #[error("the node refused the request: {code}: {message}")]
    Refused {
        /// The refusal's code.
        code: String,
        /// The refusal in a sentence.
        message: String,
    },
    /// The node closed the connection without an answer.
    #[error("the node closed the connection")]
    Closed,
    /// What the node wrote is not a line of the protocol.
    #[error("the node's answer is not of the protocol: {0}")]
    Protocol(#[from] DecodeError),
    /// The node wrote a longer line than the protocol has.
    #[error("the node's answer is longer than the protocol allows")]
    LineTooLong,
    /// What listens at the TCP address did not ask for the proof of the
    /// token as a node does.
    #[error("what listens at the address did not ask for the token's proof as a node does")]
    NoChallenge,
    /// The answer is to another request than the one that was sent.
    #[error("the node answered another request than the one sent")]
    WrongAnswer,
    /// More topics than a `subscribe` may name.
    #[error("a subscription names at most {MAX_SUBSCRIBE_TOPICS} topics")]
    TooManyTopics,
    /// The last sequence number of a range is below its first.
    #[error("the last sequence number of the range is below its first")]
    EmptyRange,
    /// This platform has no Unix sockets.
    #[error("this platform has no Unix sockets")]
    NoUnixSockets,
}

impl ClientError {
    /// The refusal's code, if the node refused the request.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Refused { code, .. } => Some(code),
            _ => None,
        }
    }
}

impl From<Refusal> for ClientError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused {
            code: refusal.code,
            message: refusal.message,
        }
    }
}

/// The longest the line of a node's challenge may be, in bytes.
const MAX_CHALLENGE_LINE: usize = 512;

/// The first line a node writes on a TCP connection.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeLine {
    challenge: String,
}

type Reader = LineReader<Box<dyn AsyncRead + Send + Unpin>>;
type Writer = Box<dyn AsyncWrite + Send + Unpin>;

/// A connection to a node's local interface.
pub struct ControlClient {
    lines: Reader,
    out: Writer,
    next_id: u64,
}

impl fmt::Debug for ControlClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlClient").finish_non_exhaustive()
    }
}

async fn write_line(out: &mut Writer, line: String) -> io::Result<()> {
    let mut bytes = line.into_bytes();
    bytes.push(b'\n');
    out.write_all(&bytes).await?;
    out.flush().await
}

async fn read_line(lines: &mut Reader) -> Result<Option<Vec<u8>>, ClientError> {
    match lines.next(MAX_RESPONSE_LINE).await? {
        Line::Complete(line) => Ok(Some(line)),
        Line::TooLong => Err(ClientError::LineTooLong),
        Line::End => Ok(None),
    }
}

fn text(line: &[u8]) -> Result<&str, ClientError> {
    std::str::from_utf8(line).map_err(|_| ClientError::Protocol(DecodeError::NotAnAnswer))
}

impl ControlClient {
    /// Connects to the interface at `addr`. For a TCP address
    /// `token_file` names the node's token file: the connection waits
    /// for the node's challenge and answers it with the proof that it
    /// knows the token. The token itself is not sent, so that whatever
    /// listens at the address in the node's place does not learn it, and
    /// the proof is of this connection, so that it lets nobody in on
    /// another ([`Ends`]).
    ///
    /// On TCP this waits for as long as what listens writes nothing; set
    /// a deadline around it. Whether the proof was taken is told by the
    /// answer to the first request. It is not taken if the connection
    /// reaches the node through something that forwards it.
    pub async fn connect(
        addr: &ControlAddr,
        token_file: Option<&Path>,
    ) -> Result<Self, ClientError> {
        match addr {
            ControlAddr::Unix(path) => Self::connect_unix(path).await,
            ControlAddr::Tcp(addr) => {
                let token = token::load(token_file.ok_or(ClientError::NoTokenFile)?)?;
                let stream = TcpStream::connect(addr.get()).await?;
                // The two ends as this side's socket has them: this
                // side connected, so its own end is the client's.
                let ends = Ends::new(stream.local_addr()?, stream.peer_addr()?);
                let mut client = Self::over(stream);
                client.prove(&token, &ends).await?;
                Ok(client)
            }
        }
    }

    /// Reads the node's challenge and answers it with the proof under
    /// `token` on the connection with these `ends`.
    async fn prove(&mut self, token: &Token, ends: &Ends) -> Result<(), ClientError> {
        let line = match self.lines.next(MAX_CHALLENGE_LINE).await? {
            Line::Complete(line) => line,
            Line::TooLong => return Err(ClientError::NoChallenge),
            Line::End => return Err(ClientError::Closed),
        };
        let challenge = serde_json::from_slice::<ChallengeLine>(&line)
            .ok()
            .and_then(|asked| Challenge::parse(&asked.challenge));
        let Some(challenge) = challenge else {
            // A node that does not serve the connection says why.
            return Err(match text(&line).map(decode_reply::<Ack>) {
                Ok(Ok(reply)) => match reply.result {
                    Err(refusal) => refusal.into(),
                    Ok(Ack {}) => ClientError::NoChallenge,
                },
                _ => ClientError::NoChallenge,
            });
        };
        let proof = format!("{{\"proof\":\"{}\"}}", token.proof(&challenge, ends));
        write_line(&mut self.out, proof).await?;
        Ok(())
    }

    #[cfg(unix)]
    async fn connect_unix(path: &Path) -> Result<Self, ClientError> {
        Ok(Self::over(tokio::net::UnixStream::connect(path).await?))
    }

    #[cfg(not(unix))]
    async fn connect_unix(_: &Path) -> Result<Self, ClientError> {
        Err(ClientError::NoUnixSockets)
    }

    /// A client over a connection that is open already.
    pub fn over<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (read, write) = tokio::io::split(stream);
        Self {
            lines: LineReader::new(Box::new(read) as Box<dyn AsyncRead + Send + Unpin>),
            out: Box::new(write),
            next_id: 1,
        }
    }

    /// Sends `request` and reads its answer, whose fields are those of
    /// `T` if the node grants it.
    ///
    /// A call that is dropped before it returns has sent its request, or
    /// part of it, and has not read the answer: the connection is of no
    /// further use, and the next request on it fails. Set a deadline
    /// around a request only to give the connection up.
    pub async fn request<T: DeserializeOwned>(
        &mut self,
        request: &Request,
    ) -> Result<T, ClientError> {
        let id = RequestId::Unsigned(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        // A node that serves no further connection, or lets this one in
        // no longer, has written why and closed: the line is read even
        // if the request could not be written.
        let written = write_line(&mut self.out, encode_request(request, Some(&id))).await;
        let line = match (read_line(&mut self.lines).await, written) {
            (Ok(Some(line)), _) => line,
            (_, Err(error)) => return Err(error.into()),
            (Ok(None), Ok(())) => return Err(ClientError::Closed),
            (Err(error), Ok(())) => return Err(error),
        };
        let reply = decode_reply::<T>(text(&line)?)?;
        if reply.id.as_ref().is_some_and(|answered| *answered != id) {
            return Err(ClientError::WrongAnswer);
        }
        Ok(reply.result?)
    }

    /// Who the node is, and where its notifications stand.
    pub async fn hello(&mut self) -> Result<Hello, ClientError> {
        self.request(&Request::Hello).await
    }

    /// What the node reports of itself.
    pub async fn status(&mut self) -> Result<StatusView, ClientError> {
        let reply: StatusReply = self.request(&Request::Status).await?;
        Ok(reply.status)
    }

    /// Has the node sign `payload` and publish it on `topic`, under its
    /// identity key or under `publisher`.
    pub async fn publish(
        &mut self,
        topic: [u8; 32],
        payload: &[u8],
        publisher: Option<[u8; 32]>,
    ) -> Result<Published, ClientError> {
        self.request(&Request::Publish {
            topic: Hex32(topic),
            payload: HexBytes(payload.to_vec()),
            publisher: publisher.map(Hex32),
        })
        .await
    }

    /// Has the node publish a message that is signed already, given in
    /// its CBOR form.
    pub async fn publish_signed(&mut self, message_cbor: &[u8]) -> Result<Published, ClientError> {
        self.request(&Request::PublishSigned {
            message: HexBytes(message_cbor.to_vec()),
        })
        .await
    }

    /// The ranges the node misses of a stream, in ascending order.
    pub async fn gaps(
        &mut self,
        topic: [u8; 32],
        publisher: [u8; 32],
    ) -> Result<Vec<GapView>, ClientError> {
        let reply: GapsReply = self
            .request(&Request::Gaps {
                topic: Hex32(topic),
                publisher: Hex32(publisher),
            })
            .await?;
        Ok(reply.gaps)
    }

    /// The two messages the node holds at one sequence number of a
    /// stream, if it holds two.
    pub async fn equivocation(
        &mut self,
        topic: [u8; 32],
        publisher: [u8; 32],
        sequence: u64,
    ) -> Result<Option<EvidenceView>, ClientError> {
        let reply: EquivocationReply = self
            .request(&Request::Equivocation {
                topic: Hex32(topic),
                publisher: Hex32(publisher),
                sequence,
            })
            .await?;
        Ok(reply.evidence)
    }

    /// The messages the node holds of a stream with sequence numbers
    /// from `first` to `last`, as far as one answer holds them.
    pub async fn messages(
        &mut self,
        topic: [u8; 32],
        publisher: [u8; 32],
        first: u64,
        last: u64,
    ) -> Result<MessagesReply, ClientError> {
        self.request(&Request::Messages {
            topic: Hex32(topic),
            publisher: Hex32(publisher),
            range: SeqRange::new(first, last).ok_or(ClientError::EmptyRange)?,
        })
        .await
    }

    /// Asks the node to stop.
    pub async fn shutdown(&mut self) -> Result<(), ClientError> {
        let Ack {} = self.request(&Request::Shutdown).await?;
        Ok(())
    }

    /// Turns the connection into the stream of the node's notifications
    /// on `topics`, or on every topic if none is named, after the cursor
    /// `after`, or from now on if none is given.
    pub async fn subscribe(
        mut self,
        topics: &[[u8; 32]],
        after: Option<u64>,
    ) -> Result<EventStream, ClientError> {
        let topics = TopicList::new(topics.iter().copied().map(Hex32).collect())
            .ok_or(ClientError::TooManyTopics)?;
        let reply: Subscribed = self.request(&Request::Subscribe { topics, after }).await?;
        Ok(EventStream {
            cursor: reply.cursor,
            lines: self.lines,
            _out: self.out,
        })
    }

    /// Turns the connection into the stream of the node's status: the
    /// status now, and again whenever what it shows changes.
    pub async fn watch_status(mut self) -> Result<StatusStream, ClientError> {
        let Ack {} = self.request(&Request::WatchStatus).await?;
        Ok(StatusStream {
            lines: self.lines,
            _out: self.out,
        })
    }
}

/// The stream of a node's notifications. Dropping it closes the
/// connection.
pub struct EventStream {
    cursor: u64,
    lines: Reader,
    // Kept open: the stream ends when the connection is closed.
    _out: Writer,
}

impl fmt::Debug for EventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventStream")
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

impl EventStream {
    /// The cursor the stream has been read up to: the one the node
    /// answered the subscription with, then that of the last
    /// notification read. A later subscription with this as its `after`
    /// goes on where this one stands.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// The next event; `None` once the node has closed the connection.
    ///
    /// A call may be dropped before it returns, as a deadline or a
    /// `select!` around it does. Nothing of the stream is lost by it: the
    /// next call goes on where the dropped one stood, in the middle of a
    /// line if need be.
    pub async fn next(&mut self) -> Result<Option<StreamEvent>, ClientError> {
        let Some(line) = read_line(&mut self.lines).await? else {
            return Ok(None);
        };
        let event = decode_event(text(&line)?)?;
        if let Some(cursor) = event.cursor() {
            self.cursor = cursor;
        }
        Ok(Some(event))
    }
}

/// The stream of a node's status. Dropping it closes the connection.
pub struct StatusStream {
    lines: Reader,
    // Kept open: the stream ends when the connection is closed.
    _out: Writer,
}

impl fmt::Debug for StatusStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatusStream").finish_non_exhaustive()
    }
}

impl StatusStream {
    /// The next status; `None` once the node has closed the connection.
    ///
    /// A call may be dropped before it returns, as a deadline or a
    /// `select!` around it does. Nothing of the stream is lost by it: the
    /// next call goes on where the dropped one stood, in the middle of a
    /// line if need be.
    pub async fn next(&mut self) -> Result<Option<StatusView>, ClientError> {
        loop {
            let Some(line) = read_line(&mut self.lines).await? else {
                return Ok(None);
            };
            // A line that is another event than a status is one of a
            // later version of the protocol, and is passed over.
            if let StreamEvent::Status { status } = decode_event(text(&line)?)? {
                return Ok(Some(*status));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The client against a node that is a few lines written by hand:
    //! what it sends, and what it makes of answers a node should not
    //! give. What it makes of a node's own answers is
    //! `tests/control_interface.rs`'s.

    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, DuplexStream, ReadBuf};

    use super::*;
    use crate::control::codec::{encode_event, encode_ok};
    use crate::control::{PhaseView, StatusView};

    /// A client and the other end of its connection.
    fn pair() -> (ControlClient, DuplexStream) {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        (ControlClient::over(ours), theirs)
    }

    /// Writes `answer` and a newline to the client, after its request
    /// has come, and gives the request back.
    async fn answer(node: &mut DuplexStream, answer: &[u8]) -> String {
        let mut request = Vec::new();
        loop {
            let byte = node.read_u8().await.expect("a request");
            if byte == b'\n' {
                break;
            }
            request.push(byte);
        }
        node.write_all(answer).await.expect("written");
        node.write_all(b"\n").await.expect("written");
        String::from_utf8(request).expect("text")
    }

    fn hello(id: Option<&RequestId>) -> String {
        encode_ok(
            id,
            &Hello {
                protocol: 1,
                version: "0.0.0".to_owned(),
                node_id: Hex32([1; 32]),
                node_id_bech32: "pubsub1".to_owned(),
                session: crate::control::Hex8([2; 8]),
                profile_digest: Hex32([3; 32]),
                cursor: 4,
            },
        )
    }

    #[tokio::test]
    async fn requests_are_numbered_and_an_answer_is_taken_by_its_number() {
        let (mut client, mut node) = pair();
        let first = hello(Some(&RequestId::Unsigned(1)));
        let (answered, request) = tokio::join!(client.hello(), answer(&mut node, first.as_bytes()));
        assert_eq!(request, r#"{"cmd":"hello","id":1}"#);
        assert_eq!(answered.expect("answered").cursor, 4);

        // An answer that names no request is the answer to the one sent:
        // a node that refuses a line it cannot read names none.
        let unnamed = hello(None);
        let (answered, request) =
            tokio::join!(client.hello(), answer(&mut node, unnamed.as_bytes()));
        assert_eq!(request, r#"{"cmd":"hello","id":2}"#);
        answered.expect("answered");

        // An answer to another request is not.
        let other = hello(Some(&RequestId::Unsigned(2)));
        let (answered, request) = tokio::join!(client.hello(), answer(&mut node, other.as_bytes()));
        assert_eq!(request, r#"{"cmd":"hello","id":3}"#);
        assert!(matches!(answered, Err(ClientError::WrongAnswer)));
    }

    #[tokio::test]
    async fn what_is_no_answer_is_an_error_and_not_a_panic() {
        let not_answers: [&[u8]; 6] = [
            b"",
            b"hello",
            b"[]",
            b"{\"ok\":true}",
            b"{\"event\":\"lagged\",\"missed\":1}",
            b"\xff\xfe",
        ];
        for line in not_answers {
            let (mut client, mut node) = pair();
            let (answered, _) = tokio::join!(client.hello(), answer(&mut node, line));
            assert!(
                matches!(answered, Err(ClientError::Protocol(_))),
                "{answered:?}"
            );
        }
        // A refusal is the node's answer, with its code.
        let (mut client, mut node) = pair();
        let refusal = br#"{"ok":false,"id":1,"code":"busy","message":"later"}"#;
        let (answered, _) = tokio::join!(client.hello(), answer(&mut node, refusal));
        let error = answered.expect_err("refused");
        assert_eq!(error.code(), Some("busy"));
        assert_eq!(
            error.to_string(),
            "the node refused the request: busy: later"
        );
        // A node that closes without a word.
        let (mut client, node) = pair();
        drop(node);
        assert!(matches!(
            client.hello().await,
            Err(ClientError::Closed | ClientError::Io(_))
        ));
    }

    #[tokio::test]
    async fn a_request_that_cannot_be_one_is_not_sent() {
        let (client, mut node) = pair();
        let topics = vec![[7u8; 32]; MAX_SUBSCRIBE_TOPICS + 1];
        assert!(matches!(
            client.subscribe(&topics, None).await,
            Err(ClientError::TooManyTopics)
        ));
        let (mut client, mut other) = pair();
        assert!(matches!(
            client.messages([1; 32], [2; 32], 5, 4).await,
            Err(ClientError::EmptyRange)
        ));
        drop(client);
        // Neither wrote a byte.
        let mut sent = Vec::new();
        node.read_to_end(&mut sent).await.expect("read");
        other.read_to_end(&mut sent).await.expect("read");
        assert_eq!(sent, Vec::<u8>::new());
    }

    #[tokio::test]
    async fn a_stream_keeps_the_cursor_of_what_it_read() {
        let (client, mut node) = pair();
        let subscribed = br#"{"ok":true,"id":1,"cursor":40}"#;
        let (stream, request) = tokio::join!(
            client.subscribe(&[[7; 32]], Some(41)),
            answer(&mut node, subscribed)
        );
        assert_eq!(
            request,
            format!(
                r#"{{"cmd":"subscribe","id":1,"topics":["{}"],"after":41}}"#,
                "07".repeat(32)
            )
        );
        let mut stream = stream.expect("subscribed");
        assert_eq!(stream.cursor(), 40);
        node.write_all(
            b"{\"event\":\"lagged\",\"missed\":2}\n\
              {\"event\":\"unknown\",\"cursor\":43}\n\
              {\"event\":\"of_a_later_version\",\"cursor\":44,\"more\":[1]}\n\
              {\"event\":\"of_a_later_version\"}\n",
        )
        .await
        .expect("written");
        assert_eq!(
            stream.next().await.expect("read"),
            Some(StreamEvent::Lagged { missed: 2 })
        );
        assert_eq!(stream.cursor(), 40);
        assert_eq!(
            stream.next().await.expect("read"),
            Some(StreamEvent::Unknown { cursor: 43 })
        );
        assert_eq!(stream.cursor(), 43);
        assert_eq!(
            stream.next().await.expect("read"),
            Some(StreamEvent::Unknown { cursor: 44 })
        );
        assert_eq!(stream.cursor(), 44);
        // An event without a cursor that this version does not know has
        // no place in the stream.
        assert!(matches!(
            stream.next().await,
            Err(ClientError::Protocol(DecodeError::NotAnEvent))
        ));
        drop(node);
        assert_eq!(stream.next().await.expect("read"), None);
    }

    // A TCP connection is begun by the node, with a challenge. The
    // client answers with the proof, which is of the challenge and of
    // the connection's two ends, and never with the token; to anything
    // else it says nothing.
    #[tokio::test]
    async fn a_challenge_is_answered_with_the_proof_and_the_token_is_not_sent() {
        const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        /// What the client wrote before it closed.
        async fn sent(mut node: DuplexStream) -> String {
            let mut sent = String::new();
            node.read_to_string(&mut sent).await.expect("text");
            sent
        }
        let token = Token::parse(TOKEN).expect("a token");
        let ends = Ends::new(
            "127.0.0.1:50000".parse().expect("an end"),
            "127.0.0.1:4200".parse().expect("an end"),
        );

        let (mut client, mut node) = pair();
        let challenge = "c3".repeat(32);
        node.write_all(format!("{{\"challenge\":\"{challenge}\"}}\n").as_bytes())
            .await
            .expect("written");
        client.prove(&token, &ends).await.expect("answered");
        drop(client);
        let answered = sent(node).await;
        // RFC 2104 with SHA-256, keyed with the token, of the 64 digits,
        // the client's end and the node's end: computed apart from this
        // code.
        assert_eq!(
            answered,
            "{\"proof\":\"e8c3e668bbe85b872eea92ac1664f468c1766eadc26b39962901ef7a712fc008\"}\n"
        );
        assert!(!answered.contains(TOKEN));

        // What is no challenge is given no proof and no other word.
        let not_challenges: [&[u8]; 9] = [
            b"{\"token\":\"?\"}",
            b"{\"challenge\":\"\"}",
            b"{\"challenge\":\"abc\"}",
            b"{\"challenge\":7}",
            b"{\"ok\":true}",
            b"hello",
            b"",
            b"\xff\xfe",
            &[b'c'; 600],
        ];
        for line in not_challenges {
            let (mut client, mut node) = pair();
            node.write_all(line).await.expect("written");
            node.write_all(b"\n").await.expect("written");
            let answer = client.prove(&token, &ends).await;
            assert!(
                matches!(answer, Err(ClientError::NoChallenge)),
                "{answer:?}"
            );
            drop(client);
            assert_eq!(sent(node).await, "");
        }
        // A challenge of another length than a node's, or with a field
        // beside it, is none either.
        for challenge in [
            format!("{{\"challenge\":\"{}\"}}", "c3".repeat(33)),
            format!("{{\"challenge\":\"{}\",\"token\":true}}", "c3".repeat(32)),
        ] {
            let (mut client, mut node) = pair();
            node.write_all(format!("{challenge}\n").as_bytes())
                .await
                .expect("written");
            let answer = client.prove(&token, &ends).await;
            assert!(
                matches!(answer, Err(ClientError::NoChallenge)),
                "{answer:?}"
            );
            drop(client);
            assert_eq!(sent(node).await, "");
        }
        // A node that refuses the connection outright says why, and one
        // that closes is told as that.
        let (mut client, mut node) = pair();
        node.write_all(b"{\"ok\":false,\"code\":\"busy\",\"message\":\"later\"}\n")
            .await
            .expect("written");
        let answer = client.prove(&token, &ends).await.expect_err("refused");
        assert_eq!(answer.code(), Some("busy"));
        let (mut client, node) = pair();
        drop(node);
        assert!(matches!(
            client.prove(&token, &ends).await,
            Err(ClientError::Closed)
        ));
    }

    fn a_status(now_slot: u64) -> StatusView {
        StatusView {
            node_id: Hex32([1; 32]),
            phase: PhaseView::Idle,
            epoch: None,
            now_slot,
            overrun_slots: None,
            frozen: None,
            chain: None,
            horizon_height: None,
            registered: false,
            topics: Vec::new(),
            recovery: None,
            listen: None,
            connected_peers: Vec::new(),
            caught_up: Vec::new(),
            profile_digest: Hex32([3; 32]),
            persistence_degraded: false,
        }
    }

    // A deadline around `next` may fall in the middle of a line: a large
    // event comes in several parts. The stream keeps its place.
    #[tokio::test(start_paused = true)]
    async fn a_stream_read_under_a_deadline_keeps_its_place_in_the_middle_of_a_line() {
        let wait = Duration::from_millis(100);

        let (client, mut node) = pair();
        let (stream, _) = tokio::join!(
            client.subscribe(&[], None),
            answer(&mut node, br#"{"ok":true,"id":1,"cursor":0}"#)
        );
        let mut stream = stream.expect("subscribed");
        node.write_all(b"{\"event\":\"unknown\",")
            .await
            .expect("written");
        assert!(tokio::time::timeout(wait, stream.next()).await.is_err());
        assert!(tokio::time::timeout(wait, stream.next()).await.is_err());
        node.write_all(b"\"cursor\":1}\n").await.expect("written");
        assert_eq!(
            stream.next().await.expect("read"),
            Some(StreamEvent::Unknown { cursor: 1 })
        );
        assert_eq!(stream.cursor(), 1);

        let (client, mut node) = pair();
        let (stream, _) = tokio::join!(
            client.watch_status(),
            answer(&mut node, br#"{"ok":true,"id":1}"#)
        );
        let mut stream = stream.expect("watching");
        let line = encode_event(&StreamEvent::Status {
            status: Box::new(a_status(7)),
        });
        let (begun, rest) = line.as_bytes().split_at(line.len() / 2);
        node.write_all(begun).await.expect("written");
        assert!(tokio::time::timeout(wait, stream.next()).await.is_err());
        node.write_all(rest).await.expect("written");
        node.write_all(b"\n").await.expect("written");
        assert_eq!(stream.next().await.expect("read"), Some(a_status(7)));
    }

    /// A node that writes `left` bytes of a line and no newline, and then
    /// closes.
    struct Endless {
        left: usize,
    }

    impl AsyncRead for Endless {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let take = self.left.min(buffer.remaining()).min(1 << 16);
            buffer.put_slice(&vec![b'a'; take]);
            self.left -= take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Endless {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_line_longer_than_the_protocol_has_is_an_error() {
        // One byte more than the longest line, and no newline.
        let mut client = ControlClient::over(Endless {
            left: MAX_RESPONSE_LINE + 1,
        });
        assert!(matches!(
            client.hello().await,
            Err(ClientError::LineTooLong)
        ));
        // A line of the longest length that ends is read: it is no
        // answer, which is another error.
        let mut longest = vec![b'a'; MAX_RESPONSE_LINE];
        longest.push(b'\n');
        let (ours, mut theirs) = tokio::io::duplex(1 << 16);
        let mut client = ControlClient::over(ours);
        let (answered, written) = tokio::join!(client.hello(), async {
            let mut request = [0u8; 64];
            let _ = theirs.read(&mut request).await;
            theirs.write_all(&longest).await
        });
        written.expect("written");
        assert!(matches!(answered, Err(ClientError::Protocol(_))));
        // The same from a stream.
        let mut stream = EventStream {
            cursor: 0,
            lines: LineReader::new(Box::new(Endless {
                left: MAX_RESPONSE_LINE + 1,
            }) as Box<dyn AsyncRead + Send + Unpin>),
            _out: Box::new(tokio::io::sink()),
        };
        assert!(matches!(stream.next().await, Err(ClientError::LineTooLong)));
    }
}
