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
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::codec::{decode_event, decode_reply, encode_request, DecodeError, Line, LineReader};
use super::token::{self, TokenFileError};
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
    /// `token_file` names the node's token file, whose token the
    /// connection states first.
    pub async fn connect(
        addr: &ControlAddr,
        token_file: Option<&Path>,
    ) -> Result<Self, ClientError> {
        match addr {
            ControlAddr::Unix(path) => Self::connect_unix(path).await,
            ControlAddr::Tcp(addr) => {
                let token = token::load(token_file.ok_or(ClientError::NoTokenFile)?)?;
                let stream = TcpStream::connect(addr.get()).await?;
                let mut client = Self::over(stream);
                // The line is built from the token's own characters,
                // none of which needs an escape, and is not kept.
                let line =
                    zeroize::Zeroizing::new(format!("{{\"token\":\"{}\"}}\n", token.expose()));
                client.out.write_all(line.as_bytes()).await?;
                client.out.flush().await?;
                Ok(client)
            }
        }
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
