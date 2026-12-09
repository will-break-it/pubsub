//! One connection with one peer: the accepting side of the handshake, and
//! the session that follows a handshake of either side.
//!
//! Until a handshake completes, whoever is at the other end of a
//! connection is unknown, and everything it sends is bounded here before
//! it is looked at: the Hello is exactly 129 bytes read into an array
//! within its own deadline, the Finish exactly 64 within the deadline of
//! the handshake, and nothing is written, made or signed for a Hello this
//! node does not answer.
//!
//! A session is two loops over the two halves of the connection, run by
//! one task. The reader takes one frame at a time: four length bytes,
//! checked against the frame limit before anything else is read, then as
//! many bytes as they announce and no more, then the tag. Only a frame
//! whose tag verified is interpreted. The writer takes frames from the
//! session's queue, which is bounded in frames and in bytes, seals each
//! when it writes it, and gives a frame a bounded time to be written.
//!
//! Neither loop waits for the other. The runtime stops a task that has
//! done so many operations without a wait, and a reader whose peer sends
//! without pause is stopped that way every time it runs; were the writer
//! held to the same count it would never write, and its deadline would
//! never pass. So the writer runs outside that count and keeps one of its
//! own: after so many frames it gives the task's turn back.
//!
//! What ends a session, and what is said to the peer when it does:
//!
//! - The connection fails or ends, a length is outside the limits, or a
//!   tag does not verify: the connection is closed and nothing is said.
//!   None of these is held against the peer: anyone on the path between
//!   the two nodes can cause each of them.
//! - A frame whose tag verified is malformed (an unknown frame type, a
//!   control frame of the wrong shape, a protocol message that does not
//!   decode or has no value in the node's state): the peer wrote it. The
//!   session is closed with `Close(Violation)`.
//! - The node closes the session itself: another session with the same
//!   peer took its place (`Close(Duplicate)`), or the node's state
//!   reported the peer (`Close(Violation)`).
//! - The peer says `Close`: the session ends.
//!
//! A session that this node closes with a reason finishes the frame it
//! was writing, writes its Close, and then reads and discards until the
//! peer closes or a short time has passed, so that the Close is not lost
//! to a connection reset.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tokio::task::unconstrained;
use tokio::time::{timeout, timeout_at, Instant};

use super::dial::fresh_secret;
use super::frame::{
    close_payload, parse_payload, CloseReason, FrameError, FramePayload, Opener, Sealer, LEN_LEN,
};
use super::limits::QueueBound;
use super::session::{Hello, Responder, SessionKeys, FINISH_LEN, HELLO_LEN};
use super::Shared;
use crate::message::Message;
use crate::network::{Inbound, RoutingFrame};
use crate::peer::PeerId;
use crate::wire::{self, convert, Decoded};

/// How much of the buffer a frame was read into is kept for the next one.
/// A larger frame is read into a larger buffer, which is given back.
const KEPT_BODY_BYTES: usize = 64 * 1024;

/// How many frames a session's writer writes before it gives the turn of
/// the session's task back to the runtime. The writer is not held to the
/// runtime's own count of operations, which its reader may use up, so it
/// keeps this one: a queue that is filled as fast as it is written does
/// not keep the task, and the thread it runs on, from everything else.
const FRAMES_PER_TURN: u32 = 32;

/// What became of a payload offered to a session's queue.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Offered {
    /// It waits to be written.
    Queued,
    /// The queue has no room for it; it is dropped.
    Full,
    /// The session is over. The payload is given back.
    Closed(Vec<u8>),
}

/// The sending end of a session's queue: frame payloads that wait to be
/// written, at most so many and of at most so many bytes in all.
pub(super) struct OutboundQueue {
    frames: mpsc::Sender<Vec<u8>>,
    /// The bytes of the payloads that wait. The writer takes a payload's
    /// length off when it takes the payload.
    bytes: Arc<AtomicUsize>,
    max_bytes: usize,
}

impl OutboundQueue {
    /// A queue within `bound`, and the end the writer takes from.
    fn new(bound: QueueBound) -> (Self, Waiting) {
        // A channel of no place cannot be made, and one of more places
        // than a semaphore counts neither.
        let places = bound.frames.clamp(1, tokio::sync::Semaphore::MAX_PERMITS);
        let (frames, taken) = mpsc::channel(places);
        let bytes = Arc::new(AtomicUsize::new(0));
        let queue = Self {
            frames,
            bytes: Arc::clone(&bytes),
            max_bytes: bound.bytes,
        };
        (queue, Waiting { taken, bytes })
    }

    /// Offers `payload` to the queue. Never waits.
    pub(super) fn offer(&self, payload: Vec<u8>) -> Offered {
        let len = payload.len();
        let reserved = self
            .bytes
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |held| {
                held.checked_add(len)
                    .filter(|total| *total <= self.max_bytes)
            })
            .is_ok();
        if !reserved {
            return Offered::Full;
        }
        match self.frames.try_send(payload) {
            Ok(()) => Offered::Queued,
            Err(refused) => {
                self.bytes.fetch_sub(len, Ordering::SeqCst);
                match refused {
                    TrySendError::Full(_) => Offered::Full,
                    TrySendError::Closed(payload) => Offered::Closed(payload),
                }
            }
        }
    }
}

/// The writer's end of a session's queue.
struct Waiting {
    taken: mpsc::Receiver<Vec<u8>>,
    bytes: Arc<AtomicUsize>,
}

impl Waiting {
    /// The next payload, when there is one. `None` once the sending end is
    /// gone and nothing waits. A caller that stops waiting has taken
    /// nothing.
    async fn next(&mut self) -> Option<Vec<u8>> {
        let payload = self.taken.recv().await?;
        self.bytes.fetch_sub(payload.len(), Ordering::SeqCst);
        Some(payload)
    }

    /// Ends the queue: nothing more is taken into it, and what waited is
    /// dropped. Returns how many payloads that was.
    fn end(&mut self) -> usize {
        self.taken.close();
        let mut unwritten = 0usize;
        while let Ok(payload) = self.taken.try_recv() {
            self.bytes.fetch_sub(payload.len(), Ordering::SeqCst);
            unwritten = unwritten.saturating_add(1);
        }
        unwritten
    }
}

/// What the table of sessions holds of one session: where to offer frames
/// for it, and how to have it closed.
pub(super) struct SessionHandle {
    /// The session's number, unique within the transport.
    pub(super) number: u64,
    /// The frames that wait to be written on it.
    pub(super) queue: OutboundQueue,
    /// The reason this node closes the session for, once it has one.
    closing: watch::Sender<Option<CloseReason>>,
}

impl SessionHandle {
    /// Has the session closed, with `reason` said to the peer. The first
    /// reason given stands.
    pub(super) fn close(&self, reason: CloseReason) {
        self.closing.send_if_modified(|decided| {
            if decided.is_some() {
                return false;
            }
            *decided = Some(reason);
            true
        });
    }
}

/// How a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// The connection failed or ended, a frame's length was outside the
    /// limits, a frame could not be written in time, or the session's
    /// handle is gone and gave no reason.
    Lost,
    /// A frame's tag did not verify.
    BadTag,
    /// The peer wrote something malformed under its own tag.
    Violation,
    /// The peer said Close.
    ClosedByPeer,
    /// This node closes the session, for the reason given.
    Closing(CloseReason),
    /// The node the frames are delivered to is gone.
    NodeGone,
}

/// What an opened frame asks of the session.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// A protocol message for the node.
    Deliver(Message),
    /// A protocol message of a kind this code does not know: skipped.
    UnknownKind,
    /// A frame that asks for nothing: a Ping or a Pong. Keep-alive is not
    /// built yet; either is read and dropped.
    Nothing,
    /// The peer closes the session.
    Close,
    /// The frame is malformed. The peer wrote it: its tag verified.
    Violation,
}

/// Reads the payload of a frame whose tag verified.
///
/// The payload was written by the authenticated peer and by nobody else,
/// and it is still untrusted: every way it can be malformed ends in
/// [`Read::Violation`], and none in a panic.
fn interpret(payload: &[u8]) -> Read {
    match parse_payload(payload) {
        Err(_) => Read::Violation,
        Ok(FramePayload::Ping(_) | FramePayload::Pong(_)) => Read::Nothing,
        Ok(FramePayload::Close(_)) => Read::Close,
        Ok(FramePayload::Protocol(bytes)) => match wire::decode(bytes) {
            Err(_) => Read::Violation,
            Ok(Decoded::UnknownKind(_)) => Read::UnknownKind,
            Ok(Decoded::Message(message)) => match convert::from_wire(message) {
                Ok(message) => Read::Deliver(message),
                Err(_) => Read::Violation,
            },
        },
    }
}

/// The reading half of a session.
struct FrameReader<R> {
    io: R,
    opener: Opener,
    /// What follows the length bytes of the frame being read: its payload
    /// and its tag.
    body: Vec<u8>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(io: R, opener: Opener) -> Self {
        Self {
            io,
            opener,
            body: Vec::new(),
        }
    }

    /// Reads one frame and returns its payload, the tag verified.
    ///
    /// The four length bytes are checked before anything else is read.
    /// The buffer for what follows grows as the bytes arrive, and no more
    /// bytes are read into it than the length announced, which is within
    /// the frame limit: a peer that announces a large frame and sends
    /// nothing has made the node hold nothing.
    async fn next(&mut self) -> Result<&[u8], End> {
        let mut header = [0; LEN_LEN];
        self.io
            .read_exact(&mut header)
            .await
            .map_err(|_| End::Lost)?;
        let follows = self.opener.expect(header).map_err(|_| End::Lost)?;
        self.body.clear();
        self.body.shrink_to(KEPT_BODY_BYTES);
        let limit = u64::try_from(follows).unwrap_or(u64::MAX);
        let arrived = (&mut self.io)
            .take(limit)
            .read_to_end(&mut self.body)
            .await
            .map_err(|_| End::Lost)?;
        if arrived != follows {
            // The connection ended inside the frame.
            return Err(End::Lost);
        }
        self.opener
            .open(header, &self.body)
            .map_err(|error| match error {
                FrameError::BadTag => End::BadTag,
                _ => End::Lost,
            })
    }

    /// Reads and drops whatever arrives until the peer closes its side or
    /// the connection fails. The caller bounds the time.
    async fn discard_until_end(&mut self) {
        let mut dropped = [0; 1024];
        while matches!(self.io.read(&mut dropped).await, Ok(read) if read > 0) {}
    }
}

/// The writing half of a session.
struct FrameWriter<W> {
    io: W,
    sealer: Sealer,
    /// The frame being written, sealed.
    frame: Vec<u8>,
    /// How many of its bytes the connection has taken.
    written: usize,
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    fn new(io: W, sealer: Sealer) -> Self {
        Self {
            io,
            sealer,
            frame: Vec::new(),
            written: 0,
        }
    }

    /// Whether a frame is partly written.
    fn in_a_frame(&self) -> bool {
        self.written < self.frame.len()
    }

    /// Seals `payload` as the next frame to write. The frame before it has
    /// been written in full.
    fn stage(&mut self, payload: &[u8]) -> Result<(), FrameError> {
        self.frame.clear();
        self.written = 0;
        self.sealer.seal(payload, &mut self.frame)
    }

    /// Writes what is left of the staged frame.
    ///
    /// A caller that stops waiting leaves the writer knowing exactly how
    /// much of the frame the connection took, so that whoever writes next
    /// continues that frame and does not begin another inside it.
    async fn finish_frame(&mut self) -> io::Result<()> {
        while let Some(rest) = self
            .frame
            .get(self.written..)
            .filter(|rest| !rest.is_empty())
        {
            let taken = self.io.write(rest).await?;
            if taken == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.written = self.written.saturating_add(taken);
        }
        self.io.flush().await
    }

    /// Finishes the frame being written, writes `Close(reason)` and closes
    /// this side of the connection. The caller bounds the time.
    async fn say_close(&mut self, reason: CloseReason) -> io::Result<()> {
        self.finish_frame().await?;
        self.stage(&close_payload(reason))
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        self.finish_frame().await?;
        self.io.shutdown().await
    }
}

/// The reader's loop: frames off the connection, and the protocol messages
/// among them to the node, under the identity the session authenticated.
///
/// Before it delivers a message the reader takes a place in the node's
/// window, and while it waits for one it reads nothing: the peer's sends
/// back up behind it. A reader that is dropped while it waits has taken no
/// place and delivers nothing.
async fn read_frames<R: AsyncRead + Unpin>(
    reader: &mut FrameReader<R>,
    shared: &Shared,
    peer: &PeerId,
) -> End {
    loop {
        let message = match reader.next().await.map(interpret) {
            Err(end) => return end,
            Ok(Read::Violation) => return End::Violation,
            Ok(Read::Close) => return End::ClosedByPeer,
            Ok(Read::Nothing) => continue,
            Ok(Read::UnknownKind) => {
                shared.stats.unknown_kind_frames.add();
                continue;
            }
            Ok(Read::Deliver(message)) => message,
        };
        shared.window.admit().await;
        let frame = Inbound::Frame(RoutingFrame {
            from: peer.clone(),
            message,
        });
        if !shared.deliver(frame) {
            // Nobody will apply the frame and give its place back.
            shared.window.release_one();
            return End::NodeGone;
        }
        shared.stats.frames_in.add();
    }
}

/// Why a session's writer stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stopped {
    /// A frame was not written: the connection failed, the frame was not
    /// taken within the time a frame is given, or it could not be sealed.
    NotWritten,
    /// The session's handle is gone, and with it the end of the queue
    /// that frames are offered to. Whoever dropped the handle may have
    /// given the session a reason to close first.
    HandleGone,
}

/// The writer's loop: payloads off the session's queue, each sealed when
/// its turn comes and written within the time a frame is given.
///
/// Meant to run outside the runtime's count of operations (the module's
/// text says why): after [`FRAMES_PER_TURN`] frames it gives the turn
/// back.
async fn write_frames<W: AsyncWrite + Unpin>(
    writer: &mut FrameWriter<W>,
    waiting: &mut Waiting,
    shared: &Shared,
) -> Stopped {
    let mut this_turn = 0u32;
    loop {
        if writer.in_a_frame() {
            let in_time = timeout(shared.limits.write_timeout, writer.finish_frame());
            if !matches!(in_time.await, Ok(Ok(()))) {
                return Stopped::NotWritten;
            }
            shared.stats.frames_out.add();
            this_turn = this_turn.saturating_add(1);
            if this_turn >= FRAMES_PER_TURN {
                this_turn = 0;
                tokio::task::yield_now().await;
            }
        }
        let Some(payload) = waiting.next().await else {
            return Stopped::HandleGone;
        };
        if writer.stage(&payload).is_err() {
            // A payload the peer's reader would refuse, or the end of the
            // sequence numbers: nothing more can be written.
            return Stopped::NotWritten;
        }
    }
}

/// Waits until this node has decided to close the session, and returns the
/// reason. `None` when the session's handle is gone without one.
async fn decided(closing: &mut watch::Receiver<Option<CloseReason>>) -> Option<CloseReason> {
    let decided = closing.wait_for(Option::is_some).await.ok()?;
    *decided
}

/// How a session ends whose writer stopped.
///
/// A handle that is dropped takes the queue's sending end with it, and the
/// writer can see that before the session's task has looked again at the
/// reason the handle was given a moment earlier: on another thread of the
/// runtime, in the middle of a turn. The reason stands all the same, and
/// the peer is told it.
fn end_of_writing(stopped: Stopped, decided: Option<CloseReason>) -> End {
    match (stopped, decided) {
        (Stopped::HandleGone, Some(reason)) => End::Closing(reason),
        (Stopped::HandleGone, None) | (Stopped::NotWritten, _) => End::Lost,
    }
}

/// Runs the session that a completed handshake gave, until it ends.
///
/// `dialled` says whether this node opened the connection. The session
/// takes the place of whatever session the node held with `peer`, and the
/// frames that waited for a dial to `peer` are the first it writes.
pub(super) async fn run_session<S>(
    shared: Arc<Shared>,
    peer: PeerId,
    dialled: bool,
    stream: S,
    keys: SessionKeys,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limit = shared.limits.max_frame_payload;
    let (read_half, write_half): (ReadHalf<S>, WriteHalf<S>) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half, Opener::new(keys.recv, limit));
    let mut writer = FrameWriter::new(write_half, Sealer::new(keys.send, limit));
    let session = hex::encode(keys.session_id);
    // The two keys are with the opener and the sealer; this copy of them
    // is overwritten here.
    drop(keys);

    let (queue, mut waiting) = OutboundQueue::new(shared.limits.session_queue);
    let (closing, mut closed) = watch::channel(None);
    let number = shared.next_session_number();
    shared.install(
        &peer,
        dialled,
        SessionHandle {
            number,
            queue,
            closing,
        },
    );
    shared.stats.sessions_established.add();
    // At debug, this and the session's end: nothing yet limits how often a
    // registered peer opens a session, so at a level an operator reads by
    // default one peer could fill the log. Both are counted.
    tracing::debug!(
        target: "pubsub_node::network::tcp",
        peer = %peer,
        session,
        dialled,
        "session.established",
    );

    // The writer outside the runtime's count of operations: the reader,
    // which is asked first, may have used all of it.
    let outbound = unconstrained(write_frames(&mut writer, &mut waiting, &shared));
    let (end, stopped) = tokio::select! {
        biased;
        reason = decided(&mut closed) => (reason.map_or(End::Lost, End::Closing), None),
        end = read_frames(&mut reader, &shared, &peer) => (end, None),
        stopped = outbound => (End::Lost, Some(stopped)),
    };
    let end = stopped.map_or(end, |stopped| end_of_writing(stopped, *closed.borrow()));

    // From here on a message for the peer starts a dial and does not wait
    // behind a session that is over. What waited behind it is lost with
    // it: the table no longer offers to this queue, so what is counted
    // here is all there was.
    shared.session_ended(&peer, number);
    let unwritten = waiting.end();
    shared
        .stats
        .dropped_outbound_session_ended
        .add_many(unwritten);
    let said = match end {
        End::Violation => Some(CloseReason::Violation),
        End::Closing(reason) => Some(reason),
        End::Lost | End::BadTag | End::ClosedByPeer | End::NodeGone => None,
    };
    if end == End::BadTag {
        shared.stats.tag_failures.add();
    }
    if said == Some(CloseReason::Violation) {
        shared.stats.violations.add();
    }
    if let Some(reason) = said {
        let parting = async {
            if writer.say_close(reason).await.is_ok() {
                reader.discard_until_end().await;
            }
        };
        // Bounded: a peer that reads nothing, or never closes, is left.
        let _ = timeout(shared.limits.close_drain, parting).await;
    }
    shared.stats.sessions_closed.add();
    tracing::debug!(
        target: "pubsub_node::network::tcp",
        peer = %peer,
        session,
        end = ?end,
        unwritten,
        "session.closed",
    );
}

/// As long as a deadline is when it was set too long for the clock to
/// count to: thirty years, which no connection waits.
const NO_DEADLINE: Duration = Duration::from_secs(30 * 365 * 86_400);

/// The moment `after` has passed since `from`.
///
/// A time too long to be a moment of the clock is no deadline, and is
/// read as [`NO_DEADLINE`]: the largest duration there is asks for none,
/// here as where the runtime's own timeout takes a duration.
fn deadline(from: Instant, after: Duration) -> Instant {
    from.checked_add(after)
        .or_else(|| from.checked_add(NO_DEADLINE))
        // A clock that cannot count thirty years on: no time is given.
        .unwrap_or(from)
}

/// Why an accepted connection got no session. Nothing was said to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// The Hello did not arrive in time, or the connection ended first.
    NoHello,
    /// The Hello is not one this node answers: another protocol, another
    /// version, another deployment, another responder, or this node's own
    /// identity as the initiator.
    NotForThisNode,
    /// The identity the Hello claims is no key.
    NotAKey,
    /// The identity the Hello claims is not registered.
    Unregistered,
    /// The Reply could not be made or written, or the Finish did not
    /// arrive in time.
    NoFinish,
    /// The Finish does not prove the identity the Hello claimed.
    NotProven,
}

/// The accepting side of the handshake over a connection accepted at
/// `accepted`: the identity the other side proved, and the session's keys.
///
/// In this order, and on any failure nothing more is read or written and
/// the caller drops the connection:
///
/// 1. Exactly 129 bytes within the deadline of the Hello.
/// 2. The magic and the version; then the deployment, the responder named
///    and that the initiator is not this node. Comparisons of bytes.
/// 3. The identity claimed is parsed as a key, and must be registered.
/// 4. One ephemeral key, one signature, and the Reply.
/// 5. Exactly 64 bytes within the deadline of the handshake, counted from
///    `accepted`; the signature must verify under the identity claimed.
/// 6. Only then the Diffie–Hellman value and the keys.
///
/// The identity a Hello claims is a claim. Nothing here looks at, or
/// changes, what the node holds for that identity: a session it has, or a
/// dial of its own that is under way.
pub(super) async fn accept_session<S>(
    shared: &Shared,
    stream: &mut S,
    accepted: Instant,
) -> Result<(PeerId, SessionKeys), Refused>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let finish_by = deadline(accepted, shared.limits.handshake_timeout);
    let hello_by = deadline(accepted, shared.limits.hello_timeout).min(finish_by);

    let mut hello = [0; HELLO_LEN];
    let Ok(Ok(_)) = timeout_at(hello_by, stream.read_exact(&mut hello)).await else {
        return Err(Refused::NoHello);
    };
    let hello = Hello::decode(&hello).map_err(|_| Refused::NotForThisNode)?;
    hello
        .check_addressed_to(&shared.deployment, &shared.self_key)
        .map_err(|_| Refused::NotForThisNode)?;
    let initiator = PeerId::from_ed25519(&hello.initiator).map_err(|_| Refused::NotAKey)?;
    if !shared.directory.is_registered(&initiator) {
        return Err(Refused::Unregistered);
    }

    let (responder, reply) = Responder::reply(
        hello,
        &shared.deployment,
        fresh_secret(),
        shared.signer.as_ref(),
    )
    .map_err(|_| Refused::NoFinish)?;
    let exchange = async {
        stream.write_all(&reply).await?;
        stream.flush().await?;
        let mut finish = [0; FINISH_LEN];
        stream.read_exact(&mut finish).await?;
        Ok::<_, io::Error>(finish)
    };
    let Ok(Ok(finish)) = timeout_at(finish_by, exchange).await else {
        return Err(Refused::NoFinish);
    };
    let keys = responder
        .on_finish(&finish, shared.verifier.as_ref())
        .map_err(|_| Refused::NotProven)?;
    Ok((initiator, keys))
}

#[cfg(test)]
mod tests {
    use std::future::{poll_fn, Future};
    use std::pin::pin;
    use std::task::Poll;

    use proptest::prelude::*;
    use tokio::io::{duplex, AsyncWriteExt};

    use super::super::frame::{ping_payload, pong_payload, protocol_payload, TAG_LEN};
    use super::super::tests::{link_message, payload_of, published, shared_of_no_transport};
    use super::*;

    const KEY: [u8; 32] = [0x4b; 32];
    /// A frame limit small enough for a test to reach.
    const SMALL: usize = 256;

    fn bound(frames: usize, bytes: usize) -> QueueBound {
        QueueBound { frames, bytes }
    }

    /// `payloads` sealed one after the other under `KEY`.
    fn sealed(payloads: &[&[u8]], max: usize) -> Vec<u8> {
        let mut sealer = Sealer::new(KEY, max);
        let mut bytes = Vec::new();
        for payload in payloads {
            let mut frame = Vec::new();
            sealer.seal(payload, &mut frame).expect("within the limit");
            bytes.extend_from_slice(&frame);
        }
        bytes
    }

    /// What a reader under `KEY` makes of `bytes` followed by the end of
    /// the connection: the payloads it gave, and how it stopped.
    async fn read_all(bytes: &[u8], max: usize) -> (Vec<Vec<u8>>, End) {
        let mut reader = FrameReader::new(bytes, Opener::new(KEY, max));
        let mut payloads = Vec::new();
        loop {
            match reader.next().await {
                Ok(payload) => payloads.push(payload.to_vec()),
                Err(end) => return (payloads, end),
            }
        }
    }

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime")
            .block_on(future)
    }

    // The queue holds no more frames than its bound, and says so of the
    // one that does not fit; a frame the writer took makes room.
    #[tokio::test]
    async fn a_queue_is_bounded_in_frames() {
        let (queue, mut waiting) = OutboundQueue::new(bound(2, 1_000));
        assert_eq!(queue.offer(vec![1]), Offered::Queued);
        assert_eq!(queue.offer(vec![2]), Offered::Queued);
        assert_eq!(queue.offer(vec![3]), Offered::Full);
        assert_eq!(waiting.next().await, Some(vec![1]));
        assert_eq!(queue.offer(vec![4]), Offered::Queued);
        assert_eq!(queue.offer(vec![5]), Offered::Full);
        assert_eq!(waiting.next().await, Some(vec![2]));
        assert_eq!(waiting.next().await, Some(vec![4]));
    }

    // The queue holds no more bytes than its bound: the count is of what
    // waits, a frame refused adds nothing to it, and a frame taken gives
    // its bytes back.
    #[tokio::test]
    async fn a_queue_is_bounded_in_bytes() {
        let (queue, mut waiting) = OutboundQueue::new(bound(100, 10));
        assert_eq!(queue.offer(vec![0; 6]), Offered::Queued);
        assert_eq!(queue.offer(vec![0; 5]), Offered::Full);
        assert_eq!(queue.offer(vec![0; 4]), Offered::Queued);
        assert_eq!(queue.offer(vec![0; 1]), Offered::Full);
        assert_eq!(queue.bytes.load(Ordering::SeqCst), 10);
        assert_eq!(waiting.next().await, Some(vec![0; 6]));
        assert_eq!(queue.bytes.load(Ordering::SeqCst), 4);
        assert_eq!(queue.offer(vec![0; 6]), Offered::Queued);
        assert_eq!(queue.offer(Vec::new()), Offered::Queued);
        assert_eq!(queue.offer(vec![0; 11]), Offered::Full);
    }

    // A frame refused because the queue has no place for it leaves the
    // count of bytes as it was.
    #[tokio::test]
    async fn a_frame_refused_for_want_of_a_place_holds_no_bytes() {
        let (queue, _waiting) = OutboundQueue::new(bound(1, 100));
        assert_eq!(queue.offer(vec![0; 10]), Offered::Queued);
        assert_eq!(queue.offer(vec![0; 10]), Offered::Full);
        assert_eq!(queue.bytes.load(Ordering::SeqCst), 10);
    }

    // A queue whose writer is gone gives the frame back, and a writer
    // whose queue is gone is told so after what waited.
    #[tokio::test]
    async fn a_queue_without_its_other_end() {
        let (queue, waiting) = OutboundQueue::new(bound(4, 100));
        drop(waiting);
        assert_eq!(queue.offer(vec![7, 8]), Offered::Closed(vec![7, 8]));
        assert_eq!(queue.bytes.load(Ordering::SeqCst), 0);

        let (queue, mut waiting) = OutboundQueue::new(bound(4, 100));
        assert_eq!(queue.offer(vec![9]), Offered::Queued);
        drop(queue);
        assert_eq!(waiting.next().await, Some(vec![9]));
        assert_eq!(waiting.next().await, None);
    }

    // A queue that is ended says how many frames waited, holds none of
    // them, and takes no more.
    #[tokio::test]
    async fn a_queue_that_is_ended_counts_what_waited() {
        let (queue, mut waiting) = OutboundQueue::new(bound(8, 100));
        for len in [3, 4, 5] {
            assert_eq!(queue.offer(vec![0; len]), Offered::Queued);
        }
        assert_eq!(waiting.next().await, Some(vec![0; 3]));
        assert_eq!(waiting.end(), 2);
        assert_eq!(queue.bytes.load(Ordering::SeqCst), 0);
        assert_eq!(queue.offer(vec![1]), Offered::Closed(vec![1]));
        assert_eq!(waiting.end(), 0);
        assert_eq!(waiting.next().await, None);
    }

    // A bound of no frame is a bound of one: a channel of none cannot be.
    #[tokio::test]
    async fn a_queue_of_no_place_has_one() {
        let (queue, _waiting) = OutboundQueue::new(bound(0, 100));
        assert_eq!(queue.offer(vec![1]), Offered::Queued);
        assert_eq!(queue.offer(vec![1]), Offered::Full);
    }

    // The first reason a session is closed for stands, and a session
    // whose handle is gone without one is told that.
    #[tokio::test]
    async fn the_first_reason_to_close_stands() {
        let (queue, _waiting) = OutboundQueue::new(bound(1, 1));
        let (closing, mut closed) = watch::channel(None);
        let handle = SessionHandle {
            number: 0,
            queue,
            closing,
        };
        handle.close(CloseReason::Duplicate);
        handle.close(CloseReason::Violation);
        assert_eq!(decided(&mut closed).await, Some(CloseReason::Duplicate));
        drop(handle);
        assert_eq!(decided(&mut closed).await, Some(CloseReason::Duplicate));

        let (closing, mut closed) = watch::channel(None);
        drop(closing);
        assert_eq!(decided(&mut closed).await, None);
    }

    // A writer whose queue lost its sending end says so, after what
    // waited, and the session then ends for the reason its handle was
    // given before it was dropped: the peer is told `Close(Duplicate)`
    // when a newer session took this one's place, whichever of the two
    // the session's task sees first. Without a reason the session is
    // lost, and so it is when a frame could not be written, whatever
    // reason there is.
    #[tokio::test]
    async fn a_session_whose_handle_is_dropped_ends_for_the_reason_it_was_given() {
        let shared = shared_of_no_transport();
        let (queue, mut waiting) = OutboundQueue::new(bound(4, 100));
        let (closing, closed) = watch::channel(None);
        let handle = SessionHandle {
            number: 0,
            queue,
            closing,
        };
        let (near, mut far) = duplex(1024);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));

        assert_eq!(handle.queue.offer(b"the last".to_vec()), Offered::Queued);
        handle.close(CloseReason::Duplicate);
        drop(handle);
        let stopped = write_frames(&mut writer, &mut waiting, &shared).await;
        assert_eq!(stopped, Stopped::HandleGone);
        assert_eq!(shared.stats.snapshot().frames_out, 1);
        assert_eq!(
            end_of_writing(stopped, *closed.borrow()),
            End::Closing(CloseReason::Duplicate)
        );
        // The Close then comes after the frame, as from a session that
        // saw the reason first.
        writer
            .say_close(CloseReason::Duplicate)
            .await
            .expect("room");
        let mut bytes = Vec::new();
        far.read_to_end(&mut bytes).await.expect("until it closes");
        let (payloads, _) = read_all(&bytes, SMALL).await;
        let close = close_payload(CloseReason::Duplicate).to_vec();
        assert_eq!(payloads, [b"the last".to_vec(), close]);

        assert_eq!(end_of_writing(Stopped::HandleGone, None), End::Lost);
        for decided in [None, Some(CloseReason::Duplicate)] {
            assert_eq!(end_of_writing(Stopped::NotWritten, decided), End::Lost);
        }
    }

    // A frame that cannot be written stops the writer as that: the
    // connection is gone, or the payload is one no frame may carry.
    #[tokio::test]
    async fn a_writer_that_cannot_write_says_so() {
        let shared = shared_of_no_transport();
        let (queue, mut waiting) = OutboundQueue::new(bound(4, 1_000));
        let (near, far) = duplex(1024);
        drop(far);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        assert_eq!(queue.offer(vec![1]), Offered::Queued);
        let stopped = write_frames(&mut writer, &mut waiting, &shared).await;
        assert_eq!(stopped, Stopped::NotWritten);

        let (near, _far) = duplex(1024);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        assert_eq!(queue.offer(vec![0; SMALL + 1]), Offered::Queued);
        let stopped = write_frames(&mut writer, &mut waiting, &shared).await;
        assert_eq!(stopped, Stopped::NotWritten);
        assert_eq!(shared.stats.snapshot().frames_out, 0);
    }

    // The writer keeps a count of its own: with more frames waiting than
    // it writes in one turn, and room for all of them, it writes that
    // many and gives the turn back, and goes on when it is asked again.
    #[tokio::test]
    async fn the_writer_gives_its_turn_back_after_so_many_frames() {
        let shared = shared_of_no_transport();
        let (queue, mut waiting) = OutboundQueue::new(bound(100, 1_000));
        for _ in 0..80 {
            assert_eq!(queue.offer(vec![7]), Offered::Queued);
        }
        let (near, _far) = duplex(64 * 1024);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        let mut outbound = pin!(unconstrained(write_frames(
            &mut writer,
            &mut waiting,
            &shared
        )));
        let written = || shared.stats.snapshot().frames_out;

        for after in [32, 64, 80, 80] {
            let turn = poll_fn(|cx| Poll::Ready(outbound.as_mut().poll(cx))).await;
            assert_eq!(turn, Poll::Pending);
            assert_eq!(written(), after);
        }
    }

    // A deadline is the time it was set to after the moment it counts
    // from, and one the clock cannot count to is thirty years after it,
    // not the moment itself.
    #[tokio::test(start_paused = true)]
    async fn a_deadline_the_clock_cannot_count_to_is_far_off() {
        let now = Instant::now();
        let second = Duration::from_secs(1);
        assert_eq!(deadline(now, Duration::ZERO), now);
        assert_eq!(deadline(now, second), now + second);
        assert_eq!(deadline(now, NO_DEADLINE), now + NO_DEADLINE);
        for beyond in [Duration::MAX, Duration::from_secs(u64::MAX / 2)] {
            assert_eq!(deadline(now, beyond), now + NO_DEADLINE);
        }
    }

    // What each payload of a frame asks of the session.
    #[test]
    fn what_a_payload_asks() {
        let link = link_message(1, 2);
        let message = published(1, 4, b"a payload");
        assert_eq!(interpret(&payload_of(&link)), Read::Deliver(link));
        assert_eq!(interpret(&payload_of(&message)), Read::Deliver(message));
        assert_eq!(interpret(&ping_payload(7)), Read::Nothing);
        assert_eq!(interpret(&pong_payload(7)), Read::Nothing);
        for reason in [CloseReason::Shutdown, CloseReason::Violation] {
            assert_eq!(interpret(&close_payload(reason)), Read::Close);
        }
        // A kind of message this code does not know, well formed.
        assert_eq!(
            interpret(&protocol_payload(&[0x82, 0x18, 0x63, 0x41, 0x00])),
            Read::UnknownKind
        );
    }

    // Every malformed payload is a violation. The peer wrote it: its tag
    // verified.
    #[test]
    fn a_malformed_payload_is_a_violation() {
        let link = payload_of(&link_message(1, 2));
        let cut = link.get(..link.len() - 1).expect("not empty");
        let mut longer = link.clone();
        longer.push(0);
        let ping = ping_payload(7);
        let malformed: &[(&str, &[u8])] = &[
            ("nothing at all", &[]),
            ("a frame type nobody defined", &[9, 1, 2, 3]),
            ("a ping of seven bytes", ping.get(..8).expect("nine bytes")),
            ("a close with no reason", &[3]),
            ("a close with two", &[3, 0, 0]),
            ("a protocol frame of nothing", &[0]),
            ("a protocol frame of no CBOR", &[0, 0xff]),
            ("a message cut short", cut),
            ("a message with a byte after it", &longer),
        ];
        for (what, payload) in malformed {
            assert_eq!(interpret(payload), Read::Violation, "{what}");
        }
    }

    // Frames sealed in order are read in order, each whole, and the end
    // of the connection between two frames is the connection lost.
    #[tokio::test]
    async fn frames_are_read_in_order() {
        let large = vec![0x5a; SMALL];
        let bytes = sealed(&[b"one", &[2], &large, b"four"], SMALL);
        let (payloads, end) = read_all(&bytes, SMALL).await;
        assert_eq!(
            payloads,
            [b"one".to_vec(), vec![2], large, b"four".to_vec()]
        );
        assert_eq!(end, End::Lost);
    }

    // A frame that arrives a byte at a time is the same frame.
    #[tokio::test]
    async fn a_frame_in_pieces_is_read_whole() {
        let bytes = sealed(&[b"in pieces", b"and another"], SMALL);
        let (mut near, far) = duplex(1);
        let writer = tokio::spawn(async move {
            for byte in bytes {
                near.write_all(&[byte])
                    .await
                    .expect("read at the other end");
                tokio::task::yield_now().await;
            }
        });
        let mut reader = FrameReader::new(far, Opener::new(KEY, SMALL));
        assert_eq!(reader.next().await.expect("a frame"), b"in pieces");
        assert_eq!(reader.next().await.expect("a frame"), b"and another");
        writer.await.expect("written");
        assert_eq!(reader.next().await, Err(End::Lost));
    }

    // One bit changed anywhere in a frame's payload or tag is a tag that
    // does not verify, and nothing after it is read as a frame.
    #[tokio::test]
    async fn a_changed_frame_fails_its_tag() {
        let bytes = sealed(&[b"first", b"second"], SMALL);
        let first_len = LEN_LEN + b"first".len() + TAG_LEN;
        for at in LEN_LEN..first_len {
            let mut changed = bytes.clone();
            *changed.get_mut(at).expect("inside the frame") ^= 0x01;
            let (payloads, end) = read_all(&changed, SMALL).await;
            assert!(payloads.is_empty(), "byte {at}");
            assert_eq!(end, End::BadTag, "byte {at}");
        }
        // The second frame changed: the first is read.
        let mut changed = bytes.clone();
        *changed.last_mut().expect("not empty") ^= 0x80;
        let (payloads, end) = read_all(&changed, SMALL).await;
        assert_eq!(payloads, [b"first".to_vec()]);
        assert_eq!(end, End::BadTag);
    }

    // Frames out of their order fail their tags: the place of a frame in
    // the session is under its tag.
    #[tokio::test]
    async fn a_frame_out_of_its_place_fails_its_tag() {
        let bytes = sealed(&[b"one", b"two"], SMALL);
        let (first, second) = bytes.split_at(LEN_LEN + 3 + TAG_LEN);
        let swapped = [second, first].concat();
        assert_eq!(read_all(&swapped, SMALL).await, (vec![], End::BadTag));
        let twice = [first, first].concat();
        let (payloads, end) = read_all(&twice, SMALL).await;
        assert_eq!((payloads.len(), end), (1, End::BadTag));
    }

    // A length above the limit ends the session when its four bytes are
    // read: nothing that follows them is.
    #[tokio::test]
    async fn a_length_above_the_limit_is_refused_at_the_length() {
        let frame = sealed(&[&[0; SMALL + 1]], SMALL + 1);
        let (near, mut far) = duplex(4 * SMALL);
        far.write_all(&frame).await.expect("room for it");
        let mut reader = FrameReader::new(near, Opener::new(KEY, SMALL));
        assert_eq!(reader.next().await, Err(End::Lost));
        assert!(reader.body.is_empty(), "nothing was read after the length");

        // One byte fewer is a frame.
        let frame = sealed(&[&[0; SMALL]], SMALL);
        let (payloads, _) = read_all(&frame, SMALL).await;
        assert_eq!(payloads, [vec![0; SMALL]]);
    }

    // A peer that announces the largest frame and sends next to nothing
    // after the length has made the node hold next to nothing.
    #[tokio::test(start_paused = true)]
    async fn the_buffer_follows_what_arrives() {
        let limit = crate::wire::MAX_FRAME_PAYLOAD;
        let large = vec![0x11; limit];
        let bytes = sealed(&[&large], limit);
        let (near, mut far) = duplex(64);
        let mut reader = FrameReader::new(near, Opener::new(KEY, limit));

        // The length of the large frame, a few bytes, and no more.
        far.write_all(bytes.get(..LEN_LEN + 8).expect("longer"))
            .await
            .expect("room for it");
        let waiting = timeout(Duration::from_secs(50), reader.next()).await;
        assert!(waiting.is_err(), "the frame is not there yet");
        assert!(reader.body.capacity() < 1024, "{}", reader.body.capacity());
    }

    // The buffer a large frame was read into is not kept.
    #[tokio::test]
    async fn the_buffer_of_a_large_frame_is_given_back() {
        let limit = crate::wire::MAX_FRAME_PAYLOAD;
        let large = vec![0x11; limit];
        let bytes = sealed(&[&large, b"small", b"last"], limit);
        let mut reader = FrameReader::new(bytes.as_slice(), Opener::new(KEY, limit));
        assert_eq!(reader.next().await.expect("a frame").len(), limit);
        assert!(reader.body.capacity() >= limit);
        assert_eq!(reader.next().await.expect("a frame"), b"small");
        assert!(reader.body.capacity() <= KEPT_BODY_BYTES);
    }

    // A writer interrupted inside a frame, as a session's writer is when
    // the session is to be closed, finishes that frame before the Close:
    // the peer reads the frame and then the Close, not a Close inside a
    // frame, which would be a tag that fails.
    #[tokio::test(start_paused = true)]
    async fn a_close_comes_after_the_frame_being_written() {
        let payload = vec![0x77; 200];
        let (near, mut far) = duplex(16);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        writer.stage(&payload).expect("within the limit");
        // The pipe takes 16 bytes and nobody reads: the write is left.
        let left = timeout(Duration::from_secs(1), writer.finish_frame()).await;
        assert!(left.is_err());
        assert!(writer.in_a_frame());
        assert_eq!(writer.written, 16);

        let reading = tokio::spawn(async move {
            let mut bytes = Vec::new();
            far.read_to_end(&mut bytes).await.expect("until it closes");
            bytes
        });
        writer
            .say_close(CloseReason::Duplicate)
            .await
            .expect("written");
        assert!(!writer.in_a_frame());
        let bytes = reading.await.expect("read");
        let (payloads, end) = read_all(&bytes, SMALL).await;
        let close = close_payload(CloseReason::Duplicate).to_vec();
        assert_eq!(payloads, [payload, close]);
        assert_eq!(end, End::Lost, "and the connection is closed after it");
    }

    // A frame written whole is not written again by the Close.
    #[tokio::test]
    async fn a_close_after_a_whole_frame_repeats_nothing() {
        let (near, mut far) = duplex(1024);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        writer.stage(b"whole").expect("within the limit");
        writer.finish_frame().await.expect("written");
        writer
            .say_close(CloseReason::Violation)
            .await
            .expect("written");
        let mut bytes = Vec::new();
        far.read_to_end(&mut bytes).await.expect("until it closes");
        let (payloads, _) = read_all(&bytes, SMALL).await;
        let close = close_payload(CloseReason::Violation).to_vec();
        assert_eq!(payloads, [b"whole".to_vec(), close]);
    }

    // A payload above the limit is not staged, and nothing of it is
    // written.
    #[tokio::test]
    async fn a_payload_above_the_limit_is_not_staged() {
        let (near, mut far) = duplex(1024);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        assert!(writer.stage(&[0; SMALL + 1]).is_err());
        assert!(!writer.in_a_frame());
        writer.finish_frame().await.expect("nothing to write");
        drop(writer);
        let mut bytes = Vec::new();
        far.read_to_end(&mut bytes).await.expect("until it closes");
        assert!(bytes.is_empty());
    }

    proptest! {
        // No payload makes the reading of it panic, and only a payload
        // that is the encoding of a message is delivered as one.
        #[test]
        fn any_payload_is_read_without_a_panic(
            payload in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            if let Read::Deliver(message) = interpret(&payload) {
                prop_assert_eq!(payload_of(&message), payload);
            }
        }

        // The same for bytes that begin as a message does.
        #[test]
        fn any_change_to_a_message_is_read_without_a_panic(
            at in any::<prop::sample::Index>(),
            to in any::<u8>(),
            cut in any::<prop::sample::Index>(),
        ) {
            let mut payload = payload_of(&published(1, 0, b"some payload"));
            let at = at.index(payload.len());
            if let Some(byte) = payload.get_mut(at) {
                *byte = to;
            }
            payload.truncate(cut.index(payload.len() + 1));
            if let Read::Deliver(message) = interpret(&payload) {
                prop_assert_eq!(payload_of(&message), payload);
            }
        }

        // Whatever bytes arrive from somebody without the session's key,
        // no payload comes out of them. (How much is held for them is
        // held by `a_length_above_the_limit_is_refused_at_the_length` and
        // `the_buffer_follows_what_arrives`.)
        #[test]
        fn bytes_without_the_key_give_no_payload(
            bytes in proptest::collection::vec(any::<u8>(), 0..2048),
            announced in 0..=SMALL,
        ) {
            // As they are, and behind a length the reader accepts.
            let announced = u32::try_from(announced).expect("small");
            let framed = [announced.to_be_bytes().as_slice(), &bytes].concat();
            for stream in [&bytes, &framed] {
                let (payloads, end) = block_on(read_all(stream, SMALL));
                prop_assert!(payloads.is_empty());
                prop_assert!(matches!(end, End::Lost | End::BadTag));
            }
        }

        // What a writer wrote, in whatever pieces the connection took it,
        // a reader with the other key of the pair reads back.
        #[test]
        fn what_is_written_is_read(
            payloads in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 1..=SMALL),
                0..8,
            ),
            pipe in 1_usize..64,
        ) {
            let read = block_on(async {
                let (near, far) = duplex(pipe);
                let sent = payloads.clone();
                let writing = tokio::spawn(async move {
                    let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
                    for payload in sent {
                        writer.stage(&payload).expect("within the limit");
                        writer.finish_frame().await.expect("read at the other end");
                    }
                });
                let mut reader = FrameReader::new(far, Opener::new(KEY, SMALL));
                let mut read = Vec::new();
                while let Ok(payload) = reader.next().await {
                    read.push(payload.to_vec());
                }
                writing.await.expect("written");
                read
            });
            prop_assert_eq!(read, payloads);
        }
    }
}
