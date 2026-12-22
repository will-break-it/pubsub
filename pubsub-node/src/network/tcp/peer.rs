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
//! session's queues ([`Outbound`]), each bounded in frames and in bytes:
//! the link messages before the published messages, and those before the
//! messages of the recovery exchange. The published messages wait by
//! topic, and each topic has a pace ([`DataQueue`]); so have the requests
//! of the recovery exchange. The writer seals each frame when it writes
//! it, and gives a frame a bounded time to be written.
//!
//! What a peer may send in a given time is bounded for each class of
//! frame, on each session, by a count that fills again as time passes
//! ([`TokenBucket`]). A frame beyond it is not dropped: the reader holds
//! it, and reads nothing more, until the count allows it, so the peer's
//! sends back up behind it in the peer's own queues. An honest peer does
//! not come to that with its published messages and its requests: its
//! writer holds each back until this node may be expected to read it. A
//! Ping and a Pong count as link messages do. Two counts hold nothing back: a Ping
//! beyond what is answered is read and not answered, and a message of a
//! kind this code does not know, which is skipped, is a violation beyond
//! its count.
//!
//! A session that has written nothing for a time writes a Ping, and a
//! Ping is answered with a Pong. So a peer that is there is heard from,
//! and a session that waits longer than `dead_after` for a frame of its
//! peer is closed with `Close(Timeout)`.
//!
//! Neither loop waits for the other. The runtime stops a task that has
//! done so many operations without a wait, and a reader whose peer sends
//! without pause is stopped that way every time it runs; were the writer
//! held to the same count it would never write, and its deadline would
//! never pass. So the writer runs outside that count and keeps one of its
//! own: after so many frames it gives the task's turn back.
//!
//! A session delivers to the node only while it is the session the node
//! holds with its peer ([`Gate`]). The table of sessions
//! ([`manager`](super::manager)) decides that when the handshake has
//! completed, and again when another session with the same peer is
//! authenticated. From the moment a session's end is decided it delivers
//! nothing: what its reader had read and not delivered is given up.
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
//!   peer stays in its place (`Close(Duplicate)`), the node's state
//!   reported the peer (`Close(Violation)`), the peer let as many link
//!   messages wait as their queue holds or sent no frame for as long as
//!   a Ping has to be answered in (`Close(Timeout)`), the node holds as
//!   many sessions as it may and this one, of a peer it holds no link
//!   with, is not taken or gives way to another (`Close(Busy)`), the
//!   node has held no link with the peer for a while
//!   (`Close(Unlinked)`), or the node shuts down (`Close(Shutdown)`,
//!   after the link messages and the published messages that waited).
//! - The peer says `Close`: the session ends.
//!
//! A session that this node closes with a reason finishes the frame it
//! was writing, writes its Close, and then reads and discards until the
//! peer closes or a short time has passed, so that the Close is not lost
//! to a connection reset.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{watch, Notify};
use tokio::task::unconstrained;
use tokio::time::{sleep, timeout, timeout_at, Instant};

use super::admission::Source;
use super::data_queue::{DataQueue, DataTopic, NextData};
use super::dial::fresh_secret;
use super::frame::{
    close_payload, parse_payload, ping_payload, pong_payload, CloseReason, FrameError,
    FramePayload, Opener, Sealer, LEN_LEN,
};
use super::limits::{QueueBound, Rate, TokenBucket, TransportLimits};
use super::manager::Installed;
use super::session::{Hello, Responder, SessionKeys, FINISH_LEN, HELLO_LEN};
use super::Shared;
use crate::message::Message;
use crate::network::{Inbound, RoutingFrame, SessionFlow};
use crate::peer::PeerId;
use crate::recovery::STORED_OVERHEAD_BYTES;
use crate::wire::{self, convert, Decoded, FrameClass};

/// How much of the buffer a frame was read into is kept for the next one.
/// A larger frame is read into a larger buffer, which is given back.
const KEPT_BODY_BYTES: usize = 64 * 1024;

/// How many frames a session's writer writes before it gives the turn of
/// the session's task back to the runtime. The writer is not held to the
/// runtime's own count of operations, which its reader may use up, so it
/// keeps this one: a queue that is filled as fast as it is written does
/// not keep the task, and the thread it runs on, from everything else.
const FRAMES_PER_TURN: u32 = 32;

/// Which of a session's queues a frame waits in. The writer takes from
/// them in this order: every control frame before any data frame, every
/// data frame before any frame of the recovery exchange, and of those the
/// requests before the answers. A frame that has to wait for a pace is
/// passed over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    /// Link handshake messages. Few, small, and what a link depends on.
    Control,
    /// Published messages.
    Data,
    /// The requests of the recovery exchange.
    Request,
    /// Its answers.
    Answer,
}

impl Lane {
    /// The queue a message of `class` waits in.
    pub(super) fn of(class: FrameClass) -> Self {
        match class {
            FrameClass::Control => Self::Control,
            FrameClass::Data => Self::Data,
            FrameClass::RecoveryRequest => Self::Request,
            FrameClass::RecoveryResponse => Self::Answer,
        }
    }
}

/// Where a payload waits: in which queue, and of a published message
/// under which topic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) lane: Lane,
    pub(crate) topic: Option<Arc<DataTopic>>,
}

impl From<Lane> for Route {
    fn from(lane: Lane) -> Self {
        Self { lane, topic: None }
    }
}

/// What became of a payload offered to a session's queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Offered {
    /// It waits to be written. To make room for it, `evicted` frames of
    /// its queue were dropped: only the data queue does that.
    Queued {
        /// How many frames were dropped for it.
        evicted: usize,
    },
    /// Its queue has no room and keeps what it holds: the payload is
    /// dropped. The queues of the recovery exchange do that.
    Refused,
    /// The control queue has no room: the peer is not reading. The payload
    /// is dropped, and the session is one to close.
    NotReading,
}

/// One queue of payloads, oldest first.
#[derive(Default)]
struct Queue {
    frames: VecDeque<Vec<u8>>,
    /// The bytes of the payloads that wait.
    bytes: usize,
}

impl Queue {
    /// Whether `len` more bytes in one more frame are within `bound`.
    fn has_room(&self, len: usize, bound: QueueBound) -> bool {
        self.frames.len() < bound.frames
            && self
                .bytes
                .checked_add(len)
                .is_some_and(|bytes| bytes <= bound.bytes)
    }

    fn push(&mut self, payload: Vec<u8>) {
        self.bytes = self.bytes.saturating_add(payload.len());
        self.frames.push_back(payload);
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let payload = self.frames.pop_front()?;
        self.bytes = self.bytes.saturating_sub(payload.len());
        Some(payload)
    }
}

/// The queues, in the order the writer takes from them.
#[derive(Default)]
struct Lanes {
    control: Queue,
    data: DataQueue,
    requests: Queue,
    answers: Queue,
    /// What the node may still ask the peer for now. `None` as long as it
    /// asked for nothing on the session.
    asking: Option<TokenBucket>,
}

impl Lanes {
    /// Whether `len` more bytes in one more frame of the recovery exchange
    /// are within `bound`, which its two queues have together.
    fn recovery_has_room(&self, len: usize, bound: QueueBound) -> bool {
        let left = QueueBound {
            frames: bound.frames.saturating_sub(self.answers.frames.len()),
            bytes: bound.bytes.saturating_sub(self.answers.bytes),
        };
        self.requests.has_room(len, left)
    }

    /// The next frame of the recovery exchange, or how long it has to wait.
    ///
    /// A request waits until the peer may be expected to read it: the peer
    /// reads so many in a time, and while one more waits there it reads
    /// nothing else of the session. How many the node does not know, and
    /// reckons with what it reads itself
    /// ([`recovery_request_in`](TransportLimits::recovery_request_in)).
    /// Meanwhile an answer goes. Either is written only if the node may
    /// write so many bytes of the exchange now, over all its sessions
    /// ([`Shared::pace_recovery`]).
    fn take_recovery(&mut self, shared: &Shared, now_ms: u64) -> Next {
        let mut asking = None;
        let mut until_asked = None;
        if !self.requests.frames.is_empty() {
            let rate = shared.limits.recovery_request_in;
            let pace = self
                .asking
                .get_or_insert_with(|| TokenBucket::new(rate, now_ms));
            match pace.wait(1, now_ms) {
                0 => asking = Some(pace),
                wait => until_asked = Some(wait),
            }
        }
        let queue = if asking.is_some() {
            &mut self.requests
        } else {
            &mut self.answers
        };
        let Some(len) = queue.frames.front().map(Vec::len) else {
            return until_asked.map_or(Next::Nothing, Next::Paced);
        };
        if let Err(wait) = shared.pace_recovery(len) {
            return Next::Paced(until_asked.map_or(wait, |asked: u64| asked.min(wait)));
        }
        if let Some(pace) = asking {
            // One is there: the look above said so.
            let _ = pace.take(1, now_ms);
        }
        queue.pop().map_or(Next::Nothing, Next::Payload)
    }
}

/// The frames that wait to be written on one session, in queues that are
/// each bounded in frames and in bytes, and each with its own answer to a
/// frame it has no room for.
///
/// - **Control**: the session is closed. A link handshake that is dropped
///   leaves a link one end holds and the other does not, so no control
///   frame is ever dropped to make room, for another control frame or for
///   anything else; a peer that lets so many of them wait is not reading.
/// - **Data**: the oldest frame of the topic that has the most of what ran
///   out is dropped ([`DataQueue`]). A published message that arrives
///   tells its receiver which messages of the stream came before it, and
///   the receiver asks for those it lacks; a message that never arrives
///   tells nothing. So the queue keeps the newest.
/// - **Request** and **Answer**, which have one bound together: the frame
///   offered is dropped. An answer is to a request the peer still waits
///   on, oldest first.
///
/// The table of sessions offers to the queues and the session's writer
/// takes from them; neither waits on the other while it holds the queues.
pub(super) struct Outbound {
    lanes: Mutex<Lanes>,
    /// Wakes the writer when a payload was queued.
    queued: Notify,
    /// The moment the pace of the topics takes its time from.
    since: Instant,
}

impl Outbound {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            lanes: Mutex::new(Lanes::default()),
            queued: Notify::new(),
            since: Instant::now(),
        })
    }

    fn lanes(&self) -> MutexGuard<'_, Lanes> {
        // Nothing panics while it holds the queues.
        self.lanes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Offers `payload` to the queue `route` names, which holds no more
    /// than `bound`. Never waits.
    pub(super) fn offer(
        &self,
        route: impl Into<Route>,
        payload: Vec<u8>,
        bound: QueueBound,
    ) -> Offered {
        let Route { lane, topic } = route.into();
        let now_ms = self.now_ms();
        let mut lanes = self.lanes();
        let mut evicted = 0usize;
        match lane {
            Lane::Control if !lanes.control.has_room(payload.len(), bound) => {
                return Offered::NotReading;
            }
            Lane::Request | Lane::Answer if !lanes.recovery_has_room(payload.len(), bound) => {
                return Offered::Refused;
            }
            Lane::Control => lanes.control.push(payload),
            Lane::Request => lanes.requests.push(payload),
            Lane::Answer => lanes.answers.push(payload),
            // An empty data queue takes the payload whatever the bound says:
            // the bound has room for one frame of the largest size.
            Lane::Data => evicted = lanes.data.push(topic, payload, bound, now_ms),
        }
        drop(lanes);
        self.queued.notify_one();
        Offered::Queued { evicted }
    }

    /// The next payload to write, if one waits: a control frame before a
    /// data frame, a data frame before one of the recovery exchange.
    ///
    /// With `paced_by` each topic waits for its pace ([`DataQueue`]), and
    /// a frame of the recovery exchange for its own
    /// ([`Lanes::take_recovery`]). Without it the session is closing: it
    /// writes what waits of the first two, and leaves the last.
    fn take(&self, paced_by: Option<&Shared>) -> Next {
        let now_ms = self.now_ms();
        let mut lanes = self.lanes();
        if let Some(payload) = lanes.control.pop() {
            return Next::Payload(payload);
        }
        let data = match lanes.data.take(now_ms, paced_by.is_some()) {
            NextData::Payload(payload) => return Next::Payload(payload),
            NextData::Nothing => Next::Nothing,
            NextData::Paced(wait) => Next::Paced(wait),
        };
        let Some(shared) = paced_by else {
            return data;
        };
        match (lanes.take_recovery(shared, now_ms), data) {
            (Next::Nothing, data) => data,
            (Next::Paced(wait), Next::Paced(topic)) => Next::Paced(wait.min(topic)),
            (recovery, _) => recovery,
        }
    }

    /// The next payload to write, when there is one. A caller that stops
    /// waiting has taken nothing.
    ///
    /// A published message that has to wait for its topic's pace, and a
    /// frame of the recovery exchange that has to wait for its own, holds
    /// nothing else up: a link message or a published message queued
    /// meanwhile is taken at once.
    async fn next(&self, shared: &Shared) -> Vec<u8> {
        loop {
            match self.take(Some(shared)) {
                Next::Payload(payload) => return payload,
                // A payload queued between the look and this wait left
                // its permit: the wait returns at once.
                Next::Nothing => self.queued.notified().await,
                Next::Paced(wait) => {
                    let pace = Duration::from_millis(wait.max(1));
                    let _ = timeout(pace, self.queued.notified()).await;
                }
            }
        }
    }

    /// Takes every payload out, each with its queue: the control frames
    /// first, then the data frames, topic by topic, then the requests and
    /// the answers of the recovery exchange, each queue oldest first.
    pub(super) fn drain(&self) -> Vec<(Route, Vec<u8>)> {
        let mut lanes = self.lanes();
        let Lanes {
            control,
            mut data,
            requests,
            answers,
            asking: _,
        } = std::mem::take(&mut *lanes);
        drop(lanes);
        let of = |queue: Queue, lane: Lane| {
            let frames = queue.frames.into_iter();
            frames.map(move |payload| (Route::from(lane), payload))
        };
        let published = data.drain().into_iter().map(|(topic, payload)| {
            let lane = Lane::Data;
            (Route { lane, topic }, payload)
        });
        of(control, Lane::Control)
            .chain(published)
            .chain(of(requests, Lane::Request))
            .chain(of(answers, Lane::Answer))
            .collect()
    }

    /// How many payloads wait in the queue of `lane`, and their bytes.
    #[cfg(test)]
    pub(super) fn waiting(&self, lane: Lane) -> (usize, usize) {
        let lanes = self.lanes();
        let of = |queue: &Queue| (queue.frames.len(), queue.bytes);
        match lane {
            Lane::Control => of(&lanes.control),
            Lane::Data => lanes.data.waiting(),
            Lane::Request => of(&lanes.requests),
            Lane::Answer => of(&lanes.answers),
        }
    }
}

/// What a session's writer finds in its queues.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// A payload to write.
    Payload(Vec<u8>),
    /// Nothing waits.
    Nothing,
    /// Only frames wait that have to wait for a pace, and the first of
    /// them may be written in so many milliseconds.
    Paced(u64),
}

/// What this node has decided about a session it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decision {
    /// Nothing: the session goes on.
    Open,
    /// The session is closed, with this reason said to the peer.
    Close(CloseReason),
    /// The node is shutting down: the session writes the control and the
    /// data frames that wait, until this moment at the latest, says
    /// `Close(Shutdown)` and ends. It delivers nothing more.
    Flush(Instant),
}

/// Whether a session is the one the node holds with its peer, as the
/// session's reader and the table of sessions both see it.
///
/// A frame goes into the node's mailbox only through here, and only while
/// the session is held; the word that the session ended goes in through
/// here too, at the moment the session stops being held. Both under one
/// lock, so the mailbox has every frame of a session before the word that
/// it ended and none after it.
#[derive(Default)]
pub(super) struct Gate {
    held: Mutex<bool>,
}

/// What became of a frame a reader had for the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivered {
    /// It is in the node's mailbox.
    Yes,
    /// The session is not the one the node holds with the peer, or not any
    /// more: the frame is given up.
    NotHeld,
    /// The node is gone.
    NodeGone,
}

impl Gate {
    fn held(&self) -> MutexGuard<'_, bool> {
        // Nothing panics while it holds the gate.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The session is the one the node holds with its peer from now on.
    pub(super) fn open(&self) {
        *self.held() = true;
    }

    /// The session is not held any more. If it was, `say` runs before any
    /// reader can look at the gate again: the table puts the word that the
    /// session ended in the mailbox there. `false` when it was not held.
    pub(super) fn close(&self, say: impl FnOnce()) -> bool {
        let mut held = self.held();
        let was_held = std::mem::replace(&mut *held, false);
        if was_held {
            say();
        }
        was_held
    }

    /// Puts `frame` in the node's mailbox if the session is held.
    fn deliver(&self, shared: &Shared, frame: RoutingFrame) -> Delivered {
        let held = self.held();
        if !*held {
            return Delivered::NotHeld;
        }
        if shared.deliver(Inbound::Frame(frame)) {
            Delivered::Yes
        } else {
            Delivered::NodeGone
        }
    }
}

/// What the table of sessions holds of one session: where to offer frames
/// for it, how to have it closed, and the gate its frames are delivered
/// through.
pub(super) struct SessionHandle {
    /// The session's number, unique within the transport.
    pub(super) number: u64,
    /// Whether this node opened the session's connection.
    pub(super) dialled: bool,
    /// Where the connection came from, of a session the peer opened.
    pub(super) source: Option<Source>,
    /// When its handshake completed.
    pub(super) established: Instant,
    /// When a protocol message was last delivered from it or offered to
    /// it, as the transport's counts read the time.
    pub(super) activity: Arc<AtomicU64>,
    /// The frames that wait to be written on it.
    pub(super) outbound: Arc<Outbound>,
    /// Whether it is the session the node holds with its peer.
    pub(super) gate: Arc<Gate>,
    /// What this node has decided about the session.
    decision: watch::Sender<Decision>,
}

impl SessionHandle {
    /// Has the session closed, with `reason` said to the peer. The first
    /// reason given stands; a session that was flushing is closed.
    /// `false` when the session was being closed already.
    pub(super) fn close(&self, reason: CloseReason) -> bool {
        self.decision.send_if_modified(|decided| {
            if matches!(decided, Decision::Close(_)) {
                return false;
            }
            *decided = Decision::Close(reason);
            true
        })
    }

    /// Has the session write what waits, until `until` at the latest, and
    /// close with `Close(Shutdown)`. A session that is being closed for a
    /// reason of its own is left to it.
    pub(super) fn flush(&self, until: Instant) {
        self.decision.send_if_modified(|decided| {
            if *decided != Decision::Open {
                return false;
            }
            *decided = Decision::Flush(until);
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
    /// The node is shutting down, and the session wrote what waited.
    Flushed,
    /// The session is not the one the node holds with the peer any more:
    /// the table of sessions gave it up, and says why.
    NotHeld,
    /// The node the frames are delivered to is gone.
    NodeGone,
}

/// What an opened frame asks of the session.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// A protocol message for the node, of this class.
    Deliver(FrameClass, Message),
    /// A protocol message of a kind this code does not know: skipped.
    UnknownKind,
    /// A Ping, to answer with a Pong that repeats this nonce.
    Ping(u64),
    /// A Pong. It asks for nothing: that it arrived is all it says.
    Pong,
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
        Ok(FramePayload::Ping(nonce)) => Read::Ping(nonce),
        Ok(FramePayload::Pong(_)) => Read::Pong,
        Ok(FramePayload::Close(_)) => Read::Close,
        Ok(FramePayload::Protocol(bytes)) => match wire::decode(bytes) {
            Err(_) => Read::Violation,
            Ok(Decoded::UnknownKind(_)) => Read::UnknownKind,
            Ok(Decoded::Message(message)) => {
                let class = message.class();
                match convert::from_wire(message) {
                    Ok(message) => Read::Deliver(class, message),
                    Err(_) => Read::Violation,
                }
            }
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

/// What the peer of one session may send in a given time, by class.
struct Allowance {
    /// The moment the counts take their time from.
    since: Instant,
    control: TokenBucket,
    data_frames: TokenBucket,
    data_bytes: TokenBucket,
    requests: TokenBucket,
    responses: TokenBucket,
    response_bytes: TokenBucket,
    pings: TokenBucket,
    unknown_kinds: TokenBucket,
    /// When the node was last asked which topics the session carries.
    asked_ms: Option<u64>,
}

/// How often a session asks the node which topics it carries, while
/// published messages arrive on it, in milliseconds.
const FLOW_EVERY_MS: u64 = 1_000;

/// What a peer may send of published messages on a session that carries
/// topics whose budgets add up to `flow`: half as much again, so that a
/// peer that writes each topic at its rate is never held up, and never
/// less than the limits say. In frames, and in bytes.
fn data_allowance(limits: &TransportLimits, flow: SessionFlow) -> (Rate, Rate) {
    let half_more = |n: u64| n.saturating_add(n / 2);
    let at_least = |least: Rate, burst: u64, refill: u64| {
        // The topics' rates are a second's: with a limit over another
        // time they are counted over that.
        let per = u64::try_from(least.per.as_millis()).unwrap_or(u64::MAX);
        let refill = refill.saturating_mul(per) / 1_000;
        Rate {
            burst: least.burst.max(burst),
            refill: least.refill.max(refill),
            per: least.per,
        }
    };
    let (burst, rate) = (half_more(flow.burst), half_more(flow.rate));
    // A message costs so many bytes of its topic's rate at the least.
    let messages = |bytes: u64| bytes / STORED_OVERHEAD_BYTES;
    (
        at_least(limits.data_in_frames, messages(burst), messages(rate)),
        at_least(limits.data_in_bytes, burst, rate),
    )
}

impl Allowance {
    /// Everything a session may be sent at once, from now.
    fn new(limits: &TransportLimits) -> Self {
        let full = |rate| TokenBucket::new(rate, 0);
        Self {
            since: Instant::now(),
            control: full(limits.control_in),
            data_frames: full(limits.data_in_frames),
            data_bytes: full(limits.data_in_bytes),
            requests: full(limits.recovery_request_in),
            responses: full(limits.recovery_response_in_frames),
            response_bytes: full(limits.recovery_response_in_bytes),
            pings: full(limits.ping_in),
            unknown_kinds: full(limits.unknown_kind_in),
            asked_ms: None,
        }
    }

    /// The time, as the counts read it.
    fn now(&self) -> u64 {
        u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Has the allowance for published messages follow the topics the
    /// session carries now, as the node says. The node is asked once in
    /// [`FLOW_EVERY_MS`] at most.
    fn follow_topics(&mut self, shared: &Shared, peer: &PeerId) {
        let now = self.now();
        let asked = self.asked_ms;
        if asked.is_some_and(|asked| now.saturating_sub(asked) < FLOW_EVERY_MS) {
            return;
        }
        self.asked_ms = Some(now);
        let flow = shared.policy().and_then(|policy| policy.session_flow(peer));
        let (frames, bytes) = data_allowance(&shared.limits, flow.unwrap_or_default());
        self.data_frames.become_of(frames, now);
        self.data_bytes.become_of(bytes, now);
    }

    /// Takes `n` of `bucket` when it has as many, and waits until then.
    /// `true` when it waited.
    async fn wait_for(since: Instant, bucket: &mut TokenBucket, n: u64) -> bool {
        let mut waited = false;
        loop {
            let now = u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX);
            let Err(wait) = bucket.take(n, now) else {
                return waited;
            };
            waited = true;
            // A refusal names a wait of a millisecond at least; were it
            // ever none, this loop would still let the clock move.
            sleep(Duration::from_millis(wait.max(1))).await;
        }
    }

    /// Returns when the peer may have sent a message of `class` and of
    /// `len` bytes: at once if it may, and if not when enough time has
    /// passed. `true` when it waited.
    async fn admit(&mut self, class: FrameClass, len: u64) -> bool {
        let since = self.since;
        match class {
            FrameClass::Control => Self::wait_for(since, &mut self.control, 1).await,
            FrameClass::Data => {
                let frames = Self::wait_for(since, &mut self.data_frames, 1).await;
                let bytes = Self::wait_for(since, &mut self.data_bytes, len).await;
                frames || bytes
            }
            FrameClass::RecoveryRequest => Self::wait_for(since, &mut self.requests, 1).await,
            FrameClass::RecoveryResponse => {
                let frames = Self::wait_for(since, &mut self.responses, 1).await;
                let bytes = Self::wait_for(since, &mut self.response_bytes, len).await;
                frames || bytes
            }
        }
    }
}

/// The reader's loop: frames off the connection, and the protocol messages
/// among them to the node, under the identity the session authenticated.
///
/// A frame of the peer has to come within `dead_after` of the one before
/// it, the whole of it: if none does the session is closed with
/// `Close(Timeout)`. The time counts only while the reader waits for the
/// peer.
///
/// Each message is counted against what the peer may send of its class
/// ([`Allowance`]), and one beyond that waits here until it may pass; the
/// reader reads nothing meanwhile. A Ping and a Pong count as link
/// messages do. A Ping is answered with a Pong on `outbound`, ahead of
/// the published messages, unless the peer sent more Pings than are
/// answered or as many link messages wait as their queue holds.
///
/// Before it delivers a message the reader takes a place in the node's
/// window, and while it waits for one it reads nothing: the peer's sends
/// back up behind it. A reader that is dropped while it waits has taken no
/// place and delivers nothing.
///
/// A message goes to the node through the session's gate: a reader whose
/// session stopped being the one the node holds while it waited for a
/// place gives the place back, and the message up.
async fn read_frames<R: AsyncRead + Unpin>(
    reader: &mut FrameReader<R>,
    shared: &Shared,
    peer: &PeerId,
    gate: &Gate,
    outbound: &Outbound,
    activity: &AtomicU64,
) -> End {
    let mut allowance = Allowance::new(&shared.limits);
    loop {
        let Ok(frame) = timeout(shared.limits.dead_after, reader.next()).await else {
            shared.stats.sessions_timed_out.add();
            return End::Closing(CloseReason::Timeout);
        };
        let (len, read) = match frame {
            Err(end) => return end,
            Ok(payload) => (payload.len(), interpret(payload)),
        };
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        let (class, message) = match read {
            Read::Violation => return End::Violation,
            Read::Close => return End::ClosedByPeer,
            Read::Pong => {
                if allowance.admit(FrameClass::Control, len).await {
                    shared.stats.frames_delayed_inbound.add();
                }
                continue;
            }
            Read::Ping(nonce) => {
                if allowance.admit(FrameClass::Control, len).await {
                    shared.stats.frames_delayed_inbound.add();
                }
                if allowance.pings.take(1, allowance.now()).is_ok() {
                    let pong = pong_payload(nonce).to_vec();
                    let bound = shared.limits.control_queue;
                    if let Offered::Queued { .. } = outbound.offer(Lane::Control, pong, bound) {
                        shared.stats.pongs_sent.add();
                    }
                }
                continue;
            }
            Read::UnknownKind => {
                shared.stats.unknown_kind_frames.add();
                // Its bytes count as those of a published message, and it
                // waits as one would.
                let since = allowance.since;
                if Allowance::wait_for(since, &mut allowance.data_bytes, len).await {
                    shared.stats.frames_delayed_inbound.add();
                }
                if allowance.unknown_kinds.take(1, allowance.now()).is_err() {
                    return End::Violation;
                }
                continue;
            }
            Read::Deliver(class, message) => (class, message),
        };
        if class == FrameClass::Data {
            allowance.follow_topics(shared, peer);
        }
        if allowance.admit(class, len).await {
            shared.stats.frames_delayed_inbound.add();
        }
        shared.window.admit().await;
        let frame = RoutingFrame {
            from: peer.clone(),
            message,
        };
        let end = match gate.deliver(shared, frame) {
            Delivered::Yes => {
                shared.stats.frames_in.add();
                activity.store(shared.now_ms(), Ordering::Relaxed);
                continue;
            }
            Delivered::NotHeld => End::NotHeld,
            Delivered::NodeGone => End::NodeGone,
        };
        // Nobody will apply the frame and give its place back.
        shared.window.release_one();
        return end;
    }
}

/// Why a session's writer stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stopped {
    /// A frame was not written: the connection failed, the frame was not
    /// taken within the time a frame is given, or it could not be sealed.
    NotWritten,
    /// Asked to write what waits and no more, it has: no control frame
    /// and no data frame waits.
    Flushed,
}

/// What the writer does when no frame waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writing {
    /// It waits for the next one.
    On,
    /// It stops: the node is shutting down. The frames of the recovery
    /// exchange are left where they are, since nobody will be there for
    /// what they ask or answer.
    Out,
}

/// The writer's loop: payloads off the session's queues, the control
/// frames first, each sealed when its turn comes and written within the
/// time a frame is given. When it has waited `ping_after` for a payload
/// it writes a Ping.
///
/// Meant to run outside the runtime's count of operations (the module's
/// text says why): after [`FRAMES_PER_TURN`] frames it gives the turn
/// back.
async fn write_frames<W: AsyncWrite + Unpin>(
    writer: &mut FrameWriter<W>,
    outbound: &Outbound,
    shared: &Shared,
    writing: Writing,
) -> Stopped {
    let mut this_turn = 0u32;
    let mut pings = 0u64;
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
        let payload = match writing {
            Writing::On => {
                let waited = timeout(shared.limits.ping_after, outbound.next(shared)).await;
                waited.unwrap_or_else(|_| {
                    // Nothing to write for that long: the peer is told
                    // that this node is there, and asked to say as much.
                    shared.stats.pings_sent.add();
                    pings = pings.wrapping_add(1);
                    ping_payload(pings).to_vec()
                })
            }
            Writing::Out => match outbound.take(None) {
                Next::Payload(payload) => payload,
                Next::Nothing | Next::Paced(_) => return Stopped::Flushed,
            },
        };
        if writer.stage(&payload).is_err() {
            // A payload the peer's reader would refuse, or the end of the
            // sequence numbers: nothing more can be written.
            return Stopped::NotWritten;
        }
    }
}

/// Waits until this node has decided about the session, and returns what.
/// `None` when the session's handle is gone without a decision.
async fn decided(decision: &mut watch::Receiver<Decision>) -> Option<Decision> {
    let decided = decision
        .wait_for(|decided| *decided != Decision::Open)
        .await
        .ok()?;
    Some(*decided)
}

/// One more thing of the transport that a shutdown waits for: a dial, or
/// a session. Counted from when it is made to when it is dropped, however
/// the task that holds it ends.
///
/// A session's is made by its task. A dial's is made where the dial is
/// asked for and kept by the table of sessions, since the task of a dial
/// first runs some time after that: a shutdown that began in between
/// would find nothing to wait for, with a frame waiting for that dial.
///
/// It holds the count and not the transport, so the table can keep one.
pub(super) struct Running(Arc<watch::Sender<usize>>);

impl Running {
    pub(super) fn new(shared: &Shared) -> Self {
        shared.running.send_modify(|running| {
            *running = running.saturating_add(1);
        });
        Self(Arc::clone(&shared.running))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.send_modify(|running| {
            *running = running.saturating_sub(1);
        });
    }
}

/// What the node makes of a session whose handshake completed: one with a
/// peer that is left alone after a violation is dropped, and of every
/// other the table of sessions decides.
fn take_or_drop(shared: &Shared, peer: &PeerId, session: SessionHandle) -> Installed {
    shared.install(peer, session)
}

/// Runs the session that a completed handshake gave, until it ends.
///
/// `source` is where the connection came from, of one the peer opened,
/// and nothing for one this node dialled. A session with a peer that is
/// left alone after a violation is closed without a word. Otherwise the
/// table of sessions decides whether the node holds it
/// ([`Shared::install`](super::Shared)): beside a session it already holds
/// with `peer`, one of the two goes, and a session that would be one
/// more than the node may hold makes room for itself or is not taken. A
/// session the node does not take is told why (`Close(Duplicate)`,
/// `Close(Busy)`), or closed without a word, and delivers nothing; one
/// that it takes writes first the frames that waited for it, on the
/// session it replaced or for a dial.
///
/// A session the node does not hold, or holds no more, is in no count of
/// sessions, so only so many of them at once take the time to say why
/// they close ([`max_closing_sessions`](TransportLimits)); one beyond is
/// closed without a word.
///
/// When it ends, a session the node held stops being held, and the node is
/// told that the session with `peer` ended, after every frame the session
/// delivered and before any frame of a session that follows it.
pub(super) async fn run_session<S>(
    shared: Arc<Shared>,
    peer: PeerId,
    source: Option<Source>,
    stream: S,
    keys: SessionKeys,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _running = Running::new(&shared);
    let dialled = source.is_none();
    let limit = shared.limits.max_frame_payload;
    let (read_half, write_half): (ReadHalf<S>, WriteHalf<S>) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half, Opener::new(keys.recv, limit));
    let mut writer = FrameWriter::new(write_half, Sealer::new(keys.send, limit));
    let session = hex::encode(keys.session_id);
    // The two keys are with the opener and the sealer; this copy of them
    // is overwritten here.
    drop(keys);

    let outbound = Outbound::new();
    let gate = Arc::new(Gate::default());
    let (decision, mut decision_made) = watch::channel(Decision::Open);
    let number = shared.next_session_number();
    let activity = Arc::new(AtomicU64::new(shared.now_ms()));
    let handle = SessionHandle {
        number,
        dialled,
        source,
        established: Instant::now(),
        activity: Arc::clone(&activity),
        outbound: Arc::clone(&outbound),
        gate: Arc::clone(&gate),
        decision,
    };
    let installed = take_or_drop(&shared, &peer, handle);
    shared.stats.sessions_established.add();
    // At info, this and the session's end: an identity opens only so
    // many sessions in a time, so one peer cannot fill the log with them.
    tracing::info!(
        target: "pubsub_node::network::tcp",
        peer = %peer,
        session,
        dialled,
        held = installed == Installed::Held,
        "session.established",
    );

    let mut end = match installed {
        // Not the node's session with the peer: nothing is read from it
        // and nothing is written on it but the reason.
        Installed::Refused(reason) => End::Closing(reason),
        // Nor this one, and nothing is said on it.
        Installed::Dropped => End::Lost,
        Installed::Held => {
            // The writer outside the runtime's count of operations: the
            // reader, which is asked first, may have used all of it.
            let writing = write_frames(&mut writer, &outbound, &shared, Writing::On);
            tokio::select! {
                biased;
                decided = decided(&mut decision_made) => match decided {
                    Some(Decision::Close(reason)) => End::Closing(reason),
                    Some(Decision::Flush(_)) => End::Flushed,
                    Some(Decision::Open) | None => End::Lost,
                },
                end = read_frames(&mut reader, &shared, &peer, &gate, &outbound, &activity) => end,
                _ = unconstrained(writing) => End::Lost,
            }
        }
    };
    // The reader is dropped: from here on the session delivers nothing.
    let decided = *decision_made.borrow();
    if end == End::NotHeld {
        // The table gave the session up, and has said why by now.
        end = match decided {
            Decision::Close(reason) => End::Closing(reason),
            Decision::Open | Decision::Flush(_) => End::Lost,
        };
    }
    // What a session that closes itself has to say, and until when it may
    // take to say it. A peer that reads nothing, or never closes in turn,
    // is left at that moment.
    let mut say_by = deadline(Instant::now(), shared.limits.close_drain);
    if let (End::Flushed, Decision::Flush(until)) = (end, decided) {
        // The node is shutting down: what waits is written first, all of
        // it within the time the shutdown has.
        say_by = until;
        let flushing = write_frames(&mut writer, &outbound, &shared, Writing::Out);
        if timeout_at(until, unconstrained(flushing)).await != Ok(Stopped::Flushed) {
            end = End::Lost;
        }
    }

    // From here on a message for the peer starts a dial and does not wait
    // behind a session that is over, and the node is told that the session
    // ended, if it was still the one the node held. What waited behind it
    // is lost with it, unless another session took its place and its
    // frames with it.
    // Whether the peer ended it, or the loss of the connection did: a
    // session this node closed, and one that ended on a tag that failed,
    // is held against nobody.
    let by_the_peer = matches!(end, End::Lost | End::ClosedByPeer);
    if end == End::Violation {
        // What the session's reader found, before the session stops being
        // held: no session of the peer is taken in between. What the
        // node's state reported started its own.
        shared.violated(&peer, source);
    }
    let unwritten = shared.session_ended(&peer, number, by_the_peer);
    let said = match end {
        End::Violation => Some(CloseReason::Violation),
        End::Closing(reason) => Some(reason),
        End::Flushed => Some(CloseReason::Shutdown),
        End::Lost | End::BadTag | End::ClosedByPeer | End::NotHeld | End::NodeGone => None,
    };
    if end == End::BadTag {
        shared.stats.tag_failures.add();
    }
    if said == Some(CloseReason::Violation) {
        shared.stats.violations.add();
    }
    if let Some(reason) = said {
        part(&shared, &mut reader, &mut writer, reason, say_by).await;
    }
    shared.stats.sessions_closed.add();
    tracing::info!(
        target: "pubsub_node::network::tcp",
        peer = %peer,
        session,
        end = ?end,
        unwritten,
        "session.closed",
    );
}

/// Says `reason` on a session that is over for the node, and waits to see
/// the peer close in turn, all of it by `by` at the latest.
///
/// A session that says it is a duplicate or that the node is busy is one
/// the node does not hold, or holds no more: it is in no count of
/// sessions, and a peer can cause as many as it completes handshakes. So
/// only so many of them at once take that time
/// ([`max_closing_sessions`](TransportLimits::max_closing_sessions)), and
/// one beyond says nothing: its connection is closed where it is.
async fn part<R, W>(
    shared: &Shared,
    reader: &mut FrameReader<R>,
    writer: &mut FrameWriter<W>,
    reason: CloseReason,
    by: Instant,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let outside = matches!(reason, CloseReason::Duplicate | CloseReason::Busy);
    let place = if outside {
        let Ok(place) = shared.partings.try_acquire() else {
            return;
        };
        Some(place)
    } else {
        None
    };
    let parting = async {
        if writer.say_close(reason).await.is_ok() {
            reader.discard_until_end().await;
        }
    };
    let _ = timeout_at(by, parting).await;
    drop(place);
}

/// As long as a deadline is when it was set too long for the clock to
/// count to: thirty years, which no connection waits.
const NO_DEADLINE: Duration = Duration::from_secs(30 * 365 * 86_400);

/// The moment `after` has passed since `from`.
///
/// A time too long to be a moment of the clock is no deadline, and is
/// read as [`NO_DEADLINE`]: the largest duration there is asks for none,
/// here as where the runtime's own timeout takes a duration.
pub(super) fn deadline(from: Instant, after: Duration) -> Instant {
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
    /// The identity the Hello claims is registered, and a session with it
    /// has no use to the node: it shares no topic with the node on which
    /// the pair passes the gate, and the node holds no link with it.
    Inadmissible,
    /// The identity the Hello claims is left alone after a violation.
    CoolingOff,
    /// The Reply could not be made or written, or the Finish did not
    /// arrive in time.
    NoFinish,
    /// The Finish does not prove the identity the Hello claimed.
    NotProven,
    /// The identity proved itself, and has opened more sessions than an
    /// identity may in the time.
    TooOften,
    /// The connection lost its place among the handshakes under way to a
    /// newer one.
    Evicted,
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
/// 3. The identity claimed is parsed as a key, and must be registered and
///    not be left alone after a violation; and, once the node has given
///    its answers about its peers, a session with it must have a use to
///    the node ([`SessionPolicy`](crate::network::SessionPolicy)). Then
///    the connection, which has the place `place` among the handshakes
///    under way, claims the identity there: of the connections of one
///    source that claim one identity only so many are answered at once,
///    and a connection from elsewhere is not touched by it.
/// 4. One ephemeral key, one signature, and the Reply.
/// 5. Exactly 64 bytes within the deadline of the handshake, counted from
///    `accepted`; the signature must verify under the identity claimed.
/// 6. Only then the Diffie–Hellman value and the keys.
/// 7. An identity that proved itself opens so many sessions in a time
///    and no more.
///
/// The identity a Hello claims is a claim. Nothing here looks at, or
/// changes, what the node holds for that identity: a session it has, or a
/// dial of its own that is under way.
pub(super) async fn accept_session<S>(
    shared: &Shared,
    stream: &mut S,
    accepted: Instant,
    place: u64,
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
    if shared.is_cooling(&initiator) {
        return Err(Refused::CoolingOff);
    }
    // Until the node has given its answers, registration is all that is
    // asked.
    if let Some(policy) = shared.policy() {
        if !policy.admissible(&initiator) {
            return Err(Refused::Inadmissible);
        }
    }
    shared.claim(place, &initiator);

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
    if !shared.session_in_rate(&initiator) {
        return Err(Refused::TooOften);
    }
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
    use super::super::limits::Rate;
    use super::super::tests::{
        catch_up, caught_up, identity, link_message, payload_of, published, shared_of_a_node,
        shared_of_no_transport, shared_with,
    };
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

    const QUEUED: Offered = Offered::Queued { evicted: 0 };

    // The published messages a session may bring follow the topics it
    // carries, and are never fewer than the limits say.
    #[test]
    fn the_allowance_of_a_session_follows_from_its_topics() {
        let limits = TransportLimits::default();
        let topics = |count: u64| SessionFlow {
            rate: 262_144 * count,
            burst: 1_048_576 * count,
        };
        for few in [0, 1, 2] {
            let (frames, bytes) = data_allowance(&limits, topics(few));
            assert_eq!(bytes, limits.data_in_bytes, "{few} topics");
            assert!(frames.refill >= limits.data_in_frames.refill);
        }
        let (frames, bytes) = data_allowance(&limits, topics(8));
        assert_eq!(bytes, Rate::per_second(12 * 1_048_576, 3 * 1_048_576));
        // As many messages as the rates pay for, of the smallest.
        assert_eq!(frames, Rate::per_second(49_152, 12_288));
        // Limits over another time than a second.
        let slow = TransportLimits {
            data_in_bytes: Rate {
                burst: 1,
                refill: 1,
                per: Duration::from_secs(5),
            },
            ..limits
        };
        assert_eq!(data_allowance(&slow, topics(1)).1.refill, 5 * 393_216);
    }

    /// The payloads of `outbound`, in the order its writer would take
    /// them.
    fn taken(outbound: &Outbound) -> Vec<Vec<u8>> {
        let shared = shared_of_no_transport();
        std::iter::from_fn(|| take(outbound, Some(&shared))).collect()
    }

    /// The payload the writer would take from `outbound` now, if there is
    /// one: the writer of a session, which looks at the recovery queue
    /// with the pace of the node `paced_by`, or one that is flushing.
    fn take(outbound: &Outbound, paced_by: Option<&Shared>) -> Option<Vec<u8>> {
        match outbound.take(paced_by) {
            Next::Payload(payload) => Some(payload),
            Next::Nothing => None,
            Next::Paced(wait) => panic!("held by the pace for {wait} ms"),
        }
    }

    // Each queue holds no more frames than its bound, and each answers a
    // frame it has no room for in its own way: the control queue says the
    // peer is not reading and keeps what it holds, a queue of the recovery
    // exchange drops the frame offered, and the data queue drops its
    // oldest.
    #[test]
    fn each_queue_is_bounded_in_frames_and_answers_a_frame_too_many_in_its_own_way() {
        let two = bound(2, 1_000);
        let outbound = Outbound::new();
        for lane in [Lane::Control, Lane::Data, Lane::Answer] {
            assert_eq!(outbound.offer(lane, vec![1], two), QUEUED);
            assert_eq!(outbound.offer(lane, vec![2], two), QUEUED);
        }
        assert_eq!(
            outbound.offer(Lane::Control, vec![3], two),
            Offered::NotReading
        );
        assert_eq!(outbound.offer(Lane::Answer, vec![3], two), Offered::Refused);
        assert_eq!(
            outbound.offer(Lane::Data, vec![3], two),
            Offered::Queued { evicted: 1 }
        );
        for lane in [Lane::Control, Lane::Data, Lane::Answer] {
            assert_eq!(outbound.waiting(lane), (2, 2), "{lane:?}");
        }
        // Control as it was, the two newest of the data, the answers as
        // they were.
        assert_eq!(
            taken(&outbound),
            [vec![1], vec![2], vec![2], vec![3], vec![1], vec![2]]
        );
        // A frame taken makes room.
        assert_eq!(outbound.offer(Lane::Control, vec![4], two), QUEUED);
        assert_eq!(outbound.offer(Lane::Answer, vec![4], two), QUEUED);
    }

    // The requests and the answers of the recovery exchange have one bound
    // together, on their frames and on their bytes: what waits of the one
    // leaves so much less room for the other.
    #[test]
    fn the_requests_and_the_answers_have_one_bound_together() {
        for (first, second) in [(Lane::Request, Lane::Answer), (Lane::Answer, Lane::Request)] {
            let outbound = Outbound::new();
            assert_eq!(outbound.offer(first, vec![1; 4], bound(2, 10)), QUEUED);
            assert_eq!(
                outbound.offer(second, vec![2; 7], bound(2, 10)),
                Offered::Refused,
                "more bytes than are left"
            );
            assert_eq!(outbound.offer(second, vec![2; 6], bound(2, 10)), QUEUED);
            for lane in [first, second] {
                let refused = outbound.offer(lane, Vec::new(), bound(2, 10));
                assert_eq!(refused, Offered::Refused, "a third frame");
            }
            assert_eq!(outbound.waiting(first), (1, 4));
            assert_eq!(outbound.waiting(second), (1, 6));
        }
    }

    // Each queue holds no more bytes than its bound: the count is of what
    // waits, a frame refused adds nothing to it, a frame taken gives its
    // bytes back, and the data queue drops as many of its oldest frames as
    // the frame offered needs.
    #[test]
    fn each_queue_is_bounded_in_bytes() {
        let ten = bound(100, 10);
        let outbound = Outbound::new();
        for lane in [Lane::Control, Lane::Answer] {
            let refused = outbound.offer(lane, vec![0; 11], ten);
            assert_ne!(refused, QUEUED, "{lane:?}: more than the queue holds");
            assert_eq!(outbound.offer(lane, vec![0; 6], ten), QUEUED);
            assert_ne!(outbound.offer(lane, vec![0; 5], ten), QUEUED);
            assert_eq!(outbound.offer(lane, vec![0; 4], ten), QUEUED);
            assert_ne!(outbound.offer(lane, vec![0; 1], ten), QUEUED);
            assert_eq!(outbound.offer(lane, Vec::new(), ten), QUEUED);
            assert_eq!(outbound.waiting(lane), (3, 10), "{lane:?}");
        }
        let shared = shared_of_no_transport();
        let first = take(&outbound, Some(&shared));
        assert_eq!(first.map(|taken| taken.len()), Some(6));
        assert_eq!(outbound.waiting(Lane::Control), (2, 4));
        assert_eq!(outbound.offer(Lane::Control, vec![0; 6], ten), QUEUED);

        for len in [3, 3, 2] {
            assert_eq!(outbound.offer(Lane::Data, vec![0; len], ten), QUEUED);
        }
        // Seven bytes need the two oldest gone, not one and not all three.
        assert_eq!(
            outbound.offer(Lane::Data, vec![0; 7], ten),
            Offered::Queued { evicted: 2 }
        );
        assert_eq!(outbound.waiting(Lane::Data), (2, 9));
        assert_eq!(
            outbound.offer(Lane::Data, vec![7; 10], ten),
            Offered::Queued { evicted: 2 }
        );
        assert_eq!(outbound.waiting(Lane::Data), (1, 10));
    }

    // A full data queue drops the oldest data and never a control frame,
    // whatever is offered to it and however full the control queue is.
    #[test]
    fn a_full_data_queue_drops_the_oldest_data_and_never_a_control_frame() {
        let control = bound(3, 1_000);
        let data = bound(3, 1_000);
        let outbound = Outbound::new();
        for n in 0..3 {
            assert_eq!(
                outbound.offer(Lane::Control, vec![0xc0, n], control),
                QUEUED
            );
            assert_eq!(outbound.offer(Lane::Data, vec![0xda, n], data), QUEUED);
        }
        for n in 3..10 {
            assert_eq!(
                outbound.offer(Lane::Data, vec![0xda, n], data),
                Offered::Queued { evicted: 1 }
            );
        }
        assert_eq!(outbound.waiting(Lane::Control), (3, 6));
        assert_eq!(
            taken(&outbound),
            [
                vec![0xc0, 0],
                vec![0xc0, 1],
                vec![0xc0, 2],
                vec![0xda, 7],
                vec![0xda, 8],
                vec![0xda, 9],
            ]
        );
    }

    // An empty data queue takes a frame whatever its bound says: nothing
    // is left to drop for it, and the bounds a transport runs with have
    // room for one frame of the largest size.
    #[test]
    fn an_empty_data_queue_takes_a_frame() {
        let outbound = Outbound::new();
        assert_eq!(
            outbound.offer(Lane::Data, vec![0; 20], bound(0, 10)),
            QUEUED
        );
        assert_eq!(
            outbound.offer(Lane::Data, vec![1; 20], bound(0, 10)),
            Offered::Queued { evicted: 1 }
        );
        assert_eq!(taken(&outbound), [vec![1; 20]]);
    }

    // The writer takes every control frame before any data frame, every
    // data frame before any frame of the recovery exchange, and of those
    // the requests before the answers, each queue oldest first; a control
    // frame queued later overtakes the data that waited. A writer that is
    // flushing leaves the recovery exchange.
    #[test]
    fn control_frames_overtake_queued_data_and_data_overtakes_recovery() {
        let wide = bound(100, 1_000);
        let outbound = Outbound::new();
        for (lane, payload) in [
            (Lane::Answer, b"a1"),
            (Lane::Request, b"r1"),
            (Lane::Data, b"d1"),
            (Lane::Data, b"d2"),
            (Lane::Control, b"c1"),
            (Lane::Answer, b"a2"),
            (Lane::Request, b"r2"),
        ] {
            assert_eq!(outbound.offer(lane, payload.to_vec(), wide), QUEUED);
        }
        let shared = shared_of_no_transport();
        let paced = Some(&*shared);
        assert_eq!(take(&outbound, paced), Some(b"c1".to_vec()));
        assert_eq!(take(&outbound, paced), Some(b"d1".to_vec()));
        assert_eq!(outbound.offer(Lane::Control, b"c2".to_vec(), wide), QUEUED);
        assert_eq!(take(&outbound, paced), Some(b"c2".to_vec()));
        assert_eq!(take(&outbound, None), Some(b"d2".to_vec()));
        assert_eq!(take(&outbound, None), None, "recovery is left");
        for expected in [b"r1", b"r2", b"a1", b"a2"] {
            assert_eq!(take(&outbound, paced), Some(expected.to_vec()));
        }
        assert_eq!(take(&outbound, paced), None);
    }

    // Draining takes everything, in the order it would have been written
    // and each frame with its queue, and leaves the queues empty and
    // usable.
    #[test]
    fn draining_takes_every_frame_with_its_queue() {
        let wide = bound(100, 1_000);
        let outbound = Outbound::new();
        for (lane, payload) in [
            (Lane::Data, b"d1"),
            (Lane::Answer, b"a1"),
            (Lane::Request, b"r1"),
            (Lane::Control, b"c1"),
            (Lane::Data, b"d2"),
        ] {
            assert_eq!(outbound.offer(lane, payload.to_vec(), wide), QUEUED);
        }
        assert_eq!(
            outbound.drain(),
            [
                (Lane::Control, b"c1".to_vec()),
                (Lane::Data, b"d1".to_vec()),
                (Lane::Data, b"d2".to_vec()),
                (Lane::Request, b"r1".to_vec()),
                (Lane::Answer, b"a1".to_vec()),
            ]
            .map(|(lane, payload)| (Route::from(lane), payload))
        );
        for lane in [Lane::Control, Lane::Data, Lane::Request, Lane::Answer] {
            assert_eq!(outbound.waiting(lane), (0, 0));
        }
        assert!(outbound.drain().is_empty());
        assert_eq!(outbound.offer(Lane::Data, vec![1], bound(1, 1)), QUEUED);
    }

    // A frame of the recovery exchange is taken only when the node may
    // write so many bytes of it, and is left where it is when not: the
    // queue says how long that is, and a link message or a published
    // message offered meanwhile is taken at once. A writer that is
    // flushing does not ask.
    #[tokio::test(start_paused = true)]
    async fn a_recovery_frame_waits_for_the_nodes_pace_and_holds_nothing_up() {
        let wide = bound(100, 1_000);
        let node = shared_with(|limits| limits.recovery_out_rate = Rate::per_second(10, 5));
        let shared = &*node;
        let (here, there) = (Outbound::new(), Outbound::new());
        for outbound in [&here, &there] {
            assert_eq!(outbound.offer(Lane::Request, vec![7; 6], wide), QUEUED);
            assert_eq!(outbound.offer(Lane::Answer, vec![8; 4], wide), QUEUED);
        }
        // Ten bytes at once, for the node: six and four of one session.
        assert_eq!(here.take(Some(shared)), Next::Payload(vec![7; 6]));
        assert_eq!(here.take(Some(shared)), Next::Payload(vec![8; 4]));
        assert_eq!(here.take(Some(shared)), Next::Nothing);
        // The other session's wait for the same pace: six bytes at five a
        // second. The answer has fewer, and does not go before the request.
        assert_eq!(there.take(Some(shared)), Next::Paced(1_200));
        assert_eq!(there.waiting(Lane::Request), (1, 6), "left where it is");
        assert_eq!(there.offer(Lane::Data, vec![1], wide), QUEUED);
        assert_eq!(there.offer(Lane::Control, vec![2], wide), QUEUED);
        assert_eq!(there.take(Some(shared)), Next::Payload(vec![2]));
        assert_eq!(there.take(Some(shared)), Next::Payload(vec![1]));
        assert_eq!(there.take(Some(shared)), Next::Paced(1_200));
        assert_eq!(there.take(None), Next::Nothing, "a flush does not ask");

        // A writer that waits is given the frame when the pace allows it,
        // and a frame queued meanwhile at once.
        let started = Instant::now();
        assert_eq!(there.next(shared).await, vec![7; 6]);
        assert_eq!(started.elapsed(), Duration::from_millis(1_200));
        {
            let mut waiting = pin!(there.next(shared));
            let first = poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx))).await;
            assert_eq!(first, Poll::Pending, "four more bytes are not there");
            assert_eq!(there.offer(Lane::Data, vec![3], wide), QUEUED);
            assert_eq!(waiting.await, vec![3]);
        }
        assert_eq!(started.elapsed(), Duration::from_millis(1_200));
        assert_eq!(there.next(shared).await, vec![8; 4]);
        assert_eq!(started.elapsed(), Duration::from_secs(2));
    }

    // The node asks its peer no faster than it reads requests itself: two
    // at once, and then one in a quarter of a second. An answer, a
    // published message and a link message go past a request that waits.
    #[tokio::test(start_paused = true)]
    async fn a_request_waits_until_the_peer_reads_it_and_holds_nothing_up() {
        let wide = bound(100, 1_000);
        let shared = shared_of_no_transport();
        let paced = Some(&*shared);
        let outbound = Outbound::new();
        for n in 1..=4 {
            assert_eq!(outbound.offer(Lane::Request, vec![n], wide), QUEUED);
        }
        assert_eq!(outbound.offer(Lane::Answer, vec![0xa0], wide), QUEUED);
        for expected in [1, 2, 0xa0] {
            assert_eq!(outbound.take(paced), Next::Payload(vec![expected]));
        }
        assert_eq!(outbound.take(paced), Next::Paced(250));
        assert_eq!(outbound.offer(Lane::Data, vec![0xda], wide), QUEUED);
        assert_eq!(outbound.offer(Lane::Control, vec![0xc0], wide), QUEUED);
        for expected in [0xc0, 0xda] {
            assert_eq!(outbound.take(paced), Next::Payload(vec![expected]));
        }
        assert_eq!(outbound.waiting(Lane::Request), (2, 2));

        let started = Instant::now();
        assert_eq!(outbound.next(&shared).await, vec![3]);
        assert_eq!(started.elapsed(), Duration::from_millis(250));
        assert_eq!(outbound.next(&shared).await, vec![4]);
        assert_eq!(started.elapsed(), Duration::from_millis(500));
        assert_eq!(outbound.take(paced), Next::Nothing);
    }

    // A request that waits for the peer, and an answer that waits for the
    // node's pace: the writer looks again when the first of them may go.
    #[test]
    fn of_a_request_and_an_answer_that_wait_the_sooner_says_how_long() {
        for (bytes_a_second, sooner) in [(100, 100), (10, 250)] {
            let node = shared_with(|limits| {
                limits.recovery_out_rate = Rate::per_second(12, bytes_a_second);
            });
            let outbound = Outbound::new();
            for (lane, len) in [
                (Lane::Request, 1),
                (Lane::Request, 1),
                (Lane::Request, 1),
                (Lane::Answer, 10),
                (Lane::Answer, 10),
            ] {
                assert_eq!(outbound.offer(lane, vec![0; len], bound(9, 99)), QUEUED);
            }
            for len in [1, 1, 10] {
                assert_eq!(outbound.take(Some(&node)), Next::Payload(vec![0; len]));
            }
            assert_eq!(outbound.take(Some(&node)), Next::Paced(sooner));
        }
    }

    // A writer that waits for a frame is woken by one, also by one that
    // was queued before it began to wait; and a writer that stops waiting
    // has taken nothing.
    #[tokio::test]
    async fn a_waiting_writer_is_woken_by_a_frame_and_takes_none_when_it_leaves() {
        let wide = bound(100, 1_000);
        let outbound = Outbound::new();
        let shared = shared_of_no_transport();
        {
            let mut waiting = pin!(outbound.next(&shared));
            let first = poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx))).await;
            assert_eq!(first, Poll::Pending);
            assert_eq!(outbound.offer(Lane::Data, vec![1], wide), QUEUED);
            assert_eq!(waiting.await, vec![1]);
        }
        assert_eq!(outbound.offer(Lane::Data, vec![2], wide), QUEUED);
        assert_eq!(outbound.next(&shared).await, vec![2]);
        {
            let mut left = pin!(outbound.next(&shared));
            let polled = poll_fn(|cx| Poll::Ready(left.as_mut().poll(cx))).await;
            assert_eq!(polled, Poll::Pending);
        }
        assert_eq!(outbound.offer(Lane::Control, vec![3], wide), QUEUED);
        assert_eq!(outbound.waiting(Lane::Control), (1, 1));
        assert_eq!(outbound.next(&shared).await, vec![3]);
    }

    // The class of a message says which queue its frame waits in.
    #[test]
    fn the_class_of_a_message_is_its_queue() {
        assert_eq!(Lane::of(FrameClass::Control), Lane::Control);
        assert_eq!(Lane::of(FrameClass::Data), Lane::Data);
        assert_eq!(Lane::of(FrameClass::RecoveryRequest), Lane::Request);
        assert_eq!(Lane::of(FrameClass::RecoveryResponse), Lane::Answer);
    }

    /// A handle of a session nothing runs, and the end its task would
    /// watch.
    fn handle() -> (SessionHandle, watch::Receiver<Decision>) {
        let (decision, decision_made) = watch::channel(Decision::Open);
        let handle = SessionHandle {
            source: None,
            established: Instant::now(),
            activity: Arc::new(AtomicU64::new(0)),
            number: 0,
            dialled: false,
            outbound: Outbound::new(),
            gate: Arc::new(Gate::default()),
            decision,
        };
        (handle, decision_made)
    }

    // The first reason a session is closed for stands; a session that is
    // flushing can still be closed, and one that is being closed is not
    // made to flush; a session whose handle is gone without a decision is
    // told that.
    #[tokio::test(start_paused = true)]
    async fn the_first_reason_to_close_stands() {
        let (session, mut decision) = handle();
        session.close(CloseReason::Duplicate);
        session.close(CloseReason::Violation);
        session.flush(Instant::now());
        let duplicate = Some(Decision::Close(CloseReason::Duplicate));
        assert_eq!(decided(&mut decision).await, duplicate);
        drop(session);
        assert_eq!(decided(&mut decision).await, duplicate);

        let (session, mut decision) = handle();
        let until = Instant::now() + Duration::from_secs(2);
        session.flush(until);
        session.flush(until + Duration::from_secs(60));
        assert_eq!(decided(&mut decision).await, Some(Decision::Flush(until)));
        session.close(CloseReason::Violation);
        assert_eq!(
            decided(&mut decision).await,
            Some(Decision::Close(CloseReason::Violation))
        );

        let (session, mut decision) = handle();
        drop(session);
        assert_eq!(decided(&mut decision).await, None);
    }

    // A gate that was never opened lets nothing through and has nothing to
    // say when it is closed; one that is open says so once, when it is
    // closed, and a second close says nothing.
    #[test]
    fn a_gate_says_that_it_closed_once_and_only_if_it_was_open() {
        let gate = Gate::default();
        let mut said = 0;
        assert!(!gate.close(|| said += 1));
        gate.open();
        assert!(gate.close(|| said += 1));
        assert!(!gate.close(|| said += 1));
        assert_eq!(said, 1);
    }

    // A reader that holds a frame and waits for a place in the node's
    // window while its session stops being the one the node holds gives
    // the frame up when the place comes, and the place back: the mailbox
    // has what the session delivered, the word that it ended, and nothing
    // after it.
    #[tokio::test]
    async fn a_reader_that_waited_for_a_place_while_its_session_ended_delivers_nothing() {
        let (shared, mut mailbox) = shared_of_a_node(1);
        let peer = identity(2);
        let (first, second) = (published(2, 0, b"first"), published(2, 1, b"second"));
        let max = shared.limits.max_frame_payload;
        let bytes = sealed(&[&payload_of(&first), &payload_of(&second)], max);
        let mut reader = FrameReader::new(&bytes[..], Opener::new(KEY, max));
        let gate = Gate::default();
        gate.open();
        {
            let outbound = Outbound::new();
            let activity = AtomicU64::new(0);
            let mut reading = pin!(read_frames(
                &mut reader,
                &shared,
                &peer,
                &gate,
                &outbound,
                &activity
            ));
            let waits = poll_fn(|cx| Poll::Ready(reading.as_mut().poll(cx))).await;
            assert_eq!(waits, Poll::Pending, "the one place is taken");
            assert_eq!(shared.window.outstanding(), 1);

            assert!(gate.close(|| shared.say_disconnected(&peer)));
            // The node applies the first frame: its place is free.
            shared.window.release_one();
            assert_eq!(reading.await, End::NotHeld);
        }
        assert_eq!(shared.window.outstanding(), 0, "the place was given back");
        assert_eq!(shared.stats.snapshot().frames_in, 1);
        match mailbox.try_recv() {
            Ok(Inbound::Frame(frame)) => assert_eq!((frame.from, frame.message), (peer, first)),
            _ => panic!("the frame the session delivered"),
        }
        assert!(matches!(
            mailbox.try_recv(),
            Ok(Inbound::PeerDisconnected(ended)) if ended == identity(2)
        ));
        assert!(mailbox.try_recv().is_err(), "and nothing after it");
    }

    // A session that is not the one the node holds delivers nothing, and
    // one that is delivers under the identity its session authenticated.
    #[tokio::test]
    async fn only_the_session_the_node_holds_delivers() {
        let (shared, mut mailbox) = shared_of_a_node(4);
        let frame = || RoutingFrame {
            from: identity(2),
            message: published(2, 0, b"a frame"),
        };
        let gate = Gate::default();
        assert_eq!(gate.deliver(&shared, frame()), Delivered::NotHeld);
        assert!(mailbox.try_recv().is_err());
        gate.open();
        assert_eq!(gate.deliver(&shared, frame()), Delivered::Yes);
        assert!(matches!(mailbox.try_recv(), Ok(Inbound::Frame(_))));
        assert!(gate.close(|| ()));
        assert_eq!(gate.deliver(&shared, frame()), Delivered::NotHeld);
        assert!(mailbox.try_recv().is_err());
        gate.open();
        drop(mailbox);
        assert_eq!(gate.deliver(&shared, frame()), Delivered::NodeGone);
    }

    // A frame that cannot be written stops the writer as that: the
    // connection is gone, or the payload is one no frame may carry.
    #[tokio::test]
    async fn a_writer_that_cannot_write_says_so() {
        let shared = shared_of_no_transport();
        let wide = bound(4, 1_000);
        let outbound = Outbound::new();
        let (near, far) = duplex(1024);
        drop(far);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        assert_eq!(outbound.offer(Lane::Data, vec![1], wide), QUEUED);
        let stopped = write_frames(&mut writer, &outbound, &shared, Writing::On).await;
        assert_eq!(stopped, Stopped::NotWritten);

        let (near, _far) = duplex(1024);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        assert_eq!(outbound.offer(Lane::Data, vec![0; SMALL + 1], wide), QUEUED);
        let stopped = write_frames(&mut writer, &outbound, &shared, Writing::On).await;
        assert_eq!(stopped, Stopped::NotWritten);
        assert_eq!(shared.stats.snapshot().frames_out, 0);
    }

    // A writer asked to write what waits and stop writes the control
    // frames and then the data, in that order, leaves the frames of the
    // recovery exchange, and says that it is done. With nothing waiting it
    // is done at once.
    #[tokio::test]
    async fn a_writer_that_flushes_writes_control_and_data_and_stops() {
        let shared = shared_of_no_transport();
        let wide = bound(8, 1_000);
        let outbound = Outbound::new();
        for (lane, payload) in [
            (Lane::Request, b"r1"),
            (Lane::Answer, b"a1"),
            (Lane::Data, b"d1"),
            (Lane::Control, b"c1"),
            (Lane::Data, b"d2"),
        ] {
            assert_eq!(outbound.offer(lane, payload.to_vec(), wide), QUEUED);
        }
        let (near, mut far) = duplex(1024);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        let stopped = write_frames(&mut writer, &outbound, &shared, Writing::Out).await;
        assert_eq!(stopped, Stopped::Flushed);
        assert_eq!(shared.stats.snapshot().frames_out, 3);
        assert_eq!(outbound.waiting(Lane::Request), (1, 2));
        assert_eq!(outbound.waiting(Lane::Answer), (1, 2));
        let again = write_frames(&mut writer, &outbound, &shared, Writing::Out).await;
        assert_eq!(again, Stopped::Flushed);

        drop(writer);
        let mut bytes = Vec::new();
        far.read_to_end(&mut bytes).await.expect("until it closes");
        let (payloads, _) = read_all(&bytes, SMALL).await;
        assert_eq!(payloads, [b"c1".to_vec(), b"d1".to_vec(), b"d2".to_vec()]);
    }

    // The writer keeps a count of its own: with more frames waiting than
    // it writes in one turn, and room for all of them, it writes that
    // many and gives the turn back, and goes on when it is asked again.
    #[tokio::test]
    async fn the_writer_gives_its_turn_back_after_so_many_frames() {
        let shared = shared_of_no_transport();
        let outbound = Outbound::new();
        for _ in 0..80 {
            let offered = outbound.offer(Lane::Data, vec![7], bound(100, 1_000));
            assert_eq!(offered, QUEUED);
        }
        let (near, _far) = duplex(64 * 1024);
        let mut writer = FrameWriter::new(near, Sealer::new(KEY, SMALL));
        let mut writing = pin!(unconstrained(write_frames(
            &mut writer,
            &outbound,
            &shared,
            Writing::On
        )));
        let written = || shared.stats.snapshot().frames_out;

        for after in [32, 64, 80, 80] {
            let turn = poll_fn(|cx| Poll::Ready(writing.as_mut().poll(cx))).await;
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
        assert_eq!(
            interpret(&payload_of(&link)),
            Read::Deliver(FrameClass::Control, link)
        );
        assert_eq!(
            interpret(&payload_of(&message)),
            Read::Deliver(FrameClass::Data, message)
        );
        let (request, response) = (catch_up(3), caught_up(3));
        assert_eq!(
            interpret(&payload_of(&request)),
            Read::Deliver(FrameClass::RecoveryRequest, request)
        );
        assert_eq!(
            interpret(&payload_of(&response)),
            Read::Deliver(FrameClass::RecoveryResponse, response)
        );
        assert_eq!(interpret(&ping_payload(7)), Read::Ping(7));
        assert_eq!(interpret(&pong_payload(7)), Read::Pong);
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
        // Whatever is offered and taken, in whatever order: no queue ever
        // holds more than its bound, and the two of the recovery exchange
        // no more than one together; every control frame that was queued
        // is written, and every frame of the recovery exchange that was,
        // each queue in the order offered; the data written is in the
        // order offered, a data frame goes only for a newer one, and the
        // newest is never the one to go; and a frame is taken from a queue
        // only while the queues before it are empty.
        #[test]
        fn the_queues_keep_their_bounds_and_what_they_promise(
            steps in proptest::collection::vec((0u8..6, 2usize..12), 0..200),
            frames in 1usize..6,
            bytes in 12usize..40,
        ) {
            const LANES: [Lane; 4] = [Lane::Control, Lane::Data, Lane::Request, Lane::Answer];
            let limit = bound(frames, bytes);
            let outbound = Outbound::new();
            let shared = shared_with(|limits| {
                limits.recovery_request_in = Rate::per_second(200, 1);
            });
            let place = |lane: Lane| LANES.iter().position(|l| *l == lane).expect("one of four");
            let mut queued: [Vec<Vec<u8>>; 4] = Default::default();
            let mut written: [Vec<Vec<u8>>; 4] = Default::default();
            let mut evicted = 0usize;
            let lane_of = |payload: &[u8]| LANES[usize::from(payload[1])];
            for (n, (step, len)) in steps.into_iter().enumerate() {
                if let Some(lane) = LANES.get(usize::from(step)).copied() {
                    // A payload that says which offer it was, and to which
                    // queue.
                    let mut payload = vec![0; len];
                    payload[0] = u8::try_from(n).expect("fewer than 256 steps");
                    payload[1] = u8::try_from(place(lane)).expect("one of four");
                    match (lane, outbound.offer(lane, payload.clone(), limit)) {
                        (_, Offered::Queued { evicted: 0 }) => {}
                        (Lane::Data, Offered::Queued { evicted: gone }) => evicted += gone,
                        (Lane::Control, Offered::NotReading)
                        | (Lane::Request | Lane::Answer, Offered::Refused) => continue,
                        (lane, other) => prop_assert!(false, "{lane:?}: {other:?}"),
                    }
                    queued[place(lane)].push(payload);
                } else {
                    let before = LANES.map(|lane| outbound.waiting(lane).0);
                    if let Some(payload) = take(&outbound, Some(&shared)) {
                        let from = place(lane_of(&payload));
                        prop_assert!(before[..from].iter().all(|waiting| *waiting == 0));
                        written[from].push(payload);
                    } else {
                        prop_assert_eq!(before, [0, 0, 0, 0]);
                    }
                }
                let held = LANES.map(|lane| outbound.waiting(lane));
                let recovery = (held[2].0 + held[3].0, held[2].1 + held[3].1);
                for (held, held_bytes) in [held[0], held[1], recovery] {
                    prop_assert!(held <= frames && held_bytes <= bytes, "{held} of {held_bytes}");
                }
            }
            for (Route { lane, .. }, payload) in outbound.drain() {
                prop_assert_eq!(lane, lane_of(&payload));
                written[place(lane)].push(payload);
            }
            prop_assert_eq!(&written[0], &queued[0], "control");
            prop_assert_eq!(&written[2], &queued[2], "requests");
            prop_assert_eq!(&written[3], &queued[3], "answers");
            // The data: what was queued, less what was dropped, in order.
            let (data, offered) = (&written[1], &queued[1]);
            prop_assert_eq!(data.len() + evicted, offered.len());
            let mut rest = offered.iter();
            for payload in data {
                prop_assert!(rest.any(|was| was == payload), "out of order");
            }
            prop_assert_eq!(data.last(), offered.last(), "the newest is kept");
        }

        // No payload makes the reading of it panic, and only a payload
        // that is the encoding of a message is delivered as one.
        #[test]
        fn any_payload_is_read_without_a_panic(
            payload in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            if let Read::Deliver(_, message) = interpret(&payload) {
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
            if let Read::Deliver(_, message) = interpret(&payload) {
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
