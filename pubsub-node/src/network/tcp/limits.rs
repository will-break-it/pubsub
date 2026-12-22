//! What bounds the transport, and what it counts.
//!
//! [`TransportLimits`] holds every bound the transport applies to what a
//! peer, or a stranger that opens a connection, can make it hold or wait
//! for: the size of a frame, the connections whose handshake has not
//! completed, each deadline of the two handshakes and of a dial, and the
//! frames that wait to be written. [`TransportStats`] is what the transport
//! has counted since it was made: the surface a test or an operator reads
//! in place of the log.
//!
//! A limit on what may happen in a given time is a [`Rate`], applied by a
//! [`TokenBucket`]: so much at once, and so much more as time passes. A
//! bucket does no I/O and reads no clock; whoever asks it says what time
//! it is. How long the node waits before it dials again what it did not
//! reach is [`backoff_delay`], as pure.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Semaphore;

use crate::recovery::MAX_RESPONSE_BYTES;
use crate::wire::MAX_FRAME_PAYLOAD;

/// The bound of a queue of frames: it holds no more frames than `frames`
/// and no more payload bytes than `bytes`, whichever is reached first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueBound {
    /// The most frames.
    pub frames: usize,
    /// The most bytes, over the payloads of the frames.
    pub bytes: usize,
}

/// The shortest `ping_after` a session may have and still be answered by a
/// peer on default settings, which answers one Ping in this time
/// (`ping_in`). A session that pings sooner outruns the answers and, with
/// nothing else to hear, waits past `dead_after`.
pub const MIN_PING_AFTER: Duration = Duration::from_secs(5);

/// How much of something may happen in a given time: `burst` at once, and
/// `refill` more in every `per`, accrued evenly, up to `burst` again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// How much may happen at once, after a time of none.
    pub burst: u64,
    /// How much more may happen in every `per`.
    pub refill: u64,
    /// The time `refill` is counted over.
    pub per: Duration,
}

impl Rate {
    /// `burst` at once and `refill` more every second.
    #[must_use]
    pub const fn per_second(burst: u64, refill: u64) -> Self {
        Self {
            burst,
            refill,
            per: Duration::from_secs(1),
        }
    }

    /// The rate the transport runs with for this one: a burst of one at
    /// least, a refill of one at least, over a millisecond at least. A
    /// rate of nothing would stop for ever whatever it bounds.
    const fn effective(self) -> Self {
        Self {
            burst: if self.burst == 0 { 1 } else { self.burst },
            refill: if self.refill == 0 { 1 } else { self.refill },
            per: if self.per.as_millis() == 0 {
                Duration::from_millis(1)
            } else {
                self.per
            },
        }
    }
}

/// What applies a [`Rate`]: a count of tokens that is full at first, is
/// taken from, and fills again as time passes.
///
/// Time is a count of milliseconds the caller gives, from whatever moment
/// it likes; a count that goes back is read as no time having passed. The
/// arithmetic is in 128 bits and saturates: no rate and no time makes it
/// overflow or panic.
#[derive(Clone, Debug)]
pub(crate) struct TokenBucket {
    /// What one token is worth in the unit the bucket counts in: the
    /// milliseconds of the rate's `per`, so that a millisecond is worth
    /// `refill` units and nothing is lost to rounding.
    token: u128,
    /// The units of a full bucket.
    capacity: u128,
    /// The units a millisecond brings.
    refill: u128,
    /// The units there are.
    credit: u128,
    /// The units that were taken beyond what the bucket holds since it
    /// became smaller. They are paid back before there are any again.
    owed: u128,
    /// When the units were last counted.
    last_ms: u64,
}

impl TokenBucket {
    /// A full bucket of `rate` at `now_ms`.
    pub(crate) fn new(rate: Rate, now_ms: u64) -> Self {
        let token = rate.per.as_millis().max(1);
        let capacity = u128::from(rate.burst).saturating_mul(token);
        Self {
            token,
            capacity,
            refill: u128::from(rate.refill),
            credit: capacity,
            owed: 0,
            last_ms: now_ms,
        }
    }

    /// Counts in what the time since the last count brought.
    fn refilled(&mut self, now_ms: u64) {
        let elapsed = u128::from(now_ms.saturating_sub(self.last_ms));
        let gained = elapsed.saturating_mul(self.refill);
        let paid = gained.min(self.owed);
        self.owed = self.owed.saturating_sub(paid);
        self.credit = self
            .credit
            .saturating_add(gained.saturating_sub(paid))
            .min(self.capacity);
        self.last_ms = self.last_ms.max(now_ms);
    }

    /// Takes `n` tokens if there are as many; if not, takes none and says
    /// in how many milliseconds there will be, were nothing taken
    /// meanwhile: asked again then, it gives them, and asked a
    /// millisecond sooner it does not.
    ///
    /// More than the bucket holds is asked as all it holds: a frame larger
    /// than a burst passes when the bucket is full, and empties it.
    pub(crate) fn take(&mut self, n: u64, now_ms: u64) -> Result<(), u64> {
        match self.wait(n, now_ms) {
            0 => {
                self.drain(n, now_ms);
                Ok(())
            }
            wait => Err(wait),
        }
    }

    /// In how many milliseconds [`take`](Self::take) would give `n`
    /// tokens; zero if it would now. Takes nothing.
    pub(crate) fn wait(&mut self, n: u64, now_ms: u64) -> u64 {
        self.refilled(now_ms);
        let need = u128::from(n).saturating_mul(self.token).min(self.capacity);
        let short = need.saturating_sub(self.credit).saturating_add(self.owed);
        if short == 0 {
            return 0;
        }
        if self.refill == 0 {
            return u64::MAX;
        }
        u64::try_from(short.div_ceil(self.refill)).unwrap_or(u64::MAX)
    }

    /// Takes `n` tokens, or what there is of them.
    pub(crate) fn drain(&mut self, n: u64, now_ms: u64) {
        self.refilled(now_ms);
        let asked = u128::from(n).saturating_mul(self.token);
        self.credit = self.credit.saturating_sub(asked);
    }

    /// The bucket is of `rate` from `now_ms` on. What a larger burst has
    /// more, it has at once. What was taken stays taken: a bucket that
    /// becomes smaller and then larger again is not refilled by that.
    pub(crate) fn become_of(&mut self, rate: Rate, now_ms: u64) {
        self.refilled(now_ms);
        let used = self
            .capacity
            .saturating_sub(self.credit)
            .saturating_add(self.owed);
        let new = Self::new(rate, self.last_ms);
        let used = used
            .saturating_mul(new.token)
            .checked_div(self.token)
            .unwrap_or_default();
        *self = Self {
            credit: new.capacity.saturating_sub(used),
            owed: used.saturating_sub(new.capacity),
            ..new
        };
    }

    /// Whether the bucket holds all it can at `now_ms`: one that does is
    /// as good as new.
    pub(crate) fn is_full(&mut self, now_ms: u64) -> bool {
        self.refilled(now_ms);
        self.credit >= self.capacity
    }
}

/// How long to wait before dialling again what was not reached, after
/// `failures` failures in a row before this one: `permille` thousandths
/// of `base` doubled for each of them, and of `max` once that is less.
///
/// `permille` is the part drawn at random, between a half (500) and the
/// whole (1,000); more than the whole is read as the whole. In whole
/// milliseconds, rounded down. No count of failures and no duration
/// makes it overflow.
#[must_use]
pub(crate) fn backoff_delay(
    failures: u32,
    permille: u64,
    base: Duration,
    max: Duration,
) -> Duration {
    let doubled = 2u128.saturating_pow(failures);
    let whole = base
        .as_millis()
        .saturating_mul(doubled)
        .min(max.as_millis());
    let part = whole.saturating_mul(u128::from(permille.min(1_000))) / 1_000;
    Duration::from_millis(u64::try_from(part).unwrap_or(u64::MAX))
}

/// The bounds of the transport.
///
/// [`Default`] gives the values the reference implementation runs with.
/// A value the code cannot run with is read as the nearest one it can
/// ([`effective`](Self::effective)); none makes the transport panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportLimits {
    /// The largest payload of a frame, read or written. A frame whose
    /// length field says more is refused before its payload is read. Never
    /// above [`MAX_FRAME_PAYLOAD`], which is a constant of the protocol.
    pub max_frame_payload: usize,
    /// How many accepted connections may be in their handshake at once.
    /// When there are as many, the one that has been in it longest is
    /// closed for the next that is accepted.
    pub max_pending_inbound: usize,
    /// How many of those may come from one source: an IPv4 address, or
    /// the first 64 bits of an IPv6 address. A connection beyond that is
    /// closed at once.
    pub max_pending_per_source: usize,
    /// How many of those from one source may claim one identity, of the
    /// connections the node means to answer. One more takes the place of
    /// the oldest of them, and never that of a connection from another
    /// source. One at least.
    pub max_pending_per_identity: usize,
    /// How often one source may open a connection. A connection beyond
    /// that is closed at once.
    pub accept_rate_per_source: Rate,
    /// How often one identity may open a session: handshakes of it that
    /// complete. One beyond that is closed without a word.
    pub session_rate_per_identity: Rate,
    /// For how long a peer that wrote something malformed under its own
    /// key is left alone: its connections are not answered, nor any from
    /// where its connection came, and nothing is sent to it.
    pub violation_cooloff: Duration,
    /// How many sources and identities the transport remembers for each
    /// of its counts of them, and how many peers, addresses and names
    /// that a dial did not reach. What a count does when it is full is
    /// said where the count is.
    pub max_remembered: usize,
    /// How many sessions the node holds at once. See
    /// [`session_headroom`](Self::session_headroom) for the sessions it
    /// takes beyond that.
    pub max_sessions: usize,
    /// How many of those may be sessions a peer opened.
    pub max_inbound_sessions: usize,
    /// How many sessions the node takes beyond
    /// [`max_sessions`](Self::max_sessions) when none can give way: a
    /// session the node dialled, and one of a peer the node holds a link
    /// with. Such a peer is never told the node is busy; beyond the
    /// headroom its session is closed without a word.
    pub session_headroom: usize,
    /// How young a session is that never gives way to a new one: it may
    /// be about to carry a link the node's state has not recorded yet.
    /// The interval at which the node reads the chain is the time to set.
    /// The age is that of the peer's stay, which a session that follows
    /// another goes on with ([`stay_gap`](Self::stay_gap)).
    pub eviction_min_age: Duration,
    /// How soon after the end of a session the next one with the same
    /// peer has to come to go on with the peer's stay, and so to be as old
    /// as the first of them where [`eviction_min_age`](Self::eviction_min_age)
    /// is asked. A session that takes the place of the one held always
    /// goes on with it. A peer that stayed away for this long begins a new
    /// stay, and is young again.
    pub stay_gap: Duration,
    /// How long a session may be held with a peer the node holds no link
    /// with before it is closed with `Close(Unlinked)`, counted from the
    /// first look that found that session without a link.
    pub unlinked_grace: Duration,
    /// How often the transport looks for such sessions and forgets what
    /// it need not remember any more. A millisecond at least.
    pub maintenance_interval: Duration,
    /// How many sessions the node does not hold may take the time to say
    /// why they close (`Close(Duplicate)`, `Close(Busy)`) and to see the
    /// peer close in turn. One beyond that is closed without a word.
    pub max_closing_sessions: usize,
    /// How long an accepted connection is given to deliver its Hello.
    pub hello_timeout: Duration,
    /// How long a handshake is given: on the accepting side from the
    /// moment the connection is accepted to the Finish, on the dialling
    /// side from the moment the connection is open to the Reply.
    pub handshake_timeout: Duration,
    /// How long opening a connection to one address is given.
    pub connect_timeout: Duration,
    /// How long resolving one host name is given, and how long a name
    /// waits before that for a place among the lookups in flight.
    pub dns_timeout: Duration,
    /// How many name lookups may be in flight at once. A lookup the dial
    /// stopped waiting for is in flight until the system's resolver
    /// returns, and holds its place until then. A name that gets no place
    /// in the time a lookup is given is not asked for by that dial, and
    /// that is held against neither the name nor its peer.
    pub max_name_lookups: usize,
    /// How long one dial is given over all the endpoints of a peer.
    pub dial_budget: Duration,
    /// How long the node waits before it dials again a peer, an address
    /// or a name it did not reach, the first time: between a half of it
    /// and the whole, drawn at random. Twice as long after each failure
    /// in a row that follows, up to [`backoff_max`](Self::backoff_max).
    /// What the node sends a peer it waits to dial is dropped. No time
    /// is no waiting.
    pub backoff_base: Duration,
    /// The longest of those waits, before its random part.
    pub backoff_max: Duration,
    /// How long a session has to last for it not to count against its
    /// peer: one that ends sooner because the peer closed it or its
    /// connection was lost is a failure of the peer like a dial that did
    /// not reach it, and one that lasted has the peer's failures
    /// forgotten. A session this node closed for a reason of its own, and
    /// one that ended on a frame whose tag failed, is held against nobody.
    pub stable_after: Duration,
    /// How many of a peer's endpoints a dial looks at, from the first.
    pub max_endpoints_per_peer: usize,
    /// How many of the addresses a host name resolves to a dial looks at,
    /// in the order the resolver gave them.
    pub max_addrs_per_name: usize,
    /// How long the connection is given to take one frame. A peer whose
    /// connection takes nothing for that long loses its session. It is no
    /// bound on a peer that has gone silent: a connection takes a small
    /// frame into its buffer at once, whoever is at the other end.
    pub write_timeout: Duration,
    /// How long a session may have written nothing before it writes a
    /// Ping. A peer that is there answers each with a Pong, and both are
    /// frames the other side hears.
    pub ping_after: Duration,
    /// How long a session may wait for a frame of its peer, of whatever
    /// kind, before it is closed with `Close(Timeout)`: the time a Ping
    /// has to be answered in. Counted while the session waits for the
    /// peer, not while it holds a frame back for the node or for a limit.
    pub dead_after: Duration,
    /// The link messages a peer may send on one session.
    pub control_in: Rate,
    /// The published messages a peer may send on one session, at the
    /// least. A session that carries topics with a budget may bring half
    /// as much again as the node may take of all of them (ADR 0074).
    pub data_in_frames: Rate,
    /// The bytes of the published messages a peer may send on one
    /// session, at the least, as above. A message of a kind this code does
    /// not know is counted here too.
    pub data_in_bytes: Rate,
    /// The requests of the recovery exchange a peer may send on one
    /// session: two at once, as a requester has two outstanding with one
    /// peer at most.
    pub recovery_request_in: Rate,
    /// The answers of the recovery exchange a peer may send on one
    /// session: two at once, as the node has two requests outstanding
    /// with one peer at most.
    pub recovery_response_in_frames: Rate,
    /// The bytes of those answers: at once, what two of the largest take.
    pub recovery_response_in_bytes: Rate,
    /// The Pings of a peer that are answered. One beyond is read and not
    /// answered.
    pub ping_in: Rate,
    /// The messages of a kind this code does not know that a peer may
    /// send on one session. Each is skipped; one beyond this is a
    /// violation, and closes the session as one.
    pub unknown_kind_in: Rate,
    /// The bytes of the recovery exchange the node writes, on all its
    /// sessions together. A frame beyond it waits in its queue; the link
    /// messages and the published messages of the same session, and of
    /// every other, are written meanwhile.
    pub recovery_out_rate: Rate,
    /// How long a session that this node closes is given to write what it
    /// was writing and its Close, and to see the peer close in turn.
    pub close_drain: Duration,
    /// How many frames may be delivered to the node and not yet applied by
    /// it. Readers wait beyond that, reading nothing off their sockets.
    pub inbound_window: usize,
    /// How many link messages may wait to be written on one session. They
    /// are written before everything else, and none is ever dropped to
    /// make room: a session whose peer lets this queue fill is closed, the
    /// peer not reading.
    pub control_queue: QueueBound,
    /// What published messages may wait to be written on one session,
    /// behind the link messages. When one more does not fit, messages of
    /// one topic are dropped for it, the oldest first: of the topic with
    /// the most messages waiting when their number is what leaves no room,
    /// and of the one with the most bytes otherwise.
    pub data_queue: QueueBound,
    /// What messages of the recovery exchange may wait to be written on
    /// one session, behind everything else. One offered beyond it is
    /// dropped.
    pub recovery_queue: QueueBound,
    /// How long a network that is shut down gives its sessions to write
    /// what waits on them and say that they close.
    pub shutdown_flush: Duration,
    /// What may wait for a dial to one peer to complete. A frame offered
    /// beyond it is dropped.
    pub dial_queue: QueueBound,
    /// How long a frame may wait for a dial. An older one is dropped when
    /// the session is there.
    pub dial_queue_age: Duration,
}

/// A mebibyte, as a count of bytes or of tokens.
const MIB: u64 = 1_048_576;

/// What the largest answer of the recovery exchange takes in a frame: the
/// messages it embeds and what surrounds them.
const LARGEST_RESPONSE: u64 = MAX_RESPONSE_BYTES as u64 + 1_024;

impl Default for TransportLimits {
    fn default() -> Self {
        Self {
            max_frame_payload: MAX_FRAME_PAYLOAD,
            max_pending_inbound: 64,
            max_pending_per_source: 4,
            max_pending_per_identity: 2,
            accept_rate_per_source: Rate::per_second(16, 2),
            session_rate_per_identity: Rate {
                burst: 8,
                refill: 1,
                per: Duration::from_secs(5),
            },
            violation_cooloff: Duration::from_secs(60),
            max_remembered: 4_096,
            max_sessions: 512,
            max_inbound_sessions: 384,
            session_headroom: 64,
            eviction_min_age: Duration::from_secs(5),
            stay_gap: Duration::from_secs(60),
            unlinked_grace: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(5),
            max_closing_sessions: 64,
            hello_timeout: Duration::from_secs(1),
            handshake_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            dns_timeout: Duration::from_secs(5),
            max_name_lookups: 8,
            dial_budget: Duration::from_secs(15),
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            stable_after: Duration::from_secs(30),
            max_endpoints_per_peer: 4,
            max_addrs_per_name: 4,
            write_timeout: Duration::from_secs(30),
            ping_after: Duration::from_secs(20),
            dead_after: Duration::from_secs(60),
            control_in: Rate::per_second(256, 32),
            data_in_frames: Rate::per_second(2_048, 256),
            data_in_bytes: Rate::per_second(8 * MIB, MIB),
            recovery_request_in: Rate::per_second(2, 4),
            recovery_response_in_frames: Rate::per_second(2, 16),
            recovery_response_in_bytes: Rate::per_second(2 * LARGEST_RESPONSE, 4 * MIB),
            ping_in: Rate {
                // One in `MIN_PING_AFTER`: what a peer's Pings may come at
                // and be answered.
                burst: 4,
                refill: 1,
                per: Duration::from_secs(5),
            },
            unknown_kind_in: Rate {
                burst: 1_024,
                refill: 1_024,
                per: Duration::from_secs(60),
            },
            recovery_out_rate: Rate::per_second(8 * MIB, 4 * MIB),
            close_drain: Duration::from_secs(2),
            inbound_window: 1_024,
            control_queue: QueueBound {
                frames: 256,
                bytes: 1_048_576,
            },
            data_queue: QueueBound {
                frames: 1_024,
                bytes: 8 * 1_048_576,
            },
            recovery_queue: QueueBound {
                frames: 64,
                bytes: 16 * 1_048_576,
            },
            shutdown_flush: Duration::from_secs(2),
            dial_queue: QueueBound {
                frames: 256,
                bytes: 1_048_576,
            },
            dial_queue_age: Duration::from_secs(30),
        }
    }
}

impl TransportLimits {
    /// The limits the transport runs with for these.
    ///
    /// - The frame size is at least 1 and at most [`MAX_FRAME_PAYLOAD`].
    /// - The name lookups in flight and the sessions that take the time to
    ///   say why they close are at most what a semaphore counts.
    /// - The transport looks after itself once in a millisecond at most.
    /// - One identity may be claimed by one connection in its handshake at
    ///   least.
    /// - Each of a session's three queues holds one frame at least.
    /// - Each queue has room, in bytes, for one frame of the largest size.
    /// - Each rate has a burst of one at least and brings one at least,
    ///   over a millisecond at least.
    ///
    /// Every other value is taken as it is. A deadline of no time refuses
    /// what it bounds, and one too long for the clock to count to
    /// ([`Duration::MAX`], say) is no deadline; a count of none admits
    /// none.
    #[must_use]
    pub fn effective(mut self) -> Self {
        self.max_frame_payload = self.max_frame_payload.clamp(1, MAX_FRAME_PAYLOAD);
        self.max_pending_per_identity = self.max_pending_per_identity.max(1);
        self.max_closing_sessions = self.max_closing_sessions.min(Semaphore::MAX_PERMITS);
        self.maintenance_interval = self.maintenance_interval.max(Duration::from_millis(1));
        self.max_name_lookups = self.max_name_lookups.min(Semaphore::MAX_PERMITS);
        for queue in [
            &mut self.control_queue,
            &mut self.data_queue,
            &mut self.recovery_queue,
        ] {
            queue.frames = queue.frames.max(1);
            queue.bytes = queue.bytes.max(self.max_frame_payload);
        }
        self.dial_queue.bytes = self.dial_queue.bytes.max(self.max_frame_payload);
        for rate in [
            &mut self.control_in,
            &mut self.data_in_frames,
            &mut self.data_in_bytes,
            &mut self.recovery_request_in,
            &mut self.recovery_response_in_frames,
            &mut self.recovery_response_in_bytes,
            &mut self.ping_in,
            &mut self.unknown_kind_in,
            &mut self.recovery_out_rate,
            &mut self.accept_rate_per_source,
            &mut self.session_rate_per_identity,
        ] {
            *rate = rate.effective();
        }
        self
    }
}

/// What a transport has counted since it was made.
///
/// Every count only grows. Two counts read in one call are not of the same
/// instant: each is read on its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportStats {
    /// Sessions authenticated, of either direction.
    pub sessions_established: u64,
    /// Sessions that ended, for whatever reason.
    pub sessions_closed: u64,
    /// Sessions the node held that another session with the same peer
    /// took the place of: one opened from the same side, or the one the
    /// smaller key opened.
    pub sessions_replaced: u64,
    /// Authenticated sessions the node did not take: it kept the session
    /// it held with the peer, or was shutting down.
    pub sessions_refused: u64,
    /// Times the node was told that the session it held with a peer
    /// ended.
    pub disconnects_reported: u64,
    /// Times the listener failed to accept a connection: for a reason of
    /// its own (no file descriptor left), after which it pauses, or
    /// because one connection was gone before it could be handed over.
    pub accepts_failed: u64,
    /// Accepted connections whose handshake did not complete: no Hello in
    /// time, a Hello this node does not answer, an initiator that is not
    /// registered, no Finish in time, or a Finish that does not verify.
    pub handshakes_failed_inbound: u64,
    /// Accepted connections closed at once, because as many handshakes as
    /// the limit allows were under way.
    pub handshakes_refused_inbound: u64,
    /// Connections this node opened whose handshake did not complete.
    pub handshakes_failed_outbound: u64,
    /// Dials that ended without a session: no endpoint, no address that
    /// may be dialled, no connection, no handshake, no time left, or a
    /// session the node did not take, for want of room or because the
    /// peer is left alone.
    pub dials_failed: u64,
    /// Protocol messages delivered to the node.
    pub frames_in: u64,
    /// Frames written to a peer in full.
    pub frames_out: u64,
    /// Protocol messages of a kind this code does not know, skipped.
    pub unknown_kind_frames: u64,
    /// Frames whose tag did not verify. Each closed its session and is not
    /// held against the peer.
    pub tag_failures: u64,
    /// Sessions closed because the peer broke a rule under its own tag or
    /// its own signature: a malformed frame, or a link message the node
    /// reported.
    pub violations: u64,
    /// Frames dropped because a queue was full: the frame offered, or, of
    /// published messages, the oldest that waited.
    pub dropped_outbound_queue_full: u64,
    /// Frames dropped because the dial they waited for ended without a
    /// session.
    pub dropped_outbound_dial_failed: u64,
    /// Frames dropped because they had waited for a dial longer than a
    /// frame may.
    pub dropped_outbound_expired: u64,
    /// Frames that still waited to be written on a session when it ended
    /// and no other session with the peer took them over.
    pub dropped_outbound_session_ended: u64,
    /// Frames the node addressed to itself, dropped.
    pub dropped_self: u64,
    /// Pings written, each after a time in which the session wrote
    /// nothing.
    pub pings_sent: u64,
    /// Pongs queued in answer to a peer's Ping.
    pub pongs_sent: u64,
    /// Sessions closed with `Close(Timeout)` because no frame of the peer
    /// came for as long as a Ping has to be answered in.
    pub sessions_timed_out: u64,
    /// Frames a session held back, reading nothing meanwhile, because its
    /// peer had sent more of their class than it may in the time.
    pub frames_delayed_inbound: u64,
    /// Connections in their handshake that were closed for a newer one:
    /// the oldest when there were as many as there may be, or the oldest
    /// of those that claimed one identity.
    pub handshakes_evicted_inbound: u64,
    /// Handshakes a peer completed more often than an identity may, each
    /// closed without a word.
    pub sessions_refused_rate: u64,
    /// Times a peer was left alone after it wrote something malformed
    /// under its own key, or the node's state reported it.
    pub cooloffs_started: u64,
    /// Frames for a peer that is left alone, dropped.
    pub dropped_outbound_cooloff: u64,
    /// Frames for a peer the node waits to dial again after it did not
    /// reach it, dropped.
    pub dropped_outbound_backoff: u64,
    /// Sessions not taken because the node held as many as it may and
    /// none could give way: told `Close(Busy)`, or closed without a word
    /// when the peer is one the node holds a link with or dialled.
    pub sessions_refused_capacity: u64,
    /// Sessions closed with `Close(Busy)` to make room for a new one.
    pub sessions_evicted: u64,
    /// Sessions closed with `Close(Unlinked)`: the node held no link with
    /// the peer for longer than a session waits for one.
    pub sessions_unlinked: u64,
}

/// The counts behind a [`TransportStats`], each one an atomic so that every
/// task of the transport can add to it.
#[derive(Default)]
pub(crate) struct Counters {
    pub(crate) sessions_established: Count,
    pub(crate) sessions_closed: Count,
    pub(crate) sessions_replaced: Count,
    pub(crate) sessions_refused: Count,
    pub(crate) disconnects_reported: Count,
    pub(crate) accepts_failed: Count,
    pub(crate) handshakes_failed_inbound: Count,
    pub(crate) handshakes_refused_inbound: Count,
    pub(crate) handshakes_failed_outbound: Count,
    pub(crate) dials_failed: Count,
    pub(crate) frames_in: Count,
    pub(crate) frames_out: Count,
    pub(crate) unknown_kind_frames: Count,
    pub(crate) tag_failures: Count,
    pub(crate) violations: Count,
    pub(crate) dropped_outbound_queue_full: Count,
    pub(crate) dropped_outbound_dial_failed: Count,
    pub(crate) dropped_outbound_expired: Count,
    pub(crate) dropped_outbound_session_ended: Count,
    pub(crate) dropped_self: Count,
    pub(crate) pings_sent: Count,
    pub(crate) pongs_sent: Count,
    pub(crate) sessions_timed_out: Count,
    pub(crate) frames_delayed_inbound: Count,
    pub(crate) handshakes_evicted_inbound: Count,
    pub(crate) sessions_refused_rate: Count,
    pub(crate) cooloffs_started: Count,
    pub(crate) dropped_outbound_cooloff: Count,
    pub(crate) dropped_outbound_backoff: Count,
    pub(crate) sessions_refused_capacity: Count,
    pub(crate) sessions_evicted: Count,
    pub(crate) sessions_unlinked: Count,
}

impl Counters {
    /// The counts as they are now.
    pub(crate) fn snapshot(&self) -> TransportStats {
        TransportStats {
            sessions_established: self.sessions_established.get(),
            sessions_closed: self.sessions_closed.get(),
            sessions_replaced: self.sessions_replaced.get(),
            sessions_refused: self.sessions_refused.get(),
            disconnects_reported: self.disconnects_reported.get(),
            accepts_failed: self.accepts_failed.get(),
            handshakes_failed_inbound: self.handshakes_failed_inbound.get(),
            handshakes_refused_inbound: self.handshakes_refused_inbound.get(),
            handshakes_failed_outbound: self.handshakes_failed_outbound.get(),
            dials_failed: self.dials_failed.get(),
            frames_in: self.frames_in.get(),
            frames_out: self.frames_out.get(),
            unknown_kind_frames: self.unknown_kind_frames.get(),
            tag_failures: self.tag_failures.get(),
            violations: self.violations.get(),
            dropped_outbound_queue_full: self.dropped_outbound_queue_full.get(),
            dropped_outbound_dial_failed: self.dropped_outbound_dial_failed.get(),
            dropped_outbound_expired: self.dropped_outbound_expired.get(),
            dropped_outbound_session_ended: self.dropped_outbound_session_ended.get(),
            dropped_self: self.dropped_self.get(),
            pings_sent: self.pings_sent.get(),
            pongs_sent: self.pongs_sent.get(),
            sessions_timed_out: self.sessions_timed_out.get(),
            frames_delayed_inbound: self.frames_delayed_inbound.get(),
            handshakes_evicted_inbound: self.handshakes_evicted_inbound.get(),
            sessions_refused_rate: self.sessions_refused_rate.get(),
            cooloffs_started: self.cooloffs_started.get(),
            dropped_outbound_cooloff: self.dropped_outbound_cooloff.get(),
            dropped_outbound_backoff: self.dropped_outbound_backoff.get(),
            sessions_refused_capacity: self.sessions_refused_capacity.get(),
            sessions_evicted: self.sessions_evicted.get(),
            sessions_unlinked: self.sessions_unlinked.get(),
        }
    }
}

/// One count. It wraps at the end of `u64` rather than panic, which no
/// transport reaches.
#[derive(Default)]
pub(crate) struct Count(AtomicU64);

impl Count {
    /// One more.
    pub(crate) fn add(&self) {
        self.add_many(1);
    }

    /// `n` more.
    pub(crate) fn add_many(&self, n: usize) {
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;
    use tokio::sync::Semaphore;

    use super::{
        backoff_delay, Counters, QueueBound, Rate, TokenBucket, TransportLimits, TransportStats,
    };
    use crate::wire::MAX_FRAME_PAYLOAD;

    // A bucket that becomes one of another rate has what a larger burst
    // has more at once, and owes what it owed.
    #[test]
    fn a_bucket_takes_another_rate_and_keeps_what_was_used() {
        let mut bucket = TokenBucket::new(Rate::per_second(10, 1), 0);
        assert_eq!(bucket.take(7, 0), Ok(()));
        bucket.become_of(Rate::per_second(20, 4), 0);
        assert_eq!(bucket.wait(13, 0), 0);
        assert_eq!(bucket.wait(14, 0), 250);
        // Seven were taken: of five nothing is left, and two are owed.
        bucket.become_of(Rate::per_second(5, 1), 0);
        assert_eq!(bucket.wait(1, 0), 3_000);
        // The same rate again changes nothing.
        bucket.become_of(Rate::per_second(5, 1), 500);
        assert_eq!(bucket.wait(1, 500), 2_500);
        assert_eq!(bucket.take(1, 2_999), Err(1));
        assert_eq!(bucket.take(1, 3_000), Ok(()));
        assert!(!bucket.is_full(7_999) && bucket.is_full(8_000));
    }

    // A session whose topics come and go is not given its burst anew each
    // time.
    #[test]
    fn a_bucket_that_shrinks_and_grows_again_is_not_refilled_by_it() {
        let mut bucket = TokenBucket::new(Rate::per_second(100, 1), 0);
        assert_eq!(bucket.take(100, 0), Ok(()));
        for _ in 0..3 {
            bucket.become_of(Rate::per_second(10, 1), 0);
            bucket.become_of(Rate::per_second(100, 1), 0);
        }
        assert_eq!(bucket.wait(1, 0), 1_000);
        assert_eq!(bucket.wait(100, 0), 100_000);
    }

    #[test]
    fn a_wait_takes_nothing_and_a_drain_takes_what_there_is() {
        let mut bucket = TokenBucket::new(Rate::per_second(10, 1), 0);
        assert_eq!(bucket.wait(10, 0), 0);
        assert_eq!(bucket.wait(10, 0), 0);
        bucket.drain(4, 0);
        assert_eq!(bucket.wait(7, 0), 1_000);
        bucket.drain(100, 0);
        assert_eq!(bucket.wait(1, 0), 1_000);
    }

    // The defaults are the values the reference implementation runs with,
    // stated here a second time, and they are already effective.
    #[test]
    fn the_defaults_are_the_documented_values_and_are_effective() {
        let limits = TransportLimits::default();
        assert_eq!(limits.max_frame_payload, 1_048_576);
        assert_eq!(limits.max_pending_inbound, 64);
        assert_eq!(limits.max_pending_per_source, 4);
        assert_eq!(limits.max_pending_per_identity, 2);
        assert_eq!(limits.violation_cooloff, Duration::from_secs(60));
        assert_eq!(limits.max_remembered, 4_096);
        assert_eq!(limits.max_sessions, 512);
        assert_eq!(limits.max_inbound_sessions, 384);
        assert_eq!(limits.session_headroom, 64);
        assert_eq!(limits.eviction_min_age, Duration::from_secs(5));
        assert_eq!(limits.stay_gap, Duration::from_secs(60));
        assert_eq!(limits.unlinked_grace, Duration::from_secs(60));
        assert_eq!(limits.maintenance_interval, Duration::from_secs(5));
        assert_eq!(limits.max_closing_sessions, 64);
        assert_eq!(limits.hello_timeout, Duration::from_secs(1));
        assert_eq!(limits.handshake_timeout, Duration::from_secs(5));
        assert_eq!(limits.connect_timeout, Duration::from_secs(5));
        assert_eq!(limits.dns_timeout, Duration::from_secs(5));
        assert_eq!(limits.max_name_lookups, 8);
        assert_eq!(limits.dial_budget, Duration::from_secs(15));
        assert_eq!(limits.backoff_base, Duration::from_secs(1));
        assert_eq!(limits.backoff_max, Duration::from_secs(60));
        assert_eq!(limits.stable_after, Duration::from_secs(30));
        assert_eq!(limits.max_endpoints_per_peer, 4);
        assert_eq!(limits.max_addrs_per_name, 4);
        assert_eq!(limits.write_timeout, Duration::from_secs(30));
        assert_eq!(limits.close_drain, Duration::from_secs(2));
        assert_eq!(limits.inbound_window, 1_024);
        assert_eq!(
            limits.control_queue,
            QueueBound {
                frames: 256,
                bytes: 1_048_576
            }
        );
        assert_eq!(
            limits.data_queue,
            QueueBound {
                frames: 1_024,
                bytes: 8_388_608
            }
        );
        assert_eq!(
            limits.recovery_queue,
            QueueBound {
                frames: 64,
                bytes: 16_777_216
            }
        );
        assert_eq!(limits.shutdown_flush, Duration::from_secs(2));
        assert_eq!(
            limits.dial_queue,
            QueueBound {
                frames: 256,
                bytes: 1_048_576
            }
        );
        assert_eq!(limits.dial_queue_age, Duration::from_secs(30));
        assert_eq!(limits.ping_after, Duration::from_secs(20));
        assert_eq!(limits.dead_after, Duration::from_secs(60));
        let second = Duration::from_secs(1);
        let rate = |burst, refill, per| Rate { burst, refill, per };
        assert_eq!(limits.control_in, rate(256, 32, second));
        assert_eq!(limits.data_in_frames, rate(2_048, 256, second));
        assert_eq!(limits.data_in_bytes, rate(8_388_608, 1_048_576, second));
        assert_eq!(limits.recovery_request_in, rate(2, 4, second));
        assert_eq!(limits.recovery_response_in_frames, rate(2, 16, second));
        assert_eq!(
            limits.recovery_response_in_bytes,
            rate(2 * (262_144 + 1_024), 4_194_304, second)
        );
        assert_eq!(limits.ping_in, rate(4, 1, 5 * second));
        // A session pings no sooner than a peer on these settings answers.
        assert_eq!(
            limits.ping_in.per / u32::try_from(limits.ping_in.refill).expect("small"),
            super::MIN_PING_AFTER
        );
        assert_eq!(limits.unknown_kind_in, rate(1_024, 1_024, 60 * second));
        assert_eq!(limits.recovery_out_rate, rate(8_388_608, 4_194_304, second));
        assert_eq!(limits.accept_rate_per_source, rate(16, 2, second));
        assert_eq!(limits.session_rate_per_identity, rate(8, 1, 5 * second));
        assert_eq!(limits.clone().effective(), limits);
    }

    // The waits of the default limits, with the whole of each and with a
    // half: one second doubled for every failure before, and a minute
    // from the seventh on, however many failures there were.
    #[test]
    fn the_wait_doubles_with_every_failure_up_to_the_most() {
        let (base, max) = (Duration::from_secs(1), Duration::from_secs(60));
        let wholes = [1, 2, 4, 8, 16, 32, 60, 60];
        for (failures, whole) in (0..).zip(wholes) {
            let whole = Duration::from_secs(whole);
            assert_eq!(backoff_delay(failures, 1_000, base, max), whole);
            assert_eq!(backoff_delay(failures, 500, base, max), whole / 2);
        }
        assert_eq!(backoff_delay(u32::MAX, 1_000, base, max), max);
        assert_eq!(
            backoff_delay(u32::MAX, 1_000, base, Duration::MAX).as_millis(),
            u128::from(u64::MAX)
        );
        // A part between the two, to the millisecond below.
        assert_eq!(backoff_delay(0, 777, base, max), Duration::from_millis(777));
        assert_eq!(
            backoff_delay(0, 999, Duration::from_millis(3), max),
            Duration::from_millis(2)
        );
        // More than the whole is the whole; no base is no wait; and a most
        // below the base is the most.
        assert_eq!(backoff_delay(3, 5_000, base, max), Duration::from_secs(8));
        assert_eq!(backoff_delay(3, 1_000, Duration::ZERO, max), Duration::ZERO);
        assert_eq!(backoff_delay(0, 1_000, max, base), base);
    }

    // A rate of nothing would hold what it bounds for ever, and one over
    // no time has no meaning: each is read as the least there is.
    #[test]
    fn a_rate_of_nothing_is_read_as_the_least_there_is() {
        let nothing = Rate {
            burst: 0,
            refill: 0,
            per: Duration::ZERO,
        };
        let least = Rate {
            burst: 1,
            refill: 1,
            per: Duration::from_millis(1),
        };
        let none = TransportLimits {
            control_in: nothing,
            data_in_frames: nothing,
            data_in_bytes: nothing,
            recovery_request_in: nothing,
            recovery_response_in_frames: nothing,
            recovery_response_in_bytes: nothing,
            ping_in: nothing,
            unknown_kind_in: nothing,
            recovery_out_rate: nothing,
            accept_rate_per_source: nothing,
            session_rate_per_identity: nothing,
            ..TransportLimits::default()
        }
        .effective();
        for rate in [
            none.control_in,
            none.data_in_frames,
            none.data_in_bytes,
            none.recovery_request_in,
            none.recovery_response_in_frames,
            none.recovery_response_in_bytes,
            none.ping_in,
            none.unknown_kind_in,
            none.recovery_out_rate,
            none.accept_rate_per_source,
            none.session_rate_per_identity,
        ] {
            assert_eq!(rate, least);
        }
        // A part of a millisecond is read as one.
        let brief = Rate {
            burst: 7,
            refill: 3,
            per: Duration::from_micros(999),
        };
        assert_eq!(
            brief.effective(),
            Rate {
                per: Duration::from_millis(1),
                ..brief
            }
        );
        assert_eq!(Rate::per_second(7, 3).effective(), Rate::per_second(7, 3));
    }

    // A bucket is full at first, gives what it has, refuses what it has
    // not and says how long that takes, and fills no further than its
    // burst.
    #[test]
    fn a_bucket_gives_its_burst_and_then_what_the_time_brings() {
        // Three at once, and two more in every second.
        let mut bucket = TokenBucket::new(Rate::per_second(3, 2), 1_000);
        assert_eq!(bucket.take(3, 1_000), Ok(()));
        assert_eq!(bucket.take(1, 1_000), Err(500));
        assert_eq!(bucket.take(1, 1_499), Err(1));
        assert_eq!(bucket.take(1, 1_500), Ok(()));
        assert_eq!(bucket.take(2, 1_500), Err(1_000));
        // Nothing was taken by the refusals.
        assert_eq!(bucket.take(2, 2_500), Ok(()));
        // An hour brings no more than the burst.
        assert_eq!(bucket.take(3, 3_602_500), Ok(()));
        assert_eq!(bucket.take(1, 3_602_500), Err(500));
        // Taking nothing is always possible.
        assert_eq!(bucket.take(0, 3_602_500), Ok(()));
    }

    // More than the bucket holds is asked as all it holds: it is given
    // when the bucket is full, and empties it.
    #[test]
    fn more_than_the_burst_is_given_when_the_bucket_is_full() {
        let mut bucket = TokenBucket::new(Rate::per_second(4, 1), 0);
        assert_eq!(bucket.take(1_000, 0), Ok(()));
        assert_eq!(bucket.take(1, 0), Err(1_000));
        assert_eq!(bucket.take(1_000, 1_000), Err(3_000));
        assert_eq!(bucket.take(u64::MAX, 4_000), Ok(()));
    }

    // A clock that goes back brings nothing, and takes nothing away.
    #[test]
    fn time_that_goes_back_brings_nothing() {
        let mut bucket = TokenBucket::new(Rate::per_second(1, 1), 5_000);
        assert_eq!(bucket.take(1, 5_000), Ok(()));
        assert_eq!(bucket.take(1, 0), Err(1_000));
        assert_eq!(bucket.take(1, 5_999), Err(1));
        assert_eq!(bucket.take(1, 6_000), Ok(()));
    }

    // The largest numbers there are make nothing overflow.
    #[test]
    fn no_rate_and_no_time_overflows() {
        let most = Rate {
            burst: u64::MAX,
            refill: u64::MAX,
            per: Duration::MAX,
        };
        let mut bucket = TokenBucket::new(most, 0);
        assert_eq!(bucket.take(u64::MAX, u64::MAX), Ok(()));
        assert!(bucket.take(u64::MAX, u64::MAX).is_err());
        let mut slow = TokenBucket::new(
            Rate {
                burst: u64::MAX,
                refill: 1,
                per: Duration::MAX,
            },
            0,
        );
        assert_eq!(slow.take(u64::MAX, 0), Ok(()));
        assert_eq!(slow.take(u64::MAX, u64::MAX), Err(u64::MAX));
        // A rate that was not made effective brings nothing, and says so.
        let mut never = TokenBucket::new(
            Rate {
                burst: 1,
                refill: 0,
                per: Duration::ZERO,
            },
            0,
        );
        assert_eq!(never.take(1, 0), Ok(()));
        assert_eq!(never.take(1, u64::MAX), Err(u64::MAX));
    }

    /// A rate small enough for a test to reach its bounds.
    fn a_rate() -> impl Strategy<Value = Rate> {
        (1..500u64, 1..500u64, 1..5_000u64).prop_map(|(burst, refill, per)| Rate {
            burst,
            refill,
            per: Duration::from_millis(per),
        })
    }

    proptest! {
        // Whatever the failures, the base and the most: a wait is between
        // a half and the whole of the base doubled so many times, never
        // above the most, and for the same random part it does not get
        // shorter as the failures add up.
        #[test]
        fn a_wait_is_within_its_bounds_and_never_shrinks_with_failures(
            failures in 0..200u32,
            permille in 500..=1_000u64,
            base_ms in 0..100_000u64,
            max_ms in 0..10_000_000u64,
        ) {
            let (base, max) = (Duration::from_millis(base_ms), Duration::from_millis(max_ms));
            let whole = u128::from(base_ms)
                .saturating_mul(2u128.saturating_pow(failures))
                .min(u128::from(max_ms));
            let wait = backoff_delay(failures, permille, base, max);
            prop_assert!(wait.as_millis() <= whole);
            prop_assert!(wait.as_millis() >= whole / 2);
            prop_assert!(wait <= max);
            prop_assert!(backoff_delay(failures + 1, permille, base, max) >= wait);
        }

        // Whatever is asked of a bucket and whenever, it never gives more
        // than its burst and what the time since it was made brought.
        #[test]
        fn a_bucket_never_gives_more_than_its_burst_and_what_the_time_brought(
            rate in a_rate(),
            asks in proptest::collection::vec((0..3_000u64, 0..800u64), 0..200),
        ) {
            let per = u128::from(u64::try_from(rate.per.as_millis()).expect("small"));
            let mut bucket = TokenBucket::new(rate, 0);
            let (mut now, mut given) = (0u64, 0u128);
            for (later, n) in asks {
                now += later;
                if bucket.take(n, now).is_ok() {
                    given += u128::from(n.min(rate.burst));
                }
                let brought = u128::from(rate.refill) * u128::from(now);
                prop_assert!(given * per <= u128::from(rate.burst) * per + brought);
            }
        }

        // What a bucket refuses it gives after exactly the wait it named,
        // and not a millisecond sooner; a refusal takes nothing.
        #[test]
        fn a_refusal_names_exactly_the_wait(
            rate in a_rate(),
            taken in 0..500u64,
            n in 1..600u64,
            at in 0..10_000u64,
        ) {
            let mut bucket = TokenBucket::new(rate, 0);
            let _ = bucket.take(taken, at);
            if let Err(wait) = bucket.take(n, at) {
                prop_assert!(wait > 0);
                let mut sooner = bucket.clone();
                prop_assert!(sooner.take(n, at + wait - 1).is_err());
                prop_assert_eq!(bucket.take(n, at + wait), Ok(()));
            }
        }

        // A bucket left alone for long enough is full again, and gives
        // its burst.
        #[test]
        fn a_bucket_left_alone_fills_again(rate in a_rate(), taken in 0..500u64) {
            let mut bucket = TokenBucket::new(rate, 0);
            let _ = bucket.take(taken, 0);
            // The burst at one token a period, at the slowest.
            let full_by = rate.burst * u64::try_from(rate.per.as_millis()).expect("small");
            prop_assert!(bucket.is_full(full_by));
            prop_assert_eq!(bucket.take(rate.burst, full_by), Ok(()));
            prop_assert!(!bucket.is_full(full_by), "and is not while it has less");
            prop_assert!(bucket.take(1, full_by).is_err());
        }
    }

    // A frame size of zero would refuse every frame and one above the
    // protocol's would accept what no peer may send; a count of more than
    // a semaphore counts would panic where the semaphore is made; a queue
    // of a session that holds no frame, or has less room than one frame,
    // would never take that frame.
    #[test]
    fn values_the_code_cannot_run_with_are_read_as_the_nearest_it_can() {
        let nothing = QueueBound {
            frames: 0,
            bytes: 0,
        };
        let none = TransportLimits {
            max_frame_payload: 0,
            max_pending_inbound: 0,
            max_pending_per_source: 0,
            max_pending_per_identity: 0,
            max_remembered: 0,
            max_closing_sessions: 0,
            maintenance_interval: Duration::ZERO,
            max_name_lookups: 0,
            control_queue: nothing,
            data_queue: nothing,
            recovery_queue: nothing,
            dial_queue: nothing,
            ..TransportLimits::default()
        }
        .effective();
        assert_eq!(none.max_frame_payload, 1);
        assert_eq!(none.max_pending_inbound, 0, "none is a setting");
        assert_eq!(none.max_pending_per_source, 0, "and here");
        assert_eq!(none.max_remembered, 0, "and here");
        assert_eq!(none.max_pending_per_identity, 1);
        assert_eq!(none.max_closing_sessions, 0, "none is a setting");
        assert_eq!(none.maintenance_interval, Duration::from_millis(1));
        assert_eq!(none.max_name_lookups, 0, "and here");
        for queue in [none.control_queue, none.data_queue, none.recovery_queue] {
            assert_eq!(
                queue,
                QueueBound {
                    frames: 1,
                    bytes: 1
                }
            );
        }
        assert_eq!(
            none.dial_queue,
            QueueBound {
                frames: 0,
                bytes: 1
            }
        );

        let many = QueueBound {
            frames: usize::MAX,
            bytes: 5,
        };
        let all = TransportLimits {
            max_frame_payload: usize::MAX,
            max_pending_inbound: usize::MAX,
            max_closing_sessions: usize::MAX,
            max_name_lookups: usize::MAX,
            control_queue: many,
            data_queue: many,
            recovery_queue: many,
            dial_queue: many,
            ..TransportLimits::default()
        }
        .effective();
        assert_eq!(all.max_frame_payload, MAX_FRAME_PAYLOAD);
        assert_eq!(
            all.max_pending_inbound,
            usize::MAX,
            "no semaphore counts it"
        );
        assert_eq!(all.max_name_lookups, Semaphore::MAX_PERMITS);
        assert_eq!(all.max_closing_sessions, Semaphore::MAX_PERMITS);
        let widened = QueueBound {
            frames: usize::MAX,
            bytes: MAX_FRAME_PAYLOAD,
        };
        for queue in [
            all.control_queue,
            all.data_queue,
            all.recovery_queue,
            all.dial_queue,
        ] {
            assert_eq!(queue, widened);
        }
    }

    // Each count is read back in the field of its name.
    #[test]
    fn a_snapshot_reads_each_count_under_its_own_name() {
        let counters = Counters::default();
        assert_eq!(counters.snapshot(), TransportStats::default());
        counters.sessions_established.add_many(1);
        counters.sessions_closed.add_many(2);
        counters.handshakes_failed_inbound.add_many(3);
        counters.handshakes_refused_inbound.add_many(4);
        counters.handshakes_failed_outbound.add_many(5);
        counters.dials_failed.add_many(6);
        counters.frames_in.add_many(7);
        counters.frames_out.add_many(8);
        counters.unknown_kind_frames.add_many(9);
        counters.tag_failures.add_many(10);
        counters.violations.add_many(11);
        counters.dropped_outbound_queue_full.add_many(12);
        counters.dropped_outbound_dial_failed.add_many(13);
        counters.dropped_outbound_expired.add_many(14);
        counters.dropped_outbound_session_ended.add_many(15);
        counters.dropped_self.add_many(16);
        counters.dropped_self.add();
        counters.accepts_failed.add_many(18);
        counters.sessions_replaced.add_many(19);
        counters.sessions_refused.add_many(20);
        counters.disconnects_reported.add_many(21);
        counters.pings_sent.add_many(22);
        counters.pongs_sent.add_many(23);
        counters.sessions_timed_out.add_many(24);
        counters.frames_delayed_inbound.add_many(25);
        counters.handshakes_evicted_inbound.add_many(26);
        counters.sessions_refused_rate.add_many(27);
        counters.cooloffs_started.add_many(28);
        counters.dropped_outbound_cooloff.add_many(29);
        counters.sessions_refused_capacity.add_many(30);
        counters.sessions_evicted.add_many(31);
        counters.sessions_unlinked.add_many(32);
        counters.dropped_outbound_backoff.add_many(33);
        assert_eq!(
            counters.snapshot(),
            TransportStats {
                sessions_established: 1,
                sessions_closed: 2,
                sessions_replaced: 19,
                sessions_refused: 20,
                disconnects_reported: 21,
                accepts_failed: 18,
                handshakes_failed_inbound: 3,
                handshakes_refused_inbound: 4,
                handshakes_failed_outbound: 5,
                dials_failed: 6,
                frames_in: 7,
                frames_out: 8,
                unknown_kind_frames: 9,
                tag_failures: 10,
                violations: 11,
                dropped_outbound_queue_full: 12,
                dropped_outbound_dial_failed: 13,
                dropped_outbound_expired: 14,
                dropped_outbound_session_ended: 15,
                dropped_self: 17,
                pings_sent: 22,
                pongs_sent: 23,
                sessions_timed_out: 24,
                frames_delayed_inbound: 25,
                handshakes_evicted_inbound: 26,
                sessions_refused_rate: 27,
                cooloffs_started: 28,
                dropped_outbound_cooloff: 29,
                sessions_refused_capacity: 30,
                sessions_evicted: 31,
                sessions_unlinked: 32,
                dropped_outbound_backoff: 33,
            }
        );
    }
}
