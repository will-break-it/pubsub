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
//! The limits here are those of the code that exists. The limits on what a
//! session may send in a given time, on how many sessions there are, the
//! pace of the recovery exchange and the keep-alive come with the code
//! that applies them.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Semaphore;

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
    /// How many accepted connections may be in their handshake at once. A
    /// connection accepted beyond that is closed at once.
    pub max_pending_inbound: usize,
    /// How long an accepted connection is given to deliver its Hello.
    pub hello_timeout: Duration,
    /// How long a handshake is given: on the accepting side from the
    /// moment the connection is accepted to the Finish, on the dialling
    /// side from the moment the connection is open to the Reply.
    pub handshake_timeout: Duration,
    /// How long opening a connection to one address is given.
    pub connect_timeout: Duration,
    /// How long resolving one host name is given, the wait for a place
    /// among the lookups in flight included.
    pub dns_timeout: Duration,
    /// How many name lookups may be in flight at once. A lookup the dial
    /// stopped waiting for is in flight until the system's resolver
    /// returns, and holds its place until then. A name that gets no place
    /// in the time a lookup is given is one that did not resolve.
    pub max_name_lookups: usize,
    /// How long one dial is given over all the endpoints of a peer.
    pub dial_budget: Duration,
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
    /// behind the link messages. When one more does not fit, the oldest
    /// that wait are dropped for it.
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

impl Default for TransportLimits {
    fn default() -> Self {
        Self {
            max_frame_payload: MAX_FRAME_PAYLOAD,
            max_pending_inbound: 64,
            hello_timeout: Duration::from_secs(1),
            handshake_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            dns_timeout: Duration::from_secs(5),
            max_name_lookups: 8,
            dial_budget: Duration::from_secs(15),
            max_endpoints_per_peer: 4,
            max_addrs_per_name: 4,
            write_timeout: Duration::from_secs(30),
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
    /// - The connections in their handshake and the name lookups in flight
    ///   are at most what a semaphore counts.
    /// - Each of a session's three queues holds one frame at least.
    /// - Each queue has room, in bytes, for one frame of the largest size.
    ///
    /// Every other value is taken as it is. A deadline of no time refuses
    /// what it bounds, and one too long for the clock to count to
    /// ([`Duration::MAX`], say) is no deadline; a count of none admits
    /// none.
    #[must_use]
    pub fn effective(mut self) -> Self {
        self.max_frame_payload = self.max_frame_payload.clamp(1, MAX_FRAME_PAYLOAD);
        self.max_pending_inbound = self.max_pending_inbound.min(Semaphore::MAX_PERMITS);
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
    /// may be dialled, no connection, no handshake, or no time left.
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

    use tokio::sync::Semaphore;

    use super::{Counters, QueueBound, TransportLimits, TransportStats};
    use crate::wire::MAX_FRAME_PAYLOAD;

    // The defaults are the values the reference implementation runs with,
    // stated here a second time, and they are already effective.
    #[test]
    fn the_defaults_are_the_documented_values_and_are_effective() {
        let limits = TransportLimits::default();
        assert_eq!(limits.max_frame_payload, 1_048_576);
        assert_eq!(limits.max_pending_inbound, 64);
        assert_eq!(limits.hello_timeout, Duration::from_secs(1));
        assert_eq!(limits.handshake_timeout, Duration::from_secs(5));
        assert_eq!(limits.connect_timeout, Duration::from_secs(5));
        assert_eq!(limits.dns_timeout, Duration::from_secs(5));
        assert_eq!(limits.max_name_lookups, 8);
        assert_eq!(limits.dial_budget, Duration::from_secs(15));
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
        assert_eq!(limits.clone().effective(), limits);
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
            max_name_lookups: usize::MAX,
            control_queue: many,
            data_queue: many,
            recovery_queue: many,
            dial_queue: many,
            ..TransportLimits::default()
        }
        .effective();
        assert_eq!(all.max_frame_payload, MAX_FRAME_PAYLOAD);
        assert_eq!(all.max_pending_inbound, Semaphore::MAX_PERMITS);
        assert_eq!(all.max_name_lookups, Semaphore::MAX_PERMITS);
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
            }
        );
    }
}
