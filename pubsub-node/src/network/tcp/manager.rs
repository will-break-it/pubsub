//! The table of sessions: which session, if any, the node holds with each
//! peer, and the frames that wait for a dial to a peer it holds none with.
//!
//! The node holds at most one session with a peer. Every rule about which
//! one is here, and each is applied under the table's lock, which is held
//! for a change to the table and never across a wait.
//!
//! **Two sessions with one peer.** A handshake that completes while the
//! node holds a session with the same peer gives a second authenticated
//! session, and one of the two goes ([`keeps_new`]):
//!
//! - Opened from the same side, the new one takes the place of the one
//!   held: the peer opened it because the other is a connection it has
//!   given up.
//! - Opened from opposite sides, the one the smaller key opened stays,
//!   whichever came first
//!   ([`resolve_collision`](super::session::resolve_collision)). Both ends
//!   reach that answer from the two keys alone, so both keep the same one.
//!
//! The session that goes is told `Close(Duplicate)`. The frames that still
//! waited to be written on it are moved to the session that stays, ahead of
//! anything offered later. What was already written on it is the peer's to
//! have read or not. When two nodes dial each other at the same moment
//! that is everything the node with the larger key had waiting for its
//! dial: it wrote it on the session it dialled as soon as it held it, and
//! its peer, holding its own by then, refuses that session and reads
//! nothing from it. Those frames are lost.
//!
//! Nothing before authentication counts. A Hello names an identity and
//! proves nothing: the table learns of a session when its handshake has
//! completed, so a connection that claims to be a peer and stops there
//! neither takes the frames that wait for the node's own dial to that peer
//! nor holds the dial up.
//!
//! **The node is told when a session it held ended.** A session the node
//! holds is the only one whose frames reach the node's mailbox, and when
//! it stops being held, for whatever reason, the word that it ended goes
//! into the mailbox at that moment
//! ([`Inbound::PeerDisconnected`](crate::network::Inbound)): when its
//! connection failed or the peer closed it, when the node closed it, and
//! also when another session with the same peer took its place. A session
//! the node never held, one that lost to the session held at the moment it
//! was authenticated, delivers nothing and nothing is said of it. So the
//! mailbox has, for one peer, the frames of one session, the word that it
//! ended, the frames of the next. The node's state drops its links with
//! the peer at that word and forms them again by the handshake; the other
//! end of the session that ended is told the same of it.
//!
//! **Shutting down** ([`Shared::begin_flush`]): from then on nothing is
//! taken to send and no session the peer opens is taken; the sessions held
//! write what waits and close; a dial under way may still complete, write
//! the frames that waited for it, and close. A dial is under way from the
//! send that asked for it, whether or not its task has run yet.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::MutexGuard;

use tokio::time::Instant;

use super::admission::Source;
use super::dial::DialQueue;
use super::frame::CloseReason;
use super::peer::{Lane, Offered, Outbound, Running, SessionHandle};
use super::session::{resolve_collision, Collision};
use super::Shared;
use crate::error::NetworkError;
use crate::network::Inbound;
use crate::peer::PeerId;

/// A dial to one peer, from when it is asked for until the table is told
/// how it ended: the frames that wait for it, and its place among what a
/// shutdown waits for.
struct Dialling {
    waiting: DialQueue,
    /// Taken where the dial is asked for, under the table's lock: a
    /// shutdown that begins before the dial's task has run waits for it.
    _counted: Running,
}

/// What the node holds for one peer: a session, a dial under way with the
/// frames that wait for it, or both. A peer with neither has no entry.
#[derive(Default)]
pub(super) struct PeerEntry {
    session: Option<SessionHandle>,
    dial: Option<Dialling>,
}

/// The peers the node holds a session with or is dialling, and whether the
/// node is shutting down.
#[derive(Default)]
pub(super) struct Table {
    peers: BTreeMap<PeerId, PeerEntry>,
    /// Until when the sessions may write what waits, once the node is
    /// shutting down.
    closing: Option<Instant>,
}

impl Table {
    /// How many peers the node holds anything for.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.peers.len()
    }

    /// Whether the session held with `peer`, if there is one, is one this
    /// node opened.
    #[cfg(test)]
    pub(super) fn dialled(&self, peer: &PeerId) -> Option<bool> {
        let session = self.peers.get(peer)?.session.as_ref()?;
        Some(session.dialled)
    }
}

/// What the table made of a session whose handshake completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Installed {
    /// It is the session the node holds with the peer.
    Held,
    /// It is not: the node keeps the one it holds, or is shutting down.
    /// The reason is said to the peer and the session delivers nothing.
    Refused(CloseReason),
    /// It is not, and nothing is said to the peer: the connection is
    /// closed.
    Dropped,
}

/// Whether a newly authenticated session takes the place of the one held
/// with the same peer. `collision` is what the two keys say of two
/// sessions opened from opposite sides.
///
/// Opened from the same side, the new one does: the old one is a
/// connection the peer has given up. Opened from opposite sides, the one
/// the smaller key opened is kept, whichever of the two is the new one.
pub(crate) fn keeps_new(collision: Collision, held_dialled: bool, new_dialled: bool) -> bool {
    if held_dialled == new_dialled {
        return true;
    }
    match collision {
        Collision::KeepOutbound => new_dialled,
        Collision::KeepInbound => !new_dialled,
    }
}

/// What an install dropped, for the counts and the log.
#[derive(Default)]
struct Dropped {
    /// Frames that had waited for the dial longer than a frame may.
    expired: usize,
    /// Frames the session's queues had no room for.
    refused: usize,
}

impl Shared {
    pub(super) fn table(&self) -> MutexGuard<'_, Table> {
        // Nothing panics while it holds the table; were it to, the table
        // would still be what the last complete change left.
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn connected_peers(&self) -> BTreeSet<PeerId> {
        let table = self.table();
        let connected = table.peers.iter().filter(|(_, e)| e.session.is_some());
        connected.map(|(peer, _)| peer.clone()).collect()
    }

    /// Puts the word that the session with `peer` ended in the node's
    /// mailbox. Called with the session's gate held, as it closes.
    pub(super) fn say_disconnected(&self, peer: &PeerId) {
        if self.deliver(Inbound::PeerDisconnected(peer.clone())) {
            self.stats.disconnects_reported.add();
        }
    }

    /// Offers `payload` to `outbound`, and says how many frames were
    /// dropped by it: the payload itself, or the frames that went for it.
    fn queue(&self, outbound: &Outbound, lane: Lane, payload: Vec<u8>) -> (usize, Offered) {
        let bound = match lane {
            Lane::Control => self.limits.control_queue,
            Lane::Data => self.limits.data_queue,
            Lane::Recovery => self.limits.recovery_queue,
        };
        let offered = outbound.offer(lane, payload, bound);
        let dropped = match offered {
            Offered::Queued { evicted } => evicted,
            Offered::Refused | Offered::NotReading => 1,
        };
        (dropped, offered)
    }

    /// The send path: `payload` goes to the queue of `lane` of the session
    /// with `to`; with no session it waits for the dial to `to`, which is
    /// started if none is under way. A payload for a peer that is left
    /// alone after a violation is dropped, and starts no dial.
    ///
    /// A control frame that finds its queue full closes the session: the
    /// peer has not read for as long as it took to fill it.
    pub(super) fn offer(
        &self,
        to: &PeerId,
        lane: Lane,
        payload: Vec<u8>,
    ) -> Result<(), NetworkError> {
        if *to == self.self_id {
            self.stats.dropped_self.add();
            return Ok(());
        }
        if self.is_cooling(to) {
            self.stats.dropped_outbound_cooloff.add();
            return Ok(());
        }
        let mut table = self.table();
        if table.closing.is_some() {
            return Err(NetworkError::Closed);
        }
        let entry = table.peers.entry(to.clone()).or_default();
        if let Some(session) = &entry.session {
            let (dropped, offered) = self.queue(&session.outbound, lane, payload);
            if offered == Offered::NotReading {
                session.close(CloseReason::Timeout);
            }
            drop(table);
            self.dropped_for_want_of_room(to, "session", dropped);
            return Ok(());
        }
        let bound = self.limits.dial_queue;
        if let Some(dial) = &mut entry.dial {
            let room = dial.waiting.push(Instant::now(), lane, payload, bound);
            drop(table);
            self.dropped_for_want_of_room(to, "dial", usize::from(!room));
            return Ok(());
        }
        let mut waiting = DialQueue::default();
        let room = waiting.push(Instant::now(), lane, payload, bound);
        // Counted here and not by the dial's task, which runs later: the
        // node may shut down before it does.
        entry.dial = Some(Dialling {
            waiting,
            _counted: Running::new(self),
        });
        if self.dials.send(to.clone()).is_err() {
            // The task that dials is gone, and the transport with it.
            table.peers.remove(to);
            return Err(NetworkError::Closed);
        }
        drop(table);
        self.dropped_for_want_of_room(to, "dial", usize::from(!room));
        Ok(())
    }

    /// `dropped` frames for `to` found no room in the queue they were
    /// offered to, or were dropped to make room there: counted, and said
    /// at debug, since a peer that reads slowly causes one of these for
    /// every frame the node sends it.
    fn dropped_for_want_of_room(&self, to: &PeerId, queue: &'static str, dropped: usize) {
        if dropped == 0 {
            return;
        }
        self.stats.dropped_outbound_queue_full.add_many(dropped);
        tracing::debug!(
            target: "pubsub_node::network::tcp",
            peer = %to,
            queue,
            dropped,
            "send.dropped",
        );
    }

    /// What the two keys say of two sessions with `peer` opened from
    /// opposite sides.
    fn collision_with(&self, peer: &PeerId) -> Collision {
        match peer.ed25519_bytes() {
            Some(peer_key) => resolve_collision(&self.self_key, peer_key),
            // No session is authenticated under a key that is not one. Were
            // it to happen, the session the peer opened is the one kept.
            None => Collision::KeepInbound,
        }
    }

    /// A handshake with `peer` completed, and `session` is what it gave.
    ///
    /// With no session held, it is the node's session with `peer` from now
    /// on. Beside one that is held, one of the two goes ([`keeps_new`]).
    /// If the held one goes: the node is told that the session with `peer`
    /// ended, before the new session delivers anything; the frames that
    /// still waited on it are moved to the new one, in their order and
    /// ahead of everything else; and it is closed as a duplicate. If the
    /// new one goes, nothing the node holds changes.
    ///
    /// The frames that waited for a dial to `peer` are offered to the
    /// session that stays, in the order they were sent, under the table's
    /// lock: a frame sent meanwhile comes after them. A session the peer
    /// opened takes those frames and leaves the node's own dial, if one is
    /// under way, to run to its end. A session that dial then gives meets
    /// the peer's as any second session does: when the node's key is the
    /// smaller it takes the place of the peer's, and both nodes are told
    /// that a session ended.
    ///
    /// While the node is shutting down a session the peer opened is not
    /// taken, and one the node dialled is taken to write what waited for
    /// it and close.
    pub(super) fn install(&self, peer: &PeerId, session: SessionHandle) -> Installed {
        let now = Instant::now();
        let mut table = self.table();
        let closing = table.closing;
        if closing.is_some() && !session.dialled {
            drop(table);
            self.stats.sessions_refused.add();
            return Installed::Refused(CloseReason::Shutdown);
        }
        let collision = self.collision_with(peer);
        let entry = table.peers.entry(peer.clone()).or_default();
        // The session of the dial ends the dial, and is counted itself by
        // now; a session the peer opened leaves the dial under way.
        let waited = if session.dialled {
            entry.dial.take().map(|dial| dial.waiting)
        } else {
            let dial = entry.dial.as_mut();
            dial.map(|dial| std::mem::take(&mut dial.waiting))
        };
        let mut dropped = Dropped::default();
        let mut fresh = Vec::new();
        if let Some(mut waited) = waited {
            (fresh, dropped.expired) = waited.drain(now, self.limits.dial_queue_age);
        }

        let stays = match entry.session.take() {
            Some(held) if !keeps_new(collision, held.dialled, session.dialled) => {
                // The new one goes. What waited for the dial, if this was
                // the dial, is the held session's to write.
                for (lane, payload) in fresh {
                    let (lost, _) = self.queue(&held.outbound, lane, payload);
                    dropped.refused = dropped.refused.saturating_add(lost);
                }
                entry.session = Some(held);
                drop(table);
                self.stats.sessions_refused.add();
                self.frames_dropped_at_install(peer, &dropped);
                return Installed::Refused(CloseReason::Duplicate);
            }
            replaced => replaced,
        };
        let moved = match &stays {
            Some(replaced) => replaced.outbound.drain(),
            None => Vec::new(),
        };
        let replaced = stays.is_some();
        if let Some(old) = stays {
            // Its reason first: a reader that finds the gate closed finds
            // the reason there. Then the word that the old session ended,
            // before the new one is held and can deliver.
            old.close(CloseReason::Duplicate);
            old.gate.close(|| self.say_disconnected(peer));
        }
        for (lane, payload) in moved.into_iter().chain(fresh) {
            let (lost, _) = self.queue(&session.outbound, lane, payload);
            dropped.refused = dropped.refused.saturating_add(lost);
        }
        session.gate.open();
        if let Some(until) = closing {
            session.flush(until);
        }
        entry.session = Some(session);
        drop(table);
        if replaced {
            self.stats.sessions_replaced.add();
        }
        self.frames_dropped_at_install(peer, &dropped);
        Installed::Held
    }

    /// Counts what an install dropped, and says it.
    fn frames_dropped_at_install(&self, peer: &PeerId, dropped: &Dropped) {
        let Dropped { expired, refused } = *dropped;
        self.stats.dropped_outbound_expired.add_many(expired);
        self.stats.dropped_outbound_queue_full.add_many(refused);
        if expired > 0 || refused > 0 {
            tracing::info!(
                target: "pubsub_node::network::tcp",
                peer = %peer,
                expired,
                refused,
                "dial.frames_dropped",
            );
        }
    }

    /// The dial to `peer` ended without a session, because of `why`: the
    /// frames that waited for it are dropped.
    pub(super) fn dial_failed(&self, peer: &PeerId, why: &'static str) {
        self.stats.dials_failed.add();
        let mut table = self.table();
        let mut dropped = 0usize;
        if let Some(entry) = table.peers.get_mut(peer) {
            if let Some(dial) = entry.dial.take() {
                dropped = dial.waiting.len();
            }
            if entry.session.is_none() {
                table.peers.remove(peer);
            }
        }
        drop(table);
        self.stats.dropped_outbound_dial_failed.add_many(dropped);
        // At debug: a dial is started by a message of the node's own, and
        // the node answers what a peer asks of it. A registered peer that
        // cannot be dialled, and that closes its session before the
        // answer, has this said once for each request it sends. Counted
        // in `dials_failed` whatever the level.
        tracing::debug!(
            target: "pubsub_node::network::tcp",
            peer = %peer,
            why,
            dropped,
            "dial.failed",
        );
    }

    /// The session numbered `number` with `peer` is over. If it is the one
    /// the node holds with `peer`, the node holds none from now on and is
    /// told that the session ended; the frames that still waited on it are
    /// dropped and counted. Returns how many that was.
    ///
    /// A session another one took the place of was given up when that
    /// happened, and one the node never held was never the node's: of
    /// either, nothing is left to do here.
    pub(super) fn session_ended(&self, peer: &PeerId, number: u64) -> usize {
        let mut table = self.table();
        let Some(entry) = table.peers.get_mut(peer) else {
            return 0;
        };
        let mut unwritten = 0usize;
        if entry
            .session
            .as_ref()
            .is_some_and(|held| held.number == number)
        {
            if let Some(ended) = entry.session.take() {
                unwritten = ended.outbound.drain().len();
                ended.gate.close(|| self.say_disconnected(peer));
            }
        }
        if entry.session.is_none() && entry.dial.is_none() {
            table.peers.remove(peer);
        }
        drop(table);
        self.stats
            .dropped_outbound_session_ended
            .add_many(unwritten);
        unwritten
    }

    /// Has the session with `peer`, if there is one, closed with `reason`.
    /// Returns where its connection came from, of a session the peer
    /// opened.
    pub(super) fn close_session(&self, peer: &PeerId, reason: CloseReason) -> Option<Source> {
        let table = self.table();
        let entry = table.peers.get(peer);
        let session = entry.and_then(|entry| entry.session.as_ref())?;
        session.close(reason);
        session.source
    }

    /// The node is shutting down: nothing more is taken to send, every
    /// session held writes what waits, until `until` at the latest, and
    /// closes, and the listener stops. The first call decides the moment.
    pub(super) fn begin_flush(&self, until: Instant) {
        let mut table = self.table();
        if table.closing.is_some() {
            return;
        }
        table.closing = Some(until);
        for entry in table.peers.values() {
            if let Some(session) = &entry.session {
                session.flush(until);
            }
        }
        drop(table);
        self.closing.send_replace(Some(until));
    }
}

#[cfg(test)]
mod tests {
    use super::super::session::Collision::{KeepInbound, KeepOutbound};
    use super::keeps_new;

    // Which of two sessions with one peer stays, for every case: opened
    // from the same side, the new one; opened from opposite sides, the one
    // the smaller key opened, whichever came first.
    #[test]
    fn which_of_two_sessions_stays() {
        // (what the keys say, the held one was dialled, the new one was
        // dialled) and whether the new one stays.
        let cases = [
            (KeepOutbound, true, true, true),
            (KeepOutbound, false, false, true),
            (KeepInbound, true, true, true),
            (KeepInbound, false, false, true),
            // This node's key is the smaller: the session it opened stays.
            (KeepOutbound, false, true, true),
            (KeepOutbound, true, false, false),
            // The peer's is: the session the peer opened stays.
            (KeepInbound, true, false, true),
            (KeepInbound, false, true, false),
        ];
        for (collision, held, new, stays) in cases {
            assert_eq!(
                keeps_new(collision, held, new),
                stays,
                "{collision:?}, held dialled: {held}, new dialled: {new}"
            );
        }
    }

    // The two ends of a collision keep the same session. One end sees the
    // two sessions as (the one it dialled, the one the peer dialled) and
    // the other end the other way about, with the keys' answer mirrored;
    // in whichever order each end came to hold them, the session that
    // stays at one end is the session that stays at the other.
    #[test]
    fn both_ends_of_a_collision_keep_the_same_session() {
        // At the end whose key is the smaller, and at the other.
        let ends = [KeepOutbound, KeepInbound];
        // Whether the session the smaller key opened stays, at each end,
        // for each order: the end's own session first, or the peer's.
        for own_first_at_smaller in [true, false] {
            for own_first_at_larger in [true, false] {
                let stays_at_smaller = {
                    let (held, new) = (own_first_at_smaller, !own_first_at_smaller);
                    // `true` when the new one stays; the new one is the
                    // end's own session when the peer's came first.
                    keeps_new(ends[0], held, new) == new
                };
                let stays_at_larger = {
                    let (held, new) = (own_first_at_larger, !own_first_at_larger);
                    // At the larger end the smaller key's session is the
                    // peer's: the one this end did not dial.
                    keeps_new(ends[1], held, new) != new
                };
                assert!(stays_at_smaller, "the smaller end keeps its own");
                assert!(stays_at_larger, "the larger end keeps the peer's");
            }
        }
    }
}
