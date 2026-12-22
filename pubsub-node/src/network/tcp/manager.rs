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
//! **So many sessions and no more** ([`Shared::install`]). The node holds
//! `max_sessions` sessions, of which `max_inbound_sessions` may be ones a
//! peer opened. A session that would be one more makes room for itself by
//! evicting another, which is told `Close(Busy)`: one whose peer the node
//! holds no link with, that is not younger than `eviction_min_age`, and
//! of those the one on which no protocol message went either way for the
//! longest. A session with a peer the node holds a link with is never
//! evicted, and neither is a young one: it may be about to carry a link
//! the node's state has not recorded yet.
//!
//! How old a session is, for that, is how long its peer has been with the
//! node: since the first of the sessions that followed one another, each
//! taking the place of the one before or coming within `stay_gap` of its
//! end ([`Stays`](super::admission::Stays)). A peer cannot make itself
//! young by opening its session again.
//!
//! When no session can give way, a session the peer opened, of a peer the
//! node holds no link with, is refused with `Close(Busy)`: the dialler
//! can tell a full node from an unreachable one. A session of a peer the
//! node holds a link with, and one the node itself dialled, is taken
//! over the bound, up to `session_headroom` more; beyond that it is
//! closed without a word. So a peer the node holds a link with is never
//! told that the node is busy: between linked peers a refusal would be a
//! statement the protocol does not make.
//!
//! Which peers the node holds a link with is the node's answer
//! ([`SessionPolicy::linked`](crate::network::SessionPolicy)), read from
//! its state under the state's lock, and asked for with the table free:
//! only when a session wants room, and for the sessions that wait for a
//! link ([`Shared::reap_unlinked`]). Before the node gave its answers it
//! holds a link with nobody.
//!
//! **Shutting down** ([`Shared::begin_flush`]): from then on nothing is
//! taken to send and no session the peer opens is taken; the sessions held
//! write what waits and close; a dial under way may still complete, write
//! the frames that waited for it, and close. A dial is under way from the
//! send that asked for it, whether or not its task has run yet.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::MutexGuard;
use std::time::Duration;

use tokio::time::Instant;

use super::admission::{Source, Unreached};
use super::dial::DialQueue;
use super::frame::CloseReason;
use super::peer::{Lane, Offered, Outbound, Route, Running, SessionHandle};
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
    /// When the transport first found the session held with the peer
    /// and no link of the node with it, if it has since found none. It is
    /// the session's: one that takes its place starts without.
    unlinked_since: Option<Instant>,
    /// When the stay began that the session held with the peer is of, as
    /// the transport's counts read the time. It outlasts a session that
    /// another takes the place of.
    since: u64,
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
    /// How many sessions the node holds, and how many of them a peer
    /// opened.
    fn sessions(&self) -> (usize, usize) {
        let held = self.peers.values().filter_map(|e| e.session.as_ref());
        held.fold((0, 0), |(all, inbound), session| {
            let opened_by_peer = usize::from(!session.dialled);
            (all + 1, inbound + opened_by_peer)
        })
    }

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

/// What a session that wants room gets.
enum Room {
    /// The session held with this peer gave way.
    Made,
    /// None gave way, and the session is taken over the bound.
    Over,
    /// None gave way, and the session is not taken: this is what it is
    /// told.
    None(Installed),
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
    fn queue(&self, outbound: &Outbound, route: Route, payload: Vec<u8>) -> (usize, Offered) {
        let bound = match route.lane {
            Lane::Control => self.limits.control_queue,
            Lane::Data => self.limits.data_queue,
            Lane::Request | Lane::Answer => self.limits.recovery_queue,
        };
        let offered = outbound.offer(route, payload, bound);
        let dropped = match offered {
            Offered::Queued { evicted } => evicted,
            Offered::Refused | Offered::NotReading => 1,
        };
        (dropped, offered)
    }

    /// The send path: `payload` goes to the queue `route` names of the session
    /// with `to`; with no session it waits for the dial to `to`, which is
    /// started if none is under way. A payload for a peer that is left
    /// alone after a violation is dropped, and starts no dial; so is one
    /// that would start a dial to a peer the node waits to dial again.
    ///
    /// A control frame that finds its queue full closes the session: the
    /// peer has not read for as long as it took to fill it.
    pub(super) fn offer(
        &self,
        to: &PeerId,
        route: Route,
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
            session.activity.store(self.now_ms(), Ordering::Relaxed);
            let (dropped, offered) = self.queue(&session.outbound, route, payload);
            if offered == Offered::NotReading {
                session.close(CloseReason::Timeout);
            }
            drop(table);
            self.dropped_for_want_of_room(to, "session", dropped);
            return Ok(());
        }
        let bound = self.limits.dial_queue;
        if let Some(dial) = &mut entry.dial {
            let room = dial.waiting.push(Instant::now(), route, payload, bound);
            drop(table);
            self.dropped_for_want_of_room(to, "dial", usize::from(!room));
            return Ok(());
        }
        if self.left_alone(&Unreached::Peer(to.clone())).is_some() {
            // The entry is the one made above: a peer the node holds
            // nothing for has none.
            table.peers.remove(to);
            drop(table);
            self.stats.dropped_outbound_backoff.add();
            return Ok(());
        }
        let mut waiting = DialQueue::default();
        let room = waiting.push(Instant::now(), route, payload, bound);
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
    ///
    /// A session that would be one more than the node may hold makes room
    /// for itself or is not taken (the module's text says which). The
    /// node's answer about its links is asked for with the table free,
    /// and what it is used for is decided under the table's lock.
    pub(super) fn install(&self, peer: &PeerId, session: SessionHandle) -> Installed {
        let mut linked = None;
        loop {
            let table = self.table();
            if linked.is_none() && self.wants_room(&table, peer, session.dialled) {
                drop(table);
                let policy = self.policy();
                linked = Some(policy.map(|policy| policy.linked()).unwrap_or_default());
                continue;
            }
            let linked = linked.unwrap_or_default();
            return self.install_in(table, peer, session, &linked);
        }
    }

    /// Whether a new session with `peer` would be one more than the node
    /// may hold. A session beside one already held with the same peer is
    /// not one more: one of the two goes.
    fn wants_room(&self, table: &Table, peer: &PeerId, dialled: bool) -> bool {
        let held_with_peer = table.peers.get(peer).is_some_and(|e| e.session.is_some());
        if table.closing.is_some() || held_with_peer {
            return false;
        }
        let (held, inbound) = table.sessions();
        held >= self.limits.max_sessions
            || (!dialled && inbound >= self.limits.max_inbound_sessions)
    }

    /// Makes room for a new session with `peer`, in a table that holds as
    /// many as it may: the session that gives way is closed with
    /// `Close(Busy)`, and the node is told that it ended.
    fn make_room(
        &self,
        table: &mut Table,
        peer: &PeerId,
        dialled: bool,
        linked: &BTreeSet<PeerId>,
        now_ms: u64,
    ) -> Room {
        let (held, inbound) = table.sessions();
        // When the sessions that peers opened are as many as there may
        // be, and this is one more of them, one of those has to go: then
        // neither count is higher after the exchange than before it.
        let of_a_peer = !dialled && inbound >= self.limits.max_inbound_sessions;
        let min_age = self.limits.eviction_min_age.as_millis();
        let min_age = u64::try_from(min_age).unwrap_or(u64::MAX);
        let candidates = table.peers.iter().filter_map(|(other, entry)| {
            let session = entry.session.as_ref()?;
            // The age of the peer's stay, and not of this session of it.
            let old_enough = now_ms.saturating_sub(entry.since) >= min_age;
            let gives_way =
                !linked.contains(other) && old_enough && !(of_a_peer && session.dialled);
            gives_way.then(|| (session.activity.load(Ordering::Relaxed), other.clone()))
        });
        if let Some((_, victim)) = candidates.min() {
            let mut unwritten = 0;
            if let Some(entry) = table.peers.get_mut(&victim) {
                if let Some(evicted) = entry.session.take() {
                    unwritten = evicted.outbound.drain().len();
                    // Its reason first, as for a session that is replaced.
                    evicted.close(CloseReason::Busy);
                    evicted.gate.close(|| self.say_disconnected(&victim));
                    self.stay_ended(&victim, entry.since, now_ms);
                }
                if entry.dial.is_none() {
                    table.peers.remove(&victim);
                }
            }
            self.stats.sessions_evicted.add();
            self.stats
                .dropped_outbound_session_ended
                .add_many(unwritten);
            return Room::Made;
        }
        let most = self
            .limits
            .max_sessions
            .saturating_add(self.limits.session_headroom);
        let wanted = dialled || linked.contains(peer);
        if wanted && held < most {
            return Room::Over;
        }
        self.stats.sessions_refused_capacity.add();
        if wanted {
            // Never told that the node is busy.
            Room::None(Installed::Dropped)
        } else {
            Room::None(Installed::Refused(CloseReason::Busy))
        }
    }

    /// The install proper, under the table's lock.
    fn install_in(
        &self,
        mut table: MutexGuard<'_, Table>,
        peer: &PeerId,
        session: SessionHandle,
        linked: &BTreeSet<PeerId>,
    ) -> Installed {
        let now = Instant::now();
        let now_ms = self.now_ms();
        let closing = table.closing;
        if closing.is_some() && !session.dialled {
            drop(table);
            self.stats.sessions_refused.add();
            return Installed::Refused(CloseReason::Shutdown);
        }
        // Under the table's lock, which a violation's cool-off is started
        // under: a cool-off started before is seen here, and one started
        // after finds this session held, and closes it.
        if self.is_cooling(peer) {
            drop(table);
            if session.dialled {
                // The dial this session came of is over, and what waited
                // for it is not written to a peer that is left alone.
                self.dial_failed(peer, "cooling_off", None);
            }
            return Installed::Dropped;
        }
        if self.wants_room(&table, peer, session.dialled) {
            let room = self.make_room(&mut table, peer, session.dialled, linked, now_ms);
            if let Room::None(not_taken) = room {
                drop(table);
                if session.dialled {
                    // The dial this session came of ended without a
                    // session: what waited for it has none to be written
                    // on. The peer was reached and the node has no room
                    // for it, so it does not dial it again at once.
                    let wait = self.peer_failed(peer);
                    self.dial_failed(peer, "no_room", Some(wait));
                }
                return not_taken;
            }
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
                for (route, payload) in fresh {
                    let (lost, _) = self.queue(&held.outbound, route, payload);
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
        for (route, payload) in moved.into_iter().chain(fresh) {
            let (lost, _) = self.queue(&session.outbound, route, payload);
            dropped.refused = dropped.refused.saturating_add(lost);
        }
        session.gate.open();
        if let Some(until) = closing {
            session.flush(until);
        }
        if !replaced {
            // The first session of a stay, or the next of one that goes
            // on: the peer was here until a moment ago.
            let gap = self.limits.stay_gap;
            let went_on = self.book().stays.resumed(peer, now_ms, gap);
            entry.since = went_on.unwrap_or(now_ms);
        }
        // Whether it carries a link is asked of this session anew.
        entry.unlinked_since = None;
        entry.session = Some(session);
        drop(table);
        if replaced {
            self.stats.sessions_replaced.add();
        }
        self.frames_dropped_at_install(peer, &dropped);
        Installed::Held
    }

    /// The session held with `peer`, of a stay that began at `since`, is
    /// held no more, and no other took its place: a session with `peer`
    /// that comes soon goes on with the stay. Called under the table's
    /// lock, which is taken before the book's.
    fn stay_ended(&self, peer: &PeerId, since: u64, now_ms: u64) {
        let at_most = self.limits.max_remembered;
        self.book().stays.ended(peer, since, now_ms, at_most);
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
    /// frames that waited for it are dropped. `wait` is how long the peer
    /// is not dialled again, if it is known here.
    pub(super) fn dial_failed(&self, peer: &PeerId, why: &'static str, wait: Option<Duration>) {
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
        // At info: a peer that is not reached is not dialled again for a
        // while, longer each time, so one peer has this said a few times
        // a minute at first and once a minute in the end.
        let wait_ms = wait.map(|wait| u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
        tracing::info!(
            target: "pubsub_node::network::tcp",
            peer = %peer,
            why,
            dropped,
            wait_ms,
            "dial.failed",
        );
    }

    /// The session numbered `number` with `peer` is over. If it is the one
    /// the node holds with `peer`, the node holds none from now on and is
    /// told that the session ended; the frames that still waited on it are
    /// dropped and counted. Returns how many that was.
    ///
    /// `by_the_peer` says whether the peer ended it, or the loss of its
    /// connection did, and not this node for a reason of its own: only
    /// then is a session that did not last held against the peer
    /// ([`session_lasted`](Self::session_lasted)).
    ///
    /// A session another one took the place of was given up when that
    /// happened, and one the node never held was never the node's: of
    /// either, nothing is left to do here.
    pub(super) fn session_ended(&self, peer: &PeerId, number: u64, by_the_peer: bool) -> usize {
        let mut table = self.table();
        let Some(entry) = table.peers.get_mut(peer) else {
            return 0;
        };
        let mut unwritten = 0usize;
        let mut lasted = None;
        if entry
            .session
            .as_ref()
            .is_some_and(|held| held.number == number)
        {
            if let Some(ended) = entry.session.take() {
                unwritten = ended.outbound.drain().len();
                ended.gate.close(|| self.say_disconnected(peer));
                lasted = Some(Instant::now().saturating_duration_since(ended.established));
                self.stay_ended(peer, entry.since, self.now_ms());
            }
        }
        if entry.session.is_none() && entry.dial.is_none() {
            table.peers.remove(peer);
        }
        // A node that is shutting down ends its sessions itself.
        let lasted = lasted.filter(|_| table.closing.is_none());
        drop(table);
        if let Some(lasted) = lasted {
            self.session_lasted(peer, lasted, by_the_peer);
        }
        self.stats
            .dropped_outbound_session_ended
            .add_many(unwritten);
        unwritten
    }

    /// `peer` broke the rules: it is left alone for a while, and so is
    /// `source`, where a connection of its came from, and where the
    /// session the node holds with it came from; that session, if there
    /// is one, is closed with `Close(Violation)`. All of it under the
    /// table's lock, which a session is taken under: no session of the
    /// peer is taken between the close and the cool-off.
    pub(super) fn violated(&self, peer: &PeerId, source: Option<Source>) {
        let table = self.table();
        let held = table
            .peers
            .get(peer)
            .and_then(|entry| entry.session.as_ref());
        let held_source = held.and_then(|session| session.source);
        self.cool_off(
            peer,
            source,
            held_source.filter(|held| Some(*held) != source),
        );
        if let Some(session) = held {
            session.close(CloseReason::Violation);
        }
    }

    /// Closes, with `Close(Unlinked)`, the sessions held with peers the
    /// node has held no link with for
    /// [`unlinked_grace`](super::TransportLimits::unlinked_grace), counted
    /// from the first call that found none. Nothing before the node gave
    /// its answers about its peers.
    ///
    /// A session is opened for a link, and the link handshake follows the
    /// session's: a session that has had the time for it and carries no
    /// link is one the node has no use for.
    pub(super) fn reap_unlinked(&self) {
        let Some(policy) = self.policy() else {
            return;
        };
        let linked = policy.linked();
        let now = Instant::now();
        let grace = self.limits.unlinked_grace;
        let mut table = self.table();
        for (peer, entry) in &mut table.peers {
            let Some(session) = entry.session.as_ref().filter(|_| !linked.contains(peer)) else {
                entry.unlinked_since = None;
                continue;
            };
            let since = *entry.unlinked_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= grace && session.close(CloseReason::Unlinked)
            {
                self.stats.sessions_unlinked.add();
            }
        }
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
