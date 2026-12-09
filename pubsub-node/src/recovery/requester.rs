//! The node as the one that asks: the catch-up rounds.
//!
//! A *round* on a topic asks some of the peers the node holds a link with
//! on the topic for the newest message they hold of each publisher. The
//! messages a peer returns are signed by their publishers, so a peer can
//! withhold a head and cannot make one up; what the node does with them is
//! the message path's. This module holds what a round is and decides whom
//! to ask, when, and for which page. It reads no link and sends nothing:
//! the node's state transitions hand it what it needs to know of the
//! node's peers ([`Neighbours`]) and send what it asks for.
//!
//! # A round
//!
//! A round begins on every subscribed topic at an epoch install, and again
//! within the epoch as [the rules below](#the-next-round) say. It asks
//! `catchup_peers` peers. A peer that does not answer is replaced by
//! another, until `catchup_peers_max` peers were asked.
//!
//! **Whom.** The peers the node holds a link with on the topic are taken
//! in the order of their keys and walked from one of them, which the
//! node's selection policy names for this topic, epoch and round from the
//! node's private secret ([`Neighbours::offset`]). The first peer of the
//! walk that the round has not asked, that is not struck, and that has
//! room for a request is asked. Until `catchup_fallback_ticks` have passed
//! since the round began, only peers the node selected itself are asked:
//! their links come from the node's own private picks, where a peer that
//! asked to be admitted chose itself. From then on every linked peer is.
//!
//! **Which page.** A request names where its page begins (`after`), and a
//! partial answer names where the next begins (`next`). While no round on
//! the topic has been answered in this process, a peer's first page
//! begins just below the node's own key, so that the newest message under
//! the node's own key, if the peer holds one, is in the first page. When
//! that walk has reached the highest key it is begun again from the
//! lowest, and ends where it began. Once a round was answered, a walk
//! begins at the lowest key. A peer is asked for at most
//! `catchup_max_pages` pages beyond its first.
//!
//! **What a peer's answer is.** A peer has *answered* when its walk
//! reached its end. A peer whose pages ran out before that has not: what
//! it sent was taken, and it is counted as asked and no more. Neither has
//! a peer whose request timed out, whose session ended, or that sent a
//! response the node refuses.
//!
//! **Busy.** A peer that answers `Busy` has not refused and is not
//! replaced. The same request is sent to it again after the time a
//! serving allowance needs to regain more than the cost of one request
//! ([`AskLimits::of`]). A peer is
//! told `Busy` once in a tick, so of several requests the node has
//! pending at it one is answered `Busy` and the others are not answered:
//! a `Busy` is read as said of every request pending at that peer, and
//! each is sent again. A peer that answers `Busy` more than
//! [`BUSY_RETRIES`] times in one round has failed in it.
//!
//! **The end.** A round ends when no request of it is pending or waiting
//! and either enough peers answered, or nobody is left to ask. A round
//! nobody has answered does not end before `catchup_fallback_ticks` and
//! `request_timeout_ticks` have passed since it began: the links of an
//! epoch take a moment to form.
//!
//! # The next round
//!
//! A round that a peer answered is followed, `catchup_refresh_ticks`
//! later, by a round that asks one peer (never, if that setting is zero).
//! A round nobody answered is followed, `retry_ticks` later, by a round
//! that asks `catchup_peers` again. Either begins only once the node
//! holds a link on the topic with a peer it may ask.
//!
//! # The gate
//!
//! Whether a round on a topic has ended in this process, and whether a
//! peer answered one, is what the node's numbering of its own
//! publications waits for ([`Gate`]). It is kept while the node
//! subscribes to the topic without a break.
//!
//! # Strikes
//!
//! A peer that sends a response the node refuses for its structure
//! ([`check_heads`]), or a message whose signature does not verify, is
//! *struck*: it is asked nothing more in this epoch.

use std::collections::{BTreeMap, BTreeSet};

use super::config::RecoveryConfig;
use super::types::Tick;
use super::wire::{embedded_size, CatchUpRequest, CatchUpResponse, ResponseStatus};
use super::{MAX_HEAD_MESSAGES, MAX_RESPONSE_BYTES, REQUEST_COST_BYTES};
use crate::crypto::MessageHash;
use crate::epoch::EpochIndex;
use crate::message::{PublisherId, SignedMessage};
use crate::peer::PeerId;
use crate::topic::TopicId;

/// How often one peer is asked again in one round after it answered
/// `Busy`. A constant of the implementation, not a setting.
pub(crate) const BUSY_RETRIES: u8 = 8;

/// What the rounds need to know of the node's peers. The node's state
/// answers it; a round holds no link itself.
pub(crate) trait Neighbours {
    /// The peers the node holds an active link with on `topic`, in the
    /// order of their keys, each once.
    fn linked(&self, topic: &TopicId) -> Vec<PeerId>;

    /// Whether the node selected `peer` itself on `topic` in this epoch.
    fn selected(&self, topic: &TopicId, peer: &PeerId) -> bool;

    /// The number the walk of the round numbered `round` on `topic`
    /// begins at: the node asks from the peer at this number modulo the
    /// count of its linked peers.
    fn offset(&self, topic: &TopicId, round: u64) -> u64;
}

/// The settings a round reads, taken from the recovery settings once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AskLimits {
    /// How many peers a round asks.
    peers: usize,
    /// How many peers a round asks at most.
    peers_max: usize,
    /// How long a round asks only peers the node selected itself.
    fallback_ticks: u64,
    /// How long a peer has to answer a request.
    timeout_ticks: u64,
    /// How long after an answered round the next begins; zero: never.
    refresh_ticks: u64,
    /// How long after a round nobody answered the next begins.
    retry_ticks: u64,
    /// How many pages beyond its first one peer is asked for.
    max_pages: u16,
    /// How many requests may be pending at one peer.
    per_peer: usize,
    /// How long the node waits before it asks a busy peer again.
    busy_wait: u64,
}

impl AskLimits {
    /// The limits `config` states.
    ///
    /// The wait before a busy peer is asked again is the time one peer's
    /// serving allowance takes to regain more than the cost of a request,
    /// at most the time a peer has to answer. The node does not know its
    /// peer's settings and reckons with its own. More than the cost, and
    /// not the cost: a peer charges a request before it looks at what the
    /// answer costs, so an allowance that regained the cost and no more
    /// would pay for every request and for no answer.
    pub(crate) fn of(config: &RecoveryConfig) -> Self {
        let timeout_ticks = config.request_timeout_ticks.max(1);
        let busy_wait = REQUEST_COST_BYTES
            .checked_div(config.serve_peer_refill_bytes)
            .map_or(timeout_ticks, |ticks| {
                ticks.saturating_add(1).min(timeout_ticks)
            });
        Self {
            peers: usize::from(config.catchup_peers),
            peers_max: usize::from(config.catchup_peers_max.max(config.catchup_peers)),
            fallback_ticks: config.catchup_fallback_ticks,
            timeout_ticks,
            refresh_ticks: config.catchup_refresh_ticks,
            retry_ticks: config.retry_ticks.max(1),
            max_pages: config.catchup_max_pages,
            per_peer: usize::from(config.max_inflight_per_peer.max(1)),
            busy_wait,
        }
    }
}

/// A request the node sent and has no answer to yet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Pending {
    /// The peer it was sent to.
    pub(crate) peer: PeerId,
    /// The topic it asks about.
    pub(crate) topic: TopicId,
    /// Where its page begins.
    pub(crate) after: Option<PublisherId>,
    /// The tick from which it is no longer waited for.
    deadline: Tick,
}

/// Where a peer stands in a round that asked it.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Standing {
    /// A request is pending at the peer.
    InFlight,
    /// The peer answered `Busy`: the request for the page that begins
    /// at `after` is sent again from the tick `due`.
    Waiting {
        due: Tick,
        after: Option<PublisherId>,
    },
    /// The peer's walk reached its end.
    Answered,
    /// The peer did not answer: a request timed out, its session ended,
    /// its pages ran out, it stayed busy, or it sent what the node
    /// refuses.
    Failed,
}

/// A peer a round asked.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Asked {
    standing: Standing,
    /// How many pages beyond the first the peer was asked for.
    further: u16,
    /// How often the peer answered `Busy` in this round.
    busy: u8,
    /// Whether the peer's walk is on its last stretch: it began at the
    /// lowest key, or was begun again there after it reached the highest.
    last_stretch: bool,
}

/// How a round ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ended {
    at: Tick,
    /// Whether a peer answered.
    answered: bool,
}

/// One catch-up round on one topic.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Round {
    /// Which round of the topic in this epoch, from zero.
    number: u64,
    started_at: Tick,
    /// Whether the round follows an answered one and asks one peer.
    refresh: bool,
    /// Where a peer's walk begins, if not at the lowest key: the bound
    /// just below the node's own key.
    begin: Option<PublisherId>,
    /// The peers the round asked.
    peers: BTreeMap<PeerId, Asked>,
    ended: Option<Ended>,
}

impl Round {
    fn new(number: u64, started_at: Tick, refresh: bool, begin: Option<PublisherId>) -> Self {
        Self {
            number,
            started_at,
            refresh,
            begin,
            peers: BTreeMap::new(),
            ended: None,
        }
    }

    /// How many peers the round is to be answered by.
    fn target(&self, limits: &AskLimits) -> usize {
        if self.refresh {
            1
        } else {
            limits.peers
        }
    }

    fn count(&self, of: impl Fn(&Standing) -> bool) -> usize {
        self.peers
            .values()
            .filter(|asked| of(&asked.standing))
            .count()
    }

    fn answered(&self) -> usize {
        self.count(|standing| *standing == Standing::Answered)
    }

    /// The peers that answered, or may yet.
    fn live(&self) -> usize {
        self.count(|standing| *standing != Standing::Failed)
    }

    fn open(&self) -> usize {
        self.count(|standing| matches!(standing, Standing::InFlight | Standing::Waiting { .. }))
    }

    /// The peer did not answer, if the round was still waiting for it.
    fn fail(&mut self, peer: &PeerId) {
        if let Some(asked) = self.peers.get_mut(peer) {
            if matches!(
                asked.standing,
                Standing::InFlight | Standing::Waiting { .. }
            ) {
                asked.standing = Standing::Failed;
            }
        }
    }
}

/// What the node knows of a topic from the rounds that ended on it in this
/// process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Gate {
    /// No round on the topic has ended.
    Pending,
    /// A round ended, and in none that did has a peer answered.
    Unanswered,
    /// A round ended in which a peer answered.
    Answered,
}

/// A round that ended, as the application is told of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Completed {
    pub(crate) topic: TopicId,
    /// How many peers the round asked.
    pub(crate) asked: u8,
    /// How many of them answered.
    pub(crate) answered: u8,
}

/// What a tick has the node do for its rounds.
#[derive(Debug, Default)]
pub(crate) struct Tock {
    /// The requests to send, each to its peer.
    pub(crate) asks: Vec<(PeerId, CatchUpRequest)>,
    /// The rounds that ended.
    pub(crate) completed: Vec<Completed>,
}

/// How a page of heads continues.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PageEnd {
    /// The responder has more above this bound.
    More(PublisherId),
    /// The responder has nothing above the page.
    Last,
}

/// The node's catch-up rounds and the requests it has pending.
#[derive(Debug)]
pub(crate) struct Requester {
    /// The id of the next request. Ids begin at one and are not reused.
    next_request_id: u64,
    /// The requests sent and not answered, by id. Bounded by the rounds:
    /// one for each peer a round is waiting for.
    pending: BTreeMap<u64, Pending>,
    /// The round of each topic the node subscribes to in this epoch.
    rounds: BTreeMap<TopicId, Round>,
    /// The peers asked nothing more in this epoch. A peer enters it for a
    /// response to a request of the node, so the node's own requests
    /// bound it.
    struck: BTreeSet<PeerId>,
    /// For each topic on which a round ended in this process: whether a
    /// peer answered one. Kept for the topics the node subscribes to.
    caught_up: BTreeMap<TopicId, bool>,
}

impl Default for Requester {
    fn default() -> Self {
        Self {
            next_request_id: 1,
            pending: BTreeMap::new(),
            rounds: BTreeMap::new(),
            struck: BTreeSet::new(),
            caught_up: BTreeMap::new(),
        }
    }
}

impl Requester {
    /// What the rounds that ended on `topic` in this process say.
    pub(crate) fn gate(&self, topic: &TopicId) -> Gate {
        match self.caught_up.get(topic) {
            None => Gate::Pending,
            Some(false) => Gate::Unanswered,
            Some(true) => Gate::Answered,
        }
    }

    /// How many requests are pending.
    pub(crate) fn outstanding(&self) -> usize {
        self.pending.len()
    }

    /// How many peers are struck.
    pub(crate) fn struck_peers(&self) -> usize {
        self.struck.len()
    }

    /// An epoch was installed, in which the node subscribes to `topics`.
    /// The requests and the strikes of the epoch before are let go with
    /// its links, what was known of a topic the node no longer subscribes
    /// to is forgotten, and a round begins on every topic. `own_bound` is
    /// the bound just below the node's own key.
    pub(crate) fn begin_epoch(
        &mut self,
        topics: &BTreeSet<TopicId>,
        now: Tick,
        own_bound: Option<&PublisherId>,
    ) {
        self.pending.clear();
        self.struck.clear();
        self.caught_up.retain(|topic, _| topics.contains(topic));
        self.rounds = topics
            .iter()
            .map(|topic| {
                let begin = self.begin_of(topic, own_bound);
                (topic.clone(), Round::new(0, now, false, begin))
            })
            .collect();
    }

    /// The node is in no epoch: it asks nobody, and waits for no answer.
    pub(crate) fn stop(&mut self) {
        self.pending.clear();
        self.rounds.clear();
    }

    /// Where a peer's walk begins in a round on `topic` that begins now.
    fn begin_of(&self, topic: &TopicId, own_bound: Option<&PublisherId>) -> Option<PublisherId> {
        if self.gate(topic) == Gate::Answered {
            None
        } else {
            own_bound.cloned()
        }
    }

    /// The slot clock told `now`, in the epoch `epoch`: requests that were
    /// not answered in time fail, busy peers whose wait is over are asked
    /// again, rounds that are due begin, rounds that lack a peer ask one,
    /// and rounds that have nothing left to wait for end.
    pub(crate) fn tick(
        &mut self,
        now: Tick,
        epoch: EpochIndex,
        limits: &AskLimits,
        own_bound: Option<&PublisherId>,
        peers: &dyn Neighbours,
    ) -> Tock {
        let mut tock = Tock::default();
        let expired: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(pending) = self.pending.remove(&id) {
                self.failed(&pending.topic, &pending.peer);
            }
        }
        let topics: Vec<TopicId> = self.rounds.keys().cloned().collect();
        for topic in topics {
            // A round that ended, and whose next is not due, asks nothing
            // of the node's links.
            if !self.is_due(&topic, now, limits) {
                continue;
            }
            let linked = peers.linked(&topic);
            self.begin_next(&topic, limits, now, own_bound, &linked);
            self.ask_again(&topic, now, epoch, limits, &linked, &mut tock.asks);
            self.ask_more(&topic, now, epoch, limits, peers, &linked, &mut tock.asks);
            tock.completed
                .extend(self.settle_among(&topic, now, limits, &linked));
        }
        tock
    }

    /// Whether the round on `topic` has something to do at `now`: it has
    /// not ended, or the round that follows it is due.
    fn is_due(&self, topic: &TopicId, now: Tick, limits: &AskLimits) -> bool {
        let Some(round) = self.rounds.get(topic) else {
            return false;
        };
        let Some(ended) = round.ended else {
            return true;
        };
        let wait = if !ended.answered {
            limits.retry_ticks
        } else if limits.refresh_ticks > 0 {
            limits.refresh_ticks
        } else {
            return false;
        };
        now >= ended.at.saturating_add(wait)
    }

    /// Begin the round that follows the one that ended on `topic`, which
    /// is due ([`is_due`](Self::is_due)), if the node holds a link with a
    /// peer it may ask. A round that asks one peer follows an answered
    /// one.
    fn begin_next(
        &mut self,
        topic: &TopicId,
        limits: &AskLimits,
        now: Tick,
        own_bound: Option<&PublisherId>,
        linked: &[PeerId],
    ) {
        let Some(round) = self.rounds.get(topic) else {
            return;
        };
        let Some(ended) = round.ended else {
            return;
        };
        if !self.is_due(topic, now, limits) {
            return;
        }
        if !linked.iter().any(|peer| !self.struck.contains(peer)) {
            return;
        }
        let number = round.number.saturating_add(1);
        let begin = self.begin_of(topic, own_bound);
        self.rounds.insert(
            topic.clone(),
            Round::new(number, now, ended.answered, begin),
        );
    }

    /// Send again the requests of the round on `topic` that a busy peer
    /// was to be asked again for by now. A peer the node holds no link
    /// with any more, or that was struck since, has failed.
    fn ask_again(
        &mut self,
        topic: &TopicId,
        now: Tick,
        epoch: EpochIndex,
        limits: &AskLimits,
        linked: &[PeerId],
        asks: &mut Vec<(PeerId, CatchUpRequest)>,
    ) {
        let Some(round) = self.rounds.get(topic) else {
            return;
        };
        let due: Vec<(PeerId, Option<PublisherId>)> = round
            .peers
            .iter()
            .filter_map(|(peer, asked)| match &asked.standing {
                Standing::Waiting { due, after } if *due <= now => {
                    Some((peer.clone(), after.clone()))
                }
                _ => None,
            })
            .collect();
        for (peer, after) in due {
            let reachable = linked.contains(&peer) && !self.struck.contains(&peer);
            if !reachable {
                self.failed(topic, &peer);
            } else if self.pending_at(&peer) < limits.per_peer {
                if let Some(asked) = self
                    .rounds
                    .get_mut(topic)
                    .and_then(|round| round.peers.get_mut(&peer))
                {
                    asked.standing = Standing::InFlight;
                }
                asks.push(self.send(topic, &peer, after, now, epoch, limits));
            }
        }
    }

    /// Ask further peers on `topic` while the round lacks one and may ask
    /// one.
    #[expect(
        clippy::too_many_arguments,
        reason = "one step of the tick, which hands it what the tick was handed"
    )]
    fn ask_more(
        &mut self,
        topic: &TopicId,
        now: Tick,
        epoch: EpochIndex,
        limits: &AskLimits,
        peers: &dyn Neighbours,
        linked: &[PeerId],
        asks: &mut Vec<(PeerId, CatchUpRequest)>,
    ) {
        loop {
            let Some(round) = self.rounds.get(topic) else {
                return;
            };
            if round.ended.is_some()
                || round.live() >= round.target(limits)
                || round.peers.len() >= limits.peers_max
            {
                return;
            }
            let Some(peer) = self.pick(topic, round, now, limits, peers, linked) else {
                return;
            };
            let begin = round.begin.clone();
            let asked = Asked {
                standing: Standing::InFlight,
                further: 0,
                busy: 0,
                last_stretch: begin.is_none(),
            };
            if let Some(round) = self.rounds.get_mut(topic) {
                round.peers.insert(peer.clone(), asked);
            }
            asks.push(self.send(topic, &peer, begin, now, epoch, limits));
        }
    }

    /// The next peer `round` asks: the first of the walk that it has not
    /// asked, that is not struck, that the node selected itself while only
    /// such peers are asked, and that has room for a request.
    fn pick(
        &self,
        topic: &TopicId,
        round: &Round,
        now: Tick,
        limits: &AskLimits,
        peers: &dyn Neighbours,
        linked: &[PeerId],
    ) -> Option<PeerId> {
        let count = u64::try_from(linked.len())
            .ok()
            .filter(|count| *count > 0)?;
        let start = usize::try_from(peers.offset(topic, round.number) % count).ok()?;
        let own_only =
            !round.refresh && now < round.started_at.saturating_add(limits.fallback_ticks);
        linked
            .iter()
            .cycle()
            .skip(start)
            .take(linked.len())
            .find(|peer| {
                !round.peers.contains_key(*peer)
                    && !self.struck.contains(*peer)
                    && (!own_only || peers.selected(topic, peer))
                    && self.pending_at(peer) < limits.per_peer
            })
            .cloned()
    }

    /// How many requests are pending at `peer`, on whatever topic.
    fn pending_at(&self, peer: &PeerId) -> usize {
        self.pending
            .values()
            .filter(|pending| pending.peer == *peer)
            .count()
    }

    /// Make the request for the page of `topic` that begins at `after`,
    /// to be sent to `peer`, and keep it as pending.
    fn send(
        &mut self,
        topic: &TopicId,
        peer: &PeerId,
        after: Option<PublisherId>,
        now: Tick,
        epoch: EpochIndex,
        limits: &AskLimits,
    ) -> (PeerId, CatchUpRequest) {
        let request_id = self.next_request_id;
        // Ids are not reused: there are more of them than a node sends
        // requests, and zero is never one.
        self.next_request_id = request_id.wrapping_add(1).max(1);
        self.pending.insert(
            request_id,
            Pending {
                peer: peer.clone(),
                topic: topic.clone(),
                after: after.clone(),
                deadline: now.saturating_add(limits.timeout_ticks),
            },
        );
        let request = CatchUpRequest {
            request_id,
            epoch,
            topic: topic.clone(),
            after,
        };
        (peer.clone(), request)
    }

    /// End the round on `topic` if it has nothing left to wait for.
    pub(crate) fn settle(
        &mut self,
        topic: &TopicId,
        now: Tick,
        limits: &AskLimits,
        peers: &dyn Neighbours,
    ) -> Option<Completed> {
        if self.rounds.get(topic)?.ended.is_some() {
            return None;
        }
        let linked = peers.linked(topic);
        self.settle_among(topic, now, limits, &linked)
    }

    /// [`settle`](Self::settle), with the peers linked on the topic.
    fn settle_among(
        &mut self,
        topic: &TopicId,
        now: Tick,
        limits: &AskLimits,
        linked: &[PeerId],
    ) -> Option<Completed> {
        let round = self.rounds.get(topic)?;
        if round.ended.is_some() || round.open() > 0 {
            return None;
        }
        let answered = round.answered();
        let asked = round.peers.len();
        // Somebody is left to ask: a linked peer the round has not asked.
        // Whether it may be asked at this tick is not looked at, so a
        // round waits for the peers it may only ask later.
        let somebody_left = asked < limits.peers_max
            && linked
                .iter()
                .any(|peer| !round.peers.contains_key(peer) && !self.struck.contains(peer));
        if answered < round.target(limits) && somebody_left {
            return None;
        }
        let patience = limits.fallback_ticks.saturating_add(limits.timeout_ticks);
        if answered == 0 && now < round.started_at.saturating_add(patience) {
            return None;
        }
        let ended = Ended {
            at: now,
            answered: answered > 0,
        };
        if let Some(round) = self.rounds.get_mut(topic) {
            round.ended = Some(ended);
        }
        *self.caught_up.entry(topic.clone()).or_insert(false) |= ended.answered;
        Some(Completed {
            topic: topic.clone(),
            asked: u8::try_from(asked).unwrap_or(u8::MAX),
            answered: u8::try_from(answered).unwrap_or(u8::MAX),
        })
    }

    /// The request `request_id` if it is pending at `from`: it is pending
    /// no longer. `None`, and nothing changes, for an id that is not
    /// pending and for one that is pending at another peer.
    pub(crate) fn take(&mut self, from: &PeerId, request_id: u64) -> Option<Pending> {
        if self.pending.get(&request_id)?.peer != *from {
            return None;
        }
        self.pending.remove(&request_id)
    }

    /// `peer` is asked nothing more in this epoch.
    pub(crate) fn strike(&mut self, peer: &PeerId) {
        self.struck.insert(peer.clone());
    }

    /// `peer` did not answer the round on `topic`.
    pub(crate) fn failed(&mut self, topic: &TopicId, peer: &PeerId) {
        if let Some(round) = self.rounds.get_mut(topic) {
            round.fail(peer);
        }
    }

    /// The peer of `answered` said `Busy` to it. That is said of every
    /// request pending at the peer: each is pending no longer and is sent
    /// again after the wait, unless the peer has been busy too often in
    /// the request's round.
    pub(crate) fn busy(&mut self, answered: Pending, now: Tick, limits: &AskLimits) {
        let peer = answered.peer.clone();
        let others: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.peer == peer)
            .map(|(id, _)| *id)
            .collect();
        let mut told = vec![answered];
        told.extend(others.into_iter().filter_map(|id| self.pending.remove(&id)));
        for request in told {
            let asked = self
                .rounds
                .get_mut(&request.topic)
                .and_then(|round| round.peers.get_mut(&peer));
            let Some(asked) = asked else {
                continue;
            };
            if asked.standing != Standing::InFlight {
                continue;
            }
            asked.busy = asked.busy.saturating_add(1);
            asked.standing = if asked.busy > BUSY_RETRIES {
                Standing::Failed
            } else {
                Standing::Waiting {
                    due: now.saturating_add(limits.busy_wait),
                    after: request.after,
                }
            };
        }
    }

    /// The peer of `request` answered it with a page that ends as `end`
    /// says. Returns the request for the peer's next page, if its walk
    /// goes on; otherwise the peer has answered, or its pages ran out.
    pub(crate) fn page(
        &mut self,
        request: &Pending,
        end: PageEnd,
        now: Tick,
        epoch: EpochIndex,
        limits: &AskLimits,
    ) -> Option<(PeerId, CatchUpRequest)> {
        let round = self.rounds.get_mut(&request.topic)?;
        let begin = round.begin.clone();
        let asked = round.peers.get_mut(&request.peer)?;
        if asked.standing != Standing::InFlight {
            return None;
        }
        let after = match end {
            // The last stretch ends where the walk began: what lies above
            // was the first stretch.
            PageEnd::More(next)
                if asked.last_stretch && begin.as_ref().is_some_and(|begin| next >= *begin) =>
            {
                None
            }
            PageEnd::More(next) => Some(Some(next)),
            PageEnd::Last if asked.last_stretch => None,
            PageEnd::Last => {
                asked.last_stretch = true;
                Some(None)
            }
        };
        let Some(after) = after else {
            asked.standing = Standing::Answered;
            return None;
        };
        if asked.further >= limits.max_pages {
            asked.standing = Standing::Failed;
            return None;
        }
        asked.further = asked.further.saturating_add(1);
        Some(self.send(&request.topic, &request.peer, after, now, epoch, limits))
    }

    /// The node's session with `peer` ended: its requests are pending no
    /// longer and it has not answered the rounds that waited for it. It is
    /// not struck.
    pub(crate) fn peer_gone(&mut self, peer: &PeerId) {
        self.pending.retain(|_, pending| pending.peer != *peer);
        for round in self.rounds.values_mut() {
            round.fail(peer);
        }
    }

    /// The rounds on `topic` are taken to have ended with an answer: for a
    /// test about something else, whose node is to number its publications
    /// and ask nobody.
    #[cfg(test)]
    pub(crate) fn assume_answered(&mut self, topic: &TopicId, now: Tick) {
        self.caught_up.insert(topic.clone(), true);
        if let Some(round) = self.rounds.get_mut(topic) {
            let open: Vec<PeerId> = round.peers.keys().cloned().collect();
            for peer in open {
                round.fail(&peer);
            }
            round.ended = Some(Ended {
                at: now,
                answered: true,
            });
        }
        self.pending.retain(|_, pending| pending.topic != *topic);
    }
}

/// Why a catch-up response is refused for its structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Violation {
    /// An empty or busy response carries a message.
    CarriesMessages,
    /// A partial response names no next page, or another one names one.
    NextMisplaced,
    /// More messages than a response may carry.
    TooManyHeads,
    /// More bytes of messages than a response may carry.
    TooManyBytes,
    /// A message of another topic than the request's.
    OtherTopic,
    /// The publishers are not in ascending order of their keys, or the
    /// first is not above where the page begins.
    NotAscending,
    /// A publisher has more than two messages, or two that are not two
    /// contents of one sequence number in ascending order of their hashes.
    BadGroup,
    /// The next page begins below a publisher of this page, or not above
    /// where this page began.
    NextBehind,
}

/// Hold a catch-up response against what a response to the request for the
/// page of `topic` that begins at `after` may be. `hash` is the hash of a
/// message under the node's profile, `None` for one that has no form in
/// it; it is asked only for the two messages of one publisher.
///
/// The rules, in the order they are checked:
///
/// 1. An empty or busy response carries no message, and exactly a partial
///    one names where the next page begins.
/// 2. At most [`MAX_HEAD_MESSAGES`] messages, counted before any is looked
///    at, of at most [`MAX_RESPONSE_BYTES`] together.
/// 3. Every message is of the request's topic.
/// 4. The messages are grouped by publisher; the publishers ascend
///    strictly in the order of their keys, and the first is above `after`.
/// 5. A publisher has one message, or two with one sequence number and
///    different hashes, the lower hash first.
/// 6. The next page begins at or above the last publisher of this page,
///    and above `after`. It may be above every publisher of the page, and
///    the page may hold no message: the responder names the last
///    publisher it looked at, served or not.
///
/// A response that came over a session has passed the first two in the
/// decoder; they are checked here because a response reaches the node's
/// state as a value, whatever carried it.
pub(crate) fn check_heads(
    topic: &TopicId,
    after: Option<&PublisherId>,
    response: &CatchUpResponse,
    hash: &dyn Fn(&SignedMessage) -> Option<MessageHash>,
) -> Result<(), Violation> {
    let heads = &response.heads;
    if !response.status.carries_messages() && !heads.is_empty() {
        return Err(Violation::CarriesMessages);
    }
    if response.next.is_some() != (response.status == ResponseStatus::Partial) {
        return Err(Violation::NextMisplaced);
    }
    if heads.len() > MAX_HEAD_MESSAGES {
        return Err(Violation::TooManyHeads);
    }
    let limit = u64::try_from(MAX_RESPONSE_BYTES).unwrap_or(u64::MAX);
    let mut bytes = 0_u64;
    for head in heads {
        bytes = bytes.saturating_add(embedded_size(head));
        if bytes > limit {
            return Err(Violation::TooManyBytes);
        }
    }
    if heads.iter().any(|head| head.plain.topic != *topic) {
        return Err(Violation::OtherTopic);
    }
    let mut below = after;
    for group in heads.chunk_by(|a, b| a.plain.publisher_id == b.plain.publisher_id) {
        let Some(first) = group.first() else {
            continue;
        };
        let publisher = &first.plain.publisher_id;
        if below.is_some_and(|below| publisher <= below) {
            return Err(Violation::NotAscending);
        }
        below = Some(publisher);
        match group {
            [_] => {}
            [one, other] => {
                let in_order = one.plain.sequence == other.plain.sequence
                    && matches!((hash(one), hash(other)), (Some(a), Some(b)) if a < b);
                if !in_order {
                    return Err(Violation::BadGroup);
                }
            }
            _ => return Err(Violation::BadGroup),
        }
    }
    if let Some(next) = &response.next {
        let last = heads.last().map(|head| &head.plain.publisher_id);
        let behind =
            last.is_some_and(|last| next < last) || after.is_some_and(|after| next <= after);
        if behind {
            return Err(Violation::NextBehind);
        }
    }
    Ok(())
}

/// The bound just below `key`: the greatest 32 bytes that are below it in
/// the order of the bytes. A page that begins there begins with `key`.
/// `None` for the lowest key there is, below which nothing lies.
pub(crate) fn bound_below(key: &[u8; 32]) -> Option<PublisherId> {
    let mut bytes = *key;
    for byte in bytes.iter_mut().rev() {
        let (lower, borrowed) = byte.overflowing_sub(1);
        *byte = lower;
        if !borrowed {
            return Some(PublisherId::new(crate::crypto::PublicKey::new(
                bytes.to_vec(),
            )));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{
        bound_below, check_heads, AskLimits, Completed, Gate, Neighbours, PageEnd, Requester,
        Violation,
    };
    use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp};
    use crate::epoch::EpochIndex;
    use crate::message::{MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::peer::PeerId;
    use crate::profile::{CipProfile, DeploymentId, Profile};
    use crate::recovery::config::RecoveryConfig;
    use crate::recovery::serve::serve_heads;
    use crate::recovery::store::MessageStore;
    use crate::recovery::types::StreamKey;
    use crate::recovery::wire::{CatchUpRequest, CatchUpResponse, ResponseStatus};
    use crate::recovery::{MAX_HEAD_MESSAGES, MAX_RESPONSE_BYTES};
    use crate::topic::TopicId;

    // ---- fixtures ----------------------------------------------------------

    fn topic(n: u8) -> TopicId {
        TopicId::from_id([n; 32])
    }

    /// Publisher `n`. The keys are in the order of their numbers.
    fn publisher(n: u8) -> PublisherId {
        PublisherId::new(PublicKey::new(vec![n; 32]))
    }

    fn hash_of(message: &SignedMessage) -> Option<MessageHash> {
        Profile::Cip(CipProfile {
            deployment: DeploymentId::from_script_hash([0xd1; DeploymentId::LEN]),
        })
        .message_hash(&message.plain)
    }

    /// A message of publisher `publisher_n` on topic `topic_n`. The
    /// signature is filler: the check of a response reads none.
    fn message_of(topic_n: u8, publisher_n: u8, sequence: u64, payload: &[u8]) -> SignedMessage {
        SignedMessage {
            plain: PlainMessage {
                topic: topic(topic_n),
                publisher_id: publisher(publisher_n),
                parent_hash: None,
                sequence,
                timestamp: Timestamp::from_millis(1_700_000_000_000),
                payload: MessagePayload::Opaque(payload.into()),
            },
            signature: Signature::new(vec![0xaa; 64]),
        }
    }

    /// A message of publisher `publisher_n` on topic 1, at sequence
    /// number 4.
    fn head(publisher_n: u8) -> SignedMessage {
        message_of(1, publisher_n, 4, b"head")
    }

    /// Two contents of publisher `publisher_n` at one sequence number, the
    /// lower hash first.
    fn pair(publisher_n: u8) -> [SignedMessage; 2] {
        let one = message_of(1, publisher_n, 4, b"one");
        let other = message_of(1, publisher_n, 4, b"other");
        if hash_of(&one) < hash_of(&other) {
            [one, other]
        } else {
            [other, one]
        }
    }

    fn response(
        status: ResponseStatus,
        heads: Vec<SignedMessage>,
        next: Option<u8>,
    ) -> CatchUpResponse {
        CatchUpResponse {
            request_id: 9,
            status,
            heads,
            next: next.map(publisher),
        }
    }

    /// [`check_heads`] for a response to the request for the page of
    /// topic 1 that begins at publisher `after`.
    fn check(after: Option<u8>, response: &CatchUpResponse) -> Result<(), Violation> {
        check_heads(&topic(1), after.map(publisher).as_ref(), response, &hash_of)
    }

    use ResponseStatus::{Busy, Complete, Empty, Partial};

    // ---- what a response may be --------------------------------------------

    /// A response to the request for the page that begins at a publisher,
    /// with what it is and what the check says of it.
    type Case = (
        &'static str,
        Option<u8>,
        CatchUpResponse,
        Result<(), Violation>,
    );

    fn assert_each(cases: Vec<Case>) {
        for (what, after, response, expected) in cases {
            assert_eq!(check(after, &response), expected, "{what}");
        }
    }

    #[test]
    fn a_page_a_peer_may_send_passes() {
        let [low, high] = pair(5);
        assert_each(vec![
            ("nothing", None, response(Empty, vec![], None), Ok(())),
            ("busy", Some(3), response(Busy, vec![], None), Ok(())),
            (
                "a complete page",
                Some(3),
                response(
                    Complete,
                    vec![head(4), low.clone(), high.clone(), head(9)],
                    None,
                ),
                Ok(()),
            ),
            (
                "a complete page with no head: nothing was acceptable",
                Some(3),
                response(Complete, vec![], None),
                Ok(()),
            ),
            (
                "a partial page that ends at its last publisher",
                None,
                response(Partial, vec![head(4), head(6)], Some(6)),
                Ok(()),
            ),
            (
                "a partial page that ends above its last publisher",
                None,
                response(Partial, vec![head(4), head(6)], Some(200)),
                Ok(()),
            ),
            (
                "a partial page with no head",
                Some(3),
                response(Partial, vec![], Some(4)),
                Ok(()),
            ),
            (
                "a partial page with no head, from the lowest key",
                None,
                response(Partial, vec![], Some(0)),
                Ok(()),
            ),
        ]);
    }

    #[test]
    fn the_status_of_a_response_is_held_against_what_it_carries() {
        assert_each(vec![
            (
                "an empty response with a message",
                None,
                response(Empty, vec![head(4)], None),
                Err(Violation::CarriesMessages),
            ),
            (
                "a busy response with a message",
                None,
                response(Busy, vec![head(4)], None),
                Err(Violation::CarriesMessages),
            ),
            (
                "a partial response without a next page",
                None,
                response(Partial, vec![head(4)], None),
                Err(Violation::NextMisplaced),
            ),
            (
                "a complete response with a next page",
                None,
                response(Complete, vec![head(4)], Some(4)),
                Err(Violation::NextMisplaced),
            ),
            (
                "an empty response with a next page",
                None,
                response(Empty, vec![], Some(4)),
                Err(Violation::NextMisplaced),
            ),
            (
                "a busy response with a next page",
                None,
                response(Busy, vec![], Some(4)),
                Err(Violation::NextMisplaced),
            ),
        ]);
    }

    #[test]
    fn the_messages_of_a_page_are_held_against_each_rule() {
        let [low, high] = pair(5);
        assert_each(vec![
            (
                "a message of another topic",
                None,
                response(Complete, vec![head(4), message_of(2, 5, 4, b"head")], None),
                Err(Violation::OtherTopic),
            ),
            (
                "publishers in descending order",
                None,
                response(Complete, vec![head(6), head(4)], None),
                Err(Violation::NotAscending),
            ),
            (
                "a publisher in two places",
                None,
                response(
                    Complete,
                    vec![head(4), head(6), message_of(1, 4, 5, b"x")],
                    None,
                ),
                Err(Violation::NotAscending),
            ),
            (
                "a first publisher at the bound",
                Some(4),
                response(Complete, vec![head(4), head(6)], None),
                Err(Violation::NotAscending),
            ),
            (
                "a first publisher below the bound",
                Some(5),
                response(Complete, vec![head(4), head(6)], None),
                Err(Violation::NotAscending),
            ),
            (
                "two contents, the higher hash first",
                None,
                response(Complete, vec![high.clone(), low.clone()], None),
                Err(Violation::BadGroup),
            ),
            (
                "one content twice",
                None,
                response(Complete, vec![low.clone(), low.clone()], None),
                Err(Violation::BadGroup),
            ),
            (
                "two sequence numbers of one publisher",
                None,
                response(Complete, vec![head(4), message_of(1, 4, 5, b"next")], None),
                Err(Violation::BadGroup),
            ),
            (
                "three messages of one publisher",
                None,
                response(
                    Complete,
                    vec![low.clone(), high.clone(), message_of(1, 5, 4, b"third")],
                    None,
                ),
                Err(Violation::BadGroup),
            ),
            (
                "a next page below the last publisher",
                None,
                response(Partial, vec![head(4), head(6)], Some(5)),
                Err(Violation::NextBehind),
            ),
            (
                "a next page at the bound",
                Some(3),
                response(Partial, vec![], Some(3)),
                Err(Violation::NextBehind),
            ),
            (
                "a next page below the bound",
                Some(3),
                response(Partial, vec![], Some(2)),
                Err(Violation::NextBehind),
            ),
        ]);
    }

    // A message that has no hash under the node's profile is no member of
    // a pair: the two cannot be told apart.
    #[test]
    fn two_messages_without_a_hash_are_no_pair() {
        let [low, high] = pair(5);
        let page = response(Complete, vec![low, high], None);
        let no_hash = |_: &SignedMessage| None;
        assert_eq!(
            check_heads(&topic(1), None, &page, &no_hash),
            Err(Violation::BadGroup)
        );
        assert_eq!(check(None, &page), Ok(()));
    }

    // The count is held against the limit before a message is looked at,
    // and the bytes before the topics and the order are: a response that
    // is too large is refused as that, whatever it holds.
    #[test]
    fn the_size_of_a_response_is_checked_before_what_it_holds() {
        let filler = message_of(2, 7, 0, b"of another topic, and all alike");
        let asked_for_hashes = std::cell::Cell::new(0_u32);
        let counting = |message: &SignedMessage| {
            asked_for_hashes.set(asked_for_hashes.get() + 1);
            hash_of(message)
        };

        let at_the_limit = response(Complete, vec![filler.clone(); MAX_HEAD_MESSAGES], None);
        assert_eq!(
            check_heads(&topic(1), None, &at_the_limit, &counting),
            Err(Violation::OtherTopic)
        );
        let above_it = response(Complete, vec![filler; MAX_HEAD_MESSAGES + 1], None);
        assert_eq!(
            check_heads(&topic(1), None, &above_it, &counting),
            Err(Violation::TooManyHeads)
        );
        assert_eq!(asked_for_hashes.get(), 0);

        // Four messages of the largest payload are more bytes than a
        // response may carry; three are not.
        let large = |n: u8| message_of(1, n, 0, &vec![0x5a; 65_536]);
        let three: Vec<SignedMessage> = (1..=3).map(large).collect();
        assert_eq!(
            check(None, &response(Complete, three.clone(), None)),
            Ok(())
        );
        let mut four = three;
        four.push(message_of(2, 4, 0, &vec![0x5a; 65_536]));
        let bytes: u64 = four.iter().map(super::embedded_size).sum();
        assert!(bytes > u64::try_from(MAX_RESPONSE_BYTES).expect("fits"));
        assert_eq!(
            check(None, &response(Complete, four, None)),
            Err(Violation::TooManyBytes)
        );
    }

    // ---- the bound below a key ---------------------------------------------

    #[test]
    fn the_bound_below_a_key_is_the_key_before_it() {
        let key = |bytes: [u8; 32]| PublisherId::new(PublicKey::new(bytes.to_vec()));
        let mut five = [7_u8; 32];
        five[31] = 5;
        let mut four = five;
        four[31] = 4;
        assert_eq!(bound_below(&five), Some(key(four)));

        // A borrow goes through the zero bytes at the end.
        let mut borrowing = [0_u8; 32];
        borrowing[29] = 1;
        let mut borrowed = [0_u8; 32];
        borrowed[30] = 0xff;
        borrowed[31] = 0xff;
        assert_eq!(bound_below(&borrowing), Some(key(borrowed)));

        assert_eq!(bound_below(&[0xff; 32]), {
            let mut below = [0xff; 32];
            below[31] = 0xfe;
            Some(key(below))
        });
        // Nothing lies below the lowest key.
        assert_eq!(bound_below(&[0; 32]), None);
    }

    proptest! {
        // The bound is below the key, and nothing lies between them: the
        // bound and one more is the key.
        #[test]
        fn nothing_lies_between_a_key_and_its_bound(key in any::<[u8; 32]>()) {
            match bound_below(&key) {
                None => prop_assert_eq!(key, [0_u8; 32]),
                Some(bound) => {
                    let mut bytes = bound.as_public_key().as_bytes().to_vec();
                    prop_assert_eq!(bytes.len(), 32);
                    prop_assert!(bytes.as_slice() < key.as_slice());
                    for byte in bytes.iter_mut().rev() {
                        *byte = byte.wrapping_add(1);
                        if *byte != 0 {
                            break;
                        }
                    }
                    prop_assert_eq!(bytes.as_slice(), key.as_slice());
                }
            }
        }
    }

    // ---- the settings a round reads ----------------------------------------

    // The wait before a busy peer is asked again: the ticks in which an
    // allowance regains more than the 512 bytes a request costs, and at
    // most the time a peer has to answer.
    #[test]
    fn the_wait_for_a_busy_peer_follows_the_refill() {
        let wait = |refill: u64, timeout: u64| {
            AskLimits::of(&RecoveryConfig {
                serve_peer_refill_bytes: refill,
                request_timeout_ticks: timeout,
                ..RecoveryConfig::default()
            })
            .busy_wait
        };
        assert_eq!(RecoveryConfig::default().serve_peer_refill_bytes, 65_536);
        assert_eq!(wait(65_536, 10), 1);
        assert_eq!(wait(513, 10), 1);
        assert_eq!(wait(512, 10), 2, "the cost alone pays for no answer");
        assert_eq!(wait(511, 10), 2);
        assert_eq!(wait(128, 10), 5);
        assert_eq!(wait(100, 10), 6);
        assert_eq!(wait(1, 10), 10);
        assert_eq!(wait(0, 10), 10);
        assert_eq!(wait(0, 3), 3);
        assert_eq!(wait(128, 3), 3);
    }

    #[test]
    fn the_limits_of_a_round_are_the_settings() {
        let limits = AskLimits::of(&RecoveryConfig::default());
        assert_eq!(
            limits,
            AskLimits {
                peers: 3,
                peers_max: 6,
                fallback_ticks: 5,
                timeout_ticks: 10,
                refresh_ticks: 600,
                retry_ticks: 60,
                max_pages: 256,
                per_peer: 2,
                busy_wait: 1,
            }
        );
    }

    // ---- a walk against a peer that serves ---------------------------------

    /// One peer, which the node selected itself.
    struct OnePeer(PeerId);

    impl Neighbours for OnePeer {
        fn linked(&self, _topic: &TopicId) -> Vec<PeerId> {
            vec![self.0.clone()]
        }

        fn selected(&self, _topic: &TopicId, _peer: &PeerId) -> bool {
            true
        }

        fn offset(&self, _topic: &TopicId, _round: u64) -> u64 {
            0
        }
    }

    proptest! {
        // A node that walks what a peer serves, page after page, each
        // asked from where the page before says, is handed every head the
        // peer serves: first those from its own key on, then those below
        // it. Every page is one a response may be, the walk ends, and the
        // peer has answered. What the allowance of a page is makes no
        // difference.
        #[test]
        fn a_walk_hands_over_every_head_a_peer_serves(
            publishers in proptest::collection::btree_map(0_u8..40, (any::<bool>(), any::<bool>()), 0..14),
            own in 0_u8..41,
            allowances in proptest::collection::vec(700_u64..2_500, 1..5),
            answered_before in any::<bool>(),
        ) {
            let mut store = MessageStore::new(1 << 40, 1 << 40);
            let mut served: Vec<SignedMessage> = Vec::new();
            let mut acceptable = BTreeSet::new();
            for (n, (two, accepted)) in &publishers {
                let heads = if *two { pair(*n).to_vec() } else { vec![head(*n)] };
                for held in &heads {
                    let hash = hash_of(held).expect("a CIP form");
                    store.insert(hash, held.clone(), EpochIndex::new(7), 2);
                }
                if *accepted {
                    acceptable.insert(StreamKey { topic: topic(1), publisher: publisher(*n) });
                    served.extend(heads);
                }
            }
            let accepts = |stream: &StreamKey| acceptable.contains(stream);

            let peer = PeerId::new(PublicKey::new(vec![0xee; 32]));
            let peers = OnePeer(peer.clone());
            let limits = AskLimits::of(&RecoveryConfig::default());
            let epoch = EpochIndex::new(7);
            let own_bound = bound_below(&[own; 32]);
            let mut requester = Requester::default();
            let topics = BTreeSet::from([topic(1)]);
            requester.begin_epoch(&topics, 10, own_bound.as_ref());
            if answered_before {
                // A node that was answered before walks from the lowest
                // key.
                requester.assume_answered(&topic(1), 10);
                requester.begin_epoch(&topics, 10, own_bound.as_ref());
            }
            prop_assert_eq!(requester.gate(&topic(1)) == Gate::Answered, answered_before);

            let mut tock = requester.tick(11, epoch, &limits, own_bound.as_ref(), &peers);
            prop_assert_eq!(tock.asks.len(), 1);
            let (_, mut request): (PeerId, CatchUpRequest) = tock.asks.remove(0);
            let begin = if answered_before { None } else { own_bound.clone() };
            prop_assert_eq!(&request.after, &begin);

            let mut got: Vec<SignedMessage> = Vec::new();
            let mut allowances = allowances.into_iter().cycle();
            let mut pages = 0_u32;
            loop {
                pages += 1;
                prop_assert!(pages < 100, "the walk ends");
                let allowance = allowances.next().expect("a cycle of one at least");
                let page = serve_heads(&store, &request, allowance, &accepts);
                prop_assert_ne!(page.status, ResponseStatus::Busy);
                prop_assert_eq!(
                    check_heads(&topic(1), request.after.as_ref(), &page, &hash_of),
                    Ok(())
                );
                let pending = requester
                    .take(&peer, request.request_id)
                    .expect("the request is pending at the peer");
                prop_assert_eq!(&pending.after, &request.after);
                got.extend(page.heads);
                let end = page.next.map_or(PageEnd::Last, PageEnd::More);
                match requester.page(&pending, end, 11, epoch, &limits) {
                    Some((to, next)) => {
                        prop_assert_eq!(&to, &peer);
                        prop_assert_eq!(&next.topic, &topic(1));
                        prop_assert_ne!(next.request_id, request.request_id);
                        request = next;
                    }
                    None => break,
                }
            }
            prop_assert_eq!(requester.outstanding(), 0);
            prop_assert_eq!(
                requester.settle(&topic(1), 11, &limits, &peers),
                Some(Completed { topic: topic(1), asked: 1, answered: 1 })
            );
            prop_assert_eq!(requester.gate(&topic(1)), Gate::Answered);

            // First what lies above where the walk began, then what lies
            // below it; a head above it may come a second time, with the
            // last page of the walk.
            let above = |head: &SignedMessage| Some(&head.plain.publisher_id) > begin.as_ref();
            let from_the_key: Vec<SignedMessage> =
                served.iter().filter(|head| above(head)).cloned().collect();
            let below_the_key: Vec<SignedMessage> =
                served.iter().filter(|head| !above(head)).cloned().collect();
            let first_stretch = from_the_key.len();
            prop_assert!(got.len() >= served.len());
            prop_assert_eq!(&got[..first_stretch], from_the_key.as_slice());
            let rest = &got[first_stretch..];
            prop_assert!(rest.len() >= below_the_key.len());
            prop_assert_eq!(&rest[..below_the_key.len()], below_the_key.as_slice());
            // What comes after that is a head of the first stretch again.
            let again = &rest[below_the_key.len()..];
            prop_assert!(again.len() <= from_the_key.len());
            prop_assert_eq!(again, &from_the_key[..again.len()]);
        }
    }

    // A walk whose pages run out is not an answer, whichever stretch it
    // is on.
    #[test]
    fn a_walk_ends_unanswered_when_its_pages_run_out() {
        let peer = PeerId::new(PublicKey::new(vec![0xee; 32]));
        let peers = OnePeer(peer.clone());
        let limits = AskLimits::of(&RecoveryConfig {
            catchup_max_pages: 3,
            ..RecoveryConfig::default()
        });
        let epoch = EpochIndex::new(7);
        let mut requester = Requester::default();
        requester.begin_epoch(&BTreeSet::from([topic(1)]), 0, None);
        let mut request = requester
            .tick(1, epoch, &limits, None, &peers)
            .asks
            .remove(0)
            .1;
        let mut asked = 1;
        for step in 0_u8..10 {
            let pending = requester.take(&peer, request.request_id).expect("pending");
            match requester.page(&pending, PageEnd::More(publisher(step)), 1, epoch, &limits) {
                Some((_, next)) => {
                    asked += 1;
                    request = next;
                }
                None => break,
            }
        }
        assert_eq!(asked, 4, "the first page and three beyond it");
        assert_eq!(requester.outstanding(), 0);
        // Nobody answered, so the round waits for the links to have had
        // their time, and then ends as unanswered.
        assert_eq!(requester.settle(&topic(1), 14, &limits, &peers), None);
        assert_eq!(
            requester.settle(&topic(1), 15, &limits, &peers),
            Some(Completed {
                topic: topic(1),
                asked: 1,
                answered: 0
            })
        );
        assert_eq!(requester.gate(&topic(1)), Gate::Unanswered);
    }
}
