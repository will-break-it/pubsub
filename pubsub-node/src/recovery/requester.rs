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
//! another, until `catchup_peers_max` peers were asked, and until the
//! round has turned to twice that many peers, those it gave up as busy
//! among them.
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
//! the topic has sufficed in this process, a peer's walk begins just
//! below the node's own key, so that the newest message under the node's
//! own key, if the peer holds one, is in the walk's first page. When
//! that walk has reached the highest key it is begun again from the
//! lowest, and ends where it began. Once a round has sufficed, a walk
//! begins at the lowest key. A peer is asked for at most
//! `catchup_max_pages` pages that follow a page which said that there
//! is more; the request that begins the walk again at the lowest key is
//! not one of them.
//!
//! **The pages asked ahead.** A node can sign with further keys beside
//! its identity key, and those can lie anywhere among the keys of a
//! topic. A walk that begins below the node's own key is preceded by one
//! page at each of them, asked just below the key, one after the other in
//! the order of the keys. The heads of such a page are taken like those
//! of any page, and the walk brings them a second time when it comes to
//! them. They are not further pages of the walk.
//!
//! **What a peer's answer is.** A peer has *answered* when its walk
//! reached its end. A peer whose pages ran out before that has not: what
//! it sent was taken, and it is counted as asked and no more. Neither has
//! a peer whose request timed out, whose walk took too long, whose
//! session or link ended, or that sent a response the node refuses.
//!
//! **The time of a walk.** Every request has `request_timeout_ticks` to
//! be answered, and a walk as a whole has a time too, counted from the
//! first request to its peer ([`AskLimits::walk_ticks`]): the time of one
//! request, and for each request the walk may be made of the wait for a
//! busy peer and one tick. A peer that is not through by then has not
//! answered. Without it a peer that answers each request at the last
//! moment, or says `Busy` as often as it may before each page, keeps a
//! round open for as long as a walk has pages.
//!
//! **Heard.** A peer has been *heard* when its pages have passed every
//! key the node signs with: it has shown the node what it holds of the
//! node's own streams, whatever else its walk has to bring. In a round
//! that begins below the node's own key those are the pages asked ahead
//! and the first page of the walk: as many pages as the node has keys,
//! wherever the keys lie. A peer that answered has been heard.
//!
//! **Busy.** A peer that answers `Busy` has not refused and is not
//! replaced. The same request is sent to it again after the time a
//! serving allowance needs to regain more than the cost of one request,
//! and one tick more ([`AskLimits::of`]). A peer is
//! told `Busy` once in a tick, so of several requests the node has
//! pending at it one is answered `Busy` and the others are not answered:
//! a `Busy` is read as said of every request pending at that peer, and
//! each is sent again. A peer that answers `Busy` more than
//! [`BUSY_RETRIES`] times in a row, without a page in between, has
//! failed in the round. A peer that serves a long walk from an allowance
//! it has used up says `Busy` between its pages for as long as the walk
//! lasts, and is not given up for it while the walk has time. A peer that
//! was given up as busy before it sent a page is not counted among the
//! peers the round asked, in what the application is told and against
//! `catchup_peers_max`; the round does not turn to it again. It is one of
//! the peers the round turned to, of which there are at most twice
//! `catchup_peers_max`: a round among busy peers ends, however many
//! links the node holds.
//!
//! **The end.** A round ends when no request of it is pending or waiting
//! and either enough peers answered, or nobody is left to ask. A round
//! nobody has answered does not end before `catchup_fallback_ticks` and
//! `request_timeout_ticks` have passed since it began: the links of an
//! epoch take a moment to form.
//!
//! # What a round is good for
//!
//! A round has *sufficed* when both of these hold.
//!
//! - *The node's own selections stand behind it.* Every peer the round
//!   turned to that the node selected itself was heard, and one such
//!   peer at the least. A peer that asked to be admitted chose itself,
//!   and can be one of many its owner sent; the peers the node selected
//!   are the ones nobody could arrange. They can be kept from answering
//!   by others, who draw down the allowance they serve the node from, and
//!   their links can be kept from forming. So the answers of peers the
//!   node did not select do not stand for a selected peer that was never
//!   heard, however many they are, and do not stand alone.
//! - *It has enough answers.* `catchup_peers` peers answered it; or a
//!   peer answered it, every peer it turned to was heard, and it is to
//!   ask nobody else.
//!
//! A round can suffice before it ends: a peer that was heard and whose
//! walk goes on does not hold it. A round that asks one peer after a
//! round that sufficed suffices with that peer's answer, whichever peer
//! it is: the node's numbering has been opened by then.
//!
//! # The next round
//!
//! A round that sufficed is followed, `catchup_refresh_ticks` after its
//! end, by a round that asks one peer (never, if that setting is zero).
//! A round that did not is followed, `retry_ticks` after its end, by a
//! round that asks `catchup_peers` again. Either begins only once the
//! node holds a link on the topic with a peer it may ask. A round that
//! ended without having turned to any peer, the node holding no link, is
//! not waited out: the next begins at the first tick a peer is there to
//! ask.
//!
//! # The gate
//!
//! Whether a round on a topic has ended in this process, and whether one
//! has sufficed, is what the node's numbering of its own publications
//! waits for ([`Gate`]). It is kept while the node subscribes to the
//! topic without a break. A round can end with answers and without
//! having sufficed; what the application is told of a round does not say
//! which.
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

/// How often one peer is asked again after it answered `Busy`, without a
/// page of it in between. A constant of the implementation, not a
/// setting.
pub(crate) const BUSY_RETRIES: u8 = 8;

/// The shortest wait before a busy peer is asked again, in ticks: a peer
/// says `Busy` once in a tick and nothing more in it, and the clocks of
/// two nodes can be a tick apart. A constant of the implementation, not a
/// setting.
const BUSY_WAIT_MIN: u64 = 2;

/// The keys the node signs with, as its rounds read them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct OwnKeys {
    /// The bound just below the node's identity key, where a peer's walk
    /// begins while no round on the topic has sufficed. `None` for a key
    /// that has no bound below it.
    pub(crate) bound: Option<PublisherId>,
    /// Every key the node signs with, its identity key among them. A
    /// peer is heard when its pages have passed each.
    pub(crate) keys: Vec<PublisherId>,
}

/// Why a round gave a peer up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Lapse {
    /// A request was not answered in time.
    TimedOut,
    /// The peer answered `Busy` too often in a row.
    StayedBusy,
    /// The peer's walk had more pages than one peer is asked for.
    PagesRanOut,
    /// The peer's walk took longer than a walk may.
    WalkedTooLong,
    /// The node's session with the peer ended.
    SessionEnded,
    /// The node holds no link with the peer on the topic any more.
    LinkGone,
    /// The peer sent a response the node refuses, on this topic or on
    /// another.
    Refused,
}

impl Lapse {
    /// The tag of this reason in the operator's log.
    pub(crate) const fn log_tag(self) -> &'static str {
        match self {
            Self::TimedOut => "timed_out",
            Self::StayedBusy => "stayed_busy",
            Self::PagesRanOut => "pages_ran_out",
            Self::WalkedTooLong => "walk_too_long",
            Self::SessionEnded => "session_ended",
            Self::LinkGone => "link_gone",
            Self::Refused => "response_refused",
        }
    }
}

/// A peer a round gave up, for the operator's log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GivenUp {
    pub(crate) topic: TopicId,
    pub(crate) peer: PeerId,
    pub(crate) why: Lapse,
}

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
    /// How many pages one peer is asked for after a page that said that
    /// there is more.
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
    /// and one tick more; at most the time a peer has to answer, and two
    /// ticks at the least, whatever that time is. The node does not know
    /// its peer's settings and reckons with its own. More
    /// than the cost, and not the cost: a peer charges a request before
    /// it looks at what the answer costs, so an allowance that regained
    /// the cost and no more would pay for every request and for no
    /// answer. One tick more: the wait is counted in the node's ticks and
    /// the allowance in the peer's, each node reads its own clock, and a
    /// peer says `Busy` once in a tick and nothing more in it. A request
    /// sent a tick after a `Busy` can reach a peer that is still in the
    /// tick it said it in, and would be lost; one sent two ticks after
    /// cannot, while the two clocks are less than a slot apart.
    pub(crate) fn of(config: &RecoveryConfig) -> Self {
        let timeout_ticks = config.request_timeout_ticks.max(1);
        let longest = timeout_ticks.max(BUSY_WAIT_MIN);
        let busy_wait = REQUEST_COST_BYTES
            .checked_div(config.serve_peer_refill_bytes)
            .map_or(longest, |ticks| {
                ticks.saturating_add(BUSY_WAIT_MIN).min(longest)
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

    /// How many peers a round turns to at most: twice as many as it may
    /// ask. A peer that was given up as busy before it sent a page is not
    /// counted among the peers a round asked, and without a bound of its
    /// own a round among busy peers would turn to every peer the node
    /// holds a link with.
    fn turns_max(&self) -> usize {
        self.peers_max.saturating_mul(2)
    }

    /// How long a peer's walk may take, from the first request of it, if
    /// `ahead` pages are asked ahead of it: the time a peer has to answer
    /// a request, and for every request the walk may be made of the wait
    /// for a busy peer and one tick. A walk is made of its first page, of
    /// `catchup_max_pages` further ones, of the request that begins it
    /// again at the lowest key, and of the pages asked ahead.
    ///
    /// That is the pace of a peer that serves a walk from an allowance it
    /// has used up, as the node reckons it from its own settings: such a
    /// peer hands over a page, says `Busy` once, and has regained a page
    /// when it is asked again.
    fn walk_ticks(&self, ahead: usize) -> u64 {
        u64::from(self.max_pages)
            .saturating_add(2)
            .saturating_add(u64::try_from(ahead).unwrap_or(u64::MAX))
            .saturating_mul(self.busy_wait.saturating_add(1))
            .saturating_add(self.timeout_ticks)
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
    /// The peer did not answer, and the round gave it up.
    Failed(Lapse),
}

/// Which request of a peer's walk is the one that is pending, or waiting
/// to be sent again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    /// A page asked ahead of the walk: the one at this place among the
    /// pages the round asks ahead ([`Round::ahead`]).
    Ahead(usize),
    /// A page of the walk's first stretch, which began just below the
    /// node's own key.
    First,
    /// A page of the walk's last stretch: the walk began at the lowest
    /// key, or was begun again there after it reached the highest.
    Last,
}

/// A peer a round turned to.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Asked {
    standing: Standing,
    /// Whether the node selected the peer itself.
    selected: bool,
    /// How many pages the peer was asked for after a page that said that
    /// there is more.
    further: u16,
    /// How often the peer answered `Busy` since its last page.
    busy: u8,
    /// Where the peer's walk stands.
    stage: Stage,
    /// Whether the peer has sent a page in this round.
    paged: bool,
    /// The keys the node signs with that no page of the peer has passed.
    unseen: Vec<PublisherId>,
    /// The tick from which the peer's walk is no longer waited for.
    due: Tick,
}

impl Asked {
    /// Whether the peer has shown the node what it holds of the node's
    /// own streams: it sent a page, and its pages have passed every key
    /// the node signs with.
    fn heard(&self) -> bool {
        self.paged && self.unseen.is_empty()
    }

    /// Whether the peer is one of those the round asked, as the round
    /// counts them: every peer but one that was given up as busy before
    /// it sent a page.
    fn counts(&self) -> bool {
        self.paged || self.standing != Standing::Failed(Lapse::StayedBusy)
    }
}

/// Whether a page that began at `after` and ends as `end` says has passed
/// `key`: the key lies above where the page began, and not above where
/// the next begins.
fn passed(after: Option<&PublisherId>, end: &PageEnd, key: &PublisherId) -> bool {
    let above = after.is_none_or(|after| key > after);
    let within = match end {
        PageEnd::More(next) => key <= next,
        PageEnd::Last => true,
    };
    above && within
}

/// The bound just below `key`, if `key` is one of 32 bytes that has a
/// bound below it.
fn below(key: &PublisherId) -> Option<PublisherId> {
    key.as_public_key().ed25519_bytes().and_then(bound_below)
}

/// The pages a peer is asked ahead of a walk that begins at `begin`, for
/// a node that signs with `keys`: for each key other than the one the
/// walk begins at, the bound just below it, and the key, in the order of
/// the bounds and each once. None for a walk that begins at the lowest
/// key, and none at a key that has no bound below it: a peer's pages
/// pass such a key when its walk does.
fn pages_ahead(
    begin: Option<&PublisherId>,
    keys: &[PublisherId],
) -> Vec<(PublisherId, PublisherId)> {
    if begin.is_none() {
        return Vec::new();
    }
    let ahead: BTreeMap<PublisherId, PublisherId> = keys
        .iter()
        .filter_map(|key| Some((below(key)?, key.clone())))
        .filter(|(bound, _)| Some(bound) != begin)
        .collect();
    ahead.into_iter().collect()
}

/// How a round ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ended {
    at: Tick,
    /// Whether the round sufficed.
    sufficed: bool,
}

/// One catch-up round on one topic.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Round {
    /// Which round of the topic in this epoch, from zero.
    number: u64,
    started_at: Tick,
    /// Whether the round follows one that sufficed and asks one peer.
    refresh: bool,
    /// Where a peer's walk begins, if not at the lowest key: the bound
    /// just below the node's own key.
    begin: Option<PublisherId>,
    /// The keys the node signs with, which a peer's pages have to pass
    /// for the peer to be heard.
    keys: Vec<PublisherId>,
    /// The pages a peer is asked ahead of its walk, in the order of
    /// their bounds: for each key the node signs with, other than the
    /// one the walk begins at, the bound just below it, and the key.
    /// None in a round whose walks begin at the lowest key.
    ahead: Vec<(PublisherId, PublisherId)>,
    /// The peers the round turned to. Each is one the node held a link
    /// with on the topic, and is in here once.
    peers: BTreeMap<PeerId, Asked>,
    /// Whether the round has sufficed. It does not cease to.
    sufficed: bool,
    ended: Option<Ended>,
}

impl Round {
    fn new(
        number: u64,
        started_at: Tick,
        refresh: bool,
        begin: Option<PublisherId>,
        keys: Vec<PublisherId>,
    ) -> Self {
        let ahead = pages_ahead(begin.as_ref(), &keys);
        Self {
            number,
            started_at,
            refresh,
            begin,
            keys,
            ahead,
            peers: BTreeMap::new(),
            sufficed: false,
            ended: None,
        }
    }

    /// The stage of a walk at its first page.
    fn first_stage(&self) -> Stage {
        if self.begin.is_some() {
            Stage::First
        } else {
            Stage::Last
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
        self.count(|standing| !matches!(standing, Standing::Failed(_)))
    }

    /// How many peers the round asked, as it counts them
    /// ([`Asked::counts`]).
    fn asked(&self) -> usize {
        self.peers.values().filter(|asked| asked.counts()).count()
    }

    /// Whether every peer the round turned to was heard.
    fn all_heard(&self) -> bool {
        self.peers.values().all(Asked::heard)
    }

    /// Whether the node's own selections stand behind the round: every
    /// peer the round turned to that the node selected itself was heard,
    /// and one at the least. A round that asks one peer after a round
    /// that sufficed is not held to it.
    fn own_heard(&self) -> bool {
        let mut own = self.peers.values().filter(|asked| asked.selected);
        self.refresh || (own.clone().any(Asked::heard) && own.all(Asked::heard))
    }

    fn open(&self) -> usize {
        self.count(|standing| matches!(standing, Standing::InFlight | Standing::Waiting { .. }))
    }

    /// The peer did not answer, if the round was still waiting for it.
    /// Whether it was.
    fn fail(&mut self, peer: &PeerId, why: Lapse) -> bool {
        let Some(asked) = self.peers.get_mut(peer) else {
            return false;
        };
        let waited_for = matches!(
            asked.standing,
            Standing::InFlight | Standing::Waiting { .. }
        );
        if waited_for {
            asked.standing = Standing::Failed(why);
        }
        waited_for
    }
}

/// What the node knows of a topic from the rounds that ended on it in this
/// process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Gate {
    /// No round on the topic has ended.
    Pending,
    /// A round ended, and none has sufficed.
    Unanswered,
    /// A round has sufficed.
    Answered,
}

/// A round that ended, as the application is told of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Completed {
    pub(crate) topic: TopicId,
    /// How many peers the round asked. A peer that was given up as busy
    /// before it sent a page is not one of them.
    pub(crate) asked: u8,
    /// How many of them answered.
    pub(crate) answered: u8,
}

/// What a look at a round found.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Settled {
    /// The round has sufficed, and had not before. Said once of a round.
    pub(crate) sufficed: bool,
    /// The round ended.
    pub(crate) completed: Option<Completed>,
}

/// What a tick has the node do for its rounds.
#[derive(Debug, Default)]
pub(crate) struct Tock {
    /// The requests to send, each to its peer.
    pub(crate) asks: Vec<(PeerId, CatchUpRequest)>,
    /// The topics whose round has sufficed at this tick.
    pub(crate) sufficed: Vec<TopicId>,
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
    /// For each topic on which a round ended or sufficed in this
    /// process: whether one sufficed. Kept for the topics the node
    /// subscribes to.
    caught_up: BTreeMap<TopicId, bool>,
    /// The peers the rounds gave up since the node's state last took
    /// them for its log ([`take_lapses`](Self::take_lapses)). A peer
    /// enters once for a round that turned to it.
    lapses: Vec<GivenUp>,
}

impl Default for Requester {
    fn default() -> Self {
        Self {
            next_request_id: 1,
            pending: BTreeMap::new(),
            rounds: BTreeMap::new(),
            struck: BTreeSet::new(),
            caught_up: BTreeMap::new(),
            lapses: Vec::new(),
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

    /// The peers the rounds gave up since this was last asked, for the
    /// operator's log. The node's state takes them after every transition
    /// that reaches the rounds.
    pub(crate) fn take_lapses(&mut self) -> Vec<GivenUp> {
        std::mem::take(&mut self.lapses)
    }

    /// An epoch was installed, in which the node subscribes to `topics`.
    /// The requests and the strikes of the epoch before are let go with
    /// its links, what was known of a topic the node no longer subscribes
    /// to is forgotten, and a round begins on every topic. `own` are the
    /// keys the node signs with.
    pub(crate) fn begin_epoch(&mut self, topics: &BTreeSet<TopicId>, now: Tick, own: &OwnKeys) {
        self.pending.clear();
        self.struck.clear();
        self.caught_up.retain(|topic, _| topics.contains(topic));
        self.rounds = topics
            .iter()
            .map(|topic| {
                let begin = self.begin_of(topic, own);
                let round = Round::new(0, now, false, begin, own.keys.clone());
                (topic.clone(), round)
            })
            .collect();
    }

    /// The node is in no epoch: it asks nobody, and waits for no answer.
    pub(crate) fn stop(&mut self) {
        self.pending.clear();
        self.rounds.clear();
    }

    /// Where a peer's walk begins in a round on `topic` that begins now.
    fn begin_of(&self, topic: &TopicId, own: &OwnKeys) -> Option<PublisherId> {
        if self.gate(topic) == Gate::Answered {
            None
        } else {
            own.bound.clone()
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
        own: &OwnKeys,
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
                self.failed(&pending.topic, &pending.peer, Lapse::TimedOut);
            }
        }
        let topics: Vec<TopicId> = self.rounds.keys().cloned().collect();
        for topic in &topics {
            self.cut_walks(topic, now);
        }
        for topic in topics {
            // A round that ended, and whose next is not due, asks nothing
            // of the node's links.
            if !self.is_due(&topic, now, limits) {
                continue;
            }
            let linked = peers.linked(&topic);
            self.begin_next(&topic, limits, now, own, &linked);
            self.ask_again(&topic, now, epoch, limits, &linked, &mut tock.asks);
            self.ask_more(&topic, now, epoch, limits, peers, &linked, &mut tock.asks);
            let settled = self.settle_among(&topic, now, limits, &linked);
            if settled.sufficed {
                tock.sufficed.push(topic);
            }
            tock.completed.extend(settled.completed);
        }
        tock
    }

    /// Give up the peers of the round on `topic` whose walk has had its
    /// time ([`AskLimits::walk_ticks`]): what such a peer was asked is
    /// pending no longer, and it has not answered.
    fn cut_walks(&mut self, topic: &TopicId, now: Tick) {
        let Some(round) = self.rounds.get(topic) else {
            return;
        };
        let late: Vec<PeerId> = round
            .peers
            .iter()
            .filter(|(_, asked)| {
                asked.due <= now
                    && matches!(
                        asked.standing,
                        Standing::InFlight | Standing::Waiting { .. }
                    )
            })
            .map(|(peer, _)| peer.clone())
            .collect();
        for peer in late {
            self.pending
                .retain(|_, pending| pending.topic != *topic || pending.peer != peer);
            self.failed(topic, &peer, Lapse::WalkedTooLong);
        }
    }

    /// Whether the round on `topic` has something to do at `now`: it has
    /// not ended, or the round that follows it is due. The round that
    /// follows one which turned to no peer is due at once: it waits for a
    /// peer to ask, and for nothing else.
    fn is_due(&self, topic: &TopicId, now: Tick, limits: &AskLimits) -> bool {
        let Some(round) = self.rounds.get(topic) else {
            return false;
        };
        let Some(ended) = round.ended else {
            return true;
        };
        if round.peers.is_empty() && !ended.sufficed {
            return true;
        }
        let wait = if !ended.sufficed {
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
    /// peer it may ask. A round that asks one peer follows one that
    /// sufficed.
    fn begin_next(
        &mut self,
        topic: &TopicId,
        limits: &AskLimits,
        now: Tick,
        own: &OwnKeys,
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
        let begin = self.begin_of(topic, own);
        self.rounds.insert(
            topic.clone(),
            Round::new(number, now, ended.sufficed, begin, own.keys.clone()),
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
            if self.struck.contains(&peer) {
                self.failed(topic, &peer, Lapse::Refused);
            } else if !linked.contains(&peer) {
                self.failed(topic, &peer, Lapse::LinkGone);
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
                || round.asked() >= limits.peers_max
                || round.peers.len() >= limits.turns_max()
            {
                return;
            }
            let Some(peer) = self.pick(topic, round, now, limits, peers, linked) else {
                return;
            };
            // The pages asked ahead come first, and then the walk.
            let (stage, after) = match round.ahead.first() {
                Some((bound, _)) => (Stage::Ahead(0), Some(bound.clone())),
                None => (round.first_stage(), round.begin.clone()),
            };
            let asked = Asked {
                standing: Standing::InFlight,
                selected: peers.selected(topic, &peer),
                further: 0,
                busy: 0,
                stage,
                paged: false,
                unseen: round.keys.clone(),
                due: now.saturating_add(limits.walk_ticks(round.ahead.len())),
            };
            if let Some(round) = self.rounds.get_mut(topic) {
                round.peers.insert(peer.clone(), asked);
            }
            asks.push(self.send(topic, &peer, after, now, epoch, limits));
        }
    }

    /// The next peer `round` asks: the first of the walk that it has not
    /// turned to, that is not struck, that the node selected itself while only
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

    /// Look at the round on `topic`: say whether it has sufficed now, and
    /// end it if it has nothing left to wait for.
    pub(crate) fn settle(
        &mut self,
        topic: &TopicId,
        now: Tick,
        limits: &AskLimits,
        peers: &dyn Neighbours,
    ) -> Settled {
        match self.rounds.get(topic) {
            Some(round) if round.ended.is_none() => {
                let linked = peers.linked(topic);
                self.settle_among(topic, now, limits, &linked)
            }
            _ => Settled::default(),
        }
    }

    /// [`settle`](Self::settle), with the peers linked on the topic.
    fn settle_among(
        &mut self,
        topic: &TopicId,
        now: Tick,
        limits: &AskLimits,
        linked: &[PeerId],
    ) -> Settled {
        let mut settled = Settled::default();
        let Some(round) = self.rounds.get_mut(topic) else {
            return settled;
        };
        if round.ended.is_some() {
            return settled;
        }
        let answered = round.answered();
        let asked = round.asked();
        let target = round.target(limits);
        // Somebody is left to ask: a linked peer the round has not turned
        // to, while it may turn to one. Whether the peer may be asked at
        // this tick is not looked at, so a round waits for the peers it
        // may only ask later.
        let somebody_left = asked < limits.peers_max
            && round.peers.len() < limits.turns_max()
            && linked
                .iter()
                .any(|peer| !round.peers.contains_key(peer) && !self.struck.contains(peer));
        // The node's own selections stand behind the round; and it has
        // enough answers, or an answer, nobody it turned to left unheard,
        // and nobody it is yet to turn to.
        let suffices = round.own_heard()
            && (answered >= target
                || (answered > 0
                    && round.all_heard()
                    && (round.live() >= target || !somebody_left)));
        if suffices && !round.sufficed {
            round.sufficed = true;
            settled.sufficed = true;
            self.caught_up.insert(topic.clone(), true);
        }
        let patience = limits.fallback_ticks.saturating_add(limits.timeout_ticks);
        let waits = round.open() > 0
            || (answered < target && somebody_left)
            || (answered == 0 && now < round.started_at.saturating_add(patience));
        if waits {
            return settled;
        }
        round.ended = Some(Ended {
            at: now,
            sufficed: round.sufficed,
        });
        self.caught_up.entry(topic.clone()).or_insert(false);
        settled.completed = Some(Completed {
            topic: topic.clone(),
            asked: u8::try_from(asked).unwrap_or(u8::MAX),
            answered: u8::try_from(answered).unwrap_or(u8::MAX),
        });
        settled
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

    /// `peer` did not answer the round on `topic`, for the reason `why`.
    pub(crate) fn failed(&mut self, topic: &TopicId, peer: &PeerId, why: Lapse) {
        let waited_for = self
            .rounds
            .get_mut(topic)
            .is_some_and(|round| round.fail(peer, why));
        if waited_for {
            self.lapses.push(GivenUp {
                topic: topic.clone(),
                peer: peer.clone(),
                why,
            });
        }
    }

    /// The peer of `answered` said `Busy` to it. That is said of every
    /// request pending at the peer: each is pending no longer and is sent
    /// again after the wait, unless the peer has been busy too often in
    /// a row in the request's round.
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
            if asked.busy > BUSY_RETRIES {
                asked.standing = Standing::Failed(Lapse::StayedBusy);
                self.lapses.push(GivenUp {
                    topic: request.topic,
                    peer: peer.clone(),
                    why: Lapse::StayedBusy,
                });
            } else {
                asked.standing = Standing::Waiting {
                    due: now.saturating_add(limits.busy_wait),
                    after: request.after,
                };
            }
        }
    }

    /// The peer of `request` answered it with a page that ends as `end`
    /// says. Returns the request for the peer's next page, if its walk
    /// goes on; otherwise the peer has answered, or its pages ran out.
    ///
    /// The page counts for the peer whatever follows it: the peer has not
    /// been busy since, and its pages have passed the keys of the node
    /// that lie within this one.
    pub(crate) fn page(
        &mut self,
        request: &Pending,
        end: PageEnd,
        now: Tick,
        epoch: EpochIndex,
        limits: &AskLimits,
    ) -> Option<(PeerId, CatchUpRequest)> {
        let round = self.rounds.get_mut(&request.topic)?;
        let first_stage = round.first_stage();
        let Round {
            begin,
            ahead,
            peers,
            ..
        } = round;
        let asked = peers.get_mut(&request.peer)?;
        if asked.standing != Standing::InFlight {
            return None;
        }
        asked.busy = 0;
        asked.paged = true;
        asked
            .unseen
            .retain(|key| !passed(request.after.as_ref(), &end, key));
        let after = match (asked.stage, end) {
            // A page asked ahead: whatever it says of what lies above
            // it, the next is the page at the next key of the node that
            // no page has passed, and after the last of them the walk
            // begins.
            (Stage::Ahead(at), _) => {
                let further = ahead
                    .iter()
                    .enumerate()
                    .skip(at.saturating_add(1))
                    .find(|(_, (_, key))| asked.unseen.contains(key));
                if let Some((at, (bound, _))) = further {
                    asked.stage = Stage::Ahead(at);
                    Some(Some(bound.clone()))
                } else {
                    asked.stage = first_stage;
                    Some(begin.clone())
                }
            }
            // The last stretch ends where the walk began: what lies above
            // was the first stretch.
            (Stage::Last, PageEnd::More(next))
                if begin.as_ref().is_some_and(|begin| next >= *begin) =>
            {
                None
            }
            (_, PageEnd::More(next)) => {
                if asked.further >= limits.max_pages {
                    asked.standing = Standing::Failed(Lapse::PagesRanOut);
                    self.lapses.push(GivenUp {
                        topic: request.topic.clone(),
                        peer: request.peer.clone(),
                        why: Lapse::PagesRanOut,
                    });
                    return None;
                }
                asked.further = asked.further.saturating_add(1);
                Some(Some(next))
            }
            (Stage::Last, PageEnd::Last) => None,
            // The walk is begun again at the lowest key. That request
            // follows no page that said there is more, and is not counted
            // as one.
            (Stage::First, PageEnd::Last) => {
                asked.stage = Stage::Last;
                Some(None)
            }
        };
        let Some(after) = after else {
            // A walk that reached its end has passed every key there is.
            asked.standing = Standing::Answered;
            asked.unseen.clear();
            return None;
        };
        Some(self.send(&request.topic, &request.peer, after, now, epoch, limits))
    }

    /// The node's session with `peer` ended: its requests are pending no
    /// longer and it has not answered the rounds that waited for it. It is
    /// not struck.
    pub(crate) fn peer_gone(&mut self, peer: &PeerId) {
        self.pending.retain(|_, pending| pending.peer != *peer);
        for (topic, round) in &mut self.rounds {
            if round.fail(peer, Lapse::SessionEnded) {
                self.lapses.push(GivenUp {
                    topic: topic.clone(),
                    peer: peer.clone(),
                    why: Lapse::SessionEnded,
                });
            }
        }
    }

    /// The rounds on `topic` are taken to have ended and sufficed: for a
    /// test about something else, whose node is to number its publications
    /// and ask nobody.
    #[cfg(test)]
    pub(crate) fn assume_answered(&mut self, topic: &TopicId, now: Tick) {
        self.caught_up.insert(topic.clone(), true);
        if let Some(round) = self.rounds.get_mut(topic) {
            let open: Vec<PeerId> = round.peers.keys().cloned().collect();
            for peer in open {
                round.fail(&peer, Lapse::TimedOut);
            }
            round.sufficed = true;
            round.ended = Some(Ended {
                at: now,
                sufficed: true,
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

impl Violation {
    /// The tag of this rule in the operator's log.
    pub(crate) const fn log_tag(self) -> &'static str {
        match self {
            Self::CarriesMessages => "carries_messages",
            Self::NextMisplaced => "next_misplaced",
            Self::TooManyHeads => "too_many_heads",
            Self::TooManyBytes => "too_many_bytes",
            Self::OtherTopic => "other_topic",
            Self::NotAscending => "not_ascending",
            Self::BadGroup => "bad_group",
            Self::NextBehind => "next_behind",
        }
    }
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
        bound_below, check_heads, pages_ahead, AskLimits, Completed, Gate, GivenUp, Lapse,
        Neighbours, OwnKeys, PageEnd, Requester, Settled, Violation,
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
    // allowance regains more than the 512 bytes a request costs and one
    // more, for a peer whose clock is behind the node's; at most the
    // time a peer has to answer, and never less than two ticks.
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
        assert_eq!(wait(65_536, 10), 2);
        assert_eq!(wait(513, 10), 2);
        assert_eq!(wait(512, 10), 3, "the cost alone pays for no answer");
        assert_eq!(wait(511, 10), 3);
        assert_eq!(wait(128, 10), 6);
        assert_eq!(wait(100, 10), 7);
        assert_eq!(wait(1, 10), 10);
        assert_eq!(wait(0, 10), 10);
        assert_eq!(wait(0, 3), 3);
        assert_eq!(wait(128, 3), 3);
        assert_eq!(wait(65_536, 1), 2, "two ticks, whatever the timeout");
        assert_eq!(wait(0, 1), 2);
        assert_eq!(wait(128, 2), 2);
    }

    // The time a walk has: the time of one request, and for each request
    // a walk may be made of the wait for a busy peer and a tick. Settings
    // no number can hold the product of give the longest time there is.
    #[test]
    fn a_walk_has_the_time_of_the_requests_it_may_be_made_of() {
        let limits = AskLimits::of(&RecoveryConfig::default());
        assert_eq!(limits.walk_ticks(0), 10 + 258 * 3);
        assert_eq!(limits.walk_ticks(2), 10 + 260 * 3);
        let short = AskLimits::of(&RecoveryConfig {
            catchup_max_pages: 0,
            request_timeout_ticks: 4,
            serve_peer_refill_bytes: 128,
            ..RecoveryConfig::default()
        });
        assert_eq!(short.busy_wait, 4);
        assert_eq!(short.walk_ticks(0), 4 + 2 * 5);
        let endless = AskLimits::of(&RecoveryConfig {
            catchup_max_pages: u16::MAX,
            request_timeout_ticks: u64::MAX,
            serve_peer_refill_bytes: 0,
            ..RecoveryConfig::default()
        });
        assert_eq!(endless.walk_ticks(usize::MAX), u64::MAX);
    }

    // A round turns to twice the peers it may ask, at most.
    #[test]
    fn a_round_turns_to_twice_the_peers_it_may_ask() {
        assert_eq!(AskLimits::of(&RecoveryConfig::default()).turns_max(), 12);
        let many = AskLimits::of(&RecoveryConfig {
            catchup_peers_max: u8::MAX,
            ..RecoveryConfig::default()
        });
        assert_eq!(many.turns_max(), 510);
    }

    // ---- the pages asked ahead of a walk -----------------------------------

    // A page is asked just below every key the node signs with, other
    // than the one the walk begins at: in the order of the keys, each
    // once. A key with no bound below it has none, and neither has a walk
    // that begins at the lowest key.
    #[test]
    fn a_page_is_asked_ahead_at_every_further_key() {
        let key = |n: u8| publisher(n);
        let below = |n: u8| bound_below(&[n; 32]).expect("a key above the lowest");
        let begin = below(9);
        let odd = PublisherId::new(PublicKey::new(vec![7; 31]));
        let keys = [key(9), key(30), key(4), key(30), key(0), odd];
        assert_eq!(
            pages_ahead(Some(&begin), &keys),
            [(below(4), key(4)), (below(30), key(30))]
        );
        assert_eq!(pages_ahead(Some(&begin), &[key(9)]), []);
        assert_eq!(pages_ahead(None, &keys), []);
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
                busy_wait: 2,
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
            second in 0_u8..41,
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
            // The node signs with its own key and with one more, which
            // lies wherever the case has it.
            let own_keys = OwnKeys {
                bound: own_bound.clone(),
                keys: vec![
                    PublisherId::new(PublicKey::new(vec![own; 32])),
                    PublisherId::new(PublicKey::new(vec![second; 32])),
                ],
            };
            let mut requester = Requester::default();
            let topics = BTreeSet::from([topic(1)]);
            requester.begin_epoch(&topics, 10, &own_keys);
            if answered_before {
                // A node that was answered before walks from the lowest
                // key.
                requester.assume_answered(&topic(1), 10);
                requester.begin_epoch(&topics, 10, &own_keys);
            }
            prop_assert_eq!(requester.gate(&topic(1)) == Gate::Answered, answered_before);

            let mut tock = requester.tick(11, epoch, &limits, &own_keys, &peers);
            prop_assert_eq!(tock.asks.len(), 1);
            let (_, mut request): (PeerId, CatchUpRequest) = tock.asks.remove(0);
            let begin = if answered_before { None } else { own_bound.clone() };
            let mut allowances = allowances.into_iter().cycle();

            // A walk that begins below the node's own key is preceded by
            // the page at the node's second key, if that is another key
            // and has a bound below it. The page holds what the peer
            // serves from that key on, and the walk begins after it
            // whatever it says.
            let ahead = begin
                .as_ref()
                .filter(|_| second != own)
                .and_then(|_| bound_below(&[second; 32]));
            if let Some(ahead) = &ahead {
                prop_assert_eq!(request.after.as_ref(), Some(ahead));
                let allowance = allowances.next().expect("a cycle of one at least");
                let page = serve_heads(&store, &request, allowance, &accepts);
                prop_assert_eq!(
                    check_heads(&topic(1), request.after.as_ref(), &page, &hash_of),
                    Ok(())
                );
                let from_there: Vec<SignedMessage> = served
                    .iter()
                    .filter(|head| head.plain.publisher_id > *ahead)
                    .cloned()
                    .collect();
                prop_assert!(page.heads.len() <= from_there.len());
                prop_assert_eq!(page.heads.as_slice(), &from_there[..page.heads.len()]);
                let pending = requester
                    .take(&peer, request.request_id)
                    .expect("the request is pending at the peer");
                let end = page.next.map_or(PageEnd::Last, PageEnd::More);
                let (to, next) = requester
                    .page(&pending, end, 11, epoch, &limits)
                    .expect("the walk follows the page asked ahead");
                prop_assert_eq!(&to, &peer);
                request = next;
            }
            prop_assert_eq!(&request.after, &begin);

            let mut got: Vec<SignedMessage> = Vec::new();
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
            // The peer answered: the round has sufficed, which it had not
            // while the walk went on, and it ends.
            prop_assert_eq!(
                requester.settle(&topic(1), 11, &limits, &peers),
                Settled {
                    sufficed: true,
                    completed: Some(Completed { topic: topic(1), asked: 1, answered: 1 }),
                }
            );
            prop_assert_eq!(requester.gate(&topic(1)), Gate::Answered);
            prop_assert!(requester.take_lapses().is_empty());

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

    /// Some peers, all of which the node selected itself.
    struct Picks(Vec<PeerId>);

    impl Neighbours for Picks {
        fn linked(&self, _topic: &TopicId) -> Vec<PeerId> {
            self.0.clone()
        }

        fn selected(&self, _topic: &TopicId, _peer: &PeerId) -> bool {
            true
        }

        fn offset(&self, _topic: &TopicId, _round: u64) -> u64 {
            0
        }
    }

    // The pages asked ahead of a walk are asked one after the other, in
    // the order of the keys, and a key that a page has passed already is
    // not asked at. After the last of them the walk begins, just below
    // the node's own key.
    #[test]
    fn a_page_ahead_is_not_asked_at_a_key_another_page_has_passed() {
        let peer = PeerId::new(PublicKey::new(vec![0xee; 32]));
        let peers = OnePeer(peer.clone());
        let limits = AskLimits::of(&RecoveryConfig::default());
        let epoch = EpochIndex::new(7);
        let below = |n: u8| bound_below(&[n; 32]);
        let own = OwnKeys {
            bound: below(9),
            keys: vec![publisher(9), publisher(20), publisher(22), publisher(30)],
        };
        // What the page at the first further key ends at, and where the
        // requests after it begin.
        let cases = [
            (20, vec![below(22), below(30), below(9)]),
            (25, vec![below(30), below(9)]),
            (30, vec![below(9)]),
        ];
        for (ends_at, expected) in cases {
            let mut requester = Requester::default();
            requester.begin_epoch(&BTreeSet::from([topic(1)]), 0, &own);
            let mut request = requester
                .tick(1, epoch, &limits, &own, &peers)
                .asks
                .remove(0)
                .1;
            assert_eq!(request.after, below(20));
            let mut asked = Vec::new();
            let mut end = PageEnd::More(publisher(ends_at));
            for _ in 0..expected.len() {
                let pending = requester.take(&peer, request.request_id).expect("pending");
                request = requester
                    .page(&pending, end, 1, epoch, &limits)
                    .expect("a request follows")
                    .1;
                asked.push(request.after.clone());
                // Every later page ends at the key it was asked at.
                end = PageEnd::More(PublisherId::new(PublicKey::new(
                    request
                        .after
                        .as_ref()
                        .map(|bound| {
                            let mut bytes = bound.as_public_key().as_bytes().to_vec();
                            if let Some(last) = bytes.last_mut() {
                                *last += 1;
                            }
                            bytes
                        })
                        .expect("a bound"),
                )));
            }
            assert_eq!(asked, expected, "a page that ends at {ends_at}");
        }
    }

    // In a round whose walks begin at the lowest key no page is asked
    // ahead, and a peer is heard when the pages of its walk have passed
    // every key the node signs with: a page has passed the keys above
    // where it began, up to and with the key it ends at. One peer has
    // answered; the round suffices when the other, whose walk goes on,
    // has been heard, and not before.
    #[test]
    fn a_walk_from_the_lowest_key_is_heard_when_it_has_passed_every_key() {
        let peer = |n: u8| PeerId::new(PublicKey::new(vec![n; 32]));
        let (answering, walking) = (peer(0xe1), peer(0xe2));
        let peers = Picks(vec![answering.clone(), walking.clone()]);
        let limits = AskLimits::of(&RecoveryConfig::default());
        let epoch = EpochIndex::new(7);
        let own = OwnKeys {
            bound: bound_below(&[9; 32]),
            keys: vec![publisher(9), publisher(20)],
        };
        let topics = BTreeSet::from([topic(1)]);
        let mut requester = Requester::default();
        requester.begin_epoch(&topics, 10, &own);
        requester.assume_answered(&topic(1), 10);
        requester.begin_epoch(&topics, 10, &own);

        let asks = requester.tick(11, epoch, &limits, &own, &peers).asks;
        assert_eq!(asks.len(), 2);
        assert!(asks.iter().all(|(_, request)| request.after.is_none()));
        let request_of = |to: &PeerId| {
            asks.iter()
                .find(|(peer, _)| peer == to)
                .map(|(_, request)| request.clone())
                .expect("both peers are asked")
        };
        let pending = requester
            .take(&answering, request_of(&answering).request_id)
            .expect("pending");
        assert_eq!(
            requester.page(&pending, PageEnd::Last, 11, epoch, &limits),
            None
        );
        let not_yet = Settled::default();
        assert_eq!(requester.settle(&topic(1), 11, &limits, &peers), not_yet);

        // The other peer's pages end below the first key, at it, between
        // the two, and at the second.
        let mut request = request_of(&walking);
        for (ends_at, heard) in [(8, false), (9, false), (19, false), (20, true)] {
            let pending = requester
                .take(&walking, request.request_id)
                .expect("pending");
            let more = PageEnd::More(publisher(ends_at));
            request = requester
                .page(&pending, more, 11, epoch, &limits)
                .expect("the walk goes on")
                .1;
            assert_eq!(request.after, Some(publisher(ends_at)));
            let expected = Settled {
                sufficed: heard,
                completed: None,
            };
            assert_eq!(
                requester.settle(&topic(1), 11, &limits, &peers),
                expected,
                "a page that ends at {ends_at}"
            );
        }
    }

    // A key that has no bound below it has no page asked ahead. A walk
    // that begins below the node's own key passes such a key when it
    // comes to it: here on the second stretch, the key lying below the
    // node's own. The pages of the first stretch lie above it and have
    // not passed it, wherever they end.
    #[test]
    fn a_key_without_a_page_ahead_is_passed_when_the_walk_comes_to_it() {
        let peer = |n: u8| PeerId::new(PublicKey::new(vec![n; 32]));
        let (answering, walking) = (peer(0xe1), peer(0xe2));
        let peers = Picks(vec![answering.clone(), walking.clone()]);
        let limits = AskLimits::of(&RecoveryConfig::default());
        let epoch = EpochIndex::new(7);
        // 31 bytes: below the node's own key in the order of the bytes.
        let odd = PublisherId::new(PublicKey::new(vec![7; 31]));
        let own = OwnKeys {
            bound: bound_below(&[9; 32]),
            keys: vec![publisher(9), odd],
        };
        let mut requester = Requester::default();
        requester.begin_epoch(&BTreeSet::from([topic(1)]), 10, &own);

        let asks = requester.tick(11, epoch, &limits, &own, &peers).asks;
        assert_eq!(asks.len(), 2);
        assert!(asks.iter().all(|(_, request)| request.after == own.bound));
        let request_of = |to: &PeerId| {
            asks.iter()
                .find(|(peer, _)| peer == to)
                .map(|(_, request)| request.clone())
                .expect("both peers are asked")
        };
        // One peer holds nothing: both stretches, and it has answered.
        let first = request_of(&answering);
        let pending = requester
            .take(&answering, first.request_id)
            .expect("pending");
        let (_, again) = requester
            .page(&pending, PageEnd::Last, 11, epoch, &limits)
            .expect("the second stretch");
        let pending = requester
            .take(&answering, again.request_id)
            .expect("pending");
        assert_eq!(
            requester.page(&pending, PageEnd::Last, 11, epoch, &limits),
            None
        );

        // The other: a page above the node's key, the end of the first
        // stretch, and pages of the second that end below the other key
        // and above it.
        let mut request = request_of(&walking);
        let pages = [
            (PageEnd::More(publisher(200)), false),
            (PageEnd::Last, false),
            (PageEnd::More(publisher(3)), false),
            (PageEnd::More(publisher(8)), true),
        ];
        for (end, heard) in pages {
            let pending = requester
                .take(&walking, request.request_id)
                .expect("pending");
            request = requester
                .page(&pending, end.clone(), 11, epoch, &limits)
                .expect("the walk goes on")
                .1;
            let expected = Settled {
                sufficed: heard,
                completed: None,
            };
            assert_eq!(
                requester.settle(&topic(1), 11, &limits, &peers),
                expected,
                "a page that ends as {end:?}"
            );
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
        let own = OwnKeys::default();
        requester.begin_epoch(&BTreeSet::from([topic(1)]), 0, &own);
        let mut request = requester
            .tick(1, epoch, &limits, &own, &peers)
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
        assert_eq!(
            requester.settle(&topic(1), 14, &limits, &peers),
            Settled::default()
        );
        assert_eq!(
            requester.settle(&topic(1), 15, &limits, &peers),
            Settled {
                sufficed: false,
                completed: Some(Completed {
                    topic: topic(1),
                    asked: 1,
                    answered: 0
                }),
            }
        );
        assert_eq!(requester.gate(&topic(1)), Gate::Unanswered);
        assert_eq!(
            requester.take_lapses(),
            [GivenUp {
                topic: topic(1),
                peer,
                why: Lapse::PagesRanOut
            }]
        );
        assert!(requester.take_lapses().is_empty(), "each is taken once");
    }
}
