//! The node as the one that asks: the catch-up rounds, and the requests
//! for the ranges it misses.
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
//! A *missing range* of a stream is asked for from one peer at a time
//! until it is filled or given up. Which ranges are missing is the
//! tracker's to say; this module holds what the node is doing about each
//! ([the ranges](#ranges)).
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
//! *After a flood.* A message that the budget of its topic did not cover
//! is refused, and is seen to be missing when a later one of its
//! publisher arrives. Behind the last one there is no later one. So once
//! a topic's budget has refused new messages, and then none for
//! `request_timeout_ticks`, the next round on the topic is due
//! `retry_ticks` after the last and asks `catchup_peers`, whether or not
//! the last sufficed ([`Requester::look_soon`]): a peer that would be
//! asked alone may have refused the same. It is sooner by nothing if
//! `catchup_refresh_ticks` is the shorter, and does not come at all if
//! that setting is zero.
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
//! ([`check_heads`], [`check_run`]), or a message whose signature does not
//! verify, is *struck*: it is asked nothing more in this epoch, for heads
//! or for a range.
//!
//! # Ranges
//!
//! The tracks say which ranges of which streams are missing. The node
//! looks at them at every tick and after every answer to a request for a
//! range: it reads the tracks of the streams whose missing ranges changed
//! since the last look ([`Requester::survey`]) and asks
//! ([`Requester::ask_ranges`]). A range is asked for once the application
//! was told of it, and not while it is set aside because its publisher may
//! not publish.
//!
//! **What is asked.** One request names at most [`MAX_RANGE_LEN`] sequence
//! numbers: the highest of the range, since the newest positions are the
//! ones a peer is most likely to hold still. What an answer leaves is
//! asked for next. At most one request is pending for a range.
//!
//! **How much.** The budget of a topic takes what was asked for whatever
//! is left of it by then, so the node asks only for what it covers
//! (`budget`, [`Allowances`]). A request takes what its answer may count
//! for when it is made: as many of the largest messages of its publisher
//! as it names, and no more than the largest answer. So what several
//! requests bring together is covered, too, and nothing is thrown away
//! that was fetched. Where the budget covers less than the largest
//! answer, a request names fewer positions. What a request did not use
//! goes back when it ends, however it ends. While it is pending the budget
//! regains what it took: a peer that does not answer keeps the others
//! waiting for as long as that takes, and not until its request runs out.
//! Of the allowance of the stream itself the node asks only that it cover
//! one message and the reserve that stays for new ones: what an answer
//! brings beyond it is asked for again.
//!
//! **In what order.** The topics on which a range is to be asked for take
//! turns, and on each topic its streams do. A turn is one request. The
//! stream whose turn came longest ago is the next of its topic; a stream
//! the node begins to ask about comes after those that wait. A stream
//! that cannot be asked about when its turn comes has had it: its
//! allowance covers no recovered message, or no peer is free for any of
//! its ranges. Where the budget of the topic leaves nothing to ask for,
//! the topic has had its turn and its streams keep theirs. So one topic,
//! whatever is missing on it, takes one request in as many as there are
//! topics that wait, one stream one in as many as there are streams on
//! its topic, and the ranges nobody can fill of some streams do not come
//! before a range of another. Of the ranges of one stream the one the node has
//! known longest comes first. Of two ranges met at one look the higher is
//! the older, a part of a range that a message split is as old as the
//! range was, and a range whose pass ended without it is from then on the
//! youngest.
//!
//! **How many at once.** `max_inflight_total` requests for ranges may be
//! pending at once, and `max_inflight_per_peer` requests at one peer,
//! those of the catch-up rounds counted with them. The rounds are not
//! held to the first bound: what the node's numbering waits for is not
//! kept waiting by ranges. One request for a range is not held to the
//! second: the one that goes to a peer without room where the range
//! would be asked of another peer a second time (below, the turns of a
//! range). The first bound holds for it.
//!
//! **Whom.** The peer whose delivery revealed the range is asked first.
//! After an answer that brought a message, the peer that sent it is asked
//! for what is left, if its answer came within a tick of the request or
//! brought every sequence number asked for. A peer that brought a part
//! and brought it late is not preferred: without that rule a peer that
//! answers every request at the last moment with one message, the
//! highest or the lowest asked for, would be the only one asked. Else
//! the peers the node holds a link with on the topic take turns, in the
//! order of their keys, the turn passing from range to range. A peer is
//! asked if it is not struck, has not been asked for this range since
//! the range last made progress, has room for a request, did not fail to
//! answer a moment ago and did not say `Busy` a moment ago (below).
//!
//! **The turns of a range.** The turns of a topic are one place among
//! its linked peers, the peer asked last by them, and every request by
//! the turns for a range of the topic moves it on: that spreads the
//! requests for many ranges over the peers. What one range is owed does
//! not rest on that place, which the requests for other ranges move and
//! which a peer that may publish on the topic can so move as it likes.
//! A range keeps the peers it was asked of. A request by the turns goes
//! to the next peer in turn that can be asked and is not among them,
//! and when every peer that can be asked is among them the record
//! begins anew with that request. So the turns of a range come to each
//! peer that can be asked before they come to any a second time,
//! whatever else is asked on the topic. A peer that cannot be asked
//! when the turn of a range comes, because it has as many requests as
//! one peer may, said `Busy` or did not answer a moment ago, is passed
//! over while another can be asked that is not among the peers asked.
//! It is not among them: once it can be asked, the turns come to it
//! before they have come to any other peer twice.
//!
//! **A peer without room.** A peer that said `Busy` or did not answer
//! is passed over on its own word, and the turns of the range go round
//! the others until it can be asked. A peer that has as many requests
//! as one peer may is another matter: those are requests for other
//! ranges and of the rounds, and a peer that may publish on a topic can
//! have the node make such requests when it likes, by gaps in streams
//! of its own that come through that peer. Were such a peer passed
//! over like the others, the peer that holds a range could be kept
//! from it for as long as another hands the range over a message at a
//! time. So where a request by the turns would go to a peer the range
//! was asked of already, the turns beginning anew, and where the peer
//! asked first would be asked beyond its row for want of another, a
//! peer that the range was not asked of and that lacks nothing but room
//! is asked in its stead, over the limit of requests at one peer. That
//! is one request for each such peer in a round of the turns of a
//! range, and `max_inflight_total` bounds them all. A range that would
//! wait otherwise, with no peer it could be asked of a second time,
//! waits for room like any other: it is idle when the room is there.
//!
//! **Parts in a row.** Nor is a peer preferred without end for parts
//! that come at once: a peer that answers every request a tick later
//! with one message would have a range to itself for a tick for each of
//! its positions. After [`PART_ANSWERS`] answers in a row that each
//! brought a part, the next request for the range goes by the turns, to
//! another peer than the one that brought them. If that peer brings
//! nothing the first is asked again, as often, and then the peer the
//! turns of the range come to next. Only while no other peer can be
//! asked is the first asked on. So a peer that hands a range over a
//! message at a time, a tick for each, has it for two ticks for each of
//! the other peers, and for as long as each of them takes to answer,
//! before the range was asked of every other peer that is not struck,
//! did not say `Busy` and did not fail to answer when its turn came,
//! whatever room each had.
//!
//! **A request after a row that comes back late.** Such a request can
//! come back late, later than a tick after it was sent, and without a
//! message: its peer answered late that it holds nothing or is busy, or
//! did not answer and the request ran out. The range has lost that time
//! beside a peer that had more to bring. An honest peer whose messages
//! are large answers every request with a part, and beside peers that
//! do not answer it would lose a request's time for every two of its
//! answers. So each time a request after a row comes back so, the rows
//! of the peer asked first become two parts longer: two, four, six.
//! Among the first `(n + 1) * (n + 2)` answers of such a peer, `n`
//! requests at the most are lost so: three among nineteen. A request
//! that comes back at once has cost nothing and leaves the row as long
//! as it was, and one that ends with its peer's session is not held to
//! have come back late. A request to another peer that brings a message
//! makes that peer the one asked first, with a row of two. An answer of
//! the peer asked first that brings all that was asked ends a row and
//! leaves its rows as long as they had become: the answers of an honest
//! peer are parts for some requests and whole for others, and it would
//! lose a request's time for every two parts again if each whole answer
//! made its rows two parts long. The price is paid where the
//! peer that brings the parts is one that hands the range over a
//! message at a time: beside `m` other peers that answer late or not
//! at all it brings `m * (m + 1)` messages at the most before the
//! range was asked of them all, where it brought two for each of them.
//!
//! **A pass.** The peers asked for a range one after the other, without
//! any bringing a message of it, are a *pass*. A pass ends when
//! `range_peers_per_pass` peers were asked, or when every linked peer
//! that may be asked was. The range is then left alone: for
//! `retry_ticks`, after which the pass that follows asks the peers that
//! were not asked yet; or, once every peer was asked, for `reask_ticks`,
//! after which all of them may be asked again. The application is told of
//! the first pass that ends so, and not again until the range has made
//! progress ([`PassEnded::first`]). An answer that brings a message of
//! the range makes it a range nobody was asked for.
//!
//! **While the links of an epoch form.** The links of an epoch form one
//! after the other, and at its first ticks "every linked peer" is whoever
//! linked first. Until `catchup_fallback_ticks` and
//! `request_timeout_ticks` have passed since the epoch was installed, the
//! time a round gives the links of an epoch, a pass does not end because
//! every linked peer was asked: the range waits, nobody is told, and the
//! first look that finds a link with a peer that was not asked asks it.
//! Unless `range_peers_per_pass` peers were asked in the pass: then the
//! look that finds the new link ends the pass as a pass of that many
//! ends. The application is told that no peer had the range, on the
//! word of the peers that linked first, and the peer that linked since
//! is asked when the range has rested for `retry_ticks`. When the time
//! of the links is over and every linked peer was asked, the pass ends
//! as above, and a peer that links later is asked when the range's rest
//! is over, or in the next epoch. A range that waits so takes its
//! stream's turn at every look and has no request to show for it (what a
//! look costs, below).
//!
//! **Nobody to ask.** While the node holds no link on the topic with a
//! peer it may ask, a range is not left alone: the first look that finds
//! such a link asks. The application is told once that the range has
//! nobody to ask, and not before `catchup_fallback_ticks` and
//! `request_timeout_ticks` have passed since the epoch was installed, the
//! time a round gives the links of an epoch to form. At the install
//! itself no link has formed yet, and nobody is told so.
//!
//! **What counts as asked.** A peer that answered that it holds nothing
//! of the range, that did not answer in time, or that sent a response the
//! node refuses, was asked. A peer whose session or link ended before it
//! answered was not, and neither was a peer whose answer the stream's
//! acceptance allowance did not cover, having been used up by new
//! messages meanwhile: it is asked again when the allowance does
//! ([`RangeOutcome::Later`]).
//!
//! **Busy.** As in a round, a `Busy` is said of every request the node has
//! pending at the peer, of both kinds, and is not an answer: the peer was
//! not asked as a pass counts it. It is asked for no range until the wait
//! of a round's busy peer is over, and the range goes to another peer
//! meanwhile. A range whose peers said `Busy` more than [`BUSY_RETRIES`]
//! times in a row, with no answer of another kind and no failure between
//! them, counts the last of them as asked, so that a range among busy
//! peers has passes that end.
//!
//! **A peer that does not answer.** A request has `request_timeout_ticks`.
//! A peer that lets a request of either kind run out is asked for no
//! range for that long; for twice as long each time it happens again, and
//! for `reask_ticks` at the most. Requests that run out at one tick are
//! one failure. A response of the peer that is what a response may be
//! ends the exclusion, whatever it says. The rounds do not read it: they
//! have their own rule for a peer that fails them, and replace it.
//!
//! **An answer to nothing.** A response whose id names no request pending
//! at its peer is dropped unread and strikes nobody. An honest peer under
//! load sends one: its answer arrives after the request's time, or after
//! the range was filled by what a link brought.
//!
//! **An epoch install** lets go of the requests, the exclusions, the
//! waits for busy peers, the turns of the topics and of the ranges, the
//! hints, the rows and the passes of the epoch before with its links:
//! every range is one nobody was asked for, and is asked for at the
//! first tick the node holds a link. It keeps its age, and its stream
//! its turn.
//!
//! **What a look costs.** What the node does at a tick and for a response
//! does not grow with what is missing. It reads the tracks that changed.
//! It turns to one stream for each request it makes and to [`LOOK_SPAN`]
//! streams more at the most, and a stream it turned to goes to the end of
//! its topic's line, so the looks that follow come to every stream. It
//! wakes the ranges whose rest is over at this tick, and no other. An
//! epoch install goes through every range once.
//!
//! The price of that bound is paid by a stream that can be asked about
//! behind streams that cannot. A stream that waits and cannot be asked
//! about takes its turn all the same: its allowance covers no recovered
//! message, no peer is free for any of its ranges, the node holds no
//! link on its topic, or every linked peer was asked while the links of
//! the epoch form. A look turns to [`LOOK_SPAN`] of them and stops, so
//! behind `n` such streams of its topic a stream that can be asked about
//! is reached at look `n / LOOK_SPAN + 1`: the first behind 31, the 32nd
//! behind 1,000, and the 2,049th behind 65,536, which is as many streams
//! as a topic may have under the default settings. A look is made at
//! every tick and after every answer to a range request, so with no
//! request pending that is as many ticks. Where `t` topics have such
//! streams they share the turns of a look, and it is `t` times as many;
//! the streams of another topic do not wait for them, since its turn
//! comes after one of each.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use super::budget::{Held, Leave};
use super::config::RecoveryConfig;
use super::types::{GapEntry, SeqRange, StreamKey, Tick, UnrecoverableReason};
use super::wire::{
    embedded_size, CatchUpRequest, CatchUpResponse, RangeRequest, RangeResponse, ResponseStatus,
};
use super::{
    LARGEST_ANSWER_BYTES, MAX_HEAD_MESSAGES, MAX_RANGE_LEN, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES,
    REQUEST_COST_BYTES,
};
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

/// What the budgets of the topics leave the node to ask for. The node's
/// state answers it, which holds them.
pub(crate) trait Allowances {
    /// How much of `stream` may be asked for now.
    fn leave(&self, stream: &StreamKey) -> Leave;

    /// A request is made for messages of `stream` that count for `bytes`
    /// at the most, as [`leave`](Self::leave) allows: they are taken from
    /// the budget of its topic. Returns from what.
    fn hold(&mut self, stream: &StreamKey, bytes: u64) -> Held;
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
    /// How many peers are asked for a missing range in one pass.
    pass_peers: usize,
    /// How many requests for ranges may be pending at once.
    ranges_total: usize,
    /// The longest a peer or a range is left alone.
    reask_ticks: u64,
    /// How many hints a stream keeps for ranges that are not asked for
    /// yet: as many as it tracks ranges.
    hints: usize,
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
            pass_peers: usize::from(config.range_peers_per_pass.max(1)),
            ranges_total: usize::from(config.max_inflight_total.max(1)),
            reask_ticks: config.reask_ticks.max(1),
            hints: config.max_gaps_per_stream.max(1),
        }
    }

    /// How long the links of an epoch are given to form, counted from its
    /// install: the time a round asks only peers the node selected
    /// itself, and the time a request has. A round nobody answered does
    /// not end before it, and what the node concludes from the peers it
    /// holds a link with waits for it: that it has nobody to ask for a
    /// range, and that every peer was asked for one.
    fn forming_ticks(&self) -> u64 {
        self.fallback_ticks.saturating_add(self.timeout_ticks)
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
    /// Whether the round that follows is wanted soon: the node refused
    /// new messages of the topic since this one began.
    soon: bool,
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
            soon: false,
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
    /// The requests for ranges sent and not answered, by id: at most
    /// `max_inflight_total`, one for each range that is being asked for.
    asking: BTreeMap<u64, RangeAsk>,
    /// What the requests for ranges that ended without an answer had taken
    /// from the budgets of their topics, until the node's state gives it
    /// back ([`take_released`](Self::take_released)). A request enters it
    /// once.
    released: Vec<(StreamKey, Held)>,
    /// What the node is doing about the missing ranges it asks for, by
    /// stream, as the tracks had them when the stream was last looked at
    /// ([`survey`](Self::survey)). As many ranges as the tracks have
    /// declared.
    hunts: BTreeMap<StreamKey, Chase>,
    /// The streams that have a range nothing is being done about at the
    /// moment, by topic, each under the number of its turn
    /// ([`Chase::turn`]): the lowest is the next of its topic to be asked
    /// about. A look at the ranges reads this and not every range. A
    /// topic without such a stream has no line.
    lines: BTreeMap<TopicId, BTreeSet<(u64, StreamKey)>>,
    /// The topic whose turn it was last: the next is the one after it.
    last_topic: Option<TopicId>,
    /// The streams that have a range left alone, each under the tick at
    /// which one of its ranges is to be asked for again. An entry whose
    /// stream has no such range any more is dropped when its tick comes.
    wakes: BTreeSet<(Tick, StreamKey)>,
    /// The number of the next turn a stream is given.
    next_turn: u64,
    /// The age of the next range the node begins to ask for.
    next_age: u64,
    /// The tick at which the epoch the node is in was installed. A range
    /// nobody can be asked for is told to the application only once the
    /// links of the epoch had the time a round gives them.
    epoch_began: Tick,
    /// For ranges that are missing and not asked for yet: the peer whose
    /// delivery revealed the range, by stream and by the last sequence
    /// number of the range. At most as many per stream as it tracks
    /// ranges, and none for a stream without a missing range.
    hints: BTreeMap<StreamKey, BTreeMap<u64, PeerId>>,
    /// The peer last asked for a range on each topic by the order of the
    /// keys: the next is the one after it.
    turns: BTreeMap<TopicId, PeerId>,
    /// The peers that did not answer a request in time, each with how
    /// long it is not asked for ranges. A peer enters for a request the
    /// node sent it.
    excluded: BTreeMap<PeerId, Exclusion>,
    /// The peers that said `Busy`, each with the tick from which it is
    /// asked for ranges again.
    busy_until: BTreeMap<PeerId, Tick>,
    /// The requests for ranges that failed since the node's state last
    /// took them for its log ([`take_range_lapses`](Self::take_range_lapses)).
    range_lapses: Vec<RangeLapse>,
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
            asking: BTreeMap::new(),
            released: Vec::new(),
            hunts: BTreeMap::new(),
            lines: BTreeMap::new(),
            last_topic: None,
            wakes: BTreeSet::new(),
            next_turn: 0,
            next_age: 0,
            epoch_began: 0,
            hints: BTreeMap::new(),
            turns: BTreeMap::new(),
            excluded: BTreeMap::new(),
            busy_until: BTreeMap::new(),
            range_lapses: Vec::new(),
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

    /// How many requests are pending, of both kinds.
    pub(crate) fn outstanding(&self) -> usize {
        self.pending.len().saturating_add(self.asking.len())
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
        // The links of the epoch before are gone: what was asked over
        // them is answered no more, whoever did not answer or was busy
        // may be another peer's link now, and every range is asked for
        // anew among the links of this epoch.
        self.take_asks(|_| true);
        self.excluded.clear();
        self.busy_until.clear();
        self.turns.clear();
        // The peer whose delivery revealed a range that is not asked for
        // yet was a peer of the epoch before, too.
        self.hints.clear();
        self.wakes.clear();
        self.epoch_began = now;
        for (stream, chase) in &mut self.hunts {
            for hunt in chase.ranges.values_mut() {
                hunt.begin_anew();
            }
            let line = self.lines.entry(stream.topic.clone()).or_default();
            line.insert((chase.turn, stream.clone()));
        }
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
        for (id, ask) in self.take_asks(|_| true) {
            let hunts = self.hunts.get_mut(&ask.stream).into_iter();
            for hunt in hunts.flat_map(|chase| chase.ranges.values_mut()) {
                if hunt.attempt == Attempt::InFlight(id) {
                    hunt.attempt = Attempt::Idle;
                }
            }
            self.requeue(&ask.stream);
        }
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
                self.exclude(&pending.peer, now, limits);
            }
        }
        self.expire_ranges(now, limits);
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
        } else if limits.refresh_ticks == 0 {
            return false;
        } else if round.soon {
            limits.retry_ticks.min(limits.refresh_ticks)
        } else {
            limits.refresh_ticks
        };
        now >= ended.at.saturating_add(wait)
    }

    /// The round that follows on `topic` is wanted soon, and is to ask as
    /// many peers as a first one: the node refused new messages of the
    /// topic, and any peer may have refused the same.
    pub(crate) fn look_soon(&mut self, topic: &TopicId) {
        if let Some(round) = self.rounds.get_mut(topic) {
            round.soon = true;
        }
    }

    /// Begin the round that follows the one that ended on `topic`, which
    /// is due ([`is_due`](Self::is_due)), if the node holds a link with a
    /// peer it may ask. A round that asks one peer follows one that
    /// sufficed, unless it was wanted soon.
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
        let refresh = ended.sufficed && !round.soon;
        let begin = self.begin_of(topic, own);
        self.rounds.insert(
            topic.clone(),
            Round::new(number, now, refresh, begin, own.keys.clone()),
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

    /// How many requests are pending at `peer`, of both kinds and on
    /// whatever topic.
    fn pending_at(&self, peer: &PeerId) -> usize {
        let heads = self
            .pending
            .values()
            .filter(|pending| pending.peer == *peer)
            .count();
        let ranges = self.asking.values().filter(|ask| ask.peer == *peer).count();
        heads.saturating_add(ranges)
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
        self.heads_busy(&peer, Some(answered), now, limits);
        self.ranges_busy(&peer, now, limits);
    }

    /// [`busy`](Self::busy) for the requests of the rounds: `answered`
    /// is the one the peer said `Busy` to, if it was one of them.
    fn heads_busy(
        &mut self,
        peer: &PeerId,
        answered: Option<Pending>,
        now: Tick,
        limits: &AskLimits,
    ) {
        let peer = peer.clone();
        let others: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.peer == peer)
            .map(|(id, _)| *id)
            .collect();
        let mut told: Vec<Pending> = answered.into_iter().collect();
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
        self.ranges_gone(peer);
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

// ---- ranges ----------------------------------------------------------------

/// How many streams one look at the ranges turns to without a request to
/// show for it, at the most. A stream that cannot be asked about at the
/// moment passes its turn, and the look goes on with the next; this bounds
/// what a look costs when many streams wait. Its price: a stream that
/// can be asked about waits one look for every `LOOK_SPAN` streams of its
/// topic before it that cannot, so it is reached at the 32nd look behind
/// 1,000 of them and at the 2,049th behind 65,536. A constant of the
/// implementation, not a setting.
const LOOK_SPAN: usize = 32;

/// How many ticks after its request an answer is still a prompt one. The
/// request can go out late in one tick and the answer come early in the
/// next. A constant of the implementation, not a setting.
const PROMPT_TICKS: u64 = 1;

/// How many answers in a row that came at once and brought a part of what
/// was asked keep their peer the one asked first for a range. The request
/// after them goes to the peer whose turn it is. One part can be where a
/// response ended for its size or where the peer holds no more, and a
/// second where what it holds goes on below a gap of its own; a peer that
/// hands a range over a message at a time brings as many as it likes. A
/// row is as many longer each time the request after it came back late
/// and without a message ([`Hunt::row`]). A constant of the
/// implementation, not a setting.
const PART_ANSWERS: u8 = 2;

/// A request for a range the node sent and has no answer to yet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RangeAsk {
    /// The peer it was sent to.
    pub(crate) peer: PeerId,
    /// The stream it asks about.
    pub(crate) stream: StreamKey,
    /// The sequence numbers it asks for.
    pub(crate) range: SeqRange,
    /// The tick at which it was sent.
    sent: Tick,
    /// The tick from which it is no longer waited for.
    deadline: Tick,
    /// What it has taken from the budget of its topic for the answer.
    pub(crate) held: Held,
}

impl RangeAsk {
    /// Whether the request, ended at `now`, was ended at once.
    fn prompt_at(&self, now: Tick) -> bool {
        now <= self.sent.saturating_add(PROMPT_TICKS)
    }
}

/// How a request for a range ended, as the range's hunt takes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RangeOutcome {
    /// The answer brought a message the node accepted. `whole` says that
    /// its run was every sequence number the request named: a peer that
    /// held all of one request is likely to hold what is left below it.
    /// A run that is a part says nothing of the kind: what a peer serves
    /// ends where it holds no more, or where its allowance does.
    Progress { whole: bool },
    /// The answer was one a peer may give and brought nothing the node
    /// accepted: it was empty, or held only what the node has or refuses.
    Nothing,
    /// The peer said `Busy`, to this request or to another the node had
    /// pending at it.
    Busy,
    /// The answer brought messages the stream's acceptance allowance did
    /// not cover, and none it did.
    Later,
    /// The request was not answered: for this reason.
    Failed(Lapse),
}

/// A request for a range that failed, for the operator's log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RangeLapse {
    pub(crate) stream: StreamKey,
    pub(crate) range: SeqRange,
    pub(crate) peer: PeerId,
    pub(crate) why: Lapse,
}

/// What the tracks say of one stream whose missing ranges may have
/// changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sought {
    /// The stream.
    pub(crate) stream: StreamKey,
    /// Its missing ranges, ascending, declared or not. None for a stream
    /// that has none, or is tracked no longer.
    pub(crate) gaps: Vec<GapEntry>,
}

/// A pass of requests for a range that ended without the range, or a
/// range the node has nobody to ask for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PassEnded {
    pub(crate) stream: StreamKey,
    pub(crate) range: SeqRange,
    pub(crate) reason: UnrecoverableReason,
    /// Whether this is the first time since the range last made progress:
    /// the one the application is told of.
    pub(crate) first: bool,
}

/// What a look at the ranges has the node do.
#[derive(Debug, Default)]
pub(crate) struct Sweep {
    /// The requests to send, each to its peer.
    pub(crate) asks: Vec<(PeerId, RangeRequest)>,
    /// The passes that ended without their range.
    pub(crate) ended: Vec<PassEnded>,
}

/// How long a peer that did not answer in time is not asked for ranges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Exclusion {
    /// The tick from which the peer is asked again.
    until: Tick,
    /// How long the peer was excluded the last time: the next time is
    /// twice as long.
    period: u64,
    /// The tick of the timeout that excluded it last.
    at: Tick,
}

/// What the node is doing about a range at the moment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Attempt {
    /// Nothing: a peer is asked when the stream's turn comes.
    Idle,
    /// The request with this id is pending.
    InFlight(u64),
    /// A pass ended without the range, which is left alone until the tick
    /// `until`. `anew` says that every peer had been asked: the pass that
    /// follows begins with all of them.
    Resting { until: Tick, anew: bool },
}

/// What the node is doing about one missing range.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Hunt {
    /// The last sequence number of the range, as the tracks had it at the
    /// last look.
    last: u64,
    /// When the node began to ask for the range, among the ranges of its
    /// stream: the lower was first. A part of a range is as old as the
    /// range was, and a range whose pass ended without it is from then on
    /// the youngest.
    age: u64,
    /// The peers asked since the range last made progress, without any.
    /// Each is one the node held a link with on the topic.
    asked: BTreeSet<PeerId>,
    /// How many of them were asked in the pass that is under way.
    pass: usize,
    /// How often in a row a peer said `Busy` when asked for the range.
    busy: u8,
    /// Whether the application was told that the range is not recovered,
    /// since the range last made progress.
    reported: bool,
    /// Whether the last look at the range found nobody to ask, and the
    /// gap report says so.
    alone: bool,
    /// The peer that is asked first: the one whose delivery revealed the
    /// range, until an answer of it brings nothing; then the one whose
    /// answer last brought a message, if that answer was prompt or
    /// brought all it was asked for. The turns come before it once its
    /// answers were parts as often in a row as [`row`](Self::row) says.
    hint: Option<PeerId>,
    /// How many answers of that peer in a row brought a part of what was
    /// asked, since the last request for the range that went to the peer
    /// whose turn it was. At [`row`](Self::row) the next request goes by
    /// the turns.
    parts: u8,
    /// How many parts in a row that peer may bring before a request goes
    /// by the turns in its stead: [`PART_ANSWERS`], and as many more for
    /// each such request that ended late and without a message of the
    /// range, since the peer became the one asked first. An answer of
    /// that peer which brings all that was asked leaves it as it is.
    row: u8,
    /// The peers the range was asked of since its turns last began
    /// anew. A request by the turns goes to a peer that can be asked and
    /// is not among them, and to one that lacks nothing but room before
    /// it goes to one of them; when every peer that can be asked or
    /// lacks only room is among them, the turns begin anew with that
    /// request. Each is one the node held a link with on the topic.
    turned: BTreeSet<PeerId>,
    /// Whether the request sent last went by the turns in the stead of
    /// the peer asked first, after a row of its parts.
    instead: bool,
    attempt: Attempt,
}

/// How the peer a range is asked of was come by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Way {
    /// It is the peer asked first.
    First,
    /// The turn came to it, with no peer to ask first.
    Turn,
    /// The turn came to it in the stead of the peer asked first, whose
    /// answers were parts as often in a row as they may be.
    Instead,
}

impl Hunt {
    fn new(last: u64, age: u64, hint: Option<PeerId>) -> Self {
        Self {
            last,
            age,
            asked: BTreeSet::new(),
            pass: 0,
            busy: 0,
            reported: false,
            alone: false,
            hint,
            parts: 0,
            row: PART_ANSWERS,
            turned: BTreeSet::new(),
            instead: false,
            attempt: Attempt::Idle,
        }
    }

    /// The id of the request pending for the range, if one is.
    fn in_flight(&self) -> Option<u64> {
        match self.attempt {
            Attempt::InFlight(id) => Some(id),
            Attempt::Idle | Attempt::Resting { .. } => None,
        }
    }

    /// An epoch was installed: the range is asked for among its links as
    /// one that was never asked for. Its age stays.
    fn begin_anew(&mut self) {
        self.asked.clear();
        self.pass = 0;
        self.busy = 0;
        self.reported = false;
        self.alone = false;
        self.prefer(None);
        self.turned.clear();
        self.attempt = Attempt::Idle;
    }

    /// `peer`, which was not, is the one asked first from here on, or
    /// nobody is: a row of parts, and how long it had become, was that
    /// of the peer asked first before.
    fn prefer(&mut self, peer: Option<&PeerId>) {
        self.hint = peer.cloned();
        self.parts = 0;
        self.row = PART_ANSWERS;
    }

    /// The range is asked of `peer`, which was come by as `way` says. A
    /// request by the turns to a peer the range was asked of before
    /// went to it because every peer that can be asked was asked: the
    /// turns of the range begin anew with it. And a row of parts begins
    /// anew with a request by the turns, whatever becomes of that
    /// request.
    fn ask(&mut self, peer: &PeerId, way: Way) {
        if way != Way::First {
            if self.turned.contains(peer) {
                self.turned.clear();
            }
            self.parts = 0;
        }
        self.turned.insert(peer.clone());
        self.instead = way == Way::Instead;
    }

    /// `peer` is not the one asked first any more, if it was.
    fn prefer_no_longer(&mut self, peer: &PeerId) {
        if self.hint.as_ref() == Some(peer) {
            self.prefer(None);
        }
    }

    /// `peer` was asked and brought nothing.
    fn nothing_from(&mut self, peer: &PeerId) {
        self.asked.insert(peer.clone());
        self.pass = self.pass.saturating_add(1);
        self.prefer_no_longer(peer);
    }

    /// The request to `peer` ended as `outcome` says. `prompt` says that
    /// it ended within a tick of its being sent.
    fn take(&mut self, peer: &PeerId, outcome: RangeOutcome, prompt: bool) {
        self.attempt = Attempt::Idle;
        // Whatever is not a `Busy` ends a row of them.
        if outcome != RangeOutcome::Busy {
            self.busy = 0;
        }
        // A request in the stead of the peer asked first that ended late
        // cost the range the time it took, beside a peer that brings a
        // part with every answer: that peer's rows are longer from here
        // on, so that the next such request comes after more of the
        // range. If the request brought a message, its peer is the one
        // asked first from here on, and the row is that peer's.
        if self.instead && !prompt {
            self.row = self.row.saturating_add(PART_ANSWERS);
        }
        match outcome {
            RangeOutcome::Progress { whole } => {
                self.asked.clear();
                self.pass = 0;
                self.reported = false;
                if whole || prompt {
                    // The peer is asked for what is left. A request to
                    // another peer than the one asked first went by the
                    // turns: its peer is the one asked first from here
                    // on, with rows of its own, two parts long. Of the
                    // peer that was asked first already the rows stay
                    // as long as they had become.
                    if self.hint.as_ref() != Some(peer) {
                        self.prefer(Some(peer));
                    }
                    // All that was asked ends a row of parts; a part
                    // that came at once is one more of it.
                    self.parts = if whole {
                        0
                    } else {
                        self.parts.saturating_add(1)
                    };
                } else {
                    // A peer that brought little and late is not asked
                    // for the rest ahead of the others: the turn passes.
                    self.prefer(None);
                }
            }
            RangeOutcome::Nothing | RangeOutcome::Failed(Lapse::TimedOut | Lapse::Refused) => {
                self.nothing_from(peer);
            }
            RangeOutcome::Busy => {
                self.busy = self.busy.saturating_add(1);
                if self.busy > BUSY_RETRIES {
                    self.busy = 0;
                    self.nothing_from(peer);
                }
            }
            RangeOutcome::Later => {}
            // The peer is gone, or its link is: it said nothing of the
            // range, and is not there to be asked first.
            RangeOutcome::Failed(_) => self.prefer_no_longer(peer),
        }
    }
}

/// What the node is doing about the missing ranges of one stream.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Chase {
    /// By the first sequence number of the range. Never empty.
    ranges: BTreeMap<u64, Hunt>,
    /// The number of the stream's turn among the streams: the stream with
    /// the lowest is asked about first. A stream is given the next number
    /// when the node first asks for a range of it, and each time its turn
    /// has come.
    turn: u64,
}

/// What a look did about one range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    /// A peer was asked for it.
    Asked,
    /// Its pass ended, and it is left alone for a while.
    Rested,
    /// Nobody can be asked for it at this look.
    Waits,
}

/// The highest sequence numbers of the range from `first` to `last`: at
/// most as many as one request may name, and at most `most`, of which
/// there is one at the least.
fn top_chunk(first: u64, last: u64, most: u64) -> Option<SeqRange> {
    let count = most.clamp(1, MAX_RANGE_LEN);
    let lowest = last.saturating_sub(count.saturating_sub(1));
    SeqRange::new(first.max(lowest), last)
}

/// What a look at the ranges hands the turn of a stream.
#[derive(Clone, Copy)]
struct Look<'a> {
    /// The peers the node holds a link with on the stream's topic.
    linked: &'a [PeerId],
    now: Tick,
    epoch: EpochIndex,
    limits: &'a AskLimits,
    /// How many messages of the stream may be asked for, at the most.
    most: u64,
    /// What each may count for in the topic's budget.
    each: u64,
}

impl Requester {
    /// The requests for ranges that failed since this was last asked, for
    /// the operator's log.
    pub(crate) fn take_range_lapses(&mut self) -> Vec<RangeLapse> {
        std::mem::take(&mut self.range_lapses)
    }

    /// `peer` delivered the message that revealed the missing range of
    /// `stream` which ends at `last`: it is the first to be asked for the
    /// range. A stream keeps as many hints as it tracks ranges, the
    /// highest.
    pub(crate) fn hint(
        &mut self,
        stream: &StreamKey,
        last: u64,
        peer: &PeerId,
        limits: &AskLimits,
    ) {
        let hints = self.hints.entry(stream.clone()).or_default();
        hints.insert(last, peer.clone());
        while hints.len() > limits.hints {
            hints.pop_first();
        }
    }

    /// `peer` sent a response that is what a response may be: it is asked
    /// for ranges again, whatever it failed to answer before.
    pub(crate) fn heard(&mut self, peer: &PeerId) {
        self.excluded.remove(peer);
    }

    /// `peer` did not answer a request in time: it is asked for no range
    /// for a while. The first time for as long as a request has, then
    /// twice as long each time, and for `reask_ticks` at most. Requests
    /// that run out at one tick count once.
    fn exclude(&mut self, peer: &PeerId, now: Tick, limits: &AskLimits) {
        let period = match self.excluded.get(peer) {
            Some(before) if before.at == now => return,
            Some(before) => before.period.saturating_mul(2),
            None => limits.timeout_ticks,
        }
        .min(limits.reask_ticks);
        self.excluded.insert(
            peer.clone(),
            Exclusion {
                until: now.saturating_add(period),
                period,
                at: now,
            },
        );
    }

    /// Whether `peer` may be asked for a range at `now`, as far as the
    /// peer goes: it is not struck, did not fail to answer a moment ago,
    /// did not say `Busy` a moment ago, and has room for a request.
    fn is_free(&self, peer: &PeerId, now: Tick, limits: &AskLimits) -> bool {
        self.is_open(peer, now) && self.pending_at(peer) < limits.per_peer
    }

    /// Whether `peer` may be asked for a range at `now` as far as its
    /// own conduct goes, whatever room it has: it is not struck, did
    /// not fail to answer a moment ago, and did not say `Busy` a moment
    /// ago. A peer of which this holds and that is not
    /// [free](Self::is_free) lacks nothing but room, which is taken by
    /// what the node asked it for other ranges and for its rounds.
    fn is_open(&self, peer: &PeerId, now: Tick) -> bool {
        !self.struck.contains(peer)
            && self
                .excluded
                .get(peer)
                .is_none_or(|exclusion| exclusion.until <= now)
            && self.busy_until.get(peer).is_none_or(|until| *until <= now)
    }

    /// Bring the hunts in line with the tracks: `changed` has every
    /// stream whose missing ranges may have changed since the last look,
    /// each with its ranges as they are now. What the node is doing about
    /// the ranges of any other stream stays as it is, and is not read.
    ///
    /// A range is asked for once it is declared, and not while it is set
    /// aside because its publisher may not publish. A range the hunts
    /// knew, or a part of one, keeps what was known of it. A range they
    /// did not know is the youngest, and takes the hint that was kept for
    /// it. What the hunts knew of a range that is gone is let go, and a
    /// request that was pending for it alone is pending no longer: its
    /// answer answers nothing.
    pub(crate) fn survey(&mut self, changed: &[Sought]) {
        for sought in changed {
            self.survey_stream(sought);
        }
    }

    /// [`survey`](Self::survey) for one stream.
    fn survey_stream(&mut self, sought: &Sought) {
        let stream = &sought.stream;
        let mut kept_hints = self.hints.remove(stream).unwrap_or_default();
        let (mut known, turn) = match self.hunts.remove(stream) {
            Some(chase) => {
                self.leave_line(chase.turn, stream);
                (chase.ranges, Some(chase.turn))
            }
            None => (BTreeMap::new(), None),
        };
        let was_pending: BTreeSet<u64> = known.values().filter_map(Hunt::in_flight).collect();
        let mut ranges = BTreeMap::new();
        // The higher range of two that are met at one look is the older:
        // the newest positions are asked for first.
        for gap in sought.gaps.iter().rev() {
            let (first, last) = (gap.range.first(), gap.range.last());
            let asked_for = gap.declared
                && gap.unrecoverable != Some(UnrecoverableReason::PublisherNotAcceptable);
            if !asked_for {
                continue;
            }
            // A range is what is left of the range that held its first
            // sequence number at the last look. The lowest part of that
            // range is the last to take its record, and takes it whole.
            let held_at = known
                .range(..=first)
                .next_back()
                .filter(|(_, hunt)| hunt.last >= first)
                .map(|(at, _)| *at);
            let inherited = match held_at {
                Some(at) if at == first => known.remove(&at),
                Some(at) => known.get(&at).cloned(),
                None => None,
            };
            let hunt = if let Some(hunt) = inherited {
                Hunt { last, ..hunt }
            } else {
                let age = self.take_age();
                Hunt::new(last, age, kept_hints.remove(&last))
            };
            ranges.insert(first, hunt);
        }
        // A hint waits for a range that is not asked for yet.
        kept_hints.retain(|last, _| {
            sought
                .gaps
                .iter()
                .any(|gap| gap.range.last() == *last && !ranges.contains_key(&gap.range.first()))
        });
        if !kept_hints.is_empty() {
            self.hints.insert(stream.clone(), kept_hints);
        }
        let pending: BTreeSet<u64> = ranges.values().filter_map(Hunt::in_flight).collect();
        self.take_asks_of(was_pending.difference(&pending).copied());
        if ranges.is_empty() {
            return;
        }
        // A stream the node begins to ask about comes after the streams
        // that wait for their turn.
        let turn = turn.unwrap_or_else(|| self.take_turn_number());
        self.hunts.insert(stream.clone(), Chase { ranges, turn });
        self.requeue(stream);
    }

    /// The age of a range the node begins to ask for now.
    fn take_age(&mut self) -> u64 {
        let age = self.next_age;
        self.next_age = age.saturating_add(1);
        age
    }

    /// The number of the next turn.
    fn take_turn_number(&mut self) -> u64 {
        let turn = self.next_turn;
        self.next_turn = turn.saturating_add(1);
        turn
    }

    /// Bring the record of the streams that have a range to ask for in
    /// line with the ranges of `stream`. Returns whether it has one.
    fn requeue(&mut self, stream: &StreamKey) -> bool {
        let Some(chase) = self.hunts.get(stream) else {
            return false;
        };
        let turn = chase.turn;
        let waiting = chase
            .ranges
            .values()
            .any(|hunt| hunt.attempt == Attempt::Idle);
        if waiting {
            let line = self.lines.entry(stream.topic.clone()).or_default();
            line.insert((turn, stream.clone()));
        } else {
            self.leave_line(turn, stream);
        }
        waiting
    }

    /// `stream`, whose turn is numbered `turn`, waits in its topic's line
    /// no longer, if it did.
    fn leave_line(&mut self, turn: u64, stream: &StreamKey) {
        if let Some(line) = self.lines.get_mut(&stream.topic) {
            line.remove(&(turn, stream.clone()));
            if line.is_empty() {
                self.lines.remove(&stream.topic);
            }
        }
    }

    /// The topic whose turn it is: the first in the order of the
    /// identifiers after the one whose turn it was last that has a stream
    /// waiting, `done` left out.
    fn next_topic(&self, done: &BTreeSet<TopicId>) -> Option<TopicId> {
        let open = |topic: &&TopicId| !done.contains(*topic);
        let after = self.last_topic.as_ref().and_then(|last| {
            self.lines
                .range((Bound::Excluded(last), Bound::Unbounded))
                .map(|(topic, _)| topic)
                .find(open)
        });
        after.or_else(|| self.lines.keys().find(open)).cloned()
    }

    /// The turn of `stream` has come: it is the last in line from here
    /// on, if it still has a range to ask for. Returns whether it has.
    fn pass_turn(&mut self, stream: &StreamKey) -> bool {
        let turn = self.take_turn_number();
        if let Some(chase) = self.hunts.get_mut(stream) {
            let before = std::mem::replace(&mut chase.turn, turn);
            self.leave_line(before, stream);
        }
        self.requeue(stream)
    }

    /// The ranges whose rest is over by `now` are ranges to ask for
    /// again.
    fn wake(&mut self, now: Tick) {
        while self.wakes.first().is_some_and(|(until, _)| *until <= now) {
            let Some((_, stream)) = self.wakes.pop_first() else {
                return;
            };
            let hunts = self.hunts.get_mut(&stream).into_iter();
            for hunt in hunts.flat_map(|chase| chase.ranges.values_mut()) {
                if let Attempt::Resting { until, anew } = hunt.attempt {
                    if until <= now {
                        hunt.attempt = Attempt::Idle;
                        hunt.pass = 0;
                        if anew {
                            hunt.asked.clear();
                        }
                    }
                }
            }
            self.requeue(&stream);
        }
    }

    /// Ask for the ranges that are to be asked for at `now`, in the epoch
    /// `epoch`, while fewer requests for ranges are pending than may be
    /// at once; and end the passes that have nobody left to ask. The
    /// topics take turns, and the streams of each; a turn is one request.
    /// `allowances` says how much of a stream may be asked for, and gives
    /// each request what its answer may count for. A stream of which
    /// nothing may be asked for passes its turn; where nothing may be
    /// asked for on its topic at all, its streams keep theirs, and the
    /// look is done with the topic. The module's documentation has the
    /// rules.
    ///
    /// A look turns to a stream for each request it makes, and to
    /// [`LOOK_SPAN`] streams more at the most, however many wait.
    pub(crate) fn ask_ranges(
        &mut self,
        now: Tick,
        epoch: EpochIndex,
        limits: &AskLimits,
        peers: &dyn Neighbours,
        allowances: &mut dyn Allowances,
    ) -> Sweep {
        let mut sweep = Sweep::default();
        self.busy_until.retain(|_, until| *until > now);
        self.wake(now);
        let mut linked: BTreeMap<TopicId, Vec<PeerId>> = BTreeMap::new();
        // The topics with nothing more to ask for at this look, and of the
        // others how many turns in a row brought no request and left
        // their stream waiting.
        let mut done: BTreeSet<TopicId> = BTreeSet::new();
        let mut in_a_row: BTreeMap<TopicId, usize> = BTreeMap::new();
        let mut in_vain = 0_usize;
        while self.asking.len() < limits.ranges_total && in_vain < LOOK_SPAN {
            let Some(topic) = self.next_topic(&done) else {
                break;
            };
            self.last_topic = Some(topic.clone());
            let next = self.lines.get(&topic).and_then(|line| line.first());
            let Some((_, stream)) = next.cloned() else {
                done.insert(topic);
                continue;
            };
            let asked = match allowances.leave(&stream) {
                Leave::NotTopic => {
                    in_vain = in_vain.saturating_add(1);
                    done.insert(topic);
                    continue;
                }
                Leave::NotStream => false,
                Leave::Messages { most, each } => {
                    let linked = linked
                        .entry(topic.clone())
                        .or_insert_with(|| peers.linked(&topic));
                    let look = Look {
                        linked,
                        now,
                        epoch,
                        limits,
                        most,
                        each,
                    };
                    self.take_turn(&stream, &look, allowances, &mut sweep)
                }
            };
            // Whether the stream waits on: the last in line, if it does.
            let waits_on = self.pass_turn(&stream);
            let in_a_row = in_a_row.entry(topic.clone()).or_default();
            if asked {
                *in_a_row = 0;
                continue;
            }
            in_vain = in_vain.saturating_add(1);
            // The look has come round when every stream in the topic's
            // line had its turn in vain. A stream whose ranges all went
            // to rest at its turn has left the line, and is none of them:
            // the streams behind it are still to come.
            if waits_on {
                *in_a_row = in_a_row.saturating_add(1);
            }
            let waiting = self.lines.get(&topic).map_or(0, BTreeSet::len);
            if *in_a_row >= waiting {
                done.insert(topic);
            }
        }
        sweep
    }

    /// The turn of `stream`: ask a peer for one of its ranges, the one
    /// the node has known longest first and among the parts of one range
    /// the highest. Returns whether a request was made.
    fn take_turn(
        &mut self,
        stream: &StreamKey,
        look: &Look<'_>,
        allowances: &mut dyn Allowances,
        sweep: &mut Sweep,
    ) -> bool {
        let Some(chase) = self.hunts.get(stream) else {
            return false;
        };
        let mut due: Vec<(u64, u64)> = chase
            .ranges
            .iter()
            .filter(|(_, hunt)| hunt.attempt == Attempt::Idle)
            .map(|(first, hunt)| (hunt.age, *first))
            .collect();
        due.sort_by(|a, b| (a.0, b.1).cmp(&(b.0, a.1)));
        due.into_iter()
            .any(|(_, first)| self.pursue(stream, first, look, allowances, sweep) == Step::Asked)
    }

    /// Ask a peer for the range of `stream` that begins at `first`, or
    /// end its pass, or leave it for the next look.
    fn pursue(
        &mut self,
        stream: &StreamKey,
        first: u64,
        look: &Look<'_>,
        allowances: &mut dyn Allowances,
        sweep: &mut Sweep,
    ) -> Step {
        let Look {
            linked,
            now,
            epoch,
            limits,
            most,
            each,
        } = *look;
        let Some(hunt) = self
            .hunts
            .get(stream)
            .and_then(|chase| chase.ranges.get(&first))
        else {
            return Step::Waits;
        };
        let Some(range) = SeqRange::new(first, hunt.last) else {
            return Step::Waits;
        };
        // Whether the links of the epoch have had the time a round
        // gives them to form.
        let links_formed = now >= self.epoch_began.saturating_add(limits.forming_ticks());
        let may_be_asked = |peer: &&PeerId| !self.struck.contains(*peer);
        if !linked.iter().any(|peer| may_be_asked(&peer)) {
            // The node holds no link with a peer it may ask. The range
            // is not left alone for it: the first look that finds a link
            // asks. The application is told once the links of the epoch
            // had their time, and not at the install, when no link has
            // formed yet.
            if !hunt.alone && links_formed {
                self.end_pass(stream, first, range, None, sweep);
            }
            return Step::Waits;
        }
        let somebody_left = linked
            .iter()
            .filter(may_be_asked)
            .any(|peer| !hunt.asked.contains(peer));
        if !somebody_left && !links_formed {
            // Every peer the node holds a link with was asked, and the
            // links of the epoch are still forming: whoever linked first
            // is not every peer. The pass does not end and nobody is
            // told. The range waits, and the first look that finds a
            // link with a peer that was not asked asks it.
            return Step::Waits;
        }
        // Whether the pass ends here: for how long the range rests, and
        // whether all peers may be asked after it.
        let ends = if !somebody_left {
            Some((limits.reask_ticks, true))
        } else if hunt.pass >= limits.pass_peers {
            Some((limits.retry_ticks, false))
        } else {
            None
        };
        if let Some((rest, anew)) = ends {
            let until = now.saturating_add(rest);
            self.end_pass(stream, first, range, Some((until, anew)), sweep);
            return Step::Rested;
        }
        // Somebody is left who cannot be asked at this tick: the range
        // waits for the next look.
        let Some((peer, way)) = self.whom(hunt, &stream.topic, linked, now, limits) else {
            return Step::Waits;
        };
        let Some(chunk) = top_chunk(first, range.last(), most) else {
            return Step::Waits;
        };
        if way != Way::First {
            self.turns.insert(stream.topic.clone(), peer.clone());
        }
        let request_id = self.next_request_id;
        self.next_request_id = request_id.wrapping_add(1).max(1);
        // No answer brings more than the largest one, however many
        // messages the request names.
        let most_bytes = chunk.len().saturating_mul(each).min(LARGEST_ANSWER_BYTES);
        self.asking.insert(
            request_id,
            RangeAsk {
                peer: peer.clone(),
                stream: stream.clone(),
                range: chunk,
                sent: now,
                deadline: now.saturating_add(limits.timeout_ticks),
                held: allowances.hold(stream, most_bytes),
            },
        );
        if let Some(hunt) = self.hunt_mut(stream, first) {
            hunt.attempt = Attempt::InFlight(request_id);
            hunt.alone = false;
            hunt.ask(&peer, way);
        }
        sweep.asks.push((
            peer,
            RangeRequest {
                request_id,
                epoch,
                topic: stream.topic.clone(),
                publisher: stream.publisher.clone(),
                first: chunk.first(),
                last: chunk.last(),
            },
        ));
        Step::Asked
    }

    /// The peer to ask at `now` for the range `hunt` is of, among
    /// `linked`, the peers the node holds a link with on `topic`, and
    /// how it was come by. `None` if none of them can be asked at this
    /// tick.
    fn whom(
        &self,
        hunt: &Hunt,
        topic: &TopicId,
        linked: &[PeerId],
        now: Tick,
        limits: &AskLimits,
    ) -> Option<(PeerId, Way)> {
        let free = |peer: &&PeerId| !hunt.asked.contains(*peer) && self.is_free(peer, now, limits);
        let preferred = hunt
            .hint
            .as_ref()
            .filter(|hint| linked.contains(hint) && free(hint));
        // The peers take turns, in the order of their keys: the next is
        // the first after the one asked last on the topic, `skipped`
        // left out. A peer the range was not asked of since its turns
        // began anew comes before one it was, wherever the turns of the
        // topic are: the requests for other ranges move those, and what
        // a range is owed, a request to each peer that can be asked
        // before a second to any, is not theirs to move. A peer that
        // cannot be asked at this tick is passed over and stays one the
        // range was not asked of.
        //
        // Nor is it theirs to keep from the range by the room they
        // take. Where the range would be asked of a peer a second time,
        // one of its turns begun anew or the peer asked first beyond
        // its row, and a peer it was not asked of lacks nothing but
        // room, the request goes to that peer, over the limit of
        // requests at one peer. A range that would wait is not asked
        // so: it is idle when the room is there.
        let turn = self.turns.get(topic);
        let in_turn = |skipped: Option<&PeerId>| {
            let other = |peer: &&PeerId| Some(*peer) != skipped;
            let may = |peer: &&PeerId| free(peer) && other(peer);
            let fresh = |peer: &&PeerId| may(peer) && !hunt.turned.contains(*peer);
            let owed = |peer: &&PeerId| {
                other(peer)
                    && !hunt.turned.contains(*peer)
                    && !hunt.asked.contains(*peer)
                    && self.is_open(peer, now)
            };
            let after = |peer: &&PeerId| turn.is_none_or(|turn| *peer > turn);
            let next = |of: &dyn Fn(&&PeerId) -> bool| {
                linked
                    .iter()
                    .filter(of)
                    .find(after)
                    .or_else(|| linked.iter().find(of))
            };
            next(&fresh).or_else(|| {
                let again = next(&may);
                // Whether the request goes to a peer the range was
                // asked of if it does not go over a limit: the peer
                // asked first, which `skipped` is, or the one the turns
                // would begin anew with.
                if skipped.is_some() || again.is_some() {
                    next(&owed).or(again)
                } else {
                    None
                }
            })
        };
        // The peer asked first comes before the turns, until its
        // answers were parts as often in a row as they may be: then the
        // turns come before it, and name another if another can be
        // asked.
        let next = match preferred {
            Some(first) if hunt.parts >= hunt.row => in_turn(Some(first))
                .map(|peer| (peer, Way::Instead))
                .or(Some((first, Way::First))),
            Some(first) => Some((first, Way::First)),
            None => in_turn(None).map(|peer| (peer, Way::Turn)),
        };
        next.map(|(peer, way)| (peer.clone(), way))
    }

    /// A pass of requests for `range`, the range of `stream` that begins
    /// at `first`, ends without it, and `sweep` has it for the gap
    /// report and for the application.
    ///
    /// With `rest`, peers were asked and none had it: the range is left
    /// alone until the tick given, after which all peers may be asked
    /// again if the flag says so, and it is from here on the youngest
    /// range of its stream, behind those nobody was asked for yet.
    /// Without, the node holds no link with a peer it may ask: the range
    /// is not left alone.
    fn end_pass(
        &mut self,
        stream: &StreamKey,
        first: u64,
        range: SeqRange,
        rest: Option<(Tick, bool)>,
        sweep: &mut Sweep,
    ) {
        let age = rest.map(|_| self.take_age());
        let Some(hunt) = self.hunt_mut(stream, first) else {
            return;
        };
        let told = hunt.reported;
        hunt.reported = true;
        let reason = if let (Some((until, anew)), Some(age)) = (rest, age) {
            hunt.attempt = Attempt::Resting { until, anew };
            hunt.age = age;
            self.wakes.insert((until, stream.clone()));
            UnrecoverableReason::NoPeerHadIt
        } else {
            hunt.alone = true;
            UnrecoverableReason::NoPeers
        };
        sweep.ended.push(PassEnded {
            stream: stream.clone(),
            range,
            reason,
            first: !told,
        });
    }

    fn hunt_mut(&mut self, stream: &StreamKey, first: u64) -> Option<&mut Hunt> {
        self.hunts.get_mut(stream)?.ranges.get_mut(&first)
    }

    /// The request for a range `request_id` if it is pending at `from`:
    /// it is pending no longer, and the caller says how it ended
    /// ([`range_ended`](Self::range_ended)) and settles what it had taken
    /// from the budget of its topic. `None`, and nothing changes,
    /// for an id that is not pending and for one that is pending at
    /// another peer.
    pub(crate) fn take_range(&mut self, from: &PeerId, request_id: u64) -> Option<RangeAsk> {
        if !self.awaits_range(from, request_id) {
            return None;
        }
        self.asking.remove(&request_id)
    }

    /// Whether the request for a range `request_id` is pending at `from`.
    /// A response for which this does not hold answers nothing, and the
    /// node learns that without a look at its ranges.
    pub(crate) fn awaits_range(&self, from: &PeerId, request_id: u64) -> bool {
        self.asking
            .get(&request_id)
            .is_some_and(|ask| ask.peer == *from)
    }

    /// The request `request_id`, which was `ask`, ended at `now` as
    /// `outcome` says: every range it was pending for takes it. Returns
    /// the ranges that had been reported as not recovered and made
    /// progress now, as they were at the last look.
    pub(crate) fn range_ended(
        &mut self,
        request_id: u64,
        ask: &RangeAsk,
        outcome: RangeOutcome,
        now: Tick,
    ) -> Vec<SeqRange> {
        self.end_range(request_id, ask, outcome, ask.prompt_at(now))
    }

    /// [`range_ended`](Self::range_ended), with whether the request
    /// ended at once.
    fn end_range(
        &mut self,
        request_id: u64,
        ask: &RangeAsk,
        outcome: RangeOutcome,
        prompt: bool,
    ) -> Vec<SeqRange> {
        if let RangeOutcome::Failed(why) = outcome {
            self.range_lapses.push(RangeLapse {
                stream: ask.stream.clone(),
                range: ask.range,
                peer: ask.peer.clone(),
                why,
            });
        }
        let mut resumed = Vec::new();
        let hunts = self.hunts.get_mut(&ask.stream).into_iter();
        for (first, hunt) in hunts.flat_map(|chase| chase.ranges.iter_mut()) {
            if hunt.attempt != Attempt::InFlight(request_id) {
                continue;
            }
            if matches!(outcome, RangeOutcome::Progress { .. }) && hunt.reported {
                resumed.extend(SeqRange::new(*first, hunt.last));
            }
            hunt.take(&ask.peer, outcome, prompt);
        }
        self.requeue(&ask.stream);
        resumed
    }

    /// The peer of `ask`, the request `request_id`, said `Busy` to it.
    /// That is said of every request pending at the peer, of both kinds:
    /// the peer is asked for no range until the wait is over, and the
    /// requests of the rounds are sent again then.
    pub(crate) fn range_busy(
        &mut self,
        request_id: u64,
        ask: &RangeAsk,
        now: Tick,
        limits: &AskLimits,
    ) {
        self.end_range(request_id, ask, RangeOutcome::Busy, ask.prompt_at(now));
        self.ranges_busy(&ask.peer, now, limits);
        self.heads_busy(&ask.peer, None, now, limits);
    }

    /// `peer` said `Busy`: the requests for ranges pending at it are
    /// answered no more, and it is asked for no range until the wait is
    /// over.
    fn ranges_busy(&mut self, peer: &PeerId, now: Tick, limits: &AskLimits) {
        self.busy_until
            .insert(peer.clone(), now.saturating_add(limits.busy_wait));
        for (id, ask) in self.take_asks(|ask| ask.peer == *peer) {
            self.end_range(id, &ask, RangeOutcome::Busy, ask.prompt_at(now));
        }
    }

    /// The requests for ranges that `of` holds for: they are pending no
    /// longer, and were not answered.
    fn take_asks(&mut self, of: impl Fn(&RangeAsk) -> bool) -> Vec<(u64, RangeAsk)> {
        let ids: Vec<u64> = self
            .asking
            .iter()
            .filter(|(_, ask)| of(ask))
            .map(|(id, _)| *id)
            .collect();
        self.take_asks_of(ids)
    }

    /// [`take_asks`](Self::take_asks), for the requests `ids`.
    fn take_asks_of(&mut self, ids: impl IntoIterator<Item = u64>) -> Vec<(u64, RangeAsk)> {
        let taken: Vec<(u64, RangeAsk)> = ids
            .into_iter()
            .filter_map(|id| Some((id, self.asking.remove(&id)?)))
            .collect();
        let held = taken.iter().map(|(_, ask)| (ask.stream.clone(), ask.held));
        self.released.extend(held);
        taken
    }

    /// What the requests that ended without an answer since this was last
    /// asked had taken from the budgets of their topics: it goes back.
    pub(crate) fn take_released(&mut self) -> Vec<(StreamKey, Held)> {
        std::mem::take(&mut self.released)
    }

    /// The requests for ranges that were not answered by `now` have
    /// failed, and each excludes its peer for a while.
    fn expire_ranges(&mut self, now: Tick, limits: &AskLimits) {
        for (id, ask) in self.take_asks(|ask| ask.deadline <= now) {
            let prompt = ask.prompt_at(now);
            self.end_range(id, &ask, RangeOutcome::Failed(Lapse::TimedOut), prompt);
            self.exclude(&ask.peer, now, limits);
        }
    }

    /// The node's session with `peer` ended: the requests for ranges
    /// pending at it have failed. The peer is not excluded for it, and
    /// its requests are not held to have ended late: the end of a
    /// session is not an answer that took its time.
    fn ranges_gone(&mut self, peer: &PeerId) {
        for (id, ask) in self.take_asks(|ask| ask.peer == *peer) {
            self.end_range(id, &ask, RangeOutcome::Failed(Lapse::SessionEnded), true);
        }
    }
}

/// Hold a range response against what a response to the request `ask` may
/// be. `hash` is the hash of a message under the node's profile, `None`
/// for one that has no form in it.
///
/// The rules, in the order they are checked:
///
/// 1. An empty or busy response carries no message.
/// 2. Any other carries a run of at least one message and of at most as
///    many as the request named sequence numbers, and at most one
///    conflicting message for each of the run: both counted before a
///    message is looked at. Together they are at most
///    [`MAX_RESPONSE_BYTES`].
/// 3. Every message is of the request's topic and publisher.
/// 4. The run lies within the range the request named, and its sequence
///    numbers ascend by one.
/// 5. The response is complete exactly if the run covers the range.
/// 6. Each message of the run names the one before it as its parent.
/// 7. The sequence numbers of the conflicting messages ascend strictly;
///    each is the sequence number of a message of the run, and another
///    content than that message.
///
/// A response that came over a session has passed the counts and the
/// bytes in the decoder; they are checked here because a response reaches
/// the node's state as a value, whatever carried it.
pub(crate) fn check_run(
    ask: &RangeAsk,
    response: &RangeResponse,
    hash: &dyn Fn(&SignedMessage) -> Option<MessageHash>,
) -> Result<(), Violation> {
    let (run, conflicts) = (&response.run, &response.conflicts);
    if !response.status.carries_messages() {
        return if run.is_empty() && conflicts.is_empty() {
            Ok(())
        } else {
            Err(Violation::CarriesMessages)
        };
    }
    let (Some(lowest), Some(highest)) = (run.first(), run.last()) else {
        return Err(Violation::NoRun);
    };
    let asked_for = usize::try_from(ask.range.len())
        .unwrap_or(usize::MAX)
        .min(MAX_RUN_MESSAGES);
    if run.len() > asked_for || conflicts.len() > run.len() {
        return Err(Violation::TooManyMessages);
    }
    let limit = u64::try_from(MAX_RESPONSE_BYTES).unwrap_or(u64::MAX);
    let mut bytes = 0_u64;
    for message in run.iter().chain(conflicts) {
        bytes = bytes.saturating_add(embedded_size(message));
        if bytes > limit {
            return Err(Violation::TooManyBytes);
        }
    }
    let of_stream = |message: &SignedMessage| {
        message.plain.topic == ask.stream.topic
            && message.plain.publisher_id == ask.stream.publisher
    };
    if !run.iter().chain(conflicts).all(of_stream) {
        return Err(Violation::OtherStream);
    }
    let (lowest, highest) = (lowest.plain.sequence, highest.plain.sequence);
    if !ask.range.contains(lowest) || !ask.range.contains(highest) {
        return Err(Violation::OutOfRange);
    }
    let consecutive = run
        .windows(2)
        .all(|pair| pair[0].plain.sequence.checked_add(1) == Some(pair[1].plain.sequence));
    if !consecutive {
        return Err(Violation::NotConsecutive);
    }
    let covers = lowest == ask.range.first() && highest == ask.range.last();
    if covers != (response.status == ResponseStatus::Complete) {
        return Err(Violation::StatusMismatch);
    }
    // The hashes of the run are needed for the links between its
    // messages, and for the conflicting messages if there are any.
    let hashes: Vec<Option<MessageHash>> = if run.len() > 1 || !conflicts.is_empty() {
        run.iter().map(hash).collect()
    } else {
        Vec::new()
    };
    let linked = run.iter().skip(1).zip(&hashes).all(|(message, before)| {
        before.is_some() && message.plain.parent_hash.as_ref() == before.as_ref()
    });
    if !linked {
        return Err(Violation::ParentBroken);
    }
    let mut above = None;
    for conflict in conflicts {
        let sequence = conflict.plain.sequence;
        if above.is_some_and(|above| sequence <= above) {
            return Err(Violation::BadConflict);
        }
        above = Some(sequence);
        // The run is consecutive from `lowest`, so its member at this
        // sequence number stands this far from its beginning.
        let member = sequence
            .checked_sub(lowest)
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| hashes.get(at))
            .and_then(Option::as_ref);
        let other = hash(conflict);
        let another_content =
            matches!((member, &other), (Some(member), Some(other)) if member != other);
        if !another_content {
            return Err(Violation::BadConflict);
        }
    }
    Ok(())
}

/// Why a response is refused for its structure.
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
    /// A range response that is neither empty nor busy carries no run.
    NoRun,
    /// A run of more messages than the request named sequence numbers, or
    /// more conflicting messages than the run has messages.
    TooManyMessages,
    /// A message of another topic or publisher than the request's.
    OtherStream,
    /// A run that reaches outside the range the request named.
    OutOfRange,
    /// A run whose sequence numbers do not ascend by one.
    NotConsecutive,
    /// A response that says it is complete and does not cover the range,
    /// or covers it and says it is partial.
    StatusMismatch,
    /// A message of a run that does not name the one before it as its
    /// parent, or follows one that has no form in the node's profile.
    ParentBroken,
    /// The conflicting messages are not in ascending order of their
    /// sequence numbers, or one stands beside no message of the run, or
    /// is the same content as that message.
    BadConflict,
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
            Self::NoRun => "no_run",
            Self::TooManyMessages => "too_many_messages",
            Self::OtherStream => "other_stream",
            Self::OutOfRange => "out_of_range",
            Self::NotConsecutive => "not_consecutive",
            Self::StatusMismatch => "status_mismatch",
            Self::ParentBroken => "parent_broken",
            Self::BadConflict => "bad_conflict",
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
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{
        bound_below, check_heads, check_run, pages_ahead, top_chunk, Allowances, AskLimits,
        Completed, Gate, GivenUp, Held, Lapse, Leave, Neighbours, OwnKeys, PageEnd, PassEnded,
        RangeAsk, RangeOutcome, Requester, Settled, Sought, Sweep, Violation, BUSY_RETRIES,
        LOOK_SPAN, PART_ANSWERS,
    };
    use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp};
    use crate::epoch::EpochIndex;
    use crate::message::{MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::peer::PeerId;
    use crate::profile::{CipProfile, DeploymentId, Profile};
    use crate::recovery::config::RecoveryConfig;
    use crate::recovery::serve::{serve_heads, serve_range};
    use crate::recovery::store::MessageStore;
    use crate::recovery::types::{GapEntry, SeqRange, StreamKey, UnrecoverableReason};
    use crate::recovery::wire::{
        CatchUpRequest, CatchUpResponse, RangeRequest, RangeResponse, ResponseStatus,
    };
    use crate::recovery::{
        Publishers, TopicBudget, TopicRates, LARGEST_ANSWER_BYTES, MAX_HEAD_MESSAGES,
        MAX_RANGE_LEN, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES,
    };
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
                scheme: crate::SignatureScheme::Ed25519,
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
                pass_peers: 3,
                ranges_total: 8,
                reask_ticks: 1800,
                hints: 64,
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

    // The round after one that sufficed asks one peer, when the refresh
    // time is over. Where it is wanted soon it comes after the time a
    // round that failed is given, if that is shorter, and asks as many
    // peers as a first one. That is said of one round: the one after it
    // is like any other. Without a refresh time no round follows.
    #[test]
    fn a_round_that_is_wanted_soon_asks_as_many_peers_as_a_first_one() {
        let peers = Picks((1..=5).map(peer_of).collect());
        let epoch = EpochIndex::new(7);
        let own = OwnKeys::default();
        let rounds_after = |refresh: u64, soon: bool| {
            let limits = AskLimits::of(&RecoveryConfig {
                catchup_refresh_ticks: refresh,
                ..RecoveryConfig::default()
            });
            let mut requester = Requester::default();
            requester.begin_epoch(&BTreeSet::from([topic(1)]), 0, &own);
            let mut ended = 0;
            requester.assume_answered(&topic(1), ended);
            if soon {
                requester.look_soon(&topic(1));
            }
            let mut rounds = Vec::new();
            for now in 1..=1_250 {
                let asks = requester.tick(now, epoch, &limits, &own, &peers).asks;
                if !asks.is_empty() {
                    rounds.push((now - ended, asks.len()));
                    requester.assume_answered(&topic(1), now);
                    ended = now;
                }
            }
            rounds
        };
        assert_eq!(rounds_after(600, false), [(600, 1), (600, 1)]);
        assert_eq!(rounds_after(600, true), [(60, 3), (600, 1)]);
        assert_eq!(rounds_after(500, true), [(60, 3), (500, 1), (500, 1)]);
        assert_eq!(rounds_after(50, true)[..2], [(50, 3), (50, 1)]);
        assert_eq!(rounds_after(0, true), []);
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

    // ---- what a range response may be --------------------------------------

    fn peer_of(n: u8) -> PeerId {
        PeerId::new(PublicKey::new(vec![n; 32]))
    }

    /// The stream of publisher 4 on topic 1.
    fn stream() -> StreamKey {
        StreamKey {
            topic: topic(1),
            publisher: publisher(4),
        }
    }

    fn span(first: u64, last: u64) -> SeqRange {
        SeqRange::new(first, last).expect("a range")
    }

    /// The stream of publisher 4 on topic 1 from sequence number 0, each
    /// message naming the one before it.
    fn chain(count: u64) -> Vec<SignedMessage> {
        let mut chain: Vec<SignedMessage> = Vec::new();
        for sequence in 0..count {
            let mut next = message_of(1, 4, sequence, b"of the chain");
            next.plain.parent_hash = chain.last().and_then(hash_of);
            chain.push(next);
        }
        chain
    }

    /// Another content of the stream at `sequence` than the chain's.
    fn other(sequence: u64) -> SignedMessage {
        message_of(1, 4, sequence, b"another content")
    }

    /// The request for the positions `first` to `last` of the stream, as
    /// it is pending at a peer.
    fn ask(first: u64, last: u64) -> RangeAsk {
        RangeAsk {
            peer: peer_of(0xee),
            stream: stream(),
            range: span(first, last),
            sent: 90,
            deadline: 100,
            held: Held::default(),
        }
    }

    fn run(
        status: ResponseStatus,
        run: &[SignedMessage],
        conflicts: &[SignedMessage],
    ) -> RangeResponse {
        RangeResponse {
            request_id: 9,
            status,
            run: run.to_vec(),
            conflicts: conflicts.to_vec(),
        }
    }

    /// [`check_run`] for a response to the request for the positions 2
    /// to 8 of the stream.
    fn check_range(response: &RangeResponse) -> Result<(), Violation> {
        check_run(&ask(2, 8), response, &hash_of)
    }

    #[test]
    fn a_run_a_peer_may_send_passes() {
        let chain = chain(10);
        let cases = [
            ("nothing", run(Empty, &[], &[])),
            ("busy", run(Busy, &[], &[])),
            ("the whole range", run(Complete, &chain[2..=8], &[])),
            ("the top of the range", run(Partial, &chain[5..=8], &[])),
            ("the bottom of the range", run(Partial, &chain[2..=5], &[])),
            (
                "one message inside the range",
                run(Partial, &chain[4..=4], &[]),
            ),
            (
                "a second content beside the lowest and the highest of a run",
                run(Partial, &chain[6..=8], &[other(6), other(8)]),
            ),
            (
                "a second content beside every message of a run",
                run(Partial, &chain[7..=8], &[other(7), other(8)]),
            ),
        ];
        for (what, response) in cases {
            assert_eq!(check_range(&response), Ok(()), "{what}");
        }
        // A range of one position is covered by one message.
        assert_eq!(
            check_run(&ask(3, 3), &run(Complete, &chain[3..=3], &[]), &hash_of),
            Ok(())
        );
    }

    /// Assert that [`check_run`] refuses each response for the reason
    /// beside it.
    fn assert_each_run(cases: Vec<(&'static str, RangeResponse, Violation)>) {
        for (what, response, violation) in cases {
            assert_eq!(check_range(&response), Err(violation), "{what}");
        }
    }

    #[test]
    fn the_status_of_a_range_response_is_held_against_its_run() {
        let chain = chain(10);
        assert_each_run(vec![
            (
                "an empty response with a run",
                run(Empty, &chain[8..=8], &[]),
                Violation::CarriesMessages,
            ),
            (
                "a busy response with a conflicting message",
                run(Busy, &[], &[other(8)]),
                Violation::CarriesMessages,
            ),
            (
                "a partial response without a run",
                run(Partial, &[], &[]),
                Violation::NoRun,
            ),
            (
                "a complete response without a run",
                run(Complete, &[], &[]),
                Violation::NoRun,
            ),
            (
                "conflicting messages and no run",
                run(Partial, &[], &[other(8)]),
                Violation::NoRun,
            ),
            (
                "a complete response that does not reach the top of the range",
                run(Complete, &chain[2..=7], &[]),
                Violation::StatusMismatch,
            ),
            (
                "a complete response that does not reach the bottom of the range",
                run(Complete, &chain[3..=8], &[]),
                Violation::StatusMismatch,
            ),
            (
                "a partial response that covers the range",
                run(Partial, &chain[2..=8], &[]),
                Violation::StatusMismatch,
            ),
        ]);
    }

    #[test]
    fn a_run_holds_no_more_than_was_asked_for_and_a_response_may_carry() {
        let chain = chain(10);
        let large = |sequence: u64| message_of(1, 4, sequence, &vec![0x5a; 65_536]);
        assert_each_run(vec![
            (
                "one message more than the request named sequence numbers",
                run(Partial, &chain[2..=9], &[]),
                Violation::TooManyMessages,
            ),
            (
                "more conflicting messages than the run has messages",
                run(Partial, &chain[8..=8], &[other(7), other(8)]),
                Violation::TooManyMessages,
            ),
            (
                "more bytes than a response may carry",
                run(Partial, &[large(4), large(5), large(6), large(7)], &[]),
                Violation::TooManyBytes,
            ),
            (
                "more bytes than a response may carry, with the conflicting messages",
                run(Partial, &[large(7), large(8)], &[large(7), large(8)]),
                Violation::TooManyBytes,
            ),
        ]);
    }

    #[test]
    fn a_run_is_a_stretch_of_the_stream_within_the_range_asked_for() {
        let chain = chain(10);
        let unlinked = |sequence: u64| message_of(1, 4, sequence, b"names no parent");
        assert_each_run(vec![
            (
                "a message of another publisher",
                run(Partial, &[message_of(1, 5, 8, b"of another")], &[]),
                Violation::OtherStream,
            ),
            (
                "a message of another topic",
                run(Partial, &[message_of(2, 4, 8, b"elsewhere")], &[]),
                Violation::OtherStream,
            ),
            (
                "a conflicting message of another publisher",
                run(
                    Partial,
                    &chain[8..=8],
                    &[message_of(1, 5, 8, b"of another")],
                ),
                Violation::OtherStream,
            ),
            (
                "a run above the range",
                run(Partial, &chain[9..=9], &[]),
                Violation::OutOfRange,
            ),
            (
                "a run that begins below the range",
                run(Partial, &chain[1..=3], &[]),
                Violation::OutOfRange,
            ),
            (
                "a run that ends above the range",
                run(Partial, &chain[7..=9], &[]),
                Violation::OutOfRange,
            ),
            (
                "a run with a hole",
                run(Partial, &[chain[5].clone(), chain[7].clone()], &[]),
                Violation::NotConsecutive,
            ),
            (
                "a run in descending order",
                run(Partial, &[chain[7].clone(), chain[6].clone()], &[]),
                Violation::NotConsecutive,
            ),
            (
                "one message twice",
                run(Partial, &[chain[7].clone(), chain[7].clone()], &[]),
                Violation::NotConsecutive,
            ),
            (
                "a message that names another parent than the one before it",
                run(Partial, &[other(7), chain[8].clone()], &[]),
                Violation::ParentBroken,
            ),
            (
                "a message that names no parent",
                run(Partial, &[chain[6].clone(), unlinked(7)], &[]),
                Violation::ParentBroken,
            ),
        ]);
    }

    #[test]
    fn a_conflicting_message_stands_beside_a_message_of_the_run() {
        let chain = chain(10);
        assert_each_run(vec![
            (
                "a conflicting message beside no message of the run",
                run(Partial, &chain[7..=8], &[other(6)]),
                Violation::BadConflict,
            ),
            (
                "a conflicting message above the run",
                run(Partial, &chain[6..=7], &[other(8)]),
                Violation::BadConflict,
            ),
            (
                "conflicting messages in descending order",
                run(Partial, &chain[7..=8], &[other(8), other(7)]),
                Violation::BadConflict,
            ),
            (
                "two conflicting messages at one sequence number",
                run(
                    Partial,
                    &chain[7..=8],
                    &[other(8), message_of(1, 4, 8, b"a third content")],
                ),
                Violation::BadConflict,
            ),
            (
                "a conflicting message that is the message of the run",
                run(Partial, &chain[8..=8], &chain[8..=8]),
                Violation::BadConflict,
            ),
        ]);
    }

    // The counts and the bytes are checked before a message is hashed: a
    // response that is too large costs the node no hash, whatever the
    // request named.
    #[test]
    fn the_size_of_a_run_is_checked_before_a_message_is_hashed() {
        let hashed = std::cell::Cell::new(0_u32);
        let counting = |message: &SignedMessage| {
            hashed.set(hashed.get() + 1);
            hash_of(message)
        };
        let filler = message_of(2, 7, 0, b"of another stream, and all alike");
        let large = message_of(1, 4, 0, &vec![0x5a; 65_536]);
        // A request names 64 sequence numbers at the most, and a range
        // may be any: the bound on a run is the lower of the two.
        let widest = ask(0, u64::MAX);
        let cases = [
            (
                ask(0, 99),
                vec![filler.clone(); MAX_RUN_MESSAGES + 1],
                vec![],
            ),
            (
                widest.clone(),
                vec![filler.clone(); MAX_RUN_MESSAGES + 1],
                vec![],
            ),
            (ask(2, 4), vec![filler.clone(); 4], vec![]),
            (ask(2, 4), vec![filler.clone(); 2], vec![filler.clone(); 3]),
        ];
        for (ask, members, conflicts) in cases {
            let response = run(Partial, &members, &conflicts);
            assert_eq!(
                check_run(&ask, &response, &counting),
                Err(Violation::TooManyMessages)
            );
        }
        let at_the_limit = run(Partial, &vec![filler; MAX_RUN_MESSAGES], &[]);
        assert_eq!(
            check_run(&widest, &at_the_limit, &counting),
            Err(Violation::OtherStream)
        );
        assert_eq!(
            check_run(&widest, &run(Partial, &vec![large; 4], &[]), &counting),
            Err(Violation::TooManyBytes)
        );
        assert_eq!(hashed.get(), 0);
    }

    proptest! {
        // Whatever a node that serves holds of a stream, with whatever
        // holes and second contents, and whatever the request and the
        // allowance of the response: what it answers is a response a
        // peer may send. And when the allowance is that of a whole
        // response, the answer carries the highest message the node
        // holds of the range.
        #[test]
        fn what_a_node_serves_for_a_range_is_a_run_a_peer_may_send(
            held in proptest::collection::btree_map(0_u64..40, any::<bool>(), 0..40),
            first in 0_u64..44,
            length in 1_u64..70,
            allowance in prop_oneof![0_u64..2_000, Just(u64::MAX)],
        ) {
            let chain = chain(40);
            let mut store = MessageStore::new(1 << 40, 1 << 40);
            for (sequence, forked) in &held {
                let member = &chain[usize::try_from(*sequence).expect("below 40")];
                let mut contents = vec![member.clone()];
                if *forked {
                    contents.push(other(*sequence));
                }
                for content in contents {
                    let hash = hash_of(&content).expect("a CIP form");
                    store.insert(hash, content, EpochIndex::new(7), 2);
                }
            }
            let last = first + length - 1;
            let request = RangeRequest {
                request_id: 9,
                epoch: EpochIndex::new(7),
                topic: topic(1),
                publisher: publisher(4),
                first,
                last,
            };

            let response = serve_range(&store, &request, allowance);

            prop_assert_eq!(check_run(&ask(first, last), &response, &hash_of), Ok(()));
            let highest = held.range(first..=last).next_back().map(|(sequence, _)| *sequence);
            if allowance == u64::MAX {
                prop_assert_eq!(
                    response.run.last().map(|message| message.plain.sequence),
                    highest
                );
            }
        }
    }

    // ---- the requests for ranges -------------------------------------------

    /// The stream of publisher `n` on topic 1.
    fn stream_of(n: u8) -> StreamKey {
        StreamKey {
            topic: topic(1),
            publisher: publisher(n),
        }
    }

    /// What the tracks say of a stream whose declared missing ranges are
    /// `gaps`.
    fn sought(stream: StreamKey, gaps: &[(u64, u64)]) -> Sought {
        Sought {
            stream,
            gaps: gaps
                .iter()
                .map(|(first, last)| GapEntry {
                    range: span(*first, *last),
                    declared: true,
                    unrecoverable: None,
                })
                .collect(),
        }
    }

    /// Settings with short times: a request has two ticks, a range rests
    /// three after a pass and five once every peer was asked, and no peer
    /// is left alone for longer than five.
    fn short() -> AskLimits {
        AskLimits::of(&RecoveryConfig {
            request_timeout_ticks: 2,
            retry_ticks: 3,
            reask_ticks: 5,
            ..RecoveryConfig::default()
        })
    }

    /// As much of a stream as a request may name, if it is `ready`.
    fn all_if(ready: bool) -> Leave {
        if ready {
            Leave::Messages {
                most: MAX_RANGE_LEN,
                each: 0,
            }
        } else {
            Leave::NotStream
        }
    }

    // Most tests say how much of a stream may be asked for, and what a
    // request takes of a budget is nothing to them.
    impl<F: Fn(&StreamKey) -> Leave> Allowances for F {
        fn leave(&self, stream: &StreamKey) -> Leave {
            self(stream)
        }

        fn hold(&mut self, _: &StreamKey, _: u64) -> Held {
            Held::default()
        }
    }

    /// One look at the ranges `sought` at `now`.
    fn look(
        requester: &mut Requester,
        sought: &[Sought],
        now: u64,
        limits: &AskLimits,
        peers: &Picks,
    ) -> Sweep {
        requester.survey(sought);
        let mut leave = |_: &StreamKey| all_if(true);
        requester.ask_ranges(now, EpochIndex::new(7), limits, peers, &mut leave)
    }

    /// The requests of `sweep` as `(peer, first, last)`.
    fn asks_of(sweep: &Sweep) -> Vec<(PeerId, u64, u64)> {
        sweep
            .asks
            .iter()
            .map(|(peer, request)| (peer.clone(), request.first, request.last))
            .collect()
    }

    /// Each request of `sweep` ends as `outcome` says, at the tick it was
    /// sent.
    fn end_each(requester: &mut Requester, sweep: &Sweep, outcome: RangeOutcome) {
        end_each_at(requester, sweep, outcome, 0);
    }

    /// Each request of `sweep` ends as `outcome` says, at `now`.
    fn end_each_at(requester: &mut Requester, sweep: &Sweep, outcome: RangeOutcome, now: u64) {
        for (peer, request) in &sweep.asks {
            let ask = requester
                .take_range(peer, request.request_id)
                .expect("pending at its peer");
            requester.range_ended(request.request_id, &ask, outcome, now);
        }
    }

    #[test]
    fn a_request_names_the_highest_sequence_numbers_of_its_range() {
        let within = |first, last, most| {
            top_chunk(first, last, most).map(|chunk| (chunk.first(), chunk.last()))
        };
        let chunk = |first, last| within(first, last, u64::MAX);
        assert_eq!(chunk(0, 149), Some((86, 149)));
        assert_eq!(chunk(0, 63), Some((0, 63)));
        assert_eq!(chunk(0, 64), Some((1, 64)));
        assert_eq!(chunk(7, 7), Some((7, 7)));
        assert_eq!(chunk(0, u64::MAX), Some((u64::MAX - 63, u64::MAX)));
        assert_eq!(chunk(u64::MAX, u64::MAX), Some((u64::MAX, u64::MAX)));
        assert_eq!(chunk(9, 8), None);
        // And no more than the node may ask for.
        assert_eq!(within(0, 149, 4), Some((146, 149)));
        assert_eq!(within(0, 1, 4), Some((0, 1)));
        assert_eq!(within(0, 149, 0), Some((149, 149)));
    }

    // What the node knows of a range, it knows of every part of it: the
    // peers that had nothing of the range are not asked for a part, and
    // a part is as old as the range. The higher part is asked for first.
    // The looks are at the seventh tick of the epoch, when its links
    // have had their time under these settings and a pass ends with
    // every linked peer asked.
    #[test]
    fn a_part_of_a_range_keeps_what_was_known_of_the_range() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let peers = Picks(vec![a.clone(), b.clone(), c.clone()]);
        let limits = short();
        let mut requester = Requester::default();

        let whole = [sought(stream(), &[(0, 9)])];
        let first = look(&mut requester, &whole, 7, &limits, &peers);
        assert_eq!(asks_of(&first), [(a.clone(), 0, 9)]);
        end_each(&mut requester, &first, RangeOutcome::Nothing);
        // A message split the range, and a younger range of the stream
        // lies above both parts.
        let parts = [sought(stream(), &[(0, 3), (5, 9), (11, 11)])];
        let second = look(&mut requester, &parts, 7, &limits, &peers);
        assert_eq!(
            asks_of(&second),
            [(b.clone(), 5, 9), (c.clone(), 0, 3), (a.clone(), 11, 11)],
            "the parts first, the higher before the lower, and neither of the peer that had nothing"
        );
        end_each(&mut requester, &second, RangeOutcome::Nothing);
        let third = look(&mut requester, &parts, 7, &limits, &peers);
        assert_eq!(
            asks_of(&third),
            [(c.clone(), 5, 9), (b.clone(), 0, 3), (c.clone(), 11, 11)]
        );
        end_each(&mut requester, &third, RangeOutcome::Nothing);

        // Each part has had three peers with the one the range had: its
        // pass ends, and it is the first that did.
        let fourth = look(&mut requester, &parts, 7, &limits, &peers);
        assert_eq!(asks_of(&fourth), [(b.clone(), 11, 11)]);
        let ended: Vec<(u64, u64, bool)> = fourth
            .ended
            .iter()
            .map(|ended| {
                assert_eq!(ended.stream, stream());
                assert_eq!(ended.reason, UnrecoverableReason::NoPeerHadIt);
                (ended.range.first(), ended.range.last(), ended.first)
            })
            .collect();
        assert_eq!(ended, [(5, 9, true), (0, 3, true)]);
    }

    // A request is pending for a range. When the range is gone, filled by
    // what a link brought or given up, the request is pending no longer,
    // and its answer answers nothing.
    #[test]
    fn a_request_for_a_range_that_is_gone_is_pending_no_longer() {
        let a = peer_of(1);
        let peers = Picks(vec![a.clone()]);
        let limits = short();
        let mut requester = Requester::default();
        let sweep = look(
            &mut requester,
            &[sought(stream(), &[(0, 9)])],
            1,
            &limits,
            &peers,
        );
        let id = sweep.asks[0].1.request_id;
        assert_eq!(requester.outstanding(), 1);
        assert!(
            requester.take_range(&peer_of(2), id).is_none(),
            "another peer"
        );
        assert_eq!(requester.outstanding(), 1);

        // A part of the range is left: the request is pending for it.
        requester.survey(&[sought(stream(), &[(0, 4)])]);
        assert_eq!(requester.outstanding(), 1);
        // A look that says nothing of the stream changes nothing of it.
        requester.survey(&[]);
        assert_eq!(requester.outstanding(), 1);
        requester.survey(&[sought(stream(), &[])]);
        assert_eq!(requester.outstanding(), 0);
        assert!(requester.take_range(&a, id).is_none());
        assert!(requester.take_range_lapses().is_empty());
    }

    // A range is asked for once the application was told of it, and not
    // while it is set aside because its publisher may not publish, nor
    // while the stream's acceptance allowance covers no recovered message.
    #[test]
    fn a_range_is_asked_for_when_it_is_declared_and_may_be_filled() {
        let peers = Picks(vec![peer_of(1)]);
        let limits = short();
        let entry = |declared, unrecoverable| GapEntry {
            range: span(0, 9),
            declared,
            unrecoverable,
        };
        let of = |gap: GapEntry| Sought {
            stream: stream(),
            gaps: vec![gap],
        };
        let refused = Some(UnrecoverableReason::PublisherNotAcceptable);
        for (what, sought, ready, asked) in [
            ("suspected", of(entry(false, None)), true, false),
            ("set aside", of(entry(true, refused)), true, false),
            ("no allowance", of(entry(true, None)), false, false),
            ("declared", of(entry(true, None)), true, true),
            (
                "declared, and a pass failed before",
                of(entry(true, Some(UnrecoverableReason::NoPeerHadIt))),
                true,
                true,
            ),
        ] {
            let mut requester = Requester::default();
            requester.survey(&[sought]);
            let mut leave = |_: &StreamKey| all_if(ready);
            let sweep = requester.ask_ranges(1, EpochIndex::new(7), &limits, &peers, &mut leave);
            assert_eq!(sweep.asks.len(), usize::from(asked), "{what}");
            assert!(sweep.ended.is_empty(), "{what}");
        }
    }

    // A peer that did not answer in time is asked for no range for as
    // long as a request has; for twice as long each time it happens
    // again, and for `reask_ticks` at the most. Requests that run out at
    // one tick are one failure to answer. A valid answer ends it.
    #[test]
    fn a_peer_that_does_not_answer_is_left_alone_for_twice_as_long_each_time() {
        let a = peer_of(1);
        let limits = short();
        let mut requester = Requester::default();
        let free = |requester: &Requester, now| requester.is_free(&a, now, &limits);
        assert!(free(&requester, 10));

        requester.exclude(&a, 10, &limits);
        requester.exclude(&a, 10, &limits);
        assert!(!free(&requester, 11), "two ticks, and not four");
        assert!(free(&requester, 12));
        requester.exclude(&a, 12, &limits);
        assert!(!free(&requester, 15));
        assert!(free(&requester, 16), "four ticks");
        requester.exclude(&a, 16, &limits);
        assert!(!free(&requester, 20));
        assert!(
            free(&requester, 21),
            "five ticks: no longer than a range rests"
        );
        requester.exclude(&a, 21, &limits);
        assert!(!free(&requester, 25));
        assert!(free(&requester, 26));

        requester.exclude(&a, 26, &limits);
        requester.heard(&a);
        assert!(free(&requester, 26), "it answered");
        requester.exclude(&a, 27, &limits);
        assert!(free(&requester, 29), "the first period again");
        // Another peer is not held to it.
        assert!(requester.is_free(&peer_of(2), 28, &limits));
    }

    // The requests that run out at a tick fail there, and the tick is what
    // excludes their peer.
    #[test]
    fn a_request_for_a_range_that_is_not_answered_in_time_fails_and_excludes_its_peer() {
        let [a, b] = [peer_of(1), peer_of(2)];
        let peers = Picks(vec![a.clone(), b.clone()]);
        let limits = short();
        let own = OwnKeys {
            bound: None,
            keys: Vec::new(),
        };
        let epoch = EpochIndex::new(7);
        let mut requester = Requester::default();
        let ranges = [sought(stream(), &[(0, 9)]), sought(stream_of(2), &[(3, 4)])];
        let sweep = look(&mut requester, &ranges, 1, &limits, &peers);
        assert_eq!(asks_of(&sweep), [(a.clone(), 0, 9), (b.clone(), 3, 4)]);

        requester.tick(2, epoch, &limits, &own, &peers);
        assert_eq!(requester.outstanding(), 2, "a request has two ticks");
        requester.tick(3, epoch, &limits, &own, &peers);
        assert_eq!(requester.outstanding(), 0);
        let lapses: Vec<(PeerId, Lapse)> = requester
            .take_range_lapses()
            .into_iter()
            .map(|lapse| (lapse.peer, lapse.why))
            .collect();
        assert_eq!(
            lapses,
            [(a.clone(), Lapse::TimedOut), (b.clone(), Lapse::TimedOut)]
        );
        // Each range turns to the other peer, which is excluded: nothing
        // is asked until the two ticks are over.
        assert!(look(&mut requester, &ranges, 4, &limits, &peers)
            .asks
            .is_empty());
        let again = look(&mut requester, &ranges, 5, &limits, &peers);
        assert_eq!(asks_of(&again), [(b, 0, 9), (a, 3, 4)]);
    }

    // A stream keeps a hint for each range it may track, and no more: the
    // highest stay. A hint for a range that is not missing is let go at
    // the next look.
    #[test]
    fn a_stream_keeps_as_many_hints_as_it_tracks_ranges() {
        let limits = short();
        let mut requester = Requester::default();
        for last in 0..100_u64 {
            requester.hint(&stream(), last, &peer_of(1), &limits);
        }
        let kept: Vec<u64> = requester.hints[&stream()].keys().copied().collect();
        assert_eq!(kept.len(), 64);
        assert_eq!((kept[0], kept[63]), (36, 99));

        // The range that ends at 99 is suspected, and no other is missing.
        let suspected = Sought {
            stream: stream(),
            gaps: vec![GapEntry {
                range: span(90, 99),
                declared: false,
                unrecoverable: None,
            }],
        };
        requester.survey(&[suspected]);
        let kept: Vec<u64> = requester.hints[&stream()].keys().copied().collect();
        assert_eq!(kept, [99]);
        requester.survey(&[sought(stream(), &[])]);
        assert!(requester.hints.is_empty());
    }

    // The peer whose delivery revealed a range is asked first when the
    // range is declared, and the turns of the others are not moved by it.
    #[test]
    fn a_hint_waits_for_its_range_and_is_used_once() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let peers = Picks(vec![a.clone(), b.clone(), c.clone()]);
        let limits = short();
        let mut requester = Requester::default();
        requester.hint(&stream(), 9, &c, &limits);
        let suspected = Sought {
            gaps: vec![GapEntry {
                range: span(0, 9),
                declared: false,
                unrecoverable: None,
            }],
            ..sought(stream(), &[])
        };
        assert!(look(&mut requester, &[suspected], 1, &limits, &peers)
            .asks
            .is_empty());

        let declared = [sought(stream(), &[(0, 9)]), sought(stream_of(2), &[(0, 0)])];
        let first = look(&mut requester, &declared, 2, &limits, &peers);
        assert_eq!(
            asks_of(&first),
            [(c.clone(), 0, 9), (a.clone(), 0, 0)],
            "the hint, and the first in turn for the range without one"
        );
        assert!(requester.hints.is_empty(), "the range took it");
        end_each(&mut requester, &first, RangeOutcome::Nothing);
        let second = look(&mut requester, &declared, 2, &limits, &peers);
        assert_eq!(asks_of(&second), [(b.clone(), 0, 9), (c.clone(), 0, 0)]);
    }

    // The peer whose answer brought a message is the one asked for what
    // is left, and every peer may be asked again.
    #[test]
    fn the_peer_that_brought_a_message_is_asked_for_what_is_left() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let peers = Picks(vec![a.clone(), b.clone(), c.clone()]);
        let limits = short();
        let mut requester = Requester::default();
        let whole = [sought(stream(), &[(0, 9)])];
        let first = look(&mut requester, &whole, 1, &limits, &peers);
        end_each(&mut requester, &first, RangeOutcome::Nothing);
        let second = look(&mut requester, &whole, 1, &limits, &peers);
        assert_eq!(asks_of(&second), [(b.clone(), 0, 9)]);
        end_each(
            &mut requester,
            &second,
            RangeOutcome::Progress { whole: false },
        );

        let rest = [sought(stream(), &[(0, 4)])];
        let third = look(&mut requester, &rest, 1, &limits, &peers);
        assert_eq!(asks_of(&third), [(b.clone(), 0, 4)]);
        end_each(&mut requester, &third, RangeOutcome::Nothing);
        // The turns go on from where they were, and come to the peer that
        // had nothing before the range made progress.
        let fourth = look(&mut requester, &rest, 1, &limits, &peers);
        assert_eq!(asks_of(&fourth), [(c.clone(), 0, 4)]);
        end_each(&mut requester, &fourth, RangeOutcome::Nothing);
        let fifth = look(&mut requester, &rest, 1, &limits, &peers);
        assert_eq!(asks_of(&fifth), [(a, 0, 4)]);
    }

    // The requests of both kinds that are pending at a peer count against
    // what it may be asked at once, and the bound on all requests for
    // ranges is on those alone.
    #[test]
    fn the_requests_of_both_kinds_count_at_a_peer() {
        let a = peer_of(1);
        let peers = Picks(vec![a.clone()]);
        let limits = AskLimits::of(&RecoveryConfig::default());
        let epoch = EpochIndex::new(7);
        let own = OwnKeys {
            bound: None,
            keys: Vec::new(),
        };
        let mut requester = Requester::default();
        requester.begin_epoch(&BTreeSet::from([topic(1)]), 10, &own);
        let tock = requester.tick(11, epoch, &limits, &own, &peers);
        assert_eq!(tock.asks.len(), 1, "the round asks the peer for heads");

        let ranges = [sought(stream(), &[(0, 9)]), sought(stream_of(2), &[(3, 4)])];
        let sweep = look(&mut requester, &ranges, 11, &limits, &peers);
        assert_eq!(asks_of(&sweep), [(a.clone(), 0, 9)], "two at one peer");
        assert_eq!(requester.outstanding(), 2);
        assert!(sweep.ended.is_empty(), "the other range waits for room");

        // The node leaves its epoch: nothing is pending, and the ranges
        // are there to be asked for when it is in one again.
        requester.stop();
        assert_eq!(requester.outstanding(), 0);
        let sweep = look(&mut requester, &ranges, 12, &limits, &peers);
        assert_eq!(asks_of(&sweep), [(a.clone(), 0, 9), (a, 3, 4)]);
    }

    /// The request of `sweep`, which is one, is answered `Busy` at `now`.
    fn busy_at(requester: &mut Requester, sweep: &Sweep, now: u64, limits: &AskLimits) {
        let [(peer, request)] = sweep.asks.as_slice() else {
            panic!("one request");
        };
        let ask = requester
            .take_range(peer, request.request_id)
            .expect("pending at its peer");
        requester.range_busy(request.request_id, &ask, now, limits);
    }

    fn no_keys() -> OwnKeys {
        OwnKeys {
            bound: None,
            keys: Vec::new(),
        }
    }

    // A node that holds no link has nobody to ask. Its ranges are not
    // left alone for that: the first look that finds a link asks. The
    // application is told once, and only when the links of the epoch
    // have had the time a round gives them.
    #[test]
    fn a_range_nobody_can_be_asked_for_waits_for_a_link_and_is_told_after_a_while() {
        let a = peer_of(1);
        let nobody = Picks(Vec::new());
        let somebody = Picks(vec![a.clone()]);
        // A request has two ticks, and a round asks only the node's own
        // selections for five: seven ticks.
        let limits = short();
        let ranges = [sought(stream(), &[(0, 9)])];
        let begun = |at| {
            let mut requester = Requester::default();
            requester.begin_epoch(&BTreeSet::from([topic(1)]), at, &no_keys());
            requester
        };

        let mut requester = begun(100);
        for now in 100..107 {
            let sweep = look(&mut requester, &ranges, now, &limits, &nobody);
            assert!(sweep.asks.is_empty(), "tick {now}");
            assert!(sweep.ended.is_empty(), "tick {now}: not told yet");
        }
        let sweep = look(&mut requester, &ranges, 107, &limits, &nobody);
        assert_eq!(
            sweep.ended,
            [PassEnded {
                stream: stream(),
                range: span(0, 9),
                reason: UnrecoverableReason::NoPeers,
                first: true,
            }]
        );
        for now in 107..=120 {
            let sweep = look(&mut requester, &ranges, now, &limits, &nobody);
            assert!(sweep.ended.is_empty(), "tick {now}: told once");
        }
        // The range did not rest: a link is there, and it is asked for.
        let sweep = look(&mut requester, &ranges, 120, &limits, &somebody);
        assert_eq!(asks_of(&sweep), [(a.clone(), 0, 9)]);

        // And at the tick after the install, long before anybody is told.
        let mut requester = begun(100);
        assert!(look(&mut requester, &ranges, 100, &limits, &nobody)
            .ended
            .is_empty());
        let sweep = look(&mut requester, &ranges, 101, &limits, &somebody);
        assert_eq!(asks_of(&sweep), [(a, 0, 9)]);
        assert!(sweep.ended.is_empty());

        // The one peer has nothing, and the application is told. When
        // the rest is over the link is gone: the gap report has that
        // once, and the application is not told a second time.
        end_each(&mut requester, &sweep, RangeOutcome::Nothing);
        let sweep = look(&mut requester, &ranges, 108, &limits, &somebody);
        let ended = |sweep: &Sweep| -> Vec<(UnrecoverableReason, bool)> {
            sweep
                .ended
                .iter()
                .map(|ended| (ended.reason, ended.first))
                .collect()
        };
        assert_eq!(ended(&sweep), [(UnrecoverableReason::NoPeerHadIt, true)]);
        let sweep = look(&mut requester, &ranges, 113, &limits, &nobody);
        assert_eq!(ended(&sweep), [(UnrecoverableReason::NoPeers, false)]);
        let sweep = look(&mut requester, &ranges, 114, &limits, &nobody);
        assert!(sweep.ended.is_empty());
    }

    // `Busy` answers count in a row. An answer of another kind between
    // them begins the count anew, so the ninth `Busy` a range has seen
    // does not count its peer as asked.
    #[test]
    fn a_row_of_busy_answers_ends_with_an_answer_of_another_kind() {
        let [a, b] = [peer_of(1), peer_of(2)];
        let peers = Picks(vec![a.clone(), b.clone()]);
        let limits = short();
        assert_eq!(limits.busy_wait, 2);
        let ranges = [sought(stream(), &[(0, 9)])];
        let mut requester = Requester::default();
        let mut now = 1;
        // Eight in a row, from the two peers in turn.
        for round in 0..BUSY_RETRIES {
            let sweep = look(&mut requester, &ranges, now, &limits, &peers);
            assert_eq!(sweep.asks.len(), 1, "round {round}");
            busy_at(&mut requester, &sweep, now, &limits);
            now += 2;
        }
        // One of them has nothing of the range.
        let sweep = look(&mut requester, &ranges, now, &limits, &peers);
        let empty_handed = sweep.asks[0].0.clone();
        end_each(&mut requester, &sweep, RangeOutcome::Nothing);
        // The other says `Busy` once more: the first of a new row.
        let sweep = look(&mut requester, &ranges, now, &limits, &peers);
        let other = sweep.asks[0].0.clone();
        assert_ne!(other, empty_handed);
        busy_at(&mut requester, &sweep, now, &limits);

        let sweep = look(&mut requester, &ranges, now, &limits, &peers);
        assert!(sweep.asks.is_empty(), "the wait");
        assert!(sweep.ended.is_empty(), "the busy peer was not asked");
        let sweep = look(&mut requester, &ranges, now + 2, &limits, &peers);
        assert_eq!(asks_of(&sweep), [(other, 0, 9)]);
    }

    // The peer whose answer brought a message is asked for what is left
    // if the answer came at once or brought all that was asked for. A peer
    // that brought a part of it, and late, is not: the turn passes.
    #[test]
    fn a_peer_that_brought_little_and_late_is_not_asked_for_the_rest_first() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let peers = Picks(vec![a.clone(), b.clone(), c.clone()]);
        let limits = AskLimits::of(&RecoveryConfig::default());
        let whole = [sought(stream(), &[(0, 9)])];
        let rest = [sought(stream(), &[(0, 8)])];
        // The request is sent at tick 1 and answered at `answered`.
        let next_after = |progress: RangeOutcome, answered: u64| {
            let mut requester = Requester::default();
            let first = look(&mut requester, &whole, 1, &limits, &peers);
            assert_eq!(asks_of(&first), [(a.clone(), 0, 9)]);
            end_each_at(&mut requester, &first, progress, answered);
            let second = look(&mut requester, &rest, answered, &limits, &peers);
            asks_of(&second)
        };
        let part = RangeOutcome::Progress { whole: false };
        let all = RangeOutcome::Progress { whole: true };

        assert_eq!(next_after(part, 1), [(a.clone(), 0, 8)], "at once");
        assert_eq!(next_after(part, 2), [(a.clone(), 0, 8)], "a tick later");
        assert_eq!(next_after(part, 3), [(b.clone(), 0, 8)], "late");
        assert_eq!(next_after(part, 10), [(b, 0, 8)], "at the last moment");
        assert_eq!(next_after(all, 10), [(a, 0, 8)], "late, and all of it");
    }

    /// A range of which each answer that brings something brings the
    /// highest position, and the looks at it. Its answers come at the
    /// tick of their request unless a test says otherwise.
    struct Dripped {
        requester: Requester,
        limits: AskLimits,
        peers: Picks,
        left: u64,
        now: u64,
    }

    impl Dripped {
        /// A range of ten positions among `peers`.
        fn among(peers: Vec<PeerId>) -> Self {
            Self::of(10, peers)
        }

        /// A range of `positions` among `peers`.
        fn of(positions: u64, peers: Vec<PeerId>) -> Self {
            Self {
                requester: Requester::default(),
                limits: AskLimits::of(&RecoveryConfig::default()),
                peers: Picks(peers),
                left: positions,
                now: 1,
            }
        }

        /// The peer the next look asks for what is left, and the request.
        fn asked(&mut self) -> (PeerId, Sweep) {
            let ranges = [sought(stream(), &[(0, self.left - 1)])];
            let (now, limits) = (self.now, self.limits);
            let sweep = look(&mut self.requester, &ranges, now, &limits, &self.peers);
            let [(peer, request)] = sweep.asks.as_slice() else {
                panic!("one request: {:?}", asks_of(&sweep));
            };
            assert_eq!((request.first, request.last), (0, self.left - 1));
            (peer.clone(), sweep)
        }

        /// The next look asks `peer`, which answers at once with one
        /// message, a part of what was asked.
        fn part_from(&mut self, peer: &PeerId) {
            let (asked, sweep) = self.asked();
            assert_eq!(asked, *peer);
            let part = RangeOutcome::Progress { whole: false };
            end_each_at(&mut self.requester, &sweep, part, self.now);
            self.left -= 1;
        }

        /// The next look asks `peer`, which answers `after` ticks later
        /// with one message, which the test takes to be all that was
        /// asked: the outcome says so, and that is what a range goes by.
        fn all_from(&mut self, peer: &PeerId, after: u64) {
            let (asked, sweep) = self.asked();
            assert_eq!(asked, *peer);
            self.now += after;
            let all = RangeOutcome::Progress { whole: true };
            end_each_at(&mut self.requester, &sweep, all, self.now);
            self.left -= 1;
        }

        /// The next `count` looks each ask `peer`, which answers each at
        /// once with one message.
        fn parts_from(&mut self, peer: &PeerId, count: usize) {
            for _ in 0..count {
                self.part_from(peer);
            }
        }

        /// The next look asks `peer`, which ends the request at once as
        /// `outcome` says, without a message.
        fn nothing_from(&mut self, peer: &PeerId, outcome: RangeOutcome) {
            let (asked, sweep) = self.asked();
            assert_eq!(asked, *peer);
            end_each_at(&mut self.requester, &sweep, outcome, self.now);
        }

        /// The next look asks `peer`, and the request ends as `outcome`
        /// says, without a message, two ticks later: not at once.
        fn late_from(&mut self, peer: &PeerId, outcome: RangeOutcome) {
            let (asked, sweep) = self.asked();
            assert_eq!(asked, *peer);
            self.now += 2;
            end_each_at(&mut self.requester, &sweep, outcome, self.now);
        }
    }

    // A peer whose answer came at once and brought a part of what was
    // asked is asked for the rest, twice in a row. The request after its
    // second part goes to the peer whose turn it is, and not to it. If
    // that peer brings nothing, the first is asked again, twice.
    #[test]
    fn after_two_parts_in_a_row_of_one_peer_the_turn_passes_for_one_request() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let mut range = Dripped::among(vec![a.clone(), b.clone(), c.clone()]);
        assert_eq!(PART_ANSWERS, 2);

        range.part_from(&a);
        range.part_from(&a);
        range.nothing_from(&b, RangeOutcome::Nothing);
        range.part_from(&a);
        range.part_from(&a);
        // The turns go on from the peer asked last by them.
        range.nothing_from(&c, RangeOutcome::Nothing);
        range.part_from(&a);
        range.part_from(&a);
        // The peer that brings the parts is passed over when the turn
        // comes to it: it is the one the request is kept from.
        range.nothing_from(&b, RangeOutcome::Nothing);
    }

    // The other peer brings a part itself: it is the one asked for the
    // rest from then on, twice in a row like the first.
    #[test]
    fn the_peer_the_turn_passed_to_is_asked_for_the_rest_if_it_brings_a_message() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let mut range = Dripped::among(vec![a.clone(), b.clone(), c.clone()]);
        range.part_from(&a);
        range.part_from(&a);
        range.part_from(&b);
        range.part_from(&b);
        range.part_from(&c);
    }

    // An answer that brings all that was asked ends the row: the parts
    // are counted anew after it.
    #[test]
    fn an_answer_that_brings_all_that_was_asked_ends_a_row_of_parts() {
        let [a, b] = [peer_of(1), peer_of(2)];
        let mut range = Dripped::among(vec![a.clone(), b.clone()]);
        range.part_from(&a);
        let (asked, sweep) = range.asked();
        assert_eq!(asked, a);
        let all = RangeOutcome::Progress { whole: true };
        end_each_at(&mut range.requester, &sweep, all, 1);
        range.left -= 1;
        range.part_from(&a);
        range.part_from(&a);
        range.nothing_from(&b, RangeOutcome::Nothing);
    }

    // An answer of the peer asked first that brings all that was asked
    // ends a row, and leaves the rows of that peer as long as they had
    // become: the requests that came back late were lost beside this
    // peer, and it is the peer asked first as it was. An honest peer
    // whose answers are parts for some requests and all for others would
    // pay the time of a request for every two of its parts again if each
    // of its whole answers made its rows two parts long. So it is for an
    // answer that comes at once and for one that comes late.
    #[test]
    fn a_whole_answer_of_the_peer_asked_first_leaves_its_rows_as_long_as_they_were() {
        let [a, b] = [peer_of(1), peer_of(2)];
        for after in [0, 2] {
            let mut range = Dripped::of(40, vec![a.clone(), b.clone()]);
            range.parts_from(&a, 2);
            range.late_from(&b, RangeOutcome::Nothing);
            range.parts_from(&a, 2);
            range.all_from(&a, after);
            // Four parts in a row, counted from the whole answer.
            range.parts_from(&a, 4);
            range.late_from(&b, RangeOutcome::Nothing);
            range.parts_from(&a, 3);
            range.all_from(&a, after);
            range.parts_from(&a, 6);
            range.nothing_from(&b, RangeOutcome::Nothing);
        }
    }

    // What the rule costs a long range: 1,000 positions that come one
    // for each answer, at once, beside five peers that do not answer,
    // under the defaults. The requests after the rows of two, four, six
    // parts and so on run out, ten ticks each. A peer that does not
    // answer is left alone for twice as long each time: after its
    // fourth request that ran out for eighty ticks, which is longer
    // than the turns take to come back to it. So when twenty requests
    // have run out nobody else can be asked, the peer that brings the
    // parts is asked on, and the range is filled at that tick: the
    // 201st. The rows alone would have cost thirty-one requests.
    #[test]
    fn a_long_range_that_comes_a_part_at_a_time_loses_twenty_requests_to_silent_peers() {
        let peers: Vec<PeerId> = (1..=6).map(peer_of).collect();
        let honest = peers[0].clone();
        let mut range = Dripped::of(1_000, peers);
        let limits = range.limits;
        let part = RangeOutcome::Progress { whole: false };
        let mut ran_out = 0;
        // Where the range was when each of the first requests ran out.
        let mut left_then = Vec::new();
        loop {
            range.requester.expire_ranges(range.now, &limits);
            let lapses = range.requester.take_range_lapses().len();
            ran_out += lapses;
            if lapses > 0 && left_then.len() < 3 {
                left_then.push(range.left);
            }
            // The looks of this tick: the peer that brings the parts
            // answers at once, and a request to another stays pending.
            while range.left > 0 {
                let ranges = [sought(stream(), &[(0, range.left - 1)])];
                let (now, limits) = (range.now, range.limits);
                let sweep = look(&mut range.requester, &ranges, now, &limits, &range.peers);
                if !matches!(sweep.asks.as_slice(), [(peer, _)] if *peer == honest) {
                    break;
                }
                end_each_at(&mut range.requester, &sweep, part, now);
                range.left -= 1;
            }
            if range.left == 0 {
                break;
            }
            range.now += 1;
        }
        assert_eq!(left_then, [998, 994, 988], "after two, four and six parts");
        assert_eq!((range.now, ran_out), (201, 20));
    }

    // A whole answer of another peer than the one asked first makes that
    // peer the one asked first, and its rows are two parts long: what
    // the rows of the peer before it had become is not its own.
    #[test]
    fn a_whole_answer_of_another_peer_begins_rows_of_two() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let mut range = Dripped::of(40, vec![a.clone(), b.clone(), c.clone()]);
        range.parts_from(&a, 2);
        range.late_from(&b, RangeOutcome::Nothing);
        range.parts_from(&a, 4);
        range.all_from(&c, 0);
        range.parts_from(&c, 2);
        range.nothing_from(&a, RangeOutcome::Nothing);
        range.parts_from(&c, 2);
        range.nothing_from(&b, RangeOutcome::Nothing);
    }

    // With nobody else to ask at the look, the peer that brings the
    // parts is asked again: the range is not kept waiting for a peer
    // that cannot be asked. The row goes on, so the first look at which
    // another peer can be asked asks that one.
    #[test]
    fn a_peer_that_brings_parts_is_asked_on_while_nobody_else_can_be() {
        let [a, b] = [peer_of(1), peer_of(2)];
        let mut alone = Dripped::among(vec![a.clone()]);
        for _ in 0..5 {
            alone.part_from(&a);
        }

        let mut range = Dripped::among(vec![a.clone(), b.clone()]);
        let limits = range.limits;
        range.part_from(&a);
        range.part_from(&a);
        // The other said `Busy` at this tick, to a request for another
        // range.
        range.requester.ranges_busy(&b, 1, &limits);
        range.part_from(&a);
        range.requester.busy_until.clear();
        range.nothing_from(&b, RangeOutcome::Nothing);
    }

    // The request after a row goes to each of the other peers before it
    // goes to any of them a second time, whatever else is asked on the
    // topic. A second stream of the topic is asked about by the turns at
    // every look, and its requests move the turns of the topic: three of
    // them for each row and its request, which with four peers is once
    // round. The range keeps its own record of the peers it was asked
    // of, so the three requests after its rows go to the three other
    // peers, and the three after those again, and not all to one.
    #[test]
    fn the_request_after_a_row_comes_to_every_other_peer_whatever_moves_the_turns_of_the_topic() {
        let [a, b, c, d] = [peer_of(1), peer_of(2), peer_of(3), peer_of(4)];
        let peers = Picks(vec![a.clone(), b.clone(), c.clone(), d.clone()]);
        let limits = AskLimits::of(&RecoveryConfig::default());
        let (dripped, beside) = (stream(), stream_of(9));
        let mut requester = Requester::default();
        let mut left = 40;
        // The peers the range was asked of other than the one that
        // brings its parts, in the order they were asked.
        let mut others: Vec<PeerId> = Vec::new();
        for _ in 0..18 {
            let ranges = [
                sought(dripped.clone(), &[(0, left - 1)]),
                sought(beside.clone(), &[(0, 0)]),
            ];
            let sweep = look(&mut requester, &ranges, 1, &limits, &peers);
            assert_eq!(sweep.asks.len(), 2, "a request for each stream");
            for (peer, request) in &sweep.asks {
                let ask = requester
                    .take_range(peer, request.request_id)
                    .expect("pending at its peer");
                let outcome = if request.publisher != dripped.publisher {
                    // The allowance of the stream beside did not cover
                    // the answer: the next peer is asked, by the turns.
                    RangeOutcome::Later
                } else if *peer == a {
                    left -= 1;
                    RangeOutcome::Progress { whole: false }
                } else {
                    others.push(peer.clone());
                    RangeOutcome::Nothing
                };
                requester.range_ended(request.request_id, &ask, outcome, 1);
            }
        }
        assert_eq!(left, 28, "two parts for each request to another peer");
        assert_eq!(others.len(), 6);
        // Each of the three once, and then each of them once more.
        for round in others.chunks(3) {
            let each: BTreeSet<&PeerId> = round.iter().collect();
            assert_eq!(each, BTreeSet::from([&b, &c, &d]), "{others:?}");
        }
    }

    /// Two ranges of other streams, which `peer` revealed, are asked of
    /// it and stay pending: as many requests as one peer may have.
    fn fill(range: &mut Dripped, peer: &PeerId) {
        let limits = range.limits;
        let held = [
            sought(stream_of(7), &[(0, 0)]),
            sought(stream_of(8), &[(0, 0)]),
        ];
        for stream in [stream_of(7), stream_of(8)] {
            range.requester.hint(&stream, 0, peer, &limits);
        }
        let sweep = look(&mut range.requester, &held, 1, &limits, &range.peers);
        assert_eq!(
            asks_of(&sweep),
            [(peer.clone(), 0, 0), (peer.clone(), 0, 0)],
            "both at the peer that revealed them"
        );
        assert_eq!(range.requester.pending_at(peer), limits.per_peer);
    }

    // A peer that has no room for a request when the turn of a range
    // comes is passed over while another peer can be asked that the
    // range was not asked of. When every such peer was asked, the
    // request goes to the peer without room all the same, over the
    // limit of requests at one peer, before any other is asked a second
    // time: what a range is owed is not for the requests of other ranges
    // to keep from it, which a peer that may publish can have made when
    // it likes. Once in each round of the turns, and no more.
    #[test]
    fn a_peer_without_room_is_asked_over_its_limit_before_another_is_asked_again() {
        let [a, h, c, d] = [peer_of(1), peer_of(2), peer_of(3), peer_of(4)];
        let mut range = Dripped::of(30, vec![a.clone(), h.clone(), c.clone(), d.clone()]);
        let limits = range.limits;
        fill(&mut range, &h);

        range.parts_from(&a, 2);
        range.nothing_from(&c, RangeOutcome::Nothing);
        range.parts_from(&a, 2);
        range.nothing_from(&d, RangeOutcome::Nothing);
        range.parts_from(&a, 2);
        // Both peers that have room were asked. The third is asked, and
        // has a request more than one peer may have.
        let (asked, sweep) = range.asked();
        assert_eq!(asked, h);
        assert_eq!(range.requester.pending_at(&h), limits.per_peer + 1);
        end_each_at(&mut range.requester, &sweep, RangeOutcome::Nothing, 1);

        // Every peer was asked: the turns begin anew, and go round the
        // peers with room before they come to the one without again.
        range.parts_from(&a, 2);
        range.nothing_from(&c, RangeOutcome::Nothing);
        range.parts_from(&a, 2);
        range.nothing_from(&d, RangeOutcome::Nothing);
        range.parts_from(&a, 2);
        range.nothing_from(&h, RangeOutcome::Nothing);
        range.parts_from(&a, 2);
        range.nothing_from(&c, RangeOutcome::Nothing);
    }

    // The same with two peers: the peer that brings the parts is not
    // asked on because the only other peer has no room. That peer is
    // asked over its limit, once; after that the first is asked on,
    // until the turns can begin anew.
    #[test]
    fn a_peer_without_room_is_asked_before_the_peer_that_brings_parts_is_asked_on() {
        let [a, h] = [peer_of(1), peer_of(2)];
        let mut range = Dripped::among(vec![a.clone(), h.clone()]);
        fill(&mut range, &h);

        range.parts_from(&a, 2);
        range.nothing_from(&h, RangeOutcome::Nothing);
        // It was asked, and has no room: nobody else can be.
        range.parts_from(&a, 4);
    }

    // The request is over the limit only where the range would be asked
    // of a peer a second time in its stead. A range that was asked of
    // nobody, or whose other peers all said that they hold nothing,
    // waits for room like any other: it is idle when the room is there.
    #[test]
    fn a_range_that_no_peer_would_be_asked_for_again_waits_for_room() {
        let [h, c] = [peer_of(1), peer_of(2)];
        let mut range = Dripped::among(vec![h.clone(), c.clone()]);
        let limits = range.limits;
        fill(&mut range, &h);

        range.nothing_from(&c, RangeOutcome::Nothing);
        let ranges = [sought(stream(), &[(0, 9)])];
        let sweep = look(&mut range.requester, &ranges, 1, &limits, &range.peers);
        assert!(sweep.asks.is_empty(), "{:?}", asks_of(&sweep));
        assert!(sweep.ended.is_empty(), "it waits, and is not rested");
        assert_eq!(range.requester.pending_at(&h), limits.per_peer);

        // The other ranges are filled by what a link brought: the peer
        // has room, and is asked.
        let filled = [sought(stream_of(7), &[]), sought(stream_of(8), &[])];
        range.requester.survey(&filled);
        range.nothing_from(&h, RangeOutcome::Nothing);
    }

    // So it is for a range that has no peer asked first: its turns come
    // to a peer without room before they begin anew. Here the first
    // peer brought a part late, and is not asked for the rest ahead of
    // the others.
    #[test]
    fn the_turns_of_a_range_come_to_a_peer_without_room_before_they_begin_anew() {
        let [a, h, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let mut range = Dripped::among(vec![a.clone(), h.clone(), c.clone()]);
        let limits = range.limits;
        fill(&mut range, &h);

        let (asked, sweep) = range.asked();
        assert_eq!(asked, a);
        range.now += 2;
        let part = RangeOutcome::Progress { whole: false };
        end_each_at(&mut range.requester, &sweep, part, range.now);
        range.left -= 1;
        range.nothing_from(&c, RangeOutcome::Nothing);
        // The first peer could be asked again. The peer without room
        // comes before it.
        let (asked, _) = range.asked();
        assert_eq!(asked, h);
        assert_eq!(range.requester.pending_at(&h), limits.per_peer + 1);
    }

    // A peer that said it holds nothing of a range is not asked for it
    // again until the range made progress, with room or without. Here
    // the allowance of the stream covers no answer of the other two, so
    // the turns go round them; the peer without room is asked once, over
    // its limit, and not a second time when the turns have begun anew.
    #[test]
    fn a_peer_that_holds_nothing_of_a_range_is_not_asked_over_its_limit_again() {
        let [h, c, d] = [peer_of(1), peer_of(2), peer_of(3)];
        let mut range = Dripped::among(vec![h.clone(), c.clone(), d.clone()]);
        fill(&mut range, &h);

        range.nothing_from(&c, RangeOutcome::Later);
        range.nothing_from(&d, RangeOutcome::Later);
        range.nothing_from(&h, RangeOutcome::Nothing);
        // The turns begin anew, and come to the two with room.
        range.nothing_from(&c, RangeOutcome::Later);
        range.nothing_from(&d, RangeOutcome::Later);
        // The third was not asked since they began anew, and lacks
        // only room; it said that it holds nothing.
        range.nothing_from(&c, RangeOutcome::Later);
    }

    // A peer that said `Busy`, or that did not answer a moment ago, is
    // not asked over anything: that it cannot be asked is its own word,
    // and not the doing of the requests for other ranges. The turns of
    // the range go round the others, and come to it once it can be
    // asked, before they have come to any other twice.
    #[test]
    fn a_peer_that_said_busy_or_did_not_answer_is_passed_over_until_it_can_be_asked() {
        let [a, h, c] = [peer_of(1), peer_of(2), peer_of(3)];
        for said_busy in [true, false] {
            let mut range = Dripped::of(20, vec![a.clone(), h.clone(), c.clone()]);
            let limits = range.limits;
            if said_busy {
                range.requester.ranges_busy(&h, 1, &limits);
            } else {
                range.requester.exclude(&h, 1, &limits);
            }

            range.parts_from(&a, 2);
            range.nothing_from(&c, RangeOutcome::Nothing);
            range.parts_from(&a, 2);
            // The only peer that can be asked was: the turns begin anew.
            range.nothing_from(&c, RangeOutcome::Nothing);
            range.requester.busy_until.clear();
            range.requester.excluded.clear();
            range.parts_from(&a, 2);
            range.nothing_from(&h, RangeOutcome::Nothing);
            range.parts_from(&a, 2);
            range.nothing_from(&c, RangeOutcome::Nothing);
        }
    }

    // The row begins anew when the request after it is sent, whatever
    // becomes of that request. A peer that says `Busy` to it, whose
    // answer the stream's allowance does not cover, or whose session
    // ends, has said nothing of the range: the first peer is asked
    // again, twice, and the request after that row goes to the next
    // peer.
    #[test]
    fn a_request_after_a_row_that_ends_without_an_answer_gives_the_range_back_to_the_first_peer() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let among = || Dripped::among(vec![a.clone(), b.clone(), c.clone()]);
        let after = |range: &mut Dripped| {
            range.parts_from(&a, 2);
            range.nothing_from(&c, RangeOutcome::Nothing);
        };

        let mut range = among();
        range.parts_from(&a, 2);
        let (asked, sweep) = range.asked();
        assert_eq!(asked, b);
        let limits = range.limits;
        busy_at(&mut range.requester, &sweep, 1, &limits);
        after(&mut range);

        let mut range = among();
        range.parts_from(&a, 2);
        range.nothing_from(&b, RangeOutcome::Later);
        after(&mut range);

        let mut range = among();
        range.parts_from(&a, 2);
        let (asked, _) = range.asked();
        assert_eq!(asked, b);
        range.requester.peer_gone(&b);
        let lapses = range.requester.take_range_lapses();
        assert_eq!(lapses.len(), 1);
        assert_eq!(lapses[0].why, Lapse::SessionEnded);
        after(&mut range);
    }

    // A request after a row that comes back late and without a message
    // has cost the range the time it took, beside a peer that brings a
    // part with every answer. The row after it is two parts longer, so
    // that the next such request comes after more of the range. A
    // request that comes back at once has cost nothing, and leaves the
    // row as long as it was. A request that brings a message makes its
    // peer the one asked first, with a row of two; and so has the first
    // peer when it is asked again.
    #[test]
    fn a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let mut range = Dripped::of(40, vec![a.clone(), b.clone(), c.clone()]);
        range.parts_from(&a, 2);
        range.late_from(&b, RangeOutcome::Nothing);
        range.parts_from(&a, 4);
        range.nothing_from(&c, RangeOutcome::Nothing);
        range.parts_from(&a, 4);
        range.late_from(&b, RangeOutcome::Failed(Lapse::TimedOut));
        range.parts_from(&a, 6);
        // The third peer brings a part at once: it is asked first now.
        range.parts_from(&c, 2);
        range.parts_from(&a, 2);
        range.nothing_from(&b, RangeOutcome::Nothing);
        range.parts_from(&a, 2);
        range.nothing_from(&c, RangeOutcome::Nothing);
    }

    // Only a request in the stead of the peer asked first lengthens its
    // row. A request that went by the turns because that peer could not
    // be asked, and came back late, is time the range would have lost
    // whatever the length of a row.
    #[test]
    fn a_late_request_by_the_turns_for_want_of_the_first_peer_leaves_its_row_as_it_was() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        let mut range = Dripped::among(vec![a.clone(), b.clone(), c.clone()]);
        let limits = range.limits;
        range.part_from(&a);
        // The first peer said `Busy` to a request for another range,
        // and is asked for none for a while.
        range.requester.ranges_busy(&a, range.now, &limits);
        range.late_from(&b, RangeOutcome::Nothing);
        range.requester.busy_until.clear();
        range.parts_from(&a, 2);
        range.nothing_from(&c, RangeOutcome::Nothing);
    }

    // A `Busy` that comes late, an answer the allowance does not cover
    // that comes late, and a request that runs out lengthen the row like
    // an answer that comes late and empty: each is time the range lost.
    // A `Busy` that comes at once is none.
    #[test]
    fn every_late_end_without_a_message_lengthens_the_row() {
        let [a, b] = [peer_of(1), peer_of(2)];
        let among = || Dripped::of(20, vec![a.clone(), b.clone()]);

        let mut range = among();
        range.parts_from(&a, 2);
        range.late_from(&b, RangeOutcome::Later);
        range.parts_from(&a, 4);
        range.nothing_from(&b, RangeOutcome::Nothing);

        let mut range = among();
        range.parts_from(&a, 2);
        let (asked, sweep) = range.asked();
        assert_eq!(asked, b);
        let limits = range.limits;
        range.now += 2;
        busy_at(&mut range.requester, &sweep, range.now, &limits);
        range.requester.busy_until.clear();
        range.parts_from(&a, 4);
        range.nothing_from(&b, RangeOutcome::Nothing);

        // At once, a `Busy` is no time lost.
        let mut range = among();
        range.parts_from(&a, 2);
        let (asked, sweep) = range.asked();
        assert_eq!(asked, b);
        busy_at(&mut range.requester, &sweep, 1, &limits);
        range.requester.busy_until.clear();
        range.parts_from(&a, 2);
        range.nothing_from(&b, RangeOutcome::Nothing);

        // The same for a `Busy` the peer says to another request, which
        // is said of this one too: late, and at once.
        for (after, row) in [(2, 4), (0, 2)] {
            let mut range = among();
            range.parts_from(&a, 2);
            let (asked, _) = range.asked();
            assert_eq!(asked, b);
            range.now += after;
            range.requester.ranges_busy(&b, range.now, &limits);
            range.requester.busy_until.clear();
            range.parts_from(&a, row);
            range.nothing_from(&b, RangeOutcome::Nothing);
        }

        // A request that runs out at its peer, as the clock ends it.
        let mut range = among();
        range.parts_from(&a, 2);
        let (asked, _) = range.asked();
        assert_eq!(asked, b);
        range.now += limits.timeout_ticks;
        range.requester.expire_ranges(range.now, &limits);
        assert_eq!(range.requester.take_range_lapses().len(), 1);
        // The peer is asked for no range for a while, and the first
        // would be asked on for that alone.
        range.requester.excluded.clear();
        range.parts_from(&a, 4);
        range.nothing_from(&b, RangeOutcome::Nothing);
    }

    // While the links of an epoch still have the time a round gives them
    // to form, a pass does not end because every peer linked so far was
    // asked: the range waits, nobody is told, and the first look that
    // finds a link with a peer that was not asked asks it. When that
    // time is over and every linked peer was asked, the pass ends and
    // the range rests for `reask_ticks`, whoever links meanwhile.
    #[test]
    fn a_pass_does_not_end_with_every_linked_peer_asked_while_the_links_of_the_epoch_form() {
        let [a, b, c] = [peer_of(1), peer_of(2), peer_of(3)];
        // A request has two ticks and a round asks only the node's own
        // selections for five: the links have seven ticks. A range rests
        // forty once every peer was asked.
        let limits = AskLimits::of(&RecoveryConfig {
            request_timeout_ticks: 2,
            retry_ticks: 3,
            reask_ticks: 40,
            ..RecoveryConfig::default()
        });
        let ranges = [sought(stream(), &[(0, 9)])];
        let first = Picks(vec![a.clone()]);
        let two = Picks(vec![a.clone(), b.clone()]);
        let three = Picks(vec![a.clone(), b.clone(), c.clone()]);
        let mut requester = Requester::default();
        requester.begin_epoch(&BTreeSet::from([topic(1)]), 100, &no_keys());

        // The first link forms, and its peer has nothing. The pass does
        // not end with it.
        let sweep = look(&mut requester, &ranges, 101, &limits, &first);
        assert_eq!(asks_of(&sweep), [(a.clone(), 0, 9)]);
        end_each_at(&mut requester, &sweep, RangeOutcome::Nothing, 101);
        let sweep = look(&mut requester, &ranges, 101, &limits, &first);
        assert!(sweep.asks.is_empty());
        assert!(sweep.ended.is_empty(), "the links are still forming");
        // A second forms a tick later, and its peer is asked at once.
        let sweep = look(&mut requester, &ranges, 102, &limits, &two);
        assert_eq!(asks_of(&sweep), [(b.clone(), 0, 9)], "and not the first");
        assert!(sweep.ended.is_empty());
        end_each_at(&mut requester, &sweep, RangeOutcome::Nothing, 102);
        for now in 102..107 {
            let sweep = look(&mut requester, &ranges, now, &limits, &two);
            assert!(sweep.asks.is_empty(), "tick {now}");
            assert!(sweep.ended.is_empty(), "tick {now}: not told yet");
        }

        // The links have had their time, and every peer was asked: the
        // pass ends, and the range rests for `reask_ticks`.
        let sweep = look(&mut requester, &ranges, 107, &limits, &two);
        assert!(sweep.asks.is_empty());
        let ended: Vec<(UnrecoverableReason, bool)> = sweep
            .ended
            .iter()
            .map(|ended| (ended.reason, ended.first))
            .collect();
        assert_eq!(ended, [(UnrecoverableReason::NoPeerHadIt, true)]);
        for now in 108..147 {
            let sweep = look(&mut requester, &ranges, now, &limits, &three);
            assert!(sweep.asks.is_empty(), "tick {now}");
            assert!(sweep.ended.is_empty(), "tick {now}: told once");
        }
        let sweep = look(&mut requester, &ranges, 147, &limits, &three);
        assert_eq!(asks_of(&sweep), [(c, 0, 9)], "the turns go on");
    }

    // As many linked peers as make a pass, all of them asked, do not end
    // one either while the links of the epoch form: every linked peer
    // was asked, and whoever linked so far is not every peer. When
    // another links, three peers were asked without a message of the
    // range and one is left: the pass ends as a pass of three does, and
    // the pass after its rest asks the peer that was not asked.
    #[test]
    fn three_linked_peers_all_asked_do_not_end_a_pass_while_the_links_form() {
        let [a, b, c, d] = [peer_of(1), peer_of(2), peer_of(3), peer_of(4)];
        let three = Picks(vec![a.clone(), b.clone(), c.clone()]);
        let four = Picks(vec![a.clone(), b.clone(), c.clone(), d.clone()]);
        // The links have seven ticks, and a pass of three rests three.
        let limits = short();
        let ranges = [sought(stream(), &[(0, 9)])];
        let mut requester = Requester::default();
        for peer in [&a, &b, &c] {
            let sweep = look(&mut requester, &ranges, 1, &limits, &three);
            assert_eq!(asks_of(&sweep), [(peer.clone(), 0, 9)]);
            assert!(sweep.ended.is_empty());
            end_each_at(&mut requester, &sweep, RangeOutcome::Nothing, 1);
        }
        for now in 1..3 {
            let sweep = look(&mut requester, &ranges, now, &limits, &three);
            assert!(sweep.asks.is_empty(), "tick {now}");
            assert!(sweep.ended.is_empty(), "tick {now}: the links form");
        }

        let sweep = look(&mut requester, &ranges, 3, &limits, &four);
        assert!(sweep.asks.is_empty(), "three peers make a pass");
        let ended: Vec<bool> = sweep.ended.iter().map(|ended| ended.first).collect();
        assert_eq!(ended, [true]);
        for now in 4..6 {
            let sweep = look(&mut requester, &ranges, now, &limits, &four);
            assert!(sweep.asks.is_empty(), "tick {now}: the range rests");
        }
        let sweep = look(&mut requester, &ranges, 6, &limits, &four);
        assert_eq!(asks_of(&sweep), [(d, 0, 9)]);
    }

    // A range whose pass ended without it is from then on the youngest of
    // its stream: when it is asked for again, the ranges nobody was asked
    // for yet come before it.
    #[test]
    fn a_range_whose_pass_ended_goes_behind_the_other_ranges_of_its_stream() {
        let peers = Picks((1..=4).map(peer_of).collect());
        let limits = AskLimits::of(&RecoveryConfig {
            request_timeout_ticks: 2,
            retry_ticks: 3,
            reask_ticks: 5,
            max_inflight_total: 1,
            ..RecoveryConfig::default()
        });
        let ranges = [sought(stream(), &[(0, 3), (5, 5)])];
        let mut requester = Requester::default();
        // The higher range is the older, and has the one request there
        // may be: three peers have nothing of it.
        for _ in 0..3 {
            let sweep = look(&mut requester, &ranges, 1, &limits, &peers);
            assert_eq!(sweep.asks[0].1.first, 5);
            end_each(&mut requester, &sweep, RangeOutcome::Nothing);
        }
        // Its pass ends, and the lower range is asked for: two peers have
        // nothing of that one when the rest of the higher is over.
        let sweep = look(&mut requester, &ranges, 1, &limits, &peers);
        assert_eq!(sweep.ended.len(), 1);
        assert_eq!(sweep.asks[0].1.first, 0);
        end_each(&mut requester, &sweep, RangeOutcome::Nothing);
        let sweep = look(&mut requester, &ranges, 1, &limits, &peers);
        assert_eq!(sweep.asks[0].1.first, 0);
        end_each(&mut requester, &sweep, RangeOutcome::Nothing);

        // Both are to be asked for, and one request may be made.
        let sweep = look(&mut requester, &ranges, 4, &limits, &peers);
        assert_eq!(sweep.asks.len(), 1);
        assert_eq!(sweep.asks[0].1.first, 0, "the range that had no pass");
    }

    // The streams take turns, a request each. A range that is revealed
    // on a stream of its own behind a stock of older ranges nobody can
    // fill is asked for when every stream that waited had one turn: the
    // older ranges of those streams do not all come before it.
    #[test]
    fn a_new_stream_waits_for_one_turn_of_each_stream_and_not_for_every_older_range() {
        let peers = Picks((1..=6).map(peer_of).collect());
        let limits = AskLimits::of(&RecoveryConfig::default());
        // Twenty streams, eight ranges of one position each.
        let stock: Vec<(u64, u64)> = (0..8).map(|n| (2 * n, 2 * n)).collect();
        let mut all: Vec<Sought> = (1..=20).map(|n| sought(stream_of(n), &stock)).collect();
        let mut requester = Requester::default();
        let mut sweep = look(&mut requester, &all, 1, &limits, &peers);
        assert_eq!(sweep.asks.len(), 8);
        let streams: BTreeSet<&PublisherId> = sweep
            .asks
            .iter()
            .map(|(_, request)| &request.publisher)
            .collect();
        assert_eq!(streams.len(), 8, "a request for each of eight streams");

        let fresh = stream_of(30);
        all.push(sought(fresh.clone(), &[(0, 0)]));
        let mut before = 0;
        let mut place = None;
        for _ in 0..160 {
            end_each(&mut requester, &sweep, RangeOutcome::Nothing);
            sweep = look(&mut requester, &all, 1, &limits, &peers);
            let at = sweep
                .asks
                .iter()
                .position(|(_, request)| request.publisher == fresh.publisher);
            if let Some(at) = at {
                place = Some(before + at);
                break;
            }
            before += sweep.asks.len();
        }
        assert_eq!(
            place,
            Some(20),
            "one turn of each of the twenty streams, and not behind every older range"
        );
    }

    /// A stream of topic `on`, the one numbered `n` of more than a byte
    /// can count.
    fn numbered(on: u8, n: usize) -> StreamKey {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&n.to_be_bytes());
        StreamKey {
            topic: topic(on),
            publisher: PublisherId::new(PublicKey::new(key.to_vec())),
        }
    }

    // What the bound on a look costs. Streams that wait and cannot be
    // asked about take a turn each all the same, thirty-two of them at a
    // look. Behind `n` of them on its topic a stream that can be asked
    // about is reached at look `n / 32 + 1`: the first behind 31, the
    // second behind 32, the thirty-second behind a thousand, and the
    // 2,049th behind 65,536, which is as many streams as a topic may have
    // under the default settings. A stream of another topic is reached at
    // the first look, whatever waits on this one.
    #[test]
    fn a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two() {
        let peers = Picks(vec![peer_of(1)]);
        let limits = AskLimits::of(&RecoveryConfig::default());
        let epoch = EpochIndex::new(7);
        // The look at which `wanted`, behind `before` streams of topic 1,
        // is asked about, none of which can be.
        let reached_at = |before: usize, wanted: StreamKey| {
            let mut requester = Requester::default();
            let stock: Vec<Sought> = (0..before)
                .map(|n| sought(numbered(1, n), &[(0, 0)]))
                .collect();
            requester.survey(&stock);
            requester.survey(&[sought(wanted.clone(), &[(0, 0)])]);
            let mut leave = |stream: &StreamKey| all_if(*stream == wanted);
            (1..=before / LOOK_SPAN + 2)
                .find(|_| {
                    let sweep = requester.ask_ranges(1, epoch, &limits, &peers, &mut leave);
                    !sweep.asks.is_empty()
                })
                .expect("asked within the looks the count gives, and one more")
        };
        let behind = |before| reached_at(before, numbered(1, usize::MAX));
        assert_eq!(LOOK_SPAN, 32);
        assert_eq!(behind(31), 1);
        assert_eq!(behind(32), 2);
        assert_eq!(behind(1_000), 32);
        for before in [0, 63, 64, 999] {
            assert_eq!(behind(before), before / LOOK_SPAN + 1, "{before}");
        }
        // Behind as many as a topic may have streams by default: the
        // number the documentation gives.
        let most = RecoveryConfig::default().max_streams_per_topic;
        assert_eq!(most, 65_536);
        assert_eq!(behind(most), 2_049);
        assert_eq!(reached_at(most, numbered(2, 0)), 1);
    }

    // The topics take turns: what one of them has to ask for does not
    // come before what another has.
    #[test]
    fn a_topic_with_much_to_ask_for_takes_every_other_turn() {
        let peers = Picks((1..=8).map(peer_of).collect());
        let limits = AskLimits::of(&RecoveryConfig::default());
        let mut requester = Requester::default();
        let mut all: Vec<Sought> = (0..100)
            .map(|n| sought(numbered(1, n), &[(0, 0)]))
            .collect();
        all.extend((0..3).map(|n| sought(numbered(2, n), &[(0, 0)])));
        let sweep = look(&mut requester, &all, 1, &limits, &peers);
        let on_topic_2: Vec<bool> = sweep
            .asks
            .iter()
            .map(|(_, request)| request.topic == topic(2))
            .collect();
        let expected = [false, true, false, true, false, true, false, false];
        assert_eq!(on_topic_2, expected);
    }

    // Where nothing may be asked for on a topic, the look is done with
    // it, and its streams keep their turns: whichever was first is first
    // when the topic has something left again.
    #[test]
    fn a_topic_without_anything_left_keeps_the_turns_of_its_streams() {
        use std::cell::RefCell;

        let peers = Picks(vec![peer_of(1)]);
        let limits = short();
        let epoch = EpochIndex::new(7);
        let mut requester = Requester::default();
        let all: Vec<Sought> = [(1, 1), (1, 2), (2, 1)]
            .map(|(on, n)| sought(numbered(on, n), &[(0, 0)]))
            .to_vec();
        requester.survey(&all);
        let consulted = RefCell::new(Vec::new());
        let mut spent = |stream: &StreamKey| {
            consulted.borrow_mut().push(stream.clone());
            Leave::NotTopic
        };
        for _ in 0..3 {
            let sweep = requester.ask_ranges(1, epoch, &limits, &peers, &mut spent);
            assert!(sweep.asks.is_empty());
        }
        let consulted = consulted.into_inner();
        assert_eq!(consulted.len(), 6);
        for look in consulted.chunks(2) {
            assert_eq!(look, [numbered(1, 1), numbered(2, 1)]);
        }
    }

    /// The budgets of the topics, open ones under the default settings.
    /// None of them has anything taken from it at first, and a message of
    /// any publisher counts for 65,792 bytes at the most.
    struct Budgets {
        rates: TopicRates,
        topics: BTreeMap<TopicId, TopicBudget>,
    }

    impl Budgets {
        fn whole(topics: &[u8]) -> Self {
            let whole = RecoveryConfig::default().topic_budget();
            let rates = TopicRates::of(whole, Publishers::Open);
            Self {
                topics: topics
                    .iter()
                    .map(|n| (topic(*n), TopicBudget::full(1, &rates)))
                    .collect(),
                rates,
            }
        }
    }

    impl Allowances for Budgets {
        fn leave(&self, stream: &StreamKey) -> Leave {
            self.topics[&stream.topic].leave(1, &self.rates, &stream.publisher, 65_792)
        }

        fn hold(&mut self, stream: &StreamKey, bytes: u64) -> Held {
            self.topics
                .get_mut(&stream.topic)
                .expect("a budget for each topic")
                .hold(1, &self.rates, &stream.publisher, bytes)
        }
    }

    // A request names no more than the budget of its topic covers, and
    // takes what its answer may count for: sixty-four messages count for
    // no more than the largest answer. The next request on the topic finds
    // the rest of it, and one on another topic a budget of its own.
    #[test]
    fn a_request_takes_what_its_answer_may_count_for_from_the_budget_of_its_topic() {
        let peers = Picks((1..=4).map(peer_of).collect());
        let limits = AskLimits::of(&RecoveryConfig::default());
        let mut budgets = Budgets::whole(&[1, 2]);
        let mut requester = Requester::default();
        let all: Vec<Sought> = [(1, 1), (1, 2), (1, 3), (1, 4), (2, 1)]
            .map(|(on, n)| sought(numbered(on, n), &[(0, 99)]))
            .to_vec();
        requester.survey(&all);
        let sweep = requester.ask_ranges(1, EpochIndex::new(7), &limits, &peers, &mut budgets);
        let asked: Vec<(TopicId, PublisherId, u64, u64)> = sweep
            .asks
            .iter()
            .map(|(_, request)| {
                let RangeRequest {
                    topic, publisher, ..
                } = request.clone();
                (topic, publisher, request.first, request.last)
            })
            .collect();
        let request = |on, n, first| {
            let StreamKey { topic, publisher } = numbered(on, n);
            (topic, publisher, first, 99)
        };
        // Of topic 1 the node may ask for 294,912 bytes of its own and
        // 524,288 of the upper half of the budget: for two of the largest
        // answers, for three messages of the 229,376 that are left, and
        // for one on the word of what is the fourth publisher's own.
        assert_eq!(
            asked,
            [
                request(1, 1, 36),
                request(2, 1, 36),
                request(1, 2, 36),
                request(1, 3, 97),
                request(1, 4, 99),
            ]
        );
        let held: Vec<u64> = sweep
            .asks
            .iter()
            .map(|(peer, request)| {
                requester
                    .take_range(peer, request.request_id)
                    .expect("pending at its peer")
                    .held
                    .bytes()
            })
            .collect();
        assert_eq!(
            held,
            [
                LARGEST_ANSWER_BYTES,
                LARGEST_ANSWER_BYTES,
                LARGEST_ANSWER_BYTES,
                3 * 65_792,
                65_792,
            ]
        );
        // They were taken as answered: what becomes of the rest is said
        // with the answers.
        assert!(requester.take_released().is_empty());
    }

    // What a request took goes back once when it ends without an answer,
    // whatever ended it.
    #[test]
    fn what_a_request_took_goes_back_when_it_ends_without_an_answer() {
        type End = fn(&mut Requester, &PeerId, &AskLimits, &Picks);
        let ends: [(&str, End); 6] = [
            ("its time is over", |requester, _, limits, peers| {
                requester.tick(11, EpochIndex::new(7), limits, &no_keys(), peers);
            }),
            ("the session ended", |requester, peer, _, _| {
                requester.peer_gone(peer);
            }),
            ("the peer is busy", |requester, peer, limits, _| {
                requester.ranges_busy(peer, 2, limits);
            }),
            ("the range is gone", |requester, _, _, _| {
                requester.survey(&[sought(stream(), &[])]);
            }),
            ("an epoch install", |requester, _, _, _| {
                requester.begin_epoch(&BTreeSet::from([topic(1)]), 2, &no_keys());
            }),
            ("the node is in no epoch", |requester, _, _, _| {
                requester.stop();
            }),
        ];
        let peers = Picks(vec![peer_of(1)]);
        let limits = AskLimits::of(&RecoveryConfig::default());
        for (what, end) in ends {
            let mut budgets = Budgets::whole(&[1]);
            let mut requester = Requester::default();
            requester.survey(&[sought(stream(), &[(0, 99)])]);
            let epoch = EpochIndex::new(7);
            let sweep = requester.ask_ranges(1, epoch, &limits, &peers, &mut budgets);
            assert_eq!(asks_of(&sweep), [(peer_of(1), 36, 99)]);
            assert!(requester.take_released().is_empty(), "{what}: it is out");

            end(&mut requester, &peer_of(1), &limits, &peers);
            assert_eq!(requester.asking.len(), 0, "{what}");
            let released: Vec<(StreamKey, u64)> = requester
                .take_released()
                .into_iter()
                .map(|(stream, held)| (stream, held.bytes()))
                .collect();
            assert_eq!(released, [(stream(), LARGEST_ANSWER_BYTES)], "{what}");
            assert!(requester.take_released().is_empty(), "{what}: once");
        }
    }

    // The bound on a look holds for the passes it ends. A stream whose
    // range went to rest at its turn has left the line, and the look
    // goes on to the streams behind it; its turn brought no request all
    // the same, and a look has thirty-two of those. Of forty streams
    // whose passes end at one tick the look of that tick ends thirty-two
    // and the next the other eight. The seventh tick is the one at which
    // the links of the epoch have had their time under these settings.
    #[test]
    fn a_look_ends_the_passes_of_thirty_two_streams_and_the_next_look_the_rest() {
        let peers = Picks(vec![peer_of(1)]);
        // Eight streams more than a look turns to in vain.
        let streams = u8::try_from(LOOK_SPAN + 8).expect("forty");
        // The one peer may have a request for every stream at once.
        let limits = AskLimits::of(&RecoveryConfig {
            request_timeout_ticks: 2,
            retry_ticks: 3,
            reask_ticks: 5,
            max_inflight_total: streams,
            max_inflight_per_peer: streams,
            ..RecoveryConfig::default()
        });
        let all: Vec<Sought> = (1..=streams)
            .map(|n| sought(stream_of(n), &[(0, 0)]))
            .collect();
        let mut requester = Requester::default();
        // While the links form no pass ends: each range is asked for,
        // the peer has nothing of any, and all of them wait.
        let sweep = look(&mut requester, &all, 1, &limits, &peers);
        assert_eq!(sweep.asks.len(), usize::from(streams));
        end_each_at(&mut requester, &sweep, RangeOutcome::Nothing, 1);
        let sweep = look(&mut requester, &all, 6, &limits, &peers);
        assert!(sweep.asks.is_empty());
        assert!(sweep.ended.is_empty(), "the links are still forming");

        let sweep = look(&mut requester, &all, 7, &limits, &peers);
        assert_eq!(sweep.ended.len(), 32);
        let rest = look(&mut requester, &all, 7, &limits, &peers);
        assert_eq!(rest.ended.len(), 8);
        let ended: BTreeSet<&StreamKey> = sweep
            .ended
            .iter()
            .chain(&rest.ended)
            .map(|ended| &ended.stream)
            .collect();
        assert_eq!(ended.len(), usize::from(streams), "each stream once");
        let none = look(&mut requester, &all, 7, &limits, &peers);
        assert!(none.ended.is_empty());
    }

    // A look goes on to the streams that wait when the pass of a stream
    // before them ended and that stream left the line: the ranges of two
    // streams whose passes end at one tick are both ended by the look of
    // that tick. The seventh tick is the one at which the links of the
    // epoch have had their time under these settings.
    #[test]
    fn a_look_comes_to_the_stream_behind_one_whose_range_went_to_rest() {
        let peers = Picks(vec![peer_of(1)]);
        let limits = short();
        let both = [
            sought(stream_of(1), &[(0, 0)]),
            sought(stream_of(2), &[(0, 0)]),
        ];
        let mut requester = Requester::default();
        let sweep = look(&mut requester, &both, 7, &limits, &peers);
        assert_eq!(sweep.asks.len(), 2, "the one peer has room for both");
        end_each(&mut requester, &sweep, RangeOutcome::Nothing);

        let sweep = look(&mut requester, &both, 7, &limits, &peers);
        let ended: BTreeSet<&StreamKey> = sweep.ended.iter().map(|ended| &ended.stream).collect();
        assert_eq!(ended.len(), 2, "the pass of each ended at this look");
        assert_eq!(sweep.ended.len(), 2);
    }

    // A look at the ranges turns to a bounded number of streams that it
    // cannot ask about, however many wait. The streams it turned to go
    // to the end of the line, so the looks that follow come to every
    // stream, and to one that can be asked about among them.
    #[test]
    fn a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each() {
        use std::cell::RefCell;

        let peers = Picks(vec![peer_of(1)]);
        let limits = AskLimits::of(&RecoveryConfig::default());
        let epoch = EpochIndex::new(7);
        let all: Vec<Sought> = (1..=200).map(|n| sought(stream_of(n), &[(0, 0)])).collect();
        let mut requester = Requester::default();
        requester.survey(&all);

        // No stream's allowance covers a message.
        let consulted = RefCell::new(Vec::new());
        let mut none_ready = |stream: &StreamKey| {
            consulted.borrow_mut().push(stream.clone());
            all_if(false)
        };
        let sweep = requester.ask_ranges(1, epoch, &limits, &peers, &mut none_ready);
        assert!(sweep.asks.is_empty());
        assert_eq!(consulted.borrow().len(), LOOK_SPAN);
        for _ in 0..6 {
            requester.ask_ranges(1, epoch, &limits, &peers, &mut none_ready);
        }
        let consulted = consulted.into_inner();
        assert_eq!(consulted.len(), 7 * LOOK_SPAN);
        let each_once: BTreeSet<&StreamKey> = consulted[..200].iter().collect();
        assert_eq!(
            each_once.len(),
            200,
            "every stream before any a second time"
        );

        // One stream can be asked about, far down the line.
        let wanted = consulted[150].clone();
        let mut one_ready = |stream: &StreamKey| all_if(*stream == wanted);
        let looks = (1..=7)
            .find(|_| {
                let sweep = requester.ask_ranges(1, epoch, &limits, &peers, &mut one_ready);
                !sweep.asks.is_empty()
            })
            .expect("asked within seven looks");
        assert!(looks > 1, "not at the first look: it was far down the line");
    }
}
