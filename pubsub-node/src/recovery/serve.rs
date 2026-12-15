//! Serving the recovery exchange: what a node answers from its store, and
//! the allowance a peer draws on when it asks.
//!
//! # The allowance
//!
//! A request is two or three small items and its answer may be a quarter
//! of a megabyte, so a node meters what it serves. Every request a node
//! answers is charged [`REQUEST_COST_BYTES`], whatever the answer, and
//! the bytes of the messages it is answered with, against two
//! allowances:
//!
//! - the **peer's**, one for each peer that asked in the epoch. It starts
//!   full, at `serve_peer_capacity_bytes`, and regains
//!   `serve_peer_refill_bytes` per tick;
//! - the **node's**, `serve_global_capacity_bytes` regaining
//!   `serve_global_refill_bytes` per tick, in two halves that are kept
//!   apart ([`PeerClass`]): one for the peers the node selected itself,
//!   one for the peers it admitted. The peers a node admits are whoever
//!   asked first, and an adversary can be all of them; the peers it
//!   selects are drawn by its own secret. Kept apart, admitted peers
//!   that use up their half take nothing from what the node serves the
//!   peers it chose.
//!
//! A request that finds either allowance below the cost of a request is
//! answered `Busy`, once per peer and tick, and after that not at all
//! until the next tick. Otherwise the answer is built within what the
//! two allowances and [`MAX_RESPONSE_BYTES`] leave. If that does not
//! cover the first message of the answer, the answer is `Busy` as well,
//! and the request, which was looked up, stays charged. A peer is told
//! `Busy` once in a tick, whichever of the two it is for
//! ([`ServeBudget::tell_busy`]): what would be a second one is not sent.
//!
//! The allowances are those of one epoch: an install clears them
//! ([`ServeBudget::clear`]), the links having been cleared with it. The
//! peers that have an allowance are peers that held a link in the epoch,
//! which the node's own selections and its admission budget bound, so
//! the record of them is bounded too. A peer's allowance outlasts its
//! link: a peer that ends a link and asks for it again finds the
//! allowance as it left it.
//!
//! # The answers
//!
//! [`serve_range`] and [`serve_heads`] read the store and change nothing.
//! Both hold to the limits of the exchange whatever they are asked and
//! whatever allowance they are given.
//!
//! # The work of an answer
//!
//! The allowance is counted in bytes, and what a request costs the node
//! is bounded beside it: a range request has the node look at
//! [`MAX_RUN_MESSAGES`] positions of one stream at most, and a catch-up
//! request at [`MAX_HEAD_STREAMS_EXAMINED`] streams of its topic, though
//! the node may hold many more of publishers it does not serve. A peer
//! has the node do more only by a further request, each of which is
//! charged.

use std::collections::BTreeMap;

use super::store::MessageStore;
use super::types::{StreamKey, Tick};
use super::wire::{
    embedded_size, CatchUpRequest, CatchUpResponse, RangeRequest, RangeResponse, ResponseStatus,
};
use super::{
    RecoveryConfig, MAX_HEAD_PUBLISHERS, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES, REQUEST_COST_BYTES,
};
use crate::message::SignedMessage;
use crate::peer::PeerId;

/// The most bytes of messages in one response, as an allowance is counted.
const RESPONSE_BYTES: u64 = MAX_RESPONSE_BYTES as u64;

/// The most streams the node looks at to answer one catch-up request,
/// whether they end up in the page or are passed over.
///
/// A request costs its sender [`REQUEST_COST_BYTES`] of allowance, and
/// the streams a node holds of publishers it would not serve cost the
/// sender nothing. Without this bound one request could have the node
/// walk every stream of the topic, as many as `max_streams_per_topic`,
/// and the allowance in bytes would not bound the work a peer can draw.
/// The node's own limit and no part of the exchange: a requester sees it
/// only as a partial page that may hold fewer publishers than a page may,
/// or none.
pub(crate) const MAX_HEAD_STREAMS_EXAMINED: usize = 4 * MAX_HEAD_PUBLISHERS;

/// The four serving settings of [`RecoveryConfig`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ServeLimits {
    /// The most a peer's allowance holds, in bytes.
    pub(crate) peer_capacity: u64,
    /// What a peer's allowance regains per tick.
    pub(crate) peer_refill: u64,
    /// The most the node's allowance holds, both halves together.
    pub(crate) global_capacity: u64,
    /// What the node's allowance regains per tick, both halves together.
    pub(crate) global_refill: u64,
}

impl ServeLimits {
    /// The limits the recovery settings state.
    pub(crate) const fn of(config: &RecoveryConfig) -> Self {
        Self {
            peer_capacity: config.serve_peer_capacity_bytes,
            peer_refill: config.serve_peer_refill_bytes,
            global_capacity: config.serve_global_capacity_bytes,
            global_refill: config.serve_global_refill_bytes,
        }
    }

    /// The capacity and the refill of one half of the node's allowance.
    /// An odd byte goes to the half of the peers the node selected.
    const fn half(&self, class: PeerClass) -> (u64, u64) {
        let (capacity, refill) = (self.global_capacity / 2, self.global_refill / 2);
        match class {
            PeerClass::Admitted => (capacity, refill),
            PeerClass::Selected => (self.global_capacity - capacity, self.global_refill - refill),
        }
    }
}

/// How a peer came to hold its link with the node, which decides the half
/// of the node's allowance it draws on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerClass {
    /// The node selected the peer itself on the request's topic.
    Selected,
    /// The node admitted the peer, which asked for the link.
    Admitted,
}

/// What [`ServeBudget::admit`] makes of a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Charge {
    /// The request was charged. Its answer may carry up to this many
    /// bytes of messages.
    Allowance(u64),
    /// An allowance does not cover a request now. The peer is told so.
    Busy,
    /// An allowance does not cover a request now, and the peer was told
    /// `Busy` in this tick already. Nothing is sent.
    Silent,
}

/// An allowance in bytes that regains a fixed amount per tick, up to a
/// capacity.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    /// The bytes left.
    level: u64,
    /// The tick up to which the level was brought.
    refilled_at: Tick,
}

impl Bucket {
    const fn full(capacity: u64, now: Tick) -> Self {
        Self {
            level: capacity,
            refilled_at: now,
        }
    }

    /// Bring the level up to `now`. A tick that is not after the last one
    /// changes nothing.
    fn refill(&mut self, now: Tick, capacity: u64, refill: u64) {
        let elapsed = now.saturating_sub(self.refilled_at);
        self.level = self
            .level
            .saturating_add(elapsed.saturating_mul(refill))
            .min(capacity);
        self.refilled_at = self.refilled_at.max(now);
    }

    fn take(&mut self, bytes: u64) {
        self.level = self.level.saturating_sub(bytes);
    }
}

/// One peer's allowance.
#[derive(Clone, Copy, Debug)]
struct PeerBucket {
    bucket: Bucket,
    /// The tick in which the peer was last told `Busy`.
    busy_sent_at: Option<Tick>,
}

impl PeerBucket {
    /// Whether the peer may be told `Busy` at the tick `now`: it was not
    /// in this tick. If so, it now was.
    fn tell_busy(&mut self, now: Tick) -> bool {
        if self.busy_sent_at == Some(now) {
            return false;
        }
        self.busy_sent_at = Some(now);
        true
    }
}

/// What the node may still serve: the allowance of each peer that asked in
/// this epoch, and the node's own in its two halves.
#[derive(Debug)]
pub(crate) struct ServeBudget {
    limits: ServeLimits,
    per_peer: BTreeMap<PeerId, PeerBucket>,
    /// The half of the node's allowance for the peers it selected.
    selected: Bucket,
    /// The half for the peers it admitted.
    admitted: Bucket,
}

impl ServeBudget {
    /// A budget with every allowance full.
    pub(crate) fn new(limits: ServeLimits) -> Self {
        Self {
            limits,
            per_peer: BTreeMap::new(),
            selected: Bucket::full(limits.half(PeerClass::Selected).0, 0),
            admitted: Bucket::full(limits.half(PeerClass::Admitted).0, 0),
        }
    }

    fn half_mut(&mut self, class: PeerClass) -> &mut Bucket {
        match class {
            PeerClass::Selected => &mut self.selected,
            PeerClass::Admitted => &mut self.admitted,
        }
    }

    /// Charge a request of `peer` at the tick `now`.
    ///
    /// Both allowances the request draws on, the peer's and the half of
    /// the node's that `class` names, are first brought up to `now`; a
    /// peer that has not asked in this epoch has a full one. If either is
    /// below [`REQUEST_COST_BYTES`] nothing is charged: the peer is told
    /// `Busy` if it was not in this tick, and is not answered if it was.
    /// Otherwise the cost is taken from both, and the answer may carry
    /// what the lower of the two leaves, at most [`MAX_RESPONSE_BYTES`].
    pub(crate) fn admit(&mut self, peer: &PeerId, class: PeerClass, now: Tick) -> Charge {
        let limits = self.limits;
        let (capacity, refill) = limits.half(class);
        let half = self.half_mut(class);
        half.refill(now, capacity, refill);
        let half_level = half.level;

        let entry = self.per_peer.entry(peer.clone()).or_insert(PeerBucket {
            bucket: Bucket::full(limits.peer_capacity, now),
            busy_sent_at: None,
        });
        entry
            .bucket
            .refill(now, limits.peer_capacity, limits.peer_refill);
        if entry.bucket.level < REQUEST_COST_BYTES || half_level < REQUEST_COST_BYTES {
            return if entry.tell_busy(now) {
                Charge::Busy
            } else {
                Charge::Silent
            };
        }
        entry.bucket.take(REQUEST_COST_BYTES);
        let peer_level = entry.bucket.level;
        let half = self.half_mut(class);
        half.take(REQUEST_COST_BYTES);
        Charge::Allowance(peer_level.min(half.level).min(RESPONSE_BYTES))
    }

    /// Whether `peer` may be told `Busy` at the tick `now` for a request
    /// that was charged and whose answer its allowance does not cover: it
    /// was not told `Busy` in this tick, for a request or for an answer.
    /// If so, it now was.
    pub(crate) fn tell_busy(&mut self, peer: &PeerId, now: Tick) -> bool {
        // A peer without an allowance had no request charged, and there
        // is nothing to remember it by.
        self.per_peer
            .get_mut(peer)
            .is_none_or(|entry| entry.tell_busy(now))
    }

    /// Take the bytes of an answer from the two allowances its request
    /// was charged against.
    pub(crate) fn spend(&mut self, peer: &PeerId, class: PeerClass, bytes: u64) {
        if let Some(entry) = self.per_peer.get_mut(peer) {
            entry.bucket.take(bytes);
        }
        self.half_mut(class).take(bytes);
    }

    /// Begin an epoch at the tick `now`: no peer has asked, and both
    /// halves of the node's allowance are full.
    pub(crate) fn clear(&mut self, now: Tick) {
        self.per_peer.clear();
        self.selected = Bucket::full(self.limits.half(PeerClass::Selected).0, now);
        self.admitted = Bucket::full(self.limits.half(PeerClass::Admitted).0, now);
    }

    /// What `peer`'s allowance holds, as it was last brought up to date;
    /// `None` for a peer that has not asked in this epoch.
    #[cfg(test)]
    pub(crate) fn peer_level(&self, peer: &PeerId) -> Option<u64> {
        self.per_peer.get(peer).map(|entry| entry.bucket.level)
    }

    /// What a half of the node's allowance holds, as it was last brought
    /// up to date.
    #[cfg(test)]
    pub(crate) fn half_level(&self, class: PeerClass) -> u64 {
        match class {
            PeerClass::Selected => self.selected.level,
            PeerClass::Admitted => self.admitted.level,
        }
    }
}

/// What the messages of a response count for together.
fn sizes<'a>(messages: impl IntoIterator<Item = &'a SignedMessage>) -> u64 {
    messages
        .into_iter()
        .map(embedded_size)
        .fold(0, u64::saturating_add)
}

/// What a range response counts for: the bytes of its messages.
pub(crate) fn range_response_bytes(response: &RangeResponse) -> u64 {
    sizes(response.run.iter().chain(&response.conflicts))
}

/// What a catch-up response counts for: the bytes of its messages.
pub(crate) fn catch_up_response_bytes(response: &CatchUpResponse) -> u64 {
    sizes(&response.heads)
}

/// Answer a range request from the store, within `allowance` bytes of
/// messages.
///
/// 1. The run ends at the highest sequence number of the range at which
///    a body is held. There is none: `Empty`.
/// 2. Its last member is the body accepted first there; a second body
///    held there is a conflict. If the allowance does not cover them:
///    `Busy`, with nothing.
/// 3. The run grows downwards one sequence number at a time, to the
///    first of the range at most. The next member is the body held
///    there whose hash the run's lowest member names as its parent; a
///    second body held there is a conflict. The run stops where there is
///    no such body, a position without a body or a break in the chain,
///    and where the member and its conflict would not fit the allowance
///    or the run would exceed [`MAX_RUN_MESSAGES`].
/// 4. The run and the conflicts are in ascending order of their sequence
///    numbers. The response is `Complete` if the run covers the range
///    from its first to its last sequence number, and `Partial` if not.
///
/// So a run is consecutive and parent-linked, holds one message per
/// sequence number, and a conflict always stands beside a member of the
/// run. The function does not check the request: a range longer than a
/// request may name is answered with a run of at most
/// [`MAX_RUN_MESSAGES`], and a reversed one with `Empty`.
pub(crate) fn serve_range(
    store: &MessageStore,
    request: &RangeRequest,
    allowance: u64,
) -> RangeResponse {
    let allowance = allowance.min(RESPONSE_BYTES);
    let without = |status| RangeResponse::without_messages(request.request_id, status);
    let stream = StreamKey {
        topic: request.topic.clone(),
        publisher: request.publisher.clone(),
    };
    let Some(top) = store
        .highest_held(&stream, request.last)
        .filter(|top| *top >= request.first)
    else {
        return without(ResponseStatus::Empty);
    };
    let held = store.slot_bodies(&stream, top);
    let Some(((_, last), others)) = held.split_first() else {
        return without(ResponseStatus::Empty);
    };
    let mut spent = sizes(std::iter::once(*last).chain(others.iter().map(|(_, other)| *other)));
    if spent > allowance {
        return without(ResponseStatus::Busy);
    }

    // Both lists are built from the top down and turned round at the end.
    let mut run = vec![*last];
    let mut conflicts: Vec<&SignedMessage> = others.iter().map(|(_, other)| *other).collect();
    let mut lowest = top;
    while lowest > request.first && run.len() < MAX_RUN_MESSAGES {
        let Some(parent) = run
            .last()
            .and_then(|member| member.plain.parent_hash.as_ref())
        else {
            break;
        };
        let below = store.slot_bodies(&stream, lowest - 1);
        let Some((_, member)) = below.iter().find(|(hash, _)| *hash == parent) else {
            break;
        };
        let other = below.iter().find(|(hash, _)| *hash != parent);
        let cost = sizes(std::iter::once(*member).chain(other.map(|(_, other)| *other)));
        if spent.saturating_add(cost) > allowance {
            break;
        }
        spent = spent.saturating_add(cost);
        run.push(*member);
        conflicts.extend(other.map(|(_, other)| *other));
        lowest -= 1;
    }
    let complete = top == request.last && lowest == request.first;
    RangeResponse {
        request_id: request.request_id,
        status: if complete {
            ResponseStatus::Complete
        } else {
            ResponseStatus::Partial
        },
        run: run.into_iter().rev().cloned().collect(),
        conflicts: conflicts.into_iter().rev().cloned().collect(),
    }
}

/// Why a page of heads ended.
#[derive(Clone, Copy)]
enum PageEnd {
    /// The topic has no further stream.
    NoStreamLeft,
    /// Before a publisher the page has no room for: the allowance does
    /// not cover its bodies, or the page holds as many publishers as a
    /// response may.
    NoRoom,
    /// After as many streams as one request has the node look at.
    LookedFarEnough,
}

/// Answer a catch-up request from the store, within `allowance` bytes of
/// messages.
///
/// The publishers of the topic that have a body in the store are gone
/// through in the order of their keys, from the first above the
/// request's `after`. One for which `acceptable` says no is passed over.
/// Each of the others contributes what the store holds at its highest
/// sequence number: one body, or two, the lower hash first.
///
/// The page ends before a publisher whose bodies the allowance does not
/// cover, before the publisher that would be one more than
/// [`MAX_HEAD_PUBLISHERS`], and after [`MAX_HEAD_STREAMS_EXAMINED`]
/// streams, included or passed over. If it ended before the streams did,
/// the response is `Partial` and names the last publisher the page
/// included or passed over, from which the next page is asked: such a
/// page may hold fewer publishers than a page may, or none. If it ended
/// before its first publisher for lack of allowance it is `Busy`,
/// whatever it passed over. A page that reached the end is `Complete`, or
/// `Empty` if it holds nobody.
///
/// So one request has the node ask `acceptable` about no more than
/// [`MAX_HEAD_STREAMS_EXAMINED`] streams and read the bodies of no more
/// than [`MAX_HEAD_PUBLISHERS`] and one, whatever the store holds; and a
/// requester that asks page after page, each from where the page before
/// says, is handed every acceptable head once.
pub(crate) fn serve_heads(
    store: &MessageStore,
    request: &CatchUpRequest,
    allowance: u64,
    acceptable: &dyn Fn(&StreamKey) -> bool,
) -> CatchUpResponse {
    let allowance = allowance.min(RESPONSE_BYTES);
    let mut heads = Vec::new();
    let mut spent = 0_u64;
    let mut publishers = 0_usize;
    // The last publisher the page included or passed over.
    let mut dealt_with = None;
    let mut end = PageEnd::NoStreamLeft;
    let streams = store.streams_of_topic(&request.topic, request.after.as_ref());
    for (examined, publisher) in streams.enumerate() {
        if examined == MAX_HEAD_STREAMS_EXAMINED {
            end = PageEnd::LookedFarEnough;
            break;
        }
        let stream = StreamKey {
            topic: request.topic.clone(),
            publisher: publisher.clone(),
        };
        let top = if acceptable(&stream) {
            store.highest_held(&stream, u64::MAX)
        } else {
            None
        };
        let Some(top) = top else {
            dealt_with = Some(publisher);
            continue;
        };
        let mut held = store.slot_bodies(&stream, top);
        held.sort_by_key(|(hash, _)| *hash);
        let cost = sizes(held.iter().map(|(_, message)| *message));
        if publishers == MAX_HEAD_PUBLISHERS || spent.saturating_add(cost) > allowance {
            end = PageEnd::NoRoom;
            break;
        }
        spent = spent.saturating_add(cost);
        publishers += 1;
        heads.extend(held.into_iter().map(|(_, message)| message.clone()));
        dealt_with = Some(publisher);
    }
    let (status, next) = match (end, dealt_with) {
        (PageEnd::NoStreamLeft, _) if publishers == 0 => (ResponseStatus::Empty, None),
        (PageEnd::NoStreamLeft, _) => (ResponseStatus::Complete, None),
        (PageEnd::NoRoom, _) if publishers == 0 => (ResponseStatus::Busy, None),
        (PageEnd::NoRoom | PageEnd::LookedFarEnough, Some(last)) => {
            (ResponseStatus::Partial, Some(last.clone()))
        }
        // A page that ended early dealt with a stream, so this is not
        // reached; the answer that asks for the same page again.
        (PageEnd::NoRoom | PageEnd::LookedFarEnough, None) => (ResponseStatus::Busy, None),
    };
    CatchUpResponse {
        request_id: request.request_id,
        status,
        heads,
        next,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{
        catch_up_response_bytes, embedded_size, range_response_bytes, serve_heads, serve_range,
        Charge, PeerClass, ServeBudget, ServeLimits, MAX_HEAD_STREAMS_EXAMINED, RESPONSE_BYTES,
    };
    use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp};
    use crate::epoch::EpochIndex;
    use crate::message::{MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::peer::PeerId;
    use crate::profile::{CipProfile, DeploymentId, Profile};
    use crate::recovery::config::RecoveryConfig;
    use crate::recovery::store::MessageStore;
    use crate::recovery::types::StreamKey;
    use crate::recovery::wire::{
        CatchUpRequest, CatchUpResponse, RangeRequest, RangeResponse, ResponseStatus,
    };
    use crate::recovery::{
        MAX_HEAD_MESSAGES, MAX_HEAD_PUBLISHERS, MAX_RESPONSE_BYTES, MAX_RUN_MESSAGES,
        REQUEST_COST_BYTES,
    };
    use crate::topic::TopicId;

    // ---- fixtures ----------------------------------------------------------

    /// A message with the hash the store holds it under.
    type Held = (MessageHash, SignedMessage);

    const ID: u64 = 0x5eed;

    fn topic(n: u8) -> TopicId {
        TopicId::from_id([n; 32])
    }

    /// Publisher `n`. The keys are in the order of their numbers.
    fn publisher(n: u8) -> PublisherId {
        PublisherId::new(PublicKey::new(vec![n; 32]))
    }

    fn stream(publisher_n: u8) -> StreamKey {
        StreamKey {
            topic: topic(1),
            publisher: publisher(publisher_n),
        }
    }

    fn hash_of(plain: &PlainMessage) -> MessageHash {
        Profile::Cip(CipProfile {
            deployment: DeploymentId::from_script_hash([0xd1; DeploymentId::LEN]),
        })
        .message_hash(plain)
        .expect("the message has a CIP form")
    }

    /// A message of publisher `publisher_n` on topic `topic_n`. The
    /// signature is filler: serving reads none.
    fn message_of(
        topic_n: u8,
        publisher_n: u8,
        sequence: u64,
        parent: Option<&MessageHash>,
        payload: &[u8],
    ) -> Held {
        let plain = PlainMessage {
            scheme: crate::SignatureScheme::Ed25519,
            topic: topic(topic_n),
            publisher_id: publisher(publisher_n),
            parent_hash: parent.cloned(),
            sequence,
            timestamp: Timestamp::from_millis(1_700_000_000_000),
            payload: MessagePayload::Opaque(payload.into()),
        };
        let hash = hash_of(&plain);
        let signed = SignedMessage {
            plain,
            signature: Signature::new(vec![0xaa; 64]),
        };
        (hash, signed)
    }

    /// A message of the stream of publisher 1 on topic 1.
    fn message(sequence: u64, parent: Option<&MessageHash>, payload: &[u8]) -> Held {
        message_of(1, 1, sequence, parent, payload)
    }

    /// A chain of four messages and a fork of it from its second: `m1x`
    /// names `m0` as `m1` does, and `m2x` names `m1x`.
    struct Fork {
        m0: Held,
        m1: Held,
        m2: Held,
        m3: Held,
        m1x: Held,
        m2x: Held,
    }

    fn fork() -> Fork {
        let m0 = message(0, None, b"m0");
        let m1 = message(1, Some(&m0.0), b"m1");
        let m2 = message(2, Some(&m1.0), b"m2");
        let m3 = message(3, Some(&m2.0), b"m3");
        let m1x = message(1, Some(&m0.0), b"m1x");
        let m2x = message(2, Some(&m1x.0), b"m2");
        Fork {
            m0,
            m1,
            m2,
            m3,
            m1x,
            m2x,
        }
    }

    /// `count` messages of publisher `publisher_n` from sequence number 0,
    /// each naming the one before, with payloads of `payload_len` bytes.
    fn chain(publisher_n: u8, count: u64, payload_len: usize) -> Vec<Held> {
        let mut chain: Vec<Held> = Vec::new();
        for sequence in 0..count {
            let parent = chain.last().map(|(hash, _)| hash.clone());
            chain.push(message_of(
                1,
                publisher_n,
                sequence,
                parent.as_ref(),
                &vec![0x5a; payload_len],
            ));
        }
        chain
    }

    /// A store that holds `messages`, accepted in the order given, and is
    /// large enough that no byte bound is reached.
    fn store_of<'a>(messages: impl IntoIterator<Item = &'a Held>) -> MessageStore {
        let mut store = MessageStore::new(1 << 40, 1 << 40);
        for (hash, message) in messages {
            let evicted = store.insert(hash.clone(), message.clone(), EpochIndex::new(7), 2);
            assert!(evicted.is_empty());
        }
        store
    }

    fn bodies<'a>(messages: impl IntoIterator<Item = &'a Held>) -> Vec<SignedMessage> {
        messages
            .into_iter()
            .map(|(_, message)| message.clone())
            .collect()
    }

    fn size<'a>(messages: impl IntoIterator<Item = &'a Held>) -> u64 {
        messages
            .into_iter()
            .map(|(_, message)| embedded_size(message))
            .sum()
    }

    /// A request for the positions `first` to `last` of publisher 1.
    fn range(first: u64, last: u64) -> RangeRequest {
        RangeRequest {
            request_id: ID,
            epoch: EpochIndex::new(7),
            topic: topic(1),
            publisher: publisher(1),
            first,
            last,
        }
    }

    fn range_answer(
        status: ResponseStatus,
        run: Vec<SignedMessage>,
        conflicts: Vec<SignedMessage>,
    ) -> RangeResponse {
        RangeResponse {
            request_id: ID,
            status,
            run,
            conflicts,
        }
    }

    const ALL: u64 = u64::MAX;

    // ---- a range -----------------------------------------------------------

    #[test]
    fn a_range_the_store_holds_whole_is_complete() {
        let f = fork();
        let chain = [&f.m0, &f.m1, &f.m2, &f.m3];
        let store = store_of(chain);

        assert_eq!(
            serve_range(&store, &range(0, 3), ALL),
            range_answer(ResponseStatus::Complete, bodies(chain), Vec::new())
        );
        assert_eq!(
            serve_range(&store, &range(1, 2), ALL),
            range_answer(ResponseStatus::Complete, bodies([&f.m1, &f.m2]), Vec::new())
        );
        assert_eq!(
            serve_range(&store, &range(3, 3), ALL),
            range_answer(ResponseStatus::Complete, bodies([&f.m3]), Vec::new())
        );
    }

    #[test]
    fn a_response_carries_the_id_of_its_request() {
        let f = fork();
        let store = store_of([&f.m0]);
        for request_id in [0, 1, u64::MAX] {
            let request = RangeRequest {
                request_id,
                ..range(0, 0)
            };
            assert_eq!(serve_range(&store, &request, ALL).request_id, request_id);
            let nothing = RangeRequest {
                request_id,
                ..range(5, 6)
            };
            assert_eq!(serve_range(&store, &nothing, ALL).request_id, request_id);
            assert_eq!(serve_range(&store, &request, 0).request_id, request_id);
        }
    }

    #[test]
    fn a_range_of_which_nothing_is_held_is_empty() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1]);
        let empty = range_answer(ResponseStatus::Empty, Vec::new(), Vec::new());

        // Above everything held.
        assert_eq!(serve_range(&store, &range(2, 3), ALL), empty);
        // Another publisher, another topic.
        let other_publisher = RangeRequest {
            publisher: publisher(2),
            ..range(0, 1)
        };
        assert_eq!(serve_range(&store, &other_publisher, ALL), empty);
        let other_topic = RangeRequest {
            topic: topic(2),
            ..range(0, 1)
        };
        assert_eq!(serve_range(&store, &other_topic, ALL), empty);
        // A store that holds nothing; and no allowance makes it busy.
        assert_eq!(serve_range(&store_of([]), &range(0, 1), ALL), empty);
        assert_eq!(serve_range(&store, &range(2, 3), 0), empty);
    }

    #[test]
    fn a_range_held_only_below_its_first_position_is_empty() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1]);
        assert_eq!(
            serve_range(&store, &range(2, 9), ALL).status,
            ResponseStatus::Empty
        );
        // The position just below the range is not part of the answer.
        let only_the_first = store_of([&f.m0]);
        assert_eq!(
            serve_range(&only_the_first, &range(1, 3), ALL),
            range_answer(ResponseStatus::Empty, Vec::new(), Vec::new())
        );
    }

    #[test]
    fn a_reversed_range_is_empty() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m2, &f.m3]);
        assert_eq!(
            serve_range(&store, &range(3, 1), ALL),
            range_answer(ResponseStatus::Empty, Vec::new(), Vec::new())
        );
    }

    #[test]
    fn a_run_ends_at_the_highest_position_held_in_the_range() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m2]);
        assert_eq!(
            serve_range(&store, &range(0, 3), ALL),
            range_answer(
                ResponseStatus::Partial,
                bodies([&f.m0, &f.m1, &f.m2]),
                Vec::new()
            )
        );
        // And never above the last position asked for.
        let whole = store_of([&f.m0, &f.m1, &f.m2, &f.m3]);
        assert_eq!(
            serve_range(&whole, &range(0, 1), ALL),
            range_answer(ResponseStatus::Complete, bodies([&f.m0, &f.m1]), Vec::new())
        );
    }

    #[test]
    fn a_run_stops_at_a_position_without_a_body() {
        let f = fork();
        let store = store_of([&f.m0, &f.m2, &f.m3]);
        assert_eq!(
            serve_range(&store, &range(0, 3), ALL),
            range_answer(ResponseStatus::Partial, bodies([&f.m2, &f.m3]), Vec::new())
        );
    }

    // The body held below the run is not the one the run names: the run
    // stops, and that body is no conflict, for it stands beside no member.
    #[test]
    fn a_run_stops_where_the_chain_breaks() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1x, &f.m2, &f.m3]);
        assert_eq!(
            serve_range(&store, &range(0, 3), ALL),
            range_answer(ResponseStatus::Partial, bodies([&f.m2, &f.m3]), Vec::new())
        );
    }

    #[test]
    fn a_run_stops_at_a_message_that_names_no_parent() {
        let f = fork();
        let orphan = message(2, None, b"no parent");
        let store = store_of([&f.m0, &f.m1, &orphan]);
        assert_eq!(
            serve_range(&store, &range(0, 2), ALL),
            range_answer(ResponseStatus::Partial, bodies([&orphan]), Vec::new())
        );
    }

    #[test]
    fn a_second_body_is_a_conflict_beside_the_member_of_the_run() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m1x, &f.m2, &f.m3]);
        assert_eq!(
            serve_range(&store, &range(0, 3), ALL),
            range_answer(
                ResponseStatus::Complete,
                bodies([&f.m0, &f.m1, &f.m2, &f.m3]),
                bodies([&f.m1x])
            )
        );
        // A conflict outside the range is not part of the answer.
        assert_eq!(
            serve_range(&store, &range(2, 3), ALL),
            range_answer(ResponseStatus::Complete, bodies([&f.m2, &f.m3]), Vec::new())
        );
    }

    // Below the top the member is the body the run names, whichever of
    // the two the node accepted first.
    #[test]
    fn a_run_follows_the_parents_and_not_the_order_of_acceptance() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1x, &f.m1, &f.m2, &f.m3]);
        assert_eq!(
            serve_range(&store, &range(0, 3), ALL),
            range_answer(
                ResponseStatus::Complete,
                bodies([&f.m0, &f.m1, &f.m2, &f.m3]),
                bodies([&f.m1x])
            )
        );
    }

    // At the top no member names a parent yet: the body accepted first is
    // the member. Here that is the fork's, and the run goes down the fork.
    #[test]
    fn the_last_member_of_a_run_is_the_body_accepted_first() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m1x, &f.m2x, &f.m2]);
        assert_eq!(
            serve_range(&store, &range(0, 2), ALL),
            range_answer(
                ResponseStatus::Complete,
                bodies([&f.m0, &f.m1x, &f.m2x]),
                bodies([&f.m1, &f.m2])
            )
        );
        let other_order = store_of([&f.m0, &f.m1, &f.m1x, &f.m2, &f.m2x]);
        assert_eq!(
            serve_range(&other_order, &range(0, 2), ALL),
            range_answer(
                ResponseStatus::Complete,
                bodies([&f.m0, &f.m1, &f.m2]),
                bodies([&f.m1x, &f.m2x])
            )
        );
    }

    #[test]
    fn a_top_the_allowance_does_not_cover_is_busy() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m2, &f.m3]);
        let busy = range_answer(ResponseStatus::Busy, Vec::new(), Vec::new());
        assert_eq!(serve_range(&store, &range(0, 3), 0), busy);
        assert_eq!(serve_range(&store, &range(0, 3), size([&f.m3]) - 1), busy);
        assert_eq!(
            serve_range(&store, &range(0, 3), size([&f.m3])),
            range_answer(ResponseStatus::Partial, bodies([&f.m3]), Vec::new())
        );
    }

    // The top goes with its conflict or not at all: a run whose last
    // position has two bodies never shows one of them alone.
    #[test]
    fn a_top_whose_conflict_the_allowance_does_not_cover_is_busy() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m1x, &f.m2, &f.m2x]);
        let both = size([&f.m2, &f.m2x]);
        assert_eq!(
            serve_range(&store, &range(2, 2), both - 1),
            range_answer(ResponseStatus::Busy, Vec::new(), Vec::new())
        );
        assert_eq!(
            serve_range(&store, &range(2, 2), both),
            range_answer(ResponseStatus::Complete, bodies([&f.m2]), bodies([&f.m2x]))
        );
    }

    #[test]
    fn a_run_stops_before_a_member_the_allowance_does_not_cover() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m2, &f.m3]);
        let two = size([&f.m2, &f.m3]);
        let three = size([&f.m1, &f.m2, &f.m3]);
        for allowance in [two, three - 1] {
            assert_eq!(
                serve_range(&store, &range(0, 3), allowance),
                range_answer(ResponseStatus::Partial, bodies([&f.m2, &f.m3]), Vec::new())
            );
        }
        assert_eq!(
            serve_range(&store, &range(0, 3), three),
            range_answer(
                ResponseStatus::Partial,
                bodies([&f.m1, &f.m2, &f.m3]),
                Vec::new()
            )
        );
        assert_eq!(
            serve_range(&store, &range(1, 3), three),
            range_answer(
                ResponseStatus::Complete,
                bodies([&f.m1, &f.m2, &f.m3]),
                Vec::new()
            )
        );
    }

    // A member goes with its conflict or not at all.
    #[test]
    fn a_run_stops_before_a_member_whose_conflict_the_allowance_does_not_cover() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m1x, &f.m2, &f.m3]);
        let with_the_pair = size([&f.m1, &f.m1x, &f.m2, &f.m3]);
        assert_eq!(
            serve_range(&store, &range(0, 3), with_the_pair - 1),
            range_answer(ResponseStatus::Partial, bodies([&f.m2, &f.m3]), Vec::new())
        );
        assert_eq!(
            serve_range(&store, &range(0, 3), with_the_pair),
            range_answer(
                ResponseStatus::Partial,
                bodies([&f.m1, &f.m2, &f.m3]),
                bodies([&f.m1x])
            )
        );
    }

    #[test]
    fn a_run_holds_at_most_as_many_messages_as_a_response_may() {
        let held = chain(1, 70, 4);
        let store = store_of(&held);

        let most = serve_range(&store, &range(0, 63), ALL);
        assert_eq!(most.status, ResponseStatus::Complete);
        assert_eq!(most.run, bodies(&held[..64]));

        // A range no request may name: the function holds to the limit
        // all the same.
        let beyond = serve_range(&store, &range(0, 69), ALL);
        assert_eq!(beyond.status, ResponseStatus::Partial);
        assert_eq!(beyond.run.len(), MAX_RUN_MESSAGES);
        assert_eq!(beyond.run, bodies(&held[6..]));
    }

    // Whatever allowance it is given, a response holds at most the bytes
    // a response may: five of the largest messages are more than that.
    #[test]
    fn a_response_holds_at_most_the_bytes_a_response_may() {
        let held = chain(1, 5, 65_536);
        assert!(size(&held) > RESPONSE_BYTES);
        let store = store_of(&held);

        let response = serve_range(&store, &range(0, 4), ALL);
        assert_eq!(response.status, ResponseStatus::Partial);
        assert_eq!(response.run, bodies(&held[2..]));
        assert!(range_response_bytes(&response) <= RESPONSE_BYTES);
        assert_eq!(RESPONSE_BYTES, u64::try_from(MAX_RESPONSE_BYTES).unwrap());
    }

    #[test]
    fn a_response_counts_for_the_bytes_of_its_messages() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m1x, &f.m2, &f.m3]);
        let response = serve_range(&store, &range(0, 3), ALL);
        assert_eq!(
            range_response_bytes(&response),
            size([&f.m0, &f.m1, &f.m1x, &f.m2, &f.m3])
        );
        let nothing = serve_range(&store, &range(7, 9), ALL);
        assert_eq!(range_response_bytes(&nothing), 0);
    }

    /// A stream of publisher 1 for the property: per position from 0, the
    /// bodies held there in the order of their acceptance. `links[q]`
    /// says, for each body at `q`, which body below it names: the first,
    /// the second, or one that is not held.
    fn any_stream() -> impl Strategy<Value = Vec<Vec<Held>>> {
        proptest::collection::vec(proptest::collection::vec(0_u8..3, 0..3), 1..12).prop_map(
            |links| {
                let stranger = message_of(9, 9, 0, None, b"not held").0;
                let mut positions: Vec<Vec<Held>> = Vec::new();
                for (sequence, here) in (0_u64..).zip(links) {
                    let below = positions.last().cloned().unwrap_or_default();
                    let mut held: Vec<Held> = Vec::new();
                    for (n, link) in (0_u8..).zip(here) {
                        let parent = below
                            .get(usize::from(link))
                            .map_or(&stranger, |(hash, _)| hash);
                        let body = message(sequence, Some(parent), &[n, link]);
                        if held.iter().all(|(hash, _)| *hash != body.0) {
                            held.push(body);
                        }
                    }
                    positions.push(held);
                }
                positions
            },
        )
    }

    fn hash_in(positions: &[Vec<Held>], message: &SignedMessage) -> Option<MessageHash> {
        let at = usize::try_from(message.plain.sequence).ok()?;
        positions
            .get(at)?
            .iter()
            .find(|(_, held)| held == message)
            .map(|(hash, _)| hash.clone())
    }

    proptest! {
        // What a range response is, whatever the store holds and whatever
        // it is asked and allowed.
        #[test]
        fn a_range_response_is_a_linked_run_within_its_range_and_allowance(
            positions in any_stream(),
            first in 0_u64..13,
            len in 0_u64..13,
            allowance in 0_u64..3_000,
        ) {
            let last = first + len;
            let store = store_of(positions.iter().flatten());
            let response = serve_range(&store, &range(first, last), allowance);
            let held_at = |sequence: u64| -> &[Held] {
                usize::try_from(sequence)
                    .ok()
                    .and_then(|at| positions.get(at))
                    .map_or(&[], Vec::as_slice)
            };
            let top = (first..=last).rev().find(|q| !held_at(*q).is_empty());

            prop_assert_eq!(response.request_id, ID);
            prop_assert!(range_response_bytes(&response) <= allowance);
            let Some(top) = top else {
                prop_assert_eq!(response, range_answer(ResponseStatus::Empty, vec![], vec![]));
                return Ok(());
            };
            if size(held_at(top)) > allowance {
                prop_assert_eq!(response, range_answer(ResponseStatus::Busy, vec![], vec![]));
                return Ok(());
            }

            // The run: held, consecutive up to the top, each naming the
            // one before, the top the body accepted first.
            let run = &response.run;
            prop_assert!(!run.is_empty() && run.len() <= MAX_RUN_MESSAGES);
            let lowest = run[0].plain.sequence;
            prop_assert!(lowest >= first);
            let mut hashes = Vec::new();
            for (sequence, member) in (lowest..).zip(run) {
                prop_assert_eq!(member.plain.sequence, sequence);
                let hash = hash_in(&positions, member);
                prop_assert!(hash.is_some());
                hashes.extend(hash);
            }
            prop_assert_eq!(run.last().map(|member| member.plain.sequence), Some(top));
            prop_assert_eq!(run.last(), held_at(top).first().map(|(_, body)| body));
            for (member, below) in run.iter().skip(1).zip(&hashes) {
                prop_assert_eq!(member.plain.parent_hash.as_ref(), Some(below));
            }

            // The conflicts: every other body held beside a member, in
            // the order of the positions.
            let mut beside = Vec::new();
            for member in run {
                beside.extend(
                    held_at(member.plain.sequence)
                        .iter()
                        .filter(|(_, body)| body != member)
                        .map(|(_, body)| body.clone()),
                );
            }
            prop_assert_eq!(&response.conflicts, &beside);

            // The status, and why the run went no further down.
            let complete = lowest == first && top == last;
            let status = if complete { ResponseStatus::Complete } else { ResponseStatus::Partial };
            prop_assert_eq!(response.status, status);
            if lowest > first {
                let named = run[0].plain.parent_hash.as_ref();
                let below = held_at(lowest - 1);
                let next = below.iter().find(|(hash, _)| Some(hash) == named);
                if next.is_some() {
                    let cost = size(below);
                    prop_assert!(range_response_bytes(&response) + cost > allowance);
                }
            }
        }
    }

    // ---- the heads of a topic ----------------------------------------------

    fn catch_up(after: Option<u8>) -> CatchUpRequest {
        CatchUpRequest {
            request_id: ID,
            epoch: EpochIndex::new(7),
            topic: topic(1),
            after: after.map(publisher),
        }
    }

    fn heads_answer(
        status: ResponseStatus,
        heads: Vec<SignedMessage>,
        next: Option<u8>,
    ) -> CatchUpResponse {
        CatchUpResponse {
            request_id: ID,
            status,
            heads,
            next: next.map(publisher),
        }
    }

    fn anyone(_: &StreamKey) -> bool {
        true
    }

    /// The last message of each chain.
    fn tops<'a>(chains: impl IntoIterator<Item = &'a Vec<Held>>) -> Vec<&'a Held> {
        chains
            .into_iter()
            .filter_map(|chain| chain.last())
            .collect()
    }

    #[test]
    fn the_heads_are_the_highest_message_of_each_publisher_in_the_order_of_the_keys() {
        let chains = [chain(3, 2, 4), chain(1, 4, 4), chain(2, 1, 4)];
        let store = store_of(chains.iter().flatten());
        let in_order = [&chains[1], &chains[2], &chains[0]];

        assert_eq!(
            serve_heads(&store, &catch_up(None), ALL, &anyone),
            heads_answer(ResponseStatus::Complete, bodies(tops(in_order)), None)
        );
    }

    #[test]
    fn a_topic_of_which_nothing_is_held_has_no_heads() {
        let empty = heads_answer(ResponseStatus::Empty, Vec::new(), None);
        assert_eq!(
            serve_heads(&store_of([]), &catch_up(None), ALL, &anyone),
            empty
        );
        // What is held is of another topic. No allowance makes it busy.
        let elsewhere = message_of(2, 1, 0, None, b"elsewhere");
        let store = store_of([&elsewhere]);
        assert_eq!(serve_heads(&store, &catch_up(None), ALL, &anyone), empty);
        assert_eq!(serve_heads(&store, &catch_up(None), 0, &anyone), empty);
    }

    #[test]
    fn the_heads_of_another_topic_are_not_served() {
        let here = chain(1, 2, 4);
        let elsewhere = message_of(2, 2, 5, None, b"elsewhere");
        let store = store_of(here.iter().chain([&elsewhere]));
        assert_eq!(
            serve_heads(&store, &catch_up(None), ALL, &anyone),
            heads_answer(ResponseStatus::Complete, bodies(tops([&here])), None)
        );
    }

    // Two bodies at a publisher's highest position are both its heads, in
    // the order of their hashes whichever was accepted first.
    #[test]
    fn two_bodies_at_the_head_are_both_served_the_lower_hash_first() {
        let f = fork();
        let mut pair = [&f.m2, &f.m2x];
        pair.sort_by(|left, right| left.0.cmp(&right.0));
        let expected = heads_answer(ResponseStatus::Complete, bodies(pair), None);

        for order in [[&f.m2, &f.m2x], [&f.m2x, &f.m2]] {
            let store = store_of([&f.m0, &f.m1, &f.m1x].into_iter().chain(order));
            assert_eq!(serve_heads(&store, &catch_up(None), ALL, &anyone), expected);
        }
    }

    // A second body below the head is not a head.
    #[test]
    fn a_conflict_below_the_head_is_not_served() {
        let f = fork();
        let store = store_of([&f.m0, &f.m1, &f.m1x, &f.m2]);
        assert_eq!(
            serve_heads(&store, &catch_up(None), ALL, &anyone),
            heads_answer(ResponseStatus::Complete, bodies([&f.m2]), None)
        );
    }

    #[test]
    fn a_page_begins_above_the_publisher_the_request_names() {
        let chains = [chain(1, 1, 4), chain(2, 1, 4), chain(3, 1, 4)];
        let store = store_of(chains.iter().flatten());

        assert_eq!(
            serve_heads(&store, &catch_up(Some(1)), ALL, &anyone),
            heads_answer(ResponseStatus::Complete, bodies(tops(&chains[1..])), None)
        );
        // A bound that is no publisher of the store.
        assert_eq!(
            serve_heads(&store, &catch_up(Some(0)), ALL, &anyone),
            heads_answer(ResponseStatus::Complete, bodies(tops(&chains)), None)
        );
        assert_eq!(
            serve_heads(&store, &catch_up(Some(3)), ALL, &anyone),
            heads_answer(ResponseStatus::Empty, Vec::new(), None)
        );
        assert_eq!(
            serve_heads(&store, &catch_up(Some(0xff)), ALL, &anyone),
            heads_answer(ResponseStatus::Empty, Vec::new(), None)
        );
    }

    #[test]
    fn a_publisher_that_is_not_acceptable_is_passed_over() {
        let chains = [chain(1, 1, 4), chain(2, 1, 4), chain(3, 1, 4)];
        let store = store_of(chains.iter().flatten());
        let not_the_second = |served: &StreamKey| *served != stream(2);

        assert_eq!(
            serve_heads(&store, &catch_up(None), ALL, &not_the_second),
            heads_answer(
                ResponseStatus::Complete,
                bodies(tops([&chains[0], &chains[2]])),
                None
            )
        );
        assert_eq!(
            serve_heads(&store, &catch_up(None), ALL, &|_| false),
            heads_answer(ResponseStatus::Empty, Vec::new(), None)
        );
        // It takes nothing from the allowance either.
        let two = size(tops([&chains[0], &chains[2]]));
        assert_eq!(
            serve_heads(&store, &catch_up(None), two, &not_the_second).status,
            ResponseStatus::Complete
        );
    }

    // The next page begins behind the last publisher the page dealt with,
    // which may be one it passed over: the next request does not look at
    // it again.
    #[test]
    fn a_page_names_the_last_publisher_it_included_or_passed_over() {
        let chains = [chain(1, 1, 4), chain(2, 1, 4), chain(3, 1, 4)];
        let store = store_of(chains.iter().flatten());
        let not_the_second = |served: &StreamKey| *served != stream(2);
        let one = size(tops(&chains[..1]));

        assert_eq!(
            serve_heads(&store, &catch_up(None), one, &not_the_second),
            heads_answer(ResponseStatus::Partial, bodies(tops(&chains[..1])), Some(2))
        );
        assert_eq!(
            serve_heads(&store, &catch_up(Some(2)), one, &not_the_second),
            heads_answer(ResponseStatus::Complete, bodies(tops(&chains[2..])), None)
        );
        // A first publisher the allowance does not cover is busy,
        // whatever was passed over before it.
        let not_the_first = |served: &StreamKey| *served != stream(1);
        assert_eq!(
            serve_heads(&store, &catch_up(None), one - 1, &not_the_first),
            heads_answer(ResponseStatus::Busy, Vec::new(), None)
        );
    }

    #[test]
    fn a_page_ends_before_a_publisher_the_allowance_does_not_cover() {
        let chains = [chain(1, 1, 4), chain(2, 1, 4), chain(3, 1, 4)];
        let store = store_of(chains.iter().flatten());
        let two = size(tops(&chains[..2]));
        let three = size(tops(&chains));

        for allowance in [two, three - 1] {
            assert_eq!(
                serve_heads(&store, &catch_up(None), allowance, &anyone),
                heads_answer(ResponseStatus::Partial, bodies(tops(&chains[..2])), Some(2))
            );
        }
        // The next page is asked from the publisher the page names.
        assert_eq!(
            serve_heads(&store, &catch_up(Some(2)), two, &anyone),
            heads_answer(ResponseStatus::Complete, bodies(tops(&chains[2..])), None)
        );
        assert_eq!(
            serve_heads(&store, &catch_up(None), three, &anyone),
            heads_answer(ResponseStatus::Complete, bodies(tops(&chains)), None)
        );
    }

    // A publisher's two heads go together or not at all.
    #[test]
    fn a_page_ends_before_a_publisher_whose_second_head_the_allowance_does_not_cover() {
        let f = fork();
        let after = chain(2, 1, 4);
        let before = message_of(1, 0, 0, None, b"before");
        let store = store_of([&before, &f.m2, &f.m2x].into_iter().chain(&after));
        let with_the_pair = size([&before, &f.m2, &f.m2x]);

        assert_eq!(
            serve_heads(&store, &catch_up(None), with_the_pair - 1, &anyone),
            heads_answer(ResponseStatus::Partial, bodies([&before]), Some(0))
        );
        let page = serve_heads(&store, &catch_up(None), with_the_pair, &anyone);
        assert_eq!(page.status, ResponseStatus::Partial);
        assert_eq!(page.heads.len(), 3);
        assert_eq!(page.next, Some(publisher(1)));
    }

    #[test]
    fn a_first_publisher_the_allowance_does_not_cover_is_busy() {
        let chains = [chain(1, 1, 4), chain(2, 1, 4)];
        let store = store_of(chains.iter().flatten());
        let busy = heads_answer(ResponseStatus::Busy, Vec::new(), None);
        let one = size(tops(&chains[..1]));

        assert_eq!(serve_heads(&store, &catch_up(None), 0, &anyone), busy);
        assert_eq!(serve_heads(&store, &catch_up(None), one - 1, &anyone), busy);
        assert_eq!(
            serve_heads(&store, &catch_up(None), one, &anyone).status,
            ResponseStatus::Partial
        );
        // The first of a later page, too.
        assert_eq!(serve_heads(&store, &catch_up(Some(1)), 0, &anyone), busy);
    }

    #[test]
    fn a_page_holds_at_most_as_many_publishers_as_a_response_may() {
        let chains: Vec<Vec<Held>> = (0..70).map(|n| chain(n, 1, 4)).collect();
        let store = store_of(chains.iter().flatten());

        let first = serve_heads(&store, &catch_up(None), ALL, &anyone);
        assert_eq!(
            first,
            heads_answer(
                ResponseStatus::Partial,
                bodies(tops(&chains[..MAX_HEAD_PUBLISHERS])),
                Some(63)
            )
        );
        let second = serve_heads(&store, &catch_up(Some(63)), ALL, &anyone);
        assert_eq!(
            second,
            heads_answer(
                ResponseStatus::Complete,
                bodies(tops(&chains[MAX_HEAD_PUBLISHERS..])),
                None
            )
        );
    }

    // A page that holds as many publishers as it may is the last one if
    // no publisher is left for another.
    #[test]
    fn a_full_page_with_nobody_left_is_complete() {
        let chains: Vec<Vec<Held>> = (0..70).map(|n| chain(n, 1, 4)).collect();
        let store = store_of(chains.iter().flatten());

        let exactly = store_of(chains[..MAX_HEAD_PUBLISHERS].iter().flatten());
        let page = serve_heads(&exactly, &catch_up(None), ALL, &anyone);
        assert_eq!(page.status, ResponseStatus::Complete);
        assert_eq!(page.heads.len(), MAX_HEAD_PUBLISHERS);
        assert_eq!(page.next, None);

        // The publishers left are not acceptable.
        let the_first_64 = |served: &StreamKey| {
            chains[..64]
                .iter()
                .any(|c| StreamKey::of(&c[0].1) == *served)
        };
        let page = serve_heads(&store, &catch_up(None), ALL, &the_first_64);
        assert_eq!(page.status, ResponseStatus::Complete);
        assert_eq!(page.heads.len(), MAX_HEAD_PUBLISHERS);
        assert_eq!(page.next, None);
    }

    // ---- the streams a request has the node look at ----

    /// The key of the publisher numbered `n` among as many as a test
    /// needs. The keys are in the order of their numbers.
    fn numbered(n: u16) -> PublisherId {
        let mut key = [0_u8; 32];
        key[..2].copy_from_slice(&n.to_be_bytes());
        PublisherId::new(PublicKey::new(key.to_vec()))
    }

    /// One message of each publisher numbered below `count`.
    fn one_of_each(count: u16) -> Vec<Held> {
        (0..count)
            .map(|n| {
                let plain = PlainMessage {
                    publisher_id: numbered(n),
                    ..message(0, None, b"head").1.plain
                };
                let hash = hash_of(&plain);
                let signed = SignedMessage {
                    plain,
                    signature: Signature::new(vec![0xaa; 64]),
                };
                (hash, signed)
            })
            .collect()
    }

    /// The number of the publisher of a stream of [`one_of_each`].
    fn number_of(stream: &StreamKey) -> u16 {
        let key = stream.publisher.as_public_key().as_bytes();
        u16::from_be_bytes([key[0], key[1]])
    }

    /// [`serve_heads`], and how many streams it asked `acceptable` about.
    fn page_and_asked(
        store: &MessageStore,
        after: Option<PublisherId>,
        allowance: u64,
        acceptable: &dyn Fn(&StreamKey) -> bool,
    ) -> (CatchUpResponse, usize) {
        let asked = Cell::new(0_usize);
        let request = CatchUpRequest {
            after,
            ..catch_up(None)
        };
        let page = serve_heads(store, &request, allowance, &|stream| {
            asked.set(asked.get() + 1);
            acceptable(stream)
        });
        (page, asked.get())
    }

    const EXAMINED: u16 = 256;

    // A request has the node look at 256 streams at most. A store of
    // streams the node does not serve is walked 256 at a time, each page
    // partial and empty, and the page that reaches the end says so.
    #[test]
    fn a_request_has_the_node_look_at_a_bounded_number_of_streams() {
        assert_eq!(MAX_HEAD_STREAMS_EXAMINED, usize::from(EXAMINED));
        let nobody = |_: &StreamKey| false;
        let partial = |next: u16| CatchUpResponse {
            request_id: ID,
            status: ResponseStatus::Partial,
            heads: Vec::new(),
            next: Some(numbered(next)),
        };
        let empty = heads_answer(ResponseStatus::Empty, Vec::new(), None);

        // As many streams as a request looks at: the walk reaches the end.
        let exactly = store_of(&one_of_each(EXAMINED));
        assert_eq!(
            page_and_asked(&exactly, None, ALL, &nobody),
            (empty.clone(), 256)
        );

        // One more: the page ends behind the 256th, and the next reaches
        // the end.
        let one_more = store_of(&one_of_each(EXAMINED + 1));
        assert_eq!(
            page_and_asked(&one_more, None, ALL, &nobody),
            (partial(255), 256)
        );
        assert_eq!(
            page_and_asked(&one_more, Some(numbered(255)), ALL, &nobody),
            (empty.clone(), 1)
        );

        // Many more, with no allowance at all: nothing the node does not
        // serve makes a page busy.
        let many = store_of(&one_of_each(1000));
        let mut after = None;
        let mut pages = Vec::new();
        loop {
            let (page, asked) = page_and_asked(&many, after.clone(), 0, &nobody);
            assert!(asked <= 256);
            pages.push(page.next.as_ref().map(|next| {
                number_of(&StreamKey {
                    topic: topic(1),
                    publisher: next.clone(),
                })
            }));
            if page.status != ResponseStatus::Partial {
                assert_eq!(page, empty);
                break;
            }
            assert!(page.heads.is_empty());
            after = page.next;
        }
        assert_eq!(pages, vec![Some(255), Some(511), Some(767), None]);
    }

    // The streams the node serves are found behind any number it does
    // not: 300 it passes over, two it serves, 300 more it passes over.
    #[test]
    fn the_heads_behind_streams_that_are_passed_over_are_reached() {
        let held = one_of_each(602);
        let store = store_of(&held);
        let two = |served: &StreamKey| matches!(number_of(served), 300 | 301);

        let (first, asked) = page_and_asked(&store, None, ALL, &two);
        assert_eq!((first.status, asked), (ResponseStatus::Partial, 256));
        assert_eq!((first.heads.len(), &first.next), (0, &Some(numbered(255))));

        let (second, asked) = page_and_asked(&store, first.next, ALL, &two);
        assert_eq!((second.status, asked), (ResponseStatus::Partial, 256));
        assert_eq!(second.heads, bodies(&held[300..302]));
        assert_eq!(second.next, Some(numbered(511)));

        let (third, asked) = page_and_asked(&store, second.next, ALL, &two);
        assert_eq!(third, heads_answer(ResponseStatus::Empty, Vec::new(), None));
        assert_eq!(asked, 90);
    }

    // A full page does not have the node look further than a request
    // may: 64 publishers it serves and 300 behind them that it does not.
    // The page is partial, and the node was not walked to the end to
    // find that out.
    #[test]
    fn a_full_page_is_not_followed_beyond_the_streams_a_request_looks_at() {
        let held = one_of_each(364);
        let store = store_of(&held);
        let the_first_64 = |served: &StreamKey| number_of(served) < 64;

        let (first, asked) = page_and_asked(&store, None, ALL, &the_first_64);
        assert_eq!(asked, 256);
        assert_eq!(first.status, ResponseStatus::Partial);
        assert_eq!(first.heads, bodies(&held[..64]));
        assert_eq!(first.next, Some(numbered(255)));

        let (second, asked) = page_and_asked(&store, first.next, ALL, &the_first_64);
        assert_eq!(
            second,
            heads_answer(ResponseStatus::Empty, Vec::new(), None)
        );
        assert_eq!(asked, 108);

        // With a publisher left the page names the last it included, as
        // before, and looks at one stream more than it holds.
        let all = |_: &StreamKey| true;
        let (page, asked) = page_and_asked(&store, None, ALL, &all);
        assert_eq!(asked, 65);
        assert_eq!(page.heads, bodies(&held[..64]));
        assert_eq!(page.next, Some(numbered(63)));
    }

    // Publishers with two heads each: a page holds two messages for each
    // of as many publishers as it may, and no more.
    #[test]
    fn a_page_holds_at_most_two_heads_for_each_of_its_publishers() {
        let mut held = Vec::new();
        for n in 0..66 {
            held.push(message_of(1, n, 0, None, b"one"));
            held.push(message_of(1, n, 0, None, b"other"));
        }
        let store = store_of(&held);
        let page = serve_heads(&store, &catch_up(None), ALL, &anyone);
        assert_eq!(page.status, ResponseStatus::Partial);
        assert_eq!(page.heads.len(), MAX_HEAD_MESSAGES);
        assert_eq!(page.next, Some(publisher(63)));
        assert_eq!(catch_up_response_bytes(&page), size(&held[..128]));
    }

    #[test]
    fn a_page_holds_at_most_the_bytes_a_response_may() {
        let chains: Vec<Vec<Held>> = (0..5).map(|n| chain(n, 1, 65_536)).collect();
        let store = store_of(chains.iter().flatten());
        let page = serve_heads(&store, &catch_up(None), ALL, &anyone);
        assert_eq!(
            page,
            heads_answer(ResponseStatus::Partial, bodies(tops(&chains[..3])), Some(2))
        );
        assert!(catch_up_response_bytes(&page) <= RESPONSE_BYTES);
    }

    proptest! {
        // Asked page after page, a node hands over the heads of every
        // acceptable publisher once, in the order of the keys, whatever
        // each page is allowed.
        #[test]
        fn the_pages_of_a_topic_are_its_acceptable_heads_once_each(
            publishers in proptest::collection::btree_map(0_u8..40, (1_u64..4, any::<bool>(), any::<bool>()), 0..12),
            allowances in proptest::collection::vec(0_u64..1_500, 1..6),
        ) {
            let mut held: Vec<Held> = Vec::new();
            let mut expected: Vec<SignedMessage> = Vec::new();
            let mut acceptable = BTreeSet::new();
            for (n, (count, two, accepted)) in &publishers {
                let chain = chain(*n, *count, 3);
                let top = chain.last().cloned().expect("a chain of one message at least");
                let mut heads = vec![top.clone()];
                if *two {
                    heads.push(message_of(1, *n, top.1.plain.sequence, None, b"second"));
                }
                held.extend(chain);
                held.extend(heads.iter().skip(1).cloned());
                heads.sort_by(|left, right| left.0.cmp(&right.0));
                if *accepted {
                    acceptable.insert(stream(*n));
                    expected.extend(bodies(&heads));
                }
            }
            let store = store_of(&held);
            let accepts = |served: &StreamKey| acceptable.contains(served);

            let mut got: Vec<SignedMessage> = Vec::new();
            let mut after = None;
            let mut allowances = allowances.into_iter().cycle();
            let mut pages = 0;
            loop {
                pages += 1;
                prop_assert!(pages < 200);
                let allowance = allowances.next().expect("a cycle of one at least");
                let request = CatchUpRequest { after: after.clone(), ..catch_up(None) };
                let page = serve_heads(&store, &request, allowance, &accepts);
                prop_assert!(catch_up_response_bytes(&page) <= allowance);
                // A page begins above the bound it was asked from, and
                // the next one at or above its last publisher.
                let first = page.heads.first().map(|head| head.plain.publisher_id.clone());
                let last = page.heads.last().map(|head| head.plain.publisher_id.clone());
                prop_assert!(first.is_none() || first > after);
                prop_assert!(page.next.is_none() || page.next > after);
                prop_assert!(page.next.is_none() || page.next >= last);
                prop_assert_eq!(page.next.is_some(), page.status == ResponseStatus::Partial);
                prop_assert!(page.status.carries_messages() || page.heads.is_empty());
                prop_assert!(page.status != ResponseStatus::Complete || !page.heads.is_empty());
                match page.status {
                    ResponseStatus::Busy => {
                        // Asked again with all a response may hold, the
                        // page makes progress.
                        let page = serve_heads(&store, &request, ALL, &accepts);
                        prop_assert!(!page.heads.is_empty());
                        prop_assert!(got.len() < expected.len());
                        // Give the next attempt room for two heads.
                        let room = serve_heads(&store, &request, 600, &accepts);
                        prop_assert_ne!(room.status, ResponseStatus::Busy);
                        got.extend(room.heads);
                        if room.next.is_none() {
                            break;
                        }
                        after = room.next;
                    }
                    ResponseStatus::Partial => {
                        // The publishers between the last of the page
                        // and where the next begins were passed over.
                        let passed_over = publishers
                            .iter()
                            .filter(|(n, _)| Some(publisher(**n)) > last && Some(publisher(**n)) <= page.next)
                            .all(|(_, (_, _, accepted))| !*accepted);
                        prop_assert!(passed_over);
                        got.extend(page.heads);
                        after = page.next;
                    }
                    ResponseStatus::Complete | ResponseStatus::Empty => {
                        got.extend(page.heads);
                        break;
                    }
                }
            }
            prop_assert_eq!(got, expected);
        }
    }

    // ---- the allowance -----------------------------------------------------

    const COST: u64 = REQUEST_COST_BYTES;

    /// Limits small enough to use up in a test: a peer may be served
    /// 4,096 bytes and regains 100 per tick; the node 6,000 and 300, half
    /// of it for each class of peers.
    fn limits() -> ServeLimits {
        ServeLimits {
            peer_capacity: 4_096,
            peer_refill: 100,
            global_capacity: 6_000,
            global_refill: 300,
        }
    }

    fn peer(n: u8) -> PeerId {
        PeerId::new(PublicKey::new(vec![n; 32]))
    }

    use PeerClass::{Admitted, Selected};

    #[test]
    fn the_limits_are_the_four_serving_settings() {
        let config = RecoveryConfig {
            serve_peer_capacity_bytes: 1_000_001,
            serve_peer_refill_bytes: 1_002,
            serve_global_capacity_bytes: 3_000_003,
            serve_global_refill_bytes: 3_004,
            ..RecoveryConfig::default()
        };
        assert_eq!(
            ServeLimits::of(&config),
            ServeLimits {
                peer_capacity: 1_000_001,
                peer_refill: 1_002,
                global_capacity: 3_000_003,
                global_refill: 3_004,
            }
        );
    }

    // The two halves are the whole: an odd byte is not lost.
    #[test]
    fn the_two_halves_of_the_nodes_allowance_add_up_to_it() {
        let odd = ServeLimits {
            global_capacity: 6_001,
            global_refill: 301,
            ..limits()
        };
        assert_eq!(odd.half(Admitted), (3_000, 150));
        assert_eq!(odd.half(Selected), (3_001, 151));
        let budget = ServeBudget::new(odd);
        assert_eq!(budget.half_level(Admitted), 3_000);
        assert_eq!(budget.half_level(Selected), 3_001);
    }

    #[test]
    fn a_request_is_charged_its_cost_to_the_peer_and_to_its_half() {
        let mut budget = ServeBudget::new(limits());
        assert_eq!(budget.peer_level(&peer(1)), None);

        // The lower of the two is what the answer may hold: the half's.
        assert_eq!(
            budget.admit(&peer(1), Admitted, 0),
            Charge::Allowance(3_000 - COST)
        );
        assert_eq!(budget.peer_level(&peer(1)), Some(4_096 - COST));
        assert_eq!(budget.half_level(Admitted), 3_000 - COST);
        assert_eq!(budget.half_level(Selected), 3_000);
        assert_eq!(budget.peer_level(&peer(2)), None);
    }

    #[test]
    fn an_answer_is_charged_its_bytes_to_the_peer_and_to_its_half() {
        let mut budget = ServeBudget::new(limits());
        let _ = budget.admit(&peer(1), Selected, 0);
        budget.spend(&peer(1), Selected, 1_000);
        assert_eq!(budget.peer_level(&peer(1)), Some(4_096 - COST - 1_000));
        assert_eq!(budget.half_level(Selected), 3_000 - COST - 1_000);
        assert_eq!(budget.half_level(Admitted), 3_000);

        assert_eq!(
            budget.admit(&peer(1), Selected, 0),
            Charge::Allowance(3_000 - 2 * COST - 1_000)
        );
    }

    // What an answer may hold is what the lower allowance leaves, the
    // peer's here, and never more than a response may hold.
    #[test]
    fn an_answer_may_hold_what_the_lower_allowance_leaves() {
        let roomy = ServeLimits {
            global_capacity: 100_000,
            ..limits()
        };
        let mut budget = ServeBudget::new(roomy);
        assert_eq!(
            budget.admit(&peer(1), Admitted, 0),
            Charge::Allowance(4_096 - COST)
        );

        let vast = ServeLimits {
            peer_capacity: u64::MAX,
            peer_refill: 0,
            global_capacity: u64::MAX,
            global_refill: 0,
        };
        let mut budget = ServeBudget::new(vast);
        assert_eq!(
            budget.admit(&peer(1), Admitted, 0),
            Charge::Allowance(RESPONSE_BYTES)
        );
    }

    #[test]
    fn a_peer_whose_allowance_does_not_cover_a_request_is_told_once_per_tick() {
        let mut budget = ServeBudget::new(ServeLimits {
            global_capacity: 100_000,
            ..limits()
        });
        let _ = budget.admit(&peer(1), Selected, 5);
        budget.spend(&peer(1), Selected, 4_096 - COST - 500);
        assert_eq!(budget.peer_level(&peer(1)), Some(500));
        let half = budget.half_level(Selected);

        assert_eq!(budget.admit(&peer(1), Selected, 5), Charge::Busy);
        assert_eq!(budget.admit(&peer(1), Selected, 5), Charge::Silent);
        assert_eq!(budget.admit(&peer(1), Selected, 5), Charge::Silent);
        // Nothing was charged for them, to the peer or to the node.
        assert_eq!(budget.peer_level(&peer(1)), Some(500));
        assert_eq!(budget.half_level(Selected), half);

        // Another peer is served.
        assert!(matches!(
            budget.admit(&peer(2), Selected, 5),
            Charge::Allowance(_)
        ));

        // The next tick brings 100 bytes: enough for a request, and for
        // 88 bytes of answer.
        assert_eq!(budget.admit(&peer(1), Selected, 6), Charge::Allowance(88));
        assert_eq!(budget.admit(&peer(1), Selected, 6), Charge::Busy);
        assert_eq!(budget.admit(&peer(1), Selected, 6), Charge::Silent);
        // A tick that does not bring enough: told again, once.
        assert_eq!(budget.admit(&peer(1), Selected, 7), Charge::Busy);
        assert_eq!(budget.admit(&peer(1), Selected, 7), Charge::Silent);
    }

    // A peer that is told `Busy` for an answer its allowance does not
    // cover is told once in a tick too, and the one `Busy` of a tick is
    // the one, whichever it was for.
    #[test]
    fn a_peer_is_told_to_wait_for_an_answer_once_per_tick() {
        let mut budget = ServeBudget::new(limits());
        // A peer that never asked has not been told.
        assert!(budget.tell_busy(&peer(9), 5));
        assert_eq!(budget.peer_level(&peer(9)), None);

        let _ = budget.admit(&peer(1), Selected, 5);
        let level = budget.peer_level(&peer(1));
        assert!(budget.tell_busy(&peer(1), 5));
        assert!(!budget.tell_busy(&peer(1), 5));
        assert!(!budget.tell_busy(&peer(1), 5));
        // Telling takes nothing, and another peer is told for itself.
        assert_eq!(budget.peer_level(&peer(1)), level);
        let _ = budget.admit(&peer(2), Selected, 5);
        assert!(budget.tell_busy(&peer(2), 5));

        // Told for an answer, the peer is not told for a request.
        budget.spend(&peer(1), Selected, u64::MAX);
        assert_eq!(budget.admit(&peer(1), Selected, 5), Charge::Silent);

        // The next tick: told for a request, and not for an answer.
        let mut budget = ServeBudget::new(ServeLimits {
            peer_refill: 0,
            ..limits()
        });
        let _ = budget.admit(&peer(1), Selected, 5);
        assert!(budget.tell_busy(&peer(1), 5));
        budget.spend(&peer(1), Selected, u64::MAX);
        assert_eq!(budget.admit(&peer(1), Selected, 6), Charge::Busy);
        assert!(!budget.tell_busy(&peer(1), 6));
        assert!(budget.tell_busy(&peer(1), 7));
        assert_eq!(budget.admit(&peer(1), Selected, 7), Charge::Silent);
    }

    #[test]
    fn an_allowance_regains_its_refill_per_tick_up_to_its_capacity() {
        let mut budget = ServeBudget::new(limits());
        let _ = budget.admit(&peer(1), Admitted, 10);
        budget.spend(&peer(1), Admitted, 2_000);
        assert_eq!(budget.peer_level(&peer(1)), Some(4_096 - COST - 2_000));
        assert_eq!(budget.half_level(Admitted), 3_000 - COST - 2_000);

        // Three ticks: 300 for the peer, 450 for the half.
        let _ = budget.admit(&peer(1), Admitted, 13);
        assert_eq!(
            budget.peer_level(&peer(1)),
            Some(4_096 - 2 * COST - 2_000 + 300)
        );
        assert_eq!(budget.half_level(Admitted), 3_000 + 450 - 2 * COST - 2_000);

        // Long after, both are full and no fuller.
        assert_eq!(
            budget.admit(&peer(1), Admitted, 1_000_000),
            Charge::Allowance(3_000 - COST)
        );
        assert_eq!(budget.peer_level(&peer(1)), Some(4_096 - COST));
    }

    // The clock the budget is told never goes back; if it did, nothing
    // would be regained twice.
    #[test]
    fn a_tick_that_is_not_later_regains_nothing() {
        let mut budget = ServeBudget::new(limits());
        let _ = budget.admit(&peer(1), Admitted, 10);
        let _ = budget.admit(&peer(1), Admitted, 4);
        let _ = budget.admit(&peer(1), Admitted, 10);
        assert_eq!(budget.peer_level(&peer(1)), Some(4_096 - 3 * COST));
        assert_eq!(budget.half_level(Admitted), 3_000 - 3 * COST);
    }

    #[test]
    fn the_nodes_allowance_bounds_what_all_peers_of_a_class_are_served() {
        let mut budget = ServeBudget::new(limits());
        // Five requests of five peers use up 2,560 of the half's 3,000.
        for n in 1..=5 {
            assert!(matches!(
                budget.admit(&peer(n), Admitted, 0),
                Charge::Allowance(_)
            ));
        }
        assert_eq!(budget.half_level(Admitted), 3_000 - 5 * COST);
        // A sixth peer, whose own allowance is full, is told to wait.
        assert_eq!(budget.admit(&peer(6), Admitted, 0), Charge::Busy);
        assert_eq!(budget.admit(&peer(6), Admitted, 0), Charge::Silent);
        assert_eq!(budget.peer_level(&peer(6)), Some(4_096));
        // So is each of the others, once.
        assert_eq!(budget.admit(&peer(1), Admitted, 0), Charge::Busy);
        assert_eq!(budget.admit(&peer(1), Admitted, 0), Charge::Silent);
    }

    // Peers the node admitted use up their half. A peer the node selected
    // finds its own untouched, and the other way round.
    #[test]
    fn each_class_of_peers_draws_on_its_own_half() {
        let mut budget = ServeBudget::new(limits());
        for n in 1..=5 {
            let _ = budget.admit(&peer(n), Admitted, 0);
            budget.spend(&peer(n), Admitted, 3_000);
        }
        assert_eq!(budget.half_level(Admitted), 0);
        assert_eq!(budget.admit(&peer(1), Admitted, 0), Charge::Busy);

        assert_eq!(budget.half_level(Selected), 3_000);
        assert_eq!(
            budget.admit(&peer(9), Selected, 0),
            Charge::Allowance(3_000 - COST)
        );

        let mut budget = ServeBudget::new(limits());
        let _ = budget.admit(&peer(9), Selected, 0);
        budget.spend(&peer(9), Selected, 3_000);
        assert_eq!(budget.half_level(Selected), 0);
        assert_eq!(budget.admit(&peer(8), Selected, 0), Charge::Busy);
        assert_eq!(
            budget.admit(&peer(1), Admitted, 0),
            Charge::Allowance(3_000 - COST)
        );
    }

    // A peer's own allowance is one, whichever half a request draws on.
    #[test]
    fn a_peer_has_one_allowance_of_its_own_in_both_classes() {
        let mut budget = ServeBudget::new(limits());
        let _ = budget.admit(&peer(1), Admitted, 0);
        let _ = budget.admit(&peer(1), Selected, 0);
        assert_eq!(budget.peer_level(&peer(1)), Some(4_096 - 2 * COST));
        assert_eq!(budget.half_level(Admitted), 3_000 - COST);
        assert_eq!(budget.half_level(Selected), 3_000 - COST);
    }

    #[test]
    fn an_answer_larger_than_what_is_left_leaves_nothing() {
        let mut budget = ServeBudget::new(limits());
        let _ = budget.admit(&peer(1), Admitted, 0);
        budget.spend(&peer(1), Admitted, u64::MAX);
        assert_eq!(budget.peer_level(&peer(1)), Some(0));
        assert_eq!(budget.half_level(Admitted), 0);
        // A peer that never asked has no allowance to take from.
        budget.spend(&peer(2), Selected, 10);
        assert_eq!(budget.peer_level(&peer(2)), None);
        assert_eq!(budget.half_level(Selected), 3_000 - 10);
    }

    #[test]
    fn clearing_forgets_every_peer_and_fills_both_halves() {
        let mut budget = ServeBudget::new(limits());
        for class in [Admitted, Selected] {
            let _ = budget.admit(&peer(1), class, 3);
            budget.spend(&peer(1), class, 2_000);
        }
        assert_eq!(budget.admit(&peer(1), Admitted, 3), Charge::Busy);

        budget.clear(3);
        assert_eq!(budget.peer_level(&peer(1)), None);
        assert_eq!(budget.half_level(Admitted), 3_000);
        assert_eq!(budget.half_level(Selected), 3_000);
        // The peer is served, and may be told to wait again in the tick
        // it was told before.
        assert_eq!(
            budget.admit(&peer(1), Admitted, 3),
            Charge::Allowance(3_000 - COST)
        );
        budget.spend(&peer(1), Admitted, 3_000);
        assert_eq!(budget.admit(&peer(1), Admitted, 3), Charge::Busy);
    }

    #[test]
    fn the_largest_settings_and_the_last_tick_overflow_nothing() {
        let vast = ServeLimits {
            peer_capacity: u64::MAX,
            peer_refill: u64::MAX,
            global_capacity: u64::MAX,
            global_refill: u64::MAX,
        };
        let mut budget = ServeBudget::new(vast);
        for now in [0, 1, u64::MAX - 1, u64::MAX] {
            assert_eq!(
                budget.admit(&peer(1), Selected, now),
                Charge::Allowance(RESPONSE_BYTES)
            );
            budget.spend(&peer(1), Selected, u64::MAX);
            assert_eq!(budget.admit(&peer(1), Selected, now), Charge::Busy);
        }
        budget.clear(u64::MAX);
        assert_eq!(budget.half_level(Selected), u64::MAX - u64::MAX / 2);
    }

    proptest! {
        // Whatever peers ask and whenever: a peer is never served more
        // than its capacity and what it regained since it first asked; a
        // class of peers never more than its half and what that regained;
        // a peer is refused only when an allowance does not cover a
        // request, and told so at most once in a tick.
        #[test]
        fn nobody_is_served_beyond_an_allowance(
            peer_capacity in 600_u64..6_000,
            peer_refill in 0_u64..800,
            global_capacity in 1_200_u64..12_000,
            global_refill in 0_u64..1_500,
            asks in proptest::collection::vec((0_u8..4, any::<bool>(), 0_u64..3, 0_u64..=100), 1..80),
        ) {
            let limits = ServeLimits { peer_capacity, peer_refill, global_capacity, global_refill };
            let mut budget = ServeBudget::new(limits);
            let mut now = 0_u64;
            let mut first_asked: BTreeMap<u8, u64> = BTreeMap::new();
            let mut served_to_peer: BTreeMap<u8, u64> = BTreeMap::new();
            let mut served_to_class = [0_u64; 2];
            let mut told: BTreeSet<(u8, u64)> = BTreeSet::new();

            for (n, selected, wait, percent) in asks {
                now += wait;
                let class = if selected { Selected } else { Admitted };
                let (half_capacity, half_refill) = limits.half(class);
                let since = *first_asked.entry(n).or_insert(now);
                match budget.admit(&peer(n), class, now) {
                    Charge::Allowance(allowance) => {
                        let left = budget.peer_level(&peer(n)).expect("the peer asked");
                        prop_assert_eq!(
                            allowance,
                            left.min(budget.half_level(class)).min(RESPONSE_BYTES)
                        );
                        let bytes = allowance * percent / 100;
                        budget.spend(&peer(n), class, bytes);
                        *served_to_peer.entry(n).or_default() += COST + bytes;
                        served_to_class[usize::from(selected)] += COST + bytes;
                    }
                    refused => {
                        let left = budget.peer_level(&peer(n)).expect("the peer asked");
                        prop_assert!(left < COST || budget.half_level(class) < COST);
                        let first_time = told.insert((n, now));
                        prop_assert_eq!(
                            refused,
                            if first_time { Charge::Busy } else { Charge::Silent }
                        );
                    }
                }
                prop_assert!(
                    served_to_peer.get(&n).copied().unwrap_or(0)
                        <= peer_capacity + peer_refill * (now - since)
                );
                prop_assert!(
                    served_to_class[usize::from(selected)] <= half_capacity + half_refill * now
                );
            }
        }
    }
}
