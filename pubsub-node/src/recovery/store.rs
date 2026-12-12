//! The message store: the bodies a node has accepted, kept for their
//! retention.
//!
//! One store serves three purposes, as the CIP has it: duplicate suppression
//! (is this hash held?), the ceiling of two contents per topic, publisher
//! and sequence number (the slot), and the bodies recovery serves.
//!
//! # What is kept
//!
//! - A **body** is an accepted message with the epoch of its first
//!   acceptance and the epoch at which it expires, `first + R + 1` for a
//!   retention of `R` complete epochs. Neither changes once recorded.
//! - A **slot** is one sequence number of one stream. It records at most two
//!   hashes, in the order they were accepted, and for each whether the body
//!   is still held. A slot lives exactly as long as it holds a body; while
//!   it lives it keeps both hashes, so that a third content is refused, and
//!   a content whose body already left is known, after one of the two bodies
//!   is gone. The second content is recorded whether or not its body can be
//!   kept: it was accepted, and it is one of the two.
//!
//! # How a body leaves
//!
//! By expiry, at the first [`evict_expired`](MessageStore::evict_expired)
//! whose epoch is at or after the body's expiry; or early, by a byte bound.
//! Nothing else removes a body.
//!
//! # The byte bounds
//!
//! A body is accounted as its payload length plus
//! [`STORED_OVERHEAD_BYTES`].
//!
//! - **Per stream**, `stream_max_bytes`. A stream over it loses bodies from
//!   its lowest sequence number upwards.
//! - **Per topic**, a share: `store_max_bytes` divided equally among the
//!   topics that have one. A topic over its share loses, from the stream
//!   that holds the most bytes (the lowest publisher among equals), the body
//!   that expires first (the lowest sequence number among equals, then the
//!   content accepted first).
//!
//! When one insertion takes a stream over its bound and the topic over its
//! share, the stream bound is applied first; the share then takes whatever
//! the topic is still over by.
//!
//! A topic gets a share when it is named in
//! [`set_subscribed_topics`](MessageStore::set_subscribed_topics), or with
//! its first body if it was not named. It gives the share up at the first
//! `set_subscribed_topics` that does not name it while it holds no body,
//! and at no other time: a topic whose last body left, by expiry or by a
//! byte bound, still divides the store until the topics are next named.
//! Between two such calls the shares can therefore only shrink.
//!
//! The shares add up to at most `store_max_bytes`, so the store as a whole
//! stays within it. An insertion into a topic that has a share evicts bodies
//! of that topic only: one topic cannot push out another's messages. The
//! shares themselves change only when the set of topics that have one does,
//! and then every topic is brought within its new share at once.
//!
//! The body just inserted is treated like any other. If it is the lowest
//! sequence number of a stream that is over its bound it is the one that
//! leaves: the store keeps the top of a stream. A body that alone exceeds a
//! bound is not stored at all, and nothing is evicted for it. If it is the
//! second content of a slot the slot records its hash without a body; as a
//! first content it leaves no trace, since a slot does not live without a
//! body.
//!
//! # Determinism
//!
//! Every decision is made over ordered collections. The map from hash to
//! body is used for lookups only and never iterated.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Bound;

use super::types::StreamKey;
use super::{COVERED_SIGNATURE_BYTES, STORED_OVERHEAD_BYTES};
use crate::crypto::MessageHash;
use crate::epoch::EpochIndex;
use crate::message::{PublisherId, SignedMessage};
use crate::topic::TopicId;

/// What the slot of a message says about it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SlotVerdict {
    /// The slot records this hash: the content was accepted before, whether
    /// or not its body is still held.
    Duplicate,
    /// The slot records nothing: this is the first content.
    First,
    /// The slot records one other hash: this is the second content.
    Conflict {
        /// The hash of the content accepted first.
        other: MessageHash,
    },
    /// The slot records two other hashes: this content is beyond the pair.
    Excess,
}

/// Which of a slot's two contents, in the order they were accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Position {
    First,
    Second,
}

/// One content recorded in a slot.
#[derive(Clone, Debug)]
struct Recorded {
    hash: MessageHash,
    /// Whether the body is still in the store.
    held: bool,
    /// Whether a chain conflict was already reported for this message.
    conflict_reported: bool,
}

impl Recorded {
    fn held(hash: MessageHash) -> Self {
        Self {
            hash,
            held: true,
            conflict_reported: false,
        }
    }

    /// A content that was accepted and whose body was never kept.
    fn unheld(hash: MessageHash) -> Self {
        Self {
            hash,
            held: false,
            conflict_reported: false,
        }
    }
}

/// One sequence number of one stream: the first content accepted there and,
/// if there was one, the second.
#[derive(Clone, Debug)]
struct SlotEntry {
    first: Recorded,
    second: Option<Recorded>,
}

impl SlotEntry {
    /// The contents recorded, in the order they were accepted.
    fn recorded(&self) -> impl Iterator<Item = &Recorded> {
        std::iter::once(&self.first).chain(self.second.as_ref())
    }

    fn get(&self, position: Position) -> Option<&Recorded> {
        match position {
            Position::First => Some(&self.first),
            Position::Second => self.second.as_ref(),
        }
    }

    fn get_mut(&mut self, position: Position) -> Option<&mut Recorded> {
        match position {
            Position::First => Some(&mut self.first),
            Position::Second => self.second.as_mut(),
        }
    }

    fn position_of(&self, hash: &MessageHash) -> Option<Position> {
        if self.first.hash == *hash {
            Some(Position::First)
        } else if self.second.as_ref().is_some_and(|s| s.hash == *hash) {
            Some(Position::Second)
        } else {
            None
        }
    }

    fn any_held(&self) -> bool {
        self.recorded().any(|recorded| recorded.held)
    }
}

/// A body with what the store recorded when it accepted it.
struct Stored {
    message: SignedMessage,
    first_epoch: EpochIndex,
    expires_at: EpochIndex,
    /// Payload length plus [`STORED_OVERHEAD_BYTES`].
    size: u64,
}

/// The bodies of one stream. Present only while the stream holds a body.
#[derive(Default)]
struct StreamBodies {
    slots: BTreeMap<u64, SlotEntry>,
    /// Every held body by expiry, then sequence number, then position.
    by_expiry: BTreeSet<(EpochIndex, u64, Position)>,
    bytes: u64,
}

/// The bodies of one topic. Present while the topic has a share.
#[derive(Default)]
struct TopicBodies {
    streams: BTreeMap<PublisherId, StreamBodies>,
    /// Every stream by its bytes; among equals the lowest publisher is last.
    by_size: BTreeSet<(u64, Reverse<PublisherId>)>,
    bytes: u64,
}

/// The accepted messages a node holds.
pub(crate) struct MessageStore {
    /// Lookups only; never iterated.
    bodies: HashMap<MessageHash, Stored>,
    /// Every topic that has a share, with its streams.
    topics: BTreeMap<TopicId, TopicBodies>,
    /// The held hashes by the epoch at which they expire.
    expiry: BTreeMap<EpochIndex, BTreeSet<MessageHash>>,
    /// How many held bodies were first accepted in each epoch.
    first_epochs: BTreeMap<EpochIndex, usize>,
    bytes_total: u64,
    store_max_bytes: u64,
    stream_max_bytes: u64,
}

impl MessageStore {
    /// An empty store with these byte bounds and no topic.
    pub(crate) fn new(store_max_bytes: u64, stream_max_bytes: u64) -> Self {
        Self {
            bodies: HashMap::new(),
            topics: BTreeMap::new(),
            expiry: BTreeMap::new(),
            first_epochs: BTreeMap::new(),
            bytes_total: 0,
            store_max_bytes,
            stream_max_bytes,
        }
    }

    // ---- lookups ----------------------------------------------------------

    /// Whether the body with this hash is held.
    pub(crate) fn contains(&self, hash: &MessageHash) -> bool {
        self.bodies.contains_key(hash)
    }

    /// The held message with this hash.
    pub(crate) fn get(&self, hash: &MessageHash) -> Option<&SignedMessage> {
        self.bodies.get(hash).map(|stored| &stored.message)
    }

    /// The epoch in which the held body with this hash was first accepted.
    pub(crate) fn first_epoch(&self, hash: &MessageHash) -> Option<EpochIndex> {
        self.bodies.get(hash).map(|stored| stored.first_epoch)
    }

    /// The epoch at whose start the held body with this hash expires.
    pub(crate) fn expires_at(&self, hash: &MessageHash) -> Option<EpochIndex> {
        self.bodies.get(hash).map(|stored| stored.expires_at)
    }

    /// What the slot at `sequence` of `stream` says about `hash`.
    pub(crate) fn verdict(
        &self,
        stream: &StreamKey,
        sequence: u64,
        hash: &MessageHash,
    ) -> SlotVerdict {
        let Some(entry) = self.slot(stream, sequence) else {
            return SlotVerdict::First;
        };
        if entry.position_of(hash).is_some() {
            return SlotVerdict::Duplicate;
        }
        match entry.second {
            None => SlotVerdict::Conflict {
                other: entry.first.hash.clone(),
            },
            Some(_) => SlotVerdict::Excess,
        }
    }

    /// The hashes recorded at the slot, held or not, in the order they were
    /// accepted. Empty when no body is held there.
    pub(crate) fn slot_hashes(&self, stream: &StreamKey, sequence: u64) -> Vec<MessageHash> {
        self.slot(stream, sequence)
            .into_iter()
            .flat_map(SlotEntry::recorded)
            .map(|recorded| recorded.hash.clone())
            .collect()
    }

    /// The bodies held at the slot, in the order they were accepted.
    pub(crate) fn slot_bodies(
        &self,
        stream: &StreamKey,
        sequence: u64,
    ) -> Vec<(&MessageHash, &SignedMessage)> {
        self.slot(stream, sequence)
            .into_iter()
            .flat_map(SlotEntry::recorded)
            .filter_map(|recorded| {
                self.bodies
                    .get(&recorded.hash)
                    .map(|stored| (&recorded.hash, &stored.message))
            })
            .collect()
    }

    /// The highest sequence number of `stream`, at most `upto`, at which a
    /// body is held.
    pub(crate) fn highest_held(&self, stream: &StreamKey, upto: u64) -> Option<u64> {
        // A slot lives only while it holds a body, so the last slot in range
        // is the answer.
        self.stream(stream)?
            .slots
            .range(..=upto)
            .next_back()
            .map(|(sequence, _)| *sequence)
    }

    /// The lowest sequence number of `stream`, at least `from`, at which a
    /// body is held.
    pub(crate) fn lowest_held(&self, stream: &StreamKey, from: u64) -> Option<u64> {
        // As above: a slot lives only while it holds a body.
        self.stream(stream)?
            .slots
            .range(from..)
            .next()
            .map(|(sequence, _)| *sequence)
    }

    /// The publishers of `topic` with at least one held body, in ascending
    /// order of their keys, strictly after `after` if one is given.
    pub(crate) fn streams_of_topic<'a>(
        &'a self,
        topic: &TopicId,
        after: Option<&PublisherId>,
    ) -> impl Iterator<Item = &'a PublisherId> {
        let lower = after.map_or(Bound::Unbounded, Bound::Excluded);
        // The range is made here, so that what is returned borrows the store
        // and not `after`.
        let streams = self.topics.get(topic).map(|bodies| {
            bodies
                .streams
                .range::<PublisherId, _>((lower, Bound::Unbounded))
        });
        streams
            .into_iter()
            .flatten()
            .map(|(publisher, _)| publisher)
    }

    /// The earliest epoch in which a held body was first accepted.
    pub(crate) fn min_first_epoch(&self) -> Option<EpochIndex> {
        self.first_epochs.keys().next().copied()
    }

    /// How many bodies are held.
    pub(crate) fn len(&self) -> usize {
        self.bodies.len()
    }

    /// The accounted size of the held bodies.
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes_total
    }

    /// The accounted size of the bodies held for `topic`.
    pub(crate) fn topic_bytes(&self, topic: &TopicId) -> u64 {
        self.topics.get(topic).map_or(0, |bodies| bodies.bytes)
    }

    /// The accounted size of the bodies held for `stream`.
    pub(crate) fn stream_bytes(&self, stream: &StreamKey) -> u64 {
        self.stream(stream).map_or(0, |bodies| bodies.bytes)
    }

    /// The bytes each topic with a share may hold.
    pub(crate) fn topic_share(&self) -> u64 {
        self.share_among(self.topics.len())
    }

    // ---- changes ----------------------------------------------------------

    /// Store an accepted message under its hash, first accepted in
    /// `first_epoch`, for a retention of `retention` complete epochs. The
    /// caller has clamped the retention; the stream and the sequence number
    /// are the message's own.
    ///
    /// Returns the hashes of the bodies that left the store to keep it
    /// within its byte bounds, the one just given among them if it could not
    /// be kept. A second content that could not be kept is recorded in its
    /// slot all the same, so that the slot's pair is complete.
    ///
    /// Nothing is stored, and nothing is returned, if the slot's
    /// [`verdict`](Self::verdict) on the hash is not
    /// [`First`](SlotVerdict::First) or [`Conflict`](SlotVerdict::Conflict):
    /// a content the slot records keeps its first acceptance, and a third
    /// content is not recorded.
    pub(crate) fn insert(
        &mut self,
        hash: MessageHash,
        message: SignedMessage,
        first_epoch: EpochIndex,
        retention: u64,
    ) -> Vec<MessageHash> {
        let stream = StreamKey::of(&message);
        let sequence = message.plain.sequence;
        let position = match self.verdict(&stream, sequence, &hash) {
            SlotVerdict::Duplicate | SlotVerdict::Excess => return Vec::new(),
            SlotVerdict::First => Position::First,
            SlotVerdict::Conflict { .. } => Position::Second,
        };
        // A hash names one body. One that is held under another slot was
        // not computed from this message.
        if self.bodies.contains_key(&hash) {
            return Vec::new();
        }

        let size = accounted_size(&message);
        let joins = !self.topics.contains_key(&stream.topic);
        let share = self.share_among(self.topics.len().saturating_add(usize::from(joins)));
        if size > self.stream_max_bytes || size > share {
            // The body cannot be held. As the second content of a slot it
            // was accepted all the same and is one of the two the slot may
            // record: a later content must find the pair complete.
            if position == Position::Second {
                self.record_unheld_second(&stream, sequence, &hash);
            }
            return vec![hash];
        }

        let expires_at = EpochIndex::new(
            first_epoch
                .get()
                .saturating_add(retention)
                .saturating_add(1),
        );
        let topic = self.topics.entry(stream.topic.clone()).or_default();
        if let Some(bodies) = topic.streams.get(&stream.publisher) {
            topic
                .by_size
                .remove(&(bodies.bytes, Reverse(stream.publisher.clone())));
        }
        let bodies = topic.streams.entry(stream.publisher.clone()).or_default();
        match position {
            Position::First => {
                let entry = SlotEntry {
                    first: Recorded::held(hash.clone()),
                    second: None,
                };
                bodies.slots.insert(sequence, entry);
            }
            Position::Second => {
                if let Some(entry) = bodies.slots.get_mut(&sequence) {
                    entry.second = Some(Recorded::held(hash.clone()));
                }
            }
        }
        bodies.by_expiry.insert((expires_at, sequence, position));
        bodies.bytes = bodies.bytes.saturating_add(size);
        topic
            .by_size
            .insert((bodies.bytes, Reverse(stream.publisher.clone())));
        topic.bytes = topic.bytes.saturating_add(size);
        self.bytes_total = self.bytes_total.saturating_add(size);
        self.expiry
            .entry(expires_at)
            .or_default()
            .insert(hash.clone());
        let count = self.first_epochs.entry(first_epoch).or_insert(0);
        *count = count.saturating_add(1);
        self.bodies.insert(
            hash,
            Stored {
                message,
                first_epoch,
                expires_at,
                size,
            },
        );

        let mut evicted = Vec::new();
        self.trim_stream(&stream, &mut evicted);
        if joins {
            // One more topic has a share, so every share shrank.
            self.trim_every_topic(&mut evicted);
        } else {
            self.trim_topic(&stream.topic, &mut evicted);
        }
        evicted
    }

    /// Remove every body whose expiry is at or before `current`, the epoch
    /// being installed. Returns how many were removed.
    pub(crate) fn evict_expired(&mut self, current: EpochIndex) -> usize {
        let mut removed = 0_usize;
        while let Some(entry) = self.expiry.first_entry() {
            if *entry.key() > current {
                break;
            }
            for hash in entry.remove() {
                if self.remove_body(&hash) {
                    removed = removed.saturating_add(1);
                }
            }
        }
        removed
    }

    /// Divide the store among the topics subscribed in the epoch being
    /// installed. A topic that is not named keeps a share while it holds a
    /// body, so that its bodies stay for their retention, and gives it up
    /// here once it holds none. Call after
    /// [`evict_expired`](Self::evict_expired).
    ///
    /// Returns the hashes of the bodies that left because their topic was
    /// over its new share.
    pub(crate) fn set_subscribed_topics<'a>(
        &mut self,
        subscribed: impl IntoIterator<Item = &'a TopicId>,
    ) -> Vec<MessageHash> {
        let subscribed: BTreeSet<&TopicId> = subscribed.into_iter().collect();
        self.topics
            .retain(|topic, bodies| !bodies.streams.is_empty() || subscribed.contains(topic));
        for topic in subscribed {
            if !self.topics.contains_key(topic) {
                self.topics.insert(topic.clone(), TopicBodies::default());
            }
        }
        let mut evicted = Vec::new();
        self.trim_every_topic(&mut evicted);
        evicted
    }

    /// Note that a chain conflict was reported for the message with this
    /// hash at this slot. Returns `true` the first time, and `false` if it
    /// was noted before or the slot does not record the hash.
    pub(crate) fn mark_conflict_reported(
        &mut self,
        stream: &StreamKey,
        sequence: u64,
        hash: &MessageHash,
    ) -> bool {
        let Some(entry) = self
            .topics
            .get_mut(&stream.topic)
            .and_then(|topic| topic.streams.get_mut(&stream.publisher))
            .and_then(|bodies| bodies.slots.get_mut(&sequence))
        else {
            return false;
        };
        let Some(recorded) = entry
            .position_of(hash)
            .and_then(|position| entry.get_mut(position))
        else {
            return false;
        };
        !std::mem::replace(&mut recorded.conflict_reported, true)
    }

    // ---- internals --------------------------------------------------------

    fn stream(&self, stream: &StreamKey) -> Option<&StreamBodies> {
        self.topics
            .get(&stream.topic)?
            .streams
            .get(&stream.publisher)
    }

    fn slot(&self, stream: &StreamKey, sequence: u64) -> Option<&SlotEntry> {
        self.stream(stream)?.slots.get(&sequence)
    }

    /// Record `hash`, without a body, as the second content of a slot. For
    /// a verdict of [`Conflict`](SlotVerdict::Conflict) only: the slot then
    /// lives and has no second content.
    fn record_unheld_second(&mut self, stream: &StreamKey, sequence: u64, hash: &MessageHash) {
        let entry = self
            .topics
            .get_mut(&stream.topic)
            .and_then(|topic| topic.streams.get_mut(&stream.publisher))
            .and_then(|bodies| bodies.slots.get_mut(&sequence));
        if let Some(entry) = entry {
            entry.second = Some(Recorded::unheld(hash.clone()));
        }
    }

    /// The share of each of `topics` topics; the whole store for none.
    fn share_among(&self, topics: usize) -> u64 {
        let topics = u64::try_from(topics).unwrap_or(u64::MAX).max(1);
        self.store_max_bytes / topics
    }

    /// Remove one body and every trace of it but its hash in a slot that
    /// still holds the other body. Returns whether it was held.
    fn remove_body(&mut self, hash: &MessageHash) -> bool {
        let Some(stored) = self.bodies.remove(hash) else {
            return false;
        };
        self.bytes_total = self.bytes_total.saturating_sub(stored.size);
        if let Some(expiring) = self.expiry.get_mut(&stored.expires_at) {
            expiring.remove(hash);
            if expiring.is_empty() {
                self.expiry.remove(&stored.expires_at);
            }
        }
        if let Some(count) = self.first_epochs.get_mut(&stored.first_epoch) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.first_epochs.remove(&stored.first_epoch);
            }
        }

        let plain = &stored.message.plain;
        let Some(topic) = self.topics.get_mut(&plain.topic) else {
            return true;
        };
        topic.bytes = topic.bytes.saturating_sub(stored.size);
        let Some(bodies) = topic.streams.get_mut(&plain.publisher_id) else {
            return true;
        };
        topic
            .by_size
            .remove(&(bodies.bytes, Reverse(plain.publisher_id.clone())));
        bodies.bytes = bodies.bytes.saturating_sub(stored.size);
        if let Some(entry) = bodies.slots.get_mut(&plain.sequence) {
            if let Some(position) = entry.position_of(hash) {
                if let Some(recorded) = entry.get_mut(position) {
                    recorded.held = false;
                }
                bodies
                    .by_expiry
                    .remove(&(stored.expires_at, plain.sequence, position));
            }
            if !entry.any_held() {
                bodies.slots.remove(&plain.sequence);
            }
        }
        if bodies.slots.is_empty() {
            topic.streams.remove(&plain.publisher_id);
        } else {
            topic
                .by_size
                .insert((bodies.bytes, Reverse(plain.publisher_id.clone())));
        }
        true
    }

    /// Bring `stream` within the stream bound, lowest sequence number first.
    fn trim_stream(&mut self, stream: &StreamKey, evicted: &mut Vec<MessageHash>) {
        while let Some(victim) = self.stream_victim(stream) {
            if !self.remove_body(&victim) {
                break;
            }
            evicted.push(victim);
        }
    }

    /// The body `stream` loses next, if it is over the stream bound.
    fn stream_victim(&self, stream: &StreamKey) -> Option<MessageHash> {
        let bodies = self.stream(stream)?;
        if bodies.bytes <= self.stream_max_bytes {
            return None;
        }
        let (_, entry) = bodies.slots.first_key_value()?;
        entry
            .recorded()
            .find(|recorded| recorded.held)
            .map(|recorded| recorded.hash.clone())
    }

    /// Bring `topic` within its share: from its largest stream, the body
    /// that expires first.
    fn trim_topic(&mut self, topic: &TopicId, evicted: &mut Vec<MessageHash>) {
        while let Some(victim) = self.topic_victim(topic) {
            if !self.remove_body(&victim) {
                break;
            }
            evicted.push(victim);
        }
    }

    /// The body `topic` loses next, if it is over its share.
    fn topic_victim(&self, topic: &TopicId) -> Option<MessageHash> {
        let bodies = self.topics.get(topic)?;
        if bodies.bytes <= self.topic_share() {
            return None;
        }
        let (_, Reverse(publisher)) = bodies.by_size.last()?;
        let stream = bodies.streams.get(publisher)?;
        let (_, sequence, position) = stream.by_expiry.first()?;
        stream
            .slots
            .get(sequence)?
            .get(*position)
            .map(|recorded| recorded.hash.clone())
    }

    /// Bring every topic within its share, in the order of the topics.
    fn trim_every_topic(&mut self, evicted: &mut Vec<MessageHash>) {
        let share = self.topic_share();
        let over: Vec<TopicId> = self
            .topics
            .iter()
            .filter(|(_, bodies)| bodies.bytes > share)
            .map(|(topic, _)| topic.clone())
            .collect();
        for topic in over {
            self.trim_topic(&topic, evicted);
        }
    }
}

/// What a message counts for in the store: its payload length plus
/// [`STORED_OVERHEAD_BYTES`], plus what its signature is longer than the
/// [`COVERED_SIGNATURE_BYTES`] the overhead covers. An Ed25519 message
/// counts exactly as before.
pub(crate) fn accounted_size(message: &SignedMessage) -> u64 {
    let payload = message.plain.payload.opaque_bytes().len();
    let signature = message.signature.as_bytes().len();
    u64::try_from(payload)
        .unwrap_or(u64::MAX)
        .saturating_add(STORED_OVERHEAD_BYTES)
        .saturating_add(
            u64::try_from(signature)
                .unwrap_or(u64::MAX)
                .saturating_sub(COVERED_SIGNATURE_BYTES),
        )
}

#[cfg(test)]
mod tests {
    use std::cmp::Reverse;
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::{MessageStore, Position, SlotVerdict};
    use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp};
    use crate::epoch::EpochIndex;
    use crate::message::{MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::recovery::types::StreamKey;
    use crate::recovery::STORED_OVERHEAD_BYTES;
    use crate::topic::TopicId;

    // ---- building ---------------------------------------------------------

    fn topic(n: u8) -> TopicId {
        TopicId::from_id([n; 32])
    }

    fn publisher(n: u8) -> PublisherId {
        PublisherId::new(PublicKey::new(vec![n; 32]))
    }

    fn stream(topic_n: u8, publisher_n: u8) -> StreamKey {
        StreamKey {
            topic: topic(topic_n),
            publisher: publisher(publisher_n),
        }
    }

    fn epoch(index: u64) -> EpochIndex {
        EpochIndex::new(index)
    }

    /// A message that the store accounts as `size` bytes. Two messages with
    /// the same stream and sequence number and different `variant`s have
    /// different signed content.
    fn message(
        topic_n: u8,
        publisher_n: u8,
        sequence: u64,
        variant: u8,
        size: u64,
    ) -> (MessageHash, SignedMessage) {
        let payload_len = size
            .checked_sub(STORED_OVERHEAD_BYTES)
            .and_then(|len| usize::try_from(len).ok())
            .expect("a stored message counts for at least the overhead");
        let plain = PlainMessage {
            scheme: crate::SignatureScheme::Ed25519,
            topic: topic(topic_n),
            publisher_id: publisher(publisher_n),
            parent_hash: None,
            sequence,
            timestamp: Timestamp::from_millis(u64::from(variant)),
            payload: MessagePayload::Opaque(vec![variant; payload_len].into()),
        };
        let hash = MessageHash::of(&plain);
        let signed = SignedMessage {
            plain,
            signature: Signature::new(Vec::new()),
        };
        (hash, signed)
    }

    /// Insert a message of `size` bytes and return its hash with what left.
    #[allow(clippy::too_many_arguments)] // one argument per coordinate of a stored message
    fn put(
        store: &mut MessageStore,
        topic_n: u8,
        publisher_n: u8,
        sequence: u64,
        variant: u8,
        size: u64,
        first_epoch: u64,
        retention: u64,
    ) -> (MessageHash, Vec<MessageHash>) {
        let (hash, signed) = message(topic_n, publisher_n, sequence, variant, size);
        let evicted = store.insert(hash.clone(), signed, epoch(first_epoch), retention);
        (hash, evicted)
    }

    /// A store large enough that no byte bound is reached.
    fn roomy() -> MessageStore {
        MessageStore::new(1 << 40, 1 << 40)
    }

    // ---- the invariants, checked from scratch -----------------------------

    /// Recompute every index and counter from the bodies and compare; check
    /// the byte bounds.
    fn assert_invariants(store: &MessageStore) {
        let mut held_in_slots = 0_usize;
        let mut total = 0_u64;
        for (topic_id, topic) in &store.topics {
            let mut topic_bytes = 0_u64;
            let mut by_size = BTreeSet::new();
            for (publisher_id, bodies) in &topic.streams {
                assert!(!bodies.slots.is_empty(), "a stream is kept without a slot");
                let mut stream_bytes = 0_u64;
                let mut by_expiry = BTreeSet::new();
                for (sequence, entry) in &bodies.slots {
                    assert!(entry.any_held(), "a slot is kept without a held body");
                    if let Some(second) = &entry.second {
                        assert_ne!(entry.first.hash, second.hash, "a slot records a hash twice");
                    }
                    for position in [Position::First, Position::Second] {
                        let Some(recorded) = entry.get(position) else {
                            continue;
                        };
                        let stored = store.bodies.get(&recorded.hash);
                        assert_eq!(
                            stored.is_some(),
                            recorded.held,
                            "a slot's held flag and the bodies disagree",
                        );
                        let Some(stored) = stored else { continue };
                        held_in_slots += 1;
                        let plain = &stored.message.plain;
                        assert_eq!(&plain.topic, topic_id);
                        assert_eq!(&plain.publisher_id, publisher_id);
                        assert_eq!(plain.sequence, *sequence);
                        let payload = u64::try_from(plain.payload.opaque_bytes().len())
                            .expect("a payload length fits a u64");
                        let signature = stored.message.signature.as_bytes().len() as u64;
                        assert_eq!(
                            stored.size,
                            payload + STORED_OVERHEAD_BYTES + signature.saturating_sub(64)
                        );
                        stream_bytes += stored.size;
                        by_expiry.insert((stored.expires_at, *sequence, position));
                    }
                }
                assert_eq!(bodies.bytes, stream_bytes, "a stream's byte count");
                assert_eq!(bodies.by_expiry, by_expiry, "a stream's expiry index");
                assert!(
                    bodies.bytes <= store.stream_max_bytes,
                    "a stream is over the stream bound",
                );
                by_size.insert((stream_bytes, Reverse(publisher_id.clone())));
                topic_bytes += stream_bytes;
            }
            assert_eq!(topic.bytes, topic_bytes, "a topic's byte count");
            assert_eq!(topic.by_size, by_size, "a topic's size index");
            assert!(
                topic.bytes <= store.topic_share(),
                "a topic is over its share"
            );
            total += topic_bytes;
        }
        // Each held flag found its body above; were one body held in two
        // slots, there would be more flags than bodies.
        assert_eq!(held_in_slots, store.bodies.len(), "bodies and held flags");
        assert_eq!(store.bytes_total, total, "the total byte count");
        assert!(
            store.bytes_total <= store.store_max_bytes,
            "the store is over its bound",
        );

        let mut expiry: BTreeMap<EpochIndex, BTreeSet<MessageHash>> = BTreeMap::new();
        let mut first_epochs: BTreeMap<EpochIndex, usize> = BTreeMap::new();
        for (hash, stored) in &store.bodies {
            expiry
                .entry(stored.expires_at)
                .or_default()
                .insert(hash.clone());
            *first_epochs.entry(stored.first_epoch).or_default() += 1;
        }
        assert_eq!(store.expiry, expiry, "the expiry index");
        assert_eq!(store.first_epochs, first_epochs, "the first-epoch counts");
        assert_eq!(store.len(), store.bodies.len());
        assert_eq!(store.bytes(), total);
    }

    // ---- verdicts ---------------------------------------------------------

    // A message counts its payload and the overhead, and what its
    // signature is longer than an Ed25519 one: version 1 as before, the
    // largest version 2 message at the largest accounted size; a stream at
    // its smallest bound holds two of those.
    #[test]
    fn a_long_signature_counts_beyond_the_overhead() {
        use crate::cip::message::MAX_PAYLOAD_LEN;
        use crate::crypto::scheme::SignatureScheme;
        use crate::recovery::config::MIN_STREAM_MAX_BYTES;
        use crate::recovery::LARGEST_ACCOUNTED_BYTES;

        let sized = |payload: usize, signature: usize, scheme: SignatureScheme, variant: u8| {
            let (_, mut signed) = message(1, 1, 0, variant, STORED_OVERHEAD_BYTES + payload as u64);
            signed.plain.scheme = scheme;
            signed.signature = Signature::new(vec![0; signature]);
            signed
        };
        let ed25519 = sized(100, 64, SignatureScheme::Ed25519, 0);
        assert_eq!(super::accounted_size(&ed25519), 100 + 256);
        let slh = SignatureScheme::SlhDsaSha2_128s;
        let small = sized(100, 7_856, slh, 0);
        assert_eq!(super::accounted_size(&small), 100 + 256 + 7_792);
        let largest = sized(MAX_PAYLOAD_LEN, 7_856, slh, 1);
        assert_eq!(super::accounted_size(&largest), LARGEST_ACCOUNTED_BYTES);

        let mut store = MessageStore::new(MIN_STREAM_MAX_BYTES, MIN_STREAM_MAX_BYTES);
        let other = sized(MAX_PAYLOAD_LEN, 7_856, slh, 2);
        for signed in [largest, other] {
            let hash = MessageHash::of(&signed.plain);
            assert_eq!(store.insert(hash, signed, epoch(1), 2), Vec::new());
        }
        assert_eq!(store.bytes(), MIN_STREAM_MAX_BYTES);
        assert_invariants(&store);
    }

    #[test]
    fn a_slot_says_first_then_conflict_then_excess_and_duplicate_for_what_it_records() {
        let mut store = roomy();
        let key = stream(1, 1);
        let (a, message_a) = message(1, 1, 7, 0, 300);
        let (b, message_b) = message(1, 1, 7, 1, 300);
        let (c, message_c) = message(1, 1, 7, 2, 300);

        assert_eq!(store.verdict(&key, 7, &a), SlotVerdict::First);
        assert!(store
            .insert(a.clone(), message_a.clone(), epoch(0), 2)
            .is_empty());
        assert!(store.contains(&a));
        assert_eq!(store.get(&a), Some(&message_a));

        assert_eq!(store.verdict(&key, 7, &a), SlotVerdict::Duplicate);
        assert_eq!(
            store.verdict(&key, 7, &b),
            SlotVerdict::Conflict { other: a.clone() }
        );
        assert!(store.insert(b.clone(), message_b, epoch(0), 2).is_empty());
        assert!(store.contains(&b));

        assert_eq!(store.verdict(&key, 7, &a), SlotVerdict::Duplicate);
        assert_eq!(store.verdict(&key, 7, &b), SlotVerdict::Duplicate);
        assert_eq!(store.verdict(&key, 7, &c), SlotVerdict::Excess);
        assert_eq!(store.slot_hashes(&key, 7), vec![a, b]);

        // A third content is neither stored nor recorded.
        assert!(store.insert(c.clone(), message_c, epoch(0), 2).is_empty());
        assert!(!store.contains(&c));
        assert_eq!(store.get(&c), None);
        assert_eq!(store.len(), 2);
        assert_eq!(store.verdict(&key, 7, &c), SlotVerdict::Excess);
        assert_invariants(&store);
    }

    #[test]
    fn a_slot_is_one_sequence_number_of_one_stream() {
        let mut store = roomy();
        let (a, _) = put(&mut store, 1, 1, 7, 0, 300, 0, 2);
        let (other, _) = message(1, 1, 7, 1, 300);

        // The same sequence number of another publisher, of another topic,
        // and another sequence number of the same stream are other slots.
        assert_eq!(store.verdict(&stream(1, 2), 7, &other), SlotVerdict::First);
        assert_eq!(store.verdict(&stream(2, 1), 7, &other), SlotVerdict::First);
        assert_eq!(store.verdict(&stream(1, 1), 8, &other), SlotVerdict::First);
        assert_eq!(store.verdict(&stream(1, 1), 6, &other), SlotVerdict::First);
        assert_eq!(
            store.verdict(&stream(1, 1), 7, &other),
            SlotVerdict::Conflict { other: a }
        );
    }

    #[test]
    fn inserting_what_a_slot_records_changes_nothing() {
        let mut store = roomy();
        let (a, message_a) = message(1, 1, 7, 0, 300);
        assert!(store
            .insert(a.clone(), message_a.clone(), epoch(4), 2)
            .is_empty());
        let bytes = store.bytes();

        // Again, later and with another retention.
        assert!(store.insert(a.clone(), message_a, epoch(6), 9).is_empty());
        assert_eq!(store.len(), 1);
        assert_eq!(store.bytes(), bytes);
        assert_eq!(store.first_epoch(&a), Some(epoch(4)));
        assert_eq!(store.expires_at(&a), Some(epoch(7)));
        assert_eq!(store.slot_hashes(&stream(1, 1), 7), vec![a]);
        assert_invariants(&store);
    }

    // A hash names one body. The store is given the hash with the message
    // and does not compute it, so it must not let one hash stand for two.
    #[test]
    fn a_hash_that_is_held_is_not_stored_again_for_another_slot() {
        let mut store = roomy();
        let (hash, first) = message(1, 1, 7, 0, 300);
        let (_, elsewhere) = message(1, 2, 9, 0, 400);
        assert!(store
            .insert(hash.clone(), first.clone(), epoch(0), 2)
            .is_empty());

        assert!(store
            .insert(hash.clone(), elsewhere, epoch(0), 2)
            .is_empty());
        assert_eq!(store.len(), 1);
        assert_eq!(store.get(&hash), Some(&first));
        assert_eq!(store.slot_hashes(&stream(1, 2), 9), Vec::new());
        assert_eq!(store.bytes(), 300);
        assert_invariants(&store);
    }

    // ---- retention --------------------------------------------------------

    // The CIP's example: R = 2, first accepted during epoch 10, cached
    // through epochs 11 and 12, eligible for eviction when epoch 13 begins.
    #[test]
    fn a_body_accepted_in_epoch_10_with_retention_2_leaves_at_epoch_13() {
        let mut store = roomy();
        let (a, _) = put(&mut store, 1, 1, 0, 0, 300, 10, 2);
        assert_eq!(store.first_epoch(&a), Some(epoch(10)));
        assert_eq!(store.expires_at(&a), Some(epoch(13)));

        assert_eq!(store.evict_expired(epoch(10)), 0);
        assert_eq!(store.evict_expired(epoch(11)), 0);
        assert_eq!(store.evict_expired(epoch(12)), 0);
        assert!(store.contains(&a));
        assert_eq!(store.evict_expired(epoch(13)), 1);
        assert!(!store.contains(&a));
        assert_eq!(store.len(), 0);
        assert_eq!(store.bytes(), 0);
        assert_eq!(store.first_epoch(&a), None);
        assert_eq!(store.expires_at(&a), None);
        assert_invariants(&store);
    }

    #[test]
    fn expiry_is_by_the_epoch_installed_whatever_was_skipped() {
        let mut store = roomy();
        let (early, _) = put(&mut store, 1, 1, 0, 0, 300, 3, 1); // expires at 5
        let (middle, _) = put(&mut store, 1, 1, 1, 0, 300, 3, 4); // expires at 8
        let (late, _) = put(&mut store, 1, 2, 0, 0, 300, 9, 2); // expires at 12

        // From epoch 3 straight to epoch 8: both of the first two are due.
        assert_eq!(store.evict_expired(epoch(8)), 2);
        assert!(!store.contains(&early));
        assert!(!store.contains(&middle));
        assert!(store.contains(&late));
        // An install of an earlier index removes nothing more.
        assert_eq!(store.evict_expired(epoch(4)), 0);
        assert_eq!(store.evict_expired(epoch(11)), 0);
        assert_eq!(store.evict_expired(epoch(u64::MAX)), 1);
        assert_eq!(store.len(), 0);
        assert_invariants(&store);
    }

    // A duplicate must not change the first-acceptance epoch or extend the
    // expiry.
    #[test]
    fn a_duplicate_neither_moves_the_first_epoch_nor_extends_the_expiry() {
        let mut store = roomy();
        let (a, message_a) = message(1, 1, 0, 0, 300);
        store.insert(a.clone(), message_a.clone(), epoch(10), 2);
        store.evict_expired(epoch(12));
        assert!(store.insert(a.clone(), message_a, epoch(12), 2).is_empty());
        assert_eq!(store.first_epoch(&a), Some(epoch(10)));
        assert_eq!(store.expires_at(&a), Some(epoch(13)));
        assert_eq!(store.evict_expired(epoch(13)), 1);
        assert!(!store.contains(&a));
    }

    #[test]
    fn an_expiry_beyond_the_last_epoch_is_the_last_epoch() {
        let mut store = roomy();
        let (near_the_end, _) = put(&mut store, 1, 1, 0, 0, 300, u64::MAX - 1, 5);
        let (long, _) = put(&mut store, 1, 1, 1, 0, 300, 3, u64::MAX);
        let (at_the_end, _) = put(&mut store, 1, 1, 2, 0, 300, u64::MAX, 0);
        for hash in [&near_the_end, &long, &at_the_end] {
            assert_eq!(store.expires_at(hash), Some(epoch(u64::MAX)));
        }
        assert_eq!(store.evict_expired(epoch(u64::MAX - 1)), 0);
        assert_eq!(store.evict_expired(epoch(u64::MAX)), 3);
        assert_invariants(&store);
    }

    #[test]
    fn a_retention_of_zero_keeps_a_body_for_its_own_epoch_only() {
        let mut store = roomy();
        let (a, _) = put(&mut store, 1, 1, 0, 0, 300, 6, 0);
        assert_eq!(store.expires_at(&a), Some(epoch(7)));
        assert_eq!(store.evict_expired(epoch(6)), 0);
        assert_eq!(store.evict_expired(epoch(7)), 1);
    }

    proptest! {
        // Held at every install up to e + R, gone at every install from
        // e + R + 1, for installs that repeat and skip; a duplicate in
        // between, at a later epoch and with another retention, changes
        // neither epoch.
        #[test]
        fn a_body_is_held_through_epoch_e_plus_r_and_gone_from_the_next(
            first in 0u64..1000,
            retention in 0u64..70,
            steps in proptest::collection::vec((0u64..6, 0u64..100), 1..40),
        ) {
            let mut store = roomy();
            let (hash, signed) = message(1, 1, 0, 0, 300);
            let evicted = store.insert(hash.clone(), signed.clone(), epoch(first), retention);
            prop_assert!(evicted.is_empty());
            let last_held = first + retention;

            let mut current = first;
            let mut gone = false;
            for (advance, other_retention) in steps {
                current += advance;
                let removed = store.evict_expired(epoch(current));
                let due = current > last_held;
                prop_assert_eq!(removed, usize::from(due && !gone));
                gone |= due;
                prop_assert_eq!(store.contains(&hash), !due);
                if due {
                    break;
                }
                prop_assert!(store
                    .insert(hash.clone(), signed.clone(), epoch(current), other_retention)
                    .is_empty());
                prop_assert_eq!(store.first_epoch(&hash), Some(epoch(first)));
                prop_assert_eq!(store.expires_at(&hash), Some(epoch(last_held + 1)));
            }
            assert_invariants(&store);
        }
    }

    // ---- the two-content ceiling ------------------------------------------

    #[test]
    fn the_ceiling_survives_the_expiry_of_the_first_body() {
        let mut store = roomy();
        let key = stream(1, 1);
        let (a, message_a) = message(1, 1, 7, 0, 300);
        let (b, message_b) = message(1, 1, 7, 1, 300);
        let (c, message_c) = message(1, 1, 7, 2, 300);
        store.insert(a.clone(), message_a.clone(), epoch(0), 1); // expires at 2
        store.insert(b.clone(), message_b.clone(), epoch(1), 1); // expires at 3

        assert_eq!(store.evict_expired(epoch(2)), 1);
        assert!(!store.contains(&a));
        assert!(store.contains(&b));

        // The slot still records both: a third content is beyond the pair,
        // and the content whose body left is known.
        assert_eq!(store.slot_hashes(&key, 7), vec![a.clone(), b.clone()]);
        assert_eq!(store.slot_bodies(&key, 7), vec![(&b, &message_b)]);
        assert_eq!(store.verdict(&key, 7, &c), SlotVerdict::Excess);
        assert_eq!(store.verdict(&key, 7, &a), SlotVerdict::Duplicate);
        assert_eq!(store.verdict(&key, 7, &b), SlotVerdict::Duplicate);
        assert!(store.insert(c.clone(), message_c, epoch(2), 1).is_empty());
        assert!(!store.contains(&c));
        // The body that left is not taken back.
        assert!(store.insert(a.clone(), message_a, epoch(2), 1).is_empty());
        assert!(!store.contains(&a));
        assert_eq!(store.len(), 1);
        assert_invariants(&store);

        // Once neither body is held the slot is forgotten.
        assert_eq!(store.evict_expired(epoch(3)), 1);
        assert_eq!(store.slot_hashes(&key, 7), Vec::new());
        assert_eq!(store.verdict(&key, 7, &c), SlotVerdict::First);
        assert_eq!(store.verdict(&key, 7, &a), SlotVerdict::First);
        assert_invariants(&store);
    }

    #[test]
    fn the_ceiling_survives_the_expiry_of_the_second_body() {
        let mut store = roomy();
        let key = stream(1, 1);
        let (a, message_a) = message(1, 1, 7, 0, 300);
        let (b, message_b) = message(1, 1, 7, 1, 300);
        let (c, _) = message(1, 1, 7, 2, 300);
        store.insert(a.clone(), message_a.clone(), epoch(0), 3); // expires at 4
        store.insert(b.clone(), message_b, epoch(0), 1); // expires at 2

        assert_eq!(store.evict_expired(epoch(2)), 1);
        assert!(store.contains(&a));
        assert!(!store.contains(&b));
        assert_eq!(store.slot_hashes(&key, 7), vec![a.clone(), b.clone()]);
        assert_eq!(store.slot_bodies(&key, 7), vec![(&a, &message_a)]);
        assert_eq!(store.verdict(&key, 7, &c), SlotVerdict::Excess);
        assert_eq!(store.verdict(&key, 7, &b), SlotVerdict::Duplicate);
        assert_invariants(&store);
    }

    #[test]
    fn the_ceiling_survives_the_early_eviction_of_one_body() {
        // The stream holds two bodies of 500 bytes and no more.
        let mut store = MessageStore::new(100_000, 1_000);
        let key = stream(1, 1);
        let (a, _) = put(&mut store, 1, 1, 7, 0, 500, 0, 2);
        let (b, _) = put(&mut store, 1, 1, 7, 1, 500, 0, 2);
        // A later sequence number pushes out the content accepted first at
        // the lowest one.
        let (_, evicted) = put(&mut store, 1, 1, 8, 0, 500, 0, 2);
        assert_eq!(evicted, vec![a.clone()]);

        let (c, message_c) = message(1, 1, 7, 2, 500);
        assert_eq!(store.slot_hashes(&key, 7), vec![a.clone(), b]);
        assert_eq!(store.verdict(&key, 7, &c), SlotVerdict::Excess);
        assert_eq!(store.verdict(&key, 7, &a), SlotVerdict::Duplicate);
        assert!(store.insert(c.clone(), message_c, epoch(0), 2).is_empty());
        assert!(!store.contains(&c));
        assert_invariants(&store);
    }

    // The second content of a slot counts towards the ceiling whether or not
    // its body can be kept: it was accepted.
    #[test]
    fn a_second_content_too_large_for_the_topics_share_still_closes_the_slot() {
        let mut store = MessageStore::new(3_000, 3_000);
        store.set_subscribed_topics([&topic(1), &topic(2)]);
        assert_eq!(store.topic_share(), 1_500);
        let key = stream(1, 1);
        let (a, message_a) = message(1, 1, 7, 0, 500);
        let (b, message_b) = message(1, 1, 7, 1, 1_501);
        let (c, message_c) = message(1, 1, 7, 2, 500);
        let (d, message_d) = message(1, 1, 7, 3, 1_501);
        assert!(store
            .insert(a.clone(), message_a.clone(), epoch(0), 2)
            .is_empty());

        assert_eq!(
            store.verdict(&key, 7, &b),
            SlotVerdict::Conflict { other: a.clone() }
        );
        let evicted = store.insert(b.clone(), message_b.clone(), epoch(0), 2);
        assert_eq!(evicted, vec![b.clone()]);
        assert!(!store.contains(&b));
        assert!(store.contains(&a));

        // The slot records both, and holds the first alone.
        assert_eq!(store.slot_hashes(&key, 7), vec![a.clone(), b.clone()]);
        assert_eq!(store.slot_bodies(&key, 7), vec![(&a, &message_a)]);
        assert_eq!(store.verdict(&key, 7, &b), SlotVerdict::Duplicate);
        // A third content is beyond the pair, whether it would fit or not.
        assert_eq!(store.verdict(&key, 7, &c), SlotVerdict::Excess);
        assert_eq!(store.verdict(&key, 7, &d), SlotVerdict::Excess);
        assert!(store.insert(c.clone(), message_c, epoch(0), 2).is_empty());
        assert!(store.insert(d.clone(), message_d, epoch(0), 2).is_empty());
        // The content that was not kept is not taken when offered again.
        assert!(store.insert(b.clone(), message_b, epoch(1), 2).is_empty());
        assert_eq!(store.slot_hashes(&key, 7), vec![a.clone(), b.clone()]);
        assert_eq!(store.len(), 1);
        assert_eq!(store.bytes(), 500);
        // Its conflict can be marked as reported like that of a held one.
        assert!(store.mark_conflict_reported(&key, 7, &b));
        assert!(!store.mark_conflict_reported(&key, 7, &b));
        assert_invariants(&store);

        // The slot goes with its only body, and nothing of the pair is left.
        assert_eq!(store.evict_expired(epoch(3)), 1);
        assert_eq!(store.slot_hashes(&key, 7), Vec::new());
        assert_eq!(store.verdict(&key, 7, &b), SlotVerdict::First);
        assert_eq!(store.len(), 0);
        assert_eq!(store.bytes(), 0);
        assert_invariants(&store);
    }

    #[test]
    fn a_second_content_larger_than_the_stream_bound_still_closes_the_slot() {
        let mut store = MessageStore::new(100_000, 1_000);
        let key = stream(1, 1);
        let (a, _) = put(&mut store, 1, 1, 7, 0, 500, 0, 2);
        let (b, evicted) = put(&mut store, 1, 1, 7, 1, 1_001, 0, 2);
        assert_eq!(evicted, vec![b.clone()]);
        assert!(!store.contains(&b));
        assert!(store.contains(&a));

        let (c, message_c) = message(1, 1, 7, 2, 400);
        assert_eq!(store.slot_hashes(&key, 7), vec![a, b.clone()]);
        assert_eq!(store.verdict(&key, 7, &b), SlotVerdict::Duplicate);
        assert_eq!(store.verdict(&key, 7, &c), SlotVerdict::Excess);
        assert!(store.insert(c.clone(), message_c, epoch(0), 2).is_empty());
        assert!(!store.contains(&c));
        assert_eq!(store.stream_bytes(&key), 500);
        assert_invariants(&store);
    }

    // A first content that cannot be held leaves no slot behind: a slot
    // lives only while it holds a body.
    #[test]
    fn a_first_content_that_cannot_be_held_is_not_recorded() {
        let mut store = MessageStore::new(100_000, 1_000);
        let key = stream(1, 1);
        let (too_large, evicted) = put(&mut store, 1, 1, 7, 0, 1_001, 0, 2);
        assert_eq!(evicted, vec![too_large.clone()]);
        assert_eq!(store.slot_hashes(&key, 7), Vec::new());
        assert_eq!(store.verdict(&key, 7, &too_large), SlotVerdict::First);
        let (other, _) = message(1, 1, 7, 1, 400);
        assert_eq!(store.verdict(&key, 7, &other), SlotVerdict::First);
        assert_eq!(store.streams_of_topic(&topic(1), None).count(), 0);
        assert_invariants(&store);
    }

    // ---- the stream bound -------------------------------------------------

    #[test]
    fn a_stream_over_its_bound_loses_its_lowest_sequence_numbers() {
        let mut store = MessageStore::new(100_000, 2_000);
        // The highest sequence number is the one that expires first, so the
        // order by expiry and the order by sequence number differ.
        let (twelve, _) = put(&mut store, 1, 1, 12, 0, 600, 0, 1); // expires at 2
        let (ten, _) = put(&mut store, 1, 1, 10, 0, 600, 1, 5); // expires at 7
        let (eleven, _) = put(&mut store, 1, 1, 11, 0, 600, 1, 5);
        assert_eq!(store.stream_bytes(&stream(1, 1)), 1_800);

        let (thirteen, evicted) = put(&mut store, 1, 1, 13, 0, 600, 1, 5);
        assert_eq!(evicted, vec![ten.clone()]);
        assert!(!store.contains(&ten));
        for held in [&eleven, &twelve, &thirteen] {
            assert!(store.contains(held));
        }
        assert_eq!(store.stream_bytes(&stream(1, 1)), 1_800);

        // A large body takes as many as it needs and no more, lowest first.
        let (fourteen, evicted) = put(&mut store, 1, 1, 14, 0, 1_400, 1, 5);
        assert_eq!(evicted, vec![eleven, twelve]);
        assert!(store.contains(&thirteen));
        assert!(store.contains(&fourteen));
        assert_eq!(store.stream_bytes(&stream(1, 1)), 2_000);
        assert_invariants(&store);
    }

    // One insertion takes the stream over its bound and the topic over its
    // share at once. The stream bound is applied first: the stream's lowest
    // sequence number leaves, not its earliest expiry, and that is enough
    // for the share.
    #[test]
    fn the_stream_bound_is_applied_before_the_topics_share() {
        // One topic, so its share is the whole store, which is also the
        // stream bound.
        let mut store = MessageStore::new(2_000, 2_000);
        let (twelve, _) = put(&mut store, 1, 1, 12, 0, 600, 0, 1); // expires at 2
        let (ten, _) = put(&mut store, 1, 1, 10, 0, 600, 1, 5); // expires at 7
        let (eleven, _) = put(&mut store, 1, 1, 11, 0, 600, 1, 5);
        assert_eq!(store.topic_share(), 2_000);

        let (thirteen, evicted) = put(&mut store, 1, 1, 13, 0, 600, 1, 5);
        assert_eq!(evicted, vec![ten]);
        for held in [&eleven, &twelve, &thirteen] {
            assert!(store.contains(held));
        }
        assert_invariants(&store);
    }

    #[test]
    fn a_body_below_a_full_stream_is_the_one_that_leaves() {
        let mut store = MessageStore::new(100_000, 2_000);
        let held: Vec<MessageHash> = (10..13)
            .map(|sequence| put(&mut store, 1, 1, sequence, 0, 600, 0, 2).0)
            .collect();

        let (five, evicted) = put(&mut store, 1, 1, 5, 0, 600, 0, 2);
        assert_eq!(evicted, vec![five.clone()]);
        assert!(!store.contains(&five));
        for hash in &held {
            assert!(store.contains(hash));
        }
        // Nothing of it is left: the slot is forgotten with its only body.
        assert_eq!(store.slot_hashes(&stream(1, 1), 5), Vec::new());
        assert_eq!(store.verdict(&stream(1, 1), 5, &five), SlotVerdict::First);
        assert_invariants(&store);
    }

    #[test]
    fn the_stream_bound_is_per_stream() {
        let mut store = MessageStore::new(100_000, 1_000);
        let (a, _) = put(&mut store, 1, 1, 0, 0, 900, 0, 2);
        // Another publisher of the same topic, and the same publisher on
        // another topic, have bounds of their own.
        let (b, evicted_b) = put(&mut store, 1, 2, 0, 0, 900, 0, 2);
        let (c, evicted_c) = put(&mut store, 2, 1, 0, 0, 900, 0, 2);
        assert!(evicted_b.is_empty());
        assert!(evicted_c.is_empty());
        for hash in [&a, &b, &c] {
            assert!(store.contains(hash));
        }
        assert_invariants(&store);
    }

    #[test]
    fn a_stream_may_be_filled_to_its_bound_exactly() {
        let mut store = MessageStore::new(100_000, 1_000);
        put(&mut store, 1, 1, 0, 0, 500, 0, 2);
        let (_, evicted) = put(&mut store, 1, 1, 1, 0, 500, 0, 2);
        assert!(evicted.is_empty());
        assert_eq!(store.stream_bytes(&stream(1, 1)), 1_000);
        let (_, evicted) = put(&mut store, 1, 1, 2, 0, 256, 0, 2);
        assert_eq!(evicted.len(), 1);
    }

    // ---- the topic share --------------------------------------------------

    #[test]
    fn the_store_is_divided_equally_among_the_topics_named() {
        let mut store = MessageStore::new(10_000, 10_000);
        // No topic: the share is the whole store.
        assert_eq!(store.topic_share(), 10_000);
        assert!(store.set_subscribed_topics([&topic(1)]).is_empty());
        assert_eq!(store.topic_share(), 10_000);
        assert!(store
            .set_subscribed_topics([&topic(1), &topic(2), &topic(3)])
            .is_empty());
        // 10 000 / 3, rounded down.
        assert_eq!(store.topic_share(), 3_333);
        // Naming a topic twice does not give it two shares.
        store.set_subscribed_topics([&topic(1), &topic(1), &topic(2)]);
        assert_eq!(store.topic_share(), 5_000);
        // A topic that is no longer named and holds nothing has no share.
        store.set_subscribed_topics([&topic(2)]);
        assert_eq!(store.topic_share(), 10_000);
        store.set_subscribed_topics(std::iter::empty());
        assert_eq!(store.topic_share(), 10_000);
        assert_invariants(&store);
    }

    #[test]
    fn filling_one_topic_never_evicts_another_topics_bodies() {
        let mut store = MessageStore::new(4_000, 4_000);
        store.set_subscribed_topics([&topic(1), &topic(2)]);
        assert_eq!(store.topic_share(), 2_000);

        let quiet: Vec<MessageHash> = (0..3)
            .map(|sequence| put(&mut store, 1, 1, sequence, 0, 600, 0, 2).0)
            .collect();
        let mut flooded = Vec::new();
        for sequence in 0..20 {
            let (hash, evicted) = put(&mut store, 2, 9, sequence, 0, 600, 0, 2);
            for gone in &evicted {
                assert!(flooded.contains(gone), "a body of another topic left");
            }
            flooded.push(hash);
            assert!(store.topic_bytes(&topic(2)) <= 2_000);
            assert_invariants(&store);
        }

        for hash in &quiet {
            assert!(store.contains(hash));
        }
        assert_eq!(store.topic_bytes(&topic(1)), 1_800);
        // The flooded topic holds what fits its share: three of 600.
        assert_eq!(store.topic_bytes(&topic(2)), 1_800);
        assert_eq!(store.bytes(), 3_600);
    }

    // The same with a flood of many small streams: the quiet topic's stream
    // is then the largest in the store, and it is still not the one that
    // pays.
    #[test]
    fn flooding_a_topic_from_many_publishers_never_evicts_another_topics_bodies() {
        let mut store = MessageStore::new(4_000, 4_000);
        store.set_subscribed_topics([&topic(1), &topic(2)]);

        let quiet: Vec<MessageHash> = (0..3)
            .map(|sequence| put(&mut store, 1, 1, sequence, 0, 600, 0, 2).0)
            .collect();
        let mut flooded = Vec::new();
        for publisher_n in 10..30 {
            let (hash, evicted) = put(&mut store, 2, publisher_n, 0, 0, 600, 0, 2);
            for gone in &evicted {
                assert!(flooded.contains(gone), "a body of another topic left");
            }
            flooded.push(hash);
            assert!(store.stream_bytes(&stream(2, publisher_n)) < 1_800);
            assert!(store.topic_bytes(&topic(2)) <= 2_000);
            assert_invariants(&store);
        }

        for hash in &quiet {
            assert!(store.contains(hash));
        }
        assert_eq!(store.topic_bytes(&topic(1)), 1_800);
        assert_eq!(store.topic_bytes(&topic(2)), 1_800);
        // Among streams of one size the lowest publisher loses first, so
        // the last three publishers are the ones held.
        assert_eq!(
            store
                .streams_of_topic(&topic(2), None)
                .cloned()
                .collect::<Vec<_>>(),
            vec![publisher(27), publisher(28), publisher(29)]
        );
    }

    #[test]
    fn a_topic_over_its_share_loses_the_earliest_expiring_body_of_its_largest_stream() {
        // One topic, so its share is the whole store; no stream bound in the
        // way.
        let mut store = MessageStore::new(3_000, 3_000);
        // A small stream whose only body expires before any other in the
        // topic and has the lowest sequence number.
        let (small, _) = put(&mut store, 1, 1, 0, 0, 500, 0, 1); // expires at 2

        // The large stream: its lowest sequence number expires last, the
        // others together.
        let (large_2, _) = put(&mut store, 1, 2, 2, 0, 500, 0, 3); // expires at 4
        let (large_4, _) = put(&mut store, 1, 2, 4, 0, 500, 1, 1); // expires at 3
        let (large_3, _) = put(&mut store, 1, 2, 3, 0, 500, 1, 1); // expires at 3
        let (large_9, _) = put(&mut store, 1, 2, 9, 0, 500, 1, 1); // expires at 3
        assert_eq!(store.bytes(), 2_500);

        // A third publisher takes the topic over its share. The body that
        // leaves is not the new one, not the one that expires first of all,
        // not the lowest sequence number of the large stream, but the large
        // stream's earliest expiry, and of those the lowest sequence number.
        let (third_0, evicted) = put(&mut store, 1, 3, 0, 0, 600, 1, 1);
        assert_eq!(evicted, vec![large_3]);
        let (third_1, evicted) = put(&mut store, 1, 3, 1, 0, 600, 1, 1);
        assert_eq!(evicted, vec![large_4]);

        // Now the third publisher's stream is the largest (1 200 against
        // 1 000 and 500), so the next eviction is from it.
        let (small_1, evicted) = put(&mut store, 1, 1, 1, 0, 400, 1, 1);
        assert_eq!(evicted, vec![third_0]);
        for held in [&small, &small_1, &large_2, &large_9, &third_1] {
            assert!(store.contains(held));
        }
        assert_invariants(&store);
    }

    #[test]
    fn among_streams_of_equal_size_the_lowest_publisher_loses_first() {
        let mut store = MessageStore::new(2_000, 2_000);
        let (_, _) = put(&mut store, 1, 5, 0, 0, 900, 0, 2);
        let (of_lower_key, _) = put(&mut store, 1, 4, 0, 0, 900, 0, 2);
        let (_, evicted) = put(&mut store, 1, 6, 0, 0, 300, 0, 2);
        assert_eq!(evicted, vec![of_lower_key]);
        assert_invariants(&store);
    }

    #[test]
    fn of_two_contents_that_expire_together_the_one_accepted_first_leaves_first() {
        // The stream bound is out of the way: it is the topic's share that
        // is exceeded.
        let mut store = MessageStore::new(1_500, 10_000);
        let (a, _) = put(&mut store, 1, 1, 7, 0, 500, 0, 2);
        let (b, _) = put(&mut store, 1, 1, 7, 1, 500, 0, 2);
        let (_, evicted) = put(&mut store, 1, 1, 8, 0, 600, 0, 2);
        assert_eq!(evicted, vec![a]);
        assert!(store.contains(&b));
        assert_invariants(&store);
    }

    // Among bodies of the largest stream that expire together the sequence
    // number decides before the order of acceptance: a second content at a
    // lower sequence number leaves before a first content at a higher one.
    #[test]
    fn of_bodies_that_expire_together_the_lower_sequence_number_leaves_whichever_content_it_is() {
        // The stream bound is out of the way.
        let mut store = MessageStore::new(1_500, 10_000);
        let (seven_first, _) = put(&mut store, 1, 1, 7, 0, 500, 0, 5); // expires at 6
        let (seven_second, _) = put(&mut store, 1, 1, 7, 1, 400, 0, 2); // expires at 3
        let (eight, _) = put(&mut store, 1, 1, 8, 0, 400, 0, 2); // expires at 3
        assert_eq!(store.bytes(), 1_300);

        let (nine, evicted) = put(&mut store, 1, 1, 9, 0, 300, 0, 5);
        assert_eq!(evicted, vec![seven_second]);
        for held in [&seven_first, &eight, &nine] {
            assert!(store.contains(held));
        }
        assert_invariants(&store);
    }

    #[test]
    fn a_topic_may_be_filled_to_its_share_exactly() {
        let mut store = MessageStore::new(2_000, 2_000);
        store.set_subscribed_topics([&topic(1), &topic(2)]);
        put(&mut store, 1, 1, 0, 0, 500, 0, 2);
        let (_, evicted) = put(&mut store, 1, 2, 0, 0, 500, 0, 2);
        assert!(evicted.is_empty());
        assert_eq!(store.topic_bytes(&topic(1)), 1_000);
        let (_, evicted) = put(&mut store, 1, 3, 0, 0, 256, 0, 2);
        assert_eq!(evicted.len(), 1);
        assert_invariants(&store);
    }

    #[test]
    fn naming_more_topics_brings_every_topic_within_its_smaller_share() {
        let mut store = MessageStore::new(3_000, 3_000);
        store.set_subscribed_topics([&topic(1)]);
        let held: Vec<MessageHash> = (0..4)
            .map(|sequence| put(&mut store, 1, 1, sequence, 0, 600, sequence, 2).0)
            .collect();
        assert_eq!(store.topic_bytes(&topic(1)), 2_400);

        // Two topics: 1 500 each. The first loses its two earliest expiries.
        let evicted = store.set_subscribed_topics([&topic(1), &topic(2)]);
        assert_eq!(evicted, held[..2].to_vec());
        assert_eq!(store.topic_bytes(&topic(1)), 1_200);
        assert_eq!(store.topic_share(), 1_500);
        assert_invariants(&store);
    }

    #[test]
    fn the_first_body_of_a_topic_that_was_not_named_gives_it_a_share() {
        let mut store = MessageStore::new(3_000, 3_000);
        let held: Vec<MessageHash> = (0..4)
            .map(|sequence| put(&mut store, 1, 1, sequence, 0, 600, sequence, 2).0)
            .collect();
        assert_eq!(store.topic_share(), 3_000);

        // The second topic's first body halves the first topic's share.
        let (first_of_two, evicted) = put(&mut store, 2, 1, 0, 0, 600, 5, 2);
        assert_eq!(evicted, held[..2].to_vec());
        assert_eq!(store.topic_share(), 1_500);
        assert!(store.contains(&first_of_two));

        // Its second body evicts nothing of the first topic.
        let (_, evicted) = put(&mut store, 2, 1, 1, 0, 600, 5, 2);
        assert!(evicted.is_empty());
        let (_, evicted) = put(&mut store, 2, 1, 2, 0, 600, 5, 2);
        assert_eq!(evicted, vec![first_of_two]);
        for hash in &held[2..] {
            assert!(store.contains(hash));
        }
        assert_invariants(&store);
    }

    // The bodies of a topic that ended stay for their retention.
    #[test]
    fn a_topic_no_longer_named_keeps_its_share_until_its_bodies_are_gone() {
        let mut store = MessageStore::new(4_000, 4_000);
        store.set_subscribed_topics([&topic(1), &topic(2)]);
        let (ended, _) = put(&mut store, 1, 1, 0, 0, 600, 0, 2); // expires at 3
        let (live, _) = put(&mut store, 2, 1, 0, 0, 600, 0, 9);

        // Topic 1 is no longer subscribed. Its body stays and so does its
        // share: the live topic may not grow into it.
        assert!(store.set_subscribed_topics([&topic(2)]).is_empty());
        assert!(store.contains(&ended));
        assert_eq!(store.topic_share(), 2_000);

        // After the body expired the share returns at the next install.
        assert_eq!(store.evict_expired(epoch(3)), 1);
        assert_eq!(store.topic_share(), 2_000);
        store.set_subscribed_topics([&topic(2)]);
        assert_eq!(store.topic_share(), 4_000);
        assert!(store.contains(&live));
        assert_invariants(&store);
    }

    // A share is given up only when the topics are named: a topic that lost
    // its last body in between, here to a smaller share, still divides the
    // store until then.
    #[test]
    fn a_topic_that_lost_its_last_body_early_keeps_its_share_until_the_topics_are_named() {
        let mut store = MessageStore::new(3_000, 3_000);
        let (only, _) = put(&mut store, 1, 1, 0, 0, 1_400, 0, 2);
        put(&mut store, 2, 1, 0, 0, 300, 0, 2);
        assert_eq!(store.topic_share(), 1_500);

        // A third topic: 1 000 each, and the first topic's only body goes.
        let (_, evicted) = put(&mut store, 3, 1, 0, 0, 300, 0, 2);
        assert_eq!(evicted, vec![only]);
        assert_eq!(store.topic_bytes(&topic(1)), 0);
        assert_eq!(store.topic_share(), 1_000);
        // Still three shares: a body of 1 001 bytes is refused.
        let (too_large, evicted) = put(&mut store, 2, 1, 1, 0, 1_001, 0, 2);
        assert_eq!(evicted, vec![too_large]);

        // Naming the topics, here none, leaves a share to those that hold
        // a body.
        assert!(store.set_subscribed_topics(std::iter::empty()).is_empty());
        assert_eq!(store.topic_share(), 1_500);
        assert_invariants(&store);
    }

    // ---- bodies that cannot be held ---------------------------------------

    #[test]
    fn a_body_larger_than_the_stream_bound_is_not_stored_and_evicts_nothing() {
        let mut store = MessageStore::new(100_000, 1_000);
        let (held, _) = put(&mut store, 1, 1, 3, 0, 900, 0, 2);
        let (too_large, evicted) = put(&mut store, 1, 1, 4, 0, 1_001, 0, 2);
        assert_eq!(evicted, vec![too_large.clone()]);
        assert!(!store.contains(&too_large));
        assert!(store.contains(&held));
        assert_eq!(store.slot_hashes(&stream(1, 1), 4), Vec::new());
        // At the bound it is stored, and takes the stream.
        let (fits, evicted) = put(&mut store, 1, 1, 5, 0, 1_000, 0, 2);
        assert_eq!(evicted, vec![held]);
        assert!(store.contains(&fits));
        assert_invariants(&store);
    }

    #[test]
    fn a_body_larger_than_its_topics_share_is_not_stored() {
        let mut store = MessageStore::new(3_000, 3_000);
        store.set_subscribed_topics([&topic(1), &topic(2)]);
        let (held, _) = put(&mut store, 1, 1, 0, 0, 900, 0, 2);
        let (too_large, evicted) = put(&mut store, 1, 1, 1, 0, 1_501, 0, 2);
        assert_eq!(evicted, vec![too_large.clone()]);
        assert!(!store.contains(&too_large));
        assert!(store.contains(&held));
        // At the share it is stored, and takes the topic.
        let (fits, evicted) = put(&mut store, 1, 1, 2, 0, 1_500, 0, 2);
        assert_eq!(evicted, vec![held]);
        assert!(store.contains(&fits));
        assert_invariants(&store);
    }

    // The share a new topic would have is what its first body is measured
    // against, and a body that does not fit leaves the shares as they were.
    #[test]
    fn a_body_too_large_for_the_share_its_topic_would_get_changes_no_share() {
        let mut store = MessageStore::new(3_000, 3_000);
        let (held, _) = put(&mut store, 1, 1, 0, 0, 2_000, 0, 2);
        assert_eq!(store.topic_share(), 3_000);

        let (too_large, evicted) = put(&mut store, 2, 1, 0, 0, 1_501, 0, 2);
        assert_eq!(evicted, vec![too_large]);
        assert_eq!(store.topic_share(), 3_000);
        assert!(store.contains(&held));
        assert_invariants(&store);
    }

    #[test]
    fn a_store_of_no_bytes_holds_nothing() {
        let mut store = MessageStore::new(0, 0);
        let (hash, evicted) = put(&mut store, 1, 1, 0, 0, 256, 0, 2);
        assert_eq!(evicted, vec![hash.clone()]);
        assert!(!store.contains(&hash));
        assert_eq!(store.len(), 0);
        assert_invariants(&store);
    }

    // ---- what is counted --------------------------------------------------

    #[test]
    fn a_body_counts_for_its_payload_and_the_overhead() {
        let mut store = roomy();
        // An empty payload counts for the overhead alone.
        put(&mut store, 1, 1, 0, 0, 256, 0, 2);
        assert_eq!(store.bytes(), 256);
        put(&mut store, 1, 1, 1, 0, 256 + 1_000, 0, 2);
        assert_eq!(store.bytes(), 256 + 1_256);
        put(&mut store, 1, 2, 0, 0, 300, 0, 2);
        put(&mut store, 2, 1, 0, 0, 400, 0, 2);
        assert_eq!(store.len(), 4);
        assert_eq!(store.bytes(), 2_212);
        assert_eq!(store.stream_bytes(&stream(1, 1)), 1_512);
        assert_eq!(store.stream_bytes(&stream(1, 2)), 300);
        assert_eq!(store.stream_bytes(&stream(9, 9)), 0);
        assert_eq!(store.topic_bytes(&topic(1)), 1_812);
        assert_eq!(store.topic_bytes(&topic(2)), 400);
        assert_eq!(store.topic_bytes(&topic(9)), 0);
        assert_invariants(&store);
    }

    // A ping's payload is the nine bytes it has in an encoding that knows
    // only opaque payloads.
    #[test]
    fn a_ping_counts_for_nine_payload_bytes() {
        let mut store = roomy();
        let plain = PlainMessage {
            scheme: crate::SignatureScheme::Ed25519,
            topic: topic(1),
            publisher_id: publisher(1),
            parent_hash: None,
            sequence: 0,
            timestamp: Timestamp::from_millis(0),
            payload: MessagePayload::Ping(7),
        };
        let hash = MessageHash::of(&plain);
        let signed = SignedMessage {
            plain,
            signature: Signature::new(Vec::new()),
        };
        store.insert(hash, signed, epoch(0), 2);
        assert_eq!(store.bytes(), 9 + 256);
        assert_invariants(&store);
    }

    // ---- reading ----------------------------------------------------------

    #[test]
    fn the_bodies_of_a_slot_come_in_the_order_they_were_accepted() {
        let mut store = roomy();
        let key = stream(1, 1);
        // The hash order of the two is not what decides: try both orders of
        // insertion.
        let (x, message_x) = message(1, 1, 7, 0, 300);
        let (y, message_y) = message(1, 1, 7, 1, 300);
        store.insert(y.clone(), message_y.clone(), epoch(0), 2);
        store.insert(x.clone(), message_x.clone(), epoch(0), 2);
        assert_eq!(store.slot_hashes(&key, 7), vec![y.clone(), x.clone()]);
        assert_eq!(
            store.slot_bodies(&key, 7),
            vec![(&y, &message_y), (&x, &message_x)]
        );

        let mut other = roomy();
        other.insert(x.clone(), message_x.clone(), epoch(0), 2);
        other.insert(y.clone(), message_y.clone(), epoch(0), 2);
        assert_eq!(other.slot_hashes(&key, 7), vec![x.clone(), y.clone()]);
        assert_eq!(
            other.slot_bodies(&key, 7),
            vec![(&x, &message_x), (&y, &message_y)]
        );
        // A slot with nothing is empty either way.
        assert_eq!(store.slot_hashes(&key, 8), Vec::new());
        assert_eq!(store.slot_bodies(&key, 8), Vec::new());
        assert_eq!(store.slot_bodies(&stream(3, 3), 7), Vec::new());
    }

    #[test]
    fn the_highest_held_sequence_is_looked_up_from_a_ceiling() {
        let mut store = roomy();
        let key = stream(1, 1);
        assert_eq!(store.highest_held(&key, u64::MAX), None);
        put(&mut store, 1, 1, 3, 0, 300, 0, 1); // expires at 2
        put(&mut store, 1, 1, 7, 0, 300, 0, 5);
        put(&mut store, 1, 1, 20, 0, 300, 0, 1); // expires at 2
        put(&mut store, 1, 2, 99, 0, 300, 0, 5); // another stream

        assert_eq!(store.highest_held(&key, u64::MAX), Some(20));
        assert_eq!(store.highest_held(&key, 20), Some(20));
        assert_eq!(store.highest_held(&key, 19), Some(7));
        assert_eq!(store.highest_held(&key, 7), Some(7));
        assert_eq!(store.highest_held(&key, 6), Some(3));
        assert_eq!(store.highest_held(&key, 2), None);

        // Only a held body counts.
        store.evict_expired(epoch(2));
        assert_eq!(store.highest_held(&key, u64::MAX), Some(7));
        assert_eq!(store.highest_held(&key, 6), None);
    }

    #[test]
    fn the_lowest_held_sequence_is_looked_up_from_a_floor() {
        let mut store = roomy();
        let key = stream(1, 1);
        assert_eq!(store.lowest_held(&key, 0), None);
        put(&mut store, 1, 1, 3, 0, 300, 0, 1); // expires at 2
        put(&mut store, 1, 1, 7, 0, 300, 0, 5);
        put(&mut store, 1, 1, 20, 0, 300, 0, 5);
        put(&mut store, 1, 2, 1, 0, 300, 0, 5); // another stream

        assert_eq!(store.lowest_held(&key, 0), Some(3));
        assert_eq!(store.lowest_held(&key, 3), Some(3));
        assert_eq!(store.lowest_held(&key, 4), Some(7));
        assert_eq!(store.lowest_held(&key, 7), Some(7));
        assert_eq!(store.lowest_held(&key, 8), Some(20));
        assert_eq!(store.lowest_held(&key, 21), None);
        assert_eq!(store.lowest_held(&key, u64::MAX), None);

        // Only a held body counts.
        store.evict_expired(epoch(2));
        assert_eq!(store.lowest_held(&key, 0), Some(7));
    }

    #[test]
    fn the_streams_of_a_topic_are_listed_by_publisher_after_a_given_one() {
        let mut store = roomy();
        for publisher_n in [5, 2, 9] {
            put(&mut store, 1, publisher_n, 0, 0, 300, 0, 5);
        }
        put(&mut store, 1, 7, 0, 0, 300, 0, 1); // expires at 2
        put(&mut store, 2, 3, 0, 0, 300, 0, 5); // another topic
        let list = |store: &MessageStore, after: Option<u8>| -> Vec<PublisherId> {
            let after = after.map(publisher);
            store
                .streams_of_topic(&topic(1), after.as_ref())
                .cloned()
                .collect()
        };

        assert_eq!(
            list(&store, None),
            vec![publisher(2), publisher(5), publisher(7), publisher(9)]
        );
        // Strictly after: the one given is not repeated, and it need not be
        // a publisher of the topic.
        assert_eq!(list(&store, Some(5)), vec![publisher(7), publisher(9)]);
        assert_eq!(list(&store, Some(6)), vec![publisher(7), publisher(9)]);
        assert_eq!(list(&store, Some(9)), Vec::new());
        assert_eq!(list(&store, Some(0)).len(), 4);

        // A stream with no held body is not listed.
        store.evict_expired(epoch(2));
        assert_eq!(
            list(&store, None),
            vec![publisher(2), publisher(5), publisher(9)]
        );
        // A topic the store does not know has none.
        assert_eq!(store.streams_of_topic(&topic(8), None).count(), 0);
    }

    #[test]
    fn a_conflict_is_marked_as_reported_once_per_message() {
        let mut store = roomy();
        let key = stream(1, 1);
        let (a, _) = put(&mut store, 1, 1, 7, 0, 300, 0, 2);
        let (b, _) = put(&mut store, 1, 1, 7, 1, 300, 0, 2);
        let (unknown, _) = message(1, 1, 7, 2, 300);

        assert!(store.mark_conflict_reported(&key, 7, &a));
        assert!(!store.mark_conflict_reported(&key, 7, &a));
        // The other content of the slot has a mark of its own.
        assert!(store.mark_conflict_reported(&key, 7, &b));
        assert!(!store.mark_conflict_reported(&key, 7, &b));
        // What the slot does not record cannot be marked.
        assert!(!store.mark_conflict_reported(&key, 7, &unknown));
        assert!(!store.mark_conflict_reported(&key, 8, &a));
        assert!(!store.mark_conflict_reported(&stream(1, 2), 7, &a));
        assert!(!store.mark_conflict_reported(&stream(2, 1), 7, &a));
        assert_invariants(&store);
    }

    #[test]
    fn the_earliest_first_epoch_follows_what_is_held() {
        let mut store = roomy();
        assert_eq!(store.min_first_epoch(), None);
        put(&mut store, 1, 1, 0, 0, 300, 7, 1); // expires at 9
        put(&mut store, 1, 1, 1, 0, 300, 4, 9); // expires at 14
        put(&mut store, 1, 1, 2, 0, 300, 4, 1); // expires at 6
        assert_eq!(store.min_first_epoch(), Some(epoch(4)));
        // One of the two bodies of epoch 4 leaves: the other still counts.
        store.evict_expired(epoch(6));
        assert_eq!(store.min_first_epoch(), Some(epoch(4)));
        // The body of epoch 7 leaves before the one of epoch 4.
        store.evict_expired(epoch(9));
        assert_eq!(store.min_first_epoch(), Some(epoch(4)));
        store.evict_expired(epoch(14));
        assert_eq!(store.min_first_epoch(), None);
    }

    // ---- any sequence of operations ---------------------------------------

    /// The coordinates of one message offered to the store.
    #[derive(Clone, Debug)]
    struct Offer {
        topic: u8,
        publisher: u8,
        sequence: u64,
        variant: u8,
        size: u64,
    }

    #[derive(Clone, Debug)]
    enum Op {
        /// Offer a message, for this retention.
        Insert(Offer, u64),
        /// Offer one of the messages offered before again, for this
        /// retention: a content its slot may still record, held or not.
        Again(proptest::sample::Index, u64),
        /// Advance the epoch by this much and evict what expired.
        Install(u64),
        /// Name these topics as the subscribed ones.
        Subscribe(Vec<u8>),
    }

    fn op() -> impl Strategy<Value = Op> {
        let offer = (
            0u8..3,
            0u8..3,
            0u64..5,
            0u8..4,
            prop_oneof![256u64..330, 400u64..1_200],
        )
            .prop_map(|(topic, publisher, sequence, variant, size)| Offer {
                topic,
                publisher,
                sequence,
                variant,
                size,
            });
        prop_oneof![
            12 => (offer, 0u64..4).prop_map(|(offer, retention)| Op::Insert(offer, retention)),
            4 => (any::<proptest::sample::Index>(), 0u64..4)
                .prop_map(|(which, retention)| Op::Again(which, retention)),
            2 => (0u64..3).prop_map(Op::Install),
            1 => proptest::collection::vec(0u8..4, 0..4).prop_map(Op::Subscribe),
        ]
    }

    /// A body the model holds.
    #[derive(Clone, Debug)]
    struct ModelBody {
        topic: u8,
        publisher: u8,
        sequence: u64,
        /// 0 for the content its slot accepted first, 1 for the second.
        position: usize,
        size: u64,
        first_epoch: u64,
        expires_at: u64,
    }

    /// What the store must hold and which bodies each change must evict,
    /// decided by the rules stated in the module documentation, by plain
    /// scans over the held bodies and with none of the store's indexes.
    /// Topics and publishers are the numbers the builders take; their order
    /// is that of the identifiers and keys built from them.
    struct Model {
        store_max: u64,
        stream_max: u64,
        current: u64,
        held: BTreeMap<MessageHash, ModelBody>,
        /// The hashes each living slot records, in the order accepted.
        slots: BTreeMap<(u8, u8, u64), Vec<MessageHash>>,
        /// The topics that have a share.
        shares: BTreeSet<u8>,
        /// The topic of every hash ever offered, and every slot offered to.
        topic_of: BTreeMap<MessageHash, u8>,
        touched: BTreeSet<(u8, u8, u64)>,
    }

    impl Model {
        fn new(store_max: u64, stream_max: u64) -> Self {
            Self {
                store_max,
                stream_max,
                current: 0,
                held: BTreeMap::new(),
                slots: BTreeMap::new(),
                shares: BTreeSet::new(),
                topic_of: BTreeMap::new(),
                touched: BTreeSet::new(),
            }
        }

        fn share_among(&self, topics: usize) -> u64 {
            self.store_max / u64::try_from(topics.max(1)).expect("a few topics")
        }

        fn share(&self) -> u64 {
            self.share_among(self.shares.len())
        }

        fn verdict(&self, slot: (u8, u8, u64), hash: &MessageHash) -> SlotVerdict {
            match self.slots.get(&slot).map(Vec::as_slice) {
                None | Some([]) => SlotVerdict::First,
                Some(recorded) if recorded.contains(hash) => SlotVerdict::Duplicate,
                Some([other]) => SlotVerdict::Conflict {
                    other: other.clone(),
                },
                Some(_) => SlotVerdict::Excess,
            }
        }

        fn topic_bytes(&self, topic: u8) -> u64 {
            let of_topic = self.held.values().filter(|body| body.topic == topic);
            of_topic.map(|body| body.size).sum()
        }

        fn stream_bytes(&self, topic: u8, publisher: u8) -> u64 {
            let of_stream = self
                .held
                .values()
                .filter(|body| body.topic == topic && body.publisher == publisher);
            of_stream.map(|body| body.size).sum()
        }

        /// Let a body go; its slot is forgotten with its last body.
        fn remove(&mut self, hash: &MessageHash) {
            self.held.remove(hash);
            let held = &self.held;
            self.slots
                .retain(|_, hashes| hashes.iter().any(|hash| held.contains_key(hash)));
        }

        /// The stream bound: lowest sequence number first, and there the
        /// content accepted first.
        fn trim_stream(&mut self, topic: u8, publisher: u8, gone: &mut Vec<MessageHash>) {
            while self.stream_bytes(topic, publisher) > self.stream_max {
                let victim = self
                    .held
                    .iter()
                    .filter(|(_, body)| body.topic == topic && body.publisher == publisher)
                    .min_by_key(|(_, body)| (body.sequence, body.position))
                    .map(|(hash, _)| hash.clone())
                    .expect("a stream over its bound holds a body");
                self.remove(&victim);
                gone.push(victim);
            }
        }

        /// The topic share: from the stream with the most bytes, the lowest
        /// publisher among equals, the body that expires first, then the
        /// lowest sequence number, then the content accepted first.
        fn trim_topic(&mut self, topic: u8, gone: &mut Vec<MessageHash>) {
            while self.topic_bytes(topic) > self.share() {
                let publishers: BTreeSet<u8> = self
                    .held
                    .values()
                    .filter(|body| body.topic == topic)
                    .map(|body| body.publisher)
                    .collect();
                let largest = publishers
                    .into_iter()
                    .max_by_key(|publisher| {
                        (self.stream_bytes(topic, *publisher), Reverse(*publisher))
                    })
                    .expect("a topic over its share holds a body");
                let victim = self
                    .held
                    .iter()
                    .filter(|(_, body)| body.topic == topic && body.publisher == largest)
                    .min_by_key(|(_, body)| (body.expires_at, body.sequence, body.position))
                    .map(|(hash, _)| hash.clone())
                    .expect("the largest stream holds a body");
                self.remove(&victim);
                gone.push(victim);
            }
        }

        /// Every topic within its share, in the order of the topics.
        fn trim_every_topic(&mut self, gone: &mut Vec<MessageHash>) {
            for topic in self.shares.clone() {
                self.trim_topic(topic, gone);
            }
        }

        /// Offer a message. Returns the hashes that must leave, in order.
        fn insert(
            &mut self,
            offer: &Offer,
            hash: &MessageHash,
            retention: u64,
        ) -> Vec<MessageHash> {
            let slot = (offer.topic, offer.publisher, offer.sequence);
            self.topic_of.insert(hash.clone(), offer.topic);
            self.touched.insert(slot);
            let position = match self.verdict(slot, hash) {
                SlotVerdict::Duplicate | SlotVerdict::Excess => return Vec::new(),
                SlotVerdict::First => 0,
                SlotVerdict::Conflict { .. } => 1,
            };
            // A topic gets its share with its first body, and a body is
            // measured against the share its topic has or would get.
            let joins = !self.shares.contains(&offer.topic);
            let share = self.share_among(self.shares.len() + usize::from(joins));
            if offer.size > self.stream_max || offer.size > share {
                // Not held. As the second content it is recorded.
                if position == 1 {
                    self.slots.entry(slot).or_default().push(hash.clone());
                }
                return vec![hash.clone()];
            }
            self.shares.insert(offer.topic);
            self.slots.entry(slot).or_default().push(hash.clone());
            self.held.insert(
                hash.clone(),
                ModelBody {
                    topic: offer.topic,
                    publisher: offer.publisher,
                    sequence: offer.sequence,
                    position,
                    size: offer.size,
                    first_epoch: self.current,
                    expires_at: self.current + retention + 1,
                },
            );
            // The stream bound first, then the share: of this topic alone,
            // unless one more topic has a share and every share shrank.
            let mut gone = Vec::new();
            self.trim_stream(offer.topic, offer.publisher, &mut gone);
            if joins {
                self.trim_every_topic(&mut gone);
            } else {
                self.trim_topic(offer.topic, &mut gone);
            }
            gone
        }

        /// Advance the epoch. Returns how many bodies must leave.
        fn install(&mut self, advance: u64) -> usize {
            self.current += advance;
            let due: Vec<MessageHash> = self
                .held
                .iter()
                .filter(|(_, body)| body.expires_at <= self.current)
                .map(|(hash, _)| hash.clone())
                .collect();
            for hash in &due {
                self.remove(hash);
            }
            due.len()
        }

        /// Name the subscribed topics. A topic keeps its share if it is
        /// named or holds a body. Returns the hashes that must leave.
        fn subscribe(&mut self, named: &[u8]) -> Vec<MessageHash> {
            let with_bodies: BTreeSet<u8> = self.held.values().map(|body| body.topic).collect();
            self.shares
                .retain(|topic| with_bodies.contains(topic) || named.contains(topic));
            self.shares.extend(named.iter().copied());
            let mut gone = Vec::new();
            self.trim_every_topic(&mut gone);
            gone
        }
    }

    /// The store holds exactly what the model holds.
    fn assert_store_is_the_model(store: &MessageStore, model: &Model) {
        assert_invariants(store);
        assert_eq!(store.len(), model.held.len());
        for hash in model.topic_of.keys() {
            let body = model.held.get(hash);
            assert_eq!(store.contains(hash), body.is_some());
            assert_eq!(
                store.first_epoch(hash),
                body.map(|body| epoch(body.first_epoch))
            );
            assert_eq!(
                store.expires_at(hash),
                body.map(|body| epoch(body.expires_at))
            );
            if let Some(body) = body {
                assert!(body.expires_at > model.current, "an expired body is held");
            }
        }
        assert_eq!(store.topic_share(), model.share());
        assert_eq!(
            store.bytes(),
            model.held.values().map(|body| body.size).sum::<u64>()
        );
        // Every slot ever offered to: what it records, or that it is
        // forgotten.
        for slot in &model.touched {
            let recorded = model.slots.get(slot).cloned().unwrap_or_default();
            assert_eq!(store.slot_hashes(&stream(slot.0, slot.1), slot.2), recorded);
            assert_eq!(store.topic_bytes(&topic(slot.0)), model.topic_bytes(slot.0));
            assert_eq!(
                store.stream_bytes(&stream(slot.0, slot.1)),
                model.stream_bytes(slot.0, slot.1)
            );
        }
    }

    proptest! {
        #[test]
        fn the_store_holds_and_evicts_what_the_stated_rules_say_under_any_operations(
            store_max in 1_500u64..9_000,
            stream_max in 600u64..5_000,
            ops in proptest::collection::vec(op(), 1..120),
        ) {
            let mut store = MessageStore::new(store_max, stream_max);
            let mut model = Model::new(store_max, stream_max);
            let mut offers: Vec<Offer> = Vec::new();

            for op in ops {
                let (offer, retention) = match op {
                    Op::Insert(offer, retention) => (Some(offer), retention),
                    Op::Again(which, retention) if !offers.is_empty() => {
                        (Some(offers[which.index(offers.len())].clone()), retention)
                    }
                    Op::Again(..) => (None, 0),
                    Op::Install(advance) => {
                        let due = model.install(advance);
                        prop_assert_eq!(store.evict_expired(epoch(model.current)), due);
                        (None, 0)
                    }
                    Op::Subscribe(topics) => {
                        let named: Vec<_> = topics.iter().map(|n| topic(*n)).collect();
                        let evicted = store.set_subscribed_topics(named.iter());
                        prop_assert_eq!(evicted, model.subscribe(&topics));
                        (None, 0)
                    }
                };
                if let Some(offer) = offer {
                    let (hash, signed) = message(
                        offer.topic,
                        offer.publisher,
                        offer.sequence,
                        offer.variant,
                        offer.size,
                    );
                    let slot = (offer.topic, offer.publisher, offer.sequence);
                    let key = stream(offer.topic, offer.publisher);
                    prop_assert_eq!(
                        store.verdict(&key, offer.sequence, &hash),
                        model.verdict(slot, &hash)
                    );
                    let had_share = model.shares.contains(&offer.topic);
                    let evicted = store.insert(hash.clone(), signed, epoch(model.current), retention);
                    let expected = model.insert(&offer, &hash, retention);
                    if had_share {
                        // One topic cannot push out another's.
                        for gone in &evicted {
                            prop_assert_eq!(model.topic_of.get(gone), Some(&offer.topic));
                        }
                    }
                    prop_assert_eq!(evicted, expected);
                    offers.push(offer);
                }
                assert_store_is_the_model(&store, &model);
            }
        }
    }
}
