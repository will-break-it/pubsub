//! Recovery in the node's state transitions: the acceptance point of the
//! CIP profile, and what the slot clock, an epoch install and a change of
//! a publisher's standing do to the node's record of its streams.
//!
//! # The acceptance point
//!
//! Every message that passed the checks of the message path goes through
//! [`accept`], whatever brought it: a publication on this node, a peer's
//! delivery on a link, or an answer to a recovery request. The decision is
//! made in a fixed order, and a refusal changes nothing and emits nothing.
//!
//! 1. **The content.** The store holds the hash, or the position records
//!    it: accepted before. Refused as a duplicate.
//! 2. **The position.** What the node knows of the contents accepted at
//!    the message's sequence number is what the stream's track remembers
//!    of it, or else what the store's slot records. Two other contents:
//!    this one is beyond the pair of conflicting publications a node may
//!    accept and forward, and is refused. One other content: this is the
//!    second, accepted like any message and reported as a conflict.
//! 3. **The stream.** With nothing known of the position, the track says
//!    what the position is. Accepted before, or below the floor and not
//!    remembered as given up: settled, refused. Missing: accepted, as a
//!    fill, unless it lies strictly inside a missing range of a stream
//!    that has as many ranges as the node tracks: refused, and the
//!    position stays missing. Given up and remembered: accepted, marked
//!    late. Above the head, or of a stream the node does not track:
//!    accepted, and the positions before it are missing.
//! 4. **The allowance.** A message a peer brought finds its stream's
//!    acceptance allowance too low: refused. It is a gap later, and comes
//!    back by recovery at the rate the allowance permits. A message above
//!    the head of its stream, and one for a gap the node only suspects,
//!    which may be the stream's messages out of order, may use the whole
//!    allowance. One for a gap the application was told of, for a position
//!    given up, or a second content has to leave [`ACCEPT_HEAD_RESERVE`]
//!    of it, so that what a peer brings of a stream's past does not hold
//!    up what the stream publishes now. The node knows a stream's past
//!    only below the head it has: a message above it is taken for a new
//!    one, whatever its age. A publication made at the node is exempt:
//!    it is not held to the allowance and takes nothing from it, whoever
//!    signed the message.
//! 5. **Room.** The message is the first of a stream and its topic tracks
//!    as many streams as the node tracks, none of which may go: refused.
//!    A stream of a key the node signs with, its identity key or a
//!    publisher key it was given a signer for, is exempt: it is tracked
//!    beyond the limit and never makes room.
//!
//! An accepted message is stored for its topic's retention, counted from
//! the epoch the node is in; the track takes its position; its parent
//! hash is checked against its neighbours; and the application is told,
//! in this order: the delivery, a chain conflict for each message found
//! to name a wrong parent, what changed in the stream's gaps, and for a
//! second content the conflict. A publication made at the node under a
//! key the node signs with also moves on where the node's own numbering
//! of the stream stands, so that the next one follows it.
//!
//! # Forwarding
//!
//! Forwarding is the caller's, and follows every acceptance. What ends a
//! message's dissemination is that no node accepts it twice: the store
//! knows it while it holds the body, and the track knows its position
//! whatever the store kept, so a copy that comes back is refused. A track
//! is removed only at an epoch install, when its topic has ended for the
//! node and nothing accepted on it would still be held (never, for a
//! stream the node published on in this process), or, to make room
//! for a new stream, if nothing was accepted on it since the last
//! install; links are cleared at an install, so no copy sent in one epoch
//! arrives in the next. Within an epoch a node therefore accepts, and
//! sends on, a message at most once.
//!
//! # What the node remembers without a body
//!
//! The store forgets a position with its last body. The track remembers
//! that the position was accepted for as long as it tracks the stream.
//! The hashes accepted at a position it remembers for a few positions
//! only: every position with two contents, and a first content whose body
//! the store did not keep, at most sixteen positions per stream, the
//! highest, and until the bodies would have expired. Within that a
//! second content is recognised and a third refused though the bodies are
//! gone. Beyond it a further content for an accepted position is settled:
//! refused, unseen. A second content whose first the store's slot does
//! not record is itself kept in the track's record only, and its body is
//! not stored: a slot that recorded the second without the first would
//! take a third for the second.
//!
//! # Serving
//!
//! A peer asks for what the node holds with a request of the recovery
//! exchange, and [`handle_message`] answers it from the store. A request
//! is answered only if, in this order:
//!
//! 1. the node keeps a store, which a node in the prototype profile does
//!    not, and is in a dissemination epoch;
//! 2. the request names that epoch;
//! 3. the node subscribes to the request's topic;
//! 4. the peer holds an active link with the node on that topic, in
//!    either direction and of either kind;
//! 5. a range request names a range a request may name;
//! 6. the peer's allowance and the node's cover a request.
//!
//! A request that fails one of the first five is dropped: nothing is
//! sent, nothing is charged, and the state is as it was. One that fails
//! the last is answered `Busy`, once per peer and tick, and dropped
//! after that. A peer that holds a link through the node's own selection
//! draws on the half of the node's allowance kept for such peers, any
//! other on the half of the peers the node admitted.
//!
//! A request that passed is charged and looked up, whatever the answer.
//! The answer is sent, with one exception: where the allowance covers
//! the request and not the first message of its answer, the answer is
//! `Busy` too, and a peer is sent one `Busy` in a tick, whichever
//! allowance it is for. A second one is not sent, and its request stays
//! charged. A stream whose publisher does not stand as authorised on the
//! topic is not served: a range request for it is answered `Empty`, and
//! a catch-up response leaves its head out. The node would not accept
//! the stream's messages itself, and does not hand them on. What a
//! request has the node look at is bounded whatever the store holds
//! (`recovery::serve`): the positions of one range, or a fixed number of
//! the topic's streams, served or passed over.
//!
//! # Asking
//!
//! The node asks, too: in a catch-up round it asks some of its peers on a
//! topic for the newest message they hold of each publisher
//! (`recovery::requester` says whom, when and for which page). A round
//! begins on every subscribed topic at an epoch install; the slot clock
//! moves it on; the end of a peer's session fails what the node asked that
//! peer.
//!
//! A catch-up response is taken only if it answers a request the node has
//! pending at the peer that sent it; any other is dropped and changes
//! nothing. The node asked the peer because it held a link with it on the
//! topic: the response of a peer that gave the link up since is dropped
//! as well, and the peer has not answered. One that is taken is held
//! against what a response to its request may be before a message of it
//! is looked at: a response that is not is dropped whole and its peer
//! struck, which is asked nothing more in this epoch. A `Busy` is no
//! answer: the node asks the peer again.
//!
//! The messages of a response then take the message path, each from the
//! check of its topic on: in place of the link a delivery arrives on
//! stands the fact that the node asked this peer. A message whose
//! publisher may not publish on the topic is dropped, and with it what the
//! response holds of that publisher; nobody is held to it, since two nodes
//! may see the chain at different points. A message whose signature does
//! not verify ends the response: the link with the peer is severed and the
//! peer reported, as on a link, and the peer is struck. Every other
//! message goes to the acceptance point as one a peer's answer brought,
//! and what is accepted is forwarded like any accepted message, except to
//! the peer that sent it.
//!
//! When a round ends the application is told how many peers were asked and
//! how many answered. An answer is not proof that nothing was missed. What
//! the node's own numbering of its publications waits for, and what a
//! round that has sufficed changes in it, `Recovery::next_publication`
//! says. A peer the rounds gave up, a peer that was struck and a stream
//! of the node whose place a round moved are written to the operator's
//! log.
//!
//! The node sends no range request yet, so a range response answers
//! nothing and is dropped.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{
    accept_and_fanout, authenticate, validate_dissemination, Effect, LinkKey, LinkKind, LinkState,
    MessageOutcome, NodeState, Standing,
};
use crate::crypto::{MessageHash, PublicKey, Signer};
use crate::epoch::EpochIndex;
use crate::message::{Message, PublisherId, SignedMessage};
use crate::peer::PeerId;
use crate::received::{Origin, ReceivedDelivery};
use crate::recovery::{
    accounted_size, bound_below, catch_up_response_bytes, check_edges, check_heads,
    range_response_bytes, serve_heads, serve_range, AppNotification, AskLimits, CatchUpRequest,
    CatchUpResponse, ChainCheck, Charge, Completed, Contents, Delivery, DeliveryRecord,
    DeliverySource, Lapse, Neighbours, OwnKeys, PageEnd, PeerClass, RangeRequest, RangeResponse,
    Recovery, RecoveryMessage, ResponseStatus, SeqRange, SlotClass, StreamKey, StreamTrack, Tick,
    TrackEvent, TrackLimits, UnrecoverableReason, ACCEPT_BUCKET_CAPACITY, ACCEPT_HEAD_RESERVE,
};
use crate::state::DropCause;
use crate::topic::TopicId;

/// Why the node stopped tracking a stream, as the operator's log shows it.
#[derive(Clone, Copy)]
enum UntrackedBecause {
    /// The stream was idle and its topic at its limit: it made room for
    /// the first message of another.
    MadeRoom,
    /// The stream's topic ended for the node, and nothing accepted on it
    /// would still be held.
    TopicEnded,
}

impl UntrackedBecause {
    const fn log_tag(self) -> &'static str {
        match self {
            Self::MadeRoom => "made_room",
            Self::TopicEnded => "topic_ended",
        }
    }
}

/// Log that the node no longer tracks a stream. From here on a message of
/// the stream is the first of a new one, whatever was accepted before.
fn log_untracked(
    self_id: &crate::peer::PeerId,
    topic: &TopicId,
    publisher: &PublisherId,
    head: u64,
    cause: UntrackedBecause,
) {
    tracing::info!(
        target: "pubsub_node::node",
        event = "stream_untracked",
        cause = cause.log_tag(),
        self_id = %self_id,
        topic = %topic,
        publisher_id = %publisher,
        head,
    );
}

/// What the acceptance point made of a message it took.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Accepted {
    /// The message was accepted and the application was told.
    Delivered {
        /// Whether the message arrived for a position the application was
        /// told is missing, or for one the node had given up.
        late: bool,
        /// The hash of the content accepted first for the same topic,
        /// publisher and sequence number, if this message is the second.
        conflicts_with: Option<MessageHash>,
    },
}

/// Why the acceptance point refused a message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AcceptRefusal {
    /// The content was accepted before.
    Duplicate,
    /// Two other contents were accepted for the message's topic, publisher
    /// and sequence number.
    Excess,
    /// The message's position is settled: a content was accepted there
    /// that the node no longer knows by its hash, or the position was
    /// given up so long ago that the node has forgotten it.
    Settled,
    /// The message lies strictly inside a missing range of its stream,
    /// which has as many missing ranges as the node tracks.
    GapLimit,
    /// The message is the first of its stream, and its topic has as many
    /// streams as the node tracks.
    StreamLimit,
    /// The stream's acceptance allowance does not cover the message now.
    RateLimited,
    /// The node has no acceptance point now: it is in no dissemination
    /// epoch, so there is no epoch to count the retention from, or it
    /// keeps no message store.
    NotParticipating,
}

impl From<AcceptRefusal> for DropCause {
    fn from(refusal: AcceptRefusal) -> Self {
        match refusal {
            AcceptRefusal::Duplicate => Self::Duplicate,
            AcceptRefusal::Excess => Self::SequenceConflict,
            AcceptRefusal::Settled => Self::Settled,
            AcceptRefusal::GapLimit => Self::GapLimit,
            AcceptRefusal::StreamLimit => Self::StreamLimit,
            AcceptRefusal::RateLimited => Self::RateLimited,
            AcceptRefusal::NotParticipating => Self::NotParticipating,
        }
    }
}

/// What the acceptance point decided of a message it takes.
struct Decision {
    /// What the stream's track says of the message's position.
    class: SlotClass,
    /// The content accepted first at the position, if this is the second.
    first: Option<MessageHash>,
    /// Whether the body goes to the store. Not so for a second content
    /// whose first the store's slot does not record.
    stored: bool,
    /// The streams that made room for this one, each with its head.
    displaced: Vec<(PublisherId, u64)>,
}

/// Take a message that passed every check of the message path, with its
/// hash under the node's profile.
///
/// `origin` says where it came from and `source` what brought it. On
/// acceptance the notifications are appended to `effects` in the order
/// the module states. On a refusal nothing is appended and the state is
/// as it was.
///
/// The caller forwards every message this accepts.
pub(crate) fn accept(
    state: &mut NodeState,
    message: &SignedMessage,
    hash: MessageHash,
    origin: Origin,
    source: DeliverySource,
    effects: &mut Vec<Effect>,
) -> Result<Accepted, AcceptRefusal> {
    let first_epoch = state
        .epoch_context()
        .map(|context| context.index)
        .ok_or(AcceptRefusal::NotParticipating)?;
    let topic_retention = state.topic_retention(&message.plain.topic);
    let Some(recovery) = state.recovery.as_mut() else {
        return Err(AcceptRefusal::NotParticipating);
    };
    let stream = StreamKey::of(message);
    let sequence = message.plain.sequence;
    let own = is_own(&state.self_id, &state.local_signers, &stream);

    let decision = decide(recovery, message, &hash, source, own)?;
    for (publisher, head) in &decision.displaced {
        log_untracked(
            &state.self_id,
            &stream.topic,
            publisher,
            *head,
            UntrackedBecause::MadeRoom,
        );
    }
    let retention = recovery.config.retention_for(topic_retention);
    let events = record(
        recovery,
        message,
        &hash,
        &decision,
        source,
        first_epoch,
        retention,
    );
    let edges = check_edges(&mut recovery.store, message, &hash);
    if own && source == DeliverySource::Publish {
        recovery.note_publication(&stream, sequence, hash.clone());
    }
    let late = matches!(
        decision.class,
        SlotClass::Missing { declared: true } | SlotClass::Abandoned
    );
    let conflicts_with = decision.first;

    if recovery.config.delivery_record == DeliveryRecord::Both {
        state.received.push(ReceivedDelivery {
            origin: origin.clone(),
            message: Message::Dissemination(message.clone()),
        });
    }
    effects.push(Effect::Notify(AppNotification::Delivered(Box::new(
        Delivery {
            message: message.clone(),
            hash: hash.clone(),
            origin,
            source,
            late,
            conflicts_with: conflicts_with.clone(),
            first_epoch,
        },
    ))));
    effects.extend(edges.conflicts.into_iter().map(|conflict| {
        Effect::Notify(AppNotification::ChainConflict {
            stream: stream.clone(),
            sequence: conflict.sequence,
            message: conflict.message,
            parent_claimed: conflict.parent_claimed,
            predecessors: conflict.predecessors,
        })
    }));
    effects.extend(
        events
            .into_iter()
            .map(|event| Effect::Notify(gap_notification(&stream, event, edges.check))),
    );
    if let Some(first) = &conflicts_with {
        effects.push(Effect::Notify(AppNotification::Equivocation {
            stream,
            sequence,
            first: first.clone(),
            second: hash,
        }));
    }
    Ok(Accepted::Delivered {
        late,
        conflicts_with,
    })
}

/// Whether `stream` is a stream of the node's own: of its identity key,
/// or of a publisher key it was given a signer for.
fn is_own(
    self_id: &crate::peer::PeerId,
    local_signers: &BTreeMap<PublicKey, Arc<dyn Signer>>,
    stream: &StreamKey,
) -> bool {
    let key = stream.publisher.as_public_key();
    key == self_id.as_public_key() || local_signers.contains_key(key)
}

/// Decide whether the message is accepted, in the order the module
/// states. A refusal changes nothing. The one change an acceptance makes
/// here is the last step's: room for a new stream, which may remove
/// tracks that are idle. `own` says that the stream is one of a key the
/// node signs with.
fn decide(
    recovery: &mut Recovery,
    message: &SignedMessage,
    hash: &MessageHash,
    source: DeliverySource,
    own: bool,
) -> Result<Decision, AcceptRefusal> {
    let stream = StreamKey::of(message);
    let sequence = message.plain.sequence;

    if recovery.store.contains(hash) {
        return Err(AcceptRefusal::Duplicate);
    }
    let slot = recovery.store.slot_hashes(&stream, sequence);
    let track = recovery.tracks.get(&stream);
    let remembered = track
        .and_then(|track| track.contents(sequence))
        .map(Contents::hashes);
    let known = remembered.as_ref().unwrap_or(&slot);
    if known.contains(hash) {
        return Err(AcceptRefusal::Duplicate);
    }
    let class = StreamTrack::classify(track, sequence);
    let first = match known.as_slice() {
        [] if matches!(class, SlotClass::Settled | SlotClass::Accepted) => {
            return Err(AcceptRefusal::Settled);
        }
        [] => None,
        [first] => Some(first.clone()),
        _ => return Err(AcceptRefusal::Excess),
    };
    // A fill never gives a position up: where it would make one range
    // more than the stream tracks, the position stays missing.
    let limits = TrackLimits::of(&recovery.config);
    if !track.is_none_or(|track| track.fill_fits(sequence, &limits)) {
        return Err(AcceptRefusal::GapLimit);
    }

    // A publication made at the node is exempt from the allowance.
    if source != DeliverySource::Publish {
        let size = accounted_size(message);
        // What may be the stream's present uses the whole allowance: a
        // message above the head, and one for a gap still in its grace
        // period. What the node knows to be the stream's past leaves the
        // reserve.
        let live = matches!(
            class,
            SlotClass::New | SlotClass::Ahead | SlotClass::Missing { declared: false }
        );
        let needed = if live {
            size
        } else {
            size.saturating_add(ACCEPT_HEAD_RESERVE)
        };
        // A stream the node does not track yet has its whole allowance.
        let covered = track.map_or(needed <= ACCEPT_BUCKET_CAPACITY, |track| {
            track.allows(recovery.now, needed)
        });
        if !covered {
            return Err(AcceptRefusal::RateLimited);
        }
    }

    let stored = first.as_ref().is_none_or(|first| slot.contains(first));
    let max_streams = recovery.config.max_streams_per_topic;
    let displaced = if class == SlotClass::New && !own {
        recovery
            .tracks
            .make_room(&stream.topic, max_streams)
            .ok_or(AcceptRefusal::StreamLimit)?
    } else {
        Vec::new()
    };
    Ok(Decision {
        class,
        first,
        stored,
        displaced,
    })
}

/// Record an accepted message: its body in the store, if it goes there,
/// and its position in the stream's track, with what the track is to
/// remember of the contents accepted there. Returns what changed in the
/// stream's missing ranges.
fn record(
    recovery: &mut Recovery,
    message: &SignedMessage,
    hash: &MessageHash,
    decision: &Decision,
    source: DeliverySource,
    first_epoch: EpochIndex,
    retention: u64,
) -> Vec<TrackEvent> {
    let stream = StreamKey::of(message);
    let sequence = message.plain.sequence;
    let now = recovery.now;
    let limits = TrackLimits::of(&recovery.config);

    // The message is accepted whether or not its body can be held, so the
    // hashes the store reports as evicted, this one perhaps among them,
    // change nothing of that.
    if decision.stored {
        recovery
            .store
            .insert(hash.clone(), message.clone(), first_epoch, retention);
    }
    let in_slot = recovery.store.slot_hashes(&stream, sequence).contains(hash);
    // What the track remembers of a position it keeps as long as either
    // body would have been held: the later of this message's expiry, the
    // expiry of a first content the store holds, and the one the track
    // has for the position already.
    let own_expiry = first_epoch
        .get()
        .saturating_add(retention)
        .saturating_add(1);
    let expires_at = EpochIndex::new(
        decision
            .first
            .as_ref()
            .and_then(|first| recovery.store.expires_at(first))
            .map_or(own_expiry, |first| first.get().max(own_expiry)),
    );

    // A message that recovery brought is not waited for: what it shows to
    // be missing is declared at once.
    let immediate = matches!(source, DeliverySource::CatchUp | DeliverySource::Recovery);
    let mut events = Vec::new();
    if decision.class == SlotClass::New {
        let (track, revealed) = StreamTrack::begin(sequence, now, immediate, &limits);
        events = revealed;
        recovery.tracks.insert(&stream, track);
    }
    recovery.tracks.accept_on(&stream, |track| {
        match decision.class {
            SlotClass::Ahead => events = track.advance(sequence, now, immediate, &limits),
            SlotClass::Missing { .. } => events = track.fill(sequence, &limits),
            SlotClass::Abandoned => {
                track.take_abandoned(sequence, &limits);
            }
            // A new stream's track took the position as it began, and a
            // second content arrives at a position that is taken.
            SlotClass::New | SlotClass::Accepted | SlotClass::Settled => {}
        }
        if source != DeliverySource::Publish {
            track.charge(now, accounted_size(message));
        }
        track.accepted_until(EpochIndex::new(own_expiry));
        match &decision.first {
            Some(first) => track.remember(sequence, first.clone(), Some(hash.clone()), expires_at),
            None if !in_slot => track.remember(sequence, hash.clone(), None, expires_at),
            None => {}
        }
    });
    events
}

/// What the application is told of a change in a stream's missing ranges.
/// `chain` is the state of the parent-hash checks of the message that
/// filled a range, which an [`TrackEvent::Updated`] carries.
fn gap_notification(stream: &StreamKey, event: TrackEvent, chain: ChainCheck) -> AppNotification {
    let stream = stream.clone();
    match event {
        TrackEvent::Detected(range) => AppNotification::GapDetected { stream, range },
        TrackEvent::Updated { before, after } => AppNotification::GapUpdated {
            stream,
            before,
            after,
            chain,
        },
        TrackEvent::Finalised { range, reason } => gap_unrecoverable(stream, range, reason, true),
        TrackEvent::Parked { range, reason } => gap_unrecoverable(stream, range, reason, false),
    }
}

fn gap_unrecoverable(
    stream: StreamKey,
    range: SeqRange,
    reason: UnrecoverableReason,
    given_up: bool,
) -> AppNotification {
    AppNotification::GapUnrecoverable {
        stream,
        range,
        reason,
        given_up,
    }
}

/// The notifications for changes no fill brought about: a tick, an epoch
/// install, a change of standing.
fn gap_effects(stream: &StreamKey, events: Vec<TrackEvent>) -> impl Iterator<Item = Effect> + '_ {
    events
        .into_iter()
        .map(move |event| Effect::Notify(gap_notification(stream, event, ChainCheck::Incomplete)))
}

/// The slot clock told `now`. In this order:
///
/// 1. The gaps whose grace period has ended are declared to the
///    application.
/// 2. The catch-up rounds move on: requests that were not answered in time
///    have failed, and the requests the rounds now make are sent.
/// 3. A round that has sufficed moves on the node's numbering of a
///    stream of its own whose head it found further on
///    ([`Recovery::follow_heads`]), and the application is told of each
///    round that ended.
///
/// A node that is in no epoch asks nobody and waits for no answer. A
/// state that keeps no recovery state does nothing.
pub(super) fn on_tick(state: &mut NodeState, now: Tick) -> Vec<Effect> {
    let Some(mut recovery) = state.recovery.take() else {
        return Vec::new();
    };
    recovery.now = recovery.now.max(now);
    let mut effects: Vec<Effect> = recovery
        .tracks
        .declare_due(recovery.now)
        .into_iter()
        .map(|(stream, event)| {
            Effect::Notify(gap_notification(&stream, event, ChainCheck::Incomplete))
        })
        .collect();
    match state.epoch_context().map(|context| context.index) {
        Some(epoch) => {
            let tock = recovery.requester.tick(
                recovery.now,
                epoch,
                &AskLimits::of(&recovery.config),
                &own_keys(state),
                &Links { state, epoch },
            );
            effects.extend(tock.asks.into_iter().map(ask));
            for topic in &tock.sufficed {
                follow_heads(&state.self_id, &mut recovery, topic);
            }
            effects.extend(
                tock.completed
                    .into_iter()
                    .map(|round| conclude(epoch, round)),
            );
        }
        None => recovery.requester.stop(),
    }
    log_lapses(&state.self_id, &mut recovery);
    state.recovery = Some(recovery);
    effects
}

/// The node's links, as its catch-up rounds read them in the epoch
/// `epoch`.
struct Links<'a> {
    state: &'a NodeState,
    epoch: EpochIndex,
}

impl Neighbours for Links<'_> {
    fn linked(&self, topic: &TopicId) -> Vec<PeerId> {
        let active = |links: &'_ BTreeMap<LinkKey, LinkState>| {
            links
                .iter()
                .filter(|(key, held)| key.topic == *topic && **held == LinkState::Active)
                .map(|(key, _)| key.peer.clone())
                .collect::<Vec<_>>()
        };
        let peers: std::collections::BTreeSet<PeerId> = active(&self.state.upstream)
            .into_iter()
            .chain(active(&self.state.downstream))
            .collect();
        peers.into_iter().collect()
    }

    fn selected(&self, topic: &TopicId, peer: &PeerId) -> bool {
        self.state.selected.contains(&(topic.clone(), peer.clone()))
    }

    fn offset(&self, topic: &TopicId, round: u64) -> u64 {
        // A policy that names no number has its node begin at its first
        // peer.
        self.state
            .connection_strategy
            .catch_up_offset(topic, self.epoch, round)
            .unwrap_or(0)
    }
}

/// The keys the node signs with, as its catch-up rounds read them: the
/// bound just below its identity key, where a peer's first page begins
/// while no round on a topic has sufficed, and every key it signs with.
/// The bound is `None` for a key that is not 32 bytes, which a node of
/// the CIP profile does not have, and for the lowest key there is.
fn own_keys(state: &NodeState) -> OwnKeys {
    let identity = state.self_id.as_public_key();
    OwnKeys {
        bound: identity.ed25519_bytes().and_then(bound_below),
        keys: std::iter::once(identity)
            .chain(state.local_signers.keys())
            .map(|key| PublisherId::new(key.clone()))
            .collect(),
    }
}

/// The effect that sends a request of a round to its peer.
fn ask((to, request): (PeerId, CatchUpRequest)) -> Effect {
    Effect::Send {
        to,
        message: Message::Recovery(RecoveryMessage::CatchUpRequest(request)),
    }
}

/// A round ended in the epoch `epoch`: what the application is told.
fn conclude(epoch: EpochIndex, round: Completed) -> Effect {
    Effect::Notify(AppNotification::CatchUpCompleted {
        topic: round.topic,
        epoch,
        asked: round.asked,
        answered: round.answered,
    })
}

/// The round on `topic` has sufficed: the node's numbering of its own
/// streams on the topic follows the heads the round found, and the
/// operator's log has each stream whose place moved.
fn follow_heads(self_id: &crate::peer::PeerId, recovery: &mut Recovery, topic: &TopicId) {
    for (stream, from, to) in recovery.follow_heads(topic) {
        tracing::info!(
            target: "pubsub_node::node",
            event = "own_stream_followed",
            self_id = %self_id,
            topic = %stream.topic,
            publisher_id = %stream.publisher,
            from,
            to,
        );
    }
}

/// Write the peers the rounds gave up since this was last done to the
/// operator's log.
fn log_lapses(self_id: &crate::peer::PeerId, recovery: &mut Recovery) {
    for lapse in recovery.requester.take_lapses() {
        tracing::info!(
            target: "pubsub_node::node",
            event = "catch_up_peer_given_up",
            cause = lapse.why.log_tag(),
            self_id = %self_id,
            peer = %lapse.peer,
            topic = %lapse.topic,
        );
    }
}

/// Write to the operator's log that the node asks `peer` nothing more in
/// this epoch, for a response on `topic` that broke the rule `cause`
/// names.
fn log_strike(self_id: &crate::peer::PeerId, peer: &PeerId, topic: &TopicId, cause: &'static str) {
    tracing::info!(
        target: "pubsub_node::node",
        event = "peer_struck",
        cause,
        self_id = %self_id,
        peer = %peer,
        topic = %topic,
    );
}

/// The network's session with `peer` ended: what the node asked the peer
/// is answered no more. The rounds that waited for it ask another peer at
/// the next tick. A state that keeps no recovery state does nothing.
pub(super) fn on_peer_disconnected(state: &mut NodeState, peer: &PeerId) {
    if let Some(recovery) = state.recovery.as_mut() {
        recovery.requester.peer_gone(peer);
        log_lapses(&state.self_id, recovery);
    }
}

/// The standing of some publisher may have changed: the chain tip
/// narrowed a policy, or an epoch was installed.
///
/// For every stream whose publisher is not authorised now, the node stops
/// asking for its missing ranges, and tells the application so once for
/// each range it had declared. The ranges stay missing and the bodies
/// stay in the store. The message path drops such a publisher's messages
/// before they reach the acceptance point, so nothing of the stream is
/// accepted or sent on while that lasts. For every stream whose publisher
/// is authorised, ranges set aside for this reason are asked for again.
pub(super) fn on_authorisation_changed(state: &mut NodeState) -> Vec<Effect> {
    let Some(mut recovery) = state.recovery.take() else {
        return Vec::new();
    };
    let effects = review_standings(state, &mut recovery);
    state.recovery = Some(recovery);
    effects
}

/// [`on_authorisation_changed`], for a recovery state taken out of
/// `state`.
fn review_standings(state: &NodeState, recovery: &mut Recovery) -> Vec<Effect> {
    let reason = UnrecoverableReason::PublisherNotAcceptable;
    let mut effects = Vec::new();
    recovery.tracks.for_each(|stream, track| {
        let standing = state.publisher_standing(&stream.topic, stream.publisher.as_public_key());
        if standing == Standing::Authorised {
            track.unpark(reason);
        } else {
            effects.extend(gap_effects(stream, track.park(reason)));
        }
    });
    effects
}

/// The epoch `current` was installed. In this order:
///
/// 1. The bodies that expire at this epoch leave the store, and the store
///    is divided among the topics the node subscribes to now.
/// 2. A topic that has tracks and is not subscribed has ended for this
///    node: the application is told that each gap it knew of is given up,
///    and every missing position of the topic's streams is given up. Its
///    bodies stay in the store until they expire, and the track of a
///    stream stays as long: while the store holds a body of the stream,
///    and until every message accepted on it would have expired, whatever
///    the store kept. A topic that comes back within that is not met
///    anew: what was accepted stays accepted, and a message for a position
///    given up is taken, late. The track of a stream the node published
///    on in this process stays for as long as the node runs, like the
///    node's place in the stream's numbering.
/// 3. The publishers' standings under the new snapshot are reviewed
///    ([`on_authorisation_changed`]).
/// 4. Every track applies the horizon rule, for the topic's retention and
///    the epochs the node waits beyond it, and records its head.
/// 5. The tracks that may be removed to make room for a new stream are
///    those with no missing range and no body in the store, the streams
///    of the keys the node signs with excepted.
/// 6. The requests the node had pending and the peers it had struck are
///    of the epoch that ended, like its links, and are let go. A catch-up
///    round begins on every topic the node subscribes to; its first
///    requests go out when the slot clock next ticks and a link is there
///    to ask on. A node the install stopped begins none.
///
/// The effects are the notifications. A state that keeps no recovery
/// state does nothing.
pub(super) fn on_epoch_installed(state: &mut NodeState, current: EpochIndex) -> Vec<Effect> {
    let Some(mut recovery) = state.recovery.take() else {
        return Vec::new();
    };
    let mut effects = Vec::new();
    // An install is made at the slot the clock told, which the recovery
    // state is told after it: the rounds begin at that slot.
    recovery.now = recovery.now.max(state.epoch_status().now.0);

    recovery.store.evict_expired(current);
    recovery.store.set_subscribed_topics(&state.subscriptions);
    // The links of the epoch before are gone, and with them whoever drew
    // on an allowance.
    recovery.serve.clear(recovery.now);

    let ended: Vec<TopicId> = recovery
        .tracks
        .topics()
        .filter(|topic| !state.subscriptions.contains(*topic))
        .cloned()
        .collect();
    for topic in ended {
        for stream in recovery.end_topic(&topic, current) {
            if let Some(head) = stream.untracked_at {
                log_untracked(
                    &state.self_id,
                    &topic,
                    &stream.publisher,
                    head,
                    UntrackedBecause::TopicEnded,
                );
            }
            let key = StreamKey {
                topic: topic.clone(),
                publisher: stream.publisher,
            };
            effects.extend(stream.declared.into_iter().map(|range| {
                Effect::Notify(gap_unrecoverable(
                    key.clone(),
                    range,
                    UnrecoverableReason::TopicEnded,
                    true,
                ))
            }));
        }
    }

    effects.extend(review_standings(state, &mut recovery));

    let Recovery {
        config,
        store,
        tracks,
        ..
    } = &mut recovery;
    let limits = TrackLimits::of(config);
    tracks.for_each(|stream, track| {
        let horizon = config
            .retention_for(state.topic_retention(&stream.topic))
            .saturating_add(config.gap_horizon_extra_epochs);
        effects.extend(gap_effects(
            stream,
            track.on_epoch(current, horizon, &limits),
        ));
    });
    tracks.mark_displaceable(|stream| {
        is_own(&state.self_id, &state.local_signers, stream)
            || store.highest_held(stream, u64::MAX).is_some()
    });

    let none = std::collections::BTreeSet::new();
    let asked_on = if state.epoch_context().is_some() {
        &state.subscriptions
    } else {
        &none
    };
    recovery
        .requester
        .begin_epoch(asked_on, recovery.now, &own_keys(state));

    state.recovery = Some(recovery);
    effects
}

/// Take a message of the recovery exchange that `from` delivered: answer a
/// request, and take a response to a request of the node, as the module
/// states.
pub(super) fn handle_message(
    state: &mut NodeState,
    from: &PeerId,
    message: RecoveryMessage,
) -> Vec<Effect> {
    let (outcome, effects) = receive_recovery(state, from, message);
    if let Err(cause) = outcome {
        tracing::info!(
            target: "pubsub_node::node",
            event = "message_dropped",
            cause = cause.log_tag(),
            self_id = %state.self_id,
            from = %from,
        );
    }
    effects
}

/// [`handle_message`], with what became of the message beside the
/// effects.
pub(crate) fn receive_recovery(
    state: &mut NodeState,
    from: &PeerId,
    message: RecoveryMessage,
) -> (MessageOutcome, Vec<Effect>) {
    // A node that keeps no store takes no part in the exchange, whatever
    // the message.
    if state.recovery.is_none() {
        return (Err(DropCause::RecoveryDisabled), Vec::new());
    }
    let message = match message {
        RecoveryMessage::CatchUpResponse(response) => {
            return take_catch_up_response(state, from, response);
        }
        other => other,
    };
    let answer = match message {
        RecoveryMessage::CatchUpRequest(request) => {
            admit_request(state, from, request.epoch, &request.topic, true)
                .and_then(|admission| answer_catch_up(state, from, &request, admission))
                .map(RecoveryMessage::CatchUpResponse)
        }
        RecoveryMessage::RangeRequest(request) => admit_request(
            state,
            from,
            request.epoch,
            &request.topic,
            request.is_well_formed(),
        )
        .and_then(|admission| answer_range(state, from, &request, admission))
        .map(RecoveryMessage::RangeResponse),
        RecoveryMessage::CatchUpResponse(_) | RecoveryMessage::RangeResponse(_) => {
            Err(DropCause::UnsolicitedResponse)
        }
    };
    match answer {
        Ok(response) => (
            Ok(()),
            vec![Effect::Send {
                to: from.clone(),
                message: Message::Recovery(response),
            }],
        ),
        Err(cause) => (Err(cause), Vec::new()),
    }
}

/// What a request that passed every check is answered with.
#[derive(Clone, Copy)]
enum Admission {
    /// From the store, with up to `allowance` bytes of messages, charged
    /// to the peer and to the half of the node's allowance `class` names.
    Serve { class: PeerClass, allowance: u64 },
    /// `Busy`: an allowance does not cover a request now.
    Busy,
}

/// Run the checks of a request of `from` for `topic` in `epoch`, the
/// charge last. `well_formed` is whether the request names what a request
/// may name.
fn admit_request(
    state: &mut NodeState,
    from: &PeerId,
    epoch: EpochIndex,
    topic: &TopicId,
    well_formed: bool,
) -> Result<Admission, DropCause> {
    let current = state
        .epoch_context()
        .map(|context| context.index)
        .ok_or(DropCause::NotParticipating)?;
    if current != epoch {
        return Err(DropCause::EpochMismatch);
    }
    if !state.subscriptions.contains(topic) {
        return Err(DropCause::TopicNotSubscribed);
    }
    if !is_linked(state, topic, from) {
        return Err(DropCause::NotLinked);
    }
    if !well_formed {
        return Err(DropCause::MalformedRequest);
    }
    let class = if state.selected.contains(&(topic.clone(), from.clone())) {
        PeerClass::Selected
    } else {
        PeerClass::Admitted
    };
    let recovery = state.recovery.as_mut().ok_or(DropCause::RecoveryDisabled)?;
    match recovery.serve.admit(from, class, recovery.now) {
        Charge::Allowance(allowance) => Ok(Admission::Serve { class, allowance }),
        Charge::Busy => Ok(Admission::Busy),
        Charge::Silent => Err(DropCause::ServeBudgetExhausted),
    }
}

/// Whether the node holds an active link with `peer` on `topic`, in
/// either direction and of either kind.
fn is_linked(state: &NodeState, topic: &TopicId, peer: &PeerId) -> bool {
    [LinkKind::Relay, LinkKind::Publisher]
        .into_iter()
        .map(|kind| LinkKey::new(topic.clone(), peer.clone(), kind))
        .any(|key| {
            [&state.upstream, &state.downstream]
                .into_iter()
                .any(|links| matches!(links.get(&key), Some(LinkState::Active)))
        })
}

/// Whether the node serves a stream: its publisher stands as authorised
/// on its topic.
fn is_served(state: &NodeState, stream: &StreamKey) -> bool {
    state.publisher_standing(&stream.topic, stream.publisher.as_public_key())
        == Standing::Authorised
}

/// Charge an answer from the store that carries `bytes` of messages to
/// the two allowances its request was charged against, and say whether
/// it is sent: a `Busy` is, unless the peer was told `Busy` in this tick
/// already.
fn settle(
    state: &mut NodeState,
    from: &PeerId,
    class: PeerClass,
    status: ResponseStatus,
    bytes: u64,
) -> Result<(), DropCause> {
    let Some(recovery) = state.recovery.as_mut() else {
        return Err(DropCause::RecoveryDisabled);
    };
    recovery.serve.spend(from, class, bytes);
    if status == ResponseStatus::Busy && !recovery.serve.tell_busy(from, recovery.now) {
        return Err(DropCause::ServeBudgetExhausted);
    }
    Ok(())
}

/// The answer to a range request that passed the checks, charged for the
/// messages it carries; the cause for which it is not sent, if it is a
/// second `Busy` in a tick.
fn answer_range(
    state: &mut NodeState,
    from: &PeerId,
    request: &RangeRequest,
    admission: Admission,
) -> Result<RangeResponse, DropCause> {
    let without = |status| RangeResponse::without_messages(request.request_id, status);
    let Admission::Serve { class, allowance } = admission else {
        return Ok(without(ResponseStatus::Busy));
    };
    let stream = StreamKey {
        topic: request.topic.clone(),
        publisher: request.publisher.clone(),
    };
    let response = match state.recovery.as_ref() {
        Some(recovery) if is_served(state, &stream) => {
            serve_range(&recovery.store, request, allowance)
        }
        _ => without(ResponseStatus::Empty),
    };
    let bytes = range_response_bytes(&response);
    settle(state, from, class, response.status, bytes)?;
    Ok(response)
}

/// The answer to a catch-up request that passed the checks, charged for
/// the messages it carries; the cause for which it is not sent, if it is
/// a second `Busy` in a tick.
fn answer_catch_up(
    state: &mut NodeState,
    from: &PeerId,
    request: &CatchUpRequest,
    admission: Admission,
) -> Result<CatchUpResponse, DropCause> {
    let without = |status| CatchUpResponse::without_messages(request.request_id, status);
    let Admission::Serve { class, allowance } = admission else {
        return Ok(without(ResponseStatus::Busy));
    };
    let response = match state.recovery.as_ref() {
        Some(recovery) => serve_heads(&recovery.store, request, allowance, &|stream| {
            is_served(state, stream)
        }),
        None => without(ResponseStatus::Empty),
    };
    let bytes = catch_up_response_bytes(&response);
    settle(state, from, class, response.status, bytes)?;
    Ok(response)
}

/// What became of one message of a response.
enum Recovered {
    /// It went to the acceptance point, which took or refused it; or it
    /// has no form in the node's profile. The response goes on.
    Taken,
    /// Its publisher may not publish on the topic, or the topic is not one
    /// the node takes messages on: what else the response holds of the
    /// publisher is passed over.
    PublisherRefused,
    /// Its signature does not verify.
    Forged,
}

/// Put one message of a response of `from` through the message path, from
/// the check of its topic on, and hand it to the acceptance point as
/// brought by `source`. The notifications and the forwards of an accepted
/// message are appended to `effects`.
fn take_recovered(
    state: &mut NodeState,
    from: &PeerId,
    signed: &SignedMessage,
    source: DeliverySource,
    effects: &mut Vec<Effect>,
) -> Recovered {
    let checked = match validate_dissemination(state, &signed.plain) {
        Some(cause) => Err((cause, Recovered::PublisherRefused)),
        None => authenticate(state, signed).map_err(|cause| {
            let what = if cause == DropCause::InvalidSignature {
                Recovered::Forged
            } else {
                Recovered::Taken
            };
            (cause, what)
        }),
    };
    match checked {
        Ok(hash) => {
            let origin = Origin::Peer(from.clone());
            let (_, accepted) = accept_and_fanout(state, signed, hash, &origin, source, Some(from));
            effects.extend(accepted);
            Recovered::Taken
        }
        // A head the node holds is what a round finds for most
        // publishers, and is no event for the operator.
        Err((DropCause::Duplicate, what)) => what,
        Err((cause, what)) => {
            tracing::info!(
                target: "pubsub_node::node",
                event = "message_dropped",
                cause = cause.log_tag(),
                self_id = %state.self_id,
                from = %from,
                topic = %signed.plain.topic,
                publisher_id = %signed.plain.publisher_id,
            );
            what
        }
    }
}

/// Take a catch-up response that `from` delivered, as the module states.
/// The outcome is what became of the response; the messages it carries
/// have each their own, which the operator's log has.
fn take_catch_up_response(
    state: &mut NodeState,
    from: &PeerId,
    response: CatchUpResponse,
) -> (MessageOutcome, Vec<Effect>) {
    let (outcome, effects) = catch_up_response(state, from, response);
    if let Some(recovery) = state.recovery.as_mut() {
        log_lapses(&state.self_id, recovery);
    }
    (outcome, effects)
}

/// [`take_catch_up_response`], without the log of the peers given up.
fn catch_up_response(
    state: &mut NodeState,
    from: &PeerId,
    response: CatchUpResponse,
) -> (MessageOutcome, Vec<Effect>) {
    let Some(epoch) = state.epoch_context().map(|context| context.index) else {
        return (Err(DropCause::NotParticipating), Vec::new());
    };
    let profile = state.profile;
    let Some(recovery) = state.recovery.as_mut() else {
        return (Err(DropCause::RecoveryDisabled), Vec::new());
    };
    let Some(request) = recovery.requester.take(from, response.request_id) else {
        return (Err(DropCause::UnsolicitedResponse), Vec::new());
    };
    let limits = AskLimits::of(&recovery.config);
    let now = recovery.now;
    // The node asked the peer because it held a link with it on the
    // topic. A peer that gave the link up since is not heard: it holds no
    // place among the node's peers, and what it sends is not looked at.
    if !is_linked(state, &request.topic, from) {
        if let Some(recovery) = state.recovery.as_mut() {
            recovery
                .requester
                .failed(&request.topic, from, Lapse::LinkGone);
        }
        return (Err(DropCause::NotLinked), Vec::new());
    }
    let well_formed = check_heads(
        &request.topic,
        request.after.as_ref(),
        &response,
        &|message| profile.message_hash(&message.plain),
    );
    let Some(recovery) = state.recovery.as_mut() else {
        return (Err(DropCause::RecoveryDisabled), Vec::new());
    };
    if let Err(violation) = well_formed {
        recovery.requester.strike(from);
        recovery
            .requester
            .failed(&request.topic, from, Lapse::Refused);
        log_strike(&state.self_id, from, &request.topic, violation.log_tag());
        return (Err(DropCause::MalformedResponse), Vec::new());
    }
    if response.status == ResponseStatus::Busy {
        recovery.requester.busy(request, now, &limits);
        return (Ok(()), Vec::new());
    }

    let mut effects = Vec::new();
    let mut passed_over: Option<&PublisherId> = None;
    for head in &response.heads {
        if passed_over == Some(&head.plain.publisher_id) {
            continue;
        }
        match take_recovered(state, from, head, DeliverySource::CatchUp, &mut effects) {
            Recovered::Taken => {}
            Recovered::PublisherRefused => passed_over = Some(&head.plain.publisher_id),
            Recovered::Forged => {
                // As on a link: what admitted the message is given up and
                // the peer reported. The node asked the peer because it
                // holds a link with it on the topic, whichever; every
                // link with the peer on the topic goes. Beyond that the
                // peer is asked nothing more in this epoch.
                let mut severed = None;
                for kind in [LinkKind::Publisher, LinkKind::Relay] {
                    let key = LinkKey::new(request.topic.clone(), from.clone(), kind);
                    let up = state.upstream.remove(&key).is_some();
                    let down = state.downstream.remove(&key).is_some();
                    if up || down {
                        severed = Some(kind);
                    }
                }
                // The report says that a link was severed, and names its
                // kind: it is made of a link that was.
                if let Some(kind) = severed {
                    effects.push(Effect::Misbehaved {
                        peer: from.clone(),
                        topic: request.topic.clone(),
                        kind,
                        cause: DropCause::InvalidSignature.log_tag(),
                    });
                }
                if let Some(recovery) = state.recovery.as_mut() {
                    recovery.requester.strike(from);
                    recovery
                        .requester
                        .failed(&request.topic, from, Lapse::Refused);
                }
                log_strike(
                    &state.self_id,
                    from,
                    &request.topic,
                    DropCause::InvalidSignature.log_tag(),
                );
                return (Err(DropCause::InvalidSignature), effects);
            }
        }
    }

    let end = response.next.map_or(PageEnd::Last, PageEnd::More);
    let Some(mut recovery) = state.recovery.take() else {
        return (Err(DropCause::RecoveryDisabled), effects);
    };
    let next = recovery.requester.page(&request, end, now, epoch, &limits);
    effects.extend(next.map(ask));
    let settled = recovery
        .requester
        .settle(&request.topic, now, &limits, &Links { state, epoch });
    if settled.sufficed {
        follow_heads(&state.self_id, &mut recovery, &request.topic);
    }
    effects.extend(settled.completed.map(|round| conclude(epoch, round)));
    state.recovery = Some(recovery);
    (Ok(()), effects)
}
