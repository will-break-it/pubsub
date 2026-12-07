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
//!    fill. Given up and remembered: accepted, marked late. Above the
//!    head, or of a stream the node does not track: accepted, and the
//!    positions before it are missing.
//! 4. **The allowance.** A message a peer brought finds its stream's
//!    acceptance allowance too low: refused. It is a gap later, and comes
//!    back by recovery at the rate the allowance permits. A publication of
//!    the node's own is exempt and takes nothing from the allowance.
//! 5. **Room.** The message is the first of a stream and its topic tracks
//!    as many streams as the node tracks, none of which may go: refused.
//!
//! An accepted message is stored for its topic's retention, counted from
//! the epoch the node is in; the track takes its position; its parent
//! hash is checked against its neighbours; and the application is told,
//! in this order: the delivery, a chain conflict for each message found
//! to name a wrong parent, what changed in the stream's gaps, and for a
//! second content the conflict.
//!
//! # Forwarding
//!
//! Forwarding is the caller's, and follows every acceptance. What ends a
//! message's dissemination is that no node accepts it twice: the store
//! knows it while it holds the body, and the track knows its position
//! whatever the store kept, so a copy that comes back is refused. A track
//! is removed only at an epoch install or, to make room for a new stream,
//! if nothing was accepted on it since the last install; links are
//! cleared at an install, so no copy sent in one epoch arrives in the
//! next. Within an epoch a node therefore accepts, and sends on, a
//! message at most once.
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

use super::{Effect, NodeState, Standing};
use crate::crypto::MessageHash;
use crate::epoch::EpochIndex;
use crate::message::{Message, SignedMessage};
use crate::received::{Origin, ReceivedDelivery};
use crate::recovery::{
    accounted_size, check_edges, AppNotification, ChainCheck, Contents, Delivery, DeliveryRecord,
    DeliverySource, Recovery, SeqRange, SlotClass, StreamKey, StreamTrack, Tick, TrackEvent,
    TrackLimits, UnrecoverableReason, ACCEPT_BUCKET_CAPACITY,
};
use crate::state::DropCause;
use crate::topic::TopicId;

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

    let decision = decide(recovery, message, &hash, source)?;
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

/// Decide whether the message is accepted, in the order the module
/// states. A refusal changes nothing. The one change an acceptance makes
/// here is the last step's: room for a new stream, which may remove a
/// track that is idle.
fn decide(
    recovery: &mut Recovery,
    message: &SignedMessage,
    hash: &MessageHash,
    source: DeliverySource,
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

    if source != DeliverySource::Publish {
        let size = accounted_size(message);
        // A stream the node does not track yet has its whole allowance.
        let covered = track.map_or(size <= ACCEPT_BUCKET_CAPACITY, |track| {
            track.allows(recovery.now, size)
        });
        if !covered {
            return Err(AcceptRefusal::RateLimited);
        }
    }

    let stored = first.as_ref().is_none_or(|first| slot.contains(first));
    let max_streams = recovery.config.max_streams_per_topic;
    if class == SlotClass::New && !recovery.tracks.make_room(&stream.topic, max_streams) {
        return Err(AcceptRefusal::StreamLimit);
    }
    Ok(Decision {
        class,
        first,
        stored,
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
    // body would have been held.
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

/// The slot clock told `now`: the gaps whose grace period has ended are
/// declared to the application. A state that keeps no recovery state does
/// nothing.
pub(super) fn on_tick(state: &mut NodeState, now: Tick) -> Vec<Effect> {
    let Some(recovery) = state.recovery.as_mut() else {
        return Vec::new();
    };
    recovery.now = recovery.now.max(now);
    recovery
        .tracks
        .declare_due(recovery.now)
        .into_iter()
        .map(|(stream, event)| {
            Effect::Notify(gap_notification(&stream, event, ChainCheck::Incomplete))
        })
        .collect()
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
/// 2. A topic that has tracks and is no longer subscribed has ended for
///    this node: the application is told that each gap it knew of is
///    given up, and the topic's tracks are dropped. Its bodies stay in
///    the store until they expire.
/// 3. The publishers' standings under the new snapshot are reviewed
///    ([`on_authorisation_changed`]).
/// 4. Every track applies the horizon rule, for the topic's retention and
///    the epochs the node waits beyond it, and records its head.
/// 5. The tracks that may be removed to make room for a new stream are
///    those with no missing range and no body in the store.
///
/// The effects are the notifications. A state that keeps no recovery
/// state does nothing.
pub(super) fn on_epoch_installed(state: &mut NodeState, current: EpochIndex) -> Vec<Effect> {
    let Some(mut recovery) = state.recovery.take() else {
        return Vec::new();
    };
    let mut effects = Vec::new();

    recovery.store.evict_expired(current);
    recovery.store.set_subscribed_topics(&state.subscriptions);

    let ended: Vec<TopicId> = recovery
        .tracks
        .topics()
        .filter(|topic| !state.subscriptions.contains(*topic))
        .cloned()
        .collect();
    for topic in ended {
        for (publisher, track) in recovery.tracks.remove_topic(&topic) {
            let stream = StreamKey {
                topic: topic.clone(),
                publisher,
            };
            effects.extend(track.declared().into_iter().map(|range| {
                Effect::Notify(gap_unrecoverable(
                    stream.clone(),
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
    tracks.mark_displaceable(|stream| store.highest_held(stream, u64::MAX).is_some());

    state.recovery = Some(recovery);
    effects
}
