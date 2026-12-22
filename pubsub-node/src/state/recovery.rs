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
//! 4. **The allowance of the stream.** A message a peer brought finds its
//!    stream's acceptance allowance too low: refused. It is a gap later,
//!    and comes back by recovery at the rate the allowance permits. A
//!    message above the head of its stream, and one for a gap the node
//!    only suspects, which may be the stream's messages out of order, may
//!    use the whole allowance. One for a gap the application was told of,
//!    for a position given up, or a second content has to leave
//!    [`ACCEPT_HEAD_RESERVE`] of it, so that what a peer brings of a
//!    stream's past does not hold up what the stream publishes now. The
//!    node knows a stream's past only below the head it has: a message
//!    above it is taken for a new one, whatever its age.
//! 5. **The budget of the topic.** It bounds what the node accepts over
//!    all publishers of the topic, and `recovery::budget` says what a
//!    message is taken from. A new message a link brought that it does
//!    not cover is refused, and counted for the operator; it is a gap
//!    later, like one its stream's allowance did not cover. A message of
//!    the past that a link brought and nobody asked for is taken only
//!    from what new messages leave. What the node asked for is taken: it
//!    asks for what the budget covers.
//! 6. **Room.** The message is the first of a stream and its topic tracks
//!    as many streams as the node tracks, none of which may go: refused.
//!    A stream of a key the node signs with, its identity key or a
//!    publisher key it was given a signer for, is exempt: it is tracked
//!    beyond the limit and never makes room.
//!
//! Two kinds of message are exempt from steps 4 and 5. A publication made
//! at the node is held to neither and takes nothing from either, whoever
//! signed it. And the first second content of a stream in an epoch is
//! taken whatever is left, and charged to both: it is what shows that the
//! publisher signed two contents for one position, the position is filled
//! and nobody would ask for it later, and a publisher could otherwise use
//! its allowance up first and keep every node from seeing it. A second
//! content after that is held to both like any message.
//!
//! Steps 4 and 5 are looked at once before, and nothing is charged, when
//! the message arrives: what there is no room for costs no signature
//! check. At that look nobody knows yet whether the publisher signed the
//! message, so nothing follows from a refusal there but its count, and a
//! catch-up round once a topic has had no more of them for a while.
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
//! is looked at: a response that is not is dropped whole, and its peer
//! is struck, which is asked nothing more in this epoch, and reported as
//! one that sent what no response may be (`Effect::Misbehaved`; its link
//! stays). A `Busy` is no answer: the node asks the peer again.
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
//! # Asking for ranges
//!
//! The node asks for the ranges it misses, too: at every tick, and after
//! every answer to such a request, it looks at the missing ranges the
//! application was told of and asks a peer for the highest positions of
//! a range, the streams taking turns (`recovery::requester` says in what
//! order, whom, how many at once, and what follows an answer that brought
//! nothing). A stream whose acceptance allowance would not cover a
//! recovered message now is passed over until it does. A request takes
//! what its answer may count for from the budget of its topic, and what
//! the answer did not use goes back; where the budget covers no message,
//! nothing is asked for until it does. A look reads the tracks of the
//! streams whose missing ranges changed since the last, and of no other:
//! what a tick or a response costs does not grow with how much is missing.
//!
//! A range response is taken as a catch-up response is: only as the
//! answer to a request pending at its peer, only from a peer the node
//! still holds a link with on the topic, and only if it is what a
//! response to its request may be. One that is not is dropped whole, its
//! peer struck and reported. The messages of a run then go to the
//! acceptance point as ones a range request brought, each followed by the
//! second content at its sequence number if the response carries one.
//! They are taken from the run's highest message down, or from its lowest
//! up where only that one lies at an end of its missing range: a stream
//! that tracks as many ranges as it may takes a message only there. A
//! message the stream's allowance does not cover ends the run for now,
//! which is neither a strike nor an answer that the peer lacks the range.
//! A message whose signature does not verify ends it as in a catch-up
//! response; what was taken before it stays.
//!
//! The application is told once for a response what became of each
//! missing range it filled positions of: the range as it was, what is
//! left of it, and the state of the parent-hash checks over what was
//! filled. It is told once, too, of a range that a pass of requests did
//! not bring, or that the node has had nobody to ask for since the links
//! of its epoch had time to form; the range stays missing and is asked
//! for again, and the gap report shows how its last pass ended until it
//! makes progress. A request for a range that failed is written to the
//! operator's log.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{
    accept_and_fanout, authenticate, validate_dissemination, Effect, LinkKey, LinkKind, LinkState,
    MessageOutcome, NodeState, Standing,
};
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::{MessageHash, PublicKey, Signer};
use crate::epoch::EpochIndex;
use crate::message::{Message, PublisherId, SignedMessage};
use crate::peer::PeerId;
use crate::profile::Profile;
use crate::received::{Origin, ReceivedDelivery};
use crate::recovery::persist::{PersistOp, RestoredRecovery};
use crate::recovery::{
    accounted_size, bound_below, catch_up_response_bytes, check_edges, check_heads, check_run,
    largest_accounted, range_response_bytes, serve_heads, serve_range, Allowances, AppNotification,
    AskLimits, CatchUpRequest, CatchUpResponse, ChainCheck, Charge, Claim, Completed, Contents,
    Delivery, DeliveryRecord, DeliverySource, Draw, Held, Lapse, Leave, MessageStore, Neighbours,
    OwnKeys, PageEnd, PeerClass, PersistenceMode, Publishers, RangeAsk, RangeOutcome, RangeRequest,
    RangeResponse, Recovery, RecoveryMessage, ResponseStatus, SeqRange, SlotClass, SlotVerdict,
    Sought, StreamKey, StreamTrack, Tick, TrackEvent, TrackLimits, UnrecoverableReason,
    ACCEPT_BUCKET_CAPACITY, ACCEPT_HEAD_RESERVE,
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
    /// The budget of the message's topic does not cover the message now.
    TopicRateLimited,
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
            AcceptRefusal::TopicRateLimited => Self::TopicRateLimited,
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
    /// What the message is taken from in its topic's budget; nothing for
    /// a publication made at the node.
    draw: Option<Draw>,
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
#[allow(clippy::too_many_lines)] // The steps of an acceptance, in order.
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
    let publishers = state.publishers_of(&message.plain.topic);
    let Some(recovery) = state.recovery.as_mut() else {
        return Err(AcceptRefusal::NotParticipating);
    };
    let stream = StreamKey::of(message);
    let sequence = message.plain.sequence;
    let own = is_own(&state.self_id, &state.local_signers, &stream);
    if own {
        recovery.saw_own(&stream, sequence, &hash); // Taken or not, it signed it.
    }

    let decision = decide(recovery, message, &hash, source, own, publishers)?;
    if let Some(draw) = decision.draw {
        recovery.charge_topic(&stream, publishers, accounted_size(message), draw);
    }
    if decision.first.is_some() {
        recovery.equivocated.insert(stream.clone());
    }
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
    let how = Recorded {
        // Whatever brought it: a peer may bring the node's own messages
        // back before it publishes again.
        published_through: own.then(|| recovery.published_through(&stream)).flatten(),
        ..Recorded::of(source, first_epoch, retention)
    };
    let events = record(recovery, message, &hash, &decision, how);
    recovery.dirty = true;
    let edges = check_edges(&mut recovery.store, message, &hash);
    // A peer that brought a message which left the positions before it
    // missing is the first to be asked for them.
    if let (Origin::Peer(peer), SlotClass::New | SlotClass::Ahead, Some(below)) =
        (&origin, decision.class, sequence.checked_sub(1))
    {
        let revealed = matches!(
            StreamTrack::classify(recovery.tracks.get(&stream), below),
            SlotClass::Missing { .. }
        );
        if revealed {
            let limits = AskLimits::of(&recovery.config);
            recovery.requester.hint(&stream, below, peer, &limits);
        }
    }
    let published = own && source == DeliverySource::Publish;
    effects.extend(persist_acceptance(
        recovery,
        message,
        &hash,
        first_epoch,
        published,
    ));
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
        let evidence = persist_evidence(recovery, &stream, first_epoch, first, &hash);
        effects.push(Effect::Notify(AppNotification::Equivocation {
            stream,
            sequence,
            first: first.clone(),
            second: hash,
        }));
        effects.extend(evidence);
    }
    Ok(Accepted::Delivered {
        late,
        conflicts_with,
    })
}

/// What an acceptance asks to be made durable, in this order, before
/// anything else of it is done:
///
/// - for a publication made at the node under a key it signs with
///   (`published`), the stream's new place, if it moved and the node
///   keeps anything: the cursor is written ahead of the delivery and the
///   sends;
/// - the body, if the store took it and the node keeps bodies.
fn persist_acceptance(
    recovery: &mut Recovery,
    message: &SignedMessage,
    hash: &MessageHash,
    first_epoch: EpochIndex,
    published: bool,
) -> Vec<Effect> {
    let persistence = recovery.config.persistence;
    let mut effects = Vec::new();
    if published {
        let stream = StreamKey::of(message);
        let moved = recovery.note_publication(&stream, message.plain.sequence, hash.clone());
        if let (Some(cursor), true) = (moved, persistence != PersistenceMode::Off) {
            effects.push(Effect::Persist(PersistOp::PublisherCursor {
                stream,
                cursor,
            }));
        }
    }
    if persistence == PersistenceMode::TrackerAndBodies && recovery.store.contains(hash) {
        effects.push(Effect::Persist(PersistOp::Body {
            first_epoch,
            message: message.clone(),
        }));
    }
    effects
}

/// The evidence of a second content, `second`, beside `first` on
/// `stream`, accepted in `epoch`: written once per stream and epoch, if
/// the node keeps anything and the store holds both bodies.
fn persist_evidence(
    recovery: &mut Recovery,
    stream: &StreamKey,
    epoch: EpochIndex,
    first: &MessageHash,
    second: &MessageHash,
) -> Option<Effect> {
    let logged = (stream.clone(), epoch);
    if recovery.config.persistence == PersistenceMode::Off
        || recovery.evidence_logged.contains(&logged)
    {
        return None;
    }
    let first = recovery.store.get(first)?.clone();
    let second = recovery.store.get(second)?.clone();
    recovery.evidence_logged.insert(logged);
    Some(Effect::Persist(PersistOp::Equivocation {
        epoch,
        first,
        second,
    }))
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

/// What the node knows of the position of a message.
struct Place {
    /// What the stream's track says of it.
    class: SlotClass,
    /// The hashes the store's slot records there.
    slot: Vec<MessageHash>,
    /// The hashes of the contents accepted there: those the track
    /// remembers, or else those of the slot.
    known: Vec<MessageHash>,
}

impl Place {
    fn of(recovery: &Recovery, stream: &StreamKey, sequence: u64) -> Self {
        let slot = recovery.store.slot_hashes(stream, sequence);
        let track = recovery.tracks.get(stream);
        let known = track
            .and_then(|track| track.contents(sequence))
            .map_or_else(|| slot.clone(), Contents::hashes);
        Self {
            class: StreamTrack::classify(track, sequence),
            slot,
            known,
        }
    }

    /// The content accepted first, if the one with this hash would be the
    /// second.
    fn conflict_of(&self, hash: &MessageHash) -> Option<&MessageHash> {
        match self.known.as_slice() {
            [first] if first != hash => Some(first),
            _ => None,
        }
    }

    /// Whether a content was accepted there, whatever the node knows of it.
    fn is_taken(&self) -> bool {
        matches!(self.class, SlotClass::Accepted | SlotClass::Settled) || !self.known.is_empty()
    }
}

/// What a message of a peer is taken from in the budget of its topic, if
/// that budget and the allowance of its stream leave room for it. `class`
/// is what the node knows of its position, and `second` whether it would
/// be the second content there. Nothing is charged; a new message that
/// the budget does not cover is counted.
///
/// This is asked twice of a message: before its signature is verified, so
/// that what there is no room for costs no signature check, and by the
/// decision.
///
/// The first second content of a stream in an epoch is taken whatever is
/// left of either. Its position is filled, so nobody would ask for it
/// again, and a publisher that uses up its own allowance or its topic's
/// budget first would keep every node from seeing that it published two
/// contents. The second content after it is one more message.
fn room_for(
    recovery: &mut Recovery,
    stream: &StreamKey,
    publishers: Publishers,
    size: u64,
    (class, second): (SlotClass, bool),
    source: DeliverySource,
) -> Result<Draw, AcceptRefusal> {
    let evidence = second && !recovery.equivocated.contains(stream);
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
    let covered = evidence
        || recovery
            .tracks
            .get(stream)
            .map_or(needed <= ACCEPT_BUCKET_CAPACITY, |track| {
                track.allows(recovery.now, needed)
            });
    if !covered {
        return Err(AcceptRefusal::RateLimited);
    }
    let claim = match source {
        DeliverySource::CatchUp => Claim::Head,
        DeliverySource::Recovery => Claim::Asked,
        DeliverySource::Dissemination | DeliverySource::Publish => {
            if evidence {
                Claim::Evidence
            } else if live || second {
                Claim::Live
            } else {
                Claim::Past
            }
        }
    };
    let draw = recovery.draw_on_topic(stream, publishers, size, claim);
    if draw.is_none() && claim == Claim::Live {
        recovery.refuse_on_topic(&stream.topic, publishers, size);
    }
    draw.ok_or(AcceptRefusal::TopicRateLimited)
}

/// Whether there is room for the message ([`room_for`]): looked at before
/// its signature.
///
/// A publication made at the node is exempt. So is a message of a stream
/// of the node's own: the node looks at each that it signed, taken or
/// not, to number the next.
pub(super) fn has_room_for(
    state: &mut NodeState,
    message: &SignedMessage,
    hash: &MessageHash,
    source: DeliverySource,
) -> Result<(), AcceptRefusal> {
    let publishers = state.publishers_of(&message.plain.topic);
    let stream = StreamKey::of(message);
    let own = is_own(&state.self_id, &state.local_signers, &stream);
    let Some(recovery) = state.recovery.as_mut() else {
        return Ok(());
    };
    if own || source == DeliverySource::Publish {
        return Ok(());
    }
    let size = accounted_size(message);
    let place = Place::of(recovery, &stream, message.plain.sequence);
    let second = place.conflict_of(hash).is_some();
    if place.is_taken() && !second {
        // The acceptance point has another answer for it than that an
        // allowance is used up, and takes it in no case. It costs a
        // signature check all the same, so a topic over its budget does
        // not get as far.
        let claim = if source.is_recovered() {
            Claim::Asked
        } else {
            Claim::Live
        };
        return recovery
            .draw_on_topic(&stream, publishers, size, claim)
            .map(|_| ())
            .ok_or(AcceptRefusal::TopicRateLimited);
    }
    let kind = (place.class, second);
    room_for(recovery, &stream, publishers, size, kind, source).map(|_| ())
}

/// Decide whether the message is accepted, in the order the module
/// states. A refusal changes nothing. The one change an acceptance makes
/// here is the last step's: room for a new stream, which may remove
/// tracks that are idle; and a new message that its topic's budget does
/// not cover is counted. `own` says that the stream is one of a key the
/// node signs with, and `publishers` who may publish on the topic.
fn decide(
    recovery: &mut Recovery,
    message: &SignedMessage,
    hash: &MessageHash,
    source: DeliverySource,
    own: bool,
    publishers: Publishers,
) -> Result<Decision, AcceptRefusal> {
    let stream = StreamKey::of(message);
    let sequence = message.plain.sequence;

    if recovery.store.contains(hash) {
        return Err(AcceptRefusal::Duplicate);
    }
    let place = Place::of(recovery, &stream, sequence);
    if place.known.contains(hash) {
        return Err(AcceptRefusal::Duplicate);
    }
    let class = place.class;
    let first = match place.known.as_slice() {
        [] if place.is_taken() => return Err(AcceptRefusal::Settled),
        [] => None,
        [first] => Some(first.clone()),
        _ => return Err(AcceptRefusal::Excess),
    };
    // A fill never gives a position up: where it would make one range
    // more than the stream tracks, the position stays missing.
    let limits = TrackLimits::of(&recovery.config);
    let track = recovery.tracks.get(&stream);
    if !track.is_none_or(|track| track.fill_fits(sequence, &limits)) {
        return Err(AcceptRefusal::GapLimit);
    }

    // A publication made at the node is exempt from the allowance, and
    // from the budget of its topic.
    let draw = if source == DeliverySource::Publish {
        None
    } else {
        let size = accounted_size(message);
        let kind = (class, first.is_some());
        Some(room_for(recovery, &stream, publishers, size, kind, source)?)
    };

    let stored = first
        .as_ref()
        .is_none_or(|first| place.slot.contains(first));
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
        draw,
        displaced,
    })
}

/// How [`record`] takes a message.
#[derive(Clone, Copy)]
struct Recorded {
    /// What the message shows to be missing is declared at once, and not
    /// suspected first.
    immediate: bool,
    /// The message is charged to its stream's allowance.
    charged: bool,
    /// The epoch the message is first accepted in.
    first_epoch: EpochIndex,
    /// The retention of its topic, clamped.
    retention: u64,
    /// Of a message on a stream the node published on before: the last
    /// position it published at. Every position up to it is the node's
    /// own, and none is missing.
    published_through: Option<u64>,
}

impl Recorded {
    /// How the acceptance point records a message `source` brought. A
    /// message that recovery brought is not waited for: what it shows to
    /// be missing is declared at once. A publication made at the node is
    /// exempt from the allowance.
    fn of(source: DeliverySource, first_epoch: EpochIndex, retention: u64) -> Self {
        Self {
            immediate: source.is_recovered(),
            charged: source != DeliverySource::Publish,
            first_epoch,
            retention,
            published_through: None,
        }
    }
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
    how: Recorded,
) -> Vec<TrackEvent> {
    let Recorded {
        immediate,
        charged,
        first_epoch,
        retention,
        published_through,
    } = how;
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

    let mut events = Vec::new();
    if decision.class == SlotClass::New {
        let (track, revealed) = match published_through {
            // Below the cursor the position is one the node published:
            // the track begins at the cursor, and the message takes its
            // place below the head.
            Some(through) => {
                let (mut track, mut revealed) = StreamTrack::begin_published(through, now, &limits);
                revealed.extend(track.advance(sequence, now, immediate, &limits));
                (track, revealed)
            }
            None => StreamTrack::begin(sequence, now, immediate, &limits),
        };
        events = revealed;
        recovery.tracks.insert(&stream, track);
    }
    recovery.tracks.accept_on(&stream, |track| {
        match decision.class {
            SlotClass::Ahead => {
                if let Some(through) = published_through {
                    events = track.publish_through(through, now, &limits);
                }
                events.extend(track.advance(sequence, now, immediate, &limits));
            }
            SlotClass::Missing { .. } => events = track.fill(sequence, &limits),
            SlotClass::Abandoned => {
                track.take_abandoned(sequence, &limits);
            }
            // A new stream's track took the position as it began, and a
            // second content arrives at a position that is taken.
            SlotClass::New | SlotClass::Accepted | SlotClass::Settled => {}
        }
        if charged {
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
/// 4. The requests for ranges that were not answered in time have failed
///    with those of the rounds. The missing ranges are looked at
///    ([`pursue_ranges`]): the requests for them that may be sent now are
///    sent, and the application is told of each range that a pass of
///    requests did not bring, or that the node has nobody to ask for.
///
/// A node that is in no epoch asks nobody and waits for no answer. A
/// state that keeps no recovery state does nothing.
pub(super) fn on_tick(state: &mut NodeState, now: Tick) -> Vec<Effect> {
    let Some(mut recovery) = state.recovery.take() else {
        return Vec::new();
    };
    recovery.now = recovery.now.max(now);
    recovery.forget_full_allowances(|topic| state.publishers_of(topic));
    recovery.look_for_refused();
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
            effects.extend(pursue_ranges(state, &mut recovery, epoch));
        }
        None => recovery.requester.stop(),
    }
    log_lapses(&state.self_id, &mut recovery);
    let due = recovery.dirty
        && recovery.now.saturating_sub(recovery.last_snapshot)
            >= recovery.config.snapshot_interval_ticks;
    if due {
        effects.extend(snapshot(state, &mut recovery));
    }
    state.recovery = Some(recovery);
    effects
}

/// The tracker snapshot, if the node keeps one: the effect that asks for
/// it, after which nothing is waiting to be written.
///
/// None either before the node's first epoch install after a restart:
/// the tracks read back wait for it, and a snapshot of the tracks the
/// node holds until then would write over them with nothing.
fn snapshot(state: &NodeState, recovery: &mut Recovery) -> Option<Effect> {
    if recovery.config.persistence == PersistenceMode::Off || recovery.pending_restore.is_some() {
        return None;
    }
    let Profile::Cip(profile) = &state.profile else {
        return None;
    };
    // The epoch installed last: a node that stopped keeps what it tracked.
    let epoch = state.epoch_status().index.unwrap_or(EpochIndex::ZERO);
    recovery.dirty = false;
    recovery.last_snapshot = recovery.now;
    Some(Effect::Persist(PersistOp::Tracker(Box::new(
        recovery.snapshot(profile.deployment, epoch),
    ))))
}

/// The node shuts down: the last tracker snapshot, if it keeps one.
pub(super) fn on_shutdown(state: &mut NodeState) -> Vec<Effect> {
    let Some(mut recovery) = state.recovery.take() else {
        return Vec::new();
    };
    let effects = snapshot(state, &mut recovery).into_iter().collect();
    state.recovery = Some(recovery);
    effects
}

/// Put in place what the persistence read back of the tracks and the
/// bodies, at the install of the node's first epoch `current`, when the
/// node knows its subscriptions, who may publish and the retention of
/// each topic. Nothing is told, sent or written.
///
/// - A track is restored for a stream of a topic the node subscribes to,
///   from a snapshot of the node's deployment, within the limit of
///   streams a topic tracks ([`StreamTrack::restore`]). One that is not
///   sound is left out.
/// - A body is restored, in the order it was written, if its topic is
///   subscribed, its publisher may publish there now, it would still be
///   held in `current`, and its position takes it: a first or a second
///   content. Its track takes it as a recovered message, without a word:
///   a position above the head or in a gap is accepted, and what it shows
///   to be missing is declared.
fn restore(
    state: &NodeState,
    recovery: &mut Recovery,
    restored: RestoredRecovery,
    current: EpochIndex,
) {
    let limits = TrackLimits::of(&recovery.config);
    let now = recovery.now;
    let max_streams = recovery.config.max_streams_per_topic;
    let mut tracks = 0_usize;
    let mut left_out = 0_usize;
    if let Some(tracker) = restored.tracker {
        let ours = matches!(&state.profile, Profile::Cip(profile) if profile.deployment == tracker.deployment);
        for snapshot in tracker.streams.iter().filter(|_| ours) {
            let stream = &snapshot.stream;
            if !state.subscriptions.contains(&stream.topic) || recovery.tracks.get(stream).is_some()
            {
                continue;
            }
            let own = is_own(&state.self_id, &state.local_signers, stream);
            let room = own || recovery.tracks.streams_of(&stream.topic) < max_streams;
            match StreamTrack::restore(snapshot, now, &limits).filter(|_| room) {
                Some(track) => {
                    recovery.tracks.insert(stream, track);
                    tracks = tracks.saturating_add(1);
                }
                None => left_out = left_out.saturating_add(1),
            }
        }
    }
    // The contents written at each position before the body at hand, held
    // still or not: a body written after one whose time is over since is
    // its second content, as it was when it was accepted.
    let mut written: BTreeMap<(StreamKey, u64), Vec<MessageHash>> = BTreeMap::new();
    let mut bodies = 0_usize;
    for (first_epoch, message) in restored.bodies {
        let at = written
            .entry((StreamKey::of(&message), message.plain.sequence))
            .or_default();
        if restore_body(state, recovery, first_epoch, &message, current, at) {
            bodies = bodies.saturating_add(1);
        }
        if let Some(hash) = state.profile.message_hash(&message.plain) {
            if !at.contains(&hash) {
                at.push(hash);
            }
        }
    }
    tracing::info!(
        target: "pubsub_node::recovery",
        event = "recovery_restored",
        self_id = %state.self_id,
        tracks,
        tracks_left_out = left_out,
        bodies,
    );
}

/// [`restore`], for one body. Returns whether the store took it.
fn restore_body(
    state: &NodeState,
    recovery: &mut Recovery,
    first_epoch: EpochIndex,
    message: &SignedMessage,
    current: EpochIndex,
    written: &[MessageHash],
) -> bool {
    let stream = StreamKey::of(message);
    let sequence = message.plain.sequence;
    if !state.subscriptions.contains(&stream.topic)
        || state.publisher_standing(&stream.topic, stream.publisher.as_public_key())
            != Standing::Authorised
    {
        return false;
    }
    let Some(hash) = state.profile.message_hash(&message.plain) else {
        return false;
    };
    let retention = recovery
        .config
        .retention_for(state.topic_retention(&stream.topic));
    let expires_at = first_epoch
        .get()
        .saturating_add(retention)
        .saturating_add(1);
    if expires_at <= current.get() {
        return false;
    }
    let first = match recovery.store.verdict(&stream, sequence, &hash) {
        SlotVerdict::First => {
            // The store holds nothing there; what the track remembers of
            // the position, and the bodies written there before this one
            // that it did not take, still say what was accepted at it, as
            // they would to a node that had kept running.
            let mut others: Vec<MessageHash> = recovery
                .tracks
                .get(&stream)
                .and_then(|track| track.contents(sequence))
                .map(Contents::hashes)
                .unwrap_or_default();
            for other in written {
                if !others.contains(other) {
                    others.push(other.clone());
                }
            }
            others.retain(|other| *other != hash);
            match others.as_slice() {
                [] => None,
                [other] => Some(other.clone()),
                _ => return false,
            }
        }
        SlotVerdict::Conflict { other } => Some(other),
        SlotVerdict::Duplicate | SlotVerdict::Excess => return false,
    };
    let class = StreamTrack::classify(recovery.tracks.get(&stream), sequence);
    // As at an acceptance: a body whose fill would make one range more
    // than the stream tracks is not taken, or the store would hold a body
    // at a position the track keeps missing.
    let limits = TrackLimits::of(&recovery.config);
    if !recovery
        .tracks
        .get(&stream)
        .is_none_or(|track| track.fill_fits(sequence, &limits))
    {
        return false;
    }
    let own = is_own(&state.self_id, &state.local_signers, &stream);
    if class == SlotClass::New && !own {
        let max_streams = recovery.config.max_streams_per_topic;
        if recovery
            .tracks
            .make_room(&stream.topic, max_streams)
            .is_none()
        {
            return false;
        }
    }
    let decision = Decision {
        class,
        first,
        stored: true,
        draw: None,
        displaced: Vec::new(),
    };
    record(
        recovery,
        message,
        &hash,
        &decision,
        Recorded {
            immediate: true,
            charged: false,
            first_epoch,
            retention,
            published_through: None,
        },
    );
    recovery.store.contains(&hash)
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

/// The budgets of the node's topics, as its look at the missing ranges
/// uses them.
struct Budgets<'a> {
    state: &'a NodeState,
    recovery: &'a mut Recovery,
}

impl Allowances for Budgets<'_> {
    fn leave(&self, stream: &StreamKey) -> Leave {
        // The scheme the topic gives the publisher; Ed25519 for a topic
        // the node no longer holds, whose ranges are not asked for anyway.
        let scheme = self
            .state
            .registered_topics
            .get(&stream.topic)
            .map_or(SignatureScheme::Ed25519, |entry| {
                entry.scheme_of(stream.publisher.as_public_key())
            });
        let publishers = self.state.publishers_of(&stream.topic);
        self.recovery
            .leave_to_ask(stream, publishers, largest_accounted(scheme))
    }

    fn hold(&mut self, stream: &StreamKey, bytes: u64) -> Held {
        let publishers = self.state.publishers_of(&stream.topic);
        self.recovery.hold_on_topic(stream, publishers, bytes)
    }
}

/// The keys the node signs with, as its catch-up rounds read them: the
/// bound just below its identity key, where a peer's walk begins while
/// no round on a topic has sufficed, and every key it signs with.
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

/// The effect that sends a request for a range to its peer.
fn ask_range((to, request): (PeerId, RangeRequest)) -> Effect {
    Effect::Send {
        to,
        message: Message::Recovery(RecoveryMessage::RangeRequest(request)),
    }
}

/// Tell the node's requests for ranges of the streams whose missing
/// ranges may have changed since this was last done, each with its ranges
/// as the tracks have them now. The tracks of no other stream are read:
/// what this costs follows what changed, and not how much is missing.
fn survey_ranges(recovery: &mut Recovery) {
    let changed = recovery.tracks.take_changed();
    if changed.is_empty() {
        return;
    }
    let found: Vec<Sought> = changed
        .into_iter()
        .map(|stream| {
            let gaps = recovery
                .tracks
                .get(&stream)
                .map(StreamTrack::report)
                .unwrap_or_default();
            Sought { stream, gaps }
        })
        .collect();
    recovery.requester.survey(&found);
}

/// Look at the node's missing ranges in the epoch `epoch`: the requests
/// for ranges that are to be made now are sent, and the application is
/// told of each range whose pass of requests ended without it, or that
/// the node has nobody to ask for. The track of such a range keeps the
/// reason for the gap report.
///
/// A recovered message is for a gap the application was told of, so the
/// acceptance point takes it only while the reserve of its stream's
/// allowance is left after it. A stream can be asked about when its
/// allowance covers the reserve and the largest message its publisher's
/// scheme can send: the first message of an answer is then accepted,
/// whatever its size. What the topic's budget has left for recovery says
/// how many messages may be asked for ([`Budgets`]); it refuses none that
/// comes.
fn pursue_ranges(state: &NodeState, recovery: &mut Recovery, epoch: EpochIndex) -> Vec<Effect> {
    survey_ranges(recovery);
    for (stream, held) in recovery.requester.take_released() {
        let publishers = state.publishers_of(&stream.topic);
        recovery.settle_on_topic(&stream, publishers, held, 0);
    }
    let now = recovery.now;
    let limits = AskLimits::of(&recovery.config);
    let links = Links { state, epoch };
    // Out of the state for as long as the rest of it is used.
    let mut requester = std::mem::take(&mut recovery.requester);
    let mut budgets = Budgets { state, recovery };
    let sweep = requester.ask_ranges(now, epoch, &limits, &links, &mut budgets);
    recovery.requester = requester;
    let mut effects = Vec::new();
    for ended in sweep.ended {
        recovery.tracks.note_on(&ended.stream, |track| {
            track.set_outcome(ended.range, Some(ended.reason));
        });
        // The application is told once of a range that is not recovered,
        // until the range makes progress; the gap report has how its
        // last pass ended.
        if ended.first {
            effects.push(Effect::Notify(gap_unrecoverable(
                ended.stream,
                ended.range,
                ended.reason,
                false,
            )));
        }
    }
    effects.extend(sweep.asks.into_iter().map(ask_range));
    effects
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
    for lapse in recovery.requester.take_range_lapses() {
        tracing::info!(
            target: "pubsub_node::node",
            event = "range_request_failed",
            cause = lapse.why.log_tag(),
            self_id = %self_id,
            peer = %lapse.peer,
            topic = %lapse.stream.topic,
            publisher_id = %lapse.stream.publisher,
            first = lapse.range.first(),
            last = lapse.range.last(),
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
/// is answered no more. The rounds and the missing ranges that waited for
/// it ask another peer at the next tick, or the same when its link is
/// back; the peer is not counted as one
/// that was asked for a range, and is not left alone as one that let a
/// request run out. A state that keeps no recovery state does nothing.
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
/// 7. Every missing range is asked for among the links of the new epoch
///    as one nobody was asked for, and the gap report no longer shows how
///    a pass of the epoch before ended. No link of the new epoch has
///    formed when it is installed: a range is asked for at the first tick
///    at which one has, and the node does not tell the application that
///    it has nobody to ask before the links had time to form.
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
    if let Some(restored) = recovery.pending_restore.take() {
        restore(state, &mut recovery, restored, current);
    }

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
        // How a pass of requests ended was said of the links of the epoch
        // before: every range is asked for anew.
        track.unpark(UnrecoverableReason::NoPeerHadIt);
        track.unpark(UnrecoverableReason::NoPeers);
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

    recovery
        .evidence_logged
        .retain(|(_, epoch)| *epoch >= current);
    recovery.equivocated.clear();
    effects.extend(snapshot(state, &mut recovery));
    if recovery.config.persistence == PersistenceMode::TrackerAndBodies {
        let first_epoch = recovery.store.min_first_epoch().unwrap_or(current);
        effects.push(Effect::Persist(PersistOp::DropBodiesBefore { first_epoch }));
    } else if std::mem::take(&mut recovery.stale_bodies) {
        // Bodies an earlier run kept, which a node that keeps none
        // neither takes nor leaves behind.
        effects.push(Effect::Persist(PersistOp::DropBodiesBefore {
            first_epoch: EpochIndex::new(u64::MAX),
        }));
    }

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
        RecoveryMessage::RangeResponse(response) => {
            return take_range_response(state, from, &response);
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
    /// The acceptance point took it.
    Accepted,
    /// The acceptance point refused it, or it has no form in the node's
    /// profile: for this cause. The response goes on.
    Refused(DropCause),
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
        None => authenticate(state, signed, source).map_err(|cause| {
            let what = if cause == DropCause::InvalidSignature {
                Recovered::Forged
            } else {
                Recovered::Refused(cause)
            };
            (cause, what)
        }),
    };
    match checked {
        Ok(hash) => {
            let origin = Origin::Peer(from.clone());
            let (outcome, accepted) =
                accept_and_fanout(state, signed, hash, &origin, source, Some(from));
            effects.extend(accepted);
            outcome.map_or_else(Recovered::Refused, |()| Recovered::Accepted)
        }
        // A message the node holds is what a round finds for most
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

/// The report of a peer whose response is not one a response to its
/// request may be: nothing is severed, and the topic is the one the node
/// asked about.
fn response_violation(peer: &PeerId, topic: &TopicId) -> Effect {
    Effect::Misbehaved {
        peer: peer.clone(),
        topic: topic.clone(),
        kind: LinkKind::Relay,
        cause: DropCause::MalformedResponse.log_tag(),
    }
}

/// A response of `from` to a request on `topic` carries a message whose
/// signature does not verify. As on a link, what admitted the message is
/// given up and the peer reported: the node asked the peer because it
/// holds a link with it on the topic, whichever, so every link with the
/// peer on the topic goes. Beyond that the peer is asked nothing more in
/// this epoch.
fn sever_forger(state: &mut NodeState, from: &PeerId, topic: &TopicId, effects: &mut Vec<Effect>) {
    let mut severed = None;
    for kind in [LinkKind::Publisher, LinkKind::Relay] {
        let key = LinkKey::new(topic.clone(), from.clone(), kind);
        let up = state.upstream.remove(&key).is_some();
        let down = state.downstream.remove(&key).is_some();
        if up || down {
            severed = Some(kind);
        }
    }
    // The report says that a link was severed, and names its kind: it is
    // made of a link that was.
    if let Some(kind) = severed {
        effects.push(Effect::Misbehaved {
            peer: from.clone(),
            topic: topic.clone(),
            kind,
            cause: DropCause::InvalidSignature.log_tag(),
        });
    }
    if let Some(recovery) = state.recovery.as_mut() {
        recovery.requester.strike(from);
    }
    log_strike(
        &state.self_id,
        from,
        topic,
        DropCause::InvalidSignature.log_tag(),
    );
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
        return (
            Err(DropCause::MalformedResponse),
            vec![response_violation(from, &request.topic)],
        );
    }
    // The peer answers: whatever it failed to answer before is let go.
    recovery.requester.heard(from);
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
            Recovered::Accepted | Recovered::Refused(_) => {}
            Recovered::PublisherRefused => passed_over = Some(&head.plain.publisher_id),
            Recovered::Forged => {
                sever_forger(state, from, &request.topic, &mut effects);
                if let Some(recovery) = state.recovery.as_mut() {
                    recovery
                        .requester
                        .failed(&request.topic, from, Lapse::Refused);
                }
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

/// Take a range response that `from` delivered, as the module states. The
/// outcome is what became of the response; the messages it carries have
/// each their own, which the operator's log has.
fn take_range_response(
    state: &mut NodeState,
    from: &PeerId,
    response: &RangeResponse,
) -> (MessageOutcome, Vec<Effect>) {
    let (outcome, effects) = range_response(state, from, response);
    if let Some(recovery) = state.recovery.as_mut() {
        log_lapses(&state.self_id, recovery);
    }
    (outcome, effects)
}

/// [`take_range_response`], without the log of the requests that failed.
fn range_response(
    state: &mut NodeState,
    from: &PeerId,
    response: &RangeResponse,
) -> (MessageOutcome, Vec<Effect>) {
    let Some(epoch) = state.epoch_context().map(|context| context.index) else {
        return (Err(DropCause::NotParticipating), Vec::new());
    };
    let Some(recovery) = state.recovery.as_mut() else {
        return (Err(DropCause::RecoveryDisabled), Vec::new());
    };
    // A response under an id that is not pending at its peer costs the
    // node a lookup and no more, however many a peer sends.
    let request_id = response.request_id;
    if !recovery.requester.awaits_range(from, request_id) {
        return (Err(DropCause::UnsolicitedResponse), Vec::new());
    }
    // The ranges as they are now: a request whose range is gone since it
    // was sent, or set aside, is pending no longer.
    survey_ranges(recovery);
    let Some(ask) = recovery.requester.take_range(from, request_id) else {
        return (Err(DropCause::UnsolicitedResponse), Vec::new());
    };
    let Answered {
        dropped,
        ended,
        used,
        mut effects,
    } = answer_to_range(state, from, &ask, response);

    // The request has ended: the budget of its topic takes back what the
    // answer did not use, and the ranges it was pending for take how.
    let publishers = state.publishers_of(&ask.stream.topic);
    let Some(mut recovery) = state.recovery.take() else {
        return (Err(DropCause::RecoveryDisabled), effects);
    };
    recovery.settle_on_topic(&ask.stream, publishers, ask.held, used);
    if ended == RangeOutcome::Busy {
        let limits = AskLimits::of(&recovery.config);
        recovery
            .requester
            .range_busy(request_id, &ask, recovery.now, &limits);
    } else {
        // A range that was reported as not recovered and has made
        // progress is no longer shown as such.
        let now = recovery.now;
        let resumed = recovery.requester.range_ended(request_id, &ask, ended, now);
        for span in resumed {
            recovery
                .tracks
                .note_on(&ask.stream, |track| track.set_outcome(span, None));
        }
    }
    effects.extend(pursue_ranges(state, &mut recovery, epoch));
    state.recovery = Some(recovery);
    (dropped, effects)
}

/// What a range response came to.
struct Answered {
    /// What became of the response.
    dropped: MessageOutcome,
    /// How the request it answered ended for its range.
    ended: RangeOutcome,
    /// What the messages that were taken count for together.
    used: u64,
    /// Their effects, and what follows from the response.
    effects: Vec<Effect>,
}

impl Answered {
    /// No message was taken.
    fn without(dropped: MessageOutcome, ended: RangeOutcome) -> Self {
        Self {
            dropped,
            ended,
            used: 0,
            effects: Vec::new(),
        }
    }
}

/// What a range response of `from` to the request `ask`, which the node
/// had pending at it, comes to.
fn answer_to_range(
    state: &mut NodeState,
    from: &PeerId,
    ask: &RangeAsk,
    response: &RangeResponse,
) -> Answered {
    let topic = &ask.stream.topic;
    // As for a catch-up response: a peer that gave its link up since it
    // was asked is not heard.
    if !is_linked(state, topic, from) {
        let ended = RangeOutcome::Failed(Lapse::LinkGone);
        return Answered::without(Err(DropCause::NotLinked), ended);
    }
    let profile = state.profile;
    let well_formed = check_run(ask, response, &|message| {
        profile.message_hash(&message.plain)
    });
    let refused = RangeOutcome::Failed(Lapse::Refused);
    let Some(recovery) = state.recovery.as_mut() else {
        return Answered::without(Err(DropCause::RecoveryDisabled), refused);
    };
    if let Err(violation) = well_formed {
        recovery.requester.strike(from);
        log_strike(&state.self_id, from, topic, violation.log_tag());
        return Answered {
            effects: vec![response_violation(from, topic)],
            ..Answered::without(Err(DropCause::MalformedResponse), refused)
        };
    }
    // The peer answers: whatever it failed to answer before is let go.
    recovery.requester.heard(from);
    match response.status {
        ResponseStatus::Busy => return Answered::without(Ok(()), RangeOutcome::Busy),
        ResponseStatus::Empty => return Answered::without(Ok(()), RangeOutcome::Nothing),
        ResponseStatus::Complete | ResponseStatus::Partial => {}
    }

    let run = as_it_is_taken(recovery, &ask.stream, &response.run);
    let conflicts: BTreeMap<u64, &SignedMessage> = response
        .conflicts
        .iter()
        .map(|conflict| (conflict.plain.sequence, conflict))
        .collect();

    let mut effects = Vec::new();
    let mut filled: Vec<u64> = Vec::new();
    let mut used = 0_u64;
    let mut held_back = false;
    let mut forged = false;
    'run: for member in run {
        let sequence = member.plain.sequence;
        // Each message of the run is followed by the second content at
        // its sequence number, if the peer holds one. A position that is
        // filled is not asked for again: both are taken or neither.
        let conflict = conflicts.get(&sequence).copied();
        if conflict.is_some_and(|conflict| !covers_both(state, member, conflict)) {
            held_back = true;
            break;
        }
        for message in std::iter::once(member).chain(conflict) {
            match take_recovered(state, from, message, DeliverySource::Recovery, &mut effects) {
                Recovered::Accepted => {
                    filled.push(sequence);
                    used = used.saturating_add(accounted_size(message));
                }
                // The stream's allowance is used up for now: what is left
                // of the run would be refused as well, and is asked for
                // again when the allowance covers it.
                Recovered::Refused(DropCause::RateLimited) => {
                    held_back = true;
                    break 'run;
                }
                Recovered::Refused(_) => {}
                Recovered::PublisherRefused => break 'run,
                Recovered::Forged => {
                    forged = true;
                    break 'run;
                }
            }
        }
    }
    if forged {
        sever_forger(state, from, topic, &mut effects);
    }
    if let Some(recovery) = state.recovery.as_ref() {
        effects = coalesce_updates(effects, &ask.stream, &filled, &recovery.store);
    }
    let ended = if !filled.is_empty() {
        // The run is every position the node asked for, which the
        // checks held against the status: a part of it, from either
        // end, is not.
        let whole = response.status == ResponseStatus::Complete;
        RangeOutcome::Progress { whole }
    } else if forged {
        refused
    } else if held_back {
        RangeOutcome::Later
    } else {
        RangeOutcome::Nothing
    };
    let dropped = if forged {
        Err(DropCause::InvalidSignature)
    } else {
        Ok(())
    };
    Answered {
        dropped,
        ended,
        used,
        effects,
    }
}

/// The messages of `run`, which are consecutive ones of `stream`, in the
/// order they are taken.
///
/// A stream that tracks as many ranges as it may takes a message only at
/// an end of a range. So a run is taken from the end at which it meets its
/// range: from its highest message down, which is where the highest
/// positions of a range are asked for, unless only its lowest message lies
/// at an end.
fn as_it_is_taken<'a>(
    recovery: &Recovery,
    stream: &StreamKey,
    run: &'a [SignedMessage],
) -> Vec<&'a SignedMessage> {
    let limits = TrackLimits::of(&recovery.config);
    let track = recovery.tracks.get(stream);
    let fits = |message: Option<&SignedMessage>| {
        message.is_some_and(|message| {
            track.is_none_or(|track| track.fill_fits(message.plain.sequence, &limits))
        })
    };
    let from_the_top = fits(run.last()) || !fits(run.first());
    let mut run: Vec<&SignedMessage> = run.iter().collect();
    if from_the_top {
        run.reverse();
    }
    run
}

/// Whether the allowance of their stream covers both contents of a missing
/// position, `member` and the `conflict` that a response carries beside it.
/// The first second content of a stream in an epoch needs none
/// ([`room_for`]).
fn covers_both(state: &NodeState, member: &SignedMessage, conflict: &SignedMessage) -> bool {
    let Some(recovery) = state.recovery.as_ref() else {
        return true;
    };
    let stream = StreamKey::of(member);
    if !recovery.equivocated.contains(&stream) {
        return true;
    }
    let both = accounted_size(member).saturating_add(accounted_size(conflict));
    recovery
        .tracks
        .get(&stream)
        .is_none_or(|track| track.allows(recovery.now, both.saturating_add(ACCEPT_HEAD_RESERVE)))
}

/// A range as it was reported missing before a response, with what the
/// response left of it.
struct Mended {
    before: SeqRange,
    after: Vec<SeqRange>,
    /// Whether a parent-hash check of a message that filled it failed.
    conflict: bool,
}

/// Of the effects of one range response, make one `GapUpdated` of the
/// several that tell of one range: the range as it was before the
/// response, and what the response left of it. They follow everything
/// else the response had the node tell and send.
///
/// Each message of a response fills a position and is told with what is
/// left of its range; the next fills a position of what was left. An
/// update whose range is one a former update left takes the place of
/// that range there. `filled` are the sequence numbers the response
/// filled, and `store` the store after it.
///
/// The state of the parent-hash checks is that of the whole of what was
/// filled: a conflict if a check of any of its messages failed; verified
/// if every position of it is held with a content recorded before it and
/// a body after it, so that every edge was checked when its second end
/// arrived; incomplete otherwise.
fn coalesce_updates(
    effects: Vec<Effect>,
    stream: &StreamKey,
    filled: &[u64],
    store: &MessageStore,
) -> Vec<Effect> {
    let mut mended: Vec<Mended> = Vec::new();
    let mut rest = Vec::with_capacity(effects.len());
    for effect in effects {
        match effect {
            Effect::Notify(AppNotification::GapUpdated {
                stream: of,
                before,
                after,
                chain,
            }) if of == *stream => {
                let conflict = chain == ChainCheck::Conflict;
                let earlier = mended.iter_mut().find_map(|range| {
                    let at = range.after.iter().position(|left| *left == before)?;
                    Some((range, at))
                });
                match earlier {
                    Some((range, at)) => {
                        range.after.splice(at..=at, after);
                        range.conflict |= conflict;
                    }
                    None => mended.push(Mended {
                        before,
                        after,
                        conflict,
                    }),
                }
            }
            other => rest.push(other),
        }
    }
    let checked = |sequence: u64| {
        let recorded = |at: u64| !store.slot_hashes(stream, at).is_empty();
        let below = sequence.checked_sub(1).is_none_or(recorded);
        let above = sequence
            .checked_add(1)
            .is_none_or(|after| !store.slot_bodies(stream, after).is_empty());
        recorded(sequence) && below && above
    };
    rest.extend(mended.into_iter().map(|range| {
        let chain = if range.conflict {
            ChainCheck::Conflict
        } else if filled
            .iter()
            .filter(|at| {
                range.before.contains(**at) && !range.after.iter().any(|left| left.contains(**at))
            })
            .all(|at| checked(*at))
        {
            ChainCheck::Verified
        } else {
            ChainCheck::Incomplete
        };
        Effect::Notify(AppNotification::GapUpdated {
            stream: stream.clone(),
            before: range.before,
            after: range.after,
            chain,
        })
    }));
    rest
}
