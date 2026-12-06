//! The acceptance point of the CIP profile: where a message that passed the
//! checks of the message path is taken into the message store and the
//! application is told.
//!
//! Every such message goes through [`accept`], whatever brought it: a
//! publication on this node or a peer's delivery on a link. The decision is
//! made over the store's slot for the message's topic, publisher and
//! sequence number, in a fixed order:
//!
//! 1. The slot records this hash: the content was accepted before. Refused
//!    as a duplicate.
//! 2. The slot records two other hashes: the content is beyond the pair of
//!    conflicting publications a node may accept and forward. Refused.
//! 3. The slot records one other hash: this is the second content. It is
//!    accepted like any message, and the conflict is reported.
//! 4. The slot records nothing: this is the first content. Accepted.
//!
//! An accepted message is stored for its topic's retention, counted from the
//! epoch the node is in, and the application receives it. A refused message
//! changes nothing and emits nothing.
//!
//! Forwarding is the caller's. It never follows a refusal, and it follows an
//! acceptance only if the store records the message in its slot once it is
//! accepted ([`Accepted::Delivered::recorded`]). The store's record is what
//! makes the next copy of a message a duplicate; a node that forwarded a
//! message it does not record would forward every copy that came back to
//! it, and between such nodes the message would never stop. So a message
//! the store does not record on an arrival is delivered where it arrived
//! and, on that arrival, goes no further.
//!
//! This is the acceptance point in its first form. It knows what the store
//! holds and nothing of a stream's history beyond that. The store forgets a
//! slot with its last body: a first content whose body it could not keep,
//! or evicted in the same insertion to stay within its byte bounds, leaves
//! no trace, and a slot whose bodies a byte bound evicted later is empty
//! again. Which body a byte bound evicts depends on the other bodies of the
//! stream and of the topic, so whether the store records a message, and
//! with that whether the node forwards it, depends on them too. Until a
//! stream's accepted positions are tracked, this follows:
//!
//! - A message the store does not record is accepted and delivered again
//!   each time it arrives again. On those arrivals it is not forwarded.
//! - Contents for one sequence number that the store does not record are
//!   each the first content: none is marked as a conflict and no conflict
//!   is reported.
//! - The ceiling of two contents holds while the store holds a body of the
//!   slot. After a byte bound has evicted both bodies, a further pair for
//!   the same sequence number is accepted and forwarded.
//! - A message the store recorded and has since let go of is a first
//!   content again. If the store can record it on a later arrival, because
//!   it now expires after another body of its stream or because another
//!   stream of the topic has become the largest, it is delivered and
//!   forwarded again, and so by every node that had let go of it: one copy
//!   sent by any linked peer crosses the mesh once more. It stops like any
//!   message, each node recording it.
//! - A new message, at the head of its stream and below both byte bounds,
//!   is not recorded when its topic is at its share and it is the body the
//!   share evicts: it is alone in its stream and no other stream of the
//!   topic is larger, the lowest publisher key losing among equals. It is
//!   delivered and not forwarded, at every node whose store is in that
//!   state, the node it was published at among them.
//!
//! The sequence tracking that closes these is built on top of this
//! function. With it a node knows an accepted position without its body:
//! it can forward a message it accepted whatever the store kept, and drop
//! one that arrives a second time.

use super::{Effect, NodeState};
use crate::crypto::MessageHash;
use crate::message::{Message, SignedMessage};
use crate::received::{Origin, ReceivedDelivery};
use crate::recovery::{
    AppNotification, Delivery, DeliveryRecord, DeliverySource, SlotVerdict, StreamKey,
};
use crate::state::DropCause;

/// What the acceptance point made of a message it took.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Accepted {
    /// The message was stored and the application was told.
    Delivered {
        /// Whether the message fills a position that had been reported
        /// missing. Never so yet: nothing reports a position missing.
        late: bool,
        /// The hash of the content accepted first for the same topic,
        /// publisher and sequence number, if this message is the second.
        conflicts_with: Option<MessageHash>,
        /// Whether the store records the message in its slot now that it
        /// is accepted, so that its next copy is a duplicate. Not so for a
        /// message whose slot did not outlive the insertion: a first
        /// content whose body could not be kept, or any content evicted
        /// with the rest of its slot to keep a byte bound. Only a recorded
        /// message may be forwarded.
        recorded: bool,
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
            AcceptRefusal::NotParticipating => Self::NotParticipating,
        }
    }
}

/// Take a message that passed every check of the message path, with its
/// hash under the node's profile.
///
/// `origin` says where it came from and `source` what brought it. On
/// acceptance the notifications are appended to `effects`, in this order:
/// the delivery, then for a second content the report of the conflict. On a
/// refusal nothing is appended and the state is as it was.
///
/// The caller forwards the message only if the acceptance says the store
/// records it.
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
    let conflicts_with = match recovery.store.verdict(&stream, sequence, &hash) {
        SlotVerdict::Duplicate => return Err(AcceptRefusal::Duplicate),
        SlotVerdict::Excess => return Err(AcceptRefusal::Excess),
        SlotVerdict::First => None,
        SlotVerdict::Conflict { other } => Some(other),
    };

    // The message is accepted whether or not its body can be held, so the
    // hashes the store reports as evicted, this one perhaps among them,
    // change nothing of that. What is asked afterwards is whether the slot
    // records the hash: a slot lives only while it holds a body, and may
    // not have outlived the insertion.
    let retention = recovery.config.retention_for(topic_retention);
    recovery
        .store
        .insert(hash.clone(), message.clone(), first_epoch, retention);
    let recorded = recovery.store.verdict(&stream, sequence, &hash) == SlotVerdict::Duplicate;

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
            late: false,
            conflicts_with: conflicts_with.clone(),
            first_epoch,
        },
    ))));
    if let Some(first) = &conflicts_with {
        effects.push(Effect::Notify(AppNotification::Equivocation {
            stream,
            sequence,
            first: first.clone(),
            second: hash,
        }));
    }
    Ok(Accepted::Delivered {
        late: false,
        conflicts_with,
        recorded,
    })
}
