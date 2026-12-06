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
//! changes nothing and emits nothing. Forwarding is the caller's: it
//! follows an acceptance and never a refusal.
//!
//! This is the acceptance point in its first form. It knows what the store
//! holds and nothing of a stream's history beyond that: a message whose
//! body the store could not keep, or evicted early to stay within its byte
//! bounds, is unknown again when the slot it was in is forgotten, and is
//! accepted again if it arrives again. The sequence tracking that closes
//! this is built on top of this function.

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

    // The slot records the hash whether or not the body can be held, so the
    // hashes the store reports as evicted, this one perhaps among them,
    // change nothing here: the message is accepted either way.
    let retention = recovery.config.retention_for(topic_retention);
    recovery
        .store
        .insert(hash.clone(), message.clone(), first_epoch, retention);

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
    })
}
