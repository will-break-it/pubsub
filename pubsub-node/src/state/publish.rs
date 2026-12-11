//! The requests to publish that are answered: a publication the node signs
//! for its application, and a signed message the application hands in.
//!
//! Both end in the message path every publication takes
//! ([`publish_message`](super::publish_message)), and each is answered with
//! exactly one [`Effect::PublishOutcome`], the last effect of its
//! transition. A request that is refused changes nothing in the state and
//! has no other effect. The operator's log has one record of it: the
//! message path's `message_dropped` for a message it dropped, and
//! `publish_refused` for a request refused before it got there, each with
//! the cause, the topic and the publisher.
//!
//! # A publication the node signs ([`handle_publish_local`])
//!
//! The application gives a topic and bytes. The checks are made in this
//! order, and the first that fails is the answer:
//!
//! 1. the node is in the CIP profile
//!    ([`PublishRejection::UnsupportedProfile`]);
//! 2. it is in a dissemination epoch
//!    ([`PublishRejection::NotParticipating`]);
//! 3. the payload is within the profile's limit
//!    ([`PublishRejection::PayloadTooLarge`]);
//! 4. the node signs with the key asked for, which is its identity key
//!    unless the request names another ([`PublishRejection::NoLocalKey`]);
//! 5. the checks of the message path that need no signature: the node
//!    subscribes to the topic, the topic is registered, a message of
//!    version 2 is on a restricted topic, the key may publish on it, under
//!    the scheme the message states ([`PublishRejection::Check`]);
//! 6. the node can number the publication
//!    ([`PublishRejection::Blocked`]): it published on the stream in this
//!    process, or a catch-up round on the topic has sufficed, so that it
//!    knows of the messages under its key that its peers hold
//!    (`Recovery::next_publication` has the rule in full). A node that
//!    was just started, or that just began to subscribe to the topic,
//!    refuses until then; the application asks again after the
//!    `CatchUpCompleted` notification of the topic, and after the next
//!    if it is refused again: a round can end without having sufficed.
//!
//! Only then is the message built, with the sequence number and the
//! parent the node's record of the stream gives, and signed. It goes
//! through the message path like a message signed elsewhere, its signature
//! verified with the rest, and the acceptance point decides
//! ([`recovery::accept`](super::recovery::accept)). The sequence number is
//! taken by the acceptance and not before: a publication the acceptance
//! point refuses leaves the stream where it was, and the next request is
//! given the same number.
//!
//! # A signed message ([`handle_publish_signed`])
//!
//! The first three checks are the same. The message then takes the
//! message path as it is: the checks that need no signature, the
//! signature, and the acceptance point.
//!
//! # What limits a publication
//!
//! The application is the operator's own, and what it hands in is not
//! held to what a peer's bytes are held to. The size of a payload is
//! checked here all the same: every node that receives the publication
//! refuses a larger one. The rate is not. A stream's acceptance allowance
//! is for what peers bring, and a publication made at the node is exempt
//! from it. An application that publishes on a stream faster than the
//! node's peers accept of it (the allowance is the same at every node of
//! this implementation: a burst of 1,048,576 bytes, then one message of
//! the greatest payload a slot) is answered `Accepted` each time, and its
//! peers drop what is beyond their allowance, find the gap, and recover
//! the messages at the rate the allowance permits.

use std::sync::Arc;

use super::{publish_message, DropCause, Effect, NodeState};
use crate::cip::message::MAX_PAYLOAD_LEN;
use crate::crypto::{MessageHash, PublicKey, Timestamp};
use crate::message::{Message, MessagePayload, PlainMessage, PublisherId, SignedMessage};
use crate::profile::Profile;
use crate::recovery::{PublishBlocked, StreamKey};
use crate::topic::TopicId;

/// What became of a request to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    /// The node accepted the message: it told its application of it and
    /// handed it to the network for every peer it holds a link with on the
    /// topic.
    Accepted {
        /// The message's sequence number.
        sequence: u64,
        /// Its hash.
        hash: MessageHash,
        /// To how many peers it was sent: the links the node holds on the
        /// topic. Zero says that the node holds none, and nothing else:
        /// the message is accepted, and a peer that asks for it later is
        /// served it while the node holds it.
        forwarded_to: u32,
    },
    /// The node had accepted exactly this message before. Nothing was
    /// sent again.
    Duplicate {
        /// The message's sequence number.
        sequence: u64,
        /// Its hash.
        hash: MessageHash,
    },
    /// The request was refused, and nothing changed.
    Rejected(PublishRejection),
}

/// Why a request to publish was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishRejection {
    /// The node runs the prototype profile, which does not take these
    /// requests.
    UnsupportedProfile,
    /// The node is in no dissemination epoch: it has not installed one
    /// yet, or it has stopped.
    NotParticipating,
    /// The payload is longer than a message may carry.
    PayloadTooLarge {
        /// The length of the payload, in bytes.
        len: usize,
        /// The most a payload may have.
        max: usize,
    },
    /// The request names a publisher key the node has no signer for.
    NoLocalKey,
    /// The message path dropped the message, for this cause: the topic is
    /// not one the node subscribes to, the key may not publish on it, the
    /// message states another scheme than the topic lists the key under,
    /// and so on. Never one of the causes that have a variant of their own.
    Check(DropCause),
    /// The node cannot number the publication.
    Blocked(PublishBlocked),
    /// The signature of a message handed in signed does not verify.
    InvalidSignature,
    /// The node has accepted two different messages at this sequence
    /// number of the stream already, and accepts no third.
    SequenceConflict,
    /// The node's event loop has stopped. The request was not looked at.
    NodeStopped,
}

impl PublishRejection {
    /// The refusal as a short, stable name: what the node's local
    /// interface answers with. A cause of the message path keeps the name
    /// the operator's log has for it.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedProfile => "unsupported_profile",
            Self::NotParticipating => "not_participating",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::NoLocalKey => "no_local_key",
            Self::Check(cause) => cause.log_tag(),
            Self::Blocked(PublishBlocked::CatchUpPending) => "catch_up_pending",
            Self::Blocked(PublishBlocked::OwnEquivocation) => "own_equivocation",
            Self::Blocked(PublishBlocked::SequenceExhausted) => "sequence_exhausted",
            Self::InvalidSignature => "invalid_signature",
            Self::SequenceConflict => "sequence_conflict",
            Self::NodeStopped => "node_stopped",
        }
    }
}

impl From<DropCause> for PublishRejection {
    /// The refusal a cause of the message path is answered with. The
    /// causes that have a variant of their own take it, so that one cause
    /// has one answer whichever request met it.
    fn from(cause: DropCause) -> Self {
        match cause {
            DropCause::NotParticipating => Self::NotParticipating,
            DropCause::InvalidSignature => Self::InvalidSignature,
            DropCause::SequenceConflict => Self::SequenceConflict,
            other => Self::Check(other),
        }
    }
}

/// What the application asks the node to sign and publish.
pub(super) struct LocalPublication {
    /// The topic to publish on.
    pub(super) topic: TopicId,
    /// The key to publish under; the node's identity key if `None`.
    pub(super) publisher: Option<PublicKey>,
    /// The bytes to publish.
    pub(super) payload: Arc<[u8]>,
    /// The publication time the message states.
    pub(super) timestamp: Timestamp,
}

/// The one effect of a request that is refused before its message
/// reached the message path, which logs what it drops itself. The refusal
/// is logged here, with the topic and the publisher the request was for.
fn rejected(
    state: &NodeState,
    request_id: u64,
    topic: &TopicId,
    publisher: &PublisherId,
    rejection: PublishRejection,
) -> Vec<Effect> {
    tracing::info!(
        target: "pubsub_node::node",
        event = "publish_refused",
        cause = rejection.code(),
        self_id = %state.self_id,
        request_id,
        topic = %topic,
        publisher_id = %publisher,
    );
    vec![Effect::PublishOutcome {
        request_id,
        outcome: PublishOutcome::Rejected(rejection),
    }]
}

/// The checks every request to publish begins with, whichever it is: the
/// profile, the epoch, and the length of the payload.
fn admit(state: &NodeState, payload_len: usize) -> Result<(), PublishRejection> {
    if !matches!(state.profile, Profile::Cip(_)) {
        return Err(PublishRejection::UnsupportedProfile);
    }
    if state.epoch_context().is_none() {
        return Err(PublishRejection::NotParticipating);
    }
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(PublishRejection::PayloadTooLarge {
            len: payload_len,
            max: MAX_PAYLOAD_LEN,
        });
    }
    Ok(())
}

/// Hand `signed` to the message path as a publication and answer the
/// request with what became of it. `hash` is the message's hash under the
/// node's profile, `None` for a message that has no form in it.
fn publish_and_answer(
    state: &mut NodeState,
    request_id: u64,
    signed: SignedMessage,
    hash: Option<MessageHash>,
) -> Vec<Effect> {
    let sequence = signed.plain.sequence;
    // The message as it is sent: the payload is shared, not copied.
    let sent = Message::Dissemination(signed.clone());
    let (outcome, mut effects) = publish_message(state, signed);
    let outcome = match (outcome, hash) {
        (Ok(()), Some(hash)) => {
            let sends = effects
                .iter()
                .filter(|effect| matches!(effect, Effect::Send { message, .. } if *message == sent))
                .count();
            PublishOutcome::Accepted {
                sequence,
                hash,
                forwarded_to: u32::try_from(sends).unwrap_or(u32::MAX),
            }
        }
        (Err(DropCause::Duplicate), Some(hash)) => PublishOutcome::Duplicate { sequence, hash },
        (Err(cause), _) => PublishOutcome::Rejected(cause.into()),
        // The message path accepts no message that has no form in the
        // profile, so this arm answers nothing a node can meet. It keeps
        // the answer total without a panic.
        (Ok(()), None) => PublishOutcome::Rejected(DropCause::MalformedForProfile.into()),
    };
    effects.push(Effect::PublishOutcome {
        request_id,
        outcome,
    });
    effects
}

/// Transition for [`Event::PublishLocal`](crate::event::Event::PublishLocal):
/// sign and publish what the application asked for, as the module states,
/// and answer the request.
pub(super) fn handle_publish_local(
    state: &mut NodeState,
    request_id: u64,
    publication: LocalPublication,
) -> Vec<Effect> {
    // Whom the request is for, should it be refused.
    let topic = publication.topic.clone();
    let publisher: PublisherId = publication
        .publisher
        .clone()
        .unwrap_or_else(|| state.self_id.as_public_key().clone())
        .into();
    match sign_local(state, publication) {
        Ok(signed) => {
            let hash = state.profile.message_hash(&signed.plain);
            publish_and_answer(state, request_id, signed, hash)
        }
        Err(rejection) => rejected(state, request_id, &topic, &publisher, rejection),
    }
}

/// The message of a local publication, numbered and signed, or why the
/// request is refused. Reads the state and changes nothing.
fn sign_local(
    state: &NodeState,
    publication: LocalPublication,
) -> Result<SignedMessage, PublishRejection> {
    let LocalPublication {
        topic,
        publisher,
        payload,
        timestamp,
    } = publication;
    admit(state, payload.len())?;
    let key = publisher.unwrap_or_else(|| state.self_id.as_public_key().clone());
    let signer = state.signer_for(&key).ok_or(PublishRejection::NoLocalKey)?;
    // The checks that need no signature read the topic and the publisher
    // and nothing else of the message, so they are made before the
    // message has a sequence number.
    let mut plain = PlainMessage {
        scheme: crate::SignatureScheme::Ed25519,
        topic,
        publisher_id: key.into(),
        parent_hash: None,
        sequence: 0,
        timestamp,
        payload: MessagePayload::Opaque(payload),
    };
    if let Some(cause) = super::validate_dissemination(state, &plain) {
        return Err(cause.into());
    }
    let stream = StreamKey {
        topic: plain.topic.clone(),
        publisher: plain.publisher_id.clone(),
    };
    let (sequence, parent) = state
        .recovery
        .as_ref()
        .ok_or(PublishRejection::UnsupportedProfile)?
        .next_publication(&stream)
        .map_err(PublishRejection::Blocked)?;
    plain.sequence = sequence;
    plain.parent_hash = parent;
    // The signer holds the key, so the one way left for the profile to
    // have no signature for the message is a topic that is not a 32-byte
    // identifier.
    state
        .profile
        .sign_message(signer.as_ref(), plain)
        .ok_or_else(|| DropCause::MalformedForProfile.into())
}

/// Transition for [`Event::PublishSigned`](crate::event::Event::PublishSigned):
/// publish a message that is signed already, as the module states, and
/// answer the request.
pub(super) fn handle_publish_signed(
    state: &mut NodeState,
    request_id: u64,
    message: SignedMessage,
) -> Vec<Effect> {
    if let Err(rejection) = admit(state, message.plain.payload.opaque_bytes().len()) {
        let plain = &message.plain;
        return rejected(
            state,
            request_id,
            &plain.topic,
            &plain.publisher_id,
            rejection,
        );
    }
    let hash = state.profile.message_hash(&message.plain);
    publish_and_answer(state, request_id, message, hash)
}
