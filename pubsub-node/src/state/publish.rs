//! The requests to publish that are answered: a publication the node signs
//! for its application, and a signed message the application hands in.
//!
//! Both end in the message path every publication takes
//! ([`publish_message`](super::publish_message)), and each is answered with
//! exactly one [`Effect::PublishOutcome`]. It is the last effect of the
//! request's transition, except for a publication signed off the core
//! ([`Signing`]): that one is answered in the transition its signature
//! comes back in, which may also answer, and hand out to be signed, the
//! publications that waited behind it on the stream. A request that is
//! refused changes nothing in the state and has no other effect. The
//! operator's log has one record of it: the message path's
//! `message_dropped` for a message it dropped, and `publish_refused` for a
//! request refused before it got there, each with the cause, the topic
//! and the publisher. A signer that failed off the core is also logged,
//! by the shell, as `signing_failed` with the request's id.
//!
//! # A publication the node signs ([`handle_publish_local`])
//!
//! The application gives a topic and bytes. A publication under a key
//! signed off the core waits first, unchecked, while another message of
//! its stream is being signed ([`Signing`]). The checks are made in this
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

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use super::{publish_message, DropCause, Effect, NodeState};
use crate::cip::message::MAX_PAYLOAD_LEN;
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::{MessageHash, PublicKey, Signature, Signer, Timestamp};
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
    /// The node's event loop has stopped. The request was not looked at,
    /// or the node stopped while its message was being signed.
    NodeStopped,
    /// Signing the message failed: the signer panicked. Nothing changed.
    SigningFailed,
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
            Self::SigningFailed => "signing_failed",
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

/// The local publications whose messages are signed off the core's task,
/// and those that wait for them (Appendix F, F.4).
///
/// A signature under a scheme other than Ed25519 takes between a tenth of
/// a second and a few seconds, so the core does not make it: it numbers
/// the message, asks the shell to sign it ([`Effect::Sign`]) and publishes
/// it when the signature comes back
/// ([`Event::PublicationSigned`](crate::event::Event::PublicationSigned)).
/// While a message of a stream is being signed, a second publication on
/// the stream waits, and is numbered when the first is answered: its
/// parent is the first if the first was accepted, so the stream stays one
/// chain. An Ed25519 signature takes some tens of microseconds and is made
/// in the transition, as before.
///
/// The number a message is given is not the stream's until the message is
/// accepted, as for any publication. When the signature comes back the
/// number is read again: a message of the stream accepted meanwhile (one
/// the application handed in signed, or one under the key from elsewhere)
/// may have taken it. The message is then numbered anew and signed again,
/// or refused if the stream can no longer be continued, so that the node
/// never publishes a second message at a position of its own stream.
#[derive(Default)]
pub(crate) struct Signing {
    /// The stream and the numbered message of each publication being
    /// signed, by request. The core keeps the message: the shell hands
    /// back the signature alone.
    in_flight: BTreeMap<u64, (StreamKey, PlainMessage)>,
    /// The publications that wait for one being signed on their stream,
    /// in the order they came.
    waiting: BTreeMap<StreamKey, VecDeque<(u64, LocalPublication)>>,
}

impl Signing {
    /// Whether a message of `stream` is being signed.
    fn busy(&self, stream: &StreamKey) -> bool {
        self.in_flight
            .values()
            .any(|(signing, _)| signing == stream)
    }

    /// The message being signed for `request`, as the core numbered it.
    #[cfg(test)]
    pub(super) fn message_of(&self, request: u64) -> Option<&PlainMessage> {
        self.in_flight.get(&request).map(|(_, plain)| plain)
    }

    /// Lets go of every publication being signed and every one that waits:
    /// the node stops, and each of them is answered that it did.
    pub(super) fn clear(&mut self) {
        self.in_flight.clear();
        self.waiting.clear();
    }
}

/// Whether a signer of `scheme` signs off the core's task.
const fn signs_off_core(scheme: SignatureScheme) -> bool {
    !matches!(scheme, SignatureScheme::Ed25519)
}

/// What the application asks the node to sign and publish.
pub(crate) struct LocalPublication {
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
    let off_core = state
        .signer_for(publisher.as_public_key())
        .is_some_and(|signer| signs_off_core(signer.scheme()));
    if !off_core {
        return match sign_local(state, publication) {
            Ok(signed) => {
                let hash = state.profile.message_hash(&signed.plain);
                publish_and_answer(state, request_id, signed, hash)
            }
            Err(rejection) => rejected(state, request_id, &topic, &publisher, rejection),
        };
    }
    let stream = StreamKey { topic, publisher };
    if state.signing.busy(&stream) {
        state
            .signing
            .waiting
            .entry(stream)
            .or_default()
            .push_back((request_id, publication));
        return Vec::new();
    }
    match prepare_local(state, publication) {
        Ok((plain, _)) => hand_out(state, request_id, stream, plain),
        Err(rejection) => rejected(
            state,
            request_id,
            &stream.topic,
            &stream.publisher,
            rejection,
        ),
    }
}

/// Hand the numbered message of `request_id` out to be signed, and keep it
/// until its signature comes back.
fn hand_out(
    state: &mut NodeState,
    request_id: u64,
    stream: StreamKey,
    plain: PlainMessage,
) -> Vec<Effect> {
    let signed_by = state.signer_for(plain.publisher_id.as_public_key());
    let Some((signer, preimage)) = signed_by
        .map(Arc::clone)
        .zip(state.profile.message_preimage(&plain))
    else {
        // The signer was there when the message was numbered and the
        // node's keys do not change while it runs, and the one message
        // with no signature input is on a topic that is no identifier.
        let rejection = match signed_by {
            None => PublishRejection::NoLocalKey,
            Some(_) => DropCause::MalformedForProfile.into(),
        };
        return rejected(
            state,
            request_id,
            &stream.topic,
            &stream.publisher,
            rejection,
        );
    };
    state.signing.in_flight.insert(request_id, (stream, plain));
    vec![Effect::Sign {
        request_id,
        signer,
        preimage,
    }]
}

/// Transition for
/// [`Event::PublicationSigned`](crate::event::Event::PublicationSigned):
/// the signature of a local publication the shell signed came back.
///
/// `None` says that signing failed, and the request is refused. Otherwise
/// the stream's next number is read again ([`Signing`]): if it is still
/// the message's, the message is published as a publication signed in the
/// transition would have been, its signature verified with the rest, and
/// the request answered; if the stream moved on, the message is numbered
/// anew and handed out to be signed again; if the stream can no longer be
/// numbered, the request is refused. Then the publications that waited on
/// the stream are taken up in the order they came, until one is being
/// signed again.
///
/// A signature for no publication being signed is let go: the node
/// stopped and started over in between, or the event is not the shell's.
pub(super) fn handle_publication_signed(
    state: &mut NodeState,
    request_id: u64,
    signature: Option<Signature>,
) -> Vec<Effect> {
    let Some((stream, mut plain)) = state.signing.in_flight.remove(&request_id) else {
        return Vec::new();
    };
    let next = state
        .recovery
        .as_ref()
        .ok_or(PublishRejection::UnsupportedProfile)
        .and_then(|recovery| {
            recovery
                .next_publication(&stream)
                .map_err(PublishRejection::Blocked)
        });
    let mut effects = match (signature, next) {
        (None, _) => rejected(
            state,
            request_id,
            &stream.topic,
            &stream.publisher,
            PublishRejection::SigningFailed,
        ),
        (Some(_), Err(rejection)) => rejected(
            state,
            request_id,
            &stream.topic,
            &stream.publisher,
            rejection,
        ),
        (Some(signature), Ok((sequence, parent)))
            if (sequence, &parent) == (plain.sequence, &plain.parent_hash) =>
        {
            let signed = SignedMessage { plain, signature };
            let hash = state.profile.message_hash(&signed.plain);
            publish_and_answer(state, request_id, signed, hash)
        }
        // The stream moved on while the message was signed. The message
        // is checked again as a new request would be, numbered after what
        // came, and signed again; the signature over the old number goes
        // nowhere.
        (Some(_), Ok((sequence, parent))) => {
            plain.sequence = sequence;
            plain.parent_hash = parent;
            let checked = admit(state, plain.payload.opaque_bytes().len()).and_then(|()| {
                super::validate_dissemination(state, &plain)
                    .map_or(Ok(()), |cause| Err(cause.into()))
            });
            match checked {
                Ok(()) => hand_out(state, request_id, stream.clone(), plain),
                Err(rejection) => rejected(
                    state,
                    request_id,
                    &stream.topic,
                    &stream.publisher,
                    rejection,
                ),
            }
        }
    };
    while !state.signing.busy(&stream) {
        let Some((next_id, next)) = state
            .signing
            .waiting
            .get_mut(&stream)
            .and_then(VecDeque::pop_front)
        else {
            break;
        };
        effects.extend(handle_publish_local(state, next_id, next));
    }
    if state
        .signing
        .waiting
        .get(&stream)
        .is_some_and(VecDeque::is_empty)
    {
        state.signing.waiting.remove(&stream);
    }
    effects
}

/// The message of a local publication, numbered and signed, or why the
/// request is refused. Reads the state and changes nothing.
fn sign_local(
    state: &NodeState,
    publication: LocalPublication,
) -> Result<SignedMessage, PublishRejection> {
    let (plain, signer) = prepare_local(state, publication)?;
    // The signer holds the key, so the one way left for the profile to
    // have no signature for the message is a topic that is not a 32-byte
    // identifier.
    state
        .profile
        .sign_message(signer.as_ref(), plain)
        .ok_or_else(|| DropCause::MalformedForProfile.into())
}

/// The message of a local publication, numbered, and the signer to sign it
/// with; or why the request is refused. Reads the state and changes
/// nothing.
fn prepare_local(
    state: &NodeState,
    publication: LocalPublication,
) -> Result<(PlainMessage, &Arc<dyn Signer>), PublishRejection> {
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
    // message has a sequence number. The message states the scheme its
    // signer signs under.
    let mut plain = PlainMessage {
        scheme: signer.scheme(),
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
    Ok((plain, signer))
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
