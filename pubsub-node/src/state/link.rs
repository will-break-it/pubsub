//! The link handshake of the CIP profile (CIP, "Link establishment").
//!
//! The CIP has one link role: a link carries a topic in both directions and
//! is established once per pair. Its handshake is the one message
//! [`Message::Link`](crate::message::Message), signed by the emitter over
//! the deployment, the emitter, the recipient, the action, the topic and
//! the epoch index ([`PlainLink::signed_bytes`](crate::message::PlainLink)).
//!
//! Every message passes the same checks, in the CIP's order, before its
//! action is looked at:
//!
//! - **1a** the emitter it carries is the peer that delivered it. The
//!   network authenticated that peer, so a message of one node forwarded by
//!   another is refused: without this a third party could replay a valid
//!   message to the recipient it was made for, in the epoch it was made in.
//! - **1b** the emitter is not the node itself.
//! - **1c** the signature verifies under the emitter's key over the bytes
//!   built with the node's **own** identity as recipient and its **own**
//!   deployment. Neither is carried, so a message made for another node or
//!   another deployment fails here.
//! - **2** the epoch index it carries is that of the epoch the node is in.
//!   The gate is then evaluated at the node's own epoch, never at one the
//!   emitter claims.
//!
//! A failure of 1a or 1c is attributable to the peer that delivered the
//! message and is reported ([`Effect::Misbehaved`]); no link is severed by
//! it. A failure of 1b or 2 is not reported: a message of another epoch is
//! what an honest peer sends while the two nodes are in different epochs.
//!
//! A `Request` is then dropped unless the node is ready, its registry
//! snapshots folded. A ready node puts it to the acceptance strategy, which
//! checks membership (3), answers a link already held (4), verifies the gate
//! (5) and compares the admissions spent with the budget (6), and to the
//! admission set and the node's own selections of the epoch, which decide
//! what an admission is ([`request`]).

use std::sync::Arc;

use super::handlers::{
    accepted_reply, drop_rejected_dial, gate_synced, log_unsolicited, reject_over_capacity,
    remove_terminated, silent_refusal, symmetric,
};
use super::{Effect, NodeState};
use crate::connection_state::{LinkKey, LinkKind, LinkState};
use crate::message::{ConnectionAction, HandshakeKind, LinkMessage};
use crate::peer::PeerId;
use crate::strategies::acceptance::Admission;
use crate::topic::TopicId;

/// The handshake kind handed to the shared reply builders. The CIP profile
/// has one handshake and its messages name no kind;
/// [`NodeState::control_message`] does not read it there.
const KIND: HandshakeKind = HandshakeKind::Symmetric;

/// The topic an action concerns.
fn topic_of(action: &ConnectionAction) -> &TopicId {
    match action {
        ConnectionAction::Request { topic }
        | ConnectionAction::Accepted { topic }
        | ConnectionAction::Terminated { topic }
        | ConnectionAction::Rejected { topic } => topic,
    }
}

/// A link message dropped, with the cause for the operator's log.
fn dropped(state: &NodeState, cause: &'static str, from: &PeerId) -> Vec<Effect> {
    tracing::info!(
        target: "pubsub_node::node",
        event = "message_dropped",
        cause,
        self_id = %state.self_id,
        from = %from,
    );
    Vec::new()
}

/// The cause a failure of check 1a is dropped and reported with.
const EMITTER_NOT_SENDER: &str = "emitter_not_sender";

/// The cause a failure of check 1c is dropped and reported with.
const INVALID_LINK_SIGNATURE: &str = "invalid_link_signature";

/// Whether `cause` is one a handshake violation is reported with
/// ([`violation`]), and so not the cause of a severed link.
pub(super) fn is_violation_cause(cause: &str) -> bool {
    cause == EMITTER_NOT_SENDER || cause == INVALID_LINK_SIGNATURE
}

/// A link message dropped for a failure attributable to the peer that
/// delivered it: the drop, and the report of that peer.
///
/// Nothing is severed: the message may concern a link the node does not
/// hold. The topic of the report is the one the message names, and no check
/// has passed that says anything about it: on a message that names its
/// topic it is text of the sender's choosing. The drop is logged without
/// it, and the report is marked so that its executor can leave it out too
/// ([`Effect::is_handshake_violation`]).
fn violation(
    state: &NodeState,
    cause: &'static str,
    from: &PeerId,
    action: &ConnectionAction,
) -> Vec<Effect> {
    dropped(state, cause, from);
    vec![Effect::Misbehaved {
        peer: from.clone(),
        topic: topic_of(action).clone(),
        kind: LinkKind::Relay,
        cause,
    }]
}

/// Transition for an inbound link message delivered by `from`, the identity
/// the network authenticated.
///
/// A node in the prototype profile drops it: the link vocabulary is the CIP
/// profile's. A node in the CIP profile runs checks 1a, 1b, 1c and 2 of the
/// module documentation; a message that fails one changes nothing.
pub(super) fn handle(state: &mut NodeState, from: &PeerId, link: LinkMessage) -> Vec<Effect> {
    let Some(deployment) = state.profile.deployment().copied() else {
        return dropped(state, "link_vocabulary_disabled", from);
    };
    let LinkMessage { plain, signature } = link;

    // 1a
    if plain.emitter != *from {
        return violation(state, EMITTER_NOT_SENDER, from, &plain.action);
    }
    // 1b
    if plain.emitter == state.self_id {
        return dropped(state, "self_emitter", from);
    }
    // 1c. A message with no CIP form (a key that is not 32 bytes, a topic
    // that is a name) has no bytes a signature could cover.
    let verified = plain
        .signed_bytes(&deployment, &state.self_id)
        .is_some_and(|preimage| {
            state
                .verifier
                .verify(plain.emitter.as_public_key(), &preimage, &signature)
                .is_ok()
        });
    if !verified {
        return violation(state, INVALID_LINK_SIGNATURE, from, &plain.action);
    }
    // 2
    let in_epoch = state
        .epoch_context()
        .is_some_and(|context| context.index == plain.epoch);
    if !in_epoch {
        return dropped(state, "epoch_mismatch", from);
    }

    let emitter = plain.emitter;
    match plain.action {
        ConnectionAction::Request { topic } => request(state, emitter, topic),
        ConnectionAction::Accepted { topic } => symmetric::handle_accepted(state, &emitter, &topic),
        ConnectionAction::Terminated { topic } => {
            remove_terminated(state, &emitter, &topic, LinkKind::Relay)
        }
        ConnectionAction::Rejected { topic } => rejected(state, emitter, topic),
    }
}

/// A verified `Request` of the node's epoch: checks 3 to 6.
///
/// A node that has not yet folded its registry snapshots drops the request
/// without a reply: its view of the topic is partial, and membership, the
/// gate and the budget are all read from that view.
///
/// The acceptance strategy decides membership (3), re-accepts a link
/// already held (4), verifies the gate (5) and compares the admissions
/// spent with the budget (6). A failure of 3 or 5 is dropped without a
/// reply, before the node reveals anything about its capacity.
///
/// What an **admission** is, is decided here. The budget of a topic in an
/// epoch is the number of distinct peers granted one, the size of
/// `admitted[topic]`:
///
/// - A request that answers the node's own pending dial (a *crossing*) is
///   completed whatever the budget and spends nothing.
/// - A request from a peer the node selected itself in this epoch is
///   completed whatever the budget and spends nothing, also when the dial
///   is no longer pending: the peer accepted it and closed the link, closed
///   it while it was pending, or refused it. The node's own selections are
///   never charged, and admitting other peers cannot make the node refuse
///   one of them.
/// - A request for a link the node already holds is answered again and
///   spends nothing: a re-dial repairs a lost reply.
/// - A request from a peer already in the set is granted again and spends
///   nothing, whatever the budget. So a peer that requests, terminates and
///   requests again spends one admission, once, and is never refused for
///   capacity in the epoch that admitted it.
/// - Any other request is an admission: the peer enters the set if the
///   budget has room, and is answered `Rejected` if it has none.
///
/// Nothing but a change of epoch removes a peer from the set: the budget is
/// counted as granted and is not restored when a link is closed.
fn request(state: &mut NodeState, emitter: PeerId, topic: TopicId) -> Vec<Effect> {
    if !gate_synced(state, &emitter, &topic) {
        return Vec::new();
    }
    let key = LinkKey::new(topic.clone(), emitter.clone(), LinkKind::Relay);
    let crossing = state.upstream.get(&key) == Some(&LinkState::AwaitingAccept);
    let selected = state.selected.contains(&(topic.clone(), emitter.clone()));
    let held = state.downstream.contains_key(&key);
    let already = state
        .admitted
        .get(&topic)
        .is_some_and(|peers| peers.contains(&emitter));
    let free = crossing || selected || held || already;

    let strategy = Arc::clone(&state.acceptance_strategy);
    let admission = strategy.admit(&emitter, &topic, &state.view());
    match admission {
        Admission::RejectMembership | Admission::RejectIllegitimate => {
            silent_refusal(state, admission, &emitter, &topic)
        }
        Admission::RejectOverCapacity if !free => reject_over_capacity(state, emitter, topic, KIND),
        Admission::Accept | Admission::RejectOverCapacity => {
            if !free {
                let peers = state.admitted.entry(topic.clone()).or_default();
                peers.insert(emitter.clone());
                // The strategy reads the count; it mirrors the set.
                let spent = peers.len();
                state
                    .admitted_counts
                    .insert((topic.clone(), LinkKind::Relay), spent);
            }
            state.downstream.insert(key.clone(), LinkState::Active);
            state.upstream.insert(key, LinkState::Active);
            accepted_reply(state, emitter, topic, KIND)
        }
    }
}

/// A verified `Rejected` of the node's epoch: the peer refused the node's
/// dial for capacity. The pending dial is dropped and the refusal
/// remembered, so that the dial pass does not ask that peer again in this
/// epoch. A `Rejected` that answers no pending dial changes nothing: only a
/// dial the node made can be refused.
fn rejected(state: &mut NodeState, emitter: PeerId, topic: TopicId) -> Vec<Effect> {
    let key = LinkKey::new(topic.clone(), emitter.clone(), LinkKind::Relay);
    if drop_rejected_dial(&mut state.upstream, &key) {
        state.refused_dials.insert((topic, emitter));
    } else {
        log_unsolicited(state, "unsolicited_reject", &emitter, &topic);
    }
    Vec::new()
}
