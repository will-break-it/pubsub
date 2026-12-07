//! The seam between a node and the network that carries its messages.
//!
//! A node registers on a [`Network`] and is given a [`NetworkHandle`]: its
//! identity there, a sender, and the receiving end of its mailbox. What a
//! network puts in the mailbox is an [`Inbound`]: a message with the
//! identity of the peer that delivered it, or the word that the session
//! with a peer ended. The node's mailbox producer turns each into an event
//! of its queue.
//!
//! There is one kind of sender for each network ([`NetworkSender`]): an
//! enum and not a boxed trait, so that every sender's future is `Send` by
//! inspection.

use std::future::Future;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::error::NetworkError;
use crate::message::Message;
use crate::peer::PeerId;

mod directory;
mod in_memory;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the session and frame layers have no caller until the TCP network exists"
    )
)]
mod tcp;

pub use directory::PeerDirectory;
pub use in_memory::InMemoryNetwork;

/// Network-layer routing wrapper: carries a [`Message`] from a sender's
/// [`PeerId`] to a receiver's mailbox.
///
/// Renamed from the 001-era `Envelope` per ADR 0010, freeing the term
/// "envelope" for the whole signed message at the protocol layer. This type's
/// fields, behaviour, and routing role are unchanged from `Envelope`.
///
/// `from` is the identity the network vouches for: the in-memory network
/// stamps it with the identity of the handle that sent the message, and a
/// network of sessions with the identity the session authenticated. It is
/// never read from the message.
pub(crate) struct RoutingFrame {
    pub from: PeerId,
    pub message: Message,
}

/// What a network delivers to a node's mailbox.
pub(crate) enum Inbound {
    /// A message, with the identity of the peer that delivered it.
    Frame(RoutingFrame),
    /// The session with this peer ended and no other session with it took
    /// its place. Said by a network that holds sessions; the in-memory
    /// network has none and never says it.
    ///
    /// It is the network's own word, never something a message carries: a
    /// peer can end its own session and no other peer's.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "said by a network that holds sessions, which the TCP network is the first to do"
        )
    )]
    PeerDisconnected(PeerId),
}

/// Network abstraction for routing messages between participants.
///
/// Implementors manage peer registration and message dispatch; callers
/// register a peer via [`Network::register`] and use the returned
/// [`NetworkHandle`] for sends.
///
/// The trait carries `Send + Sync + 'static` because nodes hold the network
/// behind an `Arc` and pass it to spawned tasks.
pub trait Network: Send + Sync + 'static {
    /// Register a peer under `id` and return its [`NetworkHandle`].
    ///
    /// Safe to call concurrently from multiple async tasks. Returns
    /// [`NetworkError::DuplicateRegistration`] if `id` is already registered
    /// on this network instance.
    ///
    /// The future is `Send` for every implementation, so that a node can
    /// be built on a spawned task whatever network it is built over.
    fn register(
        &self,
        id: PeerId,
    ) -> impl Future<Output = Result<NetworkHandle, NetworkError>> + Send;
}

/// The sending half of a [`NetworkHandle`], one variant for each network.
#[derive(Clone)]
pub(crate) enum NetworkSender {
    /// The in-process network.
    InMemory(in_memory::InMemorySender),
}

impl NetworkSender {
    /// Hand `message` to the network for delivery to `to`, as sent by
    /// `from`. Never waits on a peer.
    pub(crate) async fn send(
        &self,
        from: &PeerId,
        to: &PeerId,
        message: Message,
    ) -> Result<(), NetworkError> {
        match self {
            Self::InMemory(sender) => sender.send(from, to, message).await,
        }
    }
}

/// Per-peer attach token returned by [`Network::register`].
///
/// Bundles the peer's identity, a cloneable sender into the network's
/// dispatch fabric, and a single-consumer receiver for the peer's mailbox.
/// [`Node`](crate::Node) owns the handle for its lifetime; the sender
/// identity used for outbound messages is fixed by the handle's `id` and
/// cannot be spoofed by callers.
///
/// The handle is intentionally **not** `Clone` — the receive side is
/// single-consumer.
pub struct NetworkHandle {
    self_id: PeerId,
    tx: NetworkSender,
    rx: Option<UnboundedReceiver<Inbound>>,
}

impl NetworkHandle {
    /// The handle of the node `self_id` on a network that sends with `tx`
    /// and delivers into the mailbox `rx` reads.
    fn new(self_id: PeerId, tx: NetworkSender, rx: UnboundedReceiver<Inbound>) -> Self {
        Self {
            self_id,
            tx,
            rx: Some(rx),
        }
    }

    /// Return the peer's identifier (the id this handle was issued for).
    #[must_use]
    pub fn id(&self) -> &PeerId {
        &self.self_id
    }

    /// Dispatch `message` to the peer registered under `to`.
    ///
    /// Resolves once the network has accepted the message for delivery; the
    /// recipient may process it into its observable record subsequently. If
    /// `to` is not registered the message is dropped and a warn-level
    /// `tracing` event is emitted naming the unregistered id — the call
    /// still resolves with `Ok(())`.
    pub async fn send(&self, to: &PeerId, message: Message) -> Result<(), NetworkError> {
        self.tx.send(&self.self_id, to, message).await
    }

    pub(crate) fn take_receiver(&mut self) -> UnboundedReceiver<Inbound> {
        self.rx
            .take()
            .expect("NetworkHandle::take_receiver called more than once")
    }

    /// Clone the sender half of this handle, for the node's effect executor to
    /// dispatch `Effect::Send` from inside the event loop. The clone stamps
    /// outbound frames with this handle's id (the loop passes it as `from`).
    pub(crate) fn sender(&self) -> NetworkSender {
        self.tx.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::Network;
    use crate::node::{Node, NodeParts};
    use crate::peer::PeerId;

    fn is_send<T: Send>(_: T) {}

    // What the trait promises of a network that is not named: its
    // registration can be awaited on a spawned task, and so can the
    // construction of a node over it. Neither compiles for a trait whose
    // method does not say that its future is `Send`.
    #[expect(dead_code, reason = "never called: the check is that it compiles")]
    fn a_registration_and_a_node_built_over_any_network_are_send<N: Network>(
        network: &N,
        id: PeerId,
        parts: NodeParts<N>,
    ) {
        is_send(network.register(id));
        is_send(Node::from_parts(parts));
    }
}
