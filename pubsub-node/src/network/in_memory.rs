//! The in-process network: nodes of one process exchange messages through
//! a shared table of mailboxes.
//!
//! It has no sessions, so it never reports that one ended, and nothing a
//! node says about a peer changes what it delivers: it stamps each message
//! with the identity of the handle that sent it and hands it over.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use tokio::sync::RwLock;

use super::{Inbound, Network, NetworkHandle, NetworkSender, RoutingFrame};
use crate::error::NetworkError;
use crate::message::Message;
use crate::peer::PeerId;

type PeerSenders = Arc<RwLock<HashMap<PeerId, UnboundedSender<Inbound>>>>;

/// The sending half of a handle of the in-memory network: the table of
/// mailboxes it delivers into.
#[derive(Clone)]
pub(crate) struct InMemorySender {
    registry: PeerSenders,
}

impl InMemorySender {
    pub(super) async fn send(
        &self,
        from: &PeerId,
        to: &PeerId,
        message: Message,
    ) -> Result<(), NetworkError> {
        let guard = self.registry.read().await;
        if let Some(tx) = guard.get(to) {
            let frame = RoutingFrame {
                from: from.clone(),
                message,
            };
            if tx.send(Inbound::Frame(frame)).is_ok() {
                tracing::debug!(
                    target: "pubsub_node::network",
                    from = %from,
                    to = %to,
                    "send.accepted",
                );
            }
        } else {
            tracing::warn!(
                target: "pubsub_node::network",
                peer_id = %to,
                "send dropped: unregistered peer id",
            );
        }
        Ok(())
    }

    /// The node says that `peer` broke the rules of the link handshake.
    /// Nothing is done about it here: there is no session to end, and the
    /// peers of this network are the nodes of one process.
    // The sender is taken as every network's is; this one has nothing to
    // look up in it.
    #[allow(clippy::unused_self)]
    pub(super) fn report_violation(&self, _peer: &PeerId) {}
}

/// In-process, in-memory [`Network`] implementation.
///
/// Routes messages through an `Arc`-shared registry of per-peer mailboxes;
/// suitable for tests and single-process demonstrations. There is no
/// transport, no persistence, and no cross-process delivery — two processes
/// that each construct their own `InMemoryNetwork` cannot exchange messages.
///
/// Share a single instance among multiple nodes via `Arc`:
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// # use std::sync::Arc;
/// # use pubsub_node::{ForwardToRelays, InMemoryNetwork, InMemorySubscriptionRegistry, InMemoryTopicRegistry, MockCryptoScheme, Node, NodeStrategies, PeerId, Selection, Signer, TestVerifier, UnifiedAcceptance, Verifier};
/// # let self_id: PeerId = "node-a".parse()?;
/// let network = Arc::new(InMemoryNetwork::new());
/// let scheme = MockCryptoScheme::with_seed([0u8; 32]);
/// let signer: Arc<dyn Signer> = Arc::new(scheme.signer(scheme.keypair_from_alias("node-a").private));
/// let verifier: Arc<dyn Verifier> = Arc::new(TestVerifier);
/// let registry = Arc::new(InMemorySubscriptionRegistry::new());
/// let topic_registry = Arc::new(InMemoryTopicRegistry::new());
/// let strategies = NodeStrategies::relay_only(
///     Arc::new(Selection::new(self_id.clone(), [0u8; 32])),
///     Arc::new(UnifiedAcceptance::new(self_id.clone())),
/// );
/// let fanout = Arc::new(ForwardToRelays);
/// let genesis = 0; // the initial epoch nonce for the verifiable edge predicate
/// let node = Node::new(self_id, genesis, network.clone(), signer, verifier, registry, topic_registry, strategies, fanout).await?;
/// # Ok(())
/// # }
/// ```
pub struct InMemoryNetwork {
    registry: PeerSenders,
}

impl InMemoryNetwork {
    /// Construct a fresh in-memory network with no registered peers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Take `id` off the network: messages to it are dropped from here on,
    /// and the id may be registered again, by a node restarted under it.
    /// Returns whether it was registered.
    pub async fn unregister(&self, id: &PeerId) -> bool {
        self.registry.write().await.remove(id).is_some()
    }
}

impl Default for InMemoryNetwork {
    fn default() -> Self {
        Self::new()
    }
}

impl Network for InMemoryNetwork {
    async fn register(&self, id: PeerId) -> Result<NetworkHandle, NetworkError> {
        let (tx, rx) = unbounded_channel::<Inbound>();
        let mut guard = self.registry.write().await;
        if guard.contains_key(&id) {
            return Err(NetworkError::DuplicateRegistration(id));
        }
        guard.insert(id.clone(), tx);
        drop(guard);

        // The mailbox has no bound and the handle no window: nothing reads
        // this network's messages off a socket, so there is no reader to
        // hold back, and what one node of the process can queue at another
        // is the process's own doing.
        Ok(NetworkHandle::new(
            id,
            NetworkSender::InMemory(InMemorySender {
                registry: Arc::clone(&self.registry),
            }),
            rx,
            None,
        ))
    }
}
