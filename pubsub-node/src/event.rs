//! The node's event queue — the single input a [`Node`](crate::Node) drains.
//!
//! A node has exactly one consumer loop and many producers. Each producer (the
//! network adapter today; a registry reader in feature 008; connection loops in
//! feature 004) holds a cloned [`EventQueue`] and calls [`EventQueue::push`];
//! the node drains the events linearly, one at a time.
//!
//! See `specs/event-loop-and-registry-contract.md` for the cross-feature
//! contract this enables.

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use std::sync::Arc;

use crate::chain::Slot;
use crate::crypto::{PublicKey, Signature, Timestamp};
use crate::epoch::{ChainStatus, EpochInputs, TipView};
use crate::message::{Message, SignedMessage};
use crate::peer::PeerId;
use crate::subscription_registry::MembershipEvent;
use crate::topic::TopicId;
use crate::topic_registry::TopicRegistryEvent;

/// An input to a [`Node`](crate::Node)'s event loop.
///
/// `#[non_exhaustive]`: later features add variants (a registry-update event in
/// feature 008, connection events in feature 004) without breaking external
/// match sites. The node's consumer loop matches every variant explicitly, so
/// adding one is a compile error until its handling is wired in.
#[non_exhaustive]
#[derive(Debug)]
pub enum Event {
    /// A message arrived from the network: the forwarding peer's id and the
    /// message it delivered.
    MessageReceived {
        /// The peer that forwarded the message.
        from: PeerId,
        /// The delivered message.
        message: Message,
    },
    /// A request to publish a message originated on this node, pushed by
    /// [`Node::publish`](crate::Node::publish). The node validates it (the
    /// receive-path checks minus the connection gate and severance; the
    /// publisher need not be the node itself), records it with a local origin,
    /// and fans it out to its downstream peers on the message's topic (ADR
    /// 0021).
    Publish(SignedMessage),
    /// A membership delta from the subscription registry, drained from a
    /// `MembershipWatch` by the node-owned registry reader.
    MembershipUpdate(MembershipEvent),
    /// A topic-registry delta (a topic registered, its publishers changed, or
    /// removed), drained from a `TopicRegistryWatch` by the node-owned
    /// topic-registry reader.
    TopicRegistryUpdate(TopicRegistryEvent),
    /// The node has **synced**: both registries' initial snapshots have been
    /// applied, so the node is at/near the chain tip (ADR 0020). Folding it
    /// transitions the node from `Syncing` to `Synced` and establishes
    /// connections. Pushed once by the registry indexer after it has folded both
    /// snapshots; it is the single readiness signal (the per-registry markers are
    /// gone). Idempotent — a redundant `Synced` after the transition is a no-op.
    Synced,
    /// The connection-management **heartbeat** — the dial tick, or "round"
    /// (ADR 0030/0031): the node consults its connection-selection strategy over
    /// the current epoch nonce and dials the expected upstreams it does not
    /// already hold. Carries nothing: the randomness context is
    /// [`Epoch`](Event::Epoch)'s job, so repeated heartbeats within an epoch
    /// re-dial the *same* expected set — the retry/back-fill primitive. Invoked
    /// by the [`Synced`](Event::Synced) transition (once, in v1) and available
    /// directly through the public event intake (tests, operator injection, the
    /// future periodic heartbeat).
    Heartbeat,
    /// A new **epoch**: the global randomness context advanced (ADR 0031). The
    /// carried `nonce` is folded onto node state and consumed by the verifiable
    /// edge predicate on both seams (dial selection and inbound verification).
    /// Folding it produces no effects — whether to re-dial under the new nonce
    /// is the driver's choice, via a following [`Heartbeat`](Event::Heartbeat).
    /// v1 never fires it (the nonce stays at the configured genesis); the future
    /// beacon layer supplies it from an externally observable event (e.g. a
    /// block hash), which is what makes the predicate's randomness unbiasable.
    Epoch {
        /// The epoch nonce the edge predicate hashes.
        nonce: u64,
    },
    /// The slot the wall clock is in, pushed once per slot by the node's
    /// slot clock. A node of the CIP profile enters a prepared epoch when
    /// its first slot comes and repeats its dial passes by the slot; a node
    /// of the prototype profile ignores the event.
    SlotTick {
        /// The slot.
        slot: Slot,
    },
    /// A prepared dissemination epoch, pushed by the chain reader once the
    /// epoch's registration cutoff is final and its randomness is known:
    /// the epoch's index, its slots, its randomness and the registries as
    /// they stood at the cutoff. A node of the CIP profile keeps it until
    /// the epoch's first slot and then installs it; a node of the prototype
    /// profile ignores the event.
    EpochInputs(Box<EpochInputs>),
    /// What the chain reader has confirmed since the registration cutoffs
    /// of the epochs it prepared: for each, what is left of every topic's
    /// publication policy after the policy changes confirmed since. A node
    /// of the CIP profile takes each epoch's narrowings in place of the
    /// ones it held, for the epoch it is in and the ones it has prepared,
    /// and refuses from then on a publisher they revoke; a node of the
    /// prototype profile ignores the event.
    TipView(Box<TipView>),
    /// The inputs of the last epoch the node installed from the chain
    /// before this process started, as its epoch store kept them. A node
    /// of the CIP profile under the policy that freezes keeps them as the
    /// base of frozen epochs and installs nothing from them; every other
    /// node ignores them, in effect. Pushed by the shell at start.
    LastChainEpoch(Box<EpochInputs>),
    /// How the chain reader is doing, pushed for every status a poll of
    /// the chain gives: a status that holds over many polls arrives at
    /// each of them, and is taken as the one status. A node of
    /// the CIP profile reports it, and stops at the end of its epoch when
    /// the next epoch's parameters cannot be read, or at once when the
    /// snapshot of the epoch it is in turns out to have changed; a node of
    /// the prototype profile ignores the event.
    ChainStatus(ChainStatus),
    /// A session the network held with `peer` ended: its connection
    /// failed, one of the two sides closed it, or another session with the
    /// same peer took its place. Pushed by the node's network producer for
    /// a network that holds sessions, once for each session the network
    /// held, after every message that session delivered and before any
    /// message of a session that follows it; the in-memory network holds
    /// none and gives no cause for it.
    ///
    /// The peer may have restarted and know nothing of the links it held,
    /// and where one session took the place of another the peer may have
    /// seen the first one end long before: it was told the same of it, and
    /// dropped its links then. So the event is said of every session that
    /// ends, also when the node can go on talking to the peer over another.
    /// A node of the CIP profile drops every link it holds with the peer,
    /// on every topic and in both directions, and tells nobody. It keeps
    /// what the epoch fixed about the peer: the admission it granted it,
    /// the refusal it had from it, and its own selection of it. The links
    /// the node selected are asked for again by its next dial pass, and
    /// the peer's own request is granted again without a second admission.
    /// A node of the prototype profile ignores the event.
    PeerDisconnected {
        /// The peer whose session ended.
        peer: PeerId,
    },
    /// The node's application asks the node to sign `payload` and publish
    /// it on `topic`, pushed by
    /// [`Node::publish_local`](crate::Node::publish_local).
    ///
    /// A node of the CIP profile chooses the sequence number and the
    /// parent, signs the message with the key asked for and publishes it
    /// as it publishes any message. It answers the request once, with what
    /// became of it, as the last effect of the transition; under a key
    /// whose signatures take long to make, in the transition its signature
    /// comes back in ([`PublicationSigned`](Event::PublicationSigned)). A
    /// request it refuses changes nothing. A node of the prototype profile refuses
    /// every such request: its way to publish is [`Publish`](Event::Publish),
    /// which takes a signed message and gives no answer.
    PublishLocal {
        /// What pairs the answer with the request. The answer carries it
        /// back; the node reads nothing from it.
        request_id: u64,
        /// The topic to publish on.
        topic: TopicId,
        /// The key to publish under: the node's identity key if `None`,
        /// or a key the node was given a signer for.
        publisher: Option<PublicKey>,
        /// The bytes to publish.
        payload: Arc<[u8]>,
        /// The time the message states as its publication time, read from
        /// the wall clock by whoever pushes the event.
        timestamp: Timestamp,
    },
    /// The signature of a local publication the shell signed off the
    /// core's task ([`PublishLocal`](Event::PublishLocal) under a key whose
    /// signatures take long to make), pushed by the node's own shell. Code
    /// outside the crate cannot make one. The node publishes the message
    /// it numbered for the request with it, verified as every message is,
    /// and answers the request; no signature says that signing failed,
    /// and the request is refused. A signature for a request the node is
    /// not signing for is let go.
    PublicationSigned(SignedBack),
    /// The node's application hands the node a message that is signed
    /// already, pushed by
    /// [`Node::publish_signed`](crate::Node::publish_signed): what
    /// [`Publish`](Event::Publish) does, with an answer. The publisher
    /// need not be a key the node holds.
    PublishSigned {
        /// What pairs the answer with the request.
        request_id: u64,
        /// The signed message.
        message: SignedMessage,
    },
    /// The graceful-teardown trigger, pushed by
    /// [`Node::shutdown`](crate::Node::shutdown). The node notifies every
    /// connection counterpart, and this event doubles as the event loop's
    /// terminal marker — the loop executes its effects and then stops (ADR
    /// 0019).
    Shutdown,
}

/// What the queue carries: an event, and whether a frame the network
/// delivered is behind it.
///
/// The mark is the queue's own. It is set by the one push the node's
/// network producer makes for a frame and by nothing else, so an event
/// that anything else puts on the queue is never taken for a frame, a
/// received message among them.
pub(crate) struct Queued {
    event: Event,
    delivered_frame: bool,
}

impl Queued {
    /// Whether the event is a frame the network delivered to the node's
    /// mailbox, which holds a place in the network's window until it has
    /// been applied.
    pub(crate) fn is_delivered_frame(&self) -> bool {
        self.delivered_frame
    }

    /// The event.
    pub(crate) fn into_event(self) -> Event {
        self.event
    }
}

/// A cloneable handle for pushing [`Event`]s onto a node's event queue.
///
/// Obtain one from [`Node::events`](crate::Node::events), or receive one inside
/// a producer registered via [`Node::spawn_producer`](crate::Node::spawn_producer).
/// The node owns the single consumer; producers only push.
#[derive(Clone)]
pub struct EventQueue(UnboundedSender<Queued>);

impl EventQueue {
    /// A queue: the handle that pushes onto it, and the end its one
    /// consumer reads.
    pub(crate) fn channel() -> (Self, EventReceiver) {
        let (tx, rx) = unbounded_channel();
        (Self(tx), EventReceiver(rx))
    }

    /// Push an event onto the queue.
    ///
    /// Silently drops the event if the node's event loop has already shut down
    /// (e.g. the node is being torn down); producers are not expected to treat
    /// that as an error.
    pub fn push(&self, event: Event) {
        let _ = self.0.send(Queued {
            event,
            delivered_frame: false,
        });
    }

    /// A handle that does not keep the queue open: the event loop's own,
    /// which must not keep itself alive.
    pub(crate) fn downgrade(&self) -> WeakEventQueue {
        WeakEventQueue(self.0.downgrade())
    }

    /// Push a frame the network delivered, as the received message it is:
    /// `message`, from the peer the network names.
    ///
    /// For the node's network producer alone. The event is marked as a
    /// delivered frame, and the event loop gives the network's window one
    /// place back when it has applied it.
    pub(crate) fn push_delivered_frame(&self, from: PeerId, message: Message) {
        let _ = self.0.send(Queued {
            event: Event::MessageReceived { from, message },
            delivered_frame: true,
        });
    }
}

/// A handle to an event queue that does not keep it open
/// ([`EventQueue::downgrade`]).
#[derive(Clone)]
pub(crate) struct WeakEventQueue(tokio::sync::mpsc::WeakUnboundedSender<Queued>);

impl WeakEventQueue {
    /// The queue, if it is still open.
    pub(crate) fn upgrade(&self) -> Option<EventQueue> {
        self.0.upgrade().map(EventQueue)
    }
}

/// The consumer's end of an event queue.
pub(crate) struct EventReceiver(UnboundedReceiver<Queued>);

impl EventReceiver {
    /// The next thing on the queue, in the order pushed; `None` once every
    /// handle is gone and the queue is empty.
    pub(crate) async fn recv(&mut self) -> Option<Queued> {
        self.0.recv().await
    }

    /// The next event on the queue if one is there, without its mark.
    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Result<Event, tokio::sync::mpsc::error::TryRecvError> {
        self.0.try_recv().map(Queued::into_event)
    }
}

/// The signature of a local publication, as the node's shell hands it
/// back ([`Event::PublicationSigned`]). Made inside the crate only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBack {
    /// The request the publication is.
    pub(crate) request_id: u64,
    /// The signature, or `None` if signing failed.
    pub(crate) signature: Option<Signature>,
}
