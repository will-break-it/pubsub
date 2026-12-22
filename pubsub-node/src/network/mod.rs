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
//!
//! A network that reads its messages off sockets must not read faster than
//! the node applies them. [`InboundWindow`] is the bound: a reader takes a
//! place in it before it delivers a frame, and the node's event loop gives
//! the place back once the frame is applied.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Semaphore;

use crate::error::NetworkError;
use crate::message::Message;
use crate::peer::PeerId;

mod directory;
mod in_memory;
#[cfg(test)]
pub(crate) mod probe;
pub(crate) mod tcp;

pub use directory::{PeerDirectory, SessionFlow, SessionPolicy, TopicFlow};
pub use in_memory::InMemoryNetwork;
pub use tcp::{
    QueueBound, Rate, TcpConfig, TcpNetwork, TransportError, TransportLimits, TransportStats,
    MIN_PING_AFTER,
};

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
    /// The session the network held with this peer ended. Said by a
    /// network that holds sessions, once for each session it held: when
    /// the connection failed or was closed by either side, and also when
    /// another session with the same peer took its place. Every frame of
    /// the session that ended is ahead of it in the mailbox and every
    /// frame of a session that follows is behind it. The in-memory
    /// network has no sessions and never says it.
    ///
    /// It is the network's own word, never something a message carries: a
    /// peer can end its own session and no other peer's.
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
///
/// Beside sending, it is how the node tells its network what the network
/// cannot know by itself: which peers a session has a use with and which
/// it holds links with
/// ([`attach_session_policy`](Self::attach_session_policy)), that a peer
/// broke the rules of the link handshake
/// ([`report_violation`](Self::report_violation)), and that the node is
/// shutting down ([`flush_and_close`](Self::flush_and_close)).
#[derive(Clone)]
pub(crate) enum NetworkSender {
    /// The in-process network.
    InMemory(in_memory::InMemorySender),
    /// The network of sessions over TCP.
    Tcp(tcp::TcpSender),
    /// A sender that keeps what it is asked, for the tests of the shell.
    #[cfg(test)]
    Probe(probe::ProbeSender),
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
            // The sender of a frame is the identity the session
            // authenticated, which is the network's own: `from` has
            // nothing to add.
            Self::Tcp(sender) => sender.send(to, &message),
            #[cfg(test)]
            Self::Probe(sender) => {
                sender.sent(to, message);
                Ok(())
            }
        }
    }

    /// Give the network the node's answers about its peers: whether a
    /// session with a peer has any use to the node, and which peers it
    /// holds links with. A network that holds sessions asks the first
    /// before it answers a peer that opens a connection, and the second
    /// before it closes a session to make room for another. Until it is
    /// given them it takes every registered peer and holds no peer to be
    /// linked.
    ///
    /// The in-memory network has no session to refuse or to close, and
    /// does nothing with them.
    pub(crate) fn attach_session_policy(&self, policy: Arc<dyn SessionPolicy>) {
        match self {
            Self::InMemory(_) => {}
            Self::Tcp(sender) => sender.attach_session_policy(policy),
            #[cfg(test)]
            Self::Probe(sender) => sender.attached(policy),
        }
    }

    /// Tell the network that `peer` delivered a link message it had no
    /// right to deliver: one that names another emitter, or one whose
    /// signature does not verify for this node. A network that holds
    /// sessions ends the peer's session and refuses the peer for a while.
    ///
    /// The in-memory network does nothing with it: it has no session to
    /// end, and its peers are the nodes of one process.
    pub(crate) fn report_violation(&self, peer: &PeerId) {
        match self {
            Self::InMemory(sender) => sender.report_violation(peer),
            Self::Tcp(sender) => sender.report_violation(peer),
            #[cfg(test)]
            Self::Probe(sender) => sender.reported(peer),
        }
    }

    /// The node is shutting down and has sent its last message. A network
    /// that holds sessions writes what still waits on them, for a bounded
    /// time, tells each peer that it closes, and takes nothing more to
    /// send. Returns when that is done.
    ///
    /// The in-memory network has delivered every message by the time the
    /// send returned, and has nothing to do.
    pub(crate) async fn flush_and_close(&self) {
        match self {
            Self::InMemory(_) => {}
            Self::Tcp(sender) => sender.flush_and_close().await,
            #[cfg(test)]
            Self::Probe(sender) => sender.flushed(),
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
    /// The bound on the frames the network has delivered and the node has
    /// not applied yet; `None` for a network that needs none.
    inbound_window: Option<Arc<InboundWindow>>,
}

impl NetworkHandle {
    /// The handle of the node `self_id` on a network that sends with `tx`
    /// and delivers into the mailbox `rx` reads, under `inbound_window` if
    /// the network bounds what it delivers.
    fn new(
        self_id: PeerId,
        tx: NetworkSender,
        rx: UnboundedReceiver<Inbound>,
        inbound_window: Option<Arc<InboundWindow>>,
    ) -> Self {
        Self {
            self_id,
            tx,
            rx: Some(rx),
            inbound_window,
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

    /// The window the network's readers wait on, for the event loop to
    /// give a place back after each frame it applies. `None` for a network
    /// that bounds nothing, as the in-memory network.
    pub(crate) fn inbound_window(&self) -> Option<Arc<InboundWindow>> {
        self.inbound_window.clone()
    }
}

/// The bound on the frames a network has delivered to a node's mailbox and
/// the node has not applied yet.
///
/// The mailbox itself has no bound. Without this one, peers that send
/// faster than the node applies would fill it for as long as they liked.
/// With it a reader waits, reading nothing off its socket, until the node
/// has caught up, and the peer's own sends back up behind it.
///
/// A reader calls [`admit`](Self::admit) before it delivers a frame; the
/// event loop calls [`release_one`](Self::release_one) after it has applied
/// that frame, once for each frame and for nothing else. The places taken
/// and the places free always add up to the window's size.
pub(crate) struct InboundWindow {
    /// The places free.
    permits: Semaphore,
    /// The places taken: frames admitted and not released yet.
    outstanding: AtomicUsize,
}

impl InboundWindow {
    /// A window of `frames` places.
    ///
    /// A window of no place would admit nothing, ever, and is taken as a
    /// window of one. A size above what the semaphore counts is taken as
    /// that.
    pub(crate) fn new(frames: usize) -> Self {
        Self {
            permits: Semaphore::new(frames.clamp(1, Semaphore::MAX_PERMITS)),
            outstanding: AtomicUsize::new(0),
        }
    }

    /// The reader's side: wait for a free place and take it, for one frame
    /// about to be delivered. Places are given in the order they were
    /// asked for.
    ///
    /// A caller that stops waiting has taken nothing.
    pub(crate) async fn admit(&self) {
        // The semaphore is never closed, so a place is always given in the
        // end; were it closed, nothing would be taken and nothing counted.
        if let Ok(permit) = self.permits.acquire().await {
            permit.forget();
            self.outstanding.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The event loop's side: one frame the network delivered has been
    /// applied; give back its place.
    ///
    /// The loop calls this once for each such frame, which the node's
    /// event queue marks, and not for a message event that was put on the
    /// queue directly: that one took no place.
    ///
    /// With no place taken it does nothing, so the window cannot grow: a
    /// network that delivered a frame without taking a place for it gets
    /// none back.
    pub(crate) fn release_one(&self) {
        let released = self
            .outstanding
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                taken.checked_sub(1)
            })
            .is_ok();
        if released {
            self.permits.add_permits(1);
        }
    }

    /// The places taken: the frames admitted and not released yet.
    #[cfg(test)]
    pub(crate) fn outstanding(&self) -> usize {
        self.outstanding.load(Ordering::SeqCst)
    }

    /// The places free.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.permits.available_permits()
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use proptest::prelude::*;
    use tokio::sync::Semaphore;

    use super::{InboundWindow, Network};
    use crate::node::{Node, NodeParts};
    use crate::peer::PeerId;

    fn is_send<T: Send>(_: T) {}

    /// Ask the window for a place and say whether it is given at once. A
    /// caller that is not given one stops waiting.
    fn admitted_at_once(window: &InboundWindow) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        let asking = pin!(window.admit());
        matches!(asking.poll(&mut cx), Poll::Ready(()))
    }

    /// Let the tasks that are ready run.
    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    /// The end of a task that is expected to end: a test that would hang
    /// fails here. The tests that call it run on a paused clock, so the
    /// limit is reached only when every task is idle, and no time of the
    /// wall clock is waited for.
    async fn ends(task: tokio::task::JoinHandle<()>) {
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the reader was given a place")
            .expect("the reader did not panic");
    }

    // A window of two frames admits two at once. A third reader waits: it
    // is given no place while both are taken, however long it waits, and
    // is given one as soon as a frame is released.
    #[tokio::test(start_paused = true)]
    async fn admit_waits_when_every_place_is_taken() {
        let window = Arc::new(InboundWindow::new(2));
        assert!(admitted_at_once(&window));
        assert!(admitted_at_once(&window));
        assert_eq!((window.outstanding(), window.free()), (2, 0));
        assert!(!admitted_at_once(&window));

        let reader = tokio::spawn({
            let window = Arc::clone(&window);
            async move { window.admit().await }
        });
        settle().await;
        assert!(!reader.is_finished(), "a reader waits at capacity");
        assert_eq!((window.outstanding(), window.free()), (2, 0));

        window.release_one();
        ends(reader).await;
        // One frame was released and the waiting one admitted.
        assert_eq!((window.outstanding(), window.free()), (2, 0));
    }

    // A reader that stops waiting has taken nothing: the place it asked
    // for goes to the next one that asks.
    #[test]
    fn a_reader_that_stops_waiting_takes_no_place() {
        let window = InboundWindow::new(1);
        assert!(admitted_at_once(&window));
        for _ in 0..3 {
            assert!(!admitted_at_once(&window));
        }
        assert_eq!((window.outstanding(), window.free()), (1, 0));
        window.release_one();
        assert_eq!((window.outstanding(), window.free()), (0, 1));
        assert!(admitted_at_once(&window));
    }

    // One release gives back one place: after it exactly one more frame is
    // admitted, and after two more exactly two.
    #[test]
    fn release_one_gives_back_one_place_for_each_frame() {
        let window = InboundWindow::new(3);
        for _ in 0..3 {
            assert!(admitted_at_once(&window));
        }
        assert!(!admitted_at_once(&window));

        window.release_one();
        assert_eq!((window.outstanding(), window.free()), (2, 1));
        assert!(admitted_at_once(&window));
        assert!(!admitted_at_once(&window));

        window.release_one();
        window.release_one();
        assert_eq!((window.outstanding(), window.free()), (1, 2));
        assert!(admitted_at_once(&window));
        assert!(admitted_at_once(&window));
        assert!(!admitted_at_once(&window));
    }

    // A release with no place taken does nothing: the count of places
    // taken does not go below zero and the window does not grow. This is
    // the release the event loop would make for a frame that a network
    // delivered without taking a place for it.
    #[test]
    fn release_one_with_no_place_taken_does_nothing() {
        let window = InboundWindow::new(2);
        for _ in 0..5 {
            window.release_one();
        }
        assert_eq!((window.outstanding(), window.free()), (0, 2));

        // And after frames: more releases than frames give back no more
        // than the frames took.
        assert!(admitted_at_once(&window));
        for _ in 0..4 {
            window.release_one();
        }
        assert_eq!((window.outstanding(), window.free()), (0, 2));
        assert!(admitted_at_once(&window));
        assert!(admitted_at_once(&window));
        assert!(!admitted_at_once(&window), "the window is still of two");
    }

    // Readers that wait are given their places in the order they asked.
    #[tokio::test(start_paused = true)]
    async fn places_are_given_in_the_order_they_were_asked_for() {
        let window = Arc::new(InboundWindow::new(1));
        assert!(admitted_at_once(&window));
        let mut readers = Vec::new();
        for _ in 0..3 {
            readers.push(tokio::spawn({
                let window = Arc::clone(&window);
                async move { window.admit().await }
            }));
            // Each reader is waiting before the next one asks.
            settle().await;
        }
        for served in 0..3 {
            window.release_one();
            settle().await;
            let finished: Vec<bool> = readers
                .iter()
                .map(tokio::task::JoinHandle::is_finished)
                .collect();
            let expected: Vec<bool> = (0..3).map(|n| n <= served).collect();
            assert_eq!(finished, expected, "after release {served}");
        }
        for reader in readers {
            ends(reader).await;
        }
    }

    // A window of no place would admit nothing, ever: it is a window of
    // one.
    #[test]
    fn a_window_of_no_place_is_a_window_of_one() {
        let window = InboundWindow::new(0);
        assert_eq!(window.free(), 1);
        assert!(admitted_at_once(&window));
        assert!(!admitted_at_once(&window));
    }

    // A window of more places than the semaphore counts is a window of as
    // many as it counts: a size out of an operator's configuration, however
    // large, makes a window and not a panic.
    #[test]
    fn a_window_of_more_places_than_can_be_counted_is_one_of_as_many_as_can() {
        let window = InboundWindow::new(usize::MAX);
        assert_eq!(window.free(), Semaphore::MAX_PERMITS);
        assert!(admitted_at_once(&window));
        assert_eq!(
            (window.outstanding(), window.free()),
            (1, Semaphore::MAX_PERMITS - 1)
        );
        window.release_one();
        assert_eq!(
            (window.outstanding(), window.free()),
            (0, Semaphore::MAX_PERMITS)
        );

        // One place more than can be counted, and exactly as many as can.
        for frames in [Semaphore::MAX_PERMITS + 1, Semaphore::MAX_PERMITS] {
            assert_eq!(InboundWindow::new(frames).free(), Semaphore::MAX_PERMITS);
        }
    }

    proptest! {
        // Any sequence of frames asked for and releases, over a window of
        // any size: a frame is admitted at once exactly when a place is
        // free, a release frees a place exactly when one is taken, and the
        // places taken and the places free always add up to the window.
        #[test]
        fn the_places_taken_and_free_add_up_to_the_window(
            size in 1usize..6,
            // `true` asks for a place, `false` releases one.
            asks in proptest::collection::vec(any::<bool>(), 0..64),
        ) {
            let window = InboundWindow::new(size);
            let mut taken = 0usize;
            for ask in asks {
                if ask {
                    let room = taken < size;
                    prop_assert_eq!(admitted_at_once(&window), room);
                    taken += usize::from(room);
                } else {
                    window.release_one();
                    taken = taken.saturating_sub(1);
                }
                prop_assert_eq!(window.outstanding(), taken);
                prop_assert_eq!(window.free(), size - taken);
            }
        }
    }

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
