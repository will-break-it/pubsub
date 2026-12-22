use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::connection_state::LinkState;
use crate::crypto::ed25519::Ed25519Verifier;
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::{PublicKey, Signature, Signer, Timestamp, Verifier};
use crate::epoch::{EpochContext, EpochIndex, EpochInputs};
use crate::error::NodeError;
use crate::event::{Event, EventQueue, WeakEventQueue};
use crate::message::{ConnectionAction, Message, PlainLink, SignedMessage};
use crate::profile::CipProfile;
use crate::strategies::config::NodeStrategies;
use crate::strategies::fanout::FanoutStrategy;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::network::{
    Inbound, Network, NetworkHandle, NetworkSender, SessionFlow, SessionPolicy, TopicFlow,
};
use crate::peer::PeerId;
use crate::received::ReceivedDelivery;
use crate::recovery::persist::{
    NoPersistence, PersistError, PersistOp, RecoveryPersistence, RestoredRecovery,
};
use crate::recovery::{
    AppNotification, EquivocationEvidence, GapEntry, NotificationSink, RecoveryConfig, SeqRange,
    StreamKey,
};
use crate::state::{
    apply, CipParts, CoreStatus, Effect, EpochConfig, EpochStatus, NodeState, PopulationRange,
    PublishOutcome, PublishRejection, RetainedPage,
};
use crate::subscription_registry::{MembershipEvent, SubscriptionRegistry};
use crate::topic::TopicId;
use crate::topic_registry::{TopicRegistry, TopicRegistryEvent};

/// A network participant.
///
/// Constructed via [`Node::new`] in the prototype profile, or via
/// [`Node::from_parts`] in the CIP profile. Either registers the node on a
/// [`Network`], spawns its event loop and the network producer, and returns
/// once the node is ready to send and observe messages. What follows
/// describes a node of the prototype profile; [`Node::from_parts`] says
/// what differs for one of the CIP profile. Inbound messages and
/// any other inputs flow through a single event queue drained by one loop (see
/// [`Event`]); additional producers can be attached via
/// [`spawn_producer`](Node::spawn_producer). The event loop and every producer
/// are aborted when the [`Node`] is dropped.
///
/// A node carries:
/// - its own [`PeerId`] (a public key) and a signing identity that signs the
///   connection-control messages it emits,
/// - a registry-derived subscription set — the topics it accepts on — queryable
///   via [`subscriptions`](Node::subscriptions) (the topics it both declared in
///   its subscription-list entry **and** that are registered in the topic
///   registry); the node holds no API to mutate it (it is folded from the two
///   registry streams),
/// - **logical links** to peers, one per `(peer, topic, kind)` in each
///   direction: *upstream* links it receives from (relay pull dials with a
///   lifecycle, accepted inbound publisher links) and *downstream* links it
///   sends to (accepted relay peers, its own publisher dials). They are
///   established autonomously by the injected selection strategies on a dial
///   event, exchanged as signed control messages over the network, and
///   observable per class through [`upstream_relays`](Node::upstream_relays) /
///   [`downstream_relays`](Node::downstream_relays) /
///   [`upstream_publishers`](Node::upstream_publishers) /
///   [`downstream_publishers`](Node::downstream_publishers). There is no
///   manual connect/disconnect API — only construction, [`send`](Node::send),
///   [`shutdown`](Node::shutdown), and the read-only snapshot getters.
/// - a queryable record of received messages accessible via
///   [`received_messages`](Node::received_messages). The receive path is
///   **connection-gated**: a delivery enters the record only if the delivering
///   peer holds an Active upstream with the node for the message's topic, the
///   topic is subscribed (declared **and** a registered topic), the publisher
///   is authorized for that topic (or the topic is open), and the signature
///   verifies. Messages failing a check are silently dropped (an info-level
///   `message_dropped` event with a `cause`); a signature failure over an
///   otherwise-admissible Active upstream additionally **severs** that
///   connection (a warn-level `connection_severed`, no notice sent).
///
/// Teardown has two paths: [`shutdown`](Node::shutdown) (consuming, awaitable)
/// notifies every connection counterpart before releasing the node; a plain
/// drop is the abrupt, no-notice path.
pub struct Node {
    handle: NetworkHandle,
    // The node's full mutable state as one value (see `crate::state`). The
    // event loop is the sole event-driven writer; the public getters and
    // subscription mutators take the same lock. The verifier's canonical
    // owner is `NodeState`.
    state: Arc<Mutex<NodeState>>,
    events: EventQueue,
    event_loop: JoinHandle<()>,
    // Producer tasks the node owns (the network adapter, plus any attached via
    // `spawn_producer`); all aborted on drop.
    producers: Vec<JoinHandle<()>>,
    // What asks the node from another task holds a copy of this: the
    // requests to publish with their answers, and the status with its
    // watchers. The node's own methods of the same names go through it.
    requests: NodeHandle,
    // Whether the event loop has stopped by itself. Written once, by the
    // loop's task as it ends.
    stopped: watch::Sender<bool>,
    // Whether an operation of the recovery persistence other than a
    // cursor has failed since the node started. Written by the loop.
    persistence_degraded: Arc<AtomicBool>,
}

/// A handle on a node for whoever asks it something from a task of its
/// own: the connections of the local interface, each of which publishes,
/// reads the status and watches it while the node's owner keeps the
/// [`Node`].
///
/// A handle is made by [`Node::handle`] and can be cloned. It asks what
/// the node's methods of the same names ask, and is answered alike. It
/// does not keep the node running: when the node was shut down or
/// dropped, a request to publish is answered
/// [`PublishRejection::NodeStopped`], and the status and the queries
/// answer from the state the node left.
#[derive(Clone)]
pub struct NodeHandle {
    id: PeerId,
    // The node's state, for the getters to read.
    state: Arc<Mutex<NodeState>>,
    events: EventQueue,
    // The id the next request to publish is given. An id names one request
    // for the life of the node, whichever handle made it.
    next_request_id: Arc<AtomicU64>,
    // The requests to publish that wait for their answer. The event loop
    // answers them, and closes the list when it ends.
    publish_waiters: Arc<Mutex<PublishWaiters>>,
    // What the node last reported of itself to those who watch it. The
    // event loop refreshes it after a transition while somebody watches.
    status: Arc<StatusFeed>,
}

/// The requests to publish that wait for their answer, by request id.
#[derive(Default)]
struct PublishWaiters {
    /// Whether the event loop has ended. A request made from then on is
    /// answered at once, the loop being the only thing that would.
    stopped: bool,
    pending: BTreeMap<u64, oneshot::Sender<PublishOutcome>>,
}

/// Held by the event loop's task for as long as it runs, and dropped when
/// the task ends, however it ends.
///
/// The list of waiters is closed then, and every request still waiting
/// learns that the node stopped. If the task ends because the loop
/// panicked, or because it could not write where a stream it publishes on
/// stands ([`failed`](Self::failed)), the node stopped by itself, and
/// whoever awaits [`Node::stopped`] is told. A loop that ends because it
/// was asked to (the shutdown event) or because its task was cancelled
/// (the node was dropped, or the runtime ended) did not.
struct EndOfLoop {
    waiters: Arc<Mutex<PublishWaiters>>,
    stopped: watch::Sender<bool>,
    failed: bool,
}

impl EndOfLoop {
    /// The loop ends because an effect it had to execute failed.
    fn failed(&mut self) {
        self.failed = true;
    }
}

impl Drop for EndOfLoop {
    fn drop(&mut self) {
        {
            // A poisoned list is closed all the same: its waiters are let
            // go.
            let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
            waiters.stopped = true;
            waiters.pending.clear();
        }
        // This runs while the panic unwinds through the loop's task, or
        // after the loop left for a failed effect.
        if self.failed || std::thread::panicking() {
            self.stopped.send_replace(true);
        }
    }
}

/// The status the node's watchers hold, and what keeps it in step with the
/// state.
///
/// The value is never written while the state's lock is held: writing
/// waits for every watcher that has borrowed the value, and a watcher that
/// holds a borrow may be asking the node something, which takes the
/// state's lock. So the status is read under the state's lock, with the
/// number of events the state has applied, and offered to the watchers
/// after the lock is released. Two readings can then arrive out of their
/// order (the loop's and a new watcher's), and the count says which is the
/// later: an older reading never replaces a newer one.
struct StatusFeed {
    /// What the watchers hold.
    value: watch::Sender<Arc<CoreStatus>>,
    /// How many events the loop has applied. Written by the loop and read
    /// by everyone under the state's lock, so a reading of the state knows
    /// how many events it follows.
    applied: AtomicU64,
    /// The count the value held was read at. Read and written only while
    /// the value is being replaced, under the channel's own lock.
    held_at: AtomicU64,
}

impl StatusFeed {
    /// A feed whose watchers, when there are any, start from `status`.
    fn new(status: CoreStatus) -> Self {
        let (value, _) = watch::channel(Arc::new(status));
        Self {
            value,
            applied: AtomicU64::new(0),
            held_at: AtomicU64::new(0),
        }
    }

    /// The loop applied one more event. Called under the state's lock.
    fn count_event(&self) {
        self.applied.fetch_add(1, Ordering::Relaxed);
    }

    /// What `state` reports, with the number of events it follows. Called
    /// under the state's lock.
    fn read(&self, state: &NodeState) -> (u64, CoreStatus) {
        (self.applied.load(Ordering::Relaxed), state.status())
    }

    /// Make a reading the value the watchers hold, unless a later one is
    /// held already. The watchers are marked changed only if the status
    /// is another than the one held. Never called under the state's lock.
    fn offer(&self, (at, now): (u64, CoreStatus)) {
        self.value.send_if_modified(|held| {
            if at < self.held_at.load(Ordering::Relaxed) {
                return false;
            }
            self.held_at.store(at, Ordering::Relaxed);
            if **held == now {
                false
            } else {
                *held = Arc::new(now);
                true
            }
        });
    }
}

impl Node {
    /// Construct a node, registering on `network` under `self_id` and spawning
    /// its event loop, the network producer, the subscription-registry reader,
    /// and the topic-registry reader. A failed network registration returns the
    /// error before any background task is spawned.
    ///
    /// The node derives **all** of its registry state from two read-only watch
    /// streams (it is read-only toward both registries — it performs no writes):
    /// - `registry` ([`SubscriptionRegistry`]), node-keyed: its own entry
    ///   resolves its declared subscription set; other nodes' entries build the
    ///   per-topic candidate set ([`candidates`](Self::candidates)).
    /// - `topic_registry` ([`TopicRegistry`]), global: which topics are
    ///   legitimately registered and who may publish to each.
    ///
    /// A message is accepted only if its topic is in the node's effective
    /// subscription set (declared **and** registered, see
    /// [`subscriptions`](Self::subscriptions)), its publisher
    /// is authorized for the topic (or the topic is open), and its signature
    /// verifies. The node starts with empty derived state and converges as the
    /// cold-start bursts drain; topics do not come from config, and a node with
    /// no registry entries simply stays empty (no construction error).
    ///
    /// `genesis` is the public genesis nonce — the node's **initial epoch
    /// nonce** for the verifiable edge predicate (the epoch-0 stand-in for the
    /// chain-anchored beacon; an `Epoch` event replaces it).
    ///
    /// `verifier` checks each inbound message's signature; messages whose
    /// signature does not verify are dropped. `signer` is the node's signing
    /// identity — it signs the connection-control messages the node emits
    /// (`Request`/`Accepted`/`Terminated`/`Rejected`). `strategies` carries the
    /// four link seams: the relay selection/acceptance pair, plus the optional
    /// publisher pair (`None` disables publisher links). `fanout_strategy` is
    /// the fan-out policy consulted at the record point.
    ///
    /// Construction validates **identity/signer coherence before** registering
    /// on the network: if `self_id` does not match `signer`'s public key it
    /// returns [`NodeError::IdentityMismatch`] with no background activity
    /// started (a mismatch would make every control message the node emits
    /// verifiably invalid and silently dropped by its peers).
    ///
    /// Returns [`NodeError`] if the identity/signer check fails or network
    /// registration fails.
    // The parameter list is the specified construction contract: network +
    // signer + verifier + two registries + the strategy set + fan-out are
    // each a distinct collaborator, not incidental sprawl.
    #[allow(clippy::too_many_arguments)]
    pub async fn new<N: Network, R: SubscriptionRegistry, T: TopicRegistry>(
        self_id: PeerId,
        genesis: u64,
        network: Arc<N>,
        signer: Arc<dyn Signer>,
        verifier: Arc<dyn Verifier>,
        subscription_registry: Arc<R>,
        topic_registry: Arc<T>,
        strategies: NodeStrategies,
        fanout_strategy: Arc<dyn FanoutStrategy>,
    ) -> Result<Self, NodeError> {
        // Identity/signer coherence, checked before registration so a mismatch
        // leaks nothing — no handle, no tasks (FR-024).
        if *self_id.as_public_key() != signer.public_key() {
            return Err(NodeError::IdentityMismatch(self_id));
        }

        // Registration precedes the spawns so nothing leaks on the error
        // path (FR-016).
        let handle = network.register(self_id).await?;
        let node_id = handle.id().clone();

        // The node starts with an empty subscription set and derives it — and
        // its candidate sets — by folding the subscription-registry `watch` stream (ADR
        // 0013/0014).
        let state = NodeState::new(
            node_id.clone(),
            BTreeSet::new(),
            genesis,
            verifier,
            signer,
            strategies,
            fanout_strategy,
        );
        // What the node tells its application goes to a sink, in the order
        // the transition emitted it. A node built here is in the prototype
        // profile, which tells nothing: its sink takes a notification and
        // keeps none.
        let mut node = Self::start(
            handle,
            state,
            Arc::new(DiscardNotifications),
            Box::new(NoPersistence),
        );

        // The second node-owned producer, a named async fn handed to
        // `spawn_producer` and aborted on drop like the network mailbox:
        // the registry indexer. The indexer is a *single* reader that follows both
        // registry watches — the one chain follower a realistic deployment runs
        // (ADR 0020, 2026-06-18). Owning both registry `Arc`s, it keeps the
        // watches live for the node's lifetime.
        //
        // Cold-start ordering is intrinsic to the single reader (ADR 0020): it
        // folds the topic snapshot before the membership snapshot, so a
        // membership topic is evaluated against an already-warm registered set
        // (strict drop is correct with no cross-stream ordering primitive). Once
        // both snapshots are folded it pushes one `Synced` — the single
        // readiness signal that transitions the node to `Synced` and dials.
        node.spawn_producer(move |queue| {
            registry_indexer_loop(queue, subscription_registry, topic_registry, node_id)
        });

        // Autonomous establishment is **event-driven**, not timer-driven: the
        // indexer pushes `Synced` once both registry snapshots are folded, so the
        // node dials when its membership view has converged. No wall-clock setup
        // timer is armed (ADR 0020 supersedes 0018's timer).
        Ok(node)
    }

    /// Construct a node of the CIP profile from `parts`: the reference
    /// implementation's node, which speaks the CIP's bytes with Ed25519
    /// keys, takes its topics, its members and its epochs from the chain,
    /// and keeps a message store.
    ///
    /// The node registers on the network of the parts and spawns its event
    /// loop and the network producer, and nothing else. In particular it
    /// reads no registry: a node built here ignores the registry streams
    /// [`Node::new`] follows. It is in no epoch, subscribes to nothing and
    /// holds no link until it installs its first epoch, and what feeds it
    /// its epochs is attached by the caller, with
    /// [`spawn_producer`](Self::spawn_producer):
    ///
    /// - [`slot_ticker`](crate::epoch::slot_ticker), which tells it the
    ///   slot, and
    /// - [`follower_loop`](crate::chain::follower_loop), which reads the
    ///   chain and hands it the inputs of each epoch, what the chain has
    ///   confirmed since, and how the reading goes.
    ///
    /// Until both run the node takes no part. From then on
    /// [`epoch_status`](Self::epoch_status) says where it stands.
    ///
    /// # Errors
    ///
    /// Everything is checked before the node registers on the network, so
    /// a refusal leaves nothing behind: no registration and no task.
    ///
    /// - [`NodeError::IdentityMismatch`]: the signer's key is not the
    ///   node's identity.
    /// - [`NodeError::StrategyIdentityMismatch`]: the selection or the
    ///   acceptance was built for another identity than the node's.
    /// - [`NodeError::Profile`]: the strategies, the identity, the
    ///   recovery settings or a publisher key are not ones the CIP profile
    ///   takes (the relay links are not symmetric, there are publisher
    ///   links, the identity or a publisher key the node is to sign with
    ///   is not a valid Ed25519 key, a recovery setting is out of bounds).
    /// - [`NodeError::SignerNotEd25519`]: the signer's signature does not
    ///   verify as an Ed25519 signature of the node's identity key.
    /// - [`NodeError::LocalSignerNotEd25519`]: the signature of a signer
    ///   of a publisher key does not verify as an Ed25519 signature of
    ///   that key.
    /// - [`NodeError::VerifierNotEd25519`]: the verifier does not verify
    ///   Ed25519 signatures: it refuses a valid one or takes one over
    ///   other bytes.
    /// - [`NodeError::Network`]: the registration on the network failed.
    pub async fn from_parts<N: Network>(parts: NodeParts<N>) -> Result<Self, NodeError> {
        let NodeParts {
            profile,
            self_id,
            network,
            signer,
            verifier,
            strategies,
            fanout_strategy,
            epoch,
            recovery,
            population,
            local_signers,
            scheme_verifiers,
            notifications,
            persistence,
            restored,
        } = parts;

        // As in `new`: a signer of another key would make every message the
        // node emits one its peers drop.
        if *self_id.as_public_key() != signer.public_key() {
            return Err(NodeError::IdentityMismatch(self_id));
        }
        // The selection and the acceptance each hold the identity they
        // were built for, and gate an edge and draw the picks with it.
        // Built for another node's, they would ask for links and admit
        // them by that node's gate, which no peer's check of this node's
        // key agrees with.
        let of_another = [
            strategies.relay_connection.built_for(),
            strategies.relay_acceptance.built_for(),
        ]
        .into_iter()
        .flatten()
        .any(|built_for| *built_for != self_id);
        if of_another {
            return Err(NodeError::StrategyIdentityMismatch(self_id));
        }
        // The state is built in the prototype configuration and put in the
        // CIP profile at once, before any event reaches it: the one way
        // there is.
        let state = NodeState::new(
            self_id.clone(),
            BTreeSet::new(),
            0,
            Arc::clone(&verifier),
            Arc::clone(&signer),
            strategies,
            fanout_strategy,
        )
        .into_cip(CipParts {
            profile,
            epoch,
            recovery,
            population,
            local_signers: local_signers.clone(),
            verifiers: scheme_verifiers.clone(),
            restored,
        })?;
        // The state has checked that the identity is an Ed25519 key. That
        // the signer signs with it, and that the verifier verifies such
        // signatures, is checked here: with any other pair the node would
        // speak the CIP's messages over signatures that prove nothing.
        if !signs_ed25519(signer.as_ref(), &self_id, &profile) {
            return Err(NodeError::SignerNotEd25519);
        }
        // The same of each publisher key the node is to sign with: a
        // publication under a key whose signer signs otherwise would be
        // refused by the node itself, every time.
        for local in &local_signers {
            let key = local.public_key();
            match local.scheme() {
                SignatureScheme::Ed25519 => {
                    if !signs_ed25519_as(local.as_ref(), &key, &self_id, &profile) {
                        return Err(NodeError::LocalSignerNotEd25519(key));
                    }
                }
                // The state has checked that the node verifies the scheme.
                // One signature is made, which takes a fraction of a
                // second, on a thread that may block, and verified as
                // every message of the key is. A signer that panics signs
                // nothing.
                scheme @ SignatureScheme::SlhDsaSha2_128s => {
                    let verifier = scheme_verifiers
                        .iter()
                        .find(|(of, _)| *of == scheme)
                        .map(|(_, verifier)| Arc::clone(verifier));
                    let (signer, of) = (Arc::clone(local), key.clone());
                    let signs = tokio::task::spawn_blocking(move || {
                        let probe = crate::cip::tags::SIGNER_PROBE_V1;
                        verifier.is_some_and(|verifier| {
                            verifier.verify(&of, probe, &signer.sign(probe)).is_ok()
                        })
                    })
                    .await
                    .unwrap_or(false);
                    if !signs {
                        return Err(NodeError::LocalSignerNotOfItsScheme { key, scheme });
                    }
                }
            }
        }
        if !verifies_ed25519(verifier.as_ref()) {
            return Err(NodeError::VerifierNotEd25519);
        }

        let handle = network.register(self_id).await?;
        Ok(Self::start(handle, state, notifications, persistence))
    }

    /// Start a node over `state`, registered as `handle`: spawn the event
    /// loop, which hands what the node tells its application to
    /// `notifications` and what it makes durable to `persistence`, and the
    /// producer that reads the network. Shared by the two constructors; a
    /// constructor attaches what else feeds its node.
    fn start(
        mut handle: NetworkHandle,
        state: NodeState,
        notifications: Arc<dyn NotificationSink>,
        mut persistence: Box<dyn RecoveryPersistence>,
    ) -> Self {
        let rx = handle.take_receiver();
        // The effect executor needs the network send half and the node's own
        // id inside the loop task (to stamp outbound frames as `from`).
        let sender = handle.sender();
        let loop_self_id = handle.id().clone();
        // The bound on what the network's readers deliver ahead of the
        // loop, for a network that has one.
        let inbound_window = handle.inbound_window();

        // What the node reports of itself before its first event. Nobody
        // watches yet; `watch_status` refreshes the value as it subscribes.
        let status = Arc::new(StatusFeed::new(state.status()));
        let status_for_task = Arc::clone(&status);
        let (stopped, _) = watch::channel(false);
        let stopped_for_task = stopped.clone();
        let persistence_degraded = Arc::new(AtomicBool::new(false));
        let degraded_for_task = Arc::clone(&persistence_degraded);

        let state: Arc<Mutex<NodeState>> = Arc::new(Mutex::new(state));
        let state_for_task = Arc::clone(&state);
        // The network asks the state itself, under its lock, whom a
        // session has a use with and whom the node holds links with.
        sender.attach_session_policy(Arc::new(StatePolicy(Arc::clone(&state))));

        let publish_waiters = Arc::new(Mutex::new(PublishWaiters::default()));
        let waiters_for_task = Arc::clone(&publish_waiters);

        let (events, mut event_rx) = EventQueue::channel();
        // What a signature made off the loop's task comes back through. A
        // weak handle: the loop does not keep its own queue open.
        let loop_events = events.downgrade();

        // The single consumer: drain the event queue and run each event in
        // arrival order through the pure transition, then execute whatever
        // effects it returns. New event variants get their handling in
        // `state::apply`, not here. The state lock is held only across `apply`
        // and released before effects execute — effects do I/O (`await`) and
        // must not run under the lock.
        let event_loop = tokio::spawn(async move {
            // Dropped when this task ends, however it ends: from then on
            // nothing answers a request to publish, and the requests that
            // wait are told so.
            let mut end_of_loop = EndOfLoop {
                waiters: Arc::clone(&waiters_for_task),
                stopped: stopped_for_task,
                failed: false,
            };
            while let Some(queued) = event_rx.recv().await {
                // A resource of the shell, read off the queue's own mark
                // and not off the event: a frame the network delivered
                // holds a place in the network's window until it has been
                // applied. A message event that anything else put on the
                // queue took no place and gives none back.
                let holds_a_place = queued.is_delivered_frame();
                let event = queued.into_event();
                // ADR 0019 carve-out: the loop inspects the event kind only to
                // know when to stop — the event's *handling* (clear + notices)
                // still lives in `state::apply`. After executing a Shutdown
                // event's effects (the Terminated notices), the loop breaks;
                // that termination is the signal `shutdown` awaits, guaranteeing
                // the notices were handed to the network first.
                let is_shutdown = matches!(event, Event::Shutdown);
                let (effects, reading) = {
                    let mut guard = state_for_task
                        .lock()
                        .expect("event loop: state mutex poisoned");
                    let effects = apply(&mut guard, event);
                    status_for_task.count_event();
                    // Read under the lock, so that what a watcher sees is
                    // the state some transition left. Nothing is computed
                    // while nobody watches.
                    let reading = (status_for_task.value.receiver_count() > 0)
                        .then(|| status_for_task.read(&guard));
                    (effects, reading)
                };
                // Offered with the lock released: a watcher that holds
                // the value it borrowed delays this, and nothing that
                // asks the node meanwhile.
                if let Some(reading) = reading {
                    status_for_task.offer(reading);
                }
                // Once for each delivered frame, after the transition and
                // before its effects: the frame held its place while it
                // was applied.
                if holds_a_place {
                    if let Some(window) = &inbound_window {
                        window.release_one();
                    }
                }
                let mut failed = false;
                for effect in effects {
                    let flow = execute_effect(
                        &Executor {
                            sender: &sender,
                            self_id: &loop_self_id,
                            notifications: notifications.as_ref(),
                            publish_waiters: &waiters_for_task,
                            persistence_degraded: &degraded_for_task,
                            events: &loop_events,
                        },
                        persistence.as_mut(),
                        effect,
                    )
                    .await;
                    // The rest of the batch is not executed: nothing of a
                    // publication whose cursor is not durable goes out.
                    if flow.is_break() {
                        failed = true;
                        break;
                    }
                }
                if failed {
                    end_of_loop.failed();
                    break;
                }
                if is_shutdown {
                    break;
                }
            }
        });

        let requests = NodeHandle {
            id: handle.id().clone(),
            state: Arc::clone(&state),
            events: events.clone(),
            next_request_id: Arc::new(AtomicU64::new(0)),
            publish_waiters,
            status,
        };
        let mut node = Self {
            handle,
            state,
            events,
            event_loop,
            producers: Vec::new(),
            requests,
            stopped,
            persistence_degraded,
        };
        // The first node-owned producer, a named async fn handed to
        // `spawn_producer` and aborted on drop: the network mailbox.
        node.spawn_producer(move |queue| network_mailbox_loop(queue, rx));
        node
    }

    /// Return a cloneable handle for pushing [`Event`]s onto this node's event
    /// queue.
    ///
    /// Intended for ad-hoc injection and integration tests. Long-lived
    /// producers should be attached via [`spawn_producer`](Self::spawn_producer)
    /// so the node owns and tears down their task.
    #[must_use]
    pub fn events(&self) -> EventQueue {
        self.events.clone()
    }

    /// Attach a node-owned producer task.
    ///
    /// `producer` receives a clone of this node's [`EventQueue`] and runs until
    /// the node is dropped, at which point its task is aborted. The network
    /// adapter is registered this way at construction; later features attach a
    /// registry reader and per-connection receive loops identically.
    pub fn spawn_producer<F, Fut>(&mut self, producer: F)
    where
        F: FnOnce(EventQueue) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.producers
            .push(tokio::spawn(producer(self.events.clone())));
    }

    /// Dispatch `message` to the peer registered under `to`.
    ///
    /// Resolves once the network has accepted the message for delivery; the
    /// recipient may surface it via [`received_messages`](Self::received_messages)
    /// subsequently if the message's topic is in the recipient's subscription
    /// set at receive time. Sending to an unregistered id is silently
    /// dropped (with a warn-level log entry); senders never observe a
    /// synchronous error for that case. Sending is decoupled from the
    /// sender's own subscription set — a node may emit on a topic it is
    /// not itself subscribed to.
    pub async fn send(&self, to: &PeerId, message: Message) -> Result<(), NodeError> {
        self.handle.send(to, message).await.map_err(NodeError::from)
    }

    /// Publish a message that originates on this node — fire-and-forget.
    ///
    /// Enqueues the message for the node's event loop and returns immediately;
    /// validation and fan-out happen later in the loop, so there is no
    /// synchronous verdict. An accepted publish is recorded with a local origin
    /// (observable via [`received_messages`](Self::received_messages)) and
    /// forwarded to the node's downstream peers on the message's topic; a
    /// publish that fails a check (the topic is not in the node's subscriptions,
    /// is not registered, the publisher is not authorized, or the signature does
    /// not verify) is silently dropped (an info-level `message_dropped` event).
    ///
    /// The publisher carried in `message` need not be this node — a validly
    /// signed, authorized message from any publisher is accepted (proxy /
    /// injection). The message must already be signed; the node mints nothing.
    ///
    /// Duplicate suppression spans both the publish and receive paths: a message
    /// whose content this node has already accepted — including one it published
    /// itself, then had relayed back — is dropped with no second record and no
    /// re-forward, so forwarding terminates in cyclic topologies.
    pub fn publish(&self, message: SignedMessage) {
        self.events.push(Event::Publish(message));
    }

    /// Sign `payload` as a publication on `topic` and publish it. The
    /// future resolves with what became of the request.
    ///
    /// For a node of the CIP profile. The message is signed with the key
    /// `publisher` names, which is one the node was given a signer for
    /// ([`NodeParts::local_signers`]), or with the node's identity key if
    /// it names none. The node gives the message its sequence number and
    /// the hash of the publication before it, and states the time of the
    /// system clock as the publication time.
    ///
    /// The answer is [`PublishOutcome::Accepted`] once the node has
    /// accepted the message and handed it to the network for each peer it
    /// holds a link with on the topic. A request that is refused changes
    /// nothing, and the answer says why ([`PublishRejection`]): the
    /// payload is above the limit, the node is in no dissemination epoch,
    /// the key may not publish on the topic, and so on. A node of the
    /// prototype
    /// profile refuses every request
    /// ([`PublishRejection::UnsupportedProfile`]); its way to publish is
    /// [`publish`](Self::publish).
    ///
    /// The request is made when this is called, not when the future is
    /// first polled, and requests are answered in the order they were
    /// made, except that a publication under a key whose signatures take
    /// long to make is answered once its signature is made: requests made
    /// after it may be answered first. A request the event loop no longer takes, because the node
    /// shut down, resolves with [`PublishRejection::NodeStopped`].
    pub fn publish_local(
        &self,
        topic: TopicId,
        publisher: Option<PublicKey>,
        payload: Arc<[u8]>,
    ) -> impl Future<Output = PublishOutcome> + Send + 'static {
        self.requests.publish_local(topic, publisher, payload)
    }

    /// Publish `message`, which is signed already. The future resolves
    /// with what became of the request.
    ///
    /// For a node of the CIP profile. The publisher need not be this
    /// node: a message any publisher of the topic signed is taken. The
    /// node checks it as it checks every message, its signature included.
    /// The answer is [`PublishOutcome::Accepted`] as for
    /// [`publish_local`](Self::publish_local),
    /// [`PublishOutcome::Duplicate`] if the node had accepted exactly this
    /// message before, and otherwise the reason it was refused.
    ///
    /// The request is made when this is called, as with
    /// [`publish_local`](Self::publish_local).
    pub fn publish_signed(
        &self,
        message: SignedMessage,
    ) -> impl Future<Output = PublishOutcome> + Send + 'static {
        self.requests.publish_signed(message)
    }

    /// A handle on this node for a task that asks it things while the
    /// node's owner keeps the node: see [`NodeHandle`].
    #[must_use]
    pub fn handle(&self) -> NodeHandle {
        self.requests.clone()
    }

    /// The state, for a getter to read.
    ///
    /// The lock is poisoned once a thread has panicked while it held it.
    /// The getters read the state all the same. An event loop that
    /// panics inside a transition does so with the lock held; the node
    /// has stopped then ([`stopped`](Self::stopped)), and whoever asks it
    /// something before the process ends is answered and not made to
    /// panic as well. What a getter reads then is the state as that
    /// transition left it, which it may have changed in part.
    fn read_state(&self) -> MutexGuard<'_, NodeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the node reports of itself now: where it stands with respect
    /// to its dissemination epochs, the topics it is a member of with
    /// their members, links and admissions, the publisher keys the chain
    /// tip has revoked, and the counters of its recovery state.
    #[must_use]
    pub fn status(&self) -> CoreStatus {
        self.requests.status()
    }

    /// A receiver of what the node reports of itself. It holds what
    /// [`status`](Self::status) returns now, and is marked changed after
    /// every event that leaves the node reporting something else, and
    /// after no other. A watcher that reads less often than the status
    /// changes sees the latest value, not each one.
    ///
    /// The status is computed after each event for as long as a receiver
    /// exists, and not otherwise.
    ///
    /// A watcher keeps what it borrows from the receiver for a moment
    /// only, or clones it out. While a borrow is held the node cannot
    /// hand its watchers a new status: its event loop waits with the next
    /// one, and applies no further event until the borrow is dropped. The
    /// node's getters answer all the same. This method is the exception:
    /// called while the caller itself holds a borrow, it never returns.
    #[must_use]
    pub fn watch_status(&self) -> watch::Receiver<Arc<CoreStatus>> {
        self.requests.watch_status()
    }

    /// Resolves when the node's event loop has stopped by itself: it was
    /// not asked to, and the node no longer applies an event or answers a
    /// request. Whoever runs the node ends the process then.
    ///
    /// The one way a loop stops by itself is a panic in it. A node that
    /// was shut down ([`shutdown`](Self::shutdown)) or dropped did not
    /// stop by itself, and the future of such a node never resolves.
    ///
    /// The getters of a node that stopped still answer, and so does
    /// [`watch_status`](Self::watch_status), wherever in the loop the
    /// panic was. If it was inside a transition, they report the state as
    /// that transition left it, and the event it was applying may be
    /// applied in part. That state shows where the node stood when it
    /// stopped; it is not one to continue from.
    pub fn stopped(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut stopped = self.stopped.subscribe();
        async move {
            // An error says that the node and its loop are gone and the
            // loop never stopped by itself: nothing is left to wait for.
            let gone = stopped.wait_for(|stopped| *stopped).await.is_err();
            if gone {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Whether a write of the recovery persistence other than the place
    /// of a stream the node publishes on has failed since the node
    /// started: a snapshot of its tracks, a body, the removal of old
    /// bodies or the evidence of two contents. The node went on; what it
    /// keeps may be older than what it knows. It stays so until the node
    /// is restarted.
    #[must_use]
    pub fn persistence_degraded(&self) -> bool {
        self.persistence_degraded.load(Ordering::Acquire)
    }

    /// The flag [`persistence_degraded`](Self::persistence_degraded)
    /// reads, for the shell's status.
    pub(crate) fn persistence_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.persistence_degraded)
    }

    /// Return this node's identifier.
    #[must_use]
    pub fn id(&self) -> &PeerId {
        self.handle.id()
    }

    /// Return the candidate peers for `topic` — the topic-derived membership
    /// the node folded from the subscription registry, with the node's own id
    /// excluded. Order is unspecified; empty if the topic has no members.
    ///
    /// The candidate set is what the selection strategies draw from.
    #[must_use]
    pub fn candidates(&self, topic: &TopicId) -> Vec<PeerId> {
        self.read_state().candidates_snapshot(topic)
    }

    /// Return a snapshot of every delivery observed by this node so far,
    /// in receive order.
    ///
    /// The returned `Vec` is a clone of the node's internal record — it is
    /// stable for the caller and unaffected by subsequent receptions. This
    /// is the observability surface acceptance tests assert against. Each
    /// [`ReceivedDelivery`] carries an [`Origin`](crate::Origin) distinguishing a
    /// message this node published ([`Local`](crate::Origin::Local)) from one a
    /// peer forwarded ([`Peer`](crate::Origin::Peer)); the publisher identity is
    /// inside the message itself, independent of origin.
    #[must_use]
    pub fn received_messages(&self) -> Vec<ReceivedDelivery> {
        self.read_state().received_snapshot()
    }

    /// Return a snapshot of this node's subscription set — the topics it
    /// actually accepts messages on (the accept-filter).
    ///
    /// This is the topics the node both **declared** (its own subscription-list
    /// entry, folded from the subscription-registry `watch` stream) **and** that
    /// are **registered** (legitimate) in the topic registry — i.e. the
    /// intersection. A declared topic that is not a registered topic is excluded
    /// (the node drops traffic on it). The node holds no API to mutate this; it
    /// is derived from the two registry streams, and later updates on either
    /// stream may supersede the snapshot. Entry order is unspecified.
    #[must_use]
    pub fn subscriptions(&self) -> Vec<TopicId> {
        self.read_state().subscriptions_snapshot()
    }

    /// Whether the node has **synced** — both registry snapshots have been
    /// applied, so it is at/near the chain tip and has begun establishing
    /// connections (ADR 0020). `false` while still replaying the registries at
    /// startup. The observable `Syncing`/`Synced` lifecycle mode.
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.read_state().is_synced()
    }

    /// What a node of the CIP profile reports of its epoch: where it
    /// stands (in no epoch yet, in one, keeping one that ended, stopped),
    /// the index, the slots and the snapshot digest of the epoch it
    /// installed last, the last slot its clock told it, and how its chain
    /// reader is doing. Two nodes in the same epoch report the same digest.
    ///
    /// A node of the prototype profile reports that it is idle and in no
    /// epoch: its epoch is a nonce, not an installed one.
    #[must_use]
    pub fn epoch_status(&self) -> EpochStatus {
        self.read_state().epoch_status()
    }

    /// The dissemination epoch the node is in, with its randomness, if it
    /// is in one.
    ///
    /// A node of the CIP profile is in an epoch from its first install,
    /// while that epoch runs or its topology is kept; before that, and
    /// while it is stopped, it is in none. A node of the prototype profile
    /// is always in the epoch of its epoch nonce, at index zero.
    #[must_use]
    pub fn epoch_context(&self) -> Option<EpochContext> {
        self.read_state().epoch_context().copied()
    }

    /// Whether `topic` is **registered** (a legitimate topic) in the node's
    /// folded view of the topic registry. The topic-governance counterpart to
    /// [`subscriptions`](Self::subscriptions): a topic the node is a member of
    /// is only *effective* once it is also registered here (the cross-registry
    /// invariant), so this distinguishes "not a member" from "member of an
    /// unregistered topic". Derived from the topic-registry `watch` stream; a
    /// later update may supersede the answer.
    #[must_use]
    pub fn is_registered(&self, topic: &TopicId) -> bool {
        self.read_state().is_registered(topic)
    }

    /// Return a snapshot of this node's **relay upstream** links — the
    /// `(peer, topic, state)` triples it dialed as message sources, each
    /// either [`AwaitingAccept`](crate::LinkState::AwaitingAccept) or
    /// [`Active`](crate::LinkState::Active).
    ///
    /// A stable clone of the node's record, unaffected by subsequent events;
    /// entry order is unspecified. Pending (`AwaitingAccept`) entries are a
    /// visible diagnostic — a request awaiting an answer that may never come.
    #[must_use]
    pub fn upstream_relays(&self) -> Vec<(PeerId, TopicId, LinkState)> {
        self.read_state().upstream_relays()
    }

    /// Return a snapshot of this node's **relay downstream** links — the
    /// `(peer, topic)` pairs it accepted as fan-out destinations.
    ///
    /// A stable clone of the node's record, unaffected by subsequent events;
    /// entry order is unspecified.
    #[must_use]
    pub fn downstream_relays(&self) -> Vec<(PeerId, TopicId)> {
        self.read_state().downstream_relays()
    }

    /// Return a snapshot of this node's **publisher upstream** links — the
    /// `(peer, topic)` pairs whose inbound initiation links it accepted.
    ///
    /// A stable clone of the node's record, unaffected by subsequent events;
    /// entry order is unspecified.
    #[must_use]
    pub fn upstream_publishers(&self) -> Vec<(PeerId, TopicId)> {
        self.read_state().upstream_publishers()
    }

    /// Return a snapshot of this node's **publisher downstream** links — the
    /// `(peer, topic, state)` triples it dialed as standing targets for its
    /// own publications.
    ///
    /// A stable clone of the node's record, unaffected by subsequent events;
    /// entry order is unspecified.
    #[must_use]
    pub fn downstream_publishers(&self) -> Vec<(PeerId, TopicId, LinkState)> {
        self.read_state().downstream_publishers()
    }

    /// Gracefully shut the node down: drain any already-queued events, send one
    /// `Terminated` notice per held connection (both roles, any state), then
    /// release the node. Consuming `self` makes use-after-shutdown
    /// unrepresentable.
    ///
    /// Resolves only after the notices have been handed to the network and
    /// the network has had its time to write them: it pushes a `Shutdown`
    /// event and awaits the event loop's completion (the loop breaks once
    /// that event's effects have executed), then has the network write what
    /// waits on its sessions and close them. A network of sessions gives
    /// that a bounded time, and a peer that does not read is left when it
    /// has passed. Plain [`drop`](Drop) without calling this remains the
    /// abrupt, no-notice path — counterparts keep stale entries, which
    /// admit nothing and are re-confirmed idempotently if the node returns.
    pub async fn shutdown(mut self) {
        self.events.push(Event::Shutdown);
        // `JoinHandle` is `Unpin`; await by reference (the node has a `Drop`
        // impl, so the handle cannot be moved out). A join error means the loop
        // task panicked or was aborted — log and proceed to drop.
        if let Err(error) = (&mut self.event_loop).await {
            tracing::warn!(
                target: "pubsub_node::node",
                %error,
                "event loop did not complete cleanly during shutdown",
            );
        }
        // The loop has handed its last message to the network: what waits
        // there is written, and each peer is told that the node closes.
        self.handle.sender().flush_and_close().await;
        // `self` drops here: `Drop` aborts the producers (and the
        // already-finished loop, a no-op).
    }
}

impl NodeHandle {
    /// The node's identifier.
    #[must_use]
    pub fn id(&self) -> &PeerId {
        &self.id
    }

    /// As [`Node::publish_local`].
    pub fn publish_local(
        &self,
        topic: TopicId,
        publisher: Option<PublicKey>,
        payload: Arc<[u8]>,
    ) -> impl Future<Output = PublishOutcome> + Send + 'static {
        self.request_publication(|request_id| Event::PublishLocal {
            request_id,
            topic,
            publisher,
            payload,
            timestamp: Timestamp::now(),
        })
    }

    /// As [`Node::publish_signed`].
    pub fn publish_signed(
        &self,
        message: SignedMessage,
    ) -> impl Future<Output = PublishOutcome> + Send + 'static {
        self.request_publication(|request_id| Event::PublishSigned {
            request_id,
            message,
        })
    }

    /// Put a request to publish on the event queue under a new id, and
    /// give the future of its answer. `event` builds the request's event
    /// from the id.
    fn request_publication(
        &self,
        event: impl FnOnce(u64) -> Event,
    ) -> impl Future<Output = PublishOutcome> + Send + 'static {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let (answer, answered) = oneshot::channel();
        // The waiter is listed before the event is queued, so the answer
        // finds it. Once the loop has ended nothing is listed or queued,
        // and the sending half is dropped here: the future below resolves
        // at once.
        let listed = {
            // The list is a map and a flag, and nothing panics while it
            // is held. Were it poisoned all the same, it is read as it
            // is: whoever asks is answered and not made to panic.
            let mut waiters = self
                .publish_waiters
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if waiters.stopped {
                false
            } else {
                waiters.pending.insert(request_id, answer);
                true
            }
        };
        if listed {
            self.events.push(event(request_id));
        }
        async move {
            answered
                .await
                .unwrap_or(PublishOutcome::Rejected(PublishRejection::NodeStopped))
        }
    }

    /// The state, for a getter to read: see [`Node::read_state`].
    fn read_state(&self) -> MutexGuard<'_, NodeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// As [`Node::status`].
    #[must_use]
    pub fn status(&self) -> CoreStatus {
        self.read_state().status()
    }

    /// As [`Node::watch_status`].
    #[must_use]
    pub fn watch_status(&self) -> watch::Receiver<Arc<CoreStatus>> {
        // The receiver first: from here on the loop refreshes the value
        // after every event, so no change after the reading below is
        // missed. Then the status of this moment, read under the state's
        // lock and offered with the lock released, as the loop does.
        let mut receiver = self.status.value.subscribe();
        let reading = {
            let state = self.read_state();
            self.status.read(&state)
        };
        self.status.offer(reading);
        // What the receiver holds now is where it starts from.
        receiver.mark_unchanged();
        receiver
    }

    /// The missing ranges of the stream of `publisher` on `topic`, in
    /// ascending order: what the node's requests for ranges go by. Empty
    /// for a stream the node does not track, and for a node of the
    /// prototype profile.
    ///
    /// An entry says whether the application was told of the range, and
    /// how the last pass of requests for it ended, if one failed.
    #[must_use]
    pub fn gap_report(&self, topic: &TopicId, publisher: &PublicKey) -> Vec<GapEntry> {
        self.read_state().gap_report(&stream_of(topic, publisher))
    }

    /// The two messages the node holds at `sequence` of the stream of
    /// `publisher` on `topic`, in the order it accepted them, if it holds
    /// two: what shows that the publisher signed two contents for one
    /// sequence number. `None` once either has left the store.
    #[must_use]
    pub fn equivocation(
        &self,
        topic: &TopicId,
        publisher: &PublicKey,
        sequence: u64,
    ) -> Option<EquivocationEvidence> {
        self.read_state()
            .equivocation(&stream_of(topic, publisher), sequence)
    }

    /// The messages the node holds of the stream of `publisher` on
    /// `topic` at the sequence numbers of `range`, in ascending order of
    /// their sequence numbers, the two of one number in the order the
    /// node accepted them.
    ///
    /// The page ends before the sequence number whose messages would make
    /// it longer than `max_messages` or carry more than `max_payload_bytes`
    /// of payload, and holds those of one sequence number at the least.
    /// [`RetainedPage::next`] then names the sequence number to ask from.
    #[must_use]
    pub fn retained_messages(
        &self,
        topic: &TopicId,
        publisher: &PublicKey,
        range: SeqRange,
        max_messages: usize,
        max_payload_bytes: usize,
    ) -> RetainedPage {
        self.read_state().retained_messages(
            &stream_of(topic, publisher),
            range,
            max_messages,
            max_payload_bytes,
        )
    }
}

/// The stream of `publisher` on `topic`.
fn stream_of(topic: &TopicId, publisher: &PublicKey) -> StreamKey {
    StreamKey {
        topic: topic.clone(),
        publisher: publisher.clone().into(),
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.event_loop.abort();
        for producer in &self.producers {
            producer.abort();
        }
    }
}

/// The node's answers to its network about its peers
/// ([`SessionPolicy`]), read from the node's state under its lock: what
/// the network is told is what the last transition left, not a copy made
/// at some earlier time.
///
/// The network asks from its own tasks and never while it holds a lock of
/// its own, and the event loop holds the state's lock across a transition
/// and not across what it then asks of the network, so neither waits on
/// the other for longer than a transition takes.
struct StatePolicy(Arc<Mutex<NodeState>>);

impl StatePolicy {
    /// The state, also after a transition panicked with the lock held:
    /// the node has stopped then, and the network is answered from the
    /// state as that transition left it until the process ends.
    fn state(&self) -> MutexGuard<'_, NodeState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SessionPolicy for StatePolicy {
    fn admissible(&self, peer: &PeerId) -> bool {
        self.state().session_admissible(peer)
    }

    fn linked(&self) -> BTreeSet<PeerId> {
        self.state().linked_peers()
    }

    fn topic_flow(&self, topic: &TopicId) -> Option<TopicFlow> {
        self.state().topic_flow(topic)
    }

    fn session_flow(&self, peer: &PeerId) -> Option<SessionFlow> {
        self.state().session_flow(peer)
    }
}

/// What a node of the CIP profile is built from ([`Node::from_parts`]).
///
/// The parts are checked together when the node is built, and a set that
/// does not make a node of the CIP profile is refused: there is no node
/// that speaks the CIP's bytes with some of them missing or of the
/// prototype's kind.
pub struct NodeParts<N: Network> {
    /// What the profile is bound to: the deployment.
    pub profile: CipProfile,
    /// The node's identity: a valid Ed25519 public key.
    pub self_id: PeerId,
    /// The network the node registers on.
    pub network: Arc<N>,
    /// The node's signing identity: the Ed25519 signer of the key
    /// `self_id` is ([`Ed25519Signer`](crate::Ed25519Signer)).
    pub signer: Arc<dyn Signer>,
    /// What checks every signature the node receives: a verifier of
    /// Ed25519 signatures, the crate's ([`Ed25519Verifier`]) or one that
    /// wraps it.
    pub verifier: Arc<dyn Verifier>,
    /// The link strategies: symmetric relay links and no publisher links,
    /// with an acceptance that counts admissions as it grants them, built
    /// for `self_id` ([`NodeStrategies::cip`]).
    pub strategies: NodeStrategies,
    /// The fan-out policy consulted when a message is accepted.
    pub fanout_strategy: Arc<dyn FanoutStrategy>,
    /// The settings of the epoch engine: what the node does when its
    /// epoch has ended and it has no later one, and how often it asks for
    /// links again. Every value is taken.
    ///
    /// While the node keeps an ended epoch and the chain reader can read
    /// the chain, the reader goes on telling it what the chain revokes,
    /// however long the hold is. A reader that cannot read the chain, or
    /// one that has ended, tells it nothing: the node then goes on with
    /// the publication policies it knew last until the hold is spent.
    /// `max_hold_epochs` is the only limit on that time, and `u64::MAX`
    /// is none.
    pub epoch: EpochConfig,
    /// The settings of recovery: the bounds of the message store among
    /// them.
    ///
    /// Under [`DeliveryRecord::Both`](crate::DeliveryRecord::Both), the
    /// default, the node also keeps every message it accepts in the list
    /// [`Node::received_messages`] returns, for as long as it runs. Nothing
    /// bounds that list, and the bounds of the store do not reach it. That
    /// is for tests and tools that read the list. A node on a network sets
    /// [`DeliveryRecord::NotificationsOnly`](crate::DeliveryRecord::NotificationsOnly)
    /// and reads what it accepts from `notifications`.
    pub recovery: RecoveryConfig,
    /// Where the node tells its application what it accepted and what
    /// became of its streams. Called from the node's event loop, in the
    /// order the node decided.
    pub notifications: Arc<dyn NotificationSink>,
    /// The topic populations the deployment's profile was computed for.
    /// The node's status says of each topic whether its population is
    /// among them ([`PopulationRange::ANY`] if the deployment states no
    /// range). Nothing else depends on it.
    pub population: PopulationRange,
    /// A signer for each publisher key the node publishes under beside
    /// its identity key ([`Node::publish_local`]): each the Ed25519 signer
    /// of a valid key. A signer of the identity key itself adds nothing,
    /// and of two signers of one key the first is kept.
    pub local_signers: Vec<Arc<dyn Signer>>,
    /// A verifier for each scheme beside Ed25519 the node verifies
    /// published messages under: none, or the build's
    /// ([`built_scheme_verifiers`](crate::crypto::built_scheme_verifiers)).
    /// A node that signs with a key of such a scheme verifies it: a signer
    /// of a scheme with no verifier here is refused.
    pub scheme_verifiers: Vec<(SignatureScheme, Arc<dyn Verifier>)>,
    /// Where the node makes durable what its recovery settings keep
    /// (`recovery.persistence`): [`NoPersistence`] for a node that keeps
    /// nothing. The event loop owns it, and runs each write before the
    /// effect that follows it. A node that cannot write the place of a
    /// stream it publishes on stops ([`Node::stopped`]); a failure of any
    /// other write is reported by [`Node::persistence_degraded`].
    pub persistence: Box<dyn RecoveryPersistence>,
    /// What that persistence read back when it was opened
    /// ([`FilePersistence::open`](crate::recovery::FilePersistence::open)),
    /// or [`RestoredRecovery::default`] for a node that starts afresh. The
    /// node continues every stream it published on where it stood at
    /// once, and puts the tracks and the bodies in place at its first
    /// epoch install.
    pub restored: RestoredRecovery,
}

/// Whether `signer` signs with the Ed25519 key `self_id` is.
///
/// It is asked for one signature, which is verified as the CIP profile
/// verifies every signature and then dropped. What it signs is a link
/// message of this node to itself, in its own deployment: bytes under the
/// link handshake's own domain tag that no other node accepts, since a
/// link message is signed for one recipient, and that this node never
/// sends.
fn signs_ed25519(signer: &dyn Signer, self_id: &PeerId, profile: &CipProfile) -> bool {
    signs_ed25519_as(signer, self_id.as_public_key(), self_id, profile)
}

/// Whether `signer` signs with the Ed25519 key `key`: the node's identity
/// key for the node's own signer ([`signs_ed25519`]), a publisher key for
/// a signer of one.
///
/// The bytes signed are the same for both, the link message of the node
/// `self_id` to itself. Signed by a publisher key they are a link message
/// of nobody: a link message is checked against its emitter's key.
fn signs_ed25519_as(
    signer: &dyn Signer,
    key: &PublicKey,
    self_id: &PeerId,
    profile: &CipProfile,
) -> bool {
    let probe = PlainLink {
        emitter: self_id.clone(),
        action: ConnectionAction::Terminated {
            topic: TopicId::from_id([0; TopicId::ID_LEN]),
        },
        epoch: EpochIndex::ZERO,
    };
    probe
        .signed_bytes(&profile.deployment, self_id)
        .is_some_and(|bytes| {
            Ed25519Verifier
                .verify(key, &bytes, &signer.sign(&bytes))
                .is_ok()
        })
}

/// The public key of the first test vector of RFC 8032, section 7.1.
const RFC8032_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// The signature of that key over the empty message, from the same
/// vector.
const RFC8032_SIGNATURE: [u8; 64] = [
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
    0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
    0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
    0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
];

/// Whether `verifier` verifies Ed25519 signatures, as far as two
/// questions show: it takes the signature of a published test vector, and
/// refuses the same signature over other bytes.
///
/// That rules out the verifier of the prototype profile, whose signatures
/// anyone can make, and one that takes every signature. It does not prove
/// a verifier sound: the caller hands in the crate's own or one that
/// wraps it.
fn verifies_ed25519(verifier: &dyn Verifier) -> bool {
    let key = PublicKey::new(RFC8032_KEY.to_vec());
    let signature = Signature::new(RFC8032_SIGNATURE.to_vec());
    verifier.verify(&key, b"", &signature).is_ok()
        && verifier.verify(&key, b"other bytes", &signature).is_err()
}

/// Sign `preimage` with `signer` on a thread that may block, and push
/// the signature back for `request_id` ([`Effect::Sign`]). The loop goes
/// on meanwhile. A node that stopped takes nothing: its requests were
/// answered as the loop ended.
fn sign_off_core(
    events: &WeakEventQueue,
    request_id: u64,
    signer: Arc<dyn Signer>,
    preimage: Vec<u8>,
) {
    let Some(events) = events.upgrade() else {
        return;
    };
    tokio::spawn(async move {
        let signature = tokio::task::spawn_blocking(move || signer.sign(&preimage))
            .await
            .inspect_err(|_| {
                tracing::warn!(
                    target: "pubsub_node::node",
                    event = "signing_failed",
                    request_id,
                    "a publisher key's signer failed; the publication is refused",
                );
            })
            .ok();
        events.push(Event::PublicationSigned(crate::event::SignedBack {
            request_id,
            signature,
        }));
    });
}

/// Execute one [`Effect`] the transition returned, outside the state lock.
///
/// `Send` failures are logged and otherwise ignored — the network drops sends
/// to unregistered ids without surfacing an error, mirroring [`Node::send`].
/// `Misbehaved` becomes the operator-facing `connection_severed` warn event
/// and nothing else at this stage. The connection transitions (004) emit both
/// variants, and fan-out (006) makes `Send` the primary path — one per
/// forwarded message at the record point.
///
/// A `Misbehaved` that reports a link-handshake violation severed nothing
/// and is its own warn event, `link_violation`, without the topic: the topic
/// of such a report is whatever the offending message named, and a name is
/// text of the peer's choosing that must not reach the log.
///
/// Such a violation is also told to the network
/// ([`NetworkSender::report_violation`]), which ends the peer's session if
/// it holds one. The peer told is the one the report names, which is the
/// identity the network delivered the offending message under and never an
/// identity the message carries: a peer cannot have another reported by
/// forwarding or forging a message in its name. A link severed over a
/// published message is not told: the peer may have forwarded in good
/// faith a message it could not have known to be forged, and giving up the
/// link is all the node does about it.
///
/// A `Misbehaved` that reports a response of the recovery exchange which
/// is not one a response may be severed nothing either, and is a third
/// warn event, `recovery_violation`, with the topic: the topic is the one
/// the node's own request named. The network is not told of it. The node
/// asks such a peer nothing more in the epoch, and that is all it does.
///
/// `Notify` hands its notification to `notifications`, the node's sink.
/// The effects of a batch are executed one after the other, so the sink
/// receives a delivery before the forwards of the same message are sent.
///
/// `PublishOutcome` resolves the request that waits under its id in
/// `publish_waiters`. It comes after the delivery and the sends of its
/// message in the batch (only the publications that waited behind it,
/// handed out to be signed, may follow it), so a request learns that its
/// message was accepted after the message was handed to the network. An answer nobody waits for, the request's future having
/// been dropped or the request not being one the node made, is let go.
///
/// `Persist` hands its operation to `persistence` and returns when it is
/// done: on a runtime with several worker threads the write runs in place
/// of the loop's task, which the runtime moves off its thread
/// (`block_in_place`), so that the other tasks go on. A cursor that cannot
/// be written is logged (`persistence_failed`, error) and returns
/// [`ControlFlow::Break`]: the loop executes nothing more and stops. Any
/// other operation that fails is logged (`persistence_failed`, warn) and
/// marks the persistence degraded, which the node's shell reports; the
/// node goes on. Every other effect returns [`ControlFlow::Continue`].
async fn execute_effect(
    executor: &Executor<'_>,
    persistence: &mut dyn RecoveryPersistence,
    effect: Effect,
) -> ControlFlow<()> {
    let Executor {
        sender,
        self_id,
        notifications,
        publish_waiters,
        persistence_degraded,
        events,
    } = *executor;
    let handshake_violation = effect.is_handshake_violation();
    let response_violation = effect.is_response_violation();
    match effect {
        Effect::Persist(op) => return persist(persistence, persistence_degraded, op),
        Effect::KeepEpoch(inputs) => keep_epoch(persistence, &inputs),
        Effect::Notify(notification) => notifications.notify(notification),
        Effect::PublishOutcome {
            request_id,
            outcome,
        } => {
            let waiter = publish_waiters
                .lock()
                .expect("execute_effect: waiters mutex poisoned")
                .pending
                .remove(&request_id);
            if let Some(waiter) = waiter {
                // The future of the request may be gone; nobody is told.
                let _ = waiter.send(outcome);
            }
        }
        Effect::Sign {
            request_id,
            signer,
            preimage,
        } => sign_off_core(events, request_id, signer, preimage),
        Effect::Send { to, message } => {
            if let Err(error) = sender.send(self_id, &to, message).await {
                tracing::warn!(
                    target: "pubsub_node::node",
                    %error,
                    to = %to,
                    "connection send failed",
                );
            }
        }
        Effect::Misbehaved { peer, cause, .. } if handshake_violation => {
            tracing::warn!(
                target: "pubsub_node::node",
                event = "link_violation",
                peer = %peer,
                cause,
                "link handshake violation",
            );
            sender.report_violation(&peer);
        }
        Effect::Misbehaved {
            peer, topic, cause, ..
        } if response_violation => {
            tracing::warn!(
                target: "pubsub_node::node",
                event = "recovery_violation",
                peer = %peer,
                topic = %topic,
                cause,
                "response of the recovery exchange refused",
            );
        }
        Effect::Misbehaved {
            peer,
            topic,
            kind,
            cause,
        } => {
            tracing::warn!(
                target: "pubsub_node::node",
                event = "connection_severed",
                peer = %peer,
                topic = %topic,
                link_kind = kind.name(),
                cause,
                "connection severed",
            );
        }
    }
    ControlFlow::Continue(())
}

/// What the event loop executes its effects with.
#[derive(Clone, Copy)]
struct Executor<'a> {
    sender: &'a NetworkSender,
    self_id: &'a PeerId,
    notifications: &'a dyn NotificationSink,
    publish_waiters: &'a Mutex<PublishWaiters>,
    persistence_degraded: &'a AtomicBool,
    events: &'a WeakEventQueue,
}

/// Execute one [`Effect::Persist`]: see [`execute_effect`].
fn persist(
    persistence: &mut dyn RecoveryPersistence,
    degraded: &AtomicBool,
    op: PersistOp,
) -> ControlFlow<()> {
    let kind = persist_kind(&op);
    let cursor = matches!(op, PersistOp::PublisherCursor { .. });
    let write = || persistence.apply(op);
    let multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    let result: Result<(), PersistError> = if multi_thread {
        tokio::task::block_in_place(write)
    } else {
        write()
    };
    let Err(error) = result else {
        return ControlFlow::Continue(());
    };
    if cursor {
        tracing::error!(
            target: "pubsub_node::node",
            event = "persistence_failed",
            op = kind,
            %error,
            "the place of a stream the node publishes on could not be written; the node stops \
             and sends nothing of the publication",
        );
        return ControlFlow::Break(());
    }
    tracing::warn!(
        target: "pubsub_node::node",
        event = "persistence_failed",
        op = kind,
        %error,
        "recovery state could not be written; the node goes on",
    );
    degraded.store(true, Ordering::Release);
    ControlFlow::Continue(())
}

/// Execute one [`Effect::KeepEpoch`]: on a runtime with several worker
/// threads in place of the loop's task, as [`persist`] does. A file that
/// cannot be written is reported, and the node goes on: it is needed only
/// if the node restarts while the chain is away.
fn keep_epoch(persistence: &mut dyn RecoveryPersistence, inputs: &EpochInputs) {
    let multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    let mut write = || persistence.keep_epoch(inputs);
    let result = if multi_thread {
        tokio::task::block_in_place(write)
    } else {
        write()
    };
    if let Err(error) = result {
        tracing::warn!(
            target: "pubsub_node::node",
            event = "epoch_not_kept",
            epoch = %inputs.index,
            %error,
            "the epoch could not be kept for a restart while the chain is away; the node goes on",
        );
    }
}

/// The name of a persistence operation in the operator's log.
const fn persist_kind(op: &PersistOp) -> &'static str {
    match op {
        PersistOp::PublisherCursor { .. } => "publisher_cursor",
        PersistOp::Body { .. } => "body",
        PersistOp::Tracker(_) => "tracker",
        PersistOp::DropBodiesBefore { .. } => "drop_bodies",
        PersistOp::Equivocation { .. } => "equivocation",
    }
}

/// The sink of a node that has no application listening: a notification
/// handed to it is dropped.
struct DiscardNotifications;

impl NotificationSink for DiscardNotifications {
    fn notify(&self, _notification: AppNotification) {}
}

/// The network mailbox producer: puts on the node's event queue, in the
/// order the network delivered it, each thing the network delivers.
///
/// A frame becomes [`Event::MessageReceived`] with the identity the
/// network vouches for, marked on the queue as a delivered frame: the
/// only events so marked, and the only ones the loop gives a place of the
/// network's window back for. The end of a session the network held
/// with a peer becomes [`Event::PeerDisconnected`], in its place among
/// the frames: behind every frame of that session and ahead of any frame
/// of a session that follows. It is the network's own word, and the peer
/// it names is the one whose session the network held.
///
/// The node's first producer, registered through
/// [`spawn_producer`](Node::spawn_producer) at construction; future
/// producers (a registry reader, per-connection receive loops) follow the
/// same named-async-fn shape.
async fn network_mailbox_loop(queue: EventQueue, mut rx: UnboundedReceiver<Inbound>) {
    while let Some(inbound) = rx.recv().await {
        match inbound {
            Inbound::Frame(frame) => queue.push_delivered_frame(frame.from, frame.message),
            Inbound::PeerDisconnected(peer) => queue.push(Event::PeerDisconnected { peer }),
        }
    }
}

/// The registry indexer producer: the node's single follower of both registry
/// watches, modelling the one chain indexer a realistic deployment runs (ADR
/// 0020, 2026-06-18). A real indexer reads the chain once and has a single
/// "caught up to tip" moment covering both the topic registry and the
/// subscription list; this reader is its in-memory analogue over the two mock
/// watches.
///
/// Each `watch()` returns a current-state **snapshot** plus a live-delta stream.
/// The indexer folds the topic snapshot first (so a membership topic is
/// evaluated against an already-warm registered set — strict drop, ADR 0020),
/// then the membership snapshot, then pushes a single [`Event::Synced`]: the one
/// readiness signal, which transitions the node to `Synced` and establishes
/// connections. Thereafter it forwards live deltas from both watches until both
/// close. There are no per-registry readiness markers — the snapshot/live split
/// replaces them.
///
/// Owns both registry `Arc`s so the watches stay live for the node's lifetime;
/// aborted on drop.
async fn registry_indexer_loop<R: SubscriptionRegistry, T: TopicRegistry>(
    queue: EventQueue,
    subscription_registry: Arc<R>,
    topic_registry: Arc<T>,
    node_id: PeerId,
) {
    // Topic snapshot first — warms the registered set before any membership
    // event is folded (strict-drop ordering, intrinsic to this single reader).
    // A watch-open failure degrades to an empty snapshot + no live stream; the
    // node still reaches `Synced` (against whatever state exists).
    let mut topic_watch = match topic_registry.watch().await {
        Ok((snapshot, watch)) => {
            for (topic, publishers) in snapshot {
                queue.push(Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
                    topic,
                    publishers,
                }));
            }
            Some(watch)
        }
        Err(error) => {
            tracing::error!(
                target: "pubsub_node::node",
                %error,
                "topic-registry watch failed; node has no registered topics",
            );
            None
        }
    };
    let mut sub_watch = match subscription_registry.watch(node_id).await {
        Ok((snapshot, watch)) => {
            for (node, topics) in snapshot {
                queue.push(Event::MembershipUpdate(MembershipEvent::Joined {
                    node,
                    topics,
                }));
            }
            Some(watch)
        }
        Err(error) => {
            tracing::error!(
                target: "pubsub_node::node",
                %error,
                "subscription-registry watch failed; node has no topics",
            );
            None
        }
    };

    // Both snapshots are folded → the node is synced. One readiness signal,
    // which transitions to `Synced` and establishes connections (ADR 0020).
    queue.push(Event::Synced);

    // Live deltas: forward both streams until both close. The `if` guards keep a
    // closed watch from being polled (no busy-loop).
    let mut topic_open = topic_watch.is_some();
    let mut sub_open = sub_watch.is_some();
    while topic_open || sub_open {
        tokio::select! {
            event = topic_watch.as_mut().expect("topic_open implies Some").recv(), if topic_open => {
                match event {
                    Some(event) => queue.push(Event::TopicRegistryUpdate(event)),
                    None => topic_open = false,
                }
            }
            event = sub_watch.as_mut().expect("sub_open implies Some").recv(), if sub_open => {
                match event {
                    Some(event) => queue.push(Event::MembershipUpdate(event)),
                    None => sub_open = false,
                }
            }
        }
    }
    // Both registries are owned by this task so the watches' sender sides stay
    // alive for the loop; drop them explicitly when the task ends.
    drop(topic_registry);
    drop(subscription_registry);
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::sync::mpsc::unbounded_channel;

    use std::ops::ControlFlow;
    use std::sync::atomic::AtomicBool;

    use super::{
        execute_effect, network_mailbox_loop, DiscardNotifications, Executor, PublishWaiters,
    };
    use crate::connection_state::LinkKind;
    use crate::crypto::{MessageHash, PublicKey, Signature, Timestamp};
    use crate::epoch::EpochIndex;
    use crate::event::{Event, EventQueue};
    use crate::message::{Message, MessagePayload, PlainMessage, PublisherId, SignedMessage};
    use crate::network::probe::ProbeNetwork;
    use crate::network::NetworkSender;
    use crate::network::{InMemoryNetwork, Inbound, Network, RoutingFrame};
    use crate::peer::PeerId;
    use crate::received::Origin;
    use crate::recovery::NoPersistence;
    use crate::recovery::{AppNotification, Delivery, DeliverySource, NotificationSink, StreamKey};
    use crate::state::{DropCause, Effect};
    use crate::topic::TopicId;

    /// A sink that keeps what it is handed, in order.
    #[derive(Default)]
    struct Collected(Mutex<Vec<AppNotification>>);

    impl NotificationSink for Collected {
        fn notify(&self, notification: AppNotification) {
            self.0.lock().expect("not poisoned").push(notification);
        }
    }

    fn peer(byte: u8) -> PeerId {
        PeerId::new(PublicKey::new(vec![byte; 32]))
    }

    /// The list of requests to publish of a node on which nobody waits.
    fn no_waiters() -> Mutex<PublishWaiters> {
        Mutex::new(PublishWaiters::default())
    }

    /// Execute `effect` as the loop does, on a node that keeps nothing:
    /// the loop goes on after it.
    async fn execute(
        sender: &NetworkSender,
        self_id: &PeerId,
        notifications: &dyn NotificationSink,
        publish_waiters: &Mutex<PublishWaiters>,
        effect: Effect,
    ) {
        let degraded = AtomicBool::new(false);
        let (queue, _) = EventQueue::channel();
        let flow = execute_effect(
            &Executor {
                sender,
                self_id,
                notifications,
                publish_waiters,
                persistence_degraded: &degraded,
                events: &queue.downgrade(),
            },
            &mut NoPersistence,
            effect,
        )
        .await;
        assert_eq!(flow, ControlFlow::Continue(()));
    }

    fn message(sequence: u64) -> SignedMessage {
        SignedMessage {
            plain: PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: TopicId::from_id([0x77; 32]),
                publisher_id: PublisherId::new(PublicKey::new(vec![4; 32])),
                parent_hash: None,
                sequence,
                timestamp: Timestamp::from_millis(0),
                payload: MessagePayload::Ping(sequence),
            },
            signature: Signature::new(vec![0x5a; 64]),
        }
    }

    fn delivered(sequence: u64) -> AppNotification {
        AppNotification::Delivered(Box::new(Delivery {
            message: message(sequence),
            hash: MessageHash::new([u8::try_from(sequence).expect("small"); 32]),
            origin: Origin::Local,
            source: DeliverySource::Publish,
            late: false,
            conflicts_with: None,
            first_epoch: EpochIndex::new(3),
        }))
    }

    fn equivocation() -> AppNotification {
        AppNotification::Equivocation {
            stream: StreamKey::of(&message(1)),
            sequence: 1,
            first: MessageHash::new([1; 32]),
            second: MessageHash::new([2; 32]),
        }
    }

    // The executor's arm for a notification: the sink is handed each one,
    // whole and in the order of the batch, and the other effects of the
    // batch are executed as before, each in its place: at the time the sink
    // holds the first delivery nothing has been sent, and the message that
    // follows it in the batch is on the wire before the next notification
    // is handed over.
    #[tokio::test]
    async fn the_executor_hands_each_notification_to_the_sink_in_order() {
        let network = InMemoryNetwork::new();
        let node = network.register(peer(1)).await.expect("registers");
        let mut other = network.register(peer(2)).await.expect("registers");
        let mut mailbox = other.take_receiver();
        let sender = node.sender();
        let sink = Collected::default();

        let batch = vec![
            Effect::Notify(delivered(1)),
            Effect::Send {
                to: peer(2),
                message: Message::Dissemination(message(1)),
            },
            Effect::Notify(equivocation()),
            Effect::Misbehaved {
                peer: peer(2),
                topic: TopicId::from_id([0x77; 32]),
                kind: LinkKind::Relay,
                cause: "invalid_signature",
            },
            Effect::Notify(delivered(2)),
        ];
        let mut seen_at_each_step = Vec::new();
        for effect in batch {
            execute(&sender, node.id(), &sink, &no_waiters(), effect).await;
            let notified = sink.0.lock().expect("not poisoned").len();
            seen_at_each_step.push((notified, mailbox.try_recv().is_ok()));
        }

        assert_eq!(
            seen_at_each_step,
            [(1, false), (1, true), (2, false), (2, false), (3, false)]
        );
        assert_eq!(
            *sink.0.lock().expect("not poisoned"),
            vec![delivered(1), equivocation(), delivered(2)]
        );
    }

    // The sink of a node with no application listening takes a
    // notification and the executor goes on to the next effect.
    #[tokio::test]
    async fn a_node_without_a_listener_discards_a_notification_and_goes_on() {
        let network = InMemoryNetwork::new();
        let node = network.register(peer(1)).await.expect("registers");
        let mut other = network.register(peer(2)).await.expect("registers");
        let mut mailbox = other.take_receiver();
        let sender = node.sender();

        execute(
            &sender,
            node.id(),
            &DiscardNotifications,
            &no_waiters(),
            Effect::Notify(delivered(1)),
        )
        .await;
        assert!(mailbox.try_recv().is_err(), "a notification sends nothing");

        execute(
            &sender,
            node.id(),
            &DiscardNotifications,
            &no_waiters(),
            Effect::Send {
                to: peer(2),
                message: Message::Dissemination(message(1)),
            },
        )
        .await;
        let Ok(Inbound::Frame(frame)) = mailbox.try_recv() else {
            panic!("the send that followed arrived");
        };
        assert_eq!(frame.from, peer(1));
        assert_eq!(frame.message, Message::Dissemination(message(1)));
    }

    // ---- what the executor tells the network -----------------------------------

    /// A report of `peer` with the tag of `cause`, as the link handshake
    /// or the message path emits it.
    fn report(peer_byte: u8, cause: DropCause) -> Effect {
        Effect::Misbehaved {
            peer: peer(peer_byte),
            topic: TopicId::from_id([0x77; 32]),
            kind: LinkKind::Relay,
            cause: cause.log_tag(),
        }
    }

    // A peer that delivered a link message of another emitter, or one
    // whose signature does not verify for this node, is reported to the
    // network, once for each report, by the identity that delivered it. A
    // link severed for a message with a bad signature is not: the message
    // may be one the peer forwarded in good faith. Nor is anything else
    // the executor does.
    #[tokio::test]
    async fn the_executor_reports_a_handshake_violation_to_the_network_and_nothing_else() {
        let (_network, probe) = ProbeNetwork::new(None);
        let sender = probe.sender();
        let sink = Collected::default();
        let batch = [
            (report(2, DropCause::EmitterNotSender), vec![2]),
            (report(3, DropCause::InvalidLinkSignature), vec![2, 3]),
            (report(2, DropCause::InvalidLinkSignature), vec![2, 3, 2]),
            // A severed link, and causes that are no violation.
            (report(4, DropCause::InvalidSignature), vec![2, 3, 2]),
            (report(5, DropCause::EpochMismatch), vec![2, 3, 2]),
            (report(6, DropCause::SelfEmitter), vec![2, 3, 2]),
            // A response of the recovery exchange that no response may
            // be: the node asks its peer no more, and the network is not
            // told.
            (report(8, DropCause::MalformedResponse), vec![2, 3, 2]),
            (Effect::Notify(delivered(1)), vec![2, 3, 2]),
            (
                Effect::Send {
                    to: peer(7),
                    message: Message::Dissemination(message(1)),
                },
                vec![2, 3, 2],
            ),
        ];
        for (effect, reported) in batch {
            execute(&sender, &peer(1), &sink, &no_waiters(), effect).await;
            let reported: Vec<PeerId> = reported.into_iter().map(peer).collect();
            assert_eq!(probe.reported(), reported);
        }
        // The one send was sent, and a report sends nothing.
        assert_eq!(
            probe.sent(),
            [(peer(7), Message::Dissemination(message(1)))]
        );
    }

    // The in-memory network takes a report and does nothing with it: the
    // peer still receives what the node sends it.
    #[tokio::test]
    async fn the_in_memory_network_does_nothing_with_a_report() {
        let network = InMemoryNetwork::new();
        let node = network.register(peer(1)).await.expect("registers");
        let mut other = network.register(peer(2)).await.expect("registers");
        let mut mailbox = other.take_receiver();
        let sender = node.sender();

        let violation = report(2, DropCause::EmitterNotSender);
        execute(
            &sender,
            node.id(),
            &DiscardNotifications,
            &no_waiters(),
            violation,
        )
        .await;
        assert!(mailbox.try_recv().is_err(), "a report sends nothing");
        let send = Effect::Send {
            to: peer(2),
            message: Message::Dissemination(message(1)),
        };
        execute(
            &sender,
            node.id(),
            &DiscardNotifications,
            &no_waiters(),
            send,
        )
        .await;
        assert!(matches!(mailbox.try_recv(), Ok(Inbound::Frame(frame)) if frame.from == peer(1)));
    }

    // ---- the network mailbox producer ------------------------------------------

    // The producer turns what the network delivers into the node's events,
    // one for one and in the network's order: a frame into a received
    // message from the peer the network names, the end of a session into a
    // disconnection of the peer the network names. It ends when the
    // network's end of the mailbox is gone.
    #[tokio::test]
    async fn the_mailbox_producer_turns_frames_and_session_ends_into_events_in_order() {
        let (network, mailbox) = unbounded_channel::<Inbound>();
        let (queue, mut events) = EventQueue::channel();
        let frame = |from: u8, sequence: u64| {
            Inbound::Frame(RoutingFrame {
                from: peer(from),
                message: Message::Dissemination(message(sequence)),
            })
        };
        let delivered = [
            frame(2, 1),
            Inbound::PeerDisconnected(peer(2)),
            frame(3, 2),
            Inbound::PeerDisconnected(peer(9)),
            Inbound::PeerDisconnected(peer(3)),
            frame(2, 3),
        ];
        for inbound in delivered {
            network.send(inbound).expect("the mailbox is open");
        }
        drop(network);
        network_mailbox_loop(queue, mailbox).await;

        // The producer has let go of the queue, so the queue ends after
        // what it pushed.
        let mut told = Vec::new();
        while let Some(queued) = events.recv().await {
            let frame = queued.is_delivered_frame();
            told.push(match queued.into_event() {
                Event::MessageReceived { from, message } => {
                    let Message::Dissemination(signed) = message else {
                        panic!("another message than the one delivered");
                    };
                    assert!(frame, "a frame is marked as one");
                    format!("message {} from {from}", signed.plain.sequence)
                }
                Event::PeerDisconnected { peer } => {
                    assert!(!frame, "the end of a session is no frame");
                    format!("session of {peer} ended")
                }
                other => panic!("an event the network gave no cause for: {other:?}"),
            });
        }
        let (two, three, nine) = (peer(2), peer(3), peer(9));
        assert_eq!(
            told,
            [
                format!("message 1 from {two}"),
                format!("session of {two} ended"),
                format!("message 2 from {three}"),
                format!("session of {nine} ended"),
                format!("session of {three} ended"),
                format!("message 3 from {two}"),
            ]
        );
    }

    // ---- a node of the CIP profile, built from its parts -----------------------

    mod from_parts {
        use std::collections::{BTreeMap, BTreeSet};
        use std::future::Future;
        use std::str::FromStr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use super::super::{
            signs_ed25519, verifies_ed25519, CoreStatus, Node, NodeParts, PublishOutcome,
            PublishRejection, StatusFeed,
        };
        use super::Collected;
        use crate::chain::follower::EPOCHS_KEPT_BEHIND;
        use crate::chain::{BlockRef, Slot};
        use crate::connection_state::{LinkKey, LinkState};
        use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
        use crate::crypto::mock::{MockCryptoScheme, TestVerifier};
        use crate::crypto::{PublicKey, Signature, Signer, Timestamp, Verifier, VerifyError};
        use crate::epoch::{
            ChainStatus, DegradedPolicy, EpochIndex, EpochInputs, EpochRandomness, EpochSchedule,
            Narrowings, NodeRecord, RegistrySnapshot, TipView, TopicRecord,
        };
        use crate::error::{NetworkError, NodeError};
        use crate::event::Event;
        use crate::message::{
            ConnectionAction, LinkMessage, Message, MessagePayload, PlainLink, PlainMessage,
            PublisherId, SignedMessage,
        };
        use crate::network::probe::{Probe, ProbeNetwork};
        use crate::network::{InMemoryNetwork, Inbound, InboundWindow, Network, RoutingFrame};
        use crate::peer::PeerId;
        use crate::profile::{CipProfile, DeploymentId, Profile, ProfileError};
        use crate::received::Origin;
        use crate::recovery::{
            AppNotification, EquivocationEvidence, NotificationSink, RecoveryConfig,
            RecoveryMessage, SeqRange,
        };
        use crate::state::{EpochConfig, EpochPhase, LinkStatus, PopulationRange};
        use crate::strategies::acceptance::UnifiedAcceptance;
        use crate::strategies::config::{CipStrategyParams, NodeStrategies};
        use crate::strategies::connection::Selection;
        use crate::strategies::fanout::{FanoutStrategy, ForwardToAll, ForwardToRelays};
        use crate::subscription_registry::{InMemorySubscriptionRegistry, MembershipEvent};
        use crate::topic::TopicId;
        use crate::topic_registry::{InMemoryTopicRegistry, PublicationPolicy, TopicRegistryEvent};

        /// How many slots an epoch of these tests has.
        const EPOCH_SLOTS: u64 = 100;

        fn deployment() -> DeploymentId {
            DeploymentId::from_script_hash([0xd7; DeploymentId::LEN])
        }

        fn profile() -> CipProfile {
            CipProfile {
                deployment: deployment(),
            }
        }

        /// The Ed25519 key of the numbered node.
        fn signer(n: u8) -> Ed25519Signer {
            Ed25519Signer::from_seed(&[n; 32])
        }

        fn identity(n: u8) -> PeerId {
            PeerId::new(signer(n).public_key())
        }

        fn topic() -> TopicId {
            TopicId::from_id([0x70; TopicId::ID_LEN])
        }

        /// The strategy set of the CIP profile for the numbered node.
        fn strategies(n: u8) -> NodeStrategies {
            NodeStrategies::cip(CipStrategyParams {
                self_id: identity(n),
                pick_count: 3,
                admission_budget: 3,
                selection_secret: signer(n).selection_secret(),
            })
            .expect("a pick count of 3")
        }

        /// Parts that make a node of the CIP profile for the numbered node.
        /// A test changes one of them and reads what the constructor says.
        fn parts<N: Network>(n: u8, network: &Arc<N>) -> NodeParts<N> {
            NodeParts {
                profile: profile(),
                self_id: identity(n),
                network: Arc::clone(network),
                signer: Arc::new(signer(n)),
                verifier: Arc::new(Ed25519Verifier),
                strategies: strategies(n),
                fanout_strategy: Arc::new(ForwardToAll),
                epoch: EpochConfig::default(),
                recovery: RecoveryConfig::default(),
                notifications: Arc::new(Collected::default()),
                population: PopulationRange::ANY,
                local_signers: Vec::new(),
                scheme_verifiers: Vec::new(),
                persistence: Box::new(crate::recovery::NoPersistence),
                restored: crate::recovery::RestoredRecovery::default(),
            }
        }

        /// Node 1's parts with `change` made to them are refused, and the
        /// refusal is returned.
        async fn refused(change: impl FnOnce(&mut NodeParts<InMemoryNetwork>)) -> NodeError {
            let network = Arc::new(InMemoryNetwork::new());
            let mut parts = parts(1, &network);
            change(&mut parts);
            let self_id = parts.self_id.clone();
            let error = Node::from_parts(parts)
                .await
                .err()
                .expect("the parts are refused");
            // A refusal leaves nothing on the network: the identity is
            // still free.
            network
                .register(self_id)
                .await
                .expect("a refusal registers nothing");
            error
        }

        /// The randomness these tests give the epoch `index`.
        fn eta(index: u64) -> EpochRandomness {
            let mut bytes = [0xe7; 32];
            bytes[..8].copy_from_slice(&index.to_be_bytes());
            EpochRandomness::from_bytes(&bytes).expect("32 bytes")
        }

        /// The inputs of epoch `index`, in which the numbered nodes are
        /// active on the one open topic.
        fn inputs(index: u64, nodes: &[u8]) -> EpochInputs {
            let mut snapshot = RegistrySnapshot {
                deployment: deployment(),
                cutoff: Slot(0),
                schedule: EpochSchedule::new(EpochIndex::ZERO, Slot(0), EPOCH_SLOTS, None)
                    .expect("epochs of some slots"),
                nodes: nodes
                    .iter()
                    .map(|n| {
                        let record = NodeRecord {
                            active: true,
                            topics: BTreeSet::from([topic()]),
                        };
                        (signer(*n).public_key(), record)
                    })
                    .collect(),
                topics: [(
                    topic(),
                    TopicRecord {
                        policy: PublicationPolicy::Open,
                        retention: 1,
                        ends_at: None,
                        schemes: BTreeMap::new(),
                    },
                )]
                .into_iter()
                .collect(),
                digest: [0; 32],
            };
            snapshot.digest = crate::chain::snapshot_digest(&snapshot).expect("a CIP snapshot");
            EpochInputs {
                index: EpochIndex::new(index),
                start_slot: Slot(index * EPOCH_SLOTS),
                end_slot: Slot((index + 1) * EPOCH_SLOTS),
                eta: eta(index),
                snapshot: Arc::new(snapshot),
                narrowings: Arc::new(Narrowings::new()),
            }
        }

        /// Lets every event that is queued, and what follows from it, be
        /// applied. The runtime's clock is paused, so the wait ends as soon
        /// as every task is idle.
        async fn settle() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        /// The peers `node` holds an active link with on the topic, in
        /// both directions.
        fn linked(node: &Node) -> BTreeSet<PeerId> {
            let up: BTreeSet<PeerId> = node
                .upstream_relays()
                .into_iter()
                .filter(|(_, _, state)| *state == LinkState::Active)
                .map(|(peer, _, _)| peer)
                .collect();
            let down: BTreeSet<PeerId> = node
                .downstream_relays()
                .into_iter()
                .map(|(peer, _)| peer)
                .collect();
            up.intersection(&down).cloned().collect()
        }

        /// What a sink was told it delivered: each message with its hash
        /// and where it came from.
        fn deliveries(sink: &Collected) -> Vec<(SignedMessage, super::MessageHash, Origin)> {
            sink.0
                .lock()
                .expect("not poisoned")
                .iter()
                .filter_map(|notification| match notification {
                    AppNotification::Delivered(delivery) => Some((
                        delivery.message.clone(),
                        delivery.hash.clone(),
                        delivery.origin.clone(),
                    )),
                    _ => None,
                })
                .collect()
        }

        // A node built from its parts is in the CIP profile and in no
        // epoch: it subscribes to nothing, holds no link and is not ready.
        // Only the producer that reads the network feeds it.
        #[tokio::test(start_paused = true)]
        async fn a_node_from_parts_is_in_no_epoch_and_is_fed_by_the_network_alone() {
            let network = Arc::new(InMemoryNetwork::new());
            let node = Node::from_parts(parts(1, &network)).await.expect("a node");
            settle().await;

            assert_eq!(*node.id(), identity(1));
            let status = node.epoch_status();
            assert_eq!(status.phase, EpochPhase::Idle);
            assert_eq!(status.index, None);
            assert_eq!(status.chain, None);
            assert_eq!(node.epoch_context(), None);
            assert!(node.subscriptions().is_empty());
            assert!(node.upstream_relays().is_empty());
            assert!(node.downstream_relays().is_empty());
            assert!(!node.is_synced());
            assert_eq!(node.producers.len(), 1);
            // It is registered on the network of its parts.
            let twice = network.register(identity(1)).await;
            assert!(matches!(
                twice,
                Err(NetworkError::DuplicateRegistration(id)) if id == identity(1)
            ));
        }

        // What the registry streams of the prototype would say changes
        // nothing for such a node: it follows none, and it takes no topic,
        // no member and no readiness from their events.
        #[tokio::test(start_paused = true)]
        async fn a_node_from_parts_takes_nothing_from_the_registry_events() {
            let network = Arc::new(InMemoryNetwork::new());
            let node = Node::from_parts(parts(1, &network)).await.expect("a node");
            let queue = node.events();
            queue.push(Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
                topic: topic(),
                publishers: BTreeSet::new(),
            }));
            for n in [1, 2] {
                queue.push(Event::MembershipUpdate(MembershipEvent::Joined {
                    node: identity(n),
                    topics: BTreeSet::from([topic()]),
                }));
            }
            queue.push(Event::Synced);
            settle().await;

            assert!(!node.is_synced());
            assert!(!node.is_registered(&topic()));
            assert!(node.subscriptions().is_empty());
            assert!(node.candidates(&topic()).is_empty());
            assert!(node.upstream_relays().is_empty());
            assert_eq!(node.epoch_status().phase, EpochPhase::Idle);
        }

        // The node takes its epoch from the two events its producers push:
        // the slot and the epoch's inputs. Two nodes handed the same
        // inputs enter the epoch, link, and one's publication reaches the
        // other's application with the hash the profile gives it.
        #[tokio::test(start_paused = true)]
        async fn nodes_from_parts_enter_the_epoch_they_are_handed_and_link() {
            let network = Arc::new(InMemoryNetwork::new());
            let mut nodes = Vec::new();
            let mut sinks = Vec::new();
            for n in [1, 2] {
                let sink = Arc::new(Collected::default());
                let mut parts = parts(n, &network);
                parts.notifications = sink.clone();
                nodes.push(Node::from_parts(parts).await.expect("a node"));
                sinks.push(sink);
            }

            // The inputs alone install nothing: the epoch's first slot has
            // not been told.
            for node in &nodes {
                node.events()
                    .push(Event::EpochInputs(Box::new(inputs(3, &[1, 2]))));
            }
            settle().await;
            for node in &nodes {
                assert_eq!(node.epoch_status().phase, EpochPhase::Idle);
                assert!(node.subscriptions().is_empty());
            }

            for node in &nodes {
                node.events().push(Event::SlotTick {
                    slot: Slot(3 * EPOCH_SLOTS),
                });
            }
            settle().await;
            for (node, other) in [(&nodes[0], 2), (&nodes[1], 1)] {
                let status = node.epoch_status();
                assert_eq!(status.phase, EpochPhase::Running);
                assert_eq!(status.index, Some(EpochIndex::new(3)));
                assert_eq!(status.start_slot, Some(Slot(300)));
                assert_eq!(status.end_slot, Some(Slot(400)));
                assert_eq!(
                    status.snapshot_digest,
                    Some(inputs(3, &[1, 2]).snapshot.digest)
                );
                assert_eq!(status.now, Slot(300));
                let epoch = node.epoch_context().expect("in epoch 3");
                assert_eq!(epoch.index, EpochIndex::new(3));
                assert_eq!(epoch.randomness, eta(3));
                assert_eq!(node.subscriptions(), vec![topic()]);
                assert!(node.is_synced());
                assert_eq!(linked(node), BTreeSet::from([identity(other)]));
            }

            // A message signed by node 1's key under the CIP's encodings.
            let plain = PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: topic(),
                publisher_id: PublisherId::new(signer(1).public_key()),
                parent_hash: None,
                sequence: 1,
                timestamp: Timestamp::from_millis(7),
                payload: MessagePayload::Opaque(Arc::from(b"from parts".as_slice())),
            };
            let profile = Profile::Cip(profile());
            let hash = profile.message_hash(&plain).expect("a CIP message");
            let message = profile.sign_message(&signer(1), plain).expect("signed");
            nodes[0].publish(message.clone());
            settle().await;

            assert_eq!(
                deliveries(&sinks[0]),
                vec![(message.clone(), hash.clone(), Origin::Local)],
            );
            assert_eq!(
                deliveries(&sinks[1]),
                vec![(message, hash, Origin::Peer(identity(1)))],
            );
        }

        // ---- the parts the node goes on using ----------------------------------

        /// A verifier that asks the crate's Ed25519 verifier, and counts
        /// how often it is asked.
        #[derive(Default)]
        struct Counting(AtomicUsize);

        impl Counting {
            fn asked(&self) -> usize {
                self.0.load(Ordering::SeqCst)
            }
        }

        impl Verifier for Counting {
            fn verify(
                &self,
                key: &PublicKey,
                msg: &[u8],
                sig: &Signature,
            ) -> Result<(), VerifyError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ed25519Verifier.verify(key, msg, sig)
            }
        }

        // The verifier of the parts is the one the node asks from then on:
        // for what a peer signs to form a link, and for a message a peer
        // hands it. A caller that wraps the crate's verifier sees every
        // question.
        #[tokio::test(start_paused = true)]
        async fn the_node_asks_the_verifier_of_its_parts() {
            let network = Arc::new(InMemoryNetwork::new());
            let counting = Arc::new(Counting::default());
            let mut first = parts(1, &network);
            first.verifier = counting.clone();
            let nodes = [
                Node::from_parts(first).await.expect("a node"),
                Node::from_parts(parts(2, &network)).await.expect("a node"),
            ];
            settle().await;
            // The two questions of the constructor, and none since.
            assert_eq!(counting.asked(), 2);

            for node in &nodes {
                node.events()
                    .push(Event::EpochInputs(Box::new(inputs(3, &[1, 2]))));
                node.events().push(Event::SlotTick {
                    slot: Slot(3 * EPOCH_SLOTS),
                });
            }
            settle().await;
            assert_eq!(linked(&nodes[0]), BTreeSet::from([identity(2)]));
            let asked_for_the_link = counting.asked();
            assert!(asked_for_the_link > 2, "{asked_for_the_link}");

            // A message of node 2, published at node 2, reaches node 1
            // over the link.
            let plain = PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: topic(),
                publisher_id: PublisherId::new(signer(2).public_key()),
                parent_hash: None,
                sequence: 1,
                timestamp: Timestamp::from_millis(7),
                payload: MessagePayload::Opaque(Arc::from(b"to be verified".as_slice())),
            };
            let message = Profile::Cip(profile())
                .sign_message(&signer(2), plain)
                .expect("signed");
            nodes[1].publish(message.clone());
            settle().await;
            assert_eq!(nodes[0].received_messages().len(), 1);
            assert!(
                counting.asked() > asked_for_the_link,
                "{}",
                counting.asked()
            );
        }

        // The epoch settings of the parts are the node's. Each node here
        // is handed the inputs of epoch 3 and of no later epoch, and is
        // told a slot at or after the epoch's end: what it does then is
        // what its settings say.
        #[tokio::test(start_paused = true)]
        async fn the_node_acts_on_the_epoch_settings_of_its_parts() {
            let end = 4 * EPOCH_SLOTS;
            let overrun = EpochPhase::Overrun { since: Slot(end) };
            let stopped_at = |slot: u64| EpochPhase::Stopped { since: Slot(slot) };
            let no_hold = EpochConfig {
                max_hold_epochs: 0,
                ..EpochConfig::default()
            };
            let stop = EpochConfig {
                degraded_policy: DegradedPolicy::Stop,
                ..EpochConfig::default()
            };
            let long = EPOCHS_KEPT_BEHIND + 2;
            let long_hold = EpochConfig {
                max_hold_epochs: long,
                ..EpochConfig::default()
            };
            let endless = EpochConfig {
                max_hold_epochs: u64::MAX,
                ..EpochConfig::default()
            };
            let cases = [
                // The default: the ended epoch is kept for one epoch length.
                (EpochConfig::default(), end, overrun),
                (EpochConfig::default(), end + EPOCH_SLOTS - 1, overrun),
                (
                    EpochConfig::default(),
                    end + EPOCH_SLOTS,
                    stopped_at(end + EPOCH_SLOTS),
                ),
                // A hold of no epoch length, and the policy to stop.
                (no_hold, end, stopped_at(end)),
                (stop, end, stopped_at(end)),
                // A hold of more epoch lengths than the chain reader keeps
                // epochs behind the last one it gave: the reader follows
                // the last one for as long as it gives no later one.
                (long_hold.clone(), end + long * EPOCH_SLOTS - 1, overrun),
                (
                    long_hold,
                    end + long * EPOCH_SLOTS,
                    stopped_at(end + long * EPOCH_SLOTS),
                ),
                // A hold whose end no slot can express does not end.
                (endless, u64::MAX, overrun),
            ];
            for (settings, told, phase) in cases {
                let network = Arc::new(InMemoryNetwork::new());
                let mut parts = parts(1, &network);
                parts.epoch = settings.clone();
                let node = Node::from_parts(parts).await.expect("a node");
                node.events()
                    .push(Event::EpochInputs(Box::new(inputs(3, &[1]))));
                node.events().push(Event::SlotTick {
                    slot: Slot(3 * EPOCH_SLOTS),
                });
                settle().await;
                assert_eq!(node.epoch_status().phase, EpochPhase::Running);

                node.events().push(Event::SlotTick { slot: Slot(told) });
                settle().await;
                assert_eq!(
                    node.epoch_status().phase,
                    phase,
                    "{settings:?}, told slot {told}"
                );
            }
        }

        // ---- what the constructor refuses --------------------------------------

        /// A signer that answers with a key and with signatures that are
        /// each another signer's.
        struct Mixed {
            key: PublicKey,
            signs: Arc<dyn Signer>,
        }

        impl Signer for Mixed {
            fn public_key(&self) -> PublicKey {
                self.key.clone()
            }

            fn sign(&self, msg: &[u8]) -> Signature {
                self.signs.sign(msg)
            }
        }

        /// The mock signer of the prototype profile under an alias.
        fn mock_signer(alias: &str) -> Arc<dyn Signer> {
            let scheme = MockCryptoScheme::with_seed([0; 32]);
            Arc::new(scheme.signer(scheme.keypair_from_alias(alias).private))
        }

        #[tokio::test]
        async fn a_signer_of_another_key_is_refused() {
            let error = refused(|parts| parts.signer = Arc::new(signer(2))).await;
            assert!(matches!(error, NodeError::IdentityMismatch(id) if id == identity(1)));
        }

        // The selection and the acceptance each hold the identity they
        // were built for, and gate and draw with it. A set built for
        // another node, or with either half of another node's, is refused.
        #[tokio::test]
        async fn strategies_built_for_another_identity_are_refused() {
            let changes: [fn(&mut NodeParts<InMemoryNetwork>); 3] = [
                |parts| parts.strategies = strategies(2),
                |parts| parts.strategies.relay_connection = strategies(2).relay_connection,
                |parts| parts.strategies.relay_acceptance = strategies(2).relay_acceptance,
            ];
            for change in changes {
                let error = refused(change).await;
                assert!(
                    matches!(&error, NodeError::StrategyIdentityMismatch(id) if *id == identity(1)),
                    "{error:?}"
                );
                assert_eq!(
                    error.to_string(),
                    format!(
                        "the link strategies of node {} were built for another identity",
                        identity(1)
                    ),
                );
            }
        }

        #[tokio::test]
        async fn strategies_the_cip_profile_does_not_take_are_refused() {
            // Relay links that are not symmetric: the prototype's shape.
            let directional = refused(|parts| {
                parts.strategies = NodeStrategies::relay_only(
                    Arc::new(Selection::new(identity(1), [0; 32])),
                    Arc::new(UnifiedAcceptance::new(identity(1))),
                );
            })
            .await;
            assert!(matches!(
                directional,
                NodeError::Profile(ProfileError::RequiresSymmetricLinks)
            ));

            // Publisher links.
            let publishers = refused(|parts| {
                parts.strategies.publisher_connection =
                    Some(Arc::new(Selection::new(identity(1), [0; 32])));
            })
            .await;
            assert!(matches!(
                publishers,
                NodeError::Profile(ProfileError::PublisherLinksUnsupported)
            ));
        }

        #[tokio::test]
        async fn an_identity_that_is_not_an_ed25519_key_is_refused() {
            // The prototype's identity, its signer and strategies built
            // for it: coherent with each other, and no Ed25519 key.
            let alias = PeerId::from_str("node-a").expect("an alias");
            assert_eq!(mock_signer("node-a").public_key(), *alias.as_public_key());
            let error = refused(|parts| {
                parts.strategies = NodeStrategies::cip(CipStrategyParams {
                    self_id: alias.clone(),
                    pick_count: 3,
                    admission_budget: 3,
                    selection_secret: [0; 32],
                })
                .expect("a pick count of 3");
                parts.self_id = alias;
                parts.signer = mock_signer("node-a");
            })
            .await;
            assert!(matches!(
                error,
                NodeError::Profile(ProfileError::IdentityNotEd25519)
            ));
        }

        #[tokio::test]
        async fn recovery_settings_out_of_bounds_are_refused() {
            let error = refused(|parts| {
                parts.recovery = RecoveryConfig {
                    default_retention_epochs: 0,
                    ..RecoveryConfig::default()
                };
            })
            .await;
            assert!(matches!(
                error,
                NodeError::Profile(ProfileError::Recovery(_))
            ));
        }

        // The identity is an Ed25519 key and the signer answers with it,
        // and what the signer signs does not verify under that key: the
        // signatures are another key's, or the prototype's.
        #[tokio::test]
        async fn a_signer_whose_signatures_are_not_the_identity_s_is_refused() {
            let others: [Arc<dyn Signer>; 2] = [Arc::new(signer(2)), mock_signer("node-a")];
            for signs in others {
                let error = refused(|parts| {
                    parts.signer = Arc::new(Mixed {
                        key: signer(1).public_key(),
                        signs,
                    });
                })
                .await;
                assert!(matches!(error, NodeError::SignerNotEd25519));
            }
        }

        /// A verifier that answers the same to every question.
        struct Always(bool);

        impl Verifier for Always {
            fn verify(&self, _: &PublicKey, _: &[u8], _: &Signature) -> Result<(), VerifyError> {
                if self.0 {
                    Ok(())
                } else {
                    Err(VerifyError::Invalid)
                }
            }
        }

        /// A verifier that asks the crate's Ed25519 verifier.
        struct Wrapping;

        impl Verifier for Wrapping {
            fn verify(
                &self,
                key: &PublicKey,
                msg: &[u8],
                sig: &Signature,
            ) -> Result<(), VerifyError> {
                Ed25519Verifier.verify(key, msg, sig)
            }
        }

        #[tokio::test]
        async fn a_verifier_that_does_not_verify_ed25519_signatures_is_refused() {
            let verifiers: [Arc<dyn Verifier>; 3] = [
                // The prototype's, whose signatures anyone can make.
                Arc::new(TestVerifier),
                // One that takes every signature, and one that takes none.
                Arc::new(Always(true)),
                Arc::new(Always(false)),
            ];
            for verifier in verifiers {
                let error = refused(|parts| parts.verifier = verifier).await;
                assert!(matches!(error, NodeError::VerifierNotEd25519));
            }

            // A verifier of the caller's that verifies as the crate's does
            // is taken.
            let network = Arc::new(InMemoryNetwork::new());
            let mut parts = parts(1, &network);
            parts.verifier = Arc::new(Wrapping);
            assert!(Node::from_parts(parts).await.is_ok());
        }

        #[tokio::test]
        async fn an_identity_already_on_the_network_is_refused() {
            let network = Arc::new(InMemoryNetwork::new());
            let _first = Node::from_parts(parts(1, &network)).await.expect("a node");
            let second = Node::from_parts(parts(1, &network)).await;
            assert!(matches!(
                second.err(),
                Some(NodeError::Network(NetworkError::DuplicateRegistration(id)))
                    if id == identity(1)
            ));
        }

        // The two questions the constructor asks, each on its own.
        #[test]
        fn the_signer_s_question_is_answered_by_an_ed25519_signature_of_the_identity() {
            assert!(signs_ed25519(&signer(1), &identity(1), &profile()));
            // Another key's signature, under the right identity.
            assert!(!signs_ed25519(&signer(2), &identity(1), &profile()));
            // The prototype's signer, whose identity has no link message
            // of the CIP's form at all.
            let alias = PeerId::from_str("node-a").expect("an alias");
            assert!(!signs_ed25519(
                mock_signer("node-a").as_ref(),
                &alias,
                &profile()
            ));
        }

        #[test]
        fn the_verifier_s_questions_are_a_published_vector_and_the_same_over_other_bytes() {
            assert!(verifies_ed25519(&Ed25519Verifier));
            assert!(verifies_ed25519(&Wrapping));
            assert!(!verifies_ed25519(&TestVerifier));
            assert!(!verifies_ed25519(&Always(true)));
            assert!(!verifies_ed25519(&Always(false)));
        }

        // ---- the prototype's constructor ---------------------------------------

        // A node built by `Node::new` is in the prototype profile as
        // before: it reports no epoch engine at work, and it is always in
        // the epoch of its nonce.
        #[tokio::test]
        async fn a_node_of_the_prototype_profile_reports_no_epoch_engine() {
            let id = PeerId::from_str("node-a").expect("an alias");
            let node = Node::new(
                id.clone(),
                7,
                Arc::new(InMemoryNetwork::new()),
                mock_signer("node-a"),
                Arc::new(TestVerifier),
                Arc::new(InMemorySubscriptionRegistry::new()),
                Arc::new(InMemoryTopicRegistry::new()),
                NodeStrategies::relay_only(
                    Arc::new(Selection::new(id.clone(), [0; 32])),
                    Arc::new(UnifiedAcceptance::new(id)),
                ),
                Arc::new(ForwardToRelays),
            )
            .await
            .expect("a node of the prototype profile");

            let status = node.epoch_status();
            assert_eq!(status.phase, EpochPhase::Idle);
            assert_eq!(status.index, None);
            assert_eq!(status.chain, None);
            assert_eq!(
                node.epoch_context(),
                Some(crate::epoch::EpochContext::prototype(7)),
            );
            // The network producer and the one that follows the registries.
            assert_eq!(node.producers.len(), 2);
        }

        // ---- over a network that bounds what it delivers -----------------------

        /// A node of the CIP profile for node 1 over a network whose other
        /// end the test holds, with a window of `window` frames or none.
        async fn probed(window: Option<usize>) -> (Node, Probe) {
            let (network, probe) = ProbeNetwork::new(window);
            let node = Node::from_parts(parts(1, &Arc::new(network)))
                .await
                .expect("a node");
            (node, probe)
        }

        /// A message for the node to apply. It is one the node drops: what
        /// the window counts is that it was applied.
        fn some_message(sequence: u64) -> Message {
            Message::Dissemination(super::message(sequence))
        }

        /// The places of the window: those taken and those free.
        fn places(probe: &Probe) -> (usize, usize) {
            (probe.window().outstanding(), probe.window().free())
        }

        // Six frames through a window of two. A reader takes a place for
        // each frame before it delivers it, so the third is delivered only
        // because the loop gave back the place of one it had applied, and
        // so on. When all are applied every place is free, and there are
        // two of them, no more.
        #[tokio::test(start_paused = true)]
        async fn the_loop_gives_a_place_back_for_each_frame_it_applies() {
            let (_node, probe) = probed(Some(2)).await;
            for sequence in 0..6 {
                let delivering = probe.deliver(identity(2), some_message(sequence));
                tokio::time::timeout(Duration::from_secs(60), delivering)
                    .await
                    .expect("the reader is given a place");
            }
            settle().await;
            assert_eq!(places(&probe), (0, 2));

            // One place for one frame: of two frames that were read, the
            // one that is applied frees its place and the other keeps its
            // own until it is applied too.
            probe.window().admit().await;
            probe.window().admit().await;
            for (sequence, left) in [(6, (1, 1)), (7, (0, 2))] {
                probe.hand_over(Inbound::Frame(RoutingFrame {
                    from: identity(2),
                    message: some_message(sequence),
                }));
                settle().await;
                assert_eq!(places(&probe), left);
            }
        }

        // The places are given back for frames only. While two frames hold
        // the window's places, having been read and not delivered yet,
        // every other event the node applies leaves them taken: one of
        // each kind an event can be that is no message, the end of a
        // session as the network says it among them, and the shutdown
        // last, which ends the loop.
        #[tokio::test(start_paused = true)]
        async fn the_loop_gives_no_place_back_for_an_event_that_is_no_message() {
            let (node, probe) = probed(Some(2)).await;
            probe.window().admit().await;
            probe.window().admit().await;

            let horizon = BlockRef {
                height: 1,
                slot: Slot(1),
                hash: [0xb1; 32],
            };
            let queue = node.events();
            queue.push(Event::Publish(super::message(1)));
            queue.push(Event::MembershipUpdate(MembershipEvent::Joined {
                node: identity(2),
                topics: BTreeSet::from([topic()]),
            }));
            queue.push(Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
                topic: topic(),
                publishers: BTreeSet::new(),
            }));
            queue.push(Event::Synced);
            queue.push(Event::Heartbeat);
            queue.push(Event::Epoch { nonce: 9 });
            queue.push(Event::EpochInputs(Box::new(inputs(0, &[1, 2]))));
            queue.push(Event::TipView(Box::new(TipView {
                horizon,
                narrowings: Vec::new(),
            })));
            queue.push(Event::ChainStatus(ChainStatus::Healthy { horizon }));
            queue.push(Event::PeerDisconnected { peer: identity(3) });
            probe.disconnect(identity(2));
            queue.push(Event::SlotTick { slot: Slot(3) });
            settle().await;
            assert_eq!(node.epoch_status().now, Slot(3), "the events were applied");
            assert_eq!(places(&probe), (2, 0));

            queue.push(Event::Shutdown);
            settle().await;
            assert!(node.event_loop.is_finished(), "the shutdown was applied");
            assert_eq!(places(&probe), (2, 0));
        }

        // A message event that was put on the node's queue directly took
        // no place in the window, and the loop gives none back for it: the
        // count does not go below zero and the window does not grow.
        #[tokio::test(start_paused = true)]
        async fn a_message_event_put_on_the_queue_directly_frees_no_place() {
            let (node, probe) = probed(Some(2)).await;
            let queue = node.events();
            for sequence in 0..5 {
                queue.push(Event::MessageReceived {
                    from: identity(2),
                    message: some_message(sequence),
                });
            }
            queue.push(Event::SlotTick { slot: Slot(3) });
            settle().await;
            assert_eq!(node.epoch_status().now, Slot(3), "the events were applied");
            assert_eq!(places(&probe), (0, 2));
        }

        // The loop tells such an event from a frame: the queue marks what
        // the network's producer put on it. While a frame holds a place,
        // message events put on the queue directly leave it taken, however
        // many are applied, and the frame gives its place back when it is
        // applied itself. So the queue never holds more frames than the
        // window has places.
        #[tokio::test(start_paused = true)]
        async fn a_message_event_put_on_the_queue_directly_leaves_a_frame_its_place() {
            let (node, probe) = probed(Some(2)).await;
            // A frame that was read and is not delivered yet.
            probe.window().admit().await;
            assert_eq!(places(&probe), (1, 1));

            let queue = node.events();
            for sequence in 0..3 {
                queue.push(Event::MessageReceived {
                    from: identity(2),
                    message: some_message(sequence),
                });
            }
            queue.push(Event::SlotTick { slot: Slot(3) });
            settle().await;
            assert_eq!(node.epoch_status().now, Slot(3), "the events were applied");
            assert_eq!(places(&probe), (1, 1));

            // The frame arrives and is applied: its place is free.
            let frame = Inbound::Frame(RoutingFrame {
                from: identity(2),
                message: some_message(3),
            });
            probe.hand_over(frame);
            settle().await;
            assert_eq!(places(&probe), (0, 2));
        }

        /// A verifier that asks the crate's Ed25519 verifier, and keeps
        /// how many places of a window were taken each time it was asked.
        struct Watching {
            window: Arc<InboundWindow>,
            taken: Mutex<Vec<usize>>,
        }

        impl Watching {
            fn taken(&self) -> Vec<usize> {
                self.taken.lock().expect("not poisoned").clone()
            }
        }

        impl Verifier for Watching {
            fn verify(
                &self,
                key: &PublicKey,
                msg: &[u8],
                sig: &Signature,
            ) -> Result<(), VerifyError> {
                let taken = self.window.outstanding();
                self.taken.lock().expect("not poisoned").push(taken);
                Ed25519Verifier.verify(key, msg, sig)
            }
        }

        // A frame holds its place until it has been applied: the place is
        // given back after the transition, not before it. The state asks
        // the verifier while it applies a link message, and the verifier
        // of this node reads the window then. With a window of one, the
        // one place is taken at that moment and free afterwards.
        #[tokio::test(start_paused = true)]
        async fn a_frame_holds_its_place_while_it_is_applied() {
            let (network, probe) = ProbeNetwork::new(Some(1));
            let watching = Arc::new(Watching {
                window: probe.shared_window(),
                taken: Mutex::default(),
            });
            let mut parts = parts(1, &Arc::new(network));
            parts.verifier = watching.clone();
            let node = Node::from_parts(parts).await.expect("a node");
            let queue = node.events();
            queue.push(Event::SlotTick { slot: Slot(0) });
            queue.push(Event::EpochInputs(Box::new(inputs(0, &[1, 2]))));
            settle().await;
            // What the verifier was asked so far no frame was behind.
            let before = watching.taken();
            assert!(before.iter().all(|taken| *taken == 0), "{before:?}");

            probe.deliver(identity(2), link(2, request)).await;
            settle().await;
            let during = watching.taken().split_off(before.len());
            assert!(!during.is_empty(), "the request's signature was checked");
            assert!(during.iter().all(|taken| *taken == 1), "{during:?}");
            assert_eq!(linked(&node), BTreeSet::from([identity(2)]));
            assert_eq!(places(&probe), (0, 1));
        }

        // The node gives its network its answers about its peers when it
        // is built, and what the network is then told is the state as it
        // is at the moment it asks: nothing before the node's first epoch,
        // the members and the dials of the epoch once it is installed,
        // and no link with a peer whose session ended.
        #[tokio::test(start_paused = true)]
        async fn the_node_answers_its_network_about_its_peers_from_its_state_as_it_is() {
            let (node, probe) = probed(None).await;
            let policy = probe.policy().expect("the node gave its answers");
            assert!(!policy.admissible(&identity(2)), "in no epoch");
            assert!(policy.linked().is_empty());

            let queue = node.events();
            queue.push(Event::SlotTick { slot: Slot(0) });
            queue.push(Event::EpochInputs(Box::new(inputs(0, &[1, 2]))));
            settle().await;
            assert!(policy.admissible(&identity(2)), "a member of the topic");
            assert!(!policy.admissible(&identity(3)), "no member of anything");
            assert!(!policy.admissible(&identity(1)), "the node itself");
            // The node dialled its one peer: the dial is a link entry.
            assert_eq!(policy.linked(), BTreeSet::from([identity(2)]));

            probe.disconnect(identity(2));
            settle().await;
            assert!(policy.linked().is_empty(), "the dial went with the session");
            assert!(policy.admissible(&identity(2)), "still a member");
        }

        // A node over a network that has no window gives nothing back and
        // needs none: the in-memory network's handle carries none.
        #[tokio::test(start_paused = true)]
        async fn a_network_without_a_window_is_served_as_before() {
            let (node, probe) = probed(None).await;
            for sequence in 0..4 {
                probe.deliver(identity(2), some_message(sequence)).await;
            }
            node.events().push(Event::SlotTick { slot: Slot(3) });
            settle().await;
            assert_eq!(node.epoch_status().now, Slot(3));

            let network = InMemoryNetwork::new();
            let handle = network.register(identity(5)).await.expect("registers");
            assert!(handle.inbound_window().is_none());
        }

        // ---- over a network that holds sessions --------------------------------

        /// A link message from the numbered node for node 1, carrying
        /// `action` on the topic in epoch zero, signed by the emitter.
        fn link(emitter: u8, action: fn(TopicId) -> ConnectionAction) -> Message {
            let plain = PlainLink {
                emitter: identity(emitter),
                action: action(topic()),
                epoch: EpochIndex::ZERO,
            };
            let preimage = plain
                .signed_bytes(&deployment(), &identity(1))
                .expect("a message with a CIP form");
            let signature = signer(emitter).sign(&preimage);
            Message::Link(LinkMessage { plain, signature })
        }

        fn request(topic: TopicId) -> ConnectionAction {
            ConnectionAction::Request { topic }
        }

        fn accepted(topic: TopicId) -> ConnectionAction {
            ConnectionAction::Accepted { topic }
        }

        /// What the node sent from the `from`-th message on: the peer and
        /// the action of each, which must be a link message on the topic.
        /// What it asks a linked peer in a catch-up round is left out.
        fn link_sends(probe: &Probe, from: usize) -> Vec<(PeerId, ConnectionAction)> {
            probe
                .sent()
                .into_iter()
                .skip(from)
                .filter(|(_, message)| {
                    !matches!(
                        message,
                        Message::Recovery(RecoveryMessage::CatchUpRequest(_))
                    )
                })
                .map(|(to, message)| {
                    let Message::Link(link) = message else {
                        panic!("the node sent something that is no link message");
                    };
                    (to, link.plain.action)
                })
                .collect()
        }

        /// Node 1 in epoch zero with nodes 2 and 3 on the topic, linked
        /// with both: it asked both and both accepted.
        async fn linked_with_two() -> (Node, Probe) {
            let (node, probe) = probed(None).await;
            let queue = node.events();
            queue.push(Event::SlotTick { slot: Slot(0) });
            queue.push(Event::EpochInputs(Box::new(inputs(0, &[1, 2, 3]))));
            settle().await;
            let asks = link_sends(&probe, 0);
            assert!(asks.iter().all(|(_, action)| *action == request(topic())));
            let asked: BTreeSet<PeerId> = asks.into_iter().map(|(to, _)| to).collect();
            assert_eq!(asked, BTreeSet::from([identity(2), identity(3)]));
            for n in [2, 3] {
                probe.deliver(identity(n), link(n, accepted)).await;
            }
            settle().await;
            assert_eq!(linked(&node), BTreeSet::from([identity(2), identity(3)]));
            (node, probe)
        }

        // The network says that the session with a peer ended. The node
        // gives up its links with that peer and with no other, tells
        // nobody, and asks that peer again at its next dial pass; the
        // peer's answer forms the link again.
        #[tokio::test(start_paused = true)]
        async fn a_session_that_ends_takes_the_links_with_its_peer_until_the_next_dial_pass() {
            let (node, probe) = linked_with_two().await;
            let sent = probe.sent().len();

            probe.disconnect(identity(2));
            settle().await;
            assert_eq!(linked(&node), BTreeSet::from([identity(3)]));
            let with_two = |peers: Vec<PeerId>| peers.contains(&identity(2));
            assert!(!with_two(
                node.upstream_relays()
                    .into_iter()
                    .map(|(peer, _, _)| peer)
                    .collect()
            ));
            assert!(!with_two(
                node.downstream_relays()
                    .into_iter()
                    .map(|(peer, _)| peer)
                    .collect()
            ));
            assert_eq!(probe.sent().len(), sent, "nobody is told");

            // The slot clock brings the next dial passes of the epoch.
            let queue = node.events();
            for slot in 1..=40 {
                queue.push(Event::SlotTick { slot: Slot(slot) });
            }
            settle().await;
            let asked = link_sends(&probe, sent);
            assert!(!asked.is_empty(), "a dial pass asks again");
            assert!(
                asked
                    .iter()
                    .all(|ask| *ask == (identity(2), request(topic()))),
                "only the peer whose session ended is asked, and only for a link: {asked:?}"
            );

            probe.deliver(identity(2), link(2, accepted)).await;
            settle().await;
            assert_eq!(linked(&node), BTreeSet::from([identity(2), identity(3)]));
        }

        // The peer whose session ended asks for the link itself, over its
        // new session: it is answered `Accepted` and the link is formed
        // again.
        #[tokio::test(start_paused = true)]
        async fn a_peer_whose_session_ended_is_accepted_again_when_it_asks() {
            let (node, probe) = linked_with_two().await;
            probe.disconnect(identity(3));
            settle().await;
            assert_eq!(linked(&node), BTreeSet::from([identity(2)]));
            let sent = probe.sent().len();

            probe.deliver(identity(3), link(3, request)).await;
            settle().await;
            assert_eq!(link_sends(&probe, sent), [(identity(3), accepted(topic()))]);
            assert_eq!(linked(&node), BTreeSet::from([identity(2), identity(3)]));
        }

        // A node that shuts down hands its last messages to the network,
        // the notices that its links are over, and then has the network
        // write what waits and close: once, and after the last of them.
        #[tokio::test(start_paused = true)]
        async fn a_shutdown_has_the_network_write_what_waits_after_the_last_notice() {
            let (node, probe) = linked_with_two().await;
            let before = probe.sent().len();
            assert!(probe.flushed_after().is_empty(), "not while it runs");

            node.shutdown().await;
            let notices = link_sends(&probe, before);
            let told: BTreeSet<PeerId> = notices.iter().map(|(to, _)| to.clone()).collect();
            assert_eq!(told, BTreeSet::from([identity(2), identity(3)]));
            assert!(notices
                .iter()
                .all(|(_, action)| *action == ConnectionAction::Terminated { topic: topic() }));
            assert_eq!(probe.flushed_after(), [probe.sent().len()]);
        }

        /// The identities of the numbered nodes, in the order given.
        fn identities(numbers: &[u8]) -> Vec<PeerId> {
            numbers.iter().map(|n| identity(*n)).collect()
        }

        // A peer that breaks the link handshake is reported to the
        // network, by the identity the network delivered the message
        // under: one that forwards another node's message, and one whose
        // signature was not made for this node. The node's links are not
        // touched by it.
        #[tokio::test(start_paused = true)]
        async fn a_peer_that_breaks_the_link_handshake_is_reported_to_the_network() {
            let (node, probe) = linked_with_two().await;

            // Node 3's own valid request, delivered by node 2.
            probe.deliver(identity(2), link(3, request)).await;
            settle().await;
            assert_eq!(probe.reported(), identities(&[2]));

            // A request of node 3 signed for another recipient.
            let plain = PlainLink {
                emitter: identity(3),
                action: request(topic()),
                epoch: EpochIndex::ZERO,
            };
            let elsewhere = plain
                .signed_bytes(&deployment(), &identity(9))
                .expect("a message with a CIP form");
            let signature = signer(3).sign(&elsewhere);
            let misdirected = Message::Link(LinkMessage { plain, signature });
            probe.deliver(identity(3), misdirected).await;
            settle().await;
            assert_eq!(probe.reported(), identities(&[2, 3]));
            assert_eq!(linked(&node), BTreeSet::from([identity(2), identity(3)]));
        }

        // What is not a violation of the handshake is not reported: a
        // valid message, a message of another epoch, which an honest peer
        // sends while the two nodes are in different epochs, and a
        // published message whose signature does not verify, for which
        // the link is given up and the peer left its session.
        #[tokio::test(start_paused = true)]
        async fn a_peer_is_not_reported_for_what_is_no_violation_of_the_handshake() {
            let (node, probe) = linked_with_two().await;

            probe.deliver(identity(2), link(2, request)).await;
            let plain = PlainLink {
                emitter: identity(2),
                action: request(topic()),
                epoch: EpochIndex::new(4),
            };
            let preimage = plain
                .signed_bytes(&deployment(), &identity(1))
                .expect("a message with a CIP form");
            let signature = signer(2).sign(&preimage);
            let later = Message::Link(LinkMessage { plain, signature });
            probe.deliver(identity(2), later).await;
            settle().await;
            assert!(probe.reported().is_empty());
            assert_eq!(linked(&node), BTreeSet::from([identity(2), identity(3)]));

            // A message of node 2's on the topic, under a signature that
            // is not one: node 2's link is given up for it.
            let plain = PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: topic(),
                publisher_id: PublisherId::new(signer(2).public_key()),
                parent_hash: None,
                sequence: 1,
                timestamp: Timestamp::from_millis(7),
                payload: MessagePayload::Opaque(Arc::from(b"unsigned".as_slice())),
            };
            let forged = SignedMessage {
                plain,
                signature: Signature::new(vec![0x5a; 64]),
            };
            probe
                .deliver(identity(2), Message::Dissemination(forged))
                .await;
            settle().await;
            assert_eq!(linked(&node), BTreeSet::from([identity(3)]));
            assert!(probe.reported().is_empty());
        }

        // ---- the requests to publish that are answered --------------------------

        /// The nodes 1 and 2 in epoch 3 on the topic, linked with each
        /// other, with the sinks they tell their applications through.
        /// The nodes numbered `registered` are the epoch's members, and
        /// `change` is made to the parts of each node before it is built.
        async fn pair_of(
            registered: &[u8],
            change: impl Fn(u8, &mut NodeParts<InMemoryNetwork>),
        ) -> (Vec<Node>, Vec<Arc<Collected>>) {
            let network = Arc::new(InMemoryNetwork::new());
            let mut nodes = Vec::new();
            let mut sinks = Vec::new();
            for n in [1, 2] {
                let sink = Arc::new(Collected::default());
                let mut parts = parts(n, &network);
                parts.notifications = sink.clone();
                change(n, &mut parts);
                nodes.push(Node::from_parts(parts).await.expect("a node"));
                sinks.push(sink);
            }
            for node in &nodes {
                node.events()
                    .push(Event::EpochInputs(Box::new(inputs(3, registered))));
                node.events().push(Event::SlotTick {
                    slot: Slot(3 * EPOCH_SLOTS),
                });
            }
            settle().await;
            assert_eq!(linked(&nodes[0]), BTreeSet::from([identity(2)]));
            assert_eq!(linked(&nodes[1]), BTreeSet::from([identity(1)]));
            // The next slot: each node asks the other for the heads of
            // the topic's streams and is answered, so that it numbers its
            // publications from then on.
            for node in &nodes {
                node.events().push(Event::SlotTick { slot: PAIRED_AT });
            }
            settle().await;
            (nodes, sinks)
        }

        /// The slot the nodes of [`pair_of`] are at.
        const PAIRED_AT: Slot = Slot(3 * EPOCH_SLOTS + 1);

        /// [`pair_of`] the two nodes alone, with their parts as they are.
        async fn pair() -> (Vec<Node>, Vec<Arc<Collected>>) {
            pair_of(&[1, 2], |_, _| {}).await
        }

        fn payload(bytes: &[u8]) -> Arc<[u8]> {
            Arc::from(bytes)
        }

        /// The answer to a request to publish. A request that is never
        /// answered fails its test here, where it would otherwise hold it
        /// for ever: the runtime's clock is paused, so the limit is
        /// reached as soon as nothing else can happen.
        async fn answered(request: impl Future<Output = PublishOutcome>) -> PublishOutcome {
            tokio::time::timeout(Duration::from_secs(3600), request)
                .await
                .expect("a request to publish is answered")
        }

        /// A message of the numbered node on the topic, signed with its
        /// key over the CIP's bytes.
        fn signed_by(n: u8, sequence: u64, bytes: &[u8]) -> SignedMessage {
            let plain = PlainMessage {
                scheme: crate::SignatureScheme::Ed25519,
                topic: topic(),
                publisher_id: PublisherId::new(signer(n).public_key()),
                parent_hash: None,
                sequence,
                timestamp: Timestamp::from_millis(7),
                payload: MessagePayload::Opaque(Arc::from(bytes)),
            };
            Profile::Cip(profile())
                .sign_message(&signer(n), plain)
                .expect("signed")
        }

        // A local publication is signed by the node, answered once it was
        // accepted and handed to the network, told to the node's own
        // application and received by its peer. The next one follows it.
        #[tokio::test(start_paused = true)]
        async fn a_local_publication_is_answered_and_reaches_the_peer() {
            let (nodes, sinks) = pair().await;

            let outcome = answered(nodes[0].publish_local(topic(), None, payload(b"first"))).await;
            let PublishOutcome::Accepted {
                sequence: 0,
                hash: first,
                forwarded_to: 1,
            } = outcome
            else {
                panic!("the first publication of the stream, sent to one peer: {outcome:?}");
            };
            settle().await;

            let told = deliveries(&sinks[0]);
            let [(message, hash, Origin::Local)] = told.as_slice() else {
                panic!("one delivery of the node's own: {told:?}");
            };
            assert_eq!(*hash, first);
            assert_eq!(
                message.plain.publisher_id,
                PublisherId::new(signer(1).public_key())
            );
            assert_eq!(message.plain.topic, topic());
            assert_eq!(message.plain.parent_hash, None);
            assert_eq!(&*message.plain.payload.opaque_bytes(), b"first");
            assert_eq!(
                deliveries(&sinks[1]),
                vec![(message.clone(), first.clone(), Origin::Peer(identity(1)))]
            );

            let outcome = answered(nodes[0].publish_local(topic(), None, payload(b"second"))).await;
            assert!(
                matches!(
                    outcome,
                    PublishOutcome::Accepted {
                        sequence: 1,
                        forwarded_to: 1,
                        ..
                    }
                ),
                "{outcome:?}"
            );
            settle().await;
            let second = &deliveries(&sinks[1])[1].0;
            assert_eq!(second.plain.parent_hash, Some(first));
        }

        // A request is made when the method is called, not when its
        // future is polled: two requests are numbered in the order of the
        // calls, in whatever order their answers are awaited.
        #[tokio::test(start_paused = true)]
        async fn requests_to_publish_are_taken_in_the_order_they_are_made() {
            let (nodes, _) = pair().await;
            let first = nodes[0].publish_local(topic(), None, payload(b"a"));
            let second = nodes[0].publish_local(topic(), None, payload(b"b"));
            assert!(matches!(
                answered(second).await,
                PublishOutcome::Accepted { sequence: 1, .. }
            ));
            assert!(matches!(
                answered(first).await,
                PublishOutcome::Accepted { sequence: 0, .. }
            ));
            // An answer nobody waits for is let go, and the node goes on.
            drop(nodes[0].publish_local(topic(), None, payload(b"c")));
            settle().await;
            assert!(matches!(
                answered(nodes[0].publish_local(topic(), None, payload(b"d"))).await,
                PublishOutcome::Accepted { sequence: 3, .. }
            ));
        }

        // A refusal reaches the caller as it is.
        #[tokio::test(start_paused = true)]
        async fn a_refused_request_is_answered_with_its_reason() {
            let network = Arc::new(InMemoryNetwork::new());
            let idle = Node::from_parts(parts(1, &network)).await.expect("a node");
            assert_eq!(
                answered(idle.publish_local(topic(), None, payload(b"early"))).await,
                PublishOutcome::Rejected(PublishRejection::NotParticipating)
            );
            assert_eq!(
                answered(idle.publish_signed(signed_by(1, 0, b"early"))).await,
                PublishOutcome::Rejected(PublishRejection::NotParticipating)
            );
            drop(idle);

            let (nodes, sinks) = pair().await;
            let too_large = vec![0u8; 65_537];
            assert_eq!(
                answered(nodes[0].publish_local(topic(), None, Arc::from(too_large))).await,
                PublishOutcome::Rejected(PublishRejection::PayloadTooLarge {
                    len: 65_537,
                    max: 65_536
                })
            );
            assert_eq!(
                answered(nodes[0].publish_local(
                    topic(),
                    Some(signer(2).public_key()),
                    payload(b"x")
                ))
                .await,
                PublishOutcome::Rejected(PublishRejection::NoLocalKey)
            );
            settle().await;
            assert!(deliveries(&sinks[0]).is_empty());
            assert!(deliveries(&sinks[1]).is_empty());
        }

        // A message that is signed already is published as it is, by a
        // node that is not its publisher; a second request for it is a
        // duplicate, and one whose signature does not verify is refused.
        #[tokio::test(start_paused = true)]
        async fn a_signed_publication_is_answered() {
            let (nodes, sinks) = pair().await;
            let theirs = signed_by(2, 0, b"signed elsewhere");
            let hash = Profile::Cip(profile())
                .message_hash(&theirs.plain)
                .expect("a CIP message");

            assert_eq!(
                answered(nodes[0].publish_signed(theirs.clone())).await,
                PublishOutcome::Accepted {
                    sequence: 0,
                    hash: hash.clone(),
                    forwarded_to: 1
                }
            );
            settle().await;
            assert_eq!(
                deliveries(&sinks[1]),
                vec![(theirs.clone(), hash.clone(), Origin::Peer(identity(1)))]
            );
            assert_eq!(
                answered(nodes[0].publish_signed(theirs.clone())).await,
                PublishOutcome::Duplicate { sequence: 0, hash }
            );

            let forged = SignedMessage {
                plain: signed_by(2, 1, b"other bytes").plain,
                signature: theirs.signature,
            };
            assert_eq!(
                answered(nodes[0].publish_signed(forged)).await,
                PublishOutcome::Rejected(PublishRejection::InvalidSignature)
            );
            assert_eq!(linked(&nodes[0]), BTreeSet::from([identity(2)]));
        }

        // A node that was given a signer for a publisher key publishes
        // under it, and its peer takes the message as that publisher's.
        #[tokio::test(start_paused = true)]
        async fn a_node_publishes_under_a_publisher_key_it_was_given_a_signer_for() {
            // Node 9 is registered, so its key may publish on the open
            // topic; no node runs under it.
            let (nodes, sinks) = pair_of(&[1, 2, 9], |n, parts| {
                if n == 1 {
                    parts.local_signers = vec![Arc::new(signer(9))];
                }
            })
            .await;
            let key = signer(9).public_key();

            let outcome = answered(nodes[0].publish_local(
                topic(),
                Some(key.clone()),
                payload(b"under nine"),
            ))
            .await;
            assert!(
                matches!(outcome, PublishOutcome::Accepted { sequence: 0, .. }),
                "{outcome:?}"
            );
            settle().await;
            let received = deliveries(&sinks[1]);
            let [(message, _, Origin::Peer(from))] = received.as_slice() else {
                panic!("one delivery from the peer: {received:?}");
            };
            assert_eq!(*from, identity(1));
            assert_eq!(message.plain.publisher_id, PublisherId::new(key.clone()));

            // The other node was given no such signer.
            assert_eq!(
                answered(nodes[1].publish_local(topic(), Some(key), payload(b"x"))).await,
                PublishOutcome::Rejected(PublishRejection::NoLocalKey)
            );
        }

        // The signers of publisher keys are checked like the node's own:
        // each names a valid Ed25519 key and signs with it.
        #[tokio::test]
        async fn a_signer_of_a_publisher_key_that_is_not_one_is_refused() {
            let error = refused(|parts| parts.local_signers = vec![mock_signer("node-a")]).await;
            assert!(matches!(
                error,
                NodeError::Profile(ProfileError::LocalKeyNotEd25519)
            ));

            let named = signer(9).public_key();
            for signs in [
                Arc::new(signer(2)) as Arc<dyn Signer>,
                mock_signer("node-a"),
            ] {
                let error = refused(|parts| {
                    parts.local_signers = vec![
                        Arc::new(signer(8)),
                        Arc::new(Mixed {
                            key: named.clone(),
                            signs,
                        }),
                    ];
                })
                .await;
                assert!(
                    matches!(&error, NodeError::LocalSignerNotEd25519(key) if *key == named),
                    "{error:?}"
                );
            }
        }

        // Once the event loop has ended nothing answers a request: one
        // made then is answered at once that the node stopped, and so is
        // one that was waiting when the loop ended.
        #[tokio::test(start_paused = true)]
        async fn a_request_the_loop_no_longer_takes_is_answered_that_the_node_stopped() {
            let (mut nodes, _) = pair().await;
            let node = nodes.remove(0);

            // The loop ends with the shutdown event; the node stays.
            node.events().push(Event::Shutdown);
            // Queued behind the shutdown: never applied.
            let waiting = node.publish_local(topic(), None, payload(b"too late"));
            assert_eq!(
                answered(waiting).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );
            assert_eq!(
                answered(node.publish_local(topic(), None, payload(b"later"))).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );
            assert_eq!(
                answered(node.publish_signed(signed_by(2, 0, b"later"))).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );

            // A node that is dropped lets its waiters go as well.
            let other = nodes.remove(0);
            let never = {
                // Held back from the loop: the lock keeps the event from
                // being applied until the node is gone.
                let _held = other.state.lock().expect("not poisoned");
                other.publish_local(topic(), None, payload(b"never"))
            };
            drop(other);
            assert_eq!(
                answered(never).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );
        }

        /// The sink of an application that fails: it panics at the first
        /// message it is told of. (That a catch-up round ended it takes:
        /// the nodes of [`pair_of`] were told so before the test begins.)
        struct Failing;

        impl NotificationSink for Failing {
            fn notify(&self, notification: AppNotification) {
                assert!(
                    matches!(notification, AppNotification::CatchUpCompleted { .. }),
                    "the sink of this test fails"
                );
            }
        }

        /// Whether `stopped` resolves. The runtime's clock is paused, so
        /// the limit is reached as soon as nothing else can happen.
        async fn resolves(stopped: impl Future<Output = ()>) -> bool {
            tokio::time::timeout(Duration::from_secs(3600), stopped)
                .await
                .is_ok()
        }

        // A node whose event loop panics has stopped by itself: whoever
        // awaits that is told, whether they began to wait before or
        // after, and a request that was waiting is answered that the node
        // stopped. A node that is shut down did not stop by itself, and
        // neither did one that is dropped.
        #[tokio::test(start_paused = true)]
        async fn a_loop_that_ends_by_itself_is_told_to_whoever_awaits_it() {
            let (mut nodes, _) = pair_of(&[1, 2], |n, parts| {
                if n == 1 {
                    parts.notifications = Arc::new(Failing);
                }
            })
            .await;
            let failing = nodes.remove(0);
            let before = failing.stopped();
            assert!(!resolves(failing.stopped()).await, "the loop runs");

            // The node tells its application of the publication first,
            // and the sink panics in the loop.
            let request = failing.publish_local(topic(), None, payload(b"x"));
            assert_eq!(
                answered(request).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );
            assert!(resolves(before).await);
            assert!(resolves(failing.stopped()).await);
            // The getters of a node that stopped still answer. Here the
            // sink panicked after the transition, with the state's lock
            // released; the test below has the panic under the lock.
            assert_eq!(failing.status().node_id, identity(1));

            // The loop of a node that is asked to shut down ends as well,
            // and not by itself.
            let asked = nodes.remove(0);
            let early = asked.stopped();
            asked.events().push(Event::Shutdown);
            assert_eq!(
                answered(asked.publish_local(topic(), None, payload(b"x"))).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );
            assert!(!resolves(asked.stopped()).await);
            // Nor does a node that is dropped tell anyone that it stopped.
            drop(asked);
            assert!(!resolves(early).await);
        }

        /// A fan-out policy that fails: it panics when it is asked whom a
        /// message goes to. The node asks inside the transition, with the
        /// state's lock held.
        struct FailingFanout;

        impl FanoutStrategy for FailingFanout {
            fn targets(
                &self,
                _topic: &TopicId,
                _downstream: &BTreeMap<LinkKey, LinkState>,
                _origin: &Origin,
                _exclude: Option<&PeerId>,
            ) -> Vec<PeerId> {
                panic!("the fan-out policy of this test fails");
            }
        }

        // A loop that panics inside a transition holds the state's lock
        // as it does, and the lock is poisoned from then on. The node has
        // stopped by itself like any other whose loop panicked, and every
        // getter still answers, with the state as the transition left it.
        #[tokio::test(start_paused = true)]
        async fn the_getters_of_a_node_that_stopped_inside_a_transition_still_answer() {
            let (mut nodes, _) = pair_of(&[1, 2], |n, parts| {
                if n == 1 {
                    parts.fanout_strategy = Arc::new(FailingFanout);
                }
            })
            .await;
            let failing = nodes.remove(0);
            let mut watcher = failing.watch_status();

            // The node asks its fan-out policy whom the publication goes
            // to, and the policy panics in the transition.
            let request = failing.publish_local(topic(), None, payload(b"x"));
            assert_eq!(
                answered(request).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );
            assert!(resolves(failing.stopped()).await);
            assert!(
                failing.state.is_poisoned(),
                "the loop panicked with the state's lock held"
            );
            // A request made now is answered as one that was waiting.
            assert_eq!(
                answered(failing.publish_local(topic(), None, payload(b"later"))).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );

            // What the publication does not touch reads as it was.
            let status = failing.status();
            assert_eq!(status.node_id, identity(1));
            assert_eq!(status.phase, EpochPhase::Running);
            assert_eq!(failing.epoch_status().phase, EpochPhase::Running);
            assert_eq!(
                failing.epoch_context().map(|epoch| epoch.index),
                Some(EpochIndex::new(3))
            );
            assert_eq!(failing.subscriptions(), vec![topic()]);
            assert!(failing.is_registered(&topic()));
            assert_eq!(failing.candidates(&topic()), vec![identity(2)]);
            // Both relay getters.
            assert_eq!(linked(&failing), BTreeSet::from([identity(2)]));
            assert_eq!(failing.upstream_publishers(), vec![]);
            assert_eq!(failing.downstream_publishers(), vec![]);
            // These two answer; what they say is not this test's.
            let _synced = failing.is_synced();
            let _received = failing.received_messages();

            // A watcher is handed the status of a stopped node as well,
            // the one that watched before and one that begins now.
            assert_eq!(failing.watch_status().borrow().node_id, identity(1));
            assert_eq!(watcher.borrow_and_update().node_id, identity(1));
        }

        // A node of the prototype profile answers that it does not take
        // these requests.
        #[tokio::test(start_paused = true)]
        async fn a_node_of_the_prototype_profile_refuses_the_requests() {
            let id = PeerId::from_str("node-a").expect("an alias");
            let node = Node::new(
                id.clone(),
                7,
                Arc::new(InMemoryNetwork::new()),
                mock_signer("node-a"),
                Arc::new(TestVerifier),
                Arc::new(InMemorySubscriptionRegistry::new()),
                Arc::new(InMemoryTopicRegistry::new()),
                NodeStrategies::relay_only(
                    Arc::new(Selection::new(id.clone(), [0; 32])),
                    Arc::new(UnifiedAcceptance::new(id.clone())),
                ),
                Arc::new(ForwardToRelays),
            )
            .await
            .expect("a node of the prototype profile");
            assert_eq!(
                answered(node.publish_local(topic(), None, payload(b"x"))).await,
                PublishOutcome::Rejected(PublishRejection::UnsupportedProfile)
            );
            let status = node.status();
            assert_eq!(status.node_id, id);
            assert_eq!(status.recovery, None);
        }

        // ---- the status ---------------------------------------------------------

        // The status getter reads the state as it is.
        #[tokio::test(start_paused = true)]
        async fn the_status_names_the_epoch_the_topic_and_the_link() {
            let (nodes, _) = pair().await;
            let status = nodes[0].status();
            assert_eq!(status.node_id, identity(1));
            assert_eq!(status.phase, EpochPhase::Running);
            assert_eq!(
                status.epoch.as_ref().map(|epoch| epoch.index),
                Some(EpochIndex::new(3))
            );
            assert!(status.registered);
            let [shown] = status.topics.as_slice() else {
                panic!("one topic: {status:?}");
            };
            assert_eq!(shown.topic, topic());
            assert_eq!(shown.members, 2);
            assert_eq!(
                shown.links,
                vec![LinkStatus {
                    peer: identity(2),
                    state: LinkState::Active
                }]
            );
        }

        // A watcher holds the status as it is when it begins to watch,
        // and is woken by an event that changes what the node reports,
        // and by no other.
        #[tokio::test(start_paused = true)]
        async fn a_watcher_of_the_status_is_woken_only_when_the_status_changes() {
            let (nodes, _) = pair().await;
            let node = &nodes[0];

            // What happened before anyone watched is in the first value.
            // (The value is taken out of the receiver before the node is
            // asked: a borrow is not held across a call to the node.)
            let mut watcher = node.watch_status();
            let first = Arc::clone(&watcher.borrow_and_update());
            assert_eq!(*first, node.status());
            assert!(!watcher.has_changed().expect("the node lives"));

            // Events that leave the status as it is: the slot the node is
            // at, told again; a request it refuses; a message from a node
            // it holds no link with.
            node.events().push(Event::SlotTick { slot: PAIRED_AT });
            let refused =
                answered(node.publish_local(topic(), Some(signer(2).public_key()), payload(b"x")))
                    .await;
            assert_eq!(
                refused,
                PublishOutcome::Rejected(PublishRejection::NoLocalKey)
            );
            node.events().push(Event::MessageReceived {
                from: identity(7),
                message: Message::Dissemination(signed_by(2, 0, b"unlinked")),
            });
            settle().await;
            assert!(!watcher.has_changed().expect("the node lives"));

            // The clock moves on: the status says so, and the watcher is
            // woken.
            node.events().push(Event::SlotTick {
                slot: Slot(PAIRED_AT.0 + 1),
            });
            settle().await;
            assert!(watcher.has_changed().expect("the node lives"));
            let seen = Arc::clone(&watcher.borrow_and_update());
            assert_eq!(seen.now_slot, Slot(PAIRED_AT.0 + 1));
            assert_eq!(*seen, node.status());

            // An accepted publication changes the counters of the store.
            let outcome = answered(node.publish_local(topic(), None, payload(b"held"))).await;
            assert!(matches!(outcome, PublishOutcome::Accepted { .. }));
            settle().await;
            assert!(watcher.has_changed().expect("the node lives"));
            let held = Arc::clone(&watcher.borrow_and_update());
            assert_eq!(
                held.recovery
                    .as_ref()
                    .map(|recovery| recovery.cached_messages),
                Some(1)
            );
        }

        // While nobody watches the status is not kept up, and a watcher
        // that begins later starts from the status of that moment, not
        // from the one an earlier watcher saw last.
        #[tokio::test(start_paused = true)]
        async fn a_later_watcher_starts_from_the_status_of_its_moment() {
            let (nodes, _) = pair().await;
            let node = &nodes[0];
            let early = node.watch_status();
            let at_first = Arc::clone(&early.borrow());
            drop(early);

            node.events().push(Event::SlotTick {
                slot: Slot(3 * EPOCH_SLOTS + 5),
            });
            settle().await;

            let mut late = node.watch_status();
            assert!(!late.has_changed().expect("the node lives"));
            let now = Arc::clone(&late.borrow_and_update());
            assert_ne!(now, at_first);
            assert_eq!(now.now_slot, Slot(3 * EPOCH_SLOTS + 5));

            // Two watchers are woken alike.
            let second = node.watch_status();
            node.events().push(Event::SlotTick {
                slot: Slot(3 * EPOCH_SLOTS + 6),
            });
            settle().await;
            assert!(late.has_changed().expect("the node lives"));
            assert!(second.has_changed().expect("the node lives"));
        }

        // The loop and a new watcher each read the status under the
        // state's lock and hand it over after: the two can arrive out of
        // their order. The reading of the earlier state then changes
        // nothing, and wakes nobody.
        #[tokio::test(start_paused = true)]
        async fn an_older_reading_of_the_status_never_replaces_a_newer_one() {
            let network = Arc::new(InMemoryNetwork::new());
            let node = Node::from_parts(parts(1, &network)).await.expect("a node");
            let at = |slot: u64| CoreStatus {
                now_slot: Slot(slot),
                ..node.status()
            };
            let feed = StatusFeed::new(at(0));
            let mut watcher = feed.value.subscribe();

            feed.offer((2, at(20)));
            assert!(watcher.has_changed().expect("the feed lives"));
            assert_eq!(watcher.borrow_and_update().now_slot, Slot(20));

            // Read after one event, handed over after the reading that
            // followed two.
            feed.offer((1, at(10)));
            assert!(!watcher.has_changed().expect("the feed lives"));
            assert_eq!(watcher.borrow().now_slot, Slot(20));

            // A reading of the same state says the same and wakes nobody;
            // a later one is taken.
            feed.offer((2, at(20)));
            assert!(!watcher.has_changed().expect("the feed lives"));
            feed.offer((3, at(30)));
            assert!(watcher.has_changed().expect("the feed lives"));
            assert_eq!(watcher.borrow_and_update().now_slot, Slot(30));
        }

        // A watcher that holds the value it borrowed keeps nobody from
        // asking the node: the getters answer, with the state the events
        // left, while the borrow is held, and the watcher is handed the
        // new status once it lets go. On a runtime of several threads, as
        // the binary's is: on one thread the loop and the caller never
        // run at once and the test could not fail.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_getter_is_answered_while_a_watcher_holds_the_status() {
            let network = Arc::new(InMemoryNetwork::new());
            let node = Node::from_parts(parts(1, &network)).await.expect("a node");
            let mut watcher = node.watch_status();
            assert_eq!(watcher.borrow().now_slot, Slot(0));

            let held = watcher.borrow();
            node.events().push(Event::SlotTick { slot: Slot(9) });
            // From another thread, as an application's is: the getter is
            // asked until it shows the event applied.
            let (answered, held_slot) = std::thread::scope(|scope| {
                let (tell, told) = std::sync::mpsc::channel();
                let node = &node;
                scope.spawn(move || {
                    while node.status().now_slot != Slot(9) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let _ = tell.send(());
                });
                let answered = told.recv_timeout(Duration::from_secs(5)).is_ok();
                let held_slot = held.now_slot;
                // Let go before the thread is joined: a getter that waits
                // for the borrow would otherwise never return.
                drop(held);
                (answered, held_slot)
            });
            assert!(
                answered,
                "the getter was not answered while the status was borrowed"
            );
            assert_eq!(held_slot, Slot(0), "the value borrowed is the one held");

            tokio::time::timeout(Duration::from_secs(5), watcher.changed())
                .await
                .expect("the watcher is woken once it has let go")
                .expect("the node lives");
            assert_eq!(watcher.borrow_and_update().now_slot, Slot(9));
        }

        // ---- the handle ---------------------------------------------------------

        // A handle asks what the node asks. Its requests are answered by
        // the node's loop and numbered with the node's own, it reads the
        // status the node reads, and what it watches is woken as the
        // node's watchers are.
        #[tokio::test(start_paused = true)]
        async fn a_handle_is_answered_as_the_node_is() {
            let (nodes, sinks) = pair().await;
            let handle = nodes[0].handle();
            assert_eq!(handle.id(), nodes[0].id());
            assert_eq!(handle.status(), nodes[0].status());

            let by_the_handle = handle.publish_local(topic(), None, payload(b"by the handle"));
            let by_the_node = nodes[0].publish_local(topic(), None, payload(b"by the node"));
            // The requests were made in this order, whichever answer is
            // awaited first: the ids of a handle are the node's.
            let second = answered(by_the_node).await;
            let first = answered(by_the_handle).await;
            assert!(
                matches!(
                    first,
                    PublishOutcome::Accepted {
                        sequence: 0,
                        forwarded_to: 1,
                        ..
                    }
                ),
                "{first:?}"
            );
            assert!(
                matches!(second, PublishOutcome::Accepted { sequence: 1, .. }),
                "{second:?}"
            );
            let signed = answered(handle.clone().publish_signed(signed_by(2, 0, b"signed"))).await;
            assert!(
                matches!(signed, PublishOutcome::Accepted { sequence: 0, .. }),
                "{signed:?}"
            );
            settle().await;
            assert_eq!(deliveries(&sinks[0]).len(), 3);

            let mut watcher = handle.watch_status();
            assert_eq!(**watcher.borrow(), nodes[0].status());
            nodes[0].events().push(Event::SlotTick {
                slot: Slot(PAIRED_AT.0 + 1),
            });
            settle().await;
            assert!(watcher.has_changed().expect("the node lives"));
            assert_eq!(**watcher.borrow_and_update(), nodes[0].status());
            assert_eq!(handle.status().now_slot, Slot(PAIRED_AT.0 + 1));
        }

        // A handle does not keep its node: once the node was shut down a
        // request through the handle is answered that the node stopped,
        // and the handle reads the state the node left.
        #[tokio::test(start_paused = true)]
        async fn a_handle_outlives_its_node_and_is_told_that_it_stopped() {
            let (mut nodes, _) = pair().await;
            let node = nodes.remove(0);
            let handle = node.handle();
            let outcome = answered(handle.publish_local(topic(), None, payload(b"kept"))).await;
            assert!(
                matches!(outcome, PublishOutcome::Accepted { sequence: 0, .. }),
                "{outcome:?}"
            );
            let before = handle.status();
            assert_eq!(before.topics[0].links.len(), 1);

            node.shutdown().await;
            assert_eq!(
                answered(handle.publish_local(topic(), None, payload(b"too late"))).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );
            assert_eq!(
                answered(handle.publish_signed(signed_by(2, 0, b"too late"))).await,
                PublishOutcome::Rejected(PublishRejection::NodeStopped)
            );
            // The node gave up its links as it shut down, and the handle
            // shows that.
            let after = handle.status();
            assert_eq!(after.node_id, before.node_id);
            assert!(after.topics.iter().all(|topic| topic.links.is_empty()));
            // What the node held it still names.
            let held = handle.retained_messages(
                &topic(),
                &signer(1).public_key(),
                SeqRange::new(0, u64::MAX).expect("a range"),
                64,
                1 << 20,
            );
            assert_eq!(held.messages.len(), 1);
            assert_eq!(&*held.messages[0].plain.payload.opaque_bytes(), b"kept");
        }

        // The three queries of a stream, through a handle: the missing
        // ranges, the two messages of one sequence number, and what the
        // node holds.
        #[tokio::test(start_paused = true)]
        async fn a_handle_answers_the_queries_of_a_stream() {
            let (nodes, _) = pair().await;
            let handle = nodes[0].handle();
            let publisher = signer(2).public_key();
            assert_eq!(handle.gap_report(&topic(), &publisher), vec![]);
            assert_eq!(handle.equivocation(&topic(), &publisher, 0), None);

            let one = signed_by(2, 0, b"one");
            let other = signed_by(2, 0, b"other");
            let later = signed_by(2, 3, b"later");
            for message in [&one, &other, &later] {
                let outcome = answered(handle.publish_signed(message.clone())).await;
                assert!(
                    matches!(outcome, PublishOutcome::Accepted { .. }),
                    "{outcome:?}"
                );
            }
            assert_eq!(
                handle.equivocation(&topic(), &publisher, 0),
                Some(EquivocationEvidence {
                    first: one.clone(),
                    second: other.clone(),
                })
            );
            let gaps = handle.gap_report(&topic(), &publisher);
            let ranges: Vec<SeqRange> = gaps.iter().map(|gap| gap.range).collect();
            assert_eq!(ranges, vec![SeqRange::new(1, 2).expect("a range")]);
            let held = handle.retained_messages(
                &topic(),
                &publisher,
                SeqRange::new(0, 3).expect("a range"),
                64,
                1 << 20,
            );
            assert_eq!(held.messages, vec![one, other, later]);
            assert_eq!(held.next, None);
            // The stream of the node's own key holds nothing.
            assert_eq!(
                handle
                    .retained_messages(
                        &topic(),
                        &signer(1).public_key(),
                        SeqRange::new(0, 3).expect("a range"),
                        64,
                        1 << 20,
                    )
                    .messages,
                vec![]
            );
        }
    }
}
