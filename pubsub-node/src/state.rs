//! The node's crate-internal pure core: the explicit state value and the
//! synchronous transition function the event loop drives.
//!
//! [`NodeState`] is a plain struct — no channels, no tasks, no interior
//! locking — so it is constructible and drivable in a synchronous unit test.
//! All mutation — including the node's own subscription set — goes through
//! [`apply`], which performs no protocol I/O and returns the outbound commands
//! ([`Effect`]) the shell must execute. The subscription set is **derived** from
//! the registry membership stream (the node's own entry); the node has no local
//! subscribe/unsubscribe mutator (the subscription list is the source of truth,
//! ADR 0013/0014/0015). Operator log events are emitted inline at the decision
//! sites; they are ambient observability, not part of the transition's contract.
//!
//! The shell side (queue, event loop, producers) lives in `crate::node`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::connection_state::{LinkKey, LinkKind, LinkState};
use crate::crypto::ed25519::parse_public_key;
use crate::crypto::scheme::{SchemeVerifiers, SchemeVerifyError, SignatureScheme};
use crate::crypto::{MessageHash, PublicKey, Signer, Verifier};
use crate::epoch::{EpochContext, EpochInputs};
use crate::event::Event;
use crate::message::{
    ConnectionAction, ConnectionMessage, HandshakeKind, LinkMessage, Message, PlainConnection,
    PlainLink, PlainMessage, SignedMessage,
};
use crate::network::{SessionFlow, TopicFlow};
use crate::peer::PeerId;
use crate::profile::{CipProfile, Profile, ProfileError};
use crate::received::{Origin, ReceivedDelivery};
use crate::recovery::persist::{PersistOp, RestoredRecovery};
use crate::recovery::{AppNotification, DeliverySource, Publishers, Recovery, RecoveryConfig};
use crate::strategies::acceptance::{Admission, ConnectionAcceptanceStrategy};
use crate::strategies::config::NodeStrategies;
use crate::strategies::connection::ConnectionStrategy;
use crate::strategies::fanout::FanoutStrategy;
use crate::strategies::view::NodeView;
use crate::subscription_registry::MembershipEvent;
use crate::topic::TopicId;
use crate::topic_registry::{OpenRule, PublicationPolicy, TopicEntry, TopicRegistryEvent};

/// The node's full mutable state as one explicit value.
///
/// Mutated only under the shell's lock, exclusively via [`apply`] (sole
/// caller: the event loop) — including the subscription set, which is folded
/// from the node's own entry on the registry membership stream rather than a
/// local mutator. The verifier rides along as the immutable service handle the
/// message-received transition consults.
///
/// Holds what the transition reads or writes — nothing more: static
/// shell concerns (the network handle) stay on the node. Peer or registry-derived data joins this struct when a
/// transition first consumes it.
// FR-008: single explicit state value; crate-internal (Clarifications
// 2026-06-09). Field set per the seam contract §1.1 / data-model.md; the
// peers-placement boundary is IMPLEMENTATION_NOTES N-007 (revisit at 008/005).
pub(crate) struct NodeState {
    self_id: PeerId,
    subscriptions: BTreeSet<TopicId>,
    received: Vec<ReceivedDelivery>,
    verifier: Arc<dyn Verifier>,
    /// The verifiers of published messages, by scheme: `verifier` for
    /// Ed25519, and one for each other scheme the node was given
    /// ([`NodeState::install_verifier`]).
    verifiers: SchemeVerifiers,
    /// Per-topic members of each registered topic, folded from the
    /// subscription-registry stream (`Event::MembershipUpdate`). Each set is a
    /// topic's **full membership including this node** (ADR 0038): identical
    /// across subscribers, so driver-owned cores can share one `Arc` per topic
    /// (the folds mutate via `Arc::make_mut` — a clone only when shared, which
    /// a real node's maps never are). Self-exclusion is read-time: the
    /// [`NodeView`] accessors and [`candidates_snapshot`](Self::candidates_snapshot)
    /// never expose the node's own id.
    candidates: BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    /// Registered topics → their authorized publisher keys (empty ⇒ open),
    /// folded from the topic-registry stream (`Event::TopicRegistryUpdate`).
    /// Written only by `handle_topic_registry_update`. The node's **effective**
    /// subscription set — its message accept-filter — is `subscriptions`
    /// intersected with the keys here; a subscribed topic absent here is not yet
    /// (or no longer) a legitimate topic, so its traffic is dropped.
    registered_topics: HashMap<TopicId, TopicEntry>,
    /// **Upstream** links — peers this node receives from — keyed by
    /// [`LinkKey`]. Per kind: `Relay` entries are the node's own pull dials
    /// (full [`LinkState`] lifecycle); `Publisher` entries are accepted inbound
    /// publisher links (inserted `Active` — presence means accepted). Written
    /// by the connection transitions.
    upstream: BTreeMap<LinkKey, LinkState>,
    /// **Downstream** links — peers this node sends to — keyed by [`LinkKey`].
    /// Per kind: `Relay` entries are accepted relay peers (inserted `Active`);
    /// `Publisher` entries are the node's own initiation dials (full
    /// [`LinkState`] lifecycle). Written by the connection transitions.
    downstream: BTreeMap<LinkKey, LinkState>,
    /// The current **epoch** — its index and its randomness, the context the
    /// verifiable edge predicate and the pick draw hash (ADR 0031). In the
    /// prototype profile it is [`EpochContext::prototype`] of the epoch nonce:
    /// the genesis nonce at construction, then the nonce of the last `Epoch`
    /// event. The acceptor verifies inbound requests against it, so it is
    /// event-derived state, not a strategy field. Deliberately decoupled from
    /// the `Heartbeat` dial tick: heartbeats within one epoch re-dial the same
    /// expected set.
    ///
    /// In the CIP profile it is written by the install of an epoch, and it
    /// is the node's epoch only while the engine says the node is in one
    /// ([`NodeState::epoch_context`]).
    epoch: EpochContext,
    /// The epoch engine: where the state's membership, topics and epoch
    /// come from, and in the CIP profile which epoch is installed, which
    /// are prepared, and when the next dial pass is due. A state built by
    /// [`NodeState::new`] is fed by the registry streams and its engine
    /// does nothing.
    epoch_state: EpochState,
    /// The protocol profile: which byte constructions the node speaks. A
    /// state built by [`NodeState::new`] is in the prototype profile, and
    /// [`NodeState::into_cip`] is the only way out of it. The strategy seams
    /// read it through the view, to evaluate the profile's gate and derive
    /// its pick seed; the message dispatch reads it to choose the handshake
    /// vocabulary the node speaks.
    profile: Profile,
    /// The node's signing identity: signs the control messages it emits
    /// (`Request`/`Accepted`/`Terminated`). Rides along as an immutable service
    /// handle beside the verifier; the transition signs inside the pure core so
    /// each `Effect::Send` carries a complete signed message (FR-011).
    signer: Arc<dyn Signer>,
    /// The relay-link selection policy consulted on a `Heartbeat`, beside the
    /// verifier (the immutable service-handle slot). The transition reads it
    /// from the `Heartbeat` arm (ADR 0018/0030).
    connection_strategy: Arc<dyn ConnectionStrategy>,
    /// The fan-out policy consulted at the record point to choose which
    /// downstream peers receive a forward of a recorded message. The deliberate
    /// twin of `connection_strategy`; the v1 implementor is `ForwardToRelays` (ADR 0021).
    fanout_strategy: Arc<dyn FanoutStrategy>,
    /// The relay-link acceptance policy consulted on a verified relay `Request`
    /// to decide whether to accept the emitter as downstream on the topic. The
    /// inbound mirror of `connection_strategy` (ADR 0023).
    acceptance_strategy: Arc<dyn ConnectionAcceptanceStrategy>,
    /// The publisher-link selection policy — a second instance of the same
    /// seam, dialing the node's standing initiation targets on the heartbeat.
    /// `None` (the default) disables publisher links entirely: no dials.
    publisher_strategy: Option<Arc<dyn ConnectionStrategy>>,
    /// The publisher-link acceptance policy — the publisher counterpart of
    /// `acceptance_strategy`, admitting into `upstream` × `Publisher` with its
    /// own disjoint capacity. `None` (the default) silently drops every inbound
    /// publisher request.
    publisher_acceptance: Option<Arc<dyn ConnectionAcceptanceStrategy>>,
    /// Whether this node's relay links use the **symmetric** (bidirectional)
    /// handshake — M4 (ADR 0034). When set, the relay dial pass speaks the
    /// symmetric vocabulary, inbound symmetric requests are admitted (one
    /// accept decision records the link in both directions), and severing a
    /// relay link removes its mirror — on a symmetric node every relay link
    /// is bidirectional by construction. `false` (every other model): inbound
    /// symmetric handshakes are dropped outright.
    symmetric_edges: bool,
    /// Content hashes of every message already accepted, keyed by
    /// `MessageHash::of(&plain)`. The duplicate-suppression set checked at the
    /// shared record point on both paths (after signature verification): an
    /// already-present hash is dropped (`duplicate`), which bounds forwarding in
    /// cyclic meshes and suppresses a re-published / relayed-back copy. Unbounded
    /// in the in-memory model — bounding (LRU/TTL) is deferred (ADR 0021;
    /// `IMPLEMENTATION_NOTES` N-021), needed before larger / longer multi-node runs.
    seen: HashSet<MessageHash>,
    /// Whether the node has **synced** — both registries' initial snapshots are
    /// applied, so the node is at/near the chain tip (ADR 0020). `false` while
    /// `Syncing`; set once by the `Synced` transition, which also establishes
    /// connections. The behavioural mode marker the dial waits on.
    ///
    /// A state of the CIP profile ignores the registry streams and the
    /// `Synced` signal. There the flag is set by the install of the node's
    /// first epoch, which fixes the topics and their members in one step,
    /// and by nothing else.
    synced: bool,
    /// Peer-initiated admissions granted this epoch, per (topic, kind) —
    /// the admissions budget's spent count (ADR 0042). Incremented at the
    /// symmetric admission fold site only (a directional seam's kind-scoped
    /// link scan already equals its admitted set); crossings and idempotent
    /// re-accepts spend nothing; never decremented on severance (the
    /// direction-erased link set cannot attribute a severed link to a past
    /// admission); cleared by the `Epoch` fold — the budget is per-epoch.
    ///
    /// In the CIP profile it is not a counter of its own: it mirrors the
    /// size of `admitted` for the topic, so that the acceptance strategy
    /// reads the same view field in both profiles.
    admitted_counts: BTreeMap<(TopicId, LinkKind), usize>,
    /// CIP profile: the peers granted an admission on each topic in this
    /// epoch. The admission budget of a topic is the size of its set: a peer
    /// enters it when a request it initiated is granted, at most once, and
    /// leaves it only when the epoch changes. A request from a peer already
    /// in the set is granted again without spending, so a peer that requests,
    /// terminates and requests again spends one admission, once. Empty in
    /// the prototype profile, which keeps its counter.
    admitted: BTreeMap<TopicId, BTreeSet<PeerId>>,
    /// CIP profile: the `(topic, peer)` pairs whose dial the peer answered
    /// with `Rejected` in this epoch. The dial pass skips them: a rejected
    /// dialler does not retry that peer within the epoch. Bounded by the
    /// node's own dials (an entry is made only for a dial that was pending);
    /// cleared when the epoch changes. Empty in the prototype profile.
    refused_dials: BTreeSet<(TopicId, PeerId)>,
    /// CIP profile: the `(topic, peer)` pairs a dial pass of this epoch
    /// picked, which are the node's own selections: the pairs it asked, and
    /// the pairs it did not ask because it held their link already or the
    /// peer had refused it. A request from a selected peer is never an
    /// admission, whatever became of the dial since: pending, completed,
    /// refused by the peer or closed by it. The node's own selections do
    /// not spend its admission budget, and admitting other peers cannot
    /// make it refuse one. Bounded by the picks of the node's own selection
    /// strategy; cleared when the epoch changes. Empty in the prototype
    /// profile.
    selected: BTreeSet<(TopicId, PeerId)>,
    /// The identity keys of the nodes registered in the epoch's snapshot:
    /// the keys an open topic of the CIP profile takes as publishers.
    /// Installed with the snapshot; empty until one is, and never read in
    /// the prototype profile, whose open topic takes any key.
    registered_nodes: Arc<BTreeSet<PublicKey>>,
    /// The recovery state: the message store and its settings. Present in
    /// the CIP profile and only there. Where it is present the record point
    /// is the acceptance point ([`recovery::accept`]) and `seen` is not
    /// used; where it is absent the record point keeps its set of hashes.
    recovery: Option<Recovery>,
    /// The publisher keys the node signs publications with beside its
    /// identity key, each with its signer, by public key. The identity
    /// signer is `signer` and is not repeated here. Given with the parts
    /// of the CIP profile; empty in the prototype profile.
    local_signers: BTreeMap<PublicKey, Arc<dyn Signer>>,
    /// The topics on which the node has said that a listed publisher signs
    /// under a scheme it has no verifier for: it says so once a topic, for
    /// as long as it runs.
    unverifiable_told: BTreeSet<TopicId>,
    /// The local publications that sign off the core's task, and those
    /// that wait for them ([`publish`]).
    signing: publish::Signing,
    /// The topic populations the deployment's profile was computed for:
    /// what the status view holds each topic's population against.
    /// Nothing else reads it. Every population in the prototype profile.
    population: PopulationRange,
}

/// Whether a key may publish on a topic, as the node sees it now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// The topic's publication policy in the epoch's snapshot permits the
    /// key, and nothing at the chain tip took that away.
    Authorised,
    /// The topic is not registered, or its publication policy in the
    /// epoch's snapshot does not permit the key.
    NotInSnapshot,
    /// The snapshot permits the key and the chain tip revoked it: a policy
    /// state of the topic confirmed since the epoch's cutoff does not.
    RevokedAtTip,
}

impl Standing {
    /// The cause a message of a publisher with this standing is dropped
    /// for; `None` for a publisher that may publish.
    const fn refusal(self) -> Option<DropCause> {
        match self {
            Self::Authorised => None,
            Self::NotInSnapshot => Some(DropCause::PublisherNotAuthorized),
            Self::RevokedAtTip => Some(DropCause::PublisherRevoked),
        }
    }
}

/// What a state needs, beyond what [`NodeState::new`] takes, to be in the
/// CIP profile. It grows with the parts the CIP profile gains; a state can
/// never be put in that profile without all of them.
pub(crate) struct CipParts {
    /// What the profile is bound to: the deployment.
    pub(crate) profile: CipProfile,
    /// The settings of the epoch engine.
    pub(crate) epoch: EpochConfig,
    /// The settings of recovery: the bounds of the message store among
    /// them.
    pub(crate) recovery: RecoveryConfig,
    /// The topic populations the deployment's profile was computed for.
    pub(crate) population: PopulationRange,
    /// A signer for each publisher key the node publishes under beside
    /// its identity key, which the node's own signer holds.
    pub(crate) local_signers: Vec<Arc<dyn Signer>>,
    /// A verifier for each scheme beside Ed25519 the node verifies
    /// published messages under ([`SchemeVerifiers`]): none, or the
    /// build's ([`crate::crypto::built_scheme_verifiers`]).
    pub(crate) verifiers: Vec<(SignatureScheme, Arc<dyn Verifier>)>,
    /// What the recovery persistence read back when the node started:
    /// nothing for a node that keeps nothing or starts afresh.
    pub(crate) restored: RestoredRecovery,
}

impl NodeState {
    /// Construct the state value from already-parsed inputs. `genesis` is the
    /// initial epoch nonce (the epoch-0 stand-in for the chain-anchored beacon);
    /// an `Epoch` event replaces it. `strategies` carries the four link seams
    /// (the publisher pair optional — `None` disables publisher links).
    // Mirrors `Node::new`'s specified construction contract (see the note
    // there); a config/builder struct is the natural refactor if it grows.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        self_id: PeerId,
        subscriptions: BTreeSet<TopicId>,
        genesis: u64,
        verifier: Arc<dyn Verifier>,
        signer: Arc<dyn Signer>,
        strategies: NodeStrategies,
        fanout_strategy: Arc<dyn FanoutStrategy>,
    ) -> Self {
        Self {
            self_id,
            subscriptions,
            received: Vec::new(),
            verifiers: SchemeVerifiers::new(Arc::clone(&verifier)),
            verifier,
            candidates: BTreeMap::new(),
            registered_topics: HashMap::new(),
            upstream: BTreeMap::new(),
            downstream: BTreeMap::new(),
            epoch: EpochContext::prototype(genesis),
            epoch_state: EpochState::streams(),
            profile: Profile::Prototype,
            signer,
            connection_strategy: strategies.relay_connection,
            fanout_strategy,
            acceptance_strategy: strategies.relay_acceptance,
            publisher_strategy: strategies.publisher_connection,
            publisher_acceptance: strategies.publisher_acceptance,
            symmetric_edges: strategies.symmetric_edges,
            seen: HashSet::new(),
            synced: false,
            admitted_counts: BTreeMap::new(),
            admitted: BTreeMap::new(),
            refused_dials: BTreeSet::new(),
            selected: BTreeSet::new(),
            registered_nodes: Arc::default(),
            recovery: None,
            local_signers: BTreeMap::new(),
            unverifiable_told: BTreeSet::new(),
            signing: publish::Signing::default(),
            population: PopulationRange::ANY,
        }
    }

    /// Put the state in the CIP profile: the only way to leave the prototype
    /// configuration [`NodeState::new`] builds.
    ///
    /// # Errors
    ///
    /// The CIP has one link role, and its identities are Ed25519 keys:
    /// [`ProfileError::RequiresSymmetricLinks`] unless the relay links are
    /// symmetric, which is both the handshake the node speaks and an
    /// acceptance strategy that counts admissions as it grants them, never
    /// from the links still open
    /// ([`ConnectionAcceptanceStrategy::counts_admissions_as_granted`]);
    /// [`ProfileError::PublisherLinksUnsupported`] if either publisher
    /// strategy is present; and [`ProfileError::IdentityNotEd25519`] unless
    /// the node's identity is a valid Ed25519 public key. A node in the CIP
    /// profile keeps a message store, bounded by the recovery settings:
    /// [`ProfileError::Recovery`] if a setting is out of bounds
    /// ([`RecoveryConfig::validate`]). A publisher key the node is to
    /// sign with is a valid Ed25519 public key as well:
    /// [`ProfileError::LocalKeyNotEd25519`] if one is not. A signer of
    /// another scheme signs with a key of that scheme's length
    /// ([`ProfileError::LocalKeyNotOfItsScheme`]), under a scheme the node
    /// is given a verifier for ([`ProfileError::LocalSchemeNotVerified`]):
    /// the node verifies its own publications. A signer of the
    /// node's identity key among them adds nothing, the node's own signer
    /// being the one that signs with that key; of two signers of one key
    /// the first is kept.
    ///
    /// A state in the CIP profile takes its membership, its topics and its
    /// epoch from the snapshots of the epochs it installs, and no longer
    /// from the registry streams. It is in no epoch until the first is
    /// installed.
    ///
    /// Nothing the state held of these before is carried over. Its topics,
    /// its members, its subscriptions (those the constructor was given
    /// among them), its links, the admissions it counted and its readiness
    /// are dropped here, so that a state of the CIP profile holds of them
    /// only what an install wrote. No peer is told of a dropped link: a
    /// caller builds the state and enters the profile before it applies an
    /// event.
    // The parts are the state's to keep: those to come are not `Copy`.
    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn into_cip(mut self, parts: CipParts) -> Result<Self, ProfileError> {
        if !self.symmetric_edges || !self.acceptance_strategy.counts_admissions_as_granted() {
            return Err(ProfileError::RequiresSymmetricLinks);
        }
        if self.publisher_strategy.is_some() || self.publisher_acceptance.is_some() {
            return Err(ProfileError::PublisherLinksUnsupported);
        }
        if parse_public_key(self.self_id.as_public_key().as_bytes()).is_err() {
            return Err(ProfileError::IdentityNotEd25519);
        }
        // Taken apart by name, so that a part added later cannot be left
        // out of the state.
        let CipParts {
            profile,
            epoch,
            recovery,
            population,
            local_signers,
            verifiers,
            restored,
        } = parts;
        recovery.validate()?;
        for (scheme, verifier) in verifiers {
            self.verifiers = self.verifiers.clone().with(scheme, verifier);
        }
        let mut signers = BTreeMap::new();
        for signer in local_signers {
            let key = signer.public_key();
            match signer.scheme() {
                SignatureScheme::Ed25519 => {
                    if parse_public_key(key.as_bytes()).is_err() {
                        return Err(ProfileError::LocalKeyNotEd25519);
                    }
                }
                scheme @ SignatureScheme::SlhDsaSha2_128s => {
                    if key.as_bytes().len() != scheme.public_key_len() {
                        return Err(ProfileError::LocalKeyNotOfItsScheme(scheme));
                    }
                    if !self.verifiers.verifies(scheme) {
                        return Err(ProfileError::LocalSchemeNotVerified(scheme));
                    }
                }
            }
            if key != *self.self_id.as_public_key() {
                signers.entry(key).or_insert(signer);
            }
        }
        // What the registry streams, the constructor and the prototype's
        // handshakes wrote: in the CIP profile each is an install's to
        // write.
        self.subscriptions.clear();
        self.candidates.clear();
        self.registered_topics.clear();
        self.upstream.clear();
        self.downstream.clear();
        self.admitted_counts.clear();
        self.synced = false;
        self.profile = Profile::Cip(profile);
        self.epoch_state = EpochState::snapshots(epoch);
        self.recovery = Some(Recovery::restored(recovery, restored));
        self.local_signers = signers;
        self.population = population;
        Ok(self)
    }

    /// The signer of `key`, if the node signs with it: the node's own
    /// signer for its identity key, or the signer it was given for a
    /// publisher key.
    fn signer_for(&self, key: &PublicKey) -> Option<&Arc<dyn Signer>> {
        if key == self.self_id.as_public_key() {
            Some(&self.signer)
        } else {
            self.local_signers.get(key)
        }
    }

    /// The dissemination epoch the node is in, if it is in one. The link
    /// handshake of the CIP profile builds and accepts messages at this
    /// epoch's index only, and does neither without one; the acceptance
    /// point counts a message's retention from it.
    ///
    /// A node of the prototype profile is always in the epoch of its epoch
    /// nonce. A node of the CIP profile is in an epoch from its first
    /// install, while the installed epoch runs or its topology is kept;
    /// before that, and while the node takes no part, it is in none.
    pub(crate) fn epoch_context(&self) -> Option<&EpochContext> {
        self.epoch_state.in_epoch().then_some(&self.epoch)
    }

    /// What the node reports of its epoch: the phase, the installed
    /// epoch's index, slots and snapshot digest, the slot the clock last
    /// told, for how many slots it has kept an ended epoch, and what the
    /// chain reader last said of itself. A node of the prototype profile reports the idle phase
    /// and no epoch: its epoch is a nonce, not an installed one.
    pub(crate) fn epoch_status(&self) -> EpochStatus {
        self.epoch_state.status()
    }

    /// Every peer the node holds a link entry with: in either direction,
    /// of either kind, on any topic and in any state, a dial that is still
    /// pending among them.
    ///
    /// The node's network asks this before it closes a session to make
    /// room for another: it never closes the session of a peer named
    /// here. It decides nothing about a link.
    pub(crate) fn linked_peers(&self) -> BTreeSet<PeerId> {
        let entries = self.upstream.keys().chain(self.downstream.keys());
        entries.map(|key| key.peer.clone()).collect()
    }

    /// Whether a session with `peer` has any use to the node as it stands:
    /// what the node's network asks before it answers a peer that opens a
    /// connection.
    ///
    /// Never while the node is in no epoch, and never for the node itself.
    /// In an epoch, when one of these holds:
    ///
    /// - the node holds a link entry with the peer, a dial that is still
    ///   pending among them;
    /// - the peer is a member of a topic the node subscribes to, and the
    ///   node's acceptance strategy finds the pair legitimate there: the
    ///   gate of the topic in the node's epoch, where the topic has one.
    ///   Whether the admission budget has room is not asked: a session is
    ///   what a refusal for capacity is answered over;
    /// - the peer and the node are both active members of a topic that is
    ///   live in an epoch the chain reader prepared and the node has not
    ///   installed. A peer that entered that epoch first asks for its
    ///   links there, and the node answers once it has entered it too.
    ///
    /// It is a guard on what holds a session, and decides nothing about a
    /// link: every request is put to the checks of the link handshake
    /// whatever was answered here. A registered peer that shares no topic
    /// with the node, or whose pair fails the gate of every topic they
    /// share, is refused a session by it.
    pub(crate) fn session_admissible(&self, peer: &PeerId) -> bool {
        if !self.epoch_state.in_epoch() || *peer == self.self_id {
            return false;
        }
        let linked =
            |links: &BTreeMap<LinkKey, LinkState>| links.keys().any(|key| key.peer == *peer);
        if linked(&self.upstream) || linked(&self.downstream) {
            return true;
        }
        let view = self.view();
        let legitimate = self.subscriptions.iter().any(|topic| {
            matches!(
                self.acceptance_strategy.admit(peer, topic, &view),
                Admission::Accept | Admission::RejectOverCapacity
            )
        });
        legitimate
            || self
                .epoch_state
                .share_a_prepared_topic(self.self_id.as_public_key(), peer.as_public_key())
    }

    /// Gives the node a verifier for `scheme`, in place of the one it had.
    /// Ed25519's is the one the state was built with, for links as for
    /// messages; this replaces it for published messages only.
    // Used by the tests; the runtime gives it the SLH-DSA verifier when that is built.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn install_verifier(
        &mut self,
        scheme: SignatureScheme,
        verifier: Arc<dyn Verifier>,
    ) {
        self.verifiers = self.verifiers.clone().with(scheme, verifier);
    }

    /// Whether `key` may publish on `topic`: the one authorisation
    /// predicate. The message path asks it for every message, received or
    /// published here.
    ///
    /// A topic that is not registered permits nobody. A restricted topic
    /// permits the keys its policy lists and no other; an empty list
    /// permits nobody. An open topic permits any key in the prototype
    /// profile, and in the CIP profile the identity keys of the nodes
    /// registered in the epoch's snapshot.
    ///
    /// In the CIP profile a key the snapshot's policy permits is revoked
    /// ([`Standing::RevokedAtTip`]) if a policy state of the topic that the
    /// chain confirmed since the epoch's cutoff does not permit it, as the
    /// chain reader's narrowings for the epoch say. It stays revoked for
    /// the rest of the epoch.
    pub(crate) fn publisher_standing(&self, topic: &TopicId, key: &PublicKey) -> Standing {
        self.registered_topics
            .get(topic)
            .map_or(Standing::NotInSnapshot, |entry| {
                self.standing_under(topic, entry, key)
            })
    }

    /// [`publisher_standing`](Self::publisher_standing) for a caller that
    /// holds the topic's registry entry, `topic`'s.
    fn standing_under(&self, topic: &TopicId, entry: &TopicEntry, key: &PublicKey) -> Standing {
        let open = match self.profile {
            Profile::Prototype => OpenRule::AnyKey,
            Profile::Cip(_) => OpenRule::RegisteredNodes(&self.registered_nodes),
        };
        if !entry.policy().authorises(key, open) {
            return Standing::NotInSnapshot;
        }
        // The epoch engine keeps narrowings in the CIP profile only.
        let revoked = self.epoch_state.narrowing(topic).is_some_and(|narrowing| {
            !narrowing.permits_under(key, &self.registered_nodes, entry.scheme_of(key))
        });
        if revoked {
            Standing::RevokedAtTip
        } else {
            Standing::Authorised
        }
    }

    /// The retention of `topic`, in complete epochs, as its registry entry
    /// states it: `None` for a topic that is not registered and for one
    /// whose entry states none.
    pub(crate) fn topic_retention(&self, topic: &TopicId) -> Option<u64> {
        self.registered_topics
            .get(topic)
            .and_then(TopicEntry::retention)
    }

    /// Who may publish on `topic`, as far as its budget depends on it. A
    /// topic the node does not know is taken for an open one.
    pub(crate) fn publishers_of(&self, topic: &TopicId) -> Publishers {
        match self.registered_topics.get(topic).map(TopicEntry::policy) {
            Some(PublicationPolicy::Restricted(listed)) => Publishers::Listed(listed.len()),
            Some(PublicationPolicy::Open) | None => Publishers::Open,
        }
    }

    /// How the messages of `topic` are written to a peer: at the rate at
    /// which the node takes them, the recovered ones among them, which it
    /// sends on like any other. A tick is a second to the transport.
    /// `None` in the prototype profile, which has no budgets.
    pub(crate) fn topic_flow(&self, topic: &TopicId) -> Option<TopicFlow> {
        let publishers = self.publishers_of(topic);
        let total = self.recovery.as_ref()?.topic_rates(publishers).total();
        Some(TopicFlow {
            rate: total.refill,
            burst: total.capacity,
            restricted: matches!(publishers, Publishers::Listed(_)),
        })
    }

    /// What a peer may be writing of the topics the node holds an entry
    /// with `peer` on, added up; `None` with no such topic, and in the
    /// prototype profile.
    pub(crate) fn session_flow(&self, peer: &PeerId) -> Option<SessionFlow> {
        let topics: BTreeSet<&TopicId> = self
            .upstream
            .keys()
            .chain(self.downstream.keys())
            .filter(|key| key.peer == *peer)
            .map(|key| &key.topic)
            .collect();
        topics
            .into_iter()
            .filter_map(|topic| self.topic_flow(topic))
            .map(|flow| SessionFlow {
                rate: flow.rate,
                burst: flow.burst,
            })
            .reduce(|sum, flow| SessionFlow {
                rate: sum.rate.saturating_add(flow.rate),
                burst: sum.burst.saturating_add(flow.burst),
            })
    }

    /// A signed control message for `to` carrying `action`, in the
    /// vocabulary of the node's profile.
    ///
    /// Prototype: the connection message of the `kind` handshake, always
    /// `Some`. CIP: a [`Message::Link`] at the index of the current epoch,
    /// signed for `to` in the node's deployment; `kind` is not read, the CIP
    /// having one handshake. `None` in the CIP profile when the node is in
    /// no epoch, or when the message has no CIP form (`to` is not a 32-byte
    /// key, or the topic is not a 32-byte identifier).
    fn control_message(
        &self,
        to: &PeerId,
        kind: HandshakeKind,
        action: ConnectionAction,
    ) -> Option<Message> {
        match self.profile {
            Profile::Prototype => Some(signed_connection(
                &self.self_id,
                self.signer.as_ref(),
                kind,
                action,
            )),
            Profile::Cip(cip) => {
                let plain = PlainLink {
                    emitter: self.self_id.clone(),
                    action,
                    epoch: self.epoch_context()?.index,
                };
                let preimage = plain.signed_bytes(&cip.deployment, to)?;
                let signature = self.signer.sign(&preimage);
                Some(Message::Link(LinkMessage { plain, signature }))
            }
        }
    }

    /// The read-only view the strategy seams take (ADR 0031) — the one
    /// construction site for [`NodeView`].
    fn view(&self) -> NodeView<'_> {
        NodeView {
            subscriptions: &self.subscriptions,
            self_id: &self.self_id,
            candidates: &self.candidates,
            upstream: &self.upstream,
            downstream: &self.downstream,
            epoch: self.epoch,
            profile: self.profile,
            admitted_counts: &self.admitted_counts,
        }
    }

    /// Whether the node is ready. In the prototype profile: whether it has
    /// synced (both registry snapshots applied), `false` while still
    /// replaying the registries at startup. In the CIP profile: whether it
    /// has installed its first epoch; the `Synced` signal is ignored there.
    #[must_use]
    pub(crate) fn is_synced(&self) -> bool {
        self.synced
    }

    /// Snapshot of every recorded delivery, in processing order.
    #[must_use]
    pub(crate) fn received_snapshot(&self) -> Vec<ReceivedDelivery> {
        self.received.clone()
    }

    /// Snapshot of the node's subscription set — the actual message
    /// accept-filter (unspecified order). This is a **maintained** set: the
    /// folds keep it a subset of the registered topics (strict drop on the
    /// membership side, atomic cascade on a topic removal), so it is returned
    /// directly — no read-time intersection. A topic here is always a
    /// registered, legitimate topic.
    #[must_use]
    pub(crate) fn subscriptions_snapshot(&self) -> Vec<TopicId> {
        self.subscriptions.iter().cloned().collect()
    }

    /// Whether `topic` is currently a registered (legitimate) topic. Read by the
    /// shell's `Node::is_registered` getter (and the state tests).
    pub(crate) fn is_registered(&self, topic: &TopicId) -> bool {
        self.registered_topics.contains_key(topic)
    }

    /// The topics for which a candidate set is held (the candidate map's keys).
    #[cfg(test)]
    pub(crate) fn candidate_topics(&self) -> Vec<TopicId> {
        self.candidates.keys().cloned().collect()
    }

    /// Snapshot of the candidate peers for `topic` (unspecified order; the
    /// node's own id is never included — the stored set holds the full
    /// membership, the exclusion is read-time). Empty if the topic has no
    /// members.
    #[must_use]
    pub(crate) fn candidates_snapshot(&self, topic: &TopicId) -> Vec<PeerId> {
        self.candidates
            .get(topic)
            .map(|peers| {
                peers
                    .iter()
                    .filter(|peer| **peer != self.self_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether the **stored** candidate set for `topic` contains `peer` — the
    /// raw set, no self-exclusion; lets tests pin the full-membership invariant
    /// the self-excluding readers sit on.
    #[cfg(test)]
    pub(crate) fn candidate_set_contains(&self, topic: &TopicId, peer: &PeerId) -> bool {
        self.candidates
            .get(topic)
            .is_some_and(|peers| peers.contains(peer))
    }

    /// Snapshot of the **relay upstream** links — `(peer, topic, state)`
    /// triples the node dialed as message sources, in unspecified order. A
    /// stable clone, unaffected by later events. On a node without publisher
    /// links this is exactly the pre-015 upstream snapshot.
    #[must_use]
    pub(crate) fn upstream_relays(&self) -> Vec<(PeerId, TopicId, LinkState)> {
        self.upstream
            .iter()
            .filter(|(key, _)| key.kind == LinkKind::Relay)
            .map(|(key, state)| (key.peer.clone(), key.topic.clone(), *state))
            .collect()
    }

    /// Snapshot of the **relay downstream** links — `(peer, topic)` pairs the
    /// node accepted as fan-out destinations, in unspecified order. A stable
    /// clone, unaffected by later events.
    #[must_use]
    pub(crate) fn downstream_relays(&self) -> Vec<(PeerId, TopicId)> {
        self.downstream
            .iter()
            .filter(|(key, _)| key.kind == LinkKind::Relay)
            .map(|(key, _)| (key.peer.clone(), key.topic.clone()))
            .collect()
    }

    /// Snapshot of the **publisher upstream** links — `(peer, topic)` pairs
    /// whose inbound initiation links the node accepted, in unspecified order.
    #[must_use]
    pub(crate) fn upstream_publishers(&self) -> Vec<(PeerId, TopicId)> {
        self.upstream
            .iter()
            .filter(|(key, _)| key.kind == LinkKind::Publisher)
            .map(|(key, _)| (key.peer.clone(), key.topic.clone()))
            .collect()
    }

    /// Snapshot of the **publisher downstream** links — `(peer, topic, state)`
    /// triples the node dialed as standing targets for its own publications,
    /// in unspecified order.
    #[must_use]
    pub(crate) fn downstream_publishers(&self) -> Vec<(PeerId, TopicId, LinkState)> {
        self.downstream
            .iter()
            .filter(|(key, _)| key.kind == LinkKind::Publisher)
            .map(|(key, state)| (key.peer.clone(), key.topic.clone(), *state))
            .collect()
    }
}

/// Crate-internal access for the experiments framework (feature
/// `experiments`; never compiled into the default build): direct state writes
/// for the driver's pre-population fast path and cheap read accessors for
/// driver-owned measurement (measurement never reads logs). The writes mirror
/// what the real folds produce; they perform no validation and emit no
/// effects, which is exactly the fast path's contract — the faithful mode
/// exists to assert the equivalence on small populations.
// 016-FR-008, 016-FR-017, 016-FR-027 (crate-internal access only), 016-FR-032.
#[cfg(feature = "experiments")]
impl NodeState {
    /// Register `topic` directly — the pre-population counterpart of folding
    /// `TopicRegistryEvent::Registered` (empty `publishers` ⇒ open topic).
    pub(crate) fn prepopulate_registered_topic(
        &mut self,
        topic: TopicId,
        publishers: std::collections::BTreeSet<crate::crypto::PublicKey>,
    ) {
        self.registered_topics
            .insert(topic, TopicEntry::from_publishers(publishers));
    }

    /// Add `topic` to the node's subscription set directly. The caller keeps
    /// the maintained invariant: the topic must already be registered.
    pub(crate) fn prepopulate_subscription(&mut self, topic: TopicId) {
        self.subscriptions.insert(topic);
    }

    /// Install the membership set for `topic` directly. The caller keeps the
    /// fold invariants: the set is the topic's **full membership including
    /// this node** (self-exclusion is read-time, ADR 0038), and the topic is
    /// already registered. Taking the `Arc` lets the driver hand every core
    /// the same shared set.
    pub(crate) fn prepopulate_candidates(&mut self, topic: TopicId, peers: Arc<BTreeSet<PeerId>>) {
        self.candidates.insert(topic, peers);
    }

    /// Set the readiness flag directly. Unlike the `Synced` fold this runs no
    /// readiness dial — firing the dial tick is the driver's own phase.
    pub(crate) fn prepopulate_synced(&mut self) {
        self.synced = true;
    }

    /// Install an already-`Active` upstream entry of `kind` directly (the
    /// scripted-topology path: the dial handshake is bypassed entirely).
    pub(crate) fn prepopulate_active_upstream(
        &mut self,
        peer: PeerId,
        topic: TopicId,
        kind: LinkKind,
    ) {
        self.upstream
            .insert(LinkKey::new(topic, peer, kind), LinkState::Active);
    }

    /// Install an `Active` downstream entry of `kind` directly
    /// (scripted-topology path).
    pub(crate) fn prepopulate_downstream(&mut self, peer: PeerId, topic: TopicId, kind: LinkKind) {
        self.downstream
            .insert(LinkKey::new(topic, peer, kind), LinkState::Active);
    }

    /// Whether the node holds an `Active` downstream link of `kind` for
    /// `(topic, peer)` — the driver's send-attribution read. Borrow-only
    /// scan; the map is dial-degree-sized.
    pub(crate) fn has_active_downstream(
        &self,
        topic: &TopicId,
        peer: &PeerId,
        kind: LinkKind,
    ) -> bool {
        self.downstream.iter().any(|(key, state)| {
            key.kind == kind
                && &key.topic == topic
                && &key.peer == peer
                && *state == LinkState::Active
        })
    }

    /// Whether the content hash is in the duplicate-suppression set — i.e. the
    /// node has accepted a message with this content (published or received).
    pub(crate) fn has_seen(&self, hash: &MessageHash) -> bool {
        self.seen.contains(hash)
    }

    /// The current epoch nonce (the single-epoch assertion surface): `Some`
    /// whenever the epoch's randomness is a nonce, which it always is in the
    /// prototype profile.
    pub(crate) fn epoch_nonce(&self) -> Option<u64> {
        self.epoch.randomness.as_nonce()
    }

    /// Number of recorded deliveries, without cloning the record list.
    pub(crate) fn received_len(&self) -> usize {
        self.received.len()
    }

    /// Borrow the recorded deliveries (processing order), without cloning.
    pub(crate) fn received(&self) -> &[ReceivedDelivery] {
        &self.received
    }
}

/// Outbound commands the shell executes on the transition's behalf.
///
/// The transition itself performs no protocol I/O; it returns these and the
/// shell's effect executor (in `crate::node`) carries them out outside the
/// state lock. Crate-internal, like [`NodeState`].
pub(crate) enum Effect {
    /// Send `message` to the peer registered under `to`. Every wire action a
    /// connection transition takes — a `Request`, an `Accepted`, a
    /// `Terminated` notice — reduces to this single effect, so the executor
    /// has one send arm (R4).
    Send {
        /// The peer to deliver to.
        to: PeerId,
        /// The message to send.
        message: Message,
    },
    /// The semantic misbehavior signal, with one of three meanings that
    /// [`Effect::is_handshake_violation`] and
    /// [`Effect::is_response_violation`] tell apart.
    ///
    /// **A severed link**: an `Active` upstream forwarded a payload that
    /// failed signature verification after passing every earlier check
    /// (FR-017), and the transition removed the link that admitted it. The
    /// executor logs it (`connection_severed`, warn). In the CIP profile
    /// the same is said of a peer whose answer to a catch-up request
    /// carries such a message: the node asked the peer because it holds a
    /// link with it on the topic, and gives up every link it holds with
    /// the peer there. An answer is taken only from a peer the node still
    /// holds a link with, so the report is of a link that was held.
    ///
    /// **A link-handshake violation** (CIP profile): the peer delivered a
    /// link message that carries another emitter than itself, or whose
    /// signature does not verify for this node. Nothing is severed, and
    /// there may be no link with the peer at all. The executor logs it
    /// (`link_violation`, warn) and tells the network, which ends the
    /// peer's session if it holds one.
    ///
    /// **A response no response may be** (CIP profile): the peer answered
    /// a request of the recovery exchange the node had pending at it with
    /// a response that is not one a response to that request may be: it
    /// holds more than a response may, messages of another stream or
    /// outside the range asked for, a run that is not consecutive or
    /// whose messages do not name one another, and the like. No message
    /// of it was looked at, nothing is severed, and the node asks the
    /// peer nothing more in this epoch. The executor logs it
    /// (`recovery_violation`, warn). The network is not told: the
    /// consequence is the node's own, to ask this peer no more.
    ///
    /// A future blacklist consumes this variant without reshaping the
    /// transition's output.
    Misbehaved {
        /// The offending peer: the one that delivered the message.
        peer: PeerId,
        /// The topic the severed link was for. In a handshake violation,
        /// the topic the message names: **unverified**, and for a topic
        /// given by name text of the peer's choosing, which an executor
        /// does not show to the operator. For a response no response may
        /// be, the topic of the node's request, which is the node's own.
        topic: TopicId,
        /// Which link class was severed (the admitting link's kind). In a
        /// handshake violation and for a response no response may be,
        /// `Relay`: the one link class of the CIP profile.
        kind: LinkKind,
        /// A static cause tag for the operator log.
        cause: &'static str,
    },
    /// Tell the application: a message was accepted, or something about a
    /// stream changed. The executor hands the notification to the node's
    /// notification sink. Emitted by the acceptance point of the CIP
    /// profile; a node in the prototype profile emits none.
    Notify(AppNotification),
    /// Keep the inputs of an epoch the node installed from the chain, with
    /// the narrowings it has come to, as the base of frozen epochs after a
    /// restart: the executor hands them to the node's epoch store, if it
    /// has one. Emitted at the install and when the epoch's narrowings
    /// change; the latest for an epoch replaces the ones before.
    KeepEpoch(Box<EpochInputs>),
    /// Make durable what the recovery persistence keeps: the executor
    /// hands the operation to the node's persistence and waits for it
    /// before it runs the next effect. Emitted by a node of the CIP
    /// profile whose persistence is on. A cursor precedes the delivery
    /// and the sends of the publication it belongs to, and a node that
    /// cannot write it stops: nothing of the publication goes out. Any
    /// other operation that fails is reported and the node goes on.
    Persist(PersistOp),
    /// Sign `preimage` with `signer` off the core's task, and push the
    /// signature back as [`Event::PublicationSigned`] with `request_id`;
    /// `None` in place of the signature if signing failed. A local
    /// publication under a scheme whose signatures take long to make
    /// ([`publish::Signing`]): the core keeps the message it numbered, and
    /// takes nothing of it back. If the node stops before the signature
    /// comes, the request is answered that it stopped.
    Sign {
        /// The request the publication is.
        request_id: u64,
        /// The signer of the publication's key.
        signer: Arc<dyn Signer>,
        /// What the signature is over: the numbered message's signature
        /// input.
        preimage: Vec<u8>,
    },
    /// The answer to a request to publish ([`Event::PublishLocal`],
    /// [`Event::PublishSigned`]): what became of it. Each request is
    /// answered once, after the delivery and the sends of an accepted
    /// publication, as the last effect of the request's transition; a
    /// publication signed off the core is answered in the transition its
    /// signature comes back in ([`publish::Signing`]). The executor hands
    /// it to whoever waits for the request's answer.
    PublishOutcome {
        /// The id the request carried.
        request_id: u64,
        /// What became of the request.
        outcome: PublishOutcome,
    },
}

impl Effect {
    /// Whether this is the report of a link-handshake violation: a
    /// [`Effect::Misbehaved`] that severs nothing and whose topic is
    /// unverified. `false` for a severed link and for every other effect.
    pub(crate) fn is_handshake_violation(&self) -> bool {
        matches!(self, Self::Misbehaved { cause, .. } if DropCause::tags_handshake_violation(cause))
    }

    /// Whether this is the report of a response of the recovery exchange
    /// that is not one a response to its request may be: a
    /// [`Effect::Misbehaved`] that severs nothing and whose topic is the
    /// one the node asked about. `false` for a severed link, for a
    /// handshake violation and for every other effect.
    pub(crate) fn is_response_violation(&self) -> bool {
        matches!(self, Self::Misbehaved { cause, .. } if DropCause::tags_response_violation(cause))
    }
}

/// The single state-transition function. Synchronous; no protocol I/O.
///
/// Dispatches each event to its named handler and returns the effects the
/// shell must execute. Pre-connection every path returns an empty list.
///
/// Which events feed a state's membership, topics and epoch depends on its
/// registry mode, and a state is never fed by both sets. A state fed by the
/// registry streams (the prototype profile) ignores the slot tick and the
/// prepared epochs. A state fed by snapshots (the CIP profile) ignores the
/// two registry streams, the readiness signal and the epoch nonce: what
/// they carry would otherwise replace, between two installs, what the
/// epoch's snapshot fixed.
///
/// The end of a peer's session is acted on by a state of the CIP profile
/// alone ([`link::handle_peer_disconnected`]): the prototype profile's
/// network holds no session, and its state ignores the event.
///
/// A request to publish is answered by every state, with exactly one
/// [`Effect::PublishOutcome`]; a state of the prototype profile answers
/// that it does not take such requests ([`publish`]).
// FR-008 purity (ambient tracing permitted per spec Assumptions / ADR 0011);
// one dispatch arm per Event variant and registry mode — new variants add a
// handler, not edits to existing arms (FR-012).
pub(crate) fn apply(state: &mut NodeState, event: Event) -> Vec<Effect> {
    let mode = state.epoch_state.mode();
    match (event, mode) {
        (Event::MessageReceived { from, message }, _) => {
            handle_message_received(state, from, message)
        }
        (Event::Publish(signed), _) => handle_publish(state, signed),
        (
            Event::PublishLocal {
                request_id,
                topic,
                publisher,
                payload,
                timestamp,
            },
            _,
        ) => publish::handle_publish_local(
            state,
            request_id,
            publish::LocalPublication {
                topic,
                publisher,
                payload,
                timestamp,
            },
        ),
        (
            Event::PublishSigned {
                request_id,
                message,
            },
            _,
        ) => publish::handle_publish_signed(state, request_id, message),
        (
            Event::PublicationSigned(crate::event::SignedBack {
                request_id,
                signature,
            }),
            _,
        ) => publish::handle_publication_signed(state, request_id, signature),
        (Event::Heartbeat, _) => handle_heartbeat(state),
        (Event::Shutdown, _) => handle_shutdown(state),
        (Event::MembershipUpdate(update), RegistryMode::Streams) => {
            handle_membership_update(state, update)
        }
        (Event::TopicRegistryUpdate(update), RegistryMode::Streams) => {
            handle_topic_registry_update(state, update)
        }
        (Event::Synced, RegistryMode::Streams) => handle_synced(state),
        (Event::Epoch { nonce }, RegistryMode::Streams) => handle_epoch(state, nonce),
        (Event::SlotTick { slot }, RegistryMode::Snapshots) => epoch::handle_slot_tick(state, slot),
        (Event::EpochInputs(inputs), RegistryMode::Snapshots) => {
            epoch::handle_epoch_inputs(state, inputs)
        }
        (Event::TipView(view), RegistryMode::Snapshots) => epoch::handle_tip_view(state, &view),
        (Event::LastChainEpoch(inputs), RegistryMode::Snapshots) => {
            epoch::handle_last_chain_epoch(state, inputs)
        }
        (Event::ChainStatus(status), RegistryMode::Snapshots) => {
            epoch::handle_chain_status(state, status)
        }
        (Event::PeerDisconnected { peer }, RegistryMode::Snapshots) => {
            link::handle_peer_disconnected(state, &peer)
        }
        (
            Event::MembershipUpdate(_)
            | Event::TopicRegistryUpdate(_)
            | Event::Synced
            | Event::Epoch { .. },
            RegistryMode::Snapshots,
        )
        | (
            Event::SlotTick { .. }
            | Event::EpochInputs(_)
            | Event::TipView(_)
            | Event::LastChainEpoch(_)
            | Event::ChainStatus(_)
            | Event::PeerDisconnected { .. },
            RegistryMode::Streams,
        ) => {
            tracing::debug!(
                target: "pubsub_node::node",
                event = "event_ignored",
                cause = "registry_mode",
                self_id = %state.self_id,
            );
            Vec::new()
        }
    }
}

/// Transition for the connection **heartbeat** — the dial tick, or "round"
/// (ADR 0030/0031).
///
/// Consults the node's connection-selection strategy for the expected upstream
/// set over the current epoch nonce and applies it as the diff: dial everything
/// expected that is not already `Active`. A pair not held gains an
/// `AwaitingAccept` entry and a `Request`; a pair still at `AwaitingAccept` keeps
/// its entry and is re-requested; an `Active` pair is left alone. Expected-set
/// membership never removes anything (cross-epoch rotation/teardown is
/// deferred). Within one epoch the expected set is stable, so a repeated
/// heartbeat is a pure retry pass. The strategy reads the membership-derived
/// `subscriptions` field and the current epoch nonce (005 FR-006).
///
/// Gated on readiness, symmetric to the inbound-request gate (ADR 0031): a
/// dial pass over a partially-folded candidate view floors B to 1 and dials
/// everyone folded so far — synced acceptors verify those dials under the full
/// view's larger B and silently drop them, each a stranded `AwaitingAccept`
/// entry. `handle_synced` flips the flag before its readiness dial, so the
/// production path is unaffected; only an injected pre-sync heartbeat is
/// dropped.
///
/// The requests are built by [`NodeState::control_message`], in the
/// vocabulary of the node's profile. In the CIP profile the pass dials
/// inside an epoch only: a node that has installed no epoch, or takes no
/// part, dials nobody. It skips a peer that answered `Rejected` on the
/// topic in this epoch: a rejected dialler does not retry that peer within
/// the epoch. Every peer the pass picks is remembered as one of the node's
/// own selections of the epoch: the peers it asks, and the peers it does
/// not ask because it holds their link or they refused it. A pick that has
/// no message in the node's profile is not remembered.
///
/// In the CIP profile the pass is made by the install of an epoch and then
/// by the slot clock, at the retries the epoch engine schedules.
fn handle_heartbeat(state: &mut NodeState) -> Vec<Effect> {
    if !state.synced {
        tracing::info!(
            target: "pubsub_node::node",
            event = "heartbeat_dropped",
            cause = "not_synced",
            self_id = %state.self_id,
        );
        return Vec::new();
    }
    let cip = matches!(state.profile, Profile::Cip(_));
    if cip && state.epoch_context().is_none() {
        return Vec::new();
    }
    let view = state.view();
    let expected_relay = state.connection_strategy.expected_links(&view);
    // The publisher pass runs unconditionally whenever a publisher strategy is
    // configured — its picks never depend on the relay topology (M3: standing
    // initiation links are always established).
    let expected_publish = state
        .publisher_strategy
        .as_ref()
        .map(|strategy| strategy.expected_links(&view));
    // A symmetric node's relay picks are dialed under the symmetric
    // vocabulary — one handshake establishes the link in both directions
    // (ADR 0034); the stored entries stay relay-class either way.
    let relay_handshake = if state.symmetric_edges {
        HandshakeKind::Symmetric
    } else {
        HandshakeKind::Relay
    };

    let mut effects = Vec::new();
    // Relay pass: dials land in `upstream` (the node will receive).
    for (peer, topic) in expected_relay {
        let key = LinkKey::new(topic.clone(), peer.clone(), LinkKind::Relay);
        let held = state.upstream.get(&key).copied();
        // The pair as the CIP profile's two sets hold it.
        let pair = cip.then(|| (topic.clone(), peer.clone()));
        let refused = pair
            .as_ref()
            .is_some_and(|pair| state.refused_dials.contains(pair));
        if held == Some(LinkState::Active) || refused {
            // Not asked, and picked all the same: the peer is a selection
            // of the epoch, also when no earlier pass of the epoch picked
            // it and the link is held through an admission.
            if let Some(pair) = pair {
                state.selected.insert(pair);
            }
            continue;
        }
        // The request first, the pending entry after: a dial that has no
        // message in the node's profile leaves nothing behind.
        let Some(message) =
            state.control_message(&peer, relay_handshake, ConnectionAction::Request { topic })
        else {
            continue;
        };
        if held.is_none() {
            state.upstream.insert(key, LinkState::AwaitingAccept);
        }
        // A peer the node asks is one it selected, for the epoch.
        if let Some(pair) = pair {
            state.selected.insert(pair);
        }
        effects.push(Effect::Send { to: peer, message });
    }
    // Publisher pass: dials land in `downstream` (the node will send its own
    // publications). Same diff-and-retry semantics as the relay pass.
    for (peer, topic) in expected_publish.into_iter().flatten() {
        let key = LinkKey::new(topic.clone(), peer.clone(), LinkKind::Publisher);
        let held = state.downstream.get(&key).copied();
        if held == Some(LinkState::Active) {
            continue;
        }
        let Some(message) = state.control_message(
            &peer,
            HandshakeKind::Publisher,
            ConnectionAction::Request { topic },
        ) else {
            continue;
        };
        if held.is_none() {
            state.downstream.insert(key, LinkState::AwaitingAccept);
        }
        effects.push(Effect::Send { to: peer, message });
    }
    effects
}

/// Transition for the `Synced` signal — the node has replayed both registries'
/// initial snapshots and is at/near the chain tip (ADR 0020).
///
/// Flips the node from `Syncing` to `Synced` (the behavioural-mode marker the
/// dial waits on) and establishes connections once, on that rising edge. The
/// registry indexer pushes `Synced` exactly once after folding both snapshots;
/// the edge guard makes a redundant `Synced` a harmless no-op.
fn handle_synced(state: &mut NodeState) -> Vec<Effect> {
    if state.synced {
        return Vec::new();
    }
    state.synced = true;
    // v1 fires a single heartbeat on the readiness edge; periodic heartbeats
    // are a later feature (ADR 0030/0031).
    handle_heartbeat(state)
}

/// Transition for a new **epoch** (ADR 0031): fold the carried nonce — the
/// randomness context the verifiable edge predicate hashes on both seams.
///
/// Produces no effects: whether to re-dial under the new nonce is the driver's
/// choice, via a following `Heartbeat`. Keeping the fold and the dial separate
/// is what lets a driver run a two-phase barrier (advance every node's epoch,
/// then dial), narrowing the cross-node verification skew an epoch change opens.
///
/// Reached in the prototype profile only. A state of the CIP profile ignores
/// the event: its epoch changes by an install of the epoch engine
/// ([`epoch`]), which clears what that profile keeps per epoch.
fn handle_epoch(state: &mut NodeState, nonce: u64) -> Vec<Effect> {
    state.epoch = EpochContext::prototype(nonce);
    // The admissions budget is per-epoch (ADR 0042): rotation refunds it.
    state.admitted_counts.clear();
    Vec::new()
}

/// Build a prototype-profile control message signed by the node's own
/// signer, with the node's own id as the carried emitter, wrapped in the
/// `kind` handshake's message variant (the signature binds emitter, action,
/// topic, and handshake kind). Reached through
/// [`NodeState::control_message`].
fn signed_connection(
    self_id: &PeerId,
    signer: &dyn Signer,
    kind: HandshakeKind,
    action: ConnectionAction,
) -> Message {
    let plain = PlainConnection {
        emitter: self_id.clone(),
        action,
    };
    let signature = signer.sign(&plain.signed_bytes(kind));
    Message::connection(kind, ConnectionMessage { plain, signature })
}

/// Transition for the graceful-shutdown trigger.
///
/// Clears both link collections and emits one `Terminated` notice per held
/// **link** — both directions, both kinds, any state, including
/// `AwaitingAccept` dials. The notices are deduplicated by [`LinkKey`]: a link
/// held in both directions (every symmetric link, by construction) is one
/// link and gets one notice — the counterpart's teardown removes both halves
/// either way. A peer holding links of both kinds still gets one notice per
/// kind (distinct keys). The notices are built by
/// [`NodeState::control_message`], in the vocabulary of the node's profile.
fn handle_shutdown(state: &mut NodeState) -> Vec<Effect> {
    let effects = terminations(state);
    state.upstream.clear();
    state.downstream.clear();
    // The publications being signed, and those that wait for them, are
    // answered by the shell as the loop ends: the node stopped.
    state.signing.clear();
    // After the notices: the last tracker snapshot, if the node keeps one.
    let mut effects = effects;
    effects.extend(recovery::on_shutdown(state));
    effects
}

/// A `Terminated` notice for every link the node holds, in both roles and
/// any state, to the peer at its other end. The links are not touched.
fn terminations(state: &NodeState) -> Vec<Effect> {
    // Each notice speaks the vocabulary its link was established under: on a
    // symmetric node the relay-class links are symmetric-handshake links.
    let symmetric = state.symmetric_edges;
    let terminate = |key: LinkKey| {
        let handshake = match key.kind {
            LinkKind::Relay if symmetric => HandshakeKind::Symmetric,
            LinkKind::Relay => HandshakeKind::Relay,
            LinkKind::Publisher => HandshakeKind::Publisher,
        };
        let message = state.control_message(
            &key.peer,
            handshake,
            ConnectionAction::Terminated { topic: key.topic },
        )?;
        Some(Effect::Send {
            to: key.peer,
            message,
        })
    };

    let keys: BTreeSet<LinkKey> = state
        .upstream
        .keys()
        .chain(state.downstream.keys())
        .cloned()
        .collect();
    keys.into_iter().filter_map(terminate).collect()
}

/// Transition for a topic-registry delta — the **defensive** fold.
///
/// Maintains the `registered_topics` projection (topic → authorized publishers,
/// empty ⇒ open) as the source of truth for which topics legitimately exist. The
/// fold validates rather than assumes: only `Registered` creates a topic; a
/// `PublishersChanged` for a topic that is not currently registered is dropped
/// (logged), not auto-created; a `Removed` **cascades atomically** — within this
/// one fold it drops the topic from `subscriptions`, `candidates`, and both
/// connection structures (`upstream`/`downstream`) too, so the maintained
/// invariant `subscriptions/candidates ⊆ registered_topics` holds at rest with
/// no inconsistent intermediate state and no connection survives for a topic
/// that no longer legitimately exists. Pure; returns no effects.
// ADR 0020 (amends 0016); FR-002/FR-008.
fn handle_topic_registry_update(state: &mut NodeState, event: TopicRegistryEvent) -> Vec<Effect> {
    match event {
        TopicRegistryEvent::Registered { topic, publishers } => {
            state
                .registered_topics
                .insert(topic, TopicEntry::from_publishers(publishers));
        }
        TopicRegistryEvent::PublishersChanged {
            topic,
            added,
            removed,
        } => {
            // Defensive: only a Registered topic can have its publishers changed.
            // A PublishersChanged for an unknown topic is an ordering anomaly —
            // dropped, not auto-created (no `or_default`).
            if let Some(entry) = state.registered_topics.get_mut(&topic) {
                entry.apply_publishers_diff(added, &removed);
            } else {
                log_topic_not_registered(&state.self_id, &topic);
            }
        }
        TopicRegistryEvent::Removed { topic } => {
            // Atomic cascade: the topic leaves the projection AND every structure
            // keyed on it — subscriptions, candidates, and both link collections
            // (both kinds) — together, in this one fold under the lock. No
            // partial state is observable, and no link outlives the topic's
            // legitimacy.
            state.registered_topics.remove(&topic);
            state.subscriptions.remove(&topic);
            state.candidates.remove(&topic);
            state.upstream.retain(|key, _| key.topic != topic);
            state.downstream.retain(|key, _| key.topic != topic);
        }
    }
    Vec::new()
}

/// Operator-visibility log for a membership topic dropped because it is not a
/// registered (legitimate) topic — the defensive enforcement of the cross-
/// registry invariant. Logs are operator UX, never a test surface.
// ADR 0020; FR-003b.
fn log_topic_not_registered(self_id: &PeerId, topic: &TopicId) {
    tracing::info!(
        target: "pubsub_node::node",
        event = "message_dropped",
        cause = DropCause::TopicNotRegistered.log_tag(),
        self_id = %self_id,
        topic = %topic,
    );
}

/// Add `node` to one stored membership set.
fn insert_member(peers: &mut Arc<BTreeSet<PeerId>>, node: &PeerId) {
    // Checked first because a no-op `Arc::make_mut` on a shared set would
    // deep-copy it just to change nothing (ADR 0038).
    if !peers.contains(node) {
        Arc::make_mut(peers).insert(node.clone());
    }
}

/// Remove `node` from one stored membership set.
fn remove_member(peers: &mut Arc<BTreeSet<PeerId>>, node: &PeerId) {
    // Checked first because a no-op `Arc::make_mut` on a shared set would
    // deep-copy it just to change nothing (ADR 0038).
    if peers.contains(node) {
        Arc::make_mut(peers).remove(node);
    }
}

/// Insert `node` into `topic`'s stored membership set.
fn insert_candidate(
    candidates: &mut BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    topic: TopicId,
    node: &PeerId,
) {
    insert_member(candidates.entry(topic).or_default(), node);
}

/// Remove `node` from `topic`'s stored membership set, if the topic has one.
fn remove_candidate(
    candidates: &mut BTreeMap<TopicId, Arc<BTreeSet<PeerId>>>,
    topic: &TopicId,
    node: &PeerId,
) {
    if let Some(peers) = candidates.get_mut(topic) {
        remove_member(peers, node);
    }
}

/// Transition for a subscription-registry membership delta — **strict drop**.
///
/// The node derives its membership-side state from this single stream: every
/// event folds the named node into the per-topic membership sets (`candidates`
/// — full membership, the node's own id included; ADR 0038), and an event
/// about the node's **own** id additionally updates its subscription set. Both
/// sides are gated on the registered-topics projection (the cross-registry
/// invariant): a topic not currently registered is **dropped** — not admitted
/// to `subscriptions`, not recorded as a `candidate` — and logged. There is no
/// declared/pending buffer and no auto-promotion; under the chain follower's
/// ordering (and the registry indexer folding the topic snapshot before the
/// membership snapshot, see `crate::node`) a topic is registered before any
/// membership event references it. The dial is triggered separately by
/// `Event::Synced` once both snapshots are applied. Every arm returns no
/// effects.
// ADR 0020 (amends 0014), ADR 0038; FR-001/FR-003/FR-003a.
fn handle_membership_update(state: &mut NodeState, event: MembershipEvent) -> Vec<Effect> {
    match event {
        MembershipEvent::Joined { node, topics } => {
            if node == state.self_id {
                // The node's own entry *is* its subscription set — but only the
                // registered topics (strict drop of unregistered ones). The
                // node is a member like any other, so it also enters the
                // per-topic membership sets (the strategy view excludes it at
                // read time). A repeated own `Joined` naming fewer topics
                // replaces the subscription set but leaves self in the dropped
                // topics' stored sets — unobservable through the self-excluding
                // readers, and the registry stream expresses a re-join as
                // `Left` (which clears) followed by `Joined`.
                let mut subscriptions = BTreeSet::new();
                for topic in topics {
                    if state.registered_topics.contains_key(&topic) {
                        insert_candidate(&mut state.candidates, topic.clone(), &node);
                        subscriptions.insert(topic);
                    } else {
                        log_topic_not_registered(&state.self_id, &topic);
                    }
                }
                state.subscriptions = subscriptions;
            } else {
                for topic in topics {
                    if state.registered_topics.contains_key(&topic) {
                        insert_candidate(&mut state.candidates, topic, &node);
                    } else {
                        log_topic_not_registered(&state.self_id, &topic);
                    }
                }
            }
        }
        MembershipEvent::TopicsChanged {
            node,
            added,
            removed,
        } => {
            if node == state.self_id {
                for topic in added {
                    if state.registered_topics.contains_key(&topic) {
                        insert_candidate(&mut state.candidates, topic.clone(), &node);
                        state.subscriptions.insert(topic);
                    } else {
                        log_topic_not_registered(&state.self_id, &topic);
                    }
                }
                for topic in &removed {
                    state.subscriptions.remove(topic);
                    // No longer interested in this topic — drop its candidates.
                    state.candidates.remove(topic);
                }
            } else {
                for topic in added {
                    if state.registered_topics.contains_key(&topic) {
                        insert_candidate(&mut state.candidates, topic, &node);
                    } else {
                        log_topic_not_registered(&state.self_id, &topic);
                    }
                }
                for topic in &removed {
                    remove_candidate(&mut state.candidates, topic, &node);
                }
            }
        }
        MembershipEvent::Left { node } => {
            if node == state.self_id {
                // The node's own registration was withdrawn.
                state.subscriptions.clear();
                state.candidates.clear();
            } else {
                for peers in state.candidates.values_mut() {
                    remove_member(peers, &node);
                }
            }
        }
    }
    Vec::new()
}

/// Transition for an inbound network message: dispatches per message
/// vocabulary — the connection variants route straight to their handshake's
/// handler module (ADR 0034), so no handler recovers the handshake kind by
/// testing a field mid-flight.
///
/// A node speaks the handshake vocabulary of its profile and drops the
/// other: a CIP-profile node drops the three prototype connection variants
/// here, before their handlers, and a prototype-profile node drops
/// [`Message::Link`] in the link handler and [`Message::Recovery`] in the
/// handler of the recovery exchange.
fn handle_message_received(state: &mut NodeState, from: PeerId, message: Message) -> Vec<Effect> {
    tracing::debug!(
        target: "pubsub_node::node",
        from = %from,
        "recv",
    );

    match message {
        Message::Dissemination(signed) => handle_dissemination(state, from, signed),
        Message::Link(message) => link::handle(state, &from, message),
        Message::Recovery(message) => recovery::handle_message(state, &from, message),
        Message::RelayConnection(_)
        | Message::PublisherConnection(_)
        | Message::SymmetricConnection(_)
            if matches!(state.profile, Profile::Cip(_)) =>
        {
            tracing::info!(
                target: "pubsub_node::node",
                event = "message_dropped",
                cause = DropCause::PrototypeVocabularyDisabled.log_tag(),
                self_id = %state.self_id,
                from = %from,
            );
            Vec::new()
        }
        Message::RelayConnection(connection) => handlers::relay::handle(state, connection),
        Message::PublisherConnection(connection) => handlers::publisher::handle(state, connection),
        Message::SymmetricConnection(connection) => handlers::symmetric::handle(state, connection),
    }
}

/// What the message path made of one message: it was accepted, or it was
/// dropped for this cause. The effects of the transition are returned beside
/// it; the cause is what the operator's log shows.
pub(crate) type MessageOutcome = Result<(), DropCause>;

/// The checks of the message path that need no signature, shared by the
/// receive and publish paths (R9): the topic is subscribed, the topic is
/// registered, a message of version 2 is on a restricted topic, the
/// publisher may publish on it ([`NodeState::publisher_standing`]), and the
/// scheme the message states is the one the topic's list gives its key.
///
/// Returns the drop cause if a check fails, or `None` if the message passes
/// all of them. The path-specific bits stay in the callers — the connection
/// gate (receive-only), the signature-failure *action* (sever vs plain
/// drop), the `Origin` value, and the fan-out `exclude` — as does drop
/// *logging*: this returns the cause and the caller logs it with
/// path-appropriate fields.
fn validate_dissemination(state: &NodeState, plain: &PlainMessage) -> Option<DropCause> {
    if !state.subscriptions.contains(&plain.topic) {
        return Some(DropCause::TopicNotSubscribed);
    }
    // Topic-validity then the publisher's standing, in a single registry
    // lookup:
    //  - absent ⇒ subscribed (checked above) but NOT registered, i.e. 014's
    //    cross-registry invariant `subscriptions ⊆ registered_topics` is breached.
    //    The strict-drop folds maintain that invariant, so this is unreachable in
    //    normal operation; it stays as a defensive guard (ADR 0016 as amended by
    //    0020) and warns so a breach is visible (the caller still emits the routine
    //    `message_dropped` info record with the returned cause).
    //  - present ⇒ the topic's publication policy decides, read under the
    //    profile's rule for an open topic. Checked before signature
    //    verification (a cheap lookup).
    match state.registered_topics.get(&plain.topic) {
        None => {
            tracing::warn!(
                target: "pubsub_node::node",
                event = "invariant_violation",
                invariant = "subscriptions_subset_of_registered_topics",
                self_id = %state.self_id,
                topic = %plain.topic,
            );
            Some(DropCause::TopicNotRegistered)
        }
        Some(entry) => {
            // Only a restricted topic's list says which scheme a key is
            // of: an open topic takes version 1, Ed25519, alone.
            if plain.scheme != SignatureScheme::Ed25519
                && matches!(entry.policy(), PublicationPolicy::Open)
            {
                return Some(DropCause::VersionNotAllowed);
            }
            let key = plain.publisher_id.as_public_key();
            if let Some(cause) = state.standing_under(&plain.topic, entry, key).refusal() {
                return Some(cause);
            }
            // The message states its scheme, the list the key's: a
            // message under another scheme is not verified at all.
            (plain.scheme != entry.scheme_of(key)).then_some(DropCause::SchemeMismatch)
        }
    }
}

/// Compute the verbatim fan-out effects for `message` on `topic`: one
/// [`Effect::Send`] per target the strategy selects, each carrying a clone of
/// the original [`SignedMessage`] (relays never re-sign — FR-007). `exclude` is
/// the split-horizon peer — the deliverer on the receive path, `None` on the
/// publish path.
fn fanout(
    state: &NodeState,
    topic: &TopicId,
    message: &SignedMessage,
    origin: &Origin,
    exclude: Option<&PeerId>,
) -> Vec<Effect> {
    state
        .fanout_strategy
        .targets(topic, &state.downstream, origin, exclude)
        .into_iter()
        .map(|to| Effect::Send {
            to,
            message: Message::Dissemination(message.clone()),
        })
        .collect()
}

/// The message has a form in the node's profile and its signature verifies
/// over that form; a held copy with the very same signature is a duplicate
/// before the verifier is asked. Returns the message's hash under the
/// profile.
///
/// The bytes the publisher signed are built once and serve both the hash
/// and the signature.
///
/// - A message with no form in the profile has no bytes a signature could
///   cover: [`DropCause::MalformedForProfile`], and the verifier is not
///   asked.
/// - A message the store holds under this hash, with the very signature
///   bytes that were verified when it was accepted, is the same message:
///   [`DropCause::Duplicate`], and the verifier is not asked again. A known
///   hash under other signature bytes says nothing of those bytes, so they
///   are verified like any other.
/// - A message for which its stream's allowance or its topic's budget
///   leaves no room: [`DropCause::RateLimited`] or
///   [`DropCause::TopicRateLimited`], and the verifier is not asked. Both
///   are charged at the acceptance point, once the signature verified.
/// - A message of a scheme the node has no verifier for:
///   [`DropCause::SchemeNotBuilt`], which says nothing of the signature.
/// - A signature that does not verify under the message's scheme:
///   [`DropCause::InvalidSignature`].
///
/// `source` says what brought the message. Changes nothing but the count
/// of what a topic's budget refused.
fn authenticate(
    state: &mut NodeState,
    signed: &SignedMessage,
    source: DeliverySource,
) -> Result<MessageHash, DropCause> {
    let preimage = state
        .profile
        .message_preimage(&signed.plain)
        .ok_or(DropCause::MalformedForProfile)?;
    let hash = Profile::hash_preimage(&preimage);
    let held_as_signed = state.recovery.as_ref().is_some_and(|recovery| {
        recovery
            .store
            .get(&hash)
            .is_some_and(|held| held.signature == signed.signature)
    });
    if held_as_signed {
        return Err(DropCause::Duplicate);
    }
    recovery::has_room_for(state, signed, &hash, source)?;
    state
        .verifiers
        .verify(
            signed.plain.scheme,
            signed.plain.publisher_id.as_public_key(),
            &preimage,
            &signed.signature,
        )
        .map_err(|error| match error {
            SchemeVerifyError::NotBuilt(_) => DropCause::SchemeNotBuilt,
            SchemeVerifyError::Invalid => DropCause::InvalidSignature,
        })?;
    Ok(hash)
}

/// Record a verified message and fan it out — the shared tail of both paths
/// (R9). The caller has already run every check, including signature
/// verification, so this is the single record point. `hash` is the message's
/// hash under the node's profile ([`authenticate`]).
///
/// **Prototype profile.** The duplicate-suppression gate sits here
/// (FR-012/013): keyed on the content hash and checked **after**
/// verification, so a forged message that fails verification never enters
/// `seen`. An already-seen hash is dropped (`duplicate`) — not recorded, not
/// fanned out — which bounds forwarding in a cyclic mesh and suppresses a
/// re-published / relayed-back copy (FR-015). A first-seen message is marked
/// seen, recorded with the given `origin`, then forwarded to the
/// strategy-selected downstream (split-horizon `exclude`).
///
/// **CIP profile.** The message goes to the acceptance point
/// ([`recovery::accept`]), which decides over the message store and the
/// stream's track: a content the node accepted before is a duplicate, a
/// third content for one topic, publisher and sequence number is refused,
/// so is a message for a position that is settled, one the stream's
/// allowance does not cover and the first of a stream there is no room to
/// track. A refused message is neither recorded nor forwarded. An accepted
/// one is forwarded after its notifications, whatever the store could
/// keep of it: the track knows its position, so the copy that comes back
/// is refused.
///
/// Both the publish and receive paths route through here, so they decide
/// identically.
fn record_and_fanout(
    state: &mut NodeState,
    signed: SignedMessage,
    hash: MessageHash,
    origin: Origin,
    exclude: Option<&PeerId>,
) -> (MessageOutcome, Vec<Effect>) {
    if state.recovery.is_some() {
        let source = match origin {
            Origin::Local => DeliverySource::Publish,
            Origin::Peer(_) => DeliverySource::Dissemination,
        };
        return accept_and_fanout(state, &signed, hash, &origin, source, exclude);
    }
    // `insert` returns false if the hash was already present: that is the
    // duplicate, dropped before any record or fan-out.
    if !state.seen.insert(hash) {
        let cause = DropCause::Duplicate;
        tracing::info!(
            target: "pubsub_node::node",
            event = "message_dropped",
            cause = cause.log_tag(),
            self_id = %state.self_id,
            topic = %signed.plain.topic,
            publisher_id = %signed.plain.publisher_id,
        );
        return (Err(cause), Vec::new());
    }
    let topic = signed.plain.topic.clone();
    let effects = fanout(state, &topic, &signed, &origin, exclude);
    state.received.push(ReceivedDelivery {
        origin,
        message: Message::Dissemination(signed),
    });
    (Ok(()), effects)
}

/// The record point of the CIP profile: hand a verified message to the
/// acceptance point ([`recovery::accept`]) and, if it is accepted, forward
/// it after its notifications. `source` says what brought the message: a
/// publication, a peer's delivery on a link, or a peer's answer to a
/// request of the node, which takes this way like any other message. A
/// refused message has no effect.
fn accept_and_fanout(
    state: &mut NodeState,
    signed: &SignedMessage,
    hash: MessageHash,
    origin: &Origin,
    source: DeliverySource,
    exclude: Option<&PeerId>,
) -> (MessageOutcome, Vec<Effect>) {
    let mut effects = Vec::new();
    let accepted = recovery::accept(state, signed, hash, origin.clone(), source, &mut effects);
    match accepted {
        Ok(recovery::Accepted::Delivered { .. }) => {
            let forwards = fanout(state, &signed.plain.topic, signed, origin, exclude);
            effects.extend(forwards);
            (Ok(()), effects)
        }
        Err(refusal) => {
            let cause = DropCause::from(refusal);
            tracing::info!(
                target: "pubsub_node::node",
                event = "message_dropped",
                cause = cause.log_tag(),
                self_id = %state.self_id,
                topic = %signed.plain.topic,
                publisher_id = %signed.plain.publisher_id,
            );
            // The acceptance point appends nothing when it refuses.
            (Err(cause), Vec::new())
        }
    }
}

/// Transition for a locally-originated publish (`Event::Publish`).
///
/// The receive-path checks **minus** the connection gate and severance: the
/// topic must be subscribed and registered, a message of version 2 on a
/// restricted topic, and the publisher authorized under the scheme the
/// message states (proxy allowed — `publisher_id` need not be the node
/// itself), the message must have a form in the node's profile, and the
/// signature must verify under its scheme. A
/// failing check is a plain `message_dropped` and **never** a severance
/// (there is no upstream to sever). A passing message goes to the record
/// point with [`Origin::Local`] and is fanned out to every downstream on the
/// topic (no split-horizon exclusion).
// FR-001..005,007,011,016; ADR 0021 §4; data-model §2.
fn handle_publish(state: &mut NodeState, signed: SignedMessage) -> Vec<Effect> {
    publish_message(state, signed).1
}

/// [`handle_publish`], with what became of the message beside the effects.
fn publish_message(state: &mut NodeState, signed: SignedMessage) -> (MessageOutcome, Vec<Effect>) {
    // A publish has no upstream to sever — an invalid signature here is a
    // plain drop like any other, not misbehavior (FR-004).
    let checked = match validate_dissemination(state, &signed.plain) {
        Some(cause) => Err(cause),
        None => authenticate(state, &signed, DeliverySource::Publish),
    };
    match checked {
        Ok(hash) => record_and_fanout(state, signed, hash, Origin::Local, None),
        Err(cause) => {
            tracing::info!(
                target: "pubsub_node::node",
                event = "message_dropped",
                cause = cause.log_tag(),
                self_id = %state.self_id,
                topic = %signed.plain.topic,
                publisher_id = %signed.plain.publisher_id,
            );
            (Err(cause), Vec::new())
        }
    }
}

/// Transition for a signed dissemination message.
///
/// Records the delivery when the delivering peer holds an **admitting link**
/// for the message's topic — any `Active` upstream entry, either kind — its
/// topic is subscribed **and** a registered (legitimate) topic, a message of
/// version 2 is on a restricted topic, its publisher is authorized under
/// the scheme the message states, it has a form in the node's profile, and
/// its signature verifies under that scheme; otherwise the message is dropped (with an info-level
/// `message_dropped` event carrying the cause). A recorded message is then
/// fanned out per the fan-out strategy, excluding the deliverer
/// (split-horizon) — the same record-and-forward tail the publish path uses.
// The link gate is the FIRST check (keyed on the delivering peer — a payload
// carries a publisher identity, not the sender's); the pre-existing chain
// runs after it — subscribed?, registered?, version?, authorized?, scheme?,
// signature?
// (ADR 0016/0032). A signature failure past every earlier check severs the
// ADMITTING link (ADR 0032 §5); the fan-out happens only past the record
// point.
fn handle_dissemination(state: &mut NodeState, from: PeerId, signed: SignedMessage) -> Vec<Effect> {
    receive_message(state, from, signed).1
}

/// [`handle_dissemination`], with what became of the message beside the
/// effects.
fn receive_message(
    state: &mut NodeState,
    from: PeerId,
    signed: SignedMessage,
) -> (MessageOutcome, Vec<Effect>) {
    // The link gate is kind-agnostic: any Active upstream entry held with the
    // delivering peer for the message's topic admits — the only restriction a
    // receiver can soundly enforce is checkable from the signed bytes alone,
    // and a link's kind restricts what its holder SENDS (M3's exclusivity is
    // the sender-side fan-out policy), not what a receiver admits. The key
    // that admitted the message is remembered: a signature failure past every
    // later check severs exactly that link.
    let admitting_key = [LinkKind::Relay, LinkKind::Publisher]
        .into_iter()
        .map(|kind| LinkKey::new(signed.plain.topic.clone(), from.clone(), kind))
        .find(|key| matches!(state.upstream.get(key), Some(LinkState::Active)));
    let Some(admitting_key) = admitting_key else {
        let cause = DropCause::NotLinked;
        tracing::info!(
            target: "pubsub_node::node",
            event = "message_dropped",
            cause = cause.log_tag(),
            self_id = %state.self_id,
            from = %from,
            topic = %signed.plain.topic,
        );
        return (Err(cause), Vec::new());
    };

    // The shared subscribed → registered → version → authorized → scheme
    // chain (R9), then the
    // message's form and signature; a failure is logged with the
    // receive-path `from=` field. The connection gate above and the
    // signature-failure severance below stay path-specific.
    let checked = match validate_dissemination(state, &signed.plain) {
        Some(cause) => Err(cause),
        None => authenticate(state, &signed, DeliverySource::Dissemination),
    };
    let hash = match checked {
        Ok(hash) => hash,
        Err(cause) => {
            tracing::info!(
                target: "pubsub_node::node",
                event = "message_dropped",
                cause = cause.log_tag(),
                self_id = %state.self_id,
                from = %from,
                topic = %signed.plain.topic,
                publisher_id = %signed.plain.publisher_id,
            );
            if cause != DropCause::InvalidSignature {
                return (Err(cause), Vec::new());
            }
            // Reaching signature verification means the link gate,
            // subscription, registration, and authorization checks all
            // passed — so a failure here, over the admitting link, is
            // misbehavior. Sever silently: remove the entry that admitted
            // the message and raise the misbehavior signal (the executor
            // logs `connection_severed`); no Terminated is sent.
            let topic = signed.plain.topic.clone();
            let kind = admitting_key.kind;
            state.upstream.remove(&admitting_key);
            // Teardown atomicity of the symmetric establishment protocol: on
            // a symmetric node every relay link is bidirectional by
            // construction, so severing the admitting half removes its
            // mirror too (ADR 0034).
            if state.symmetric_edges && kind == LinkKind::Relay {
                state.downstream.remove(&admitting_key);
            }
            let report = Effect::Misbehaved {
                peer: from,
                topic,
                kind,
                cause: cause.log_tag(),
            };
            return (Err(cause), vec![report]);
        }
    };

    // Record the delivery (origin = the delivering peer) and fan it out to the
    // node's other downstream on the topic, excluding the deliverer
    // (split-horizon). The shared record-and-forward tail with the publish path
    // (R9); the publish path passes `Origin::Local` and no exclusion.
    record_and_fanout(state, signed, hash, Origin::Peer(from.clone()), Some(&from))
}

// Why a message was dropped.
mod drop_cause;
pub use drop_cause::DropCause;

// Per-handshake connection-control handlers (relay / publisher / symmetric),
// dispatched by message vocabulary from `handle_message_received` (ADR 0034).
mod handlers;

// The epoch engine of the CIP profile.
mod epoch;
pub use epoch::{EpochConfig, EpochPhase, EpochPin, EpochStatus, FrozenStatus};
use epoch::{EpochState, RegistryMode};

// The link handshake of the CIP profile.
mod link;

// The acceptance point of the CIP profile.
mod recovery;

// The requests to publish that are answered.
mod publish;
pub use publish::{PublishOutcome, PublishRejection};

// What the node reports of itself.
mod status;
pub use status::{
    CoreStatus, EpochView, LinkStatus, PolicyKind, PopulationRange, TopicStatus, MAX_REVOKED_SHOWN,
};

// What the node answers its application about one stream.
mod queries;
pub use queries::RetainedPage;

// Synchronous state-machine tests: construct a NodeState, apply scripted
// events, assert on state and returned effects after each step. No async
// runtime, no channels, no tasks; never asserts on log output (constitution:
// logs are operator UX). Covers FR-001/002/003/004/013, US2-AS1..3, and the
// empty-subscription edge case.
#[cfg(test)]
mod tests;
