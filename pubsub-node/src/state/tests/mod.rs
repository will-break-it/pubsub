//! Unit tests for the pure node core (`apply` and its `handle_*` chain), split
//! by concern across submodules. These are crate-internal tests that drive
//! `apply` directly and assert on private `NodeState` and the returned
//! `Vec<Effect>`, so they live under `state::tests::*` to retain access to the
//! module's internals (each submodule reaches them via `use super::super::*`).
//!
//! Shared imports and test helpers live here; the external test-deps are
//! re-exported `pub(crate)` so each submodule picks them up via `use super::*`.

mod apply_basics;
mod cip_catch_up;
mod cip_epoch;
mod cip_epoch_frozen;
mod cip_link;
mod cip_message;
mod cip_message_v2;
mod cip_persistence;
mod cip_publish;
mod cip_queries;
mod cip_range_recovery;
mod cip_recovery;
mod cip_serving;
mod cip_session_loss;
mod cip_session_pairs;
mod cip_session_policy;
mod cip_status;
mod cip_topic_budget;
mod connection;
mod drop_causes;
mod epoch_context;
mod fanout;
mod gated_receive;
mod membership;
mod publisher_links;
mod setup;
mod severance;
mod shutdown;
mod symmetric_links;

use super::*;
use crate::recovery::config::{MAX_TOPIC_BURST_BYTES, MAX_TOPIC_RATE_BYTES};

pub(crate) use crate::chain::Slot;
pub(crate) use crate::connection_state::test_support::{
    accepted_from, membership_joined, misattributed_request, payload_from, payload_via,
    publisher_accepted_from, publisher_rejected_from, publisher_request_from,
    publisher_terminated_from, rejected_from, request_from, symmetric_accepted_from,
    symmetric_rejected_from, symmetric_request_from, symmetric_terminated_from,
    tampered_payload_from, terminated_from, ConnectionScript,
};
pub(crate) use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
pub(crate) use crate::crypto::mock::{MockCryptoScheme, TestSigner, TestVerifier};
pub(crate) use crate::crypto::PublicKey;
pub(crate) use crate::crypto::{Signer, Timestamp};
pub(crate) use crate::epoch::{
    ChainStatus, EpochIndex, EpochInputs, EpochRandomness, EpochSchedule, Narrowings, NodeRecord,
    RegistrySnapshot, TipNarrowing, TipView, TopicRecord,
};
pub(crate) use crate::message::HandshakeKind;
pub(crate) use crate::message::{MessagePayload, PlainMessage, SignedMessage};
pub(crate) use crate::profile::DeploymentId;
pub(crate) use crate::strategies::acceptance::UnifiedAcceptance;
pub(crate) use crate::strategies::connection::Selection;
pub(crate) use crate::strategies::fanout::{ForwardToAll, ForwardToRelays};
pub(crate) use crate::subscription_registry::MembershipScript;
pub(crate) use crate::topic_registry::PublicationPolicy;
pub(crate) use crate::topic_registry::TopicRegistryScript;
pub(crate) use std::collections::BTreeSet;
pub(crate) use std::str::FromStr;

fn topic(s: &str) -> TopicId {
    TopicId::from_str(s).expect("valid topic id")
}

fn peer(s: &str) -> PeerId {
    PeerId::from_str(s).expect("valid peer id")
}

fn pk(bytes: &[u8]) -> PublicKey {
    PublicKey::new(bytes.to_vec())
}

/// The plane-origin dial policy for `id` (both selection knobs absent): dial
/// every candidate.
fn dial_all(id: &str) -> Arc<dyn ConnectionStrategy> {
    Arc::new(Selection::new(peer(id), [0u8; 32]))
}

/// The plane-origin acceptance for `id` (no gate, no cap): accept every
/// membership-valid request.
fn accept_all(id: &str) -> Arc<dyn ConnectionAcceptanceStrategy> {
    Arc::new(UnifiedAcceptance::new(peer(id)))
}

/// A signer for the alias's keypair — agrees with `PeerId::from_str(alias)`
/// by construction, so it is the node's own coherent signing identity.
fn alias_signer(alias: &str) -> Arc<dyn Signer> {
    let scheme = MockCryptoScheme::with_seed([0u8; 32]);
    Arc::new(scheme.signer(scheme.keypair_from_alias(alias).private))
}

/// Construct a `NodeState` for `self_id`, seeding the verifier, the node's
/// own coherent signer, and the v1 strategy — the common test setup. Each
/// `subscriptions` topic is also registered **open**, so it is a legitimate
/// topic: under the 014 cross-registry invariant, membership/candidate
/// gating and dialing only admit registered topics, so a connection or
/// delivery test that names a topic must have it registered. Tests that
/// specifically exercise *unregistered* topics build state explicitly and
/// register (or omit) topics themselves.
fn node_state(self_id: &str, subscriptions: HashSet<TopicId>) -> NodeState {
    let mut state = NodeState::new(
        peer(self_id),
        subscriptions.iter().cloned().collect(),
        0, // genesis: the default initial epoch nonce
        Arc::new(TestVerifier),
        alias_signer(self_id),
        NodeStrategies::relay_only(dial_all(self_id), accept_all(self_id)),
        Arc::new(ForwardToRelays),
    );
    for t in subscriptions {
        state
            .registered_topics
            .insert(t, TopicEntry::from_publishers(BTreeSet::new()));
    }
    state
}

// ---- CIP-profile fixtures --------------------------------------------------
//
// A state in the CIP profile is built here as the node's constructor for
// that profile builds it (`Node::from_parts`): `NodeState::new` and then
// `into_cip`, before any event. Its nodes are numbered and hold
// real Ed25519 keys; its topics are 32-byte identifiers. Such a state takes
// its membership, its topics and its epoch from the snapshots of the epochs
// it installs: a test hands it an epoch's inputs as the chain reader would
// (`cip_install`).

/// The deployment every CIP-profile test state is bound to.
fn cip_deployment() -> DeploymentId {
    DeploymentId::from_script_hash([0xd1; DeploymentId::LEN])
}

/// The signer of the numbered CIP-profile test node: an Ed25519 key from a
/// seed that spells the number.
fn cip_signer(n: u16) -> Ed25519Signer {
    let mut seed = [0x5e; 32];
    seed[..2].copy_from_slice(&n.to_be_bytes());
    Ed25519Signer::from_seed(&seed)
}

/// The identity of the numbered CIP-profile test node.
fn cip_node(n: u16) -> PeerId {
    PeerId::from_ed25519(&cip_signer(n).public_key_bytes()).expect("a signer's key is valid")
}

/// A topic given by its 32-byte identifier, every byte `fill`.
fn cip_topic(fill: u8) -> TopicId {
    TopicId::from_id([fill; 32])
}

/// A state in the CIP profile for the numbered test node, with its own
/// Ed25519 signer, the Ed25519 verifier and the strategies given. It is in
/// no epoch: it subscribes to nothing, knows no topic and is not ready
/// until a test has it install an epoch ([`cip_install`]).
///
/// # Panics
///
/// If `strategies` are not ones the CIP profile takes (see
/// [`NodeState::into_cip`]).
fn cip_state(n: u16, strategies: NodeStrategies) -> NodeState {
    cip_state_with(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(n)),
        strategies,
    )
}

/// [`cip_state`] for the node whose key `signer` holds, verifying with
/// `verifier`: for a test that hands the state a verifier or a signer of
/// its own.
fn cip_state_with(
    verifier: Arc<dyn Verifier>,
    signer: Arc<dyn Signer>,
    strategies: NodeStrategies,
) -> NodeState {
    cip_state_recovering(verifier, signer, strategies, RecoveryConfig::default())
}

/// [`cip_state_with`] under the recovery settings given, for a test that
/// needs a store with bounds of its own.
fn cip_state_recovering(
    verifier: Arc<dyn Verifier>,
    signer: Arc<dyn Signer>,
    strategies: NodeStrategies,
    recovery: RecoveryConfig,
) -> NodeState {
    cip_state_of(verifier, signer, strategies, cip_parts(recovery))
}

/// What the fixtures' states enter the CIP profile with, under the
/// recovery settings given: the fixtures' deployment, the default epoch
/// settings, every population and no publisher key beside the identity.
///
/// Settings that leave the budget of a topic at its default get the
/// widest there is: the tests of a stream's own allowance, of the store
/// and of recovery fill them with one publisher, which the budget of an
/// open topic would stop first. The tests of the budget
/// (`cip_topic_budget`) state one.
fn cip_parts(mut recovery: RecoveryConfig) -> CipParts {
    let default = RecoveryConfig::default();
    if (recovery.topic_rate_bytes, recovery.topic_burst_bytes)
        == (default.topic_rate_bytes, default.topic_burst_bytes)
    {
        recovery.topic_rate_bytes = MAX_TOPIC_RATE_BYTES;
        recovery.topic_burst_bytes = MAX_TOPIC_BURST_BYTES;
    }
    CipParts {
        profile: CipProfile {
            deployment: cip_deployment(),
        },
        epoch: EpochConfig::default(),
        recovery,
        population: PopulationRange::ANY,
        local_signers: Vec::new(),
        verifiers: Vec::new(),
        restored: crate::recovery::RestoredRecovery::default(),
    }
}

/// [`cip_state_with`] entering the CIP profile with `parts`, for a test
/// that gives the state publisher keys or a population range.
fn cip_state_of(
    verifier: Arc<dyn Verifier>,
    signer: Arc<dyn Signer>,
    strategies: NodeStrategies,
    parts: CipParts,
) -> NodeState {
    NodeState::new(
        PeerId::new(signer.public_key()),
        BTreeSet::new(),
        0,
        verifier,
        signer,
        strategies,
        Arc::new(ForwardToAll),
    )
    .into_cip(parts)
    .expect("the fixture's identity, strategies and settings fit the CIP profile")
}

/// How many slots an epoch of the fixtures has: the epoch with index `e`
/// covers the slots from `e × CIP_EPOCH_SLOTS` up to the first slot of the
/// epoch after it.
const CIP_EPOCH_SLOTS: u64 = 100;

/// The first slot of the fixtures' epoch `index`.
fn cip_epoch_start(index: u64) -> Slot {
    Slot(index * CIP_EPOCH_SLOTS)
}

/// The randomness the fixtures give the epoch `index`: 32 bytes that spell
/// the index, so that two epochs never share it.
fn cip_eta(index: u64) -> EpochRandomness {
    let mut bytes = [0xe7; 32];
    bytes[..8].copy_from_slice(&index.to_be_bytes());
    EpochRandomness::from_bytes(&bytes).expect("32 bytes")
}

/// An active node entry that lists `topics`.
fn cip_active(topics: impl IntoIterator<Item = TopicId>) -> NodeRecord {
    NodeRecord {
        active: true,
        topics: topics.into_iter().collect(),
    }
}

/// A node entry that lists `topics` and is withdrawing.
fn cip_withdrawing(topics: impl IntoIterator<Item = TopicId>) -> NodeRecord {
    NodeRecord {
        active: false,
        topics: topics.into_iter().collect(),
    }
}

/// An open topic with a retention of one epoch and no end announced.
fn cip_open_topic() -> TopicRecord {
    TopicRecord {
        policy: PublicationPolicy::Open,
        retention: 1,
        ends_at: None,
        schemes: BTreeMap::new(),
    }
}

/// A registry snapshot of the fixtures' deployment with these node entries
/// and these topics, carrying its digest. A snapshot that has none (a key
/// that is not 32 bytes, a topic given by a name) carries zeroes.
fn cip_snapshot(
    nodes: impl IntoIterator<Item = (PeerId, NodeRecord)>,
    topics: impl IntoIterator<Item = (TopicId, TopicRecord)>,
) -> RegistrySnapshot {
    let mut snapshot = RegistrySnapshot {
        deployment: cip_deployment(),
        cutoff: Slot(0),
        schedule: EpochSchedule::new(EpochIndex::ZERO, Slot(0), CIP_EPOCH_SLOTS, None)
            .expect("a schedule with epochs of some slots"),
        nodes: nodes
            .into_iter()
            .map(|(node, record)| (node.as_public_key().clone(), record))
            .collect(),
        topics: topics.into_iter().collect(),
        digest: [0; 32],
    };
    snapshot.digest = crate::chain::snapshot_digest(&snapshot).unwrap_or([0; 32]);
    snapshot
}

/// The inputs of the fixtures' epoch `index` over `snapshot`: its slots
/// ([`CIP_EPOCH_SLOTS`]), its randomness ([`cip_eta`]) and no narrowing.
fn cip_inputs(index: u64, snapshot: RegistrySnapshot) -> EpochInputs {
    EpochInputs {
        index: EpochIndex::new(index),
        start_slot: cip_epoch_start(index),
        end_slot: cip_epoch_start(index + 1),
        eta: cip_eta(index),
        snapshot: Arc::new(snapshot),
        narrowings: Arc::new(Narrowings::new()),
    }
}

/// `inputs` as the chain reader hands them to the state.
fn prepared(inputs: EpochInputs) -> Event {
    Event::EpochInputs(Box::new(inputs))
}

/// The slot clock's tick for `slot`.
fn tick(slot: u64) -> Event {
    Event::SlotTick { slot: Slot(slot) }
}

/// Have a CIP-profile state install the fixtures' epoch `index` over
/// `snapshot`, through `apply`: the clock is told the epoch's first slot
/// and the state is handed the inputs. Returns the effects of the install,
/// which are the requests of the epoch's first dial pass.
///
/// # Panics
///
/// If the state did not install the epoch: its index is not above the one
/// the state is in.
fn cip_install(state: &mut NodeState, index: u64, snapshot: RegistrySnapshot) -> Vec<Effect> {
    let inputs = cip_inputs(index, snapshot);
    let _ = apply(
        state,
        Event::SlotTick {
            slot: inputs.start_slot,
        },
    );
    let effects = apply(state, prepared(inputs));
    assert_eq!(
        state.epoch_status().index,
        Some(EpochIndex::new(index)),
        "the fixture's epoch was not installed"
    );
    effects
}

fn sorted(mut v: Vec<TopicId>) -> Vec<TopicId> {
    v.sort_by(|a, b| a.name().unwrap().cmp(b.name().unwrap()));
    v
}

/// A `TopicRegistryUpdate` event registering `t` as an **open** topic.
fn reg_open(t: &str) -> Event {
    Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
        topic: topic(t),
        publishers: BTreeSet::new(),
    })
}

/// A state subscribed to the given topics, with each topic also registered
/// **open** in the topic registry (so it is a legitimate topic and the
/// effective accept-filter — `subscriptions ∩ registered_topics` — equals
/// the subscription set). These example tests exercise the subscription and
/// signature filters; topic-validity and publisher-authorization have their
/// own dedicated tests below.
fn state_subscribed(topics: impl IntoIterator<Item = TopicId>) -> NodeState {
    let topics: Vec<TopicId> = topics.into_iter().collect();
    let mut state = node_state("self", topics.iter().cloned().collect());
    for t in topics {
        apply(
            &mut state,
            Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
                topic: t,
                publishers: BTreeSet::new(),
            }),
        );
    }
    state
}

/// A deterministic signer from an explicit scheme seed (distinct seeds yield
/// distinct keys — used to model authorized vs unauthorized publishers).
fn signer_seeded(seed: [u8; 32]) -> TestSigner {
    let mut scheme = MockCryptoScheme::with_seed(seed);
    let kp = scheme.generate_keypair();
    TestSigner::new(kp.private)
}

/// The standard deterministic signer (fixed scheme seed).
fn signer() -> TestSigner {
    signer_seeded([7u8; 32])
}

/// Build a validly-signed message on `topic` carrying `Ping(n)`.
fn signed_ping(signer: &TestSigner, topic: TopicId, n: u64) -> Message {
    signed_payload(signer, topic, MessagePayload::Ping(n))
}

/// Build a validly-signed message on `topic` carrying `payload`.
fn signed_payload(signer: &TestSigner, topic: TopicId, payload: MessagePayload) -> Message {
    let plain = PlainMessage {
        scheme: crate::SignatureScheme::Ed25519,
        topic,
        publisher_id: signer.public_key().into(),
        parent_hash: None,
        sequence: 0,
        timestamp: Timestamp::from_millis(0),
        payload,
    };
    let signature = signer.sign(&plain.signed_bytes());
    Message::Dissemination(SignedMessage { plain, signature })
}

/// Same as [`signed_ping`] but with the payload altered after signing,
/// so the signature no longer verifies (the suite's mismatch pattern).
fn tampered_ping(signer: &TestSigner, topic: TopicId, n: u64) -> Message {
    let Message::Dissemination(mut sm) = signed_ping(signer, topic, n) else {
        unreachable!("signed_ping always builds a Message::Dissemination");
    };
    sm.plain.payload = MessagePayload::Ping(n.wrapping_add(1));
    Message::Dissemination(sm)
}

// ── 014: maintained invariant + strict drop + candidate gating + defensive
// fold + atomic cascade + the membership-readiness dial trigger. These
// assert the maintained-state model (not a read-time intersection). ──

/// Assert both subset invariants hold for the current state.
fn assert_invariants(state: &NodeState) {
    for t in state.subscriptions_snapshot() {
        assert!(
            state.is_registered(&t),
            "INV-1: subscription {t} not registered"
        );
    }
    for t in state.candidate_topics() {
        assert!(
            state.is_registered(&t),
            "INV-2: candidate topic {t} not registered"
        );
    }
}

// ---- Connection lifecycle (US1): helpers ----------------------------------

/// The upstream state recorded for `(p, t)`, if any.
fn upstream_state(state: &NodeState, p: &str, t: &str) -> Option<LinkState> {
    state
        .upstream_relays()
        .into_iter()
        .find(|(pp, tt, _)| pp == &peer(p) && tt == &topic(t))
        .map(|(_, _, st)| st)
}

/// Whether a downstream entry is held for `(p, t)`.
fn has_downstream(state: &NodeState, p: &str, t: &str) -> bool {
    state.downstream_relays().contains(&(peer(p), topic(t)))
}

/// The `(to, topic)` of every `Request` send effect, any handshake kind
/// (asserting emitter == self).
fn request_sends(effects: &[Effect], expected_emitter: &str) -> Vec<(PeerId, TopicId)> {
    let mut out = Vec::new();
    for effect in effects {
        if let Effect::Send { to, message } = effect {
            if let Some((_, cm)) = message.connection_parts() {
                if let ConnectionAction::Request { topic } = &cm.plain.action {
                    assert_eq!(cm.plain.emitter, peer(expected_emitter), "request emitter");
                    out.push((to.clone(), topic.clone()));
                }
            }
        }
    }
    out
}

/// The `(to, topic)` of every `Accepted` send effect, any handshake kind
/// (asserting emitter == self).
fn accepted_sends(effects: &[Effect], expected_emitter: &str) -> Vec<(PeerId, TopicId)> {
    let mut out = Vec::new();
    for effect in effects {
        if let Effect::Send { to, message } = effect {
            if let Some((_, cm)) = message.connection_parts() {
                if let ConnectionAction::Accepted { topic } = &cm.plain.action {
                    assert_eq!(cm.plain.emitter, peer(expected_emitter), "accepted emitter");
                    out.push((to.clone(), topic.clone()));
                }
            }
        }
    }
    out
}

fn sorted_pairs(mut v: Vec<(PeerId, TopicId)>) -> Vec<(PeerId, TopicId)> {
    v.sort_by(|a, b| {
        (a.0.to_string(), a.1.name().unwrap()).cmp(&(b.0.to_string(), b.1.name().unwrap()))
    });
    v
}

// ---- T017: connection-gated delivery (US2, FR-016/019) --------------------

/// Seed an Active relay upstream `(peer, topic)` directly — the declarative
/// stand-in for a full setup→accept handshake when a test only needs the
/// gate to be open (the test module reaches `NodeState`'s private fields).
fn with_active_upstream(state: &mut NodeState, peer_alias: &str, t: &str) {
    state.upstream.insert(
        LinkKey::new(topic(t), peer(peer_alias), LinkKind::Relay),
        LinkState::Active,
    );
}

// ---- T021: misbehavior severance (US3, FR-017/018) ------------------------

/// The mock public key for an alias (the publisher key `tampered_payload_from`
/// / `payload_from` sign under for that alias).
fn alias_public(alias: &str) -> PublicKey {
    MockCryptoScheme::with_seed([0u8; 32])
        .keypair_from_alias(alias)
        .public
}

/// The `(peer, topic, cause)` of every `Misbehaved` effect.
fn misbehaved(effects: &[Effect]) -> Vec<(PeerId, TopicId, &'static str)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Misbehaved {
                peer, topic, cause, ..
            } => Some((peer.clone(), topic.clone(), *cause)),
            Effect::Send { .. }
            | Effect::Notify(_)
            | Effect::PublishOutcome { .. }
            | Effect::Persist(_)
            | Effect::Sign { .. }
            | Effect::KeepEpoch(_) => None,
        })
        .collect()
}

/// The link kind of every `Misbehaved` effect — which class was severed.
fn severed_kinds(effects: &[Effect]) -> Vec<LinkKind> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Misbehaved { kind, .. } => Some(*kind),
            Effect::Send { .. }
            | Effect::Notify(_)
            | Effect::PublishOutcome { .. }
            | Effect::Persist(_)
            | Effect::Sign { .. }
            | Effect::KeepEpoch(_) => None,
        })
        .collect()
}

/// Whether any effect is a `Send` (severance must send nothing).
fn has_send(effects: &[Effect]) -> bool {
    effects.iter().any(|e| matches!(e, Effect::Send { .. }))
}

// ---- T024: graceful shutdown & Terminated reception (US4, FR-014/020) -----

/// Seed an accepted relay downstream entry `(peer, topic)` directly.
fn with_downstream(state: &mut NodeState, peer_alias: &str, t: &str) {
    state.downstream.insert(
        LinkKey::new(topic(t), peer(peer_alias), LinkKind::Relay),
        LinkState::Active,
    );
}

// ---- 015: publisher links — helpers ----------------------------------------

/// Construct a `NodeState` like [`node_state`] but with the **publisher** seam
/// pair configured (selection + acceptance).
fn node_state_with_publishers(
    self_id: &str,
    subscriptions: HashSet<TopicId>,
    publisher_strategy: Arc<dyn ConnectionStrategy>,
    publisher_acceptance: Arc<dyn ConnectionAcceptanceStrategy>,
) -> NodeState {
    let mut state = NodeState::new(
        peer(self_id),
        subscriptions.iter().cloned().collect(),
        0,
        Arc::new(TestVerifier),
        alias_signer(self_id),
        NodeStrategies {
            relay_connection: dial_all(self_id),
            relay_acceptance: accept_all(self_id),
            publisher_connection: Some(publisher_strategy),
            publisher_acceptance: Some(publisher_acceptance),
            symmetric_edges: false,
        },
        Arc::new(ForwardToRelays),
    );
    for t in subscriptions {
        state
            .registered_topics
            .insert(t, TopicEntry::from_publishers(BTreeSet::new()));
    }
    state
}

// ---- 015 review round 5: symmetric (M4) handshake — helpers -----------------

/// Construct a `NodeState` like [`node_state`] but in **symmetric** (M4)
/// mode, with an explicit relay acceptance instance (the policy the symmetric
/// handshake consults).
fn node_state_symmetric(
    self_id: &str,
    subscriptions: HashSet<TopicId>,
    relay_acceptance: Arc<dyn ConnectionAcceptanceStrategy>,
) -> NodeState {
    let mut state = NodeState::new(
        peer(self_id),
        subscriptions.iter().cloned().collect(),
        0,
        Arc::new(TestVerifier),
        alias_signer(self_id),
        NodeStrategies::relay_only(dial_all(self_id), relay_acceptance).with_symmetric_edges(true),
        Arc::new(ForwardToRelays),
    );
    for t in subscriptions {
        state
            .registered_topics
            .insert(t, TopicEntry::from_publishers(BTreeSet::new()));
    }
    state
}

/// Seed an accepted **publisher upstream** entry `(peer, topic)` directly —
/// the declarative stand-in for an accepted inbound initiation link.
fn with_upstream_publisher(state: &mut NodeState, peer_alias: &str, t: &str) {
    state.upstream.insert(
        LinkKey::new(topic(t), peer(peer_alias), LinkKind::Publisher),
        LinkState::Active,
    );
}

/// Seed a **publisher downstream** entry `(peer, topic)` directly, in the
/// given lifecycle state (the node's own initiation dial).
fn with_publisher_target(state: &mut NodeState, peer_alias: &str, t: &str, st: LinkState) {
    state.downstream.insert(
        LinkKey::new(topic(t), peer(peer_alias), LinkKind::Publisher),
        st,
    );
}

/// The `(to, topic)` of every **publisher-handshake** `Request` send effect.
fn publisher_request_sends(effects: &[Effect], expected_emitter: &str) -> Vec<(PeerId, TopicId)> {
    kind_sends(
        effects,
        expected_emitter,
        HandshakeKind::Publisher,
        |action| matches!(action, ConnectionAction::Request { .. }),
    )
}

/// The `(to, topic)` of every **publisher-handshake** `Accepted` send effect.
fn publisher_accepted_sends(effects: &[Effect], expected_emitter: &str) -> Vec<(PeerId, TopicId)> {
    kind_sends(
        effects,
        expected_emitter,
        HandshakeKind::Publisher,
        |action| matches!(action, ConnectionAction::Accepted { .. }),
    )
}

/// The `(to, topic)` of every control send under the `kind` handshake's
/// vocabulary matching `select`.
fn kind_sends(
    effects: &[Effect],
    expected_emitter: &str,
    kind: HandshakeKind,
    select: impl Fn(&ConnectionAction) -> bool,
) -> Vec<(PeerId, TopicId)> {
    let mut out = Vec::new();
    for effect in effects {
        if let Effect::Send { to, message } = effect {
            if let Some((sent_kind, cm)) = message.connection_parts() {
                if sent_kind == kind && select(&cm.plain.action) {
                    assert_eq!(cm.plain.emitter, peer(expected_emitter), "control emitter");
                    let (ConnectionAction::Request { topic }
                    | ConnectionAction::Accepted { topic }
                    | ConnectionAction::Terminated { topic }
                    | ConnectionAction::Rejected { topic }) = &cm.plain.action;
                    out.push((to.clone(), topic.clone()));
                }
            }
        }
    }
    out
}

/// The publisher-downstream state recorded for `(p, t)`, if any.
fn publisher_target_state(state: &NodeState, p: &str, t: &str) -> Option<LinkState> {
    state
        .downstream_publishers()
        .into_iter()
        .find(|(pp, tt, _)| pp == &peer(p) && tt == &topic(t))
        .map(|(_, _, st)| st)
}

/// Whether an accepted publisher upstream is held for `(p, t)`.
fn has_upstream_publisher(state: &NodeState, p: &str, t: &str) -> bool {
    state.upstream_publishers().contains(&(peer(p), topic(t)))
}

/// The `(to, topic)` of every `Terminated` send effect, any handshake kind
/// (asserting emitter).
fn terminated_sends(effects: &[Effect], expected_emitter: &str) -> Vec<(PeerId, TopicId)> {
    let mut out = Vec::new();
    for effect in effects {
        if let Effect::Send { to, message } = effect {
            if let Some((_, cm)) = message.connection_parts() {
                if let ConnectionAction::Terminated { topic } = &cm.plain.action {
                    assert_eq!(
                        cm.plain.emitter,
                        peer(expected_emitter),
                        "terminated emitter"
                    );
                    out.push((to.clone(), topic.clone()));
                }
            }
        }
    }
    out
}

// ---- T003: publish + first-hop fan-out (US1, FR-001..005/007/011/016) -----

/// Sort a peer list for order-insensitive assertions (fan-out target order
/// is unspecified).
fn sorted_peers(mut v: Vec<PeerId>) -> Vec<PeerId> {
    v.sort_by_key(ToString::to_string);
    v
}

/// The `(to, signed)` of every signed-payload `Send` effect — the fan-out
/// forwards (distinct from the control-message sends `request_sends` etc.
/// pick out).
fn signed_sends(effects: &[Effect]) -> Vec<(PeerId, SignedMessage)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send {
                to,
                message: Message::Dissemination(sm),
            } => Some((to.clone(), sm.clone())),
            _ => None,
        })
        .collect()
}

/// The inner [`SignedMessage`] of a `signed_ping`/`tampered_ping` build.
fn signed(message: Message) -> SignedMessage {
    let Message::Dissemination(sm) = message else {
        unreachable!("ping builders always yield Message::Dissemination");
    };
    sm
}
