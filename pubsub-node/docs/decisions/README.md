# Architecture decision records

One file per structural decision (constitution, principle III): its context, the decision, the
consequences and the alternatives rejected. A record is added to this index by the change that
writes it. There is one file per number and there are no records 0026 and 0027.

Numbers 0049 to 0066 belong to feature 018 (the CIP reference implementation) and are written by
the work packages named in `specs/018-cip-reference-node/design/PLAN.md`; each is added here by
its package. Records 0067 and 0068 belong to the on-chain contracts (`contracts/`) and the
reader's side of them.

Numbers 0069 to 0073 belong to feature 019 (post-quantum authority) and are Proposed until its
work packages in `specs/019-post-quantum-authority/plan.md` build them.

Numbers 0074 to 0079 are the hardening decisions of the readiness review of 2026-12-22. All are
Proposed; [`../hardening-plan.md`](../hardening-plan.md) gives their order.

| No. | Decision | Status |
| --- | --- | --- |
| [0001](0001-async-runtime-tokio.md) | Async runtime — tokio | Accepted |
| [0002](0002-toml-via-serde.md) | Config parsing — serde + toml | Accepted |
| [0003](0003-logging-via-tracing.md) | Structured logging — tracing + tracing-subscriber | Accepted |
| [0004](0004-cli-via-clap.md) | CLI parser — clap derive | Accepted |
| [0005](0005-typed-errors.md) | Error model — thiserror in the library, no anyhow | Accepted |
| [0006](0006-receive-task-and-registration.md) | Receive-task model and registration timing | Accepted |
| [0007](0007-network-handle-actor-pattern.md) | NetworkHandle as an actor-handle (tx/rx split, channels over callbacks) | Accepted |
| [0008](0008-subscription-mutator-shape.md) | Subscription mutator shape — sync `&self` mutators with interior mutability, linearizable | Superseded (in part) |
| [0009](0009-crypto-trait-shape.md) | Crypto trait shape — concrete domain-owned `PublicKey` / `Signature`, trait objects on `Node` | Accepted |
| [0010](0010-protocol-message-type-hierarchy.md) | Protocol-message type hierarchy — `Message` enum, `SignedMessage` / `PlainMessage` split, 001 `Envelope` renamed `RoutingFrame` | Accepted |
| [0011](0011-pure-state-transition-core.md) | Pure state-transition core — `NodeState` + `apply` + uninhabited `Effect` | Accepted |
| [0012](0012-node-state-sharing-and-lifecycle.md) | Node state sharing and event-loop lifecycle — `Arc<Mutex<NodeState>>`, spawn-in-constructor | Accepted |
| [0013](0013-subscription-list-is-authoritative-for-node-interests.md) | The subscription list is the authoritative source of a node's topic interests | Accepted |
| [0014](0014-subscription-registry-interface-and-node-integration.md) | Subscription registry interface and node integration | Accepted |
| [0015](0015-node-has-no-local-subscription-mutators.md) | The node has no local subscription mutators; its subscription set is registry-derived | Accepted |
| [0016](0016-topic-registry-interface-and-node-integration.md) | Topic registry interface and node integration | Accepted |
| [0017](0017-key-backed-peer-identity-and-signed-connection-control.md) | Key-backed peer identity and signed connection control messages | Accepted |
| [0018](0018-connection-selection-strategy-seam.md) | Connection-selection strategy seam | Accepted |
| [0019](0019-graceful-shutdown-lifecycle.md) | Graceful shutdown lifecycle (amends ADR 0012's teardown story) | Accepted |
| [0020](0020-cross-registry-consistency-and-readiness.md) | Cross-registry consistency invariant, defensive folds, and the readiness gate | Accepted |
| [0021](0021-fanout-strategy-seam-dedup-and-message-origin.md) | Fan-out strategy seam, content-hash dedup, and message origin | Accepted |
| [0022](0022-async-test-synchronization-strategy.md) | Async test synchronization — barriers vs. bounded-negative checks | Accepted |
| [0023](0023-connection-acceptance-strategy-seam.md) | Connection-acceptance strategy seam | Accepted |
| [0024](0024-verifiable-hash-gated-selection.md) | Verifiable hash-gated (bucketed-pull) connection selection | Accepted |
| [0025](0025-acceptance-seam-and-rejected-action.md) | Acceptance-seam evolution and the `Rejected` connection action | Accepted |
| [0028](0028-strategy-self-construction.md) | Two-phase strategy construction and required-parameter validation | Accepted |
| [0029](0029-strategies-module-layout.md) | `strategies/` module grouping; connection state stays in the core | Accepted |
| [0030](0030-heartbeat-interval-and-edge-predicate.md) | Heartbeat interval event and the shared verifiable edge predicate | Accepted |
| [0031](0031-epoch-round-split-and-acceptance-decomposition.md) | Epoch/Round split, readiness-gated acceptance, and decomposed acceptance baselines | Accepted |
| [0032](0032-publisher-links-and-model-family.md) | Publisher links and the dissemination-model family (M3/M4/M5) as a minimal extension | Accepted |
| [0033](0033-remove-config-bootstrap-peers.md) | Remove the config bootstrap peer list (and the node-config file) | Accepted |
| [0034](0034-connection-vocabulary-and-constructed-symmetric-reciprocity.md) | Connection-message vocabulary per handshake kind; constructed reciprocity for symmetric links | Accepted |
| [0035](0035-deterministic-experiments-driver.md) | Deterministic experiments driver | Accepted |
| [0036](0036-experiment-output-contract.md) | Experiment output contract & statistics conventions | Accepted |
| [0037](0037-serde-json-optional-dependency.md) | `serde_json` as an optional feature-tied dependency | Superseded (in part) by ADR 0060 |
| [0038](0038-shared-candidate-views.md) | Shared per-topic candidate views — full-membership sets behind a self-excluding read seam | Accepted |
| [0039](0039-unified-selection-plane.md) | The unified selection plane — one implementation per seam over two fed knobs | Accepted |
| [0040](0040-selection-randomness-derivation.md) | Selection randomness derivation — the seed chain, per-seam draw domains, and the privacy stand-in | Accepted |
| [0041](0041-publisher-pair-experiment-configuration.md) | Publisher-pair experiment configuration — model-coherence validation, per-model extraction, and the sends-by-kind split | Accepted |
| [0042](0042-symmetric-acceptance-cap-semantics.md) | The acceptance cap on a symmetric seam is an admissions budget | Accepted |
| [0043](0043-ordered-symmetric-comparison-predicate.md) | The ordered symmetric predicate — a measured comparison arm | Accepted |
| [0044](0044-per-victim-arrival-order.md) | The instrument's arrival-order model — per-victim seeded order | Accepted |
| [0045](0045-parameter-authority.md) | Parameter authority — an authorised credential for v1 | Proposed |
| [0046](0046-deposit-semantics.md) | Deposit semantics — reclaimable registration deposit, no decay, no slashing in v1 | Proposed |
| [0047](0047-identity-cost-participation-fee.md) | Identity cost — reclaimable deposit plus a per-epoch, per-topic participation fee | Proposed |
| [0048](0048-onchain-time-epoch-schedule.md) | On-chain time — the dissemination epoch as a slot schedule | Proposed |
| [0049](0049-two-profiles-and-cip-encodings.md) | Two protocol profiles and the CIP encodings (amends ADR 0001: minimum Rust version 1.85) | Accepted |
| [0050](0050-node-keys-key-files-text-forms.md) | Node keys, key files and text forms (amends ADR 0017: the string form of a 32-byte key) | Accepted |
| [0051](0051-link-preimage-v3-and-admission-set.md) | Link handshake preimage v3 and the admission set | Accepted |
| [0052](0052-epoch-engine-phases-degraded-mode.md) | Epoch engine: prepared inputs, phases and degraded mode (closes the known limit of ADR 0051) | Accepted |
| [0053](0053-epoch-randomness-beacons.md) | Epoch randomness: deterministic test beacon and ledger epoch nonce | Accepted |
| [0054](0054-chain-access-reader-rules-devnet-indexer.md) | Chain access: source trait, reader rules, devnet file chain, indexer reader | Accepted |
| [0055](0055-wire-codec-envelope-and-kinds.md) | Wire codec: deterministic CBOR envelope and message kinds | Accepted |
| [0056](0056-connection-manager-admission-policy-network-seam.md) | Connection manager, admission policy and the network seam | Accepted |
| [0057](0057-session-authentication-and-frame-integrity.md) | Session authentication and frame integrity | Accepted |
| [0058](0058-message-store-stream-tracking-equivocation-ceiling.md) | Message store, stream tracking and the equivocation ceiling | Accepted |
| [0059](0059-catch-up-range-recovery-serving-persistence.md) | Catch-up, range recovery, serving budgets and persistence | Accepted |
| [0060](0060-node-runtime-commands-configuration-local-interface.md) | Node runtime: commands, configuration and the local interface (supersedes ADR 0037 on one point: `serde_json` is a dependency of every build) | Accepted |
| [0061](0061-local-devnet-and-process-tests.md) | Local devnet and process tests | Accepted |
| [0062](0062-cip-profile-construction-and-core-accessors.md) | CIP-profile construction and core accessors | Accepted |
| [0063](0063-indexer-trust-cross-checking-rollback.md) | Indexer trust, cross-checking and rollback handling | Accepted |
| [0064](0064-experiments-pin-and-all-features-ci.md) | Experiments pin test and all-features CI | Accepted |
| [0065](0065-publisher-signature-schemes-and-message-v2.md) | Publisher signature schemes and message version 2 | Accepted (in part) |
| [0066](0066-frozen-snapshot-mode.md) | Frozen-snapshot mode | Accepted |
| [0067](0067-script-credentials-authorise-by-withdrawal.md) | Script credentials authorise by a zero withdrawal only (refines ADR 0045) | Accepted |
| [0068](0068-registry-creation-guards-and-entry-tokens.md) | Creation guards for both registries, with an entry token per entry | Accepted |
| [0069](0069-post-quantum-authority-events-verified-by-nodes.md) | Post-quantum authority as signed events that every node verifies | Proposed |
| [0070](0070-registry-validators-without-cryptography.md) | Registry validators without cryptography; signatures checked by verifier scripts | Proposed |
| [0071](0071-quorum-topics.md) | Quorum topics: k separate SLH-DSA members instead of threshold signatures | Proposed |
| [0072](0072-slh-dsa-signing-mode-and-algorithm-ids.md) | SLH-DSA signing mode for authority keys, and pubsub's own algorithm ids | Proposed |
| [0073](0073-node-post-quantum-root-key.md) | Node entries guarded by a post-quantum root key | Proposed |
| [0074](0074-per-topic-flood-limits.md) | Per-topic flood limits, publisher shares and a priority lane (amends ADRs 0056 and 0058) | Proposed, built |
| [0075](0075-sizing-profile-2-yearly-target.md) | Sizing profile 2: a yearly failure target, 12 picks and a wider link filter (amends ADR 0049) | Proposed |
| [0076](0076-stake-backed-core-membership.md) | Stake-backed core members, capped per operator, with an open edge (amends ADR 0046, would withdraw ADR 0047) | Proposed |
| [0077](0077-own-node-chain-source.md) | Chain data from the operator's own Cardano node, indexers as backup (amends ADRs 0054 and 0063) | Proposed |
| [0078](0078-control-keys-and-admission-phase.md) | Control keys: separate roles, outside signers, and an end to admission (amends ADR 0045) | Proposed |
| [0079](0079-operator-payouts.md) | Paying operators by stake and observed service | Proposed |
