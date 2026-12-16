# Feature Specification: post-quantum authority for registries and committee topics

**Feature Branch**: `019-post-quantum-authority` (the feature identifier; the git
branch that carries the work is assigned by the project owner)

**Created**: 2026-12-16

**Status**: Draft (design proposed, nothing implemented)

**Input**: the design in [`design/DESIGN.md`](design/DESIGN.md) (v2), which
wins where this file differs. How it was reached is in
[`design/history.md`](design/history.md) and [`research.md`](research.md);
the records it came from are kept verbatim under [`research/`](research/).
The decisions are ADRs 0067 to 0071 in `../../docs/decisions/`.

**What is being built.** Feature 018 gave publishers SLH-DSA signatures
(appendix F, ADR 0065), but everything that decides *who may publish* is
still guarded by classical keys: topic owners, node operators and the
parameter authority are Cardano Ed25519 credentials, and nodes take the
registry from an indexer on trust. An attacker who recovers one Ed25519 key,
or who controls the indexer a node reads, can install its own publisher keys
and then publish "valid" post-quantum messages. This feature makes authority
over registry entries post-quantum, makes every node verify it, and lets a
committee publish under a k-of-n quorum without threshold signatures.

## Motivating use case: committee publishers

The design is shaped by one class of publisher that pubsub should serve well:
a **committee of independent operators** that guards assets or state on some
chain (a bridge, a rollup's settlement layer, a custody service) and today
signs under a classical threshold key, such as FROST Ed25519 at 12 of 16. Such
a committee needs a channel for announcements that matter most exactly when
classical keys fail. The requirements below are stated generally; each design
choice is traced to the requirement it serves.

| # | Requirement of a committee publisher | What the design provides | Where |
| --- | --- | --- | --- |
| CR1 | Keep "no single party can sign" without a post-quantum threshold scheme, which does not exist in practical form | k separate SLH-DSA members, counted per policy version; an optional classical threshold co-signer on authority changes until Ed25519 falls | ADR 0069, ADR 0067 |
| CR2 | Announce the retirement of a key and its successor in a way that stays authentic after the retired key's algorithm is broken | Hash-only signatures for members and authority; member keys registered well before any break; the announcement also recorded as an authority event on chain | ADR 0067, ADR 0069 |
| CR3 | Let watchers subscribe to events (a batch settled, an exit window opened) instead of polling chain state | Quorum topics with delivery on arrival and a `QuorumReached` event | ADR 0069 |
| CR4 | Give evidence to consumers that cannot run a pubsub node: contracts or light clients on other chains, wallets | A quorum certificate by reference (k message identifiers) and retrieval of messages by identifier; every signature is checkable on its own | ADR 0069 |
| CR5 | Never let silence pass for "nothing happened" when announcements protect funds | A quorum heartbeat each epoch and a missing-heartbeat notice, so suppression shows as an outage | ADR 0069, ADR 0071 |
| CR6 | Survive the loss or leak of one key: a member's, or the committee's own authority key | Per-version counting, two-step rotation, a cold recovery key, two-step hand-over | ADR 0067, ADR 0069 |
| CR7 | Keep the committee's own control of its topic independent of whoever runs the indexer or holds classical pool keys | Every node verifies authority events and refuses rollbacks | ADR 0067 |
| CR8 | Let each operator hold one post-quantum key across roles (publishing here, approving spends elsewhere) without its signatures being confused | Every preimage a pubsub key signs starts with `LP(tag)` | DESIGN, principle 6 |
| CR9 | Use pubsub before Cardano has post-quantum credentials or builtins, and move to them without re-creating topics | SLH-DSA verified in Plutus today through a verifier script; later schemes are new verifier scripts | ADR 0068, ADR 0070 |

The same properties serve other announcement publishers: governance bodies,
stake pool coordination in an emergency, and protocol upgrade notices.

## User stories

### US1 — A topic owner keeps control after Ed25519 falls (P1)

A topic owner registers a topic with a post-quantum authority (an SLH-DSA
signing key, optionally a recovery key and a classical co-signer). Every later
change is a numbered event signed by that authority.

**Independent test**: on a ledger emulator, a transaction that spends the
entry without a valid event fails; on a node fed a forged transaction by a
lying indexer, the node keeps the last authorised state and raises an alarm.

**Acceptance scenarios**

1. Given a topic with a post-quantum authority, when its signing key signs a
   set-policy event and anyone submits it, then the ledger accepts it and every
   node applies the new policy.
2. Given the same topic, when a transaction spends the entry with no event or
   with an event signed by another key, then the validator refuses it, and if a
   compromised source still shows it, every node refuses it.
3. Given a node that has applied sequence number *s*, when its source later
   shows the entry at a sequence below *s*, then the node refuses that state.
4. Given a leaked signing key, when the recovery key signs a recover event,
   then the authority is replaced at once and the leaked key can sign nothing.
5. Given an expired event (`not_after` in the past), when it is submitted, then
   the validator refuses it.

### US2 — A node entry cannot be taken over through its operator key (P1)

A node operator registers a node with a post-quantum root key, proven at
registration. Update, retirement and claim need an event signed by the root.

**Independent test**: with the operator key alone, no change to the entry is
accepted by nodes or by the validator; re-registering the same node id under a
different root is refused by nodes.

### US3 — A committee publishes under a k-of-n quorum (P2)

A committee of n members, each with its own SLH-DSA publisher key, publishes
announcements that count once k members have published byte-identical
payloads.

**Independent test**: on a devnet, 12 of 16 members publish; subscribers get
every message on arrival and one `QuorumReached` event naming the policy
version, the payload hash, the signers and the 12 message identifiers; a third
party fetches the 12 messages by identifier and verifies them.

**Acceptance scenarios**

1. Given a 12-of-16 topic, when 11 members publish, then no quorum is
   reported; when the 12th does, exactly one is.
2. Given a policy change during a count, then partial counts are discarded and
   results name the policy version they were counted under.
3. Given a member that signs two different payloads at one committee sequence,
   then it counts for neither.
4. Given an Ed25519 entry in a quorum topic's list, then the validator refuses
   the policy (quorum topics count SLH-DSA members only).
5. Given a committee with heartbeats, when an epoch passes without one, then
   subscribers are told.

### US4 — Frozen nodes still accept authority changes (P3)

A node running frozen (ADR 0066) accepts the same signed events from a message
or a file, on the same rules, and accepts a checkpoint named by the pinned
emergency committee's quorum certificate.

### Edge cases

- An event whose verification costs more than the target budget: the signing
  tool re-signs with fresh randomness (hedged signing) before submitting.
- A topic with a post-quantum authority but no valid inception event: no entry.
- Two registry inputs, or a second registry output, in one transaction: refused
  by the validator.
- A node built without SLH-DSA: not possible; SLH-DSA moves into the default
  build.
- A verifier script found faulty: the authority moves to a fixed verifier with
  one recover or hand-over event; the registry and every `topic_id` stay.

## Requirements

### Functional requirements

- **FR-001** Topic and node entries MUST carry a sequence number, and every
  change to an entry with a post-quantum authority MUST be an event signed
  over `deployment ‖ topic_id ‖ seq ‖ kind ‖ not_after ‖ prev ‖ next`
  (DESIGN, "Topic authority").
- **FR-002** Every node MUST verify every event of an entry with a
  post-quantum authority, from the transaction it fetches, and MUST refuse a
  state that does not follow from a verified event.
- **FR-003** Every node MUST persist a per-entry high-water mark (sequence and
  state hash) and MUST refuse a state below it.
- **FR-004** A topic with a post-quantum authority MUST use the version 2
  identifier, which binds the authority, and MUST carry a signed inception
  event in the creating transaction's metadata.
- **FR-005** Registry validators MUST contain no signature verification. For a
  post-quantum authority they MUST require that the verifier script named in
  the entry ran (withdraw-zero), and MUST enforce: exactly one registry input
  and at most one registry output per transaction; same address including the
  staking part; lovelace not reduced; no other tokens and no reference script;
  `topic_id` and `retention` unchanged; `seq` plus one; upper validity bound
  at or before `not_after`; the co-signer among the required signers.
- **FR-006** The verifier script MUST be parameterised by the registry's script
  hash and MUST rebuild the event from the single registry input and output.
- **FR-007** Hand-over MUST take two steps: a proposal signed by the recovery
  key (or the signing key when there is none) with an expiry, and an acceptance
  signed by the new signing key.
- **FR-008** A recover event signed by the recovery key MUST replace the
  authority at once.
- **FR-009** Node registrations MAY name a post-quantum root key; when they do,
  the root MUST sign the version 2 registration preimage (proof of possession,
  in metadata), every update, retirement and claim MUST carry a node event
  signed by the root, and nodes MUST refuse a known node id under a different
  root. A deployment profile MAY require a root for every node.
- **FR-010** Authority, recovery and root keys MUST use SLH-DSA-SHA2-128s in
  pure mode with an empty context string, signed with the hedged variant.
- **FR-011** SLH-DSA verification MUST be part of the default build.
- **FR-012** Quorum topics (quorum above 1) MUST list SLH-DSA members only,
  ascending by key bytes; counts MUST be per policy version; equivocating
  members MUST count for neither payload; messages MUST still be delivered on
  arrival; a `QuorumReached` event MUST report payload hash, policy version,
  signers and message identifiers; messages MUST be retrievable by identifier.
- **FR-013** The emergency committee's keys and quorum MUST be pinned in node
  configuration or the release, and its checkpoint message MUST be accepted
  from any channel by its quorum certificate.
- **FR-014** Algorithm ids MUST be pubsub's own registry with a published
  mapping to CIP-0206 identifiers.

### Out of scope

Session version 2 (hybrid key agreement and post-quantum link identity),
ML-DSA keys, smaller SLH-DSA parameter sets, on-chain k-of-n authorities
without a classical co-signer, native post-quantum Cardano credentials. Each is
a planned extension with a trigger (DESIGN, "Extensions").

## Success criteria

- **SC-001** A set-policy transaction with a 16-member list, a 95th-percentile
  signature and the withdraw-zero verifier fits mainnet limits (16.5 million
  memory units, 10 billion CPU steps, 16,384 bytes) on a ledger emulator and on
  a public testnet.
- **SC-002** Every acceptance scenario above has a test, including a hostile
  wrapper transaction, a lying indexer and a rollback below the high-water mark.
- **SC-003** A third party verifies a 12-of-16 quorum from its certificate
  without running a node.
- **SC-004** A verifier change needs no new deployment.

## Assumptions

- IOG's Aiken SLH-DSA verifier (cardano-pq-explorations, `hash-sigs-plutus`)
  is the starting point; it is an unaudited proof of concept, so a review is a
  work package.
- Koios returns redeemers and metadata for the transactions the reader needs;
  not yet checked against a live instance.
- Fee payer and collateral stay classical; the ledger requires it.
