# ADR 0069: Post-quantum authority as signed events that every node verifies

**Status**: Proposed
**Date**: 2026-12-16
**Feature**: 019-post-quantum-authority
**Source**: `specs/019-post-quantum-authority/design/DESIGN.md` ("Topic authority"); `specs/019-post-quantum-authority/research.md` R2, R3, R5; review findings C-1, C-2, H-1, H-6, M-2 in `specs/019-post-quantum-authority/research/design-v1-review.md`

## Context

Publishers can sign with SLH-DSA (ADR 0065), but who may publish is decided by
registry entries whose owners are Cardano Ed25519 credentials, and nodes take
those entries from an indexer (ADR 0063) without ever seeing a validator run.
Whoever recovers one owner key, or controls the indexer a node reads, can
install its own publisher keys and then publish valid post-quantum messages.

## Decision

1. **Authority type.** A topic's owner is an `Authority`: a Cardano key hash,
   a script hash, or a post-quantum authority made of an SLH-DSA signing key,
   an optional recovery key, an optional Cardano co-signer key hash and the
   hash of the verifier script that checks its events on chain.
2. **Signed events.** Entries carry a sequence number. Every change to an
   entry with a post-quantum authority is an event signed over
   `LP("pubsub/topic-event/v1") ‖ deployment ‖ topic_id ‖ be64(seq) ‖ kind ‖
   be64(not_after) ‖ prev ‖ next`, where `prev` and `next` hash the current
   and next datum under `serialiseData`.
3. **Nodes verify, normatively.** Every node verifies every event from the
   transaction it fetches, refuses a state that does not follow from a
   verified event, and persists a per-entry high-water mark that a later state
   may not go below. A spend the ledger accepted without a valid event leaves
   the last authorised state in force and raises an alarm.
4. **Creation.** A topic with a post-quantum authority uses a version 2
   identifier that binds the hash of the authority, and the creating
   transaction carries an inception event (sequence 0) in its metadata.
5. **Recovery and hand-over.** Kind 6 (recover), signed by the recovery key,
   replaces the authority at once. Hand-over takes a proposal (kind 4) with an
   expiry and an acceptance (kind 5) signed by the new key.
6. **Off chain.** A frozen node (ADR 0066) accepts the same events from a
   message or a file, on the same rules.

## Consequences

- A lying indexer, a forged history or a forged consensus certificate can
  delay or withhold an authority change but cannot forge one.
- Nodes need a `serialiseData`-compatible Plutus Data encoder, redeemer and
  metadata parsing, SLH-DSA in the default build, and persisted high-water
  marks.
- The CIP needs node-side verification, the version 2 identifier and the event
  log as normative rules; recorded as CIP feedback.
- Topics with a Cardano-key owner behave exactly as today.

## Alternatives rejected

- **Validator-only enforcement** (design v1): nodes never see it.
- **A statement over the spent input and the serialised continuing output**
  (design v1): needs the ledger's output translation in every node, cannot be
  used off chain, has no order or expiry.
- **Reader-only enforcement without a validator**: anyone could spend entries,
  and on-chain readers could not rely on the registry.
