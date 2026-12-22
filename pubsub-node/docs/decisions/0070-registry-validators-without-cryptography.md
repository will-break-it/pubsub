# ADR 0070: Registry validators without cryptography; signatures checked by verifier scripts

**Status**: Proposed
**Date**: 2026-12-16
**Feature**: 019-post-quantum-authority
**Source**: `specs/019-post-quantum-authority/design/DESIGN.md` ("Who checks what"); `research.md` R4, R9; review findings C-3, H-1, H-7

## Context

Under the CIP the registries are named in the immutable parameter output, so a
changed registry validator is a new deployment: every node registers again and
every topic gets a new identifier. The only SLH-DSA verifier for Plutus is
IOG's unaudited proof of concept, and later schemes (smaller SLH-DSA sets,
ML-DSA through builtins) will arrive over years. One SLH-DSA verification uses
about half of a transaction's memory budget.

## Decision

1. Registry validators contain no signature verification.
2. A post-quantum authority names a verifier script by hash. The verifier is a
   registered script stake credential, run by a zero withdrawal in the same
   transaction, and parameterised by the registry's script hash.
3. The registry validator, for an entry with a post-quantum authority,
   requires: that the named verifier ran; exactly one registry input and at
   most one registry output in the transaction (none on remove); the same
   address including the staking part; lovelace not reduced; no other tokens
   and no reference script; `topic_id` and `retention` unchanged; `seq` plus
   one; an upper validity bound at or before the event's `not_after`; the
   co-signer among the required signers.
4. The verifier finds the single registry input and output, rebuilds the
   event, picks the key by kind and verifies the signature from its own
   redeemer.
5. Policy lists are strictly ascending by key bytes, so "listed once" is a
   linear check.
6. Script-hash authorities are supported, which is the route for native
   post-quantum credentials later.

## Consequences

- A new scheme or a verifier fix is a new verifier script; the authority moves
  to it with one recover or hand-over event; registries and identifiers stay.
- Exactly one authority signature fits per transaction; no step may need two.
- The withdraw-zero pattern needs the verifier's stake credential registered
  once per deployment; its overhead is measured in the budget spike (PQ01).

## Alternatives rejected

- **Verifier inside the registry validator** (design v1): the first fix forces
  a migration.
- **CIP-0112 observers**: still Proposed with no implementors; withdraw-zero
  needs no new ledger feature.
