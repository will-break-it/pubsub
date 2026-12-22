# ADR 0063: Indexer trust, cross-checking and rollback handling

**Status**: Accepted
**Date**: 2026-12-11
**Feature**: 018-cip-reference-node (work package WP38, which wires the ledger's epoch nonces, the cross-check of two indexers and the rules a deployment is held to; the deep rollback was built by WP17 and is hardened here)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 10.3, 11.7, 11.8, 11.9, 15.3 and 19; `design/epochs-chain.md` section 2.8 and appendix B (R-B2, R-B3); `specs/018-cip-reference-node/deviations.md`, WP38

> **Proposed amendment (2026-12-22).** ADR 0075 (Proposed) would put the operator's own node before the indexers.

## Context

A node of the CIP profile builds every epoch from the chain: the
registries at the epoch's cutoff make its snapshot, and the snapshot
decides who may link with whom and who may publish. On a Cardano network
the node does not verify the chain itself: it asks an indexer (ADR 0054)
for the blocks, the transactions at the registries' scripts and the
ledger's epoch nonces. Whatever the indexer says of confirmed history is
taken as the chain's content.

An indexer that lies, or that is compromised, can therefore forge a
snapshot for the nodes that read it: membership, endpoints and who may
publish. It cannot forge the signature of a message or of a link, which
every node checks against keys, and it cannot make two honest nodes that
read different indexers agree on a forged snapshot without lying to both.

The chain itself can also go back on what it showed. A block deeper than
the confirmation depth is confirmed only by convention; if it is replaced,
the registries read from it may be other registries, and the snapshot of
an epoch a node is in may no longer be the one the chain gives.

And the deployment's parameters, which the node reads from the chain, can
be ones the node must not run under: a beacon that is not for the network,
a cutoff margin that leaves the randomness open to the block producers
after the registration cutoff, or a least notice that lets a change of the
schedule land after the cutoff of an epoch it changes.

## Decision

1. **The indexer is trusted for confirmed history, and the node says so.**
   The operator documents state it; the snapshot digest each node reports
   in its status lets operators compare what their nodes read. A node that
   verifies the chain itself is the real answer, and `ChainSource` is the
   seam for it; it is out of scope for version 1.

2. **Plain HTTP is refused unless the indexer is on the loopback address**
   (ADR 0054), so that what the indexer says cannot be changed on the way.

3. **A second indexer can be cross-checked.** With
   `chain.indexer_url_secondary` the node reads both through
   `CrossChecked<A, B>` (`src/chain/cross_check.rs`), which takes an answer
   only where both give it: the block at a height (height, slot and hash),
   the full result of a range of transactions, the clock when the node
   first reads it (both anchors place every slot at the same time), whether
   a beacon's descriptor is the network's, and the nonce of a ledger epoch.
   Each indexer is sent its own bearer token, named by its own key
   (`chain.indexer_token_env_secondary` for the second): the second may be
   another party's, and is never sent the first's. Where they differ the answer
   is `ChainError::Unavailable("sources disagree on …")`, on which the node
   holds as on any source that does not answer. The tip is the lower of
   the two. A nonce one has and the other not yet is not had.

4. **A deep rollback rebuilds the index.** A rollback is noticed by the
   hash of the block at the horizon, by a tip below it, and by the source's
   `DeepRollback`; the chain is read again from height 0, and every epoch
   given before is looked at again once its cutoff is final. The same
   snapshot and randomness give the same inputs and the node goes on;
   another snapshot of the running epoch stops the node
   (`SnapshotDiverged`), which takes part again from the next epoch the
   chain as it is gives. On a Cardano network the confirmation depth is at
   least 10 blocks.

5. **The deployment is held to the rules of its beacon.** When the chain
   reader reads the deployment's parameters, and whenever they differ from
   the ones last found to keep the rules, it refuses the deployment if
   - the beacon is the deterministic test beacon and the network is not a
     devnet;
   - the cutoff margin is below the floor of the beacon,
     `⌈3 · stabilisation_window / 4⌉` for the ledger's;
   - the least notice is below the longest lead of a registration cutoff
     before its epoch (`max_cutoff_lead`);
   - or the source finds the ledger descriptor not to be its network's: the
     length of a ledger epoch, the stabilisation window `⌈4k / f⌉`, and
     where the descriptor places the tip against the ledger epoch and slot
     the indexer states.

   A refused deployment ends the chain reader with the reason, and the
   runtime stops the node with exit code 2 (`StopReason::DeploymentRefused`).

6. **The ledger's epoch nonces are read from the indexer**, through the same
   cross-check when there are two. A ledger epoch whose nonce is not yet
   reported is not yet: the epoch it gives randomness to is not prepared,
   and the node holds the one before as for any epoch that cannot be
   prepared yet.

7. **A source may bound the transactions it answers at once.** The chain
   reader asks for its ranges in windows of heights, which it halves when
   the source answers `RangeTooLarge`, down to one block, and doubles
   after four windows answered in a row. A stretch of the chain dense with
   registrations does not keep the reader at narrow windows for good, and
   a source that refuses a width is asked for it again at most once in
   four answers.

## As built by WP38

`deviations.md`, W38-1 to W38-n, records where the build differs from the
design documents; in short:

- The rules of item 5 are checked by the chain reader, not by the runtime
  before the node starts: the parameter output is first known to the
  reader, after the start (ADR 0060, W28-1, reads the clock anchor after
  the local interface is bound). The refusal comes in the poll that first
  reads the parameters, before any epoch is given to the node, or in the
  poll that reads parameters changed by a deep rollback, which may come
  after epochs were given; the
  addresses of the registrations read in that poll are handed on before
  it, so the node may admit a session from a registered peer in the
  moment before it stops.
- A deployment that breaks a rule of item 5 was, before WP38, a deployment
  whose epochs were `ParameterUnreadable`, on which the node held; the
  test beacon off a devnet was one. It is now refused and the node stops.
  Parameters whose schedule cannot be read, and the ledger's beacon on a
  devnet, which has no ledger nonces, still leave the epochs unreadable,
  and the node holds.
- `ChainSource::beacon_mismatch` is the source's answer to the descriptor
  check, `None` for a devnet and a chain in memory.
- The indexer's endpoints are still those of its published interface,
  not confirmed against an instance (ADR 0054; `tasks.md`, T133a, open).
  The wiring of this ADR is built and tested against the recorded answers
  under `tests/fixtures/koios/`, and is not for use on a public network
  before that check.

## Consequences

- One honest indexer of two is enough to keep a node from taking a forged
  snapshot; it is not enough to keep it running: a node whose indexers
  disagree holds until they agree, and an operator who sees
  `sources disagree` in the status (or, for the clock, a node that stays
  starting) has to find out which one lies.
- A node reads a long history in many requests where an indexer bounds its
  answers: at the first poll, and again after a deep rollback. The windows
  widen again over sparse stretches, at the cost of a refused request now
  and then.
- A deployment set up with parameters that break a rule cannot be joined
  by any node of this version: it has to be deployed again. The rules are
  the ones under which the randomness and the schedule are safe; a node
  that ran under broken ones would only hide that.
- A cross-check doubles the requests to indexers, and halves nothing.

## Alternatives considered

- **A majority of three or more indexers.** Rejected for version 1: a
  majority needs a quorum rule and a reason to trust the count of
  instances, and one honest indexer of two already stops a forgery. The
  type composes: `CrossChecked<CrossChecked<A, B>, C>` asks three.
- **Taking the answer of the first indexer and only logging a
  disagreement.** Rejected: the snapshot would then be the first indexer's
  alone, and the second would protect nothing.
- **Checking the deployment before the node starts.** Rejected: the
  parameters are on the chain, and reading them is the chain reader's
  work, which begins once the clock anchor is had. Duplicating the reading
  in the runtime would read the chain twice and could disagree with what
  the reader reads.
- **Holding the node on a broken deployment, as before.** Rejected: such a
  deployment does not become sound by waiting; a node that holds says so
  only in its status, where a refusal and an exit code reach the operator.

## As built by the PR 5 review fixes

The follower reads again the ends of every range it read and the
horizon; a change is a deep rollback. A source behind the horizon is
measured at the latest earlier horizon it has reached: a history that
differs there is a deep rollback, otherwise the source lags and is
unavailable. The Koios reader sorts an output's tokens. `deviations.md`,
R5-7.
