# ADR 0066: Frozen-snapshot mode

**Status**: Accepted
**Date**: 2026-12-11
**Feature**: 018-cip-reference-node (work package WP43)
**Source**: `specs/018-cip-reference-node/design/post-quantum-frozen.md` (appendix F) section F.5; DESIGN 9.5; ADR 0052 (the epoch engine's phases and degraded mode); ADR 0053 (epoch randomness); `specs/018-cip-reference-node/deviations.md`, WP43

## Context

A node whose epoch ends with nothing prepared holds the ended epoch for
at most `max_hold_epochs` epoch lengths and then stops (ADR 0052). A
deployment whose chain, or whose operators' only indexer, may be away for
longer than that loses its overlay at the end of the hold, although every
node still holds what it needs to go on: the last snapshot, the schedule,
and the last randomness.

CIP-0201 forbids carrying a parameter value forward. Going on past the
hold does exactly that, so it cannot be the default and is not part of
the CIP.

## Decision

1. **A third policy, `Freeze`** (`epoch.degraded_policy = "freeze"`).
   Where `Hold` would stop, for an expired hold or a next epoch whose
   parameters cannot be read, the node installs a frozen epoch instead. A
   snapshot that the chain shows to have changed (`snapshot_diverged`)
   still stops the node: it is no base to go on from.
2. **What a frozen epoch is.** The base is the last epoch the node
   installed from the chain, with the narrowings in force then. Frozen
   epoch `i` has the base's snapshot, the slots the base's schedule gives
   `i`, and randomness ratcheted one step for each index after the base:
   `η(i) = SHA-256(LP("pubsub/frozen-eta/v1") ‖ LP(deployment) ‖ LP(η(i−1)) ‖ be64(i))`
   with LP a 32-bit big-endian length, output as the deterministic beacon
   outputs it (ADR 0053). The index is the one the clock is in, never one
   before the base or before an epoch the node installed: two nodes with
   the same base are in the same frozen epoch with the same randomness,
   whenever each began to freeze. At the end of a frozen epoch the next
   is installed at once.
3. **Leaving it.** While the installed epoch is frozen, chain inputs for
   its own index or a later one replace it (DESIGN 9.2 drops inputs for
   an index not above the installed one; the exception holds only while
   frozen). The application is told once on entering
   (`FrozenEntered`, with the snapshot digest) and once on leaving
   (`FrozenLeft`); the status shows `frozen: {since_epoch, pinned}`, the
   digest being the epoch's own `snapshot_digest`.
4. **A pinned checkpoint** (`epoch.pinned_epoch` and
   `epoch.pinned_snapshot`, both or neither, only under `Freeze`). The
   node takes no chain input at all and runs frozen on the pinned epoch
   from its first slot. The pinned epoch must be kept in the data
   directory with that digest, or the node does not start.
5. **Persistence.** Under `Freeze` the core asks the shell to keep each
   chain epoch it installs, and the base again when a tip view narrows
   it (`Effect::KeepEpoch`, carried out by
   `RecoveryPersistence::keep_epoch`). The shell writes it to
   `<data_dir>/epochs/<index>-<digest>.epoch`, whole or not at all, keeps
   the four greatest epochs, and keeps the chain's clock beside them. At
   start-up the greatest sound epoch, or the pinned one, is handed to the
   core (`Event::LastChainEpoch`), which installs nothing from it until
   the chain is known to be away (the reader says so, or its tip is an
   epoch's length behind the clock) and the epoch's hold has run out (or
   the next epoch is known to be unreadable); a pinned epoch is installed
   at the next slot. A node with a kept clock reads the slot from it at once,
   and is told the chain is away while the chain's clock cannot be read,
   so it can freeze while the chain is away; once the chain's clock is
   read and gives other slots, the chain's is followed. `ctl snapshot
   export` writes a kept epoch to a file and `run --import-snapshot` puts
   one beside the kept epochs, if the node would start from it: the
   pinned epoch under a pin, else one no kept epoch comes after. The
   pinned epoch's file is never let go.
6. **Opt-in, and outside CIP-0201.** The default stays `Hold`. The
   operator documents say that `Freeze` carries the last epoch forward,
   which the CIP forbids, that every node of a topic has to run it for it
   to help, and that the gain of an attacker who chooses when the chain
   stops is not analysed (appendix F, F-D5).

## Consequences

- A topic of nodes that all freeze keeps delivering across any outage of
  the chain, and returns to the chain's epochs when it comes back, in
  the epoch the chain then gives.
- For as long as the freeze lasts, the topology of every frozen epoch is
  predictable and nobody can join or leave. Revocations at the chain's
  tip do not reach a node that cannot read the tip.
- Nodes return to the chain at different moments; for that time links
  between frozen and returned nodes fail the gate and are retried.
- `Hold` and `Stop` are unchanged: their tests pass unedited, no effect
  is added under them, and nothing is written to `epochs/`.

## Alternatives rejected

- **Repeating the last randomness.** Every frozen epoch would have the
  same links: one bad draw would last the whole outage.
- **Randomness from the wall clock or a local source.** Nodes would not
  agree on it.
- **A pin that takes chain inputs above the pinned epoch only.** Appendix
  F's wording allows inputs up to the pinned index; a pin exists for a
  chain that cannot be trusted, so the node takes none
  (`deviations.md`, WP43).

## As built by WP43

- The core: `src/epoch/frozen.rs` (`derive_frozen_eta`, `frozen_inputs`),
  `src/state/epoch.rs` (`freeze`, `overrun_or_stop`, `install_epoch`,
  `refuse_inputs`, `handle_last_chain_epoch`). Tests:
  `src/state/tests/cip_epoch_frozen.rs`, with the pinned vector in
  `src/epoch/frozen.rs`.
- The shell: `src/runtime/epoch_store.rs` (the store, its file format, the
  clock file, `KeepingEpochs`), `src/chain/snapshot.rs`
  (`snapshot_layout`, `snapshot_from_layout`: the digest's layout read
  back), `src/runtime/mod.rs` (step 4b, 8b and the kept clock),
  `src/cli/ctl.rs` (`snapshot export`), `src/cli/run.rs`
  (`--import-snapshot`).
- End to end: `tests/runtime_start.rs`
  (`a_kept_epoch_is_exported_and_a_node_pinned_to_it_runs_frozen_on_it`),
  `tests/cip_in_process.rs`
  (`five_nodes_whose_chain_goes_away_deliver_in_frozen_epochs_and_return_to_the_chain`),
  `tests/devnet_process.rs` (`degraded_freeze`: the chain stalled by
  holding its lock, one node restarted during the freeze).
- After review (`analysis.md`, Addenda 76 and 77): a kept epoch never lowers
  the base; a restarted node freezes on a kept epoch only once the chain
  is away; a diverged snapshot stops a frozen node only for its base, and
  a pinned node not at all; a frozen node takes no tip view; the ratchet
  goes on from the frozen epoch it is in, and the narrowings from it only
  if it is frozen or the base; kept and imported files whose slots are not
  their schedule's are passed over; imports and the pinned file as in
  item 5; the kept clock goes on after the reader and gives way to a
  chain clock that differs. Tests: the same files, and
  `a_node_restarted_while_the_chain_is_away_freezes_on_its_kept_epoch`
  and `a_node_on_a_kept_clock_goes_on_after_its_chain_reader_stops` in
  `tests/runtime_start.rs`.
- Known limits, recorded in `deviations.md` (WP43): a frozen node leaves
  only for chain inputs its base's schedule places at the frozen index or
  later, so a chain whose epoch length changed during the outage can
  leave it frozen until its index catches up; a pinned node with no kept
  clock does not tick until the chain's clock is read; the randomness of
  a kept or imported file is protected by a check sum, not by a
  signature, and the operator who imports one trusts its source (its
  slots are checked against its schedule); a kept clock that ran ahead of
  the chain's leaves the node's slot ahead until the chain's catches up,
  the slot never going back; a restarted node whose reader's first poll
  hangs, or is a long ingest after the anchor could not be read, is
  without a status from it meanwhile, and may stay idle or freeze on its
  kept epoch until the poll ends.
- The settings live in `[epoch]` with the other degraded-mode settings,
  not in a `[degraded]` table as appendix F writes them.

## As built by the PR 5 review fixes

- A chain install of the frozen epoch's own index tells each peer of the
  links it drops (`Terminated`), before its dials.
- The narrowings in force are held apart from a prepared epoch's, so
  what the chain says of its epoch of the frozen index does not change
  the frozen epoch's.
- Prepared inputs whose index a frozen epoch has passed are dropped, and
  a restarted node does not freeze before its clock has told a slot.
  `deviations.md`, R5-8.
