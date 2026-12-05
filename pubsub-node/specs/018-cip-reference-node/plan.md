# Implementation Plan: CIP reference implementation of the pubsub node

**Branch**: `018-cip-reference-node` (feature identifier) | **Date**: 2026-12-04 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/018-cip-reference-node/spec.md`;
the unified design [`design/DESIGN.md`](design/DESIGN.md) (authoritative) and
the work plan [`design/PLAN.md`](design/PLAN.md), with the five area documents
beside them. This plan does not restate the design: it says how the design
maps onto the Spec Kit artifacts, records the technical context and the
constitution check, and points at the sections that hold the detail. Where
this file and `design/DESIGN.md` differ, the design wins.

## Summary

Turn `pubsub-node` into a CIP-conformant reference implementation without
disturbing the prototype it grew from. The node state gets a second,
separately constructed configuration (the CIP profile: CIP encodings, Ed25519
keys, per-epoch links with an admission set, snapshots instead of registry
streams, recovery) while the prototype profile keeps its control flow and
bytes; one test pins the experiments' output and runs in CI on every push.
Around the pure core the work adds, in order: the CIP encodings and keys; the
CIP-profile handshake and message path; an epoch engine fed with prepared
inputs; a chain reader (in-memory, devnet file chain, indexer) with reader
rules and beacons; a wire codec and an authenticated TCP transport; a runtime
with configuration, commands and a local interface; devnet tooling and
process tests; recovery (store, gaps, catch-up, range recovery, persistence);
the testnet wiring; and the documentation a reference implementation owes the
CIP. The work is cut into thirty-nine packages, each one sitting for one
engineer, each ending green, in an order where nothing later is needed by
anything earlier (`design/PLAN.md`).

## Technical Context

**Language/Version**: Rust, edition 2021, minimum supported version 1.85.
The crate declared 1.75 when the feature began; WP04 found that neither its
new dependency nor the committed lock file builds with it and raised the
minimum (ADR 0049). Packages WP04, WP05 and WP20 check that the dependencies
they add build with the minimum and raise it by ADR if not (DESIGN 21,
item 9).

**Primary Dependencies**: existing — `tokio`, `serde`, `toml`, `clap`,
`tracing`, `thiserror`, `rand`, `rand_chacha`, `sha2`. Added by this feature,
each with its ADR (DESIGN 18): `minicbor`, `blake2`, `hex` (WP04, ADR 0049);
`ed25519-dalek`, `bech32` (WP05, justified in ADR 0049); `x25519-dalek`
(WP20, ADR 0057); `ureq`, optional, behind the feature `indexer` (WP37, ADR
0054); `serde_json` becomes unconditional (WP25, ADR 0060); tokio features
`net`, `io-util` (WP22), `process` (WP30) and, for tests, `test-util` (WP24),
recorded in ADR 0056.

**Storage**: files only. Key files (Bech32, mode 0600); the devnet's
`genesis.toml` and append-only `chain.log`; recovery persistence (segments, a
tracker file, a cursor file, a capped evidence log) under the node's data
directory; a control token file. No database.

**Testing**: `cargo test --all-targets --all-features --locked`. Tests first
in every package; protocol behaviour through `apply` or a pure function;
property tests (`proptest`) where the rule is a "for all"; vectors for every
byte layout; loopback sockets on ephemeral ports for the transport; separate
processes on a devnet whose clock is the chain log for the end-to-end
scenarios. Logs are never asserted on. `tests/experiments_pin.rs` runs in
every test run.

**Target Platform**: Linux and macOS developer machines and the Linux CI
runner; Unix file modes and Unix sockets are assumed.

**Project Type**: single crate — a library, the `pubsub-node` binary (which
gains subcommands) and the feature-gated `experiments` binary (unchanged).

**Performance Goals**: none beyond the bounds the design states as limits
(frame and payload sizes, queue lengths, store bytes, serve budgets). The pin
test stays at a few seconds; the process test suite is measured at the end of
WP30 and WP36 and must take at most 40 s on the CI runner (DESIGN 16.4).

**Constraints**: the invariants of DESIGN 1 — experiments unchanged (EXP), a
pure core (PURE), exactly two reachable profiles, and the gates at every
commit; `#![forbid(unsafe_code)]`; clippy pedantic; nothing written under the
repository's `docs/` or `formal_spec/`; no panic, unbounded allocation or
unchecked arithmetic on untrusted bytes; this machine cannot reach public
Cardano APIs, so the indexer reader is developed against recorded fixtures.

**Scale/Scope**: thirty-nine packages; about eighty new source files across
`cip`, `crypto`, `epoch`, `chain`, `wire`, `network/tcp`, `recovery`, `state`,
`config`, `cli`, `runtime`, `control`, `devnet` (DESIGN 3.1); sixteen ADRs
(0049 to 0064); five documents under `docs/`; process tests on devnets of
five nodes.

## Constitution Check

*GATE: evaluated before any package other than WP01; re-evaluated in
[analysis.md](analysis.md) pass 1.*

- **I. Correctness Over Optimization — ✅** Every behaviour traces to the CIP
  by line (`CIP l.N` throughout the design), to an ADR in the list of DESIGN
  19, or to a design section. Where the CIP is silent the design says so and
  names its resolution as CIP feedback (DESIGN 20). WP39 closes the trace
  with `correspondence.md`: every CIP MUST, its function, its test.
- **II. Test-Driven for Correctness Claims — ✅** The whole feature is
  protocol behaviour. Every package of `design/PLAN.md` lists its tests, to
  be written first and to fail first; `tasks.md` puts the test task ahead of
  the implementation task in every group. Properties are named where the rule
  is universal (admission set, sticky narrowing, store invariants, round
  trips, batching independence).
- **III. Document Structural Decisions as ADRs — ✅ (planned)** Sixteen ADRs,
  0049 to 0064, each assigned to exactly one package (DESIGN 19;
  `design/PLAN.md` summary table). Every added dependency has its ADR
  (DESIGN 18). Two orderings are noted in `analysis.md`: ADR 0049 justifies
  two crates that arrive one package later, and the tokio features of WP22
  are recorded by ADR 0056 in WP24.
- **IV. Specifications as Ambiguity Detectors — ✅** Thirty-five gaps and
  ambiguities of the CIP are listed with the interpretation chosen
  (DESIGN 20) and published by WP39 as `docs/cip-feedback.md`; the owner's
  open decisions are listed separately (DESIGN 21). Corrections to the
  design found while building are recorded in the package's ADR or in
  `deviations.md` in this directory, never made silently.
- **V. Specifications Are Read-Only — ✅** Nothing under `../docs/` or
  `../formal_spec/` is written. Requirements on the contracts are proposals
  in `pubsub-node/docs/contract-requirements.md`.

Engineering Standards and Development Workflow: logs are never a test surface
(process tests wait on status and notification streams; a log tail is printed
only as diagnosis when a wait fails); operator-facing strings carry no
requirement citations; untrusted input is parsed at the edge (`parse_public_key`,
strict CBOR and Plutus Data decoders, raw serde structs validated into
`NodeConfig`); core types carry no serde derives; tests are reproducible
(manual clocks, a chain-log clock, `jitter_seed`) and assert on no wall-clock
time — the 40 s bound on the process suite is a measurement taken at the end
of a package, not a test assertion (`analysis.md`, C1); every commit is a
green checkpoint; `/speckit-analyze` findings and the hand-made passes go to
`analysis.md`.

## Project Structure

### Documentation (this feature)

```text
specs/018-cip-reference-node/
├── spec.md              # user stories and requirements, traced to the design
├── plan.md              # this file
├── tasks.md             # one task group per work package of design/PLAN.md
├── analysis.md          # the analysis ledger
├── deviations.md        # created by the first package that corrects the design
│                        # and has no ADR of its own to record it in
├── correspondence.md    # WP39: CIP MUST → function → test
└── design/
    ├── DESIGN.md                  # authoritative design
    ├── PLAN.md                    # work packages WP01–WP39
    ├── encodings-keys-profile.md  # appendix A
    ├── epochs-chain.md            # appendix B
    ├── transport-wire.md          # appendix C
    ├── recovery.md                # appendix D
    └── runtime-devnet.md          # appendix E
```

The Spec Kit's usual companions are not written separately; the design
already holds their content, and a second copy would only drift:

| Usual artifact | Where its content is |
| --- | --- |
| `research.md` | DESIGN 2 (what the review changed, with the reason for each resolution), 17 (security decisions), 21 (unresolved); the reasoning sections of the appendices |
| `data-model.md` | DESIGN 3.2 (one owner per shared type), 6 (core vocabulary), 9.1, 10.1, 11.1, 11.2, 14 |
| `contracts/` | DESIGN 4 (encodings), 12 (wire), 13.1 and 13.3 (handshake and frames), 15.2 (configuration), 15.4 (local interface); the vectors in the appendices; from WP13, `docs/contract-requirements.md` |
| `quickstart.md` | `docs/running-a-devnet.md`, written in WP29 and completed in WP39 |
| `checklists/` | not written; the test lists of `design/PLAN.md` are the acceptance checklist of each package |

### Source Code (repository root)

The full file list, with what is new and what changes, is DESIGN 3.1. In
outline (paths relative to `pubsub-node/`):

```text
src/
├── profile.rs            # Profile, CipProfile, DeploymentId
├── cip/                  # tags, length prefix, message, gate, Table 2, link, topic id,
│                         #   registration proof, Bech32
├── crypto/               # + ed25519, keyfile (mock stays)
├── epoch/                # context, schedule, beacon, inputs, clock
├── chain/                # types, Plutus Data, datums, source, memory, devnet, index,
│                         #   snapshot, follower, address book, cross-check, koios
├── wire/                 # envelope, link control, conversion to and from core types
├── network/              # Network seam, in-memory network, peer directory
│   └── tcp/              # session handshake, frames, manager, peers, dial, limits
├── recovery/             # types, config, store, tracker, chain checks, wire bodies,
│                         #   requester, serving, persistence
├── state.rs, state/      # + epoch, link, publish, status, recovery, drop_cause;
│                         #   guarded additions to the existing handlers
├── strategies/           # view fields, edge_holds, rules, NodeStrategies::cip
├── node.rs               # Node::from_parts beside the unchanged Node::new
├── config/               # raw serde structs, validation into NodeConfig
├── cli/                  # prototype, run, key, devnet, ctl
├── runtime/              # start, notification hub, signals
├── control/              # local interface, protocol 1
├── devnet/               # directory, transactions, ledger scan, log clock, supervisor
├── experiments/          # unchanged in behaviour; three no-op effect arms in the driver
└── bin/experiments.rs    # unchanged

tests/
├── experiments_pin.rs    # invariant EXP (WP01)
├── cip_in_process.rs     # first end-to-end slice (WP18)
├── tcp_transport.rs, control_interface.rs, cli_commands.rs, runtime_start.rs,
│   devnet_process.rs, recovery_persistence.rs, koios_reader.rs
├── common/               # + cip.rs, procnet.rs
└── fixtures/             # datums, config, control, koios

docs/
├── decisions/            # ADRs 0049–0064 and README.md (the index)
└── running-a-devnet.md, configuration.md, local-interface.md,
    contract-requirements.md, cip-feedback.md
```

**Structure Decision**: single crate, as today. New areas are new modules;
the dependency direction of DESIGN 3.1 has no cycles (`cip` and
`epoch::context` at the bottom; `chain` does not depend on `event`; `runtime`,
`control`, `devnet` and `cli` on top). The existing file `src/network.rs`
becomes the directory module `src/network/` in the first package that adds a
file beside it (WP17; `analysis.md`, I3).

## Work packages

`tasks.md` has one group per package, in the order of `design/PLAN.md`. The
slices, and the user story each delivers:

| Slice | Packages | User story | What works at the end |
| --- | --- | --- | --- |
| Pin and CI | WP01 | US1 | Pin test in CI; this directory |
| Keys and CIP bytes | WP02–WP05 | US2 | Every CIP encoding and key operation, pinned by vectors |
| CIP profile in the core | WP06–WP09 | US3 | A CIP-profile state handshakes links and accepts messages with real signatures |
| Epochs, file chain, test beacon | WP10–WP18 | US4 | Several nodes in one process form the topology from a devnet chain and rotate epochs |
| TCP transport | WP19–WP24 | US5 | The same over authenticated TCP sessions |
| Multi-process devnet | WP25–WP30 | US6 | `pubsub-node devnet init`, `run`, `ctl`; process tests |
| Recovery | WP31–WP36 | US7 | Gaps, catch-up, range recovery, persistence |
| Cardano testnet | WP37–WP38 | US8 | Indexer-backed reader, ledger-nonce beacon |
| Documentation | WP39 | US9 | Feedback, contract requirements, correspondence |

Rules that hold for every package (from `design/PLAN.md`): tests first; the
three gates and the pin test pass at every commit; each package states
whether it touches code the experiments run and where to look if the pin
fails; ADRs are written by the package that the summary table names and added
to `docs/decisions/README.md`; a correction to the design is the smallest
sound one, recorded and reported.

## Complexity Tracking

No constitution violation to justify.
