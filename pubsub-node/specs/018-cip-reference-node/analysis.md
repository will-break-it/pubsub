# Analysis ledger — 018-cip-reference-node

Findings of the consistency passes and their resolutions (Development
Workflow: the ledger is this file, not commit messages). The categories are
those of `/speckit-analyze`. Pass 1 was made by hand, not by running the
command, for the reason given under C3.

Artifacts analysed: `spec.md`, `plan.md`, `tasks.md`; `design/DESIGN.md`
(authoritative), `design/PLAN.md` and the five area documents; the code at the
commit this feature starts from; constitution v1.2.0.

## Pass 1 — 2026-12-04 (pre-implementation, with WP01)

14 findings (0 CRITICAL, 0 HIGH, 6 MEDIUM, 8 LOW). None blocks a package;
each is resolved here or carried as a note on the task group it concerns.

Coverage: 52 functional requirements, 9 success criteria, 9 user stories,
140 tasks in 39 groups. Every requirement names the packages that deliver it
(FR-002, FR-005, FR-051 and FR-052 hold for all of them); every package is
named by at least one requirement; every user story maps to one slice of the
plan. The sixteen ADRs of DESIGN 19 (0049 to 0064) are each assigned to
exactly one package in `design/PLAN.md`. In `design/PLAN.md` the 39 package
sections agree with the summary table on title, dependencies, size and ADRs,
and every dependency points at an earlier package. The task groups carry the
plan's test, scope, file and EXP texts word for word (152 of 152 fields,
checked mechanically).

Spot checks of the design against the code it describes, all confirmed: the
fifteen `TopicId::as_str` call sites of DESIGN 3.2 are the ones in the tree,
at the lines given; the manifest's topic string is written at
`src/experiments/sweep.rs:110`; the experiments driver matches `Effect`
exhaustively in the range DESIGN 6.3 cites; the experiments' statistics use
no function whose result differs between platforms (the four operations,
square root, rounding).

### Inconsistency

- **I1 (MEDIUM)** — `design/PLAN.md` rule 5 and the file list of WP01 have
  every package add its ADRs to `docs/decisions/README.md`. The file did not
  exist. **Resolution**: WP01 creates it as the index of all decision records
  (the 46 existing ones and 0064); recorded in ADR 0064.
- **I2 (MEDIUM)** — DESIGN 1 (GATES) takes the lint gate to be green on the
  starting tree, and WP01 says "No source file under `src/` changes". On a
  toolchain older than 1.98 the gate fails before any change: four attributes
  allow `clippy::unused_async_trait_impl`, which clippy 1.97 does not know,
  and an unknown lint name is an error under `-D warnings`. CI uses the
  current stable toolchain and passes. **Resolution**: `unknown_lints` is
  added to the same four attributes
  (`src/subscription_registry/in_memory.rs`,
  `src/topic_registry/in_memory.rs`). Attributes and comments only, no
  compiled code, line numbers kept; the pin digests were recorded before the
  edit and are unchanged after it. Recorded in ADR 0064.
- **I3 (MEDIUM)** — DESIGN 3.1 lists `src/network/mod.rs` and
  `src/network/in_memory.rs` as files that change, and WP17 and WP21 edit
  them. The tree has one file, `src/network.rs`, holding the trait, the
  handle and the in-memory network. **Resolution**: WP17, the first package
  to add a file beside it, moves `src/network.rs` to `src/network/mod.rs`
  unchanged; WP21 splits the in-memory network into `in_memory.rs` when it
  reshapes the seam. Notes on both task groups; `plan.md`, Structure
  Decision.
- **I4 (LOW)** — WP06 names `src/strategies/rules.rs` and "the unified
  acceptance strategy file". The first does not exist and is not listed
  separately in DESIGN 3.1 (it falls under `src/strategies/**`); the second
  is `src/strategies/acceptance/unified.rs`. **Resolution**: note on the WP06
  task group.

### Coverage

- **G1 (MEDIUM)** — invariant EXP is "byte-identical experiment output", and
  the pin test is exactly that wide. Changing prototype inputs one at a time
  showed two that never reach an output file: the byte order of the epoch
  nonce in the gate and pick preimages (the experiments keep the nonce at
  zero) and the signed-byte layouts of messages and handshakes (mock
  signatures only meet their own verifier). The EXP hint of WP02 ("if the pin
  fails, compare the bytes fed to the prototype gate hash (`to_le_bytes` of
  the nonce)") reads as if the pin would catch a wrong nonce encoding; it
  would not. **Resolution**: nothing is missing from the plan — WP02 lists a
  property test against reference copies of the unchanged functions over
  random nonces, and WP03 a signed-bytes vector captured before the change —
  but those tests, not the pin, are the guard for those bytes. Stated in ADR
  0064 and as notes on the WP02 and WP03 task groups.
- **G2 (LOW)** — DESIGN 3.1 lists four files in this directory. It also
  holds `design/` (WP01), `deviations.md` (created by the first package that
  corrects the design without an ADR of its own) and `correspondence.md`
  (WP39). **Resolution**: `plan.md`, Project Structure, lists them all.

### Constitution alignment

- **C1 (MEDIUM)** — DESIGN 16.4 and WP30 make "the whole process suite
  completes within 40 s of wall time" an acceptance condition. The
  constitution forbids assertions that depend on wall-clock time.
  **Resolution**: the bound is a measurement taken at the end of WP30 and of
  WP36 and recorded in this ledger, not an assertion in a test (`spec.md`
  SC-005; notes on both task groups). The 30 s deadline of each wait in the
  process harness is a failure timeout on a wait for a state, not an
  assertion about elapsed time.
- **C2 (LOW)** — Justified dependencies. ADR 0049 is written in WP04 and
  justifies five crates, two of which (`ed25519-dalek`, `bech32`) are added
  in WP05: the justification precedes the dependency, which is the right way
  round. The tokio features `net` and `io-util` are added in WP22 and
  `process` in WP30, all recorded by ADR 0056, which is written in WP24;
  tokio itself is justified by ADR 0001. **Resolution**: accepted as planned;
  WP22 names the features in its commit message, and ADR 0056 records
  `process` ahead of WP30. Notes on the WP04 and WP22 task groups.
- **C3 (LOW)** — Spec Kit flow. DESIGN 2.2 and WP01 create this directory
  "through the Spec Kit flow". The commands were not run: they create
  branches and ask questions, and the design already existed. `spec.md`,
  `plan.md` and `tasks.md` were written by hand from `.specify/templates/`
  and the conventions of `specs/017-unified-selection/`; the task groups of
  `tasks.md` are generated from `design/PLAN.md`. Not written:
  `research.md`, `data-model.md`, `contracts/`, `quickstart.md`,
  `checklists/` (`plan.md` says where their content is). The two side
  effects of the commands were made by hand: `.specify/feature.json` points
  at this directory, and a plan reference in `CLAUDE.md` names `plan.md`.
  The "Active work" narrative in `CLAUDE.md` is not touched.
  **Resolution**: recorded here and in ADR 0064; the branch and numbering
  conventions remain the owner's (DESIGN 21, item 10).

### Underspecification

- **U1 (MEDIUM)** — WP04, WP05 and WP20 "check the crate still builds with
  Rust 1.75". No 1.75 toolchain is installed where the packages are built,
  toolchains are not to be installed there, and CI builds with the current
  stable toolchain only, so nothing checks the declared minimum.
  **Resolution**: where the toolchain is available, build with it; where it
  is not, compare each new dependency's declared `rust-version` with 1.75
  and say in the package's ADR which check was made. Notes on the three task
  groups. Whether CI should also build with the minimum version is the
  owner's call.
- **U2 (LOW)** — the pin digests were recorded on x86-64 Linux. The output
  is expected to be the same elsewhere (see the spot check above) but only
  the CI platform is checked. **Resolution**: stated in ADR 0064.

### Ambiguity

- **A1 (LOW)** — WP01: "run twice in one test". Read as: each sweep's test
  executes its sweep twice. **Resolution**: six tests, one per sweep, so a
  failure names the sweep; each runs its sweep on one worker and on three
  and compares the two before comparing with the record.
- **A2 (LOW)** — the three inline sweeps are described in one line of
  appendix A (5.2). **Resolution**: the descriptions are in the test and in
  ADR 0064. The shipped smoke descriptions set no `bucket_count`, so they
  exercise no gate; the churn sweep is therefore an `m3` shape with the
  relay and the publisher seam both gated, which puts all four prototype
  gate domains under the pin (each confirmed by changing it).

### Duplication

- **D1 (LOW)** — `tasks.md` restates `design/PLAN.md`. **Resolution**: its
  groups are generated from the plan and it says so; where they differ the
  plan wins. The check boxes and the notes from this ledger are what
  `tasks.md` adds.

## Pass 2 — 2026-12-04 (WP01 implemented: claims verified against the tree)

Zero findings.

- `tests/experiments_pin.rs` holds six tests, one per sweep. All pass with
  the recorded digests, in the test run with all features and under
  `cargo test --features experiments --test experiments_pin`. With an empty
  record each test failed and printed its digests while its two executions
  agreed; the digests printed by two separate processes were equal; and the
  `runs.jsonl`, `aggregates.json` and detail files that the `experiments`
  binary writes for the three inline descriptions have the same digests (its
  manifest differs, by the tool commit).
- The pin fails when it should: each of the four gate domains, both
  pick-draw domains and the topic bytes in the gate and pick preimages were
  changed in turn, the sweeps named in ADR 0064 failed, and the source was
  restored.
- `../.github/workflows/pubsub-node-ci.yml`: the build and test steps carry
  `--all-features`; no other line changed. Both steps were run locally as CI
  runs them, with `RUSTFLAGS=-D warnings`.
- `docs/decisions/README.md` lists 47 records, 0064 among them.
- The seven files under `design/` are byte-identical to the documents they
  were copied from, in the working tree and in the committed blobs:

  | File | Bytes | SHA-256 |
  | --- | ---: | --- |
  | `DESIGN.md` | 135,913 | `432df4390ced5c4c5e4a71d312f4a407e176eb75bf67801b9174f5c59665eebd` |
  | `PLAN.md` | 49,196 | `2f59d9e258345d64a1d888909bb95460c9d76392c1b786126da005043ebfd07e` |
  | `encodings-keys-profile.md` | 90,211 | `29579d17bf4d0a63b4d8dd217c76eab3f2eb7fa0de0ff88ef5cf4fd420e0c590` |
  | `epochs-chain.md` | 110,322 | `65784b78ed20bd4191351a5e3e5810615ce237cfaf8f10ece3cc10196b0e2ce9` |
  | `recovery.md` | 132,878 | `22fe5aea92902d938846db3686125ab9dd0574ab68d767ec4a39db99069b8fb8` |
  | `runtime-devnet.md` | 146,660 | `2e5e751fda071fe288a0eab075ed20becc221dbea4bd02004ce3c4195b0ebccb` |
  | `transport-wire.md` | 99,398 | `56af5cc98189967fed340fbd0f46c88e8ff0ffdfb6176df27183edd5b469ba32` |

- Gates at the end of WP01: formatting clean; clippy clean with all targets
  and all features; 378 tests pass (the 372 that existed and the six of the
  pin).
