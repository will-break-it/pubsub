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
  0064 and as notes on the WP02 and WP03 task groups. The list was
  incomplete: F1, F2 and F4 of the review addendum below extend it, and ADR
  0064 holds the whole of it.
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
  gate domains under the pin (each confirmed by changing it). In all three
  only the honest class is gated, so that the acceptor's verification of
  each gate is under the pin as well (F1 below; the first form of the
  descriptions gated both classes).

### Duplication

- **D1 (LOW)** — `tasks.md` restates `design/PLAN.md`. **Resolution**: its
  groups are generated from the plan and it says so; where they differ the
  plan wins. The check boxes and the notes from this ledger are what
  `tasks.md` adds. (It also added a rule the plan does not have; removed, F3
  below.)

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
  restored. (Repeated, with more changes, on the descriptions as they are
  after the review: the addendum below.)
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

## Addendum — 2026-12-04 (WP01 review findings F1–F5)

The review of WP01 made five findings. All five were checked against the
code before anything was changed, by the same method as Pass 2: one change to
a scratch copy of the source at a time, the pin test run on it, the source
restored.

- **F1 (MEDIUM, test coverage)** — the pin did not see the acceptor's
  verification of the gate. The three inline descriptions gated both
  classes alike, so no acceptor was ever sent a request that fails the
  predicate, and `Admission::RejectIllegitimate` decided no output byte:
  with the verification switched off in
  `src/strategies/acceptance/unified.rs` all six tests stayed green. WP06
  edits that file and the builders that feed it. **Resolution**:
  `bucket_count` is removed from the adversarial class in the three inline
  sweeps (on both seams in `churn-detail`), so that honest acceptors are
  sent requests that fail the gate. The digests of the three sweeps were
  recorded again on a copy of the tree at the starting commit, and are the
  same on the current tree; the three shipped smoke sweeps are untouched.
  With the new descriptions the pin fails when the verification is switched
  off for all four predicates (three tests) and for each alone (one test
  each: `churn-detail` for the directional relay gate and for the publisher
  gate, each symmetric sweep for its own). The caps still bind: switching
  off the relay cap or the publisher cap fails `churn-detail`, and
  switching off the symmetric budget fails both symmetric sweeps. The
  earlier checks were repeated and hold (four gate domains, topic bytes in
  the gate and pick preimages, both pick-draw domains). Test header, ADR
  0064 (table, Decision, Consequences, Corrections), A2, T002 and T003
  updated; note on the WP06 task group.
- **F2 (LOW, coverage)** — the record of what the pin cannot see named two
  things (G1). There are more. The sweeps start from registration state
  written directly and drive the core with `Heartbeat`, `Publish` and
  `MessageReceived` only, with correctly signed messages from authorised
  publishers. Each of these single changes left all six tests green: the
  epoch fold no longer refunds the admissions budget; the epoch fold
  ignores the nonce; a `Rejected` answer no longer removes the pending
  dial; a signature that does not verify is no longer dropped or severed;
  publisher authorisation is skipped; the alias branch of `PeerId`'s
  `Display` writes a constant (F4). The registry folds, `Synced`,
  `Terminated` and `Shutdown` are not driven at all, and no log output
  reaches an artifact. The whole test suite was run on each change to find
  the tests that do fail; they exist for every one except two, the nonce's
  byte order in the gate preimage and the signed bytes of a message, which
  WP02 and WP03 cover with new tests as G1 says. The EXP hint of WP09 names
  the `DropCause::log_tag` strings as a place to look if the pin fails;
  they cannot make it fail. **Resolution**: the test header and ADR 0064
  say what the pin sees and list what it does not, with the guarding test
  for each entry; `tasks.md` states once, for every package, that those
  tests are kept with what they assert, and carries notes naming them on
  the WP02 (epoch fold), WP06 (publisher authorisation), WP07 (`Rejected`,
  `Terminated`) and WP09 (signature failure, authorisation, log tags)
  groups.
- **F3 (LOW, inconsistency)** — `tasks.md` said that packages with no
  dependency between them may proceed side by side in separate checkouts.
  `design/PLAN.md` rule 1 says "One engineer, one sitting, one shared
  checkout", and the Assumptions of `spec.md` say one package at a time in
  the plan's order; D1 did not record the addition. The first pair the
  paragraph named, WP02 and WP03, both edit the gate preimage in
  `src/strategies/edge.rs` and the pick preimage in
  `src/strategies/connection/selection.rs`. **Resolution**: the paragraph
  and the sentence under "Format" are removed; `tasks.md` now restates the
  plan's rule. Whether packages are ever worked on in parallel is the
  owner's decision; if it is taken, pairs whose file lists overlap (WP02
  and WP03 at least) are excluded.
- **F4 (LOW, inconsistency)** — the EXP text of WP05, carried into T024,
  says "The experiments' mock keys take the alias branch; the pin
  confirms." They do not: the keys are 39 bytes, a seeded 32-byte draw
  followed by `_public`, the draw is not valid UTF-8 for any key the pinned
  sweeps write, and they are written by the hex fall-through. A constant in
  the alias branch left all six tests green; a constant in the fall-through
  failed all six. **Resolution**: note on the WP05 task group: the pin
  guards the fall-through, beside which the new 32-byte branch is placed,
  and `peer::tests::alias_round_trips_through_display` guards the alias
  branch. The plan's text is left as it is (the copy under `design/` is
  byte-identical to the design); where the note and the EXP text differ the
  note is right.
- **F5 (LOW, docs)** — the new `docs/decisions/README.md` said "Numbers are
  never reused". ADR 0024's status line says it supersedes an earlier
  decision recorded under the same number. **Resolution**: the sentence now
  says only what is true: one file per number, and no records 0026 and
  0027.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 378 tests pass.

## Addendum 2 — 2026-12-04 (the check of the WP01 fixes: F6–F8)

The check of the fixes for F1–F5 made three findings, all about what the
record says was done. Method as before: one change to a scratch copy of the
source at a time, the pin test run on it, the source restored. This time
every change of the earlier passes was repeated on the same tree, so that
one run covers both lists of ADR 0064: 51 changes, 35 that fail the pin and
16 that leave it green.

- **F6 (LOW, docs)** — the header of `tests/experiments_pin.rs` said of
  every entry of its sweep table that it "was changed in turn, and the
  tests named for it failed". The recorded changes covered the gate
  domains, the gate's topic bytes, the acceptor's verification, the caps
  and the budget, the pick draws and the hex key form. Relay-link
  formation, fan-out, the manifest's strings, seeding over publisher
  links, forwarding over both link kinds, the explicit refusal, honest
  churn, the second publish and the detail files had no change behind
  them. **Resolution**: each was changed, and so was the dialer's side of
  each gate alone. All fail the tests of the rows that name them. Three of
  the changes fail them otherwise than on a digest: with fan-out withheld
  (altogether, on relay links, or on publisher links under
  `forward-to-all`) the sweep stops at the instrument's check that the
  drain reached every node the link graph reaches. The header says so now,
  its `m5-smoke` row no longer inherits the seeding rule of
  `forward-to-relays`, which that sweep does not run, and ADR 0064 lists
  every change with the tests it failed.
- **F7 (LOW, docs)** — the header and T003 said of the list of what the pin
  does not see that each entry was changed and the pin stayed green. Two
  entries were argued and not changed: the registry folds with `Synced`,
  `Terminated` and `Shutdown`, and log output. **Resolution**: the
  membership fold, the topic-registry fold, `Synced`, `Shutdown` and the
  receipt of `Terminated` were each made to do nothing, and the drop-cause
  tags on the paths the sweeps run were renamed together with the receive
  trace; all six tests stayed green every time. The whole suite was run on
  each of the six: the five behaviour changes fail between 5 and 94 tests,
  the renamed log output fails none. Header, ADR 0064 and T003 now say the
  same thing, and it is what was done.
- **F8 (NIT, history)** — the ADR text of commit `ed74294` refers to F2 and
  F4 of this ledger and to notes in `tasks.md` that arrive one commit
  later, in `93ca3f5`. **Resolution**: none. The tree is consistent from
  `93ca3f5` on, and the order of two commits cannot be changed without
  rewriting history.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 378 tests pass.

## Addendum 3 — 2026-12-04 (WP04 review findings F9–F12)

The review of WP04 made four findings (one of them reported twice). Each
was checked against the code, the design and, for F9, the published sources
of Cargo and of the crates.

- **F9 (HIGH, inconsistency; settles U1 for WP04)** — `Cargo.toml` declared
  `rust-version = "1.75"` and the crate does not build with it. ADR 0049
  recorded the opposite expectation for the build script of `minicbor`
  0.25.1 (that Cargo 1.75 would ignore its `cargo::` lines) and called the
  minimum "unverified". Cargo 1.75 and 1.76 stop the build at such a line;
  1.77 is the first to accept it. Checking that turned up a second cause
  the review had not named: the committed `Cargo.lock` holds releases that
  declare 1.85 and edition 2024 (`clap` 4.6.1 and its three companion
  crates, `indexmap` 2.14.0, `hashbrown` 0.17.1; `proptest` 1.11.0 and
  `getrandom` 0.4.2 for the tests), unchanged since before this feature, so
  the `--locked` build of the gates has needed 1.85 all along. U1's
  fallback, comparing each new dependency's declared `rust-version` with
  the minimum, could find neither: `minicbor` declares none, and the lock
  file's other entries are not new dependencies. **Resolution**:
  `rust-version = "1.85"`, the lowest version that builds the committed
  lock file; ADR 0049 has the record and amends ADR 0001; one line of
  `src/experiments/metrics.rs` changes for a lint the new minimum turns on,
  with the pin green on its recorded digests; notes on the WP05 and WP20
  task groups; `plan.md` updated. Still open, and the owner's: no build
  with the minimum toolchain has been made anywhere, and a lower minimum
  would need the lock file held at older releases.
- **F10 (LOW, inconsistency)** — Appendix A (section 3.4) declares a
  test-only tag `LINK_V2_DRAFT` in `cip::tags`; `DESIGN.md` (section 4.1)
  does not list it, WP04 did not declare it, and ADR 0049 did not say so,
  although the test that compares the declared tags with the design's list
  fails on any addition. **Resolution**: a fifth entry in ADR 0049's list
  of differences, saying what WP05 does if it keeps the draft preimage.
- **F11 (LOW, test coverage)** — the property `hash_ignores_the_signature`
  compared `hash` of the same fields twice and could not fail.
  **Resolution**: replaced by a property over two encoded and decoded
  copies under different signatures, compared with a hash computed by hand.
- **F12 (LOW, test coverage)** — the property `arbitrary_bytes_never_panic`
  drew uniform bytes, which reach past the array head once in 256 cases.
  **Resolution**: one property under the plan's name over five kinds of
  input, the former companion property merged in, 1024 cases; a panic
  placed at each of seven places in the decoder, from the array head to
  the comparison with its own encoding, fails it.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 454 tests pass, the six of the pin among them.

## Addendum 4 — 2026-12-04 (the check of the WP04 fixes: F13–F15)

The check of the fixes for F9–F12 made three findings, all about the
record. No code changes.

- **F13 (LOW, inconsistency)** — after F9 the design still names the old
  minimum of 1.75: `design/DESIGN.md` section 18 and section 21, item 9;
  the WP04 and WP20 sections of `design/PLAN.md`, and with them the bodies
  of T018 and T075; appendix A, section 5.4; appendix E, E9; `spec.md`,
  Assumptions. **Resolution**: in part. `spec.md` is this feature's own
  text and now says 1.85. The seven files under `design/` are not edited:
  they are kept byte-identical to the documents they were copied from
  (pass 2; the digests in its table still hold), and a correction to the
  design is recorded in the package's ADR, not written into the design. The
  bodies of T018 and T075 are not edited either: the task groups carry the
  plan's texts word for word (pass 1, D1) and a correction is a note on the
  group, as with F4; the WP04, WP05 and WP20 groups have that note. ADR
  0049 now lists every place and says to read 1.85 there. **For the
  owner**: item 9 of DESIGN 21 has been used, and the next revision of the
  design should name 1.85 in the places listed.
- **F14 (LOW, scope)** — `design/PLAN.md` gives WP04 as "EXP: new module
  only", and the fix for F9 changes a line of
  `src/experiments/metrics.rs` (`map_or(true, f)` to `is_none_or(f)`).
  Checked: with the old form restored, the lint gate fails on that line
  (`clippy::unnecessary_map_or`) and on nothing else; the two forms are the
  same function; the pin passes on its recorded digests. **Resolution**:
  the edit stands. ADR 0049 now names it as the one exception to the plan's
  EXP text, with the alternatives (an `allow` at the line changes the same
  file; switching the lint off, or giving clippy an older minimum than the
  manifest, weakens the gate for the whole crate), and a note on the WP04
  task group says the same. Recorded for the merge: code written on another
  branch against 1.75 can meet a lint of the same kind once merged with
  this change; the answer there is the form clippy names.
- **F15 (NIT, docs)** — ADR 0049 counted "78; 99 with the tests" packages
  in the build "on Linux, macOS and Windows". Those are the figures for
  Linux alone with the crate itself counted. `cargo tree` on the lock file,
  with all features, for x86-64 and AArch64 targets of the three systems:
  77 dependencies (98 with the tests) on Linux, 77 (97) on macOS, 78 (97)
  on Windows, 81 (102) over the three together. **Resolution**: the ADR
  gives the corrected figures. What rests on the count is unchanged and was
  recomputed from `cargo metadata` over the 102: the highest declared
  `rust-version` is 1.85, the entries that declare 1.87 are in none of the
  three builds, and 19 (26 with the tests) declare no minimum, the same
  ones on every platform.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 454 tests pass, the six of the pin among them.

## Addendum 5 — 2026-12-04 (WP05 review findings F16–F28)

The review of WP05 made thirteen findings (two of them reported twice).
Each was checked against the code, the design and, for F28, the CIP. All
are confirmed. Twelve are resolved; F24 is left to the owner. The record of
the decisions is ADR 0050.

- **F16 (LOW, underspecification)** — the key-file readers opened whatever
  the path named. A named pipe stopped the caller in `open` until a writer
  came (the node would hang at start-up, where DESIGN 16 has exit code 2
  for a key-file problem), and a directory given as the secret file was
  answered with "restrict it to 0600"; the test for a directory accepted
  that answer. **Resolution**: only a regular file is read, looked at
  before the open and again on the open file; anything else is an I/O
  error, "not a regular file". Tests for a directory (of any mode), a
  socket and a named pipe, the last with a time limit so that it fails and
  does not hang. The review's other suggestion, opening without blocking,
  needs a platform constant the standard library does not give. What is
  left is in the ADR: a pipe put at the path between the two looks.
- **F17 (NIT, docs)** — the documentation and ADR 0050 said a reader takes
  at most 92 bytes; it reads up to 93, to tell a longer file from one of
  exactly 92. Behaviour was right. **Resolution**: both reworded.
- **F18 (LOW, test coverage)** — ADR 0050 said the read-back of the mode
  before the seed is written was tested. With the check moved to after the
  write every test passed. **Resolution**: the content is written by a
  closure; a test fills a file widened with `chmod`, whatever the creation
  mask, and asserts that the closure did not run. The ADR's record of the
  survivors is corrected.
- **F19 (LOW, test coverage)** — the property
  `whatever_is_read_is_the_text_of_what_was_read` of `cip::bech32` drew
  random characters, none of which decodes, and asserted nothing.
  **Resolution**: it draws well-formed strings with a valid checksum, half
  of them canonical, and asserts which are read and what they encode to.
- **F20 (LOW, test coverage)** — the property
  `a_changed_byte_of_a_secret_file_is_refused` asserted only when the
  changed file was read, which never happens. **Resolution**: it asserts
  the refusal.
- **F21 (LOW, test coverage)** — two tests of `crypto::ed25519` could not
  fail for the rule in their names:
  `the_verifier_refuses_every_key_the_parser_refuses` (the survivor ADR
  0050 had declared, under a name that claimed the property) and
  `a_parsed_key_is_its_own_canonical_encoding`. **Resolution**: the first
  is two tests named for what they show, with a comment on what cannot be
  shown; the second draws from the non-canonical encodings and compares
  with a definition written out in the test.
- **F22 (LOW, inconsistency; reported twice)** — `cip::bech32::encode` was
  public, took any `&'static str` as the prefix and panics on one that is
  not valid Bech32; its documentation said no caller could reach that.
  **Resolution**: `encode` and `decode` under a given prefix are private
  to the crate, a difference from appendix A 3.4 recorded in the ADR.
- **F23 (LOW, inconsistency)** — ADR 0050 changed the display rule that
  ADR 0017 decided without an `**Amends**` line. **Resolution**: the line,
  and the amendment in the index row.
- **F24 (LOW, underspecification) — open, for the owner** — `read_secret`
  checks the mode of the file and not its owner, so a node that may open
  other users' files reads a secret that its owner can read too. Not
  built: the design's rule is the mode, and the new rule refuses set-ups
  that work today (a node run as root in a container, reading a key file
  mounted from the host); the check needs either a dependency in the
  node's build or the owner of `/proc/self`, which is Linux alone; and it
  needs an error variant the design does not list, the existing one
  saying "restrict it to 0600". ADR 0050 and the module documentation
  state the limit.
- **F25 (LOW, inconsistency)** — the module said no error carries any part
  of a file's content, and the error for a wrong prefix carried the prefix
  found, which for a crafted file is the whole seed text. Only the seed's
  holder can make such a file. **Resolution**: the readers pass on a found
  prefix only if it is `pubsub` or `pubsub_sk`; the crafted file is in the
  test that searches every error for the seed.
- **F26 (NIT, efficiency)** — the verifier parsed the key before it
  checked the signature's length. **Resolution**: the length first.
- **F27 (LOW, inconsistency)** — a 32-byte key prints as `pubsub1…` and
  `FromStr` and `Deserialize` read that text as an alias, so the text form
  of an Ed25519 identity came back as another identity that prints the
  same. ADR 0050 had recorded the serde half as a known limit.
  **Resolution**: `FromStr` reads the Bech32 text of a valid key as that
  key before the alias rule; the second amendment of ADR 0017. This
  changes one thing in the prototype profile, the meaning of a string
  that is the checksum-valid text of a valid Ed25519 key; no alias in the
  tree is one, and the pin passes on its recorded digests. **For the
  owner**: if the prototype's string form must not change even there, the
  rule is three lines of `src/peer.rs` to take out, and the limit goes
  back into the ADR.
- **F28 (LOW, underspecification; CIP feedback)** — the registration proof
  binds the node key and the operator credential and nothing else: no
  deployment, no freshness. It is public once registered, so that operator
  can present it again in another deployment or after a withdrawal. The
  bytes are the CIP's and are not changed. DESIGN 17 and 20 do not mention
  it. **Resolution**: recorded in ADR 0050's consequences and as a note on
  the WP39 task group, which writes the CIP feedback.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 580 tests pass, the six of the pin among them, and the four
documentation tests.

## Addendum 6 — 2026-12-04 (WP06 review findings F29–F33)

The review of WP06 made seven findings, two of them reported twice. Each
was checked against the code, the design and, for F29, the CIP. All five
are confirmed and resolved. The record of the changes is `deviations.md`,
W06-3, W06-5, W06-8 and W06-9.

- **F29 (LOW, inconsistency; reported twice)** —
  `TopicEntry::apply_publishers_diff` read every entry as the registry
  stream reads a set, so on an entry built by `from_policy` a diff that
  added nothing turned `Restricted(∅)` into `Open`, and removing the last
  listed key opened a restricted policy. That is against DESIGN 3.2
  ("`Restricted(∅)` authorises nobody") and the CIP ("Removing the last
  publisher from a restricted policy MUST leave the topic restricted").
  Nothing reached it: `from_policy` has no caller outside the tests, and
  the one diff call site is the prototype's stream fold. **Resolution**:
  the entry holds which source filled it, and a diff leaves an entry of a
  stated policy exactly as it is. The smallest change the review proposed,
  keeping `Restricted(∅)` when the diff adds nothing, was not taken: it
  leaves the second case open, and a diff that adds a key and one that
  removes it again would still open the topic. An entry cannot tell a
  stated `Restricted({k})` from the stream's without knowing its source.
  Four tests, written first. What the entry does not guard is recorded for
  WP14 in W06-3 and as a note on that task group: a `Registered` event
  replaces an entry whole.
- **F30 (LOW, test coverage; reported twice)** — no test held that
  `NodeState::view` hands the state's profile to the strategy seams. The
  one test compared both sides with the prototype profile, and W06-8
  listed "the view's profile fixed" among the changes that fail a test;
  at that site it failed none. **Resolution**: three tests in
  `src/state/tests/epoch_context.rs`, one of the view and two through
  `apply` (the dial and the admission of a state put in the CIP profile
  follow the CIP's gate). W06-8 corrected.
- **F31 (NIT, docs)** — W06-5 cited appendix A 4.1 point 3 for the pick
  seed and not the row of appendix A 4 that prescribes
  `topic_seed(Profile, &EpochContext, &TopicId)` and a `gate_admits` that
  calls `edge_holds`. **Resolution**: W06-5 names the row and says what
  was built in place of each half.
- **F32 (LOW, test coverage)** — no test held that the pick rule is
  resolved against the topic's population and not against the number of
  gate survivors. **Resolution**: one test in
  `src/strategies/connection/selection.rs`, on a topic of 60 where the
  gate leaves the node no more than ten peers.
- **F33 (NIT, docs)** — the module documentation of
  `src/topic_registry/topic_entry.rs` linked `is_open`, which the package
  made test-only; the link did not resolve in a build of the private
  documentation. **Resolution**: the documentation names `policy` and
  `is_publisher_authorized`. `is_open` stays test-only: compiled for
  every build it has no caller and fails the lint gate. The other
  unresolved item of that build, in `src/message.rs`, is older than this
  feature and is not touched.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 628 unit tests pass, and the six of the pin on their recorded
digests.

## Addendum 7 — 2026-12-05 (WP07 review findings F34–F41)

The review of WP07 made twelve findings, four of them reported twice or in
two parts. Each was checked against the code, the design and, for F34, F36
and F40, the CIP. All eight are confirmed and resolved; none is rejected.
The record of the changes is ADR 0051 and ADR 0062, each under "Where the
design documents differ, and what was built", and notes on the task groups
of WP09, WP14 and WP18.

- **F34 (MAJOR, CIP conformance; reported twice)** — a peer the node
  selected itself was charged an admission, or answered Rejected once the
  budget was spent, whenever its Request did not meet a pending dial: after
  it had refused the node's dial (and the node does not ask a peer that
  refused again in the epoch, so there was no later crossing), after it had
  sent Terminated on the pending dial, or after it had accepted the dial and
  closed the link. That is against the CIP ("A node's own selections do not
  consume its admission budget. Admitting other peers cannot make it refuse
  a request from a peer it selected itself"), and every adversarial identity
  among a node's picks could take one unit of a budget sized on the
  assumption that picks are free. ADR 0051 recorded the last of the three
  paths as a known limit and bounded it by the node's next dial pass, which
  does not hold after a refusal. The property's model encoded the same
  rule. **Resolution**: the state keeps the pairs it dialled in the epoch
  (`selected`, filled by the dial pass in the CIP profile, cleared by the
  epoch change), and a Request from a selected peer is free, beside the
  crossing, the held link and the admitted peer. The smaller change the
  review offered, freeing a peer in `refused_dials`, was not taken: it
  leaves the two Terminated paths. Six tests, two of which failed before
  `selected` was read, as did the property, whose model now holds the set
  and that a selected peer is never rejected and never charged. The test of
  the epoch change no longer uses the charged own pick as its fixture. What
  remains is in ADR 0051, "Known limit": a peer the node has not asked yet.
- **F35 (LOW, inconsistency; reported twice)** — three tests of
  `src/state/tests/epoch_context.rs` put a state in the CIP profile by
  writing the field, on mock keys with the mock verifier, past `into_cip`,
  which refuses that identity; this package had made two of them send link
  messages signed by the mock signer. That contradicted DESIGN 6.4, ADR
  0062 and the fixture's own comment ("built here and nowhere else"), and a
  part added to `CipParts` would not have reached those states.
  **Resolution**: the three tests are built on `cip_state`, with Ed25519
  keys, the survivors computed with `cip::gate::holds` over those keys; the
  prototype twin of each is the same construction without `into_cip`. Only
  the epoch is written into the state. `into_cip` is the one place that
  writes the profile. The change W06-8 lists (the view's profile fixed to
  the prototype's) still fails the three, and four tests of the link
  handshake with them. W06-9 notes the move.
- **F36 (LOW, test coverage; reported twice)** — the order of checks 1a,
  1b and 1c was held by no test: with 1b before 1a, or after 1c, every test
  passed. With 1b first, a peer that delivers messages in the node's own
  name is never reported. A comment claimed a case its test did not run.
  **Resolution**: two cases, one per order, for each of the four actions;
  the comment is corrected. Each swap now fails one test.
- **F37 (LOW, security and docs; reported in two parts)** — the report of a
  1a or 1c failure carries the topic the message names, which no check has
  vouched for; a topic given by a name is text of any length and content.
  The shell logged it with the topic, as `connection_severed`, although
  nothing is severed, so one frame could write lines of the sender's
  choosing into the operator's log. The documentation of
  `Effect::Misbehaved` described the severed link only. No CIP-profile
  `Node` exists yet, so the path was not reachable from a process.
  **Resolution**: `Effect::is_handshake_violation` marks these reports (by
  the two causes, constants of `src/state/link.rs`); the executor logs them
  as `link_violation` with the peer and the cause and no topic; the variant
  and its fields document both meanings and that the topic of a violation
  is unverified. The effect keeps its shape (DESIGN 6.3). Tests: every
  test of a report asks the marker, and a severed link is shown not to
  carry it. The log itself is not asserted on.
- **F38 (LOW, test coverage)** — the dial pass's branch for a dial with no
  CIP form (a member whose key is not 32 bytes, a topic given by a name)
  had no test, although the package reordered the shared heartbeat for it:
  a panic in the branch, and the pending entry made before the message,
  each passed every test. **Resolution**: two tests through `apply`, at the
  readiness dial and at two passes after it: nothing is sent to such a
  peer, no pending entry and no selection is left. Both changes now fail
  both tests.
- **F39 (NIT, docs)** — a comment and ADR 0062 claimed more than
  `into_cip` gives: a mock key of 32 bytes that decode to a point is taken,
  with the mock signer, and the verifier is not looked at. Checked: the
  alias `node-00000000000000000000` enters the profile. **Resolution**: the
  comment says what its case shows; ADR 0062 lists the gap under "Not
  checked" and leaves it to what `Node::from_parts` hands in (note on
  WP18). After F35 no test builds such a state.
- **F40 (LOW, CIP conformance)** — `into_cip` read the handshake switch
  only. A strategy set with the switch on and an acceptance that is not
  symmetric entered the profile and compared its budget with the links
  still open: the node's own picks spent it and a closed link restored it,
  against the CIP ("MUST NOT calculate the admission count from only the
  links still open"). `NodeStrategies::cip` builds no such set; one built
  by hand could. **Resolution**: the acceptance seam says what it counts
  (`counts_admissions_as_granted`, `false` by default, the symmetric switch
  of `UnifiedAcceptance`), and `into_cip` refuses a set that does not say
  it, with `RequiresSymmetricLinks`. One test of the refusal, written
  first, and the unit test of the two counts asserts the method.
- **F41 (LOW, underspecification)** — `Event::Epoch` leaves a CIP-profile
  state at index zero, so until epochs are installed no event moves the
  index, and a link message signed before a change of epoch passes check 2
  after it. Nothing is gained by it (only the emitter can deliver it, and
  the fold cleared the sets), but the tests of check 2 write the index into
  the state. **Resolution**: of the two the review offered, the record. ADR
  0051 states it under "The admission set", and the note on WP14's task
  group adds the case through `apply` to that package's tests. The fold was
  not changed to move the index: the engine that moves it is WP14's, which
  replaces `Event::Epoch` for a CIP-profile state.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 686 unit tests pass (675 before), and the six of the pin on
their recorded digests.

## Addendum 8 — 2026-12-05 (the check of the WP07 fixes: F42)

The check of the fixes for F34–F41 made one finding, a residue of F34. It
was checked against the code and is confirmed; a second path of the same
kind was found while fixing it and is resolved with it.

- **F42 (MINOR, CIP conformance; residue of F34)** — the dial pass made a
  selection only where it built a Request. A pick whose link it found held
  was skipped before that. `Event::Epoch` clears the selections and leaves
  the links, so a peer whose link was carried over a change of epoch was a
  pick of every pass of the new epoch and a selection of none: after it
  sent Terminated and then Request it was charged an admission (budget 1,
  two peers: the peer entered the admission set and a third peer was then
  answered Rejected), or answered Rejected itself with the budget spent,
  until the next pass dialled it. ADR 0051 "Known limit" named the time
  before the first pass of an epoch only. The test of a link held across
  the change stopped before any pass, and the property's model made its
  selections from the requests the pass sent, as the code did. Reach: only
  while links survive a change of epoch, which is until WP14, and a
  CIP-profile state is built by tests only until then. **Also found**: a
  dial carried over the change and refused after it is skipped by the pass
  in the same way, and that peer is not dialled again in the epoch, so its
  own Request was charged or refused for the whole epoch.
  **Resolution**: of the two the check offered, the fix. In the CIP profile
  the pass remembers as a selection every pick it does not ask, because the
  link is held or the peer refused, beside those it asks; a pick with no
  link message is still not remembered. Three tests, each failing before
  the change: a held link the pass picks again (budgets 1 and 0), a refused
  peer the pass picks, and an admitted peer the pass picks, which is
  selected and stays charged. The property's model now takes the picks of
  each pass from the selection strategy, not from what the pass sent, and
  holds that the pass asks exactly the picks not held and not refused; it
  failed before the change as well. Each half of the change removed alone
  fails a test, and remembering a pick before its message exists fails the
  two tests of a dial with no CIP form. ADR 0051 is updated under "The
  admission set", "Where the design documents differ", "Known limit" and
  "Tests"; the note on WP14's task group says what the install's dial pass
  now gives.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 689 unit tests pass (686 before), and the six of the pin on
their recorded digests.

## Addendum 9 — 2026-12-04 (WP08 review findings F43–F50)

WP08 was built beside WP06 and WP07, in another lane, and its review
numbered these findings F29 to F36 and this addendum 6: the commits of that
lane use those numbers. They are F43 to F50 and addendum 9 since the merge
of the lanes, each fourteen higher, so that a number names one finding.

The review of WP08 made nine findings (one of them reported twice). Each
was checked against the code, DESIGN 14.1 and 14.2, appendix D 2.4 and 3.2
and, for F43, the CIP ("Duplicate suppression"). All are confirmed. Seven
are resolved; F50 cannot be without rewriting history and stays as
recorded. The record of the decisions is ADR 0058.

- **F43 (HIGH, inconsistency with the CIP)** — the ceiling of two contents
  per topic, publisher and sequence number was not enforced where the
  second content could not be held. `MessageStore::insert` refused a body
  larger than the stream bound or its topic's share before it touched the
  slot, so the slot kept one hash: every further content read as the second
  again, without limit while each was too large, and the content that had
  been accepted read as beyond the pair once another took its place. The
  tracker of WP31 would not have closed this, since it is asked only where
  the slot records nothing. Reachable with settings `validate` accepts,
  wherever a topic's share is below the largest stored message (65,792
  bytes): a small store, or many topics. **Resolution**: the second content
  is recorded in its slot without a body. The slot lives because the first
  body is held, so a third content is beyond the pair and the unheld one is
  a duplicate. A first content that cannot be held is still not recorded
  (a slot does not live without a body; declared in ADR 0058, and the
  tracker's part from WP31). Two tests, one per bound, failed before the
  change; the property's model has the case.
- **F44 (LOW, docs; reported twice)** — the module documentation and ADR
  0058 said a topic has a share if it was named at the last
  `set_subscribed_topics` or holds a body. The code keeps a share until
  the first `set_subscribed_topics` that does not name the topic while it
  holds no body, so a topic whose last body left in between still divides
  the store. Never over the bound; the other topics get less than the
  stated rule gives until the next epoch install. **Resolution**: both
  texts state the rule as built, with what it costs. The rule as it was
  stated needs the store to remember which topics were named and to change
  the shares when a body leaves; the rule as built changes them at two
  points only, and a test of the package already held it for expiry. A
  second test holds it for a last body evicted early.
- **F45 (LOW, docs)** — the documentation of
  `AppNotification::GapUnrecoverable::given_up` promised without condition
  that a message arriving after either kind of report is delivered, marked
  late. DESIGN 14.2 has it delivered only while the bounded record of
  given-up ranges still holds the position. **Resolution**: the sentence
  says so.
- **F46 (LOW, test coverage)** — two eviction orders were held by no test:
  among bodies of the largest stream that expire together, the sequence
  number before the order of acceptance; and, where one insertion exceeds
  the stream bound and the topic's share, which is applied first, which
  was not stated either. **Resolution**: one example each, both shown to
  fail under the other order; the module documentation and the ADR state
  that the stream bound comes first.
- **F47 (LOW, test coverage)** — the main property's model removed
  whatever the store reported as evicted, so it checked the invariants and
  not the eviction rules, which is less than the ADR and the commit that
  added the store said. Three wrong-victim changes passed it, and a
  recorded content whose body left was almost never offered again.
  **Resolution**: the model decides the victims by scans over the bodies it
  holds and the store's list must equal it, in order; an operation offers
  a message that was offered before. Fifteen single changes in a copy
  outside the checkout: fourteen fail the property alone in each of three
  runs, the four the review named among them; one changed no result (a
  guard in the new helper of F43, removed).
- **F48 (LOW, test coverage)** — `filling_one_topic_never_evicts_another_topics_bodies`
  flooded from one publisher, whose stream is then the largest in the
  store, so it could not fail under the rule DESIGN 14.1 superseded (the
  largest stream of the whole store pays). **Resolution**: a second test
  floods from twenty publishers with one body each, beside a quiet topic
  whose stream is larger than any of theirs; it fails under that rule.
- **F49 (NIT, test coverage)** — `a_sink_is_a_shared_trait_object_that_takes_notifications_in_order`
  asserted on the test's own collecting type; no change to the crate could
  fail the assertion. **Resolution**: kept for what it pins when the crate
  is compiled (the trait can be held as `Arc<dyn NotificationSink>` and
  called from another thread), named for that, and the assertion on the
  order is gone.
- **F50 (NIT, commit messages) — not changed** — the first commit of the
  package has no blank line after its subject, and the commit that adds
  the store counts four single changes that passed where there were three.
  Both were declared in T036 and ADR 0058 has the right count. The lane's
  history is not rewritten.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 624 unit tests pass (72 for recovery, 45 of them the store's),
the six of the pin with their recorded digests, and the five documentation
tests.

## Addendum 10 — 2026-12-04 (WP20 review findings F51–F60)

WP20 was built in the same lane as WP08, and its review numbered these
findings F37 to F46 and this addendum 7: the commits of that lane use those
numbers. They are F51 to F60 and addendum 10 since the merge of the lanes,
each fourteen higher.

The review of WP20 made ten findings. Each was checked against the code,
DESIGN 13.1 to 13.3 and 17, appendix C (decision D3, sections 2.4.6 and
2.5), `design/PLAN.md` (WP22 to WP24) and, for F59, the CIP ("Link
handshake": "A transport-independent handshake must also authenticate the
recipient and deployment bindings"). All are confirmed and all are
resolved. None was a fault a peer could reach at the reviewed commit: the
two modules have no caller, and the code F54 is about was right. The
record of the decisions is ADR 0057.

- **F51 (LOW, test coverage)** — the test of an initiator identity that is
  not a key offered two Finish values that verify under no verifier, so it
  would have passed with a verifier that accepts keys of small order.
  **Resolution**: the test offers the Finish that satisfies the
  verification equation under the identity element (R the identity, S
  zero), under the canonical encoding of the identity element and the two
  others the library reads as the same point, and asserts in the test that
  a verifier that is not strict accepts it; a key on no point of the curve
  is added. With the crate's verifier made permissive the test fails.
- **F52 (LOW, underspecification)** — `Initiator::start` and
  `Responder::reply` took the ephemeral secret as `[u8; 32]`, which is
  `Copy`: the overwriting reached the innermost copy only, while the
  documentation and ADR 0057 said the bytes passed in are overwritten.
  **Resolution**: both take `Zeroizing<[u8; 32]>` by value. The caller
  (WP22) draws the bytes into the `Zeroizing` it passes. No test can show
  an overwritten buffer without unsafe code; the guarantee is the type of
  the argument.
- **F53 (LOW, inconsistency)** — ADR 0057 gave `limits.rs` to WP23 and the
  pending-handshake table, the admission policy and the accept rate to
  "WP22 and WP23". `design/PLAN.md` gives all four to WP24.
  **Resolution**: ADR 0057 names WP24 for those, WP22 for the registered
  check and the deadlines, and WP23 for the collision rule in the manager
  (it said WP22 there).
- **F54 (MEDIUM, reported as major; test coverage and a wrong record)** —
  the comparison in `Opener::open` of the length of what follows the
  header with the length
  the header announces had no test, and T074 and ADR 0057 recorded its
  removal as changing no result, "the tag would fail in any case". The tag
  is computed over the header and whatever precedes the last sixteen
  bytes, and the peer holds the key: it can tag a payload of another
  length than its header states, and without the comparison `open` returns
  it, above the cap where the peer wants it so. The code was right.
  **Resolution**: an example (a header of four with five and with three
  bytes of payload under a cap of four, tagged over what is passed) and a
  property (a frame tagged by the holder of the key opens exactly when the
  header states the payload's length); both fail without the comparison.
  ADR 0057, T074 and the documentation of `open` say what the comparison
  is for.
- **F55 (LOW, test coverage)** — two properties of the frame layer drew the
  length field from all of `u32`, so the side of each that accepts was
  generated in about one case in ten thousand, or never.
  **Resolution**: the property over `expect` draws half of its lengths
  from zero to a little above the cap; the property over arbitrary bytes
  takes its header as any four bytes, a length the cap admits, or the
  length that agrees with what follows. With `expect` refusing every
  length both fail; with the tag not looked at the second fails.
- **F56 (LOW, test coverage)** — `SessionKeys` overwrote its keys in a
  `Drop` written by hand that no test held. **Resolution**: it derives
  `Zeroize` and `ZeroizeOnDrop`, the session identifier left out. One test
  does not compile without the overwriting on drop, as for the signing key
  (`crypto::ed25519`); one shows which fields the derive overwrites.
  `zeroize` declares its `derive` feature, which `x25519-dalek` had on;
  `Cargo.lock` is unchanged.
- **F57 (LOW, test coverage)** — nothing showed that `Responder::reply`
  computes no Diffie–Hellman value, one test alone that `on_finish`
  computes it after the signature, and nothing that the dialling side
  looks at its signer first. **Resolution**: the computations are counted
  in the test build and asserted: none for a Hello, none for a Finish or a
  Reply that does not verify or where the signer is not the dialling
  side's identity, one for a peer whose signature verified; a wrong signer
  with a Reply that does not verify is `SignerMismatch`. A count taken in
  the crate's own function would miss a call of the library from another
  place, so the secret became `EphemeralSecret`, private to a module of
  `session.rs`, whose one operation computes the value and takes the
  secret by value: a value computed in `reply` does not build.
- **F58 (LOW, constitution: no panic or unchecked arithmetic on untrusted
  bytes)** — `field` copied peer bytes with a slice index and an addition
  that could panic, safe only because every caller passed an array and a
  constant. **Resolution**: the length of the message, the offset and the
  length of the field are parameters of the type; a constant assertion
  refuses a field outside its message when the crate is built, and the
  function indexes nothing and adds nothing when it runs. The magic and
  the version of the Hello are read the same way.
- **F59 (LOW at the reviewed commit, inconsistency with the CIP for a
  caller that errs)** — `Responder::reply`, the one function in which a
  node's key signs as a responder, compared its signer with the responder
  named and nothing else. The deployment and the Hello's own initiator
  were checked only if the caller ran `Hello::check_addressed_to`. A
  caller that did not would have signed a transcript naming another
  deployment, and a peer registered in both could have completed a
  session across them; ADR 0057 rejected a typestate on the ground that
  the signer check covers "the case that matters". **Resolution**:
  `reply(hello, deployment, eph_secret, signer)` makes the three
  comparisons itself before anything is made or signed. The test first:
  another deployment and the node's own identity as the initiator are
  refused with nothing signed; it fails without the comparisons. The test
  of a signature reflected into the other role puts the responder's state
  together itself, since such a Hello is no longer answered. The change
  of the signature against appendix C 2.4.6 is recorded in ADR 0057.
- **F60 (LOW, docs)** — ADR 0057 described the attack on appendix C's
  collision rule with the order of the keys reversed: "Hellos in the name
  of the larger key". Under D3 the session initiated by the smaller key
  survives, so the forged Hello that makes the victim drop its own attempt
  claims the smaller key of the pair. **Resolution**: corrected, with the
  clause for an attempt that is still resolving or connecting; noted for
  WP23, whose test of a forged Hello has to be written in that direction.

One sentence of the commit that adds the frame tests is wider than what
was run: with the tag not looked at, the property over arbitrary bytes
fails and the one over `expect` does not (it does not open a frame). The
lane's history is not rewritten; ADR 0057 and F55 above have it right.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 703 unit tests pass (79 in `network::tcp`: the frame layer
34, the handshake 45), the six of the pin with their recorded digests.

## Addendum 11 — 2026-12-04 (WP10 review findings F61–F66)

WP10 was built beside WP06 to WP08 and WP20, in a third lane, and its
review numbered these findings F29 to F34 and this addendum 6: the commits
of that lane use those numbers. They are F61 to F66 and addendum 11 since
the merge of the lanes, each finding thirty-two higher, so that a number
names one finding.

The review of WP10 made eleven findings, all minor; several say the same
thing, and they are six. Each was checked against the code, the design
and, where it bears on it, the CIP. Five are confirmed and resolved. One
(F66) is confirmed in part: what it says of the decoder is right, what it
says of the design is not. The record of the decisions is `deviations.md`,
W10-1, W10-3, W10-4 and W10-6.

- **F61 (LOW, inconsistency; reported three times)** — a big integer
  beyond 128 bits anywhere in a datum was refused as
  `Range { what: "integer" }`, also inside an element of the endpoint
  list: a node datum with an endpoint whose port is 2^127 was refused
  whole, the same datum with a port of 2^127 − 1 kept with the endpoint
  left out. DESIGN 11.2 has a malformed endpoint skipped, and appendix B
  2.4 adds that it does not invalidate the entry; W10-1 said no datum the
  design accepts was refused by the bound. No test held the case, because
  the datum tests build their input from `PlutusData`, which cannot hold
  such an integer. Only the entry's own operator can write one, so the
  harm was to that entry; the cost was a boundary between kept and
  refused entries that is in no layout. **Resolution**: the design's rule
  is kept. `plutus_data::decode` gives such an integer as the end of the
  range it lies beyond, `i128::MAX` or `i128::MIN`; every integer field
  refuses either as `Range` under its own name (it was "integer" for all
  of them), and an endpoint that holds one is left out. `PlutusData` is
  unchanged (`Int(i128)`, the design's type), so no owner decision was
  needed; what a decoded `Int` at either end stands for is in the type's
  documentation. Tests written first and seen to fail: vectors in
  `plutus_data.rs`, each of the 18 integer fields and five places of an
  endpoint in `datum.rs`, the last two as bytes. The alternative the
  review offered, keeping the refusal and correcting the record, would
  have left the reference implementation at odds with DESIGN 11.2.
- **F62 (LOW, docs; reported twice)** — W10-3 gave the memory `decode`
  holds as 100,000 values of 32 bytes with at most twice that reserved,
  6.4 MB. A vector's first allocation holds four elements, so a list, a
  constructor or a map with one element reserves 128 bytes for it.
  Measured again here with a counting allocator, in a build outside the
  checkout: 12,207,616 bytes held for 99,992 bytes of input (chains of
  one-element lists), 10,630,400 for one-pair maps, 8,497,024 for
  one-element lists, 4,194,304 for a flat list (6,291,456 while it
  grows); a value is 32 bytes as stated. **Resolution**: W10-3 states the
  bound as about 128 bytes for each value, 12.8 MB at the limit, half as
  much again for a moment while a vector grows, and the byte strings at
  no more than twice the input; and the factor for each byte of a small
  input, up to about 128 (the review gave 80, the figure of one shape).
  The notes on the WP16 and WP37 task groups carry the figures. No code
  change: the bound is finite and does not depend on what the input
  states.
- **F63 (LOW, inconsistency; reported twice)** — the reader of datum bytes
  is written in the crate, where DESIGN 18 lists `minicbor` for datums
  and appendix B 2.1 names it for this area; `deviations.md` did not say
  so. **Resolution**: W10-6, with the reasons and the cost, and a note on
  the WP13 task group, whose ADR 0054 takes it up. Rebuilding the reader
  on the library's token reader, the review's alternative, was not done:
  the walk, the limits and the faults would be the same code.
- **F64 (LOW, docs; reported twice)** — documentation comments against the
  constitution's rule for them: the module documentation of `plutus_data`
  said what the ledger's decoder is understood to do and that it could
  not be checked, and two `///` comments on test items in `datum.rs`
  cited the design's appendix B. **Resolution**: the module documentation
  says what the encoder writes and what the decoder takes (the unchecked
  statement stays in W10-3); the two citations are in `//` comments.
- **F65 (LOW, robustness)** — two index expressions on the path of
  untrusted bytes in `plutus_data.rs` (`take(1)?[0]` and a slice of a big
  integer's content), both in bounds by construction. **Resolution**: a
  head reads its first byte through `peek`; the big integer is folded
  over its bytes with checked arithmetic and slices nothing. The lint
  `indexing_slicing` is not turned on for the crate: the prototype's code
  and the tests index throughout, and that is not this package's to
  change.
- **F66 (LOW, underspecification) — confirmed in part** — the decoder
  holds an endpoint to no class of address, a name may be the text of an
  address (`127.0.0.1`, `0x7f.1`, `2130706433`), and the hand-off notes
  for WP17 and WP22 said only that a name's labels are unchecked. That is
  right, and the tests already hold `0.0.0.0`, `255.255.255.255` and the
  fixture's `127.0.0.1` as well-formed endpoints. The finding also says
  that the design has no rule on the class of address a node dials and
  that these notes are the only place later packages learn of it. That is
  not so: DESIGN 13.4 takes its address policy from appendix C 2.6, whose
  step 3 holds every address, after resolution, to "not unspecified,
  multicast or broadcast; and, unless `allow_private_addresses` is set,
  not loopback, link-local, RFC 1918, RFC 6598, or unique-local IPv6";
  appendix C states the attack as its gap G10, and WP22's tests list the
  policy's table. What the design leaves open is connections reflected
  at a public third party, which G10 answers with backoff and a fixed
  first message. **Resolution**: documentation, as the finding asks.
  W10-4 and the two notes say what the decoder does not check and point
  at the policy, to be applied to each resolved socket address and not
  to the kind of host in the datum. No decoder change.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 731 tests pass, the six of the pin among them with
their recorded digests, and the five documentation tests.

## Addendum 12 — 2026-12-05 (WP11 review findings F67–F73)

WP11 was built in the same lane as WP10, and its review numbered these
findings F35 to F41 and this addendum 7: the commits of that lane use those
numbers. They are F67 to F73 and addendum 12 since the merge of the lanes,
each finding thirty-two higher.

The review of WP11 made eight findings, all minor; two say the same thing,
and they are seven. Each was checked against the code, the design and,
where it bears on it, the CIP. All seven are confirmed and resolved. No
function of the package answers differently than before: the changes are
to tests, to how one conversion is written, and to the record. The record
of the decisions is ADR 0053.

- **F67 (LOW, test coverage; reported twice)** —
  `SystemClock::now_unix_ms` reads a system time before the Unix epoch as
  0 and one beyond 64 bits of milliseconds as the last representable time,
  and neither was tested: reading the first as 7 or as `u64::MAX`, or the
  second as 0, passed every test. Its one test asserted that the machine's
  clock reads a time between 2020 and 2100, which the constitution forbids
  (Engineering Standards, reproducible tests: no assertion may depend on
  wall-clock time) and which fails on a machine whose clock is not set.
  **Resolution**: the conversion is two pure functions, `unix_ms_of` (a
  system time) and `whole_ms` (a duration), tested with fixed times on
  both sides of the Unix epoch, the unit, the dropped part of a
  millisecond and both ends of the range. The test of the live clock is
  removed and not replaced by a call that asserts nothing: such a test
  cannot fail. The one line left untested is `unix_ms_of(SystemTime::now())`
  (ADR 0053 says so).
- **F68 (LOW, test coverage)** — the text of a failing nonce source's
  error is all the ledger beacon passes on, and the test matched
  `Unavailable(_)` only: an empty text passed. **Resolution**: the test
  compares the whole value for each of the three failures.
- **F69 (LOW, inconsistency in the design)** — the design's ledger example
  (appendix B, D3; the pinned parameters datum of appendix B 2.4, which is
  the fixture of WP10) has a window of 34,560 slots and a margin of 600.
  DESIGN 10.3 has the node refuse a margin below 25,920 for that window.
  Checked, and two more refusals found with it: the fixture's schedule is
  anchored at slot 1,000 with the descriptor's first ledger epoch at slot
  0, so every epoch that starts in that ledger epoch has no cutoff (its
  fixing slot would be before slot 0); and with a margin at the floor the
  greatest lead of a cutoff is 146,879 slots, above the fixture's
  `min_notice` of 130,000 (appendix B, R-B3). The example is sound as
  arithmetic, which is what the package's vectors use it for, and the
  fixture is sound as bytes to decode. **Resolution**: ADR 0053
  ("Vectors") and the note on the WP38 task group say that the example is
  not a deployment a node runs and what one with that geometry needs. Two
  tests hold the refusals: the margin of 600 against the floor, and the
  example schedule's epochs in the first ledger epoch, with the first
  epoch that has a cutoff. The files under `design/` are not edited (F13).
  **For the owner**: the next revision of the design should give the
  example a margin at or above the floor, or say that it is arithmetic
  only.
- **F70 (NIT, inconsistency)** — `ScheduleError::BeforeAnchor` prints
  `epoch 4 precedes the schedule anchor`; appendix B 2.2 writes the
  message with the debug form, which prints `epoch EpochIndex(4)`. ADR
  0053 listed the other differences of the type and not this one.
  **Resolution**: the number stays, as the text an operator reads; the ADR
  lists it, and a test holds the text.
- **F71 (LOW, coverage gap)** — appendix B, requirement R-B3, has the node
  refuse at start a deployment whose `min_notice` is below
  `max_cutoff_lead(beacon, cutoff_margin)`. It is not WP11's to build:
  DESIGN 10.2 and 10.3 and appendix B 2.2 ask this package for
  `max_cutoff_lead`, which exists and is tested. But no task owned the
  check: DESIGN 15.3 step 10 has "the beacon rules of 10.3", which do not
  include it, no test list of the plan names it, and after WP11 it stood
  in two notes. **Resolution**: WP38, which has step 10 and the margin
  floor. T134 and T135 carry the check after the plan's text, marked as an
  addition, so that the plan's words stay as they are (pass 1, D1) and the
  check is in a task; the notes on WP28 and WP38 point there. It holds for
  either source: a devnet's genesis meets it with equality (DESIGN 16.1),
  so T134 also runs a deployment where the two are equal.
- **F72 (LOW, test coverage)** — three properties over the whole 64-bit
  range drew the schedule, the epoch, the descriptor and the margin apart
  from one another and asserted only where there was an answer. The
  review counted the cases that reached an assertion: one or two of 256
  for the cutoff, two to eleven for the start of an epoch, none or one for
  promotion. The claim in T043 and ADR 0053 that the properties run over
  the whole range held for the others (the start against the formula in
  128 bits, the epoch of a slot, the slot clock). **Resolution**: a
  generator draws the anchor and the lengths anywhere in 64 bits, then the
  change and the epoch from what they leave room for, and for a cutoff the
  descriptor and the margin from what the epoch's start leaves room for.
  `the_start_of_any_epoch_is_in_it`, `promoting_any_schedule_moves_no_epoch`
  and the new `the_cutoff_of_any_epoch_keeps_the_order` assert on every
  case, the first also on the slot before the start;
  `any_schedule_promotes_exactly_when_its_change_has_a_start` holds the
  cases without an answer. Two tests with a fixed seed hold the spread of
  2,000 cases (schedules with and without a change, epochs before, at and
  after it, at the anchor, far from it, the last with a start; cutoffs
  under either descriptor). The first failed while the generator was
  being written, with 88 epochs at the change where it asks for 100, and
  the generator was changed for it. The property over numbers drawn apart
  stays as the one that only shows no panic, and says so.
- **F73 (LOW, test coverage)** — the test of the nonce cache read its
  bound from the implementation, so a cache of nine passed. The bound of
  eight is a stated deviation from the design's unbounded map.
  **Resolution**: the test writes 8.

Shown to fail, one change at a time in a copy of the source outside the
checkout: 24 changes, each of which fails at least one test. Nine are the
review's or of its kind and were run against all tests of `epoch::`
(before the Unix epoch as 7 and as `u64::MAX`; beyond 64 bits as 0; the
unit as seconds and as microseconds; the failure's text dropped; a cache
of nine and of seven; the message in the debug form). Fifteen were run
against the one new or changed test they were made for: ten against the
four properties of F72, four against the first-ledger-epoch test and one
against the margin test of F69. One of the fifteen, a ledger fixing slot
that stops at slot 0, passed the test it was first run against, which
holds the cutoff and not the fixing slot; two tests of `beacon.rs` that
were there before fail under it.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 735 tests pass in the library (727 before), and the six
of the pin with their recorded digests.

## Addendum 13 — 2026-12-06 (WP12 review findings F74–F76)

The review of WP12 made three findings, all minor. Each was checked
against the code, the design and the CIP. All three are confirmed and
resolved. No function of the package answers differently than before: the
changes are to one test, to one comment and to the record. The package has
no ADR; the record of its decisions is `deviations.md`, W12-1 to W12-5.

- **F74 (LOW, a decision left open for the next package)** —
  `snapshot_digest` returns an `Option` (W12-1), and `build_snapshot`,
  which is WP13's, has to answer `None` with something. DESIGN 11.4 and
  appendix B 2.6 give it `Result<RegistrySnapshot, ScheduleError>`, and
  none of the seven variants of `ScheduleError` can say that a snapshot
  has no digest. W12-1 and the note on the WP13 group left the choice to
  WP13, which could then only add a second correction to the design on its
  own, reuse a schedule error for something that is not one, or panic.
  Checked: what `build_snapshot` makes has 32-byte keys and identifiers by
  construction, and the one cause of `None` that no type excludes is a
  list of more than 2^32 − 1 elements. **Resolution**: settled in W12-1
  and in the note. `build_snapshot` returns
  `Result<RegistrySnapshot, SnapshotError>`, a new type of
  `src/chain/snapshot.rs` with `Schedule(ScheduleError)` and `NoDigest`,
  as `BeaconError` wraps a schedule error (ADR 0053). No panic, no variant
  added to `ScheduleError`, no digest of zeroes. The arm has a test
  through the step that writes the digest, given a snapshot with a key of
  31 bytes, since `build_snapshot` itself cannot be brought to it. ADR
  0054 records the signature as a correction to DESIGN 11.4. What the
  follower emits when a build fails is WP17's, and the note on that group
  says so: DESIGN 11.7, step 4.4, has no answer for it. Nothing of WP13
  is built here.
- **F75 (LOW, a test that cannot fail)** — the property
  `insertion_order_does_not_change_the_digest` compared the digests of
  two snapshots filled in different orders, and then the test's own
  writing of the layout with itself. A snapshot's maps and sets keep no
  insertion order, so the two snapshots are equal values and any function
  gives them one digest; the second comparison did not reach the code
  under test. Checked with eight single changes in a copy of the source
  outside the checkout (a digest of zeroes; the node entries, a node's
  topics, the topic entries and a topic's publishers each written
  descending; the retention dropped; the node count written as the topic
  count; the layout cut after the deployment): the property passed all
  eight. Nothing was unprotected, since
  `the_digest_is_sha256_over_the_layout` and the vectors fail under each.
  **Resolution**: the property compares the digest of the snapshot filled
  in the second order with SHA-256 over the layout as the tests write it
  from the first order, and says in its comment why it does not compare
  the two digests. It fails under each of the eight changes. W12-5 and
  T047 say what the property was and is.
- **F76 (LOW, a citation the CIP does not bear)** — the documentation of
  `RegistrySnapshot::node_keys` gave "an entry that is withdrawing is
  still a registered identity until its output is spent" as the CIP's,
  under "The topic registry". That section says that on an open topic the
  publisher key must match a node identity key recorded in the node
  registry at the epoch's agreed snapshot, and nothing about a withdrawing
  entry; the CIP speaks of withdrawing entries only where it excludes them
  from topology derivation and where it sets the claim. That a
  withdrawing entry's key still counts is the design's reading (DESIGN
  10.1; its feedback item 20). **Resolution**: the comment cites the
  section for what it says and gives the rest as this implementation's
  reading. The file's other CIP citations were read against their
  sections again and stand.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1080 tests pass in the library, as before (no test
was added or removed), and the six of the pin with their recorded digests.

## Addendum 14 — 2026-12-06 (WP13 review findings F77–F89)

The review of WP13 made seventeen findings, two of them major. Several say
the same thing, and they are thirteen. Each was checked against the code,
DESIGN 11.3 to 11.5, `docs/contract-requirements.md` and the CIP ("Identity
and keys", "The node registry", "The topic registry", "Lifecycle and the
registration cutoff"). All thirteen are confirmed, F89 in part, and all are
resolved. Four change what the registry index answers: F84, F85, F86 and
F87. They are corrections to DESIGN 11.3, recorded in ADR 0054 as
differences 19 to 22. Nothing reads a chain yet, so no node behaved
differently for them. The record of the decisions is ADR 0054, which is
amended.

Single changes were tried in a copy of the crate outside the checkout,
with a target directory of its own; the copy is deleted.

- **F77 (MEDIUM, reported once as major and once as minor; test coverage,
  and a record that said more than was run)** — the place a node lineage
  starts is the transaction's position and the output's index, and no
  example held the index. With `index: 0` there, only
  `the_view_is_what_the_rules_say` failed, and only in some runs (the
  reviewers counted 7 of 14 and 7 of 10). The topic side had its example
  since `251743b`. ADR 0054 and T050 said that each of 137 single changes
  fails a test, which was true of one run of each. Checked: the code is
  right. **Resolution**:
  `a_continued_registration_keeps_its_place_among_the_outputs_of_its_transaction`
  registers a key twice in one transaction, continues the lower output
  from a transaction with a greater identifier and expects it to stay the
  entry; it fails under the change in every run. ADR 0054 ("What the list
  did not show") and T050 say what the 137 were a record of. The case
  count of the property is not raised: the example holds the rule, and the
  test that the histories reach their cases now counts five more.
- **F78 (LOW, test coverage; reported twice)** — `replace` removes a
  parameter output held under a reference that is given again as an
  entry, and nothing held that; the other direction had a test. Without
  the removal the entry could never be spent, since `spend` stops at the
  parameter output. **Resolution**:
  `an_entry_under_a_reference_given_twice_leaves_no_parameter_output_there`.
- **F79 (LOW, test coverage; reported three times)** — two behaviours of
  `MemoryChain` inside one block had no test: a transaction that spends an
  output created earlier in its own block at a watched credential is
  returned, and a transaction's index counts those before it that took no
  effect. The index properties cannot see either, since one chain feeds
  both sides of each. This is the file whose tests were not written
  first. **Resolution**: three examples (the spend within a block; an
  output a later transaction of the block creates is not one an earlier
  spent; the index after two that took no effect) and an assertion of the
  position in `a_rollback_keeps_what_the_remaining_blocks_did`. The
  module documentation states which index it is and that a source over a
  ledger gives the ledger's; ADR 0054, difference 18; the note on WP37.
- **F80 (LOW, a test that cannot fail for what it names)** —
  `an_index_rebuilt_after_a_rollback_is_a_fresh_one` compared two indexes
  each built from nothing over a chain. The index that had read the
  replaced blocks was dropped, so the property repeated `MemoryChain`'s
  rollback property through the index. **Resolution**: the property, now
  `an_index_after_a_rollback_is_a_fresh_one`, also keeps a copy of the
  reader's index at the fork, lets the reader read the blocks that are
  then replaced, and reads the replacing blocks into the copy; both the
  copy and the index built again have to equal a fresh one, in the view,
  the unread count, the watched set and the number of node outputs. Its
  comment says which comparison is the source's and which the index's.
  It fails when the copies of an index share the unread count, and when
  the test goes on with the index that read the replaced blocks.
- **F81 (LOW, underspecification)** — `MemoryChain` took the trait's
  default for `ensure_block_after`, so the call left no trace, and PLAN's
  test for WP17 ("`ensure_block_after` is called once the wall clock is
  past the cutoff") could not be written against it. DESIGN 11.5 calls it
  "the same model" as the devnet chain, which appends a tick; the
  difference was not in ADR 0054. **Resolution**: `MemoryChain` keeps the
  slot of every call (`block_requests()`) and makes no block, since its
  blocks are scripted by the test that holds it. ADR 0054, difference 17;
  the notes on WP16 and WP17.
- **F82 (LOW, inconsistency with the CIP; docs)** — requirement T3 of
  `docs/contract-requirements.md` said `ends_at` "is not changed
  afterwards". The CIP lets the owner move the end later or cancel it with
  notice ("Ending the topic", rule 5), and appendix B, R-B3, applies the
  notice to all three. **Resolution**: T3 is worded as P4 is: set, moved
  later or cleared only with notice, for a move of both epochs, never
  brought forward.
- **F83 (LOW, test coverage)** — every `build_snapshot` test gave every
  topic the retention 3, so a snapshot with a fixed retention passed.
  **Resolution**: the two topics of
  `a_view_becomes_the_snapshot_of_its_entries` have retentions 3 and 7.
- **F84 (MEDIUM, reported as major; inconsistency with the CIP, and a gap
  in DESIGN 11.3)** — rule N did not read a node entry's state. A
  registration written as withdrawing with `claimable_from` 0, signed by
  its operator and holding the deposit, was an entry: its key was in
  `node_keys()` and so a publisher on every open topic, and under the
  claim rule its deposit could be taken back in the next block. The CIP
  has the retirement validator compute `claimable_from` "when the entry
  becomes withdrawing" and gives the delay as what limits how fast capital
  is reused for identities; no validator runs at creation. Checked: the
  design has the same gap, so the code followed it, and a test asserted
  the outcome. **Resolution**: a node lineage records whether it started
  active, a continuation inherits it, and an output is valid only if it
  did. Tests first:
  `a_registration_that_says_it_is_withdrawing_is_not_an_entry` and
  `a_changed_operator_does_not_make_an_entry_of_one_registered_withdrawing`
  failed against the rule as it was; the test of a withdrawing entry
  retires by a continuation. ADR 0054, rule N and difference 20;
  `docs/contract-requirements.md`, sections 3, 4 (N4) and 5.
- **F85 (LOW, robustness against a planted output)** — when a transaction
  spent two node outputs with one key, the continuation took its place
  and the operator's authorisation from the first in precedence, valid or
  not. An unsigned copy of a registration, paid to the registry ahead of
  it, was that first, and an operator who spent both lost the entry. For
  topics the same merge lost the topic for good. **Resolution**: the
  first in precedence among the valid ones is continued, and the first of
  all if none was valid; it gives no earlier place than continuing the
  valid output alone. For topics the case is gone with F86. Tests first:
  `a_continuation_of_two_outputs_continues_the_earlier_registered_that_was_valid`
  (which also holds the place, by a rival registered in between) and
  `a_continuation_of_two_outputs_that_were_no_entries_continues_the_earlier`.
  ADR 0054, difference 19; contract requirement C2.
- **F86 (LOW, an unbounded index at an attacker's choice)** — the index
  held every output at a registry whose datum decodes. A topic output
  whose identifier was not derived can never be an entry and neither can
  what continues it, yet each was held until spent and made `apply`
  report the real topic's policy again. **Resolution**: such an output is
  read as nothing and counted in `unread()`. A transaction that spends it
  spends nothing of the registry, so an output with its identifier is
  held to the derivation. The view differs from the design's rule in two
  cases, both of a copy planted before the topic was created (the second
  was left out here at first; F90): a creating transaction that also
  spends the copy now creates the topic, and a transaction that spends
  an output of the topic with the copy now continues that output, which
  is the topic case of F85. Node outputs that are no entries are
  still held, because a continuation can make an entry of one;
  `node_outputs()` gives their number for a status view, and the note on
  WP17 says that the index is cloned with them. ADR 0054, differences 9
  and 21.
- **F87 (LOW, a report that fails open)** — `Applied::policies` left out
  a touched topic that had no entry after the transaction. An entry spent
  after an epoch's cutoff with nothing valid in its place was passed over
  in silence, and the epoch would have kept its snapshot's publishers.
  **Resolution**: each touched topic is listed with `Some(policy)` or
  `None`. What the follower observes for `None` is WP17's; the note on
  that group gives a restricted policy with no keys as the reading that
  does not fail open. ADR 0054, difference 22.
- **F88 (NIT, work done before a cheap test)** — on a deployment with a
  token the datum of every output at the parameter script was decoded
  before the token was looked for. **Resolution**: the token test comes
  first. No test outcome changes.
- **F89 (LOW, docs) — confirmed in part** — ADR 0054 did not say that a
  registration proof does not expire and names no deployment, so that an
  operator a key once signed for can register the key again and, the
  earliest registration being the entry, cannot be displaced by the key's
  holder. The fact itself was on record (F28; ADR 0050, "Consequences";
  the note on WP39, which carries it as CIP feedback beside the 35 items
  of DESIGN 20), so DESIGN 20 is not edited. What was missing is what the
  reader's rules make of it. **Resolution**: ADR 0054, "Consequences";
  `docs/contract-requirements.md`, sections 5 and 7 (a key whose earlier
  operator is no longer trusted is replaced, not registered again); the
  note on WP39 names both remedies.

Nineteen single changes were run against the tests as they now are, and
each failed one: the five of the review (F77, F78, the two of F79, F83),
three to the active start of a lineage, three to which spent node output
is continued, five to which topic outputs are held, continued and
reported as touched, and one each to the report of a topic without an
entry, to the count of node outputs and to the note of a block request.
The design's merge rule failed the example and passed the generated
property in its run; that case occurs in about 5 of 256 generated
histories, and the examples hold it.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1185 tests pass in the library (1173 before), and the
six of the pin with their recorded digests.

## Addendum 15 — 2026-12-06 (the check of the WP13 fixes: F90–F91)

The check of the fixes for F77–F89 made two findings, both of the
records and not of the code. Each was checked against the code, DESIGN
11.3, appendix E 7.2 and the CIP ("Lifecycle and the registration
cutoff", steps 2 to 4). Both are confirmed and resolved. No rule of the
reader changes.

- **F90 (MINOR, docs; a record that said more than is so)** — ADR 0054,
  difference 21, said that the topic rule as built and the rule of DESIGN
  11.3 agree "in every other case" than a creating transaction that also
  spends a planted copy, and F86 above called that "the one case". There
  is a second, which F85 names: a transaction that spends an output of a
  topic together with an underived copy paid to the registry before the
  topic was created. Under DESIGN 11.3, step 1, the copy is the smallest
  lineage root among those spent, the new output takes its place and its
  flag, and the topic is left without that output: without an entry, if
  it had one output. As built the copy is not held and the new output
  continues the topic's. Checked: the code is right and the change is
  for the better; the two sentences said too much. A copy paid after the
  topic was created stands behind every output of the topic and took
  nothing from one under either rule, so the two cases are all.
  **Resolution**: difference 21 and F86 name both cases and say why
  there is no third. No example held the second case, so one was added:
  `a_topic_output_spent_with_one_planted_before_the_topic_is_continued`
  spends the upper of a topic's two outputs with the copy, in both
  orders of the inputs, and expects the new output behind the lower and,
  once the lower is spent, as the entry. It passes against the code as
  it is. Three single changes were run against it, the file restored
  after each, and each failed it: an underived output held as an output
  of the topic (the new output took the copy's place and was the entry
  at once), no output continuing a spent one, and the design's rule as
  DESIGN 11.3 has it, under which the topic had no entry at the end. ADR
  0054, difference 21 and "How the tests were shown to be able to fail".
- **F91 (MINOR, docs; a gap in the contract requirements that the
  wording for F84 rests on, and that was there before it)** — rule N as
  amended for F84 leaves every withdrawing state after registration to
  the validator, and the reader reads no `claimable_from`. Requirement N2
  of `docs/contract-requirements.md` listed what an update preserves
  (`node_id`, `proof`, `registered_epoch`, `deposit`, `operator`) without
  the state, and N4 said only that a withdrawing entry does not become
  active again. A validator written to N1 to N6 as they stood could let
  an update of a withdrawing entry lower `claimable_from`, or let an
  update write an active entry as withdrawing with an epoch of its
  choosing, and the deposit could then be claimed under N5 before the
  delay had passed. Checked: confirmed. The CIP has the retirement
  validator compute the epoch "when the entry becomes withdrawing" (step
  4, rule 2) and its update (step 2) changes the topics and the
  endpoints only; appendix E 7.2, C-N3, has the same list as N2 had, and
  C-N6 only "`Withdrawing → Active` is not a transition". **Resolution**:
  N2 says that an update leaves the state unchanged, for an active entry
  and for a withdrawing one with its `claimable_from`, and why; N4 says
  that nothing that continues a withdrawing entry changes the epoch.
  ADR 0054 says so under difference 20, under "What each rule shuts
  out" and under "What the reader does not check, and so relies on",
  where the omission in appendix E is recorded; the design document is
  not edited.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1186 tests pass in the library (1185 before), and the
six of the pin with their recorded digests.

## Addendum 16 — 2026-12-06 (WP16 review findings F92–F98)

The review of WP16 made nine findings, which are seven: two were each
reported twice. Each was checked against the code, DESIGN 11.5, appendix
B 2.7 and the constitution. All seven are confirmed and all are resolved.
Three change what the file chain does: F92, F93 and F95. The chain is
read by no node yet, so no node behaved differently for them. The
package has no ADR; the record of the decisions is `deviations.md`,
W16-5 to W16-7 and W16-10.

Single changes were tried in a copy of the crate outside the checkout,
with a target directory of its own; the copy is deleted.

- **F92 (MAJOR, reported twice; a lock that two writers could hold)** — a
  writer that found `chain.lock` older than ten seconds looked at its age
  and then removed the file by its path: two steps. A second writer that
  had seen the same lock left behind could remove the lock the first had
  just taken, and both then appended as if each held the lock. The
  reviewers saw more than one tick for one `ensure_block_after` and a
  height from `submit` that was another writer's line, in 1 to 10 of 300
  to 400 rounds of eight writers; no writer was held up, so this was not
  the limit the module stated. It is the ordinary case after a writer is
  stopped, since every node of a devnet asks for a block at the same
  cutoff. Checked: confirmed by reading; the design says only that such
  a lock "is stale". **Resolution**: a lock left behind is removed by
  the writer that holds a second file, `chain.lock.break`, created with
  `create_new`; that writer looks at the lock's age again, removes the
  lock, removes the second file, and then tries for the lock like every
  other. A writer that finds the second file there leaves the lock
  alone. Tests: an example in which another writer is at the lock
  (`a_lock_another_writer_is_removing_is_left_to_that_writer`), the
  second look (`a_lock_is_looked_at_again_before_it_is_removed`), that
  the writer holds the lock afterwards
  (`a_writer_that_removed_a_lock_left_behind_holds_the_lock`), and eight
  writers and eight processes asked for a block that find one lock left
  behind together, 100 rounds each. Against the first behaviour put back
  the example fails in every run and one of the two tests in threads in
  seven runs of nine. Two limits remain and are stated in the
  module's documentation and in W16-6: a writer held up for ten seconds
  or longer inside its append, as before; and a `chain.lock.break` left
  by a writer that stopped in the few system calls it holds it for,
  which no writer removes, after which writers give up with an error
  that names the file until it is removed by hand. Removing that file by
  its age would be the same two steps again; a devnet that stops and
  says why was chosen over one in which two writers hold the lock.
- **F93 (MINOR; the lock of another writer removed)** — a writer let go
  by removing whatever was at the lock's path. A writer whose lock had
  been taken for left behind so removed the next writer's lock, and a
  third writer could come in. Checked: confirmed; the reviewer's probe
  is now `a_writer_removes_no_lock_but_its_own`. **Resolution**: a lock
  file holds a token of its writer (the process, a count within it, the
  time), and a writer removes the lock file only if it still holds that
  token. To read the token and to remove the file are again two steps;
  what is left is the instant between them, for a writer already held
  up for ten seconds, and W16-6 and the module say so.
- **F94 (MINOR, reported twice; tests whose outcome rested on real time,
  and rules with no test that can fail)** — the lock read the system
  clock, measured its wait with `Instant` and slept, none of which a
  test could replace. `a_lock_that_stays_held_is_given_up_on` held only
  if two calls ended within five seconds;
  `a_process_that_waited_for_the_lock_looks_again` and
  `a_writer_waits_for_the_lock_and_writes_after_its_holder` ordered
  their events with sleeps of 100 ms and 60 ms, and the first passed
  without reaching the second look if its thread was late;
  `the_waiting_times_are_the_design_s` compared the constants with
  themselves. Four single changes passed all tests: `>= stale` as `>`, a
  lock dated ahead taken for left behind, the sleep removed, every
  failure to create the lock file retried. W16-6 and W16-10 said that no
  lock test asserts on elapsed time, which was true only of assertions
  that name a duration. Checked: confirmed against the constitution
  ("time-sensitive logic uses an injected clock"). **Resolution**: the
  lock takes its time from `LockClock` (the time a file's age is
  measured against, the time waited, the pause), the operating system's
  in a chain that is opened and a scripted one in the tests, on which
  time passes only in a pause and the test says what another process
  does meanwhile. The three waiting times, the two boundaries, the
  lock dated ahead, the failure that is not waited out, the holder that
  lets go while a writer waits and the second look are each a test with
  no thread and no sleep, and each of the four changes now fails one.
  `ensure_block_after` is not split in two as the review proposed: the
  pause is the place where the test lets the other writer append, and
  the test then covers the two halves together. Two changes to the
  operating system's clock still pass, because what they change is how
  long a writer really waits (W16-10).
- **F95 (MINOR; `init` that could leave half a devnet)** — `genesis.toml`
  was created under its name before its content was written, and the
  log after it. A failure in between, or a process stopped there, left
  an empty or partial genesis, or a genesis without a log, which `init`
  refused for good and `open` could not read; a concurrent `open` could
  read the genesis while it was empty. Checked: confirmed.
  **Resolution**: the genesis is written and flushed under another
  name, the log is created with `create_new`, and the genesis is then
  renamed; a call that fails removes what it created. Of several calls
  at once the one that created the log makes the devnet. Tests:
  `an_init_that_fails_leaves_nothing_behind`,
  `of_several_inits_at_once_one_makes_the_devnet`, and the listing of
  the directory in two tests that were there. What remains is a process
  stopped between creating the log and the renaming, which leaves an
  empty log and the file under the other name to remove by hand (W16-7,
  and the documentation of `init`).
- **F96 (MINOR; a claim no test held)** — that each line is written
  whole when the lock orders nobody rested on "one `write_all`", and the
  only test with several writers ran under a working lock, where an
  append in two writes also leaves whole lines. Checked: confirmed; the
  change passed all tests. **Resolution**:
  `writers_the_lock_does_not_order_still_write_whole_lines`, in which
  every lock file is taken for left behind at once. It fails under the
  change in every run made. It allows a line with nothing in it between
  records: a writer that reads the log while another's line is half
  written ends that line itself, as it would an unfinished one.
- **F97 (MINOR, docs, reported twice)** — W16-10 described the pinned
  transaction as having three outputs and two signers. It has two
  outputs, one with a token and a datum and one with neither, and one
  signer; a reviewer recomputed the identifier and the block hash from
  the code's vector and both are the pinned ones. **Resolution**: the
  sentence is corrected.
- **F98 (MINOR, docs)** — W16-5 cited ADR 0054, difference 16, for a
  repeated identifier taking no effect on `MemoryChain`; that is
  difference 13. And that `block_at` and `transactions` answer
  `ChainError::Unavailable` above the tip was in no entry, while the
  note for WP17 in `tasks.md` cited W16-1 for it. **Resolution**: the
  citation is corrected; W16-5 states the answers above the tip, with
  ADR 0054, difference 15, and the note for WP17 cites it.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1266 tests pass in the library (1254 before), and the
six of the pin with their recorded digests.

## Addendum 17 — 2026-12-06 (the check of the WP16 fixes: F99–F100)

The check of the fixes for F92–F98 made two findings, one of a rule that
no test held and one of the module's documentation. Each was checked
against the code and DESIGN 11.5. Both are confirmed and resolved. No
code of the file chain changes.

- **F99 (MINOR; a rule no test held)** — a writer that has its turn at
  a lock left behind removes `chain.lock.break` whether or not it could
  remove the lock file (`Lock::remove_left_behind`), and answers the
  failure. With the failure answered before the turn's file is removed,
  all 80 tests of the file passed in each of the reviewer's three runs,
  and in the one made here. Under that
  change a lock file that cannot be removed leaves `chain.lock.break`
  behind, which no writer removes (W16-6, the second limit): every
  writer gives up until the file is removed by hand. W16-10 named three
  single changes that pass, and this was a fourth. Checked: confirmed,
  and two more of the same place found with it, which also passed the
  80: the failure not answered (the writer goes on as if the lock were
  removed), and the failure answered as another writer's turn, which is
  then waited out. **Resolution**: a test,
  `a_turn_is_ended_when_the_lock_left_behind_cannot_be_removed`, on Unix
  only. At the lock's place is a directory last written ten seconds ago:
  it is there to `create_new`, is left behind by its age, and is not
  removed as a file is. The turn answers `ChainError::Io` and leaves no
  `chain.lock.break`; a writer that comes for the lock has that answer
  with no pause and writes nothing; once the directory is out of the way
  a lock left behind is removed like any other. The kind of the error is
  not asserted, since it differs between systems. The code is as it was
  and the test passes against it. Each of the three changes was made in
  the file, run against the 81 tests and the file restored (compared
  with a copy kept outside the checkout, since deleted): each fails the
  new test and no other. One change of the place passes still, a failure
  to remove `chain.lock.break` that is not answered: the writer created
  that file in the same call, and a test has no place between the two to
  put anything in the way of its removal. W16-6 states the rule and
  W16-10 the changes; the module's documentation states the rule under
  "Appending".
- **F100 (MINOR, docs)** — the head of the module's documentation said
  that the directory has two files and two more that are there only for
  a moment. Since F95 `init` writes the genesis under
  `genesis.toml.<process>-<count>.new` before it names it, which was
  said in the documentation of `init` and in W16-7 only. Checked:
  confirmed. **Resolution**: the list has the file, as the third that is
  there only for a moment, and says where to read what a stopped process
  leaves of each.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1267 tests pass in the library (1266 before), and the
six of the pin with their recorded digests.
