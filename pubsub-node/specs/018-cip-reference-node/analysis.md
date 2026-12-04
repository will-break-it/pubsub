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

## Addendum 6 — 2026-12-04 (WP08 review findings F29–F36)

The review of WP08 made nine findings (one of them reported twice). Each
was checked against the code, DESIGN 14.1 and 14.2, appendix D 2.4 and 3.2
and, for F29, the CIP ("Duplicate suppression"). All are confirmed. Seven
are resolved; F36 cannot be without rewriting history and stays as
recorded. The record of the decisions is ADR 0058.

- **F29 (HIGH, inconsistency with the CIP)** — the ceiling of two contents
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
- **F30 (LOW, docs; reported twice)** — the module documentation and ADR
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
- **F31 (LOW, docs)** — the documentation of
  `AppNotification::GapUnrecoverable::given_up` promised without condition
  that a message arriving after either kind of report is delivered, marked
  late. DESIGN 14.2 has it delivered only while the bounded record of
  given-up ranges still holds the position. **Resolution**: the sentence
  says so.
- **F32 (LOW, test coverage)** — two eviction orders were held by no test:
  among bodies of the largest stream that expire together, the sequence
  number before the order of acceptance; and, where one insertion exceeds
  the stream bound and the topic's share, which is applied first, which
  was not stated either. **Resolution**: one example each, both shown to
  fail under the other order; the module documentation and the ADR state
  that the stream bound comes first.
- **F33 (LOW, test coverage)** — the main property's model removed
  whatever the store reported as evicted, so it checked the invariants and
  not the eviction rules, which is less than the ADR and the commit that
  added the store said. Three wrong-victim changes passed it, and a
  recorded content whose body left was almost never offered again.
  **Resolution**: the model decides the victims by scans over the bodies it
  holds and the store's list must equal it, in order; an operation offers
  a message that was offered before. Fifteen single changes in a copy
  outside the checkout: fourteen fail the property alone in each of three
  runs, the four the review named among them; one changed no result (a
  guard in the new helper of F29, removed).
- **F34 (LOW, test coverage)** — `filling_one_topic_never_evicts_another_topics_bodies`
  flooded from one publisher, whose stream is then the largest in the
  store, so it could not fail under the rule DESIGN 14.1 superseded (the
  largest stream of the whole store pays). **Resolution**: a second test
  floods from twenty publishers with one body each, beside a quiet topic
  whose stream is larger than any of theirs; it fails under that rule.
- **F35 (NIT, test coverage)** — `a_sink_is_a_shared_trait_object_that_takes_notifications_in_order`
  asserted on the test's own collecting type; no change to the crate could
  fail the assertion. **Resolution**: kept for what it pins when the crate
  is compiled (the trait can be held as `Arc<dyn NotificationSink>` and
  called from another thread), named for that, and the assertion on the
  order is gone.
- **F36 (NIT, commit messages) — not changed** — the first commit of the
  package has no blank line after its subject, and the commit that adds
  the store counts four single changes that passed where there were three.
  Both were declared in T036 and ADR 0058 has the right count. The lane's
  history is not rewritten.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 624 unit tests pass (72 for recovery, 45 of them the store's),
the six of the pin with their recorded digests, and the five documentation
tests.

## Addendum 7 — 2026-12-04 (WP20 review findings F37–F46)

The review of WP20 made ten findings. Each was checked against the code,
DESIGN 13.1 to 13.3 and 17, appendix C (decision D3, sections 2.4.6 and
2.5), `design/PLAN.md` (WP22 to WP24) and, for F45, the CIP ("Link
handshake": "A transport-independent handshake must also authenticate the
recipient and deployment bindings"). All are confirmed and all are
resolved. None was a fault a peer could reach at the reviewed commit: the
two modules have no caller, and the code F40 is about was right. The
record of the decisions is ADR 0057.

- **F37 (LOW, test coverage)** — the test of an initiator identity that is
  not a key offered two Finish values that verify under no verifier, so it
  would have passed with a verifier that accepts keys of small order.
  **Resolution**: the test offers the Finish that satisfies the
  verification equation under the identity element (R the identity, S
  zero), under the canonical encoding of the identity element and the two
  others the library reads as the same point, and asserts in the test that
  a verifier that is not strict accepts it; a key on no point of the curve
  is added. With the crate's verifier made permissive the test fails.
- **F38 (LOW, underspecification)** — `Initiator::start` and
  `Responder::reply` took the ephemeral secret as `[u8; 32]`, which is
  `Copy`: the overwriting reached the innermost copy only, while the
  documentation and ADR 0057 said the bytes passed in are overwritten.
  **Resolution**: both take `Zeroizing<[u8; 32]>` by value. The caller
  (WP22) draws the bytes into the `Zeroizing` it passes. No test can show
  an overwritten buffer without unsafe code; the guarantee is the type of
  the argument.
- **F39 (LOW, inconsistency)** — ADR 0057 gave `limits.rs` to WP23 and the
  pending-handshake table, the admission policy and the accept rate to
  "WP22 and WP23". `design/PLAN.md` gives all four to WP24.
  **Resolution**: ADR 0057 names WP24 for those, WP22 for the registered
  check and the deadlines, and WP23 for the collision rule in the manager
  (it said WP22 there).
- **F40 (MEDIUM, reported as major; test coverage and a wrong record)** —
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
- **F41 (LOW, test coverage)** — two properties of the frame layer drew the
  length field from all of `u32`, so the side of each that accepts was
  generated in about one case in ten thousand, or never.
  **Resolution**: the property over `expect` draws half of its lengths
  from zero to a little above the cap; the property over arbitrary bytes
  takes its header as any four bytes, a length the cap admits, or the
  length that agrees with what follows. With `expect` refusing every
  length both fail; with the tag not looked at the second fails.
- **F42 (LOW, test coverage)** — `SessionKeys` overwrote its keys in a
  `Drop` written by hand that no test held. **Resolution**: it derives
  `Zeroize` and `ZeroizeOnDrop`, the session identifier left out. One test
  does not compile without the overwriting on drop, as for the signing key
  (`crypto::ed25519`); one shows which fields the derive overwrites.
  `zeroize` declares its `derive` feature, which `x25519-dalek` had on;
  `Cargo.lock` is unchanged.
- **F43 (LOW, test coverage)** — nothing showed that `Responder::reply`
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
- **F44 (LOW, constitution: no panic or unchecked arithmetic on untrusted
  bytes)** — `field` copied peer bytes with a slice index and an addition
  that could panic, safe only because every caller passed an array and a
  constant. **Resolution**: the length of the message, the offset and the
  length of the field are parameters of the type; a constant assertion
  refuses a field outside its message when the crate is built, and the
  function indexes nothing and adds nothing when it runs. The magic and
  the version of the Hello are read the same way.
- **F45 (LOW at the reviewed commit, inconsistency with the CIP for a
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
- **F46 (LOW, docs)** — ADR 0057 described the attack on appendix C's
  collision rule with the order of the keys reversed: "Hellos in the name
  of the larger key". Under D3 the session initiated by the smaller key
  survives, so the forged Hello that makes the victim drop its own attempt
  claims the smaller key of the pair. **Resolution**: corrected, with the
  clause for an attempt that is still resolving or connecting; noted for
  WP23, whose test of a forged Hello has to be written in that direction.

One sentence of the commit that adds the frame tests is wider than what
was run: with the tag not looked at, the property over arbitrary bytes
fails and the one over `expect` does not (it does not open a frame). The
lane's history is not rewritten; ADR 0057 and F41 above have it right.

Gates after the changes: formatting clean; clippy clean with all targets and
all features; 703 unit tests pass (79 in `network::tcp`: the frame layer
34, the handshake 45), the six of the pin with their recorded digests.
