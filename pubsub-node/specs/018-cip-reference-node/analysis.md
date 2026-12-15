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

## Addendum 13 — 2026-12-06 (WP09 review findings F74–F80)

Numbered in the lane that built WP09, from the last number this lane's
ledger holds; another lane may hold the same numbers until the lanes are
merged, as with addenda 9 and 12.

The review of WP09 made eight findings: one blocker and one major that say
the same thing, one more major and five minors; they are seven. Each was
checked against the code, DESIGN 8.1, 14.1 to 14.3, 14.10 and 17, ADR 0058
and, for F74 and F75, the CIP ("Dissemination, recovery and retention").
All seven are confirmed. F74 is fixed in the code. F75 is fixed for
forwarding where the store records nothing and stated as a limit, with its
tests, where the store records a new pair. F76 to F79 are resolved. F80 is
recorded and left to the packages that build a node. The record is
`deviations.md`, W09-9 and W09-12, and ADR 0058.

- **F74 (CRITICAL, inconsistency with the CIP; reported twice)** — a
  message the store keeps no trace of was accepted, delivered and
  forwarded on every arrival. The acceptance point decided from the
  store's slot alone and `record_and_fanout` forwarded on every `Ok`; the
  store forgets a slot with its last body, evicts the body just inserted
  when it is the lowest sequence number of a stream at its bound, and
  never stores a body larger than a bound. Under the default settings a
  stream is at its bound with 255 messages of the largest payload, and
  any linked peer can then send a validly signed message of that
  publisher at a lower sequence number: it needs no forged signature, the
  message being the publisher's own. Where the links form a cycle each
  copy came back and was forwarded again. Reproduced before the change by
  a test: between four nodes that are all linked the copies in flight per
  round were 1, 3, 6, 12, 24, 48 (the test stops at six rounds). The CIP
  ends flooding by duplicate suppression; a node that forwards what its
  duplicate suppression will not know again has no end to it. ADR 0058 and
  W09-9 had predicted "a second time". **Resolution**: `accept` reports
  whether the store records the message in its slot once it is accepted
  (`Accepted::Delivered.recorded`), and `record_and_fanout` forwards only
  then. A message the store does not record is delivered to the node's
  application and sent on no link, a publication of the node's own
  included. A second content whose body cannot be held is recorded in its
  slot (F43) and forwarded as before. Six tests failed before the change
  (W09-12 names them), among them the package's own test of the limit,
  which asserted the forwards and is turned round. The stricter
  alternative, refusing such a message before it is delivered, was not
  taken: the node cannot tell a message it accepted and forgot from one it
  never saw, and the CIP has every new verified message delivered. What
  remains, until WP31 knows an accepted position without its body, is
  that such a message is delivered on every arrival the store does not
  record, one delivery for each copy the sender itself sends; and that it
  is delivered and forwarded again on an arrival the store does record
  (F81, which corrected this sentence: it said the first half only).
- **F75 (HIGH, inconsistency with the CIP)** — the ceiling of two contents
  per topic, publisher and sequence number, and the report of a conflict,
  do not outlive a forgotten slot, and the publisher can make the slot
  forget. (a) A publisher that has filled its stream publishes any number
  of contents at a lower sequence number: each is evicted in the insertion
  that brought it, so each was the first content, delivered unmarked,
  forwarded, and never reported. (b) After the stream bound has evicted
  both bodies of a slot that held a reported pair, a third and a fourth
  content are accepted and forwarded as a new pair: four contents
  forwarded for one triple, against "MUST NOT forward more than two".
  DESIGN 17 ("Equivocation flooding") was not met as stated.
  **Resolution**: (a) is closed for forwarding by F74's change: none of
  those contents is recorded, so none is forwarded, and only a node the
  publisher sends them to itself sees them; they are still delivered
  unmarked and unreported there. (b) is not closed. It is the store's
  rule, recorded in ADR 0058 ("the ceiling is therefore enforced for as
  long as a body of the slot is retained"), and closing it in the store
  needs slots without bodies and a bound on them, which is the bounded
  record of DESIGN 14.1 and 14.2 and is WP31's; the tracker then refuses
  both cases as positions it knows to be accepted. Each further pair takes
  the publisher's signature on its contents and, where the stream bound
  emptied the slot, on about the stream bound of accepted messages; where
  the topic's share emptied it, other publishers' bytes did (F85, which
  corrected this sentence). Both are stated as limits 2 and 3 of W09-9 and
  asserted by
  `until_positions_are_tracked_contents_below_a_full_stream_are_each_the_first`
  and
  `until_positions_are_tracked_the_ceiling_ends_with_the_last_body_of_a_slot`,
  which WP31 turns round (T111, as an addition).
- **F76 (MEDIUM, docs and test coverage)** — W09-9 and the note on the
  WP31 task group said such a message was "accepted, delivered and
  forwarded a second time" and gave a body larger than a topic's share
  (beyond 8,160 topics) as the case. They did not say that it recurs on
  every arrival, that forwarding sustained itself, that the ceiling and
  the report were lost with the slot, or that one stream at its bound
  under the default settings is enough; and the one test of the limit used
  the smallest store. **Resolution**: W09-9 is rewritten with the cases,
  the default-settings one first, and the three limits that remain; the
  note on WP31 lists them with their tests, and T111 carries the tests
  that close them. The default-settings case, the mesh, and both of F75's
  cases have tests now. ADR 0058 has a paragraph under its consequences.
- **F77 (LOW, test coverage)** — the property the plan lists for the
  package, `a_prototype_state_never_emits_a_notification`, drew scripts
  for a state with no topic, member or link, so it reached the checks
  behind the link gate almost never: the review sampled 4,000 scripts and
  found one that recorded a peer's delivery and none that severed a link,
  and a notification added beside the report of a severed link passed.
  **Resolution**: the scripts begin on a linked state built by events, the
  generator names a linked peer in seven deliveries of eight, and
  `the_scripts_reach_the_message_path` asserts, over 400 scripts with a
  fixed seed, floors for the scripts that record a peer's delivery (200;
  245 counted), drop a duplicate (50; 74), sever a link (100; 125) and
  record a publication (200; 256). The review's change now fails the
  property, as do five other places a notification could be added to the
  prototype's path.
- **F78 (LOW, constitution alignment)** — three tests asserted the string
  or the form of every `DropCause::log_tag`. Sixteen of the nineteen tags
  are read by the log only; the constitution has no test assert on a log
  field, ADR 0062 says of these tags that no test reads them, and the
  note on the WP09 task group says the same. **Resolution**: one test
  writes out the three tags that an effect carries (`invalid_signature`,
  `emitter_not_sender`, `invalid_link_signature`); the tests of the
  strings and of their form are removed. Completeness, uniqueness and the
  two handshake violations are tested as before. W09-2 says so.
- **F79 (NIT, constitution alignment)** — the documentation of
  `authenticate` began "Check 4 of the message path", a numbering that
  only DESIGN 8.1 defines. **Resolution**: it says what the step is.
- **F80 (LOW, underspecification)** — under `DeliveryRecord::Both`, the
  default (DESIGN 14.10), every message a CIP-profile state accepts is
  appended to `NodeState.received`, which nothing bounds or drains; the
  store's byte bounds do not reach it. Any authorised publisher grows it,
  and until WP31 so does any linked peer, by one entry for each copy of a
  message the store does not record. The design has the runtime set
  `NotificationsOnly`, and no test list names that. **Not changed here**:
  the default is the design's and keeps `Node::received_messages`
  working, and no constructor builds a CIP-profile node yet. Notes on
  WP18 (the documentation of `NodeParts`) and WP28 (T101 carries a test
  of the runtime's setting, as an addition).

Shown to fail, one change at a time in a copy of the source outside the
checkout, against the tests of `state::`: twelve changes, six to the
condition on forwarding and six that add a notification to the prototype's
path. Each fails at least one test (`deviations.md`, W09-12).

The gates pass at each of the four commits of code and tests; 1,099 tests
pass in the library at the last (1,093 before: eight more in
`cip_message.rs`, two fewer in `drop_cause.rs`), and the six of the pin
with their recorded digests.

## Addendum 14 — 2026-12-06 (the check of the WP09 fixes: F81–F85)

Numbered in the lane that built WP09, like addendum 13.

The check of the fixes for F74–F80 made five findings: the blocker and the
first major of the review, which are one finding (F74), only partly
resolved; one new major, introduced by the fix; and three lesser ones.
Each was checked against the code, DESIGN 14.1 and 14.3, appendix D 3.2
and ADR 0058, and reproduced by a test before anything was changed. All
five are confirmed. None is closed in the code of the message path: F81
and F82 are what forwarding by the store's record means until WP31, and
are now stated as limits with their tests; F83 and F85 are corrections of
text; F84 adds an event to the operator's log. The record is
`deviations.md`, W09-9 (limits 3 to 5) and W09-13, and ADR 0058.

- **F81 (CRITICAL, inconsistency with the CIP; residue of F74)** — the
  loop is closed, and a bounded form of the same defect is left that the
  texts of the fix denied. A message the store recorded and has since let
  go of is a first content again; whenever the store can record it on
  arrival it is accepted, delivered and forwarded, and so at every node
  that let go of it: one copy sent by a linked peer that holds no key is
  delivered at every node and crosses every link again. The cause the
  check gave is confirmed: a replayed body gets the expiry of the epoch it
  arrives in, so after a change of epoch the topic's share (the body that
  expires first in the largest stream) takes an older body of its stream
  in its place. Reproduced as the check ran it: four nodes with every
  pair linked, store and stream bound at the smallest value, bodies of
  40,000 bytes, publisher 5's sequence numbers 0 and 1 and one body each
  of publishers 1 and 2, so that the share takes sequence number 0
  everywhere. Replayed in the same epoch: copies per round 1, one
  delivery. In each of three later epochs: sequence number 0 gives 1, 3, 6
  with four deliveries, sequence number 1, which it displaced, gives the
  same, and a second replay of sequence number 0 gives 1. **Also found**:
  a change of epoch is not needed. Within an epoch the replay is recorded
  once another stream of the topic has outgrown its own, at the cost of a
  body of that stream. Both need a topic at its share, 512 MiB divided by
  the subscribed topics under the default settings. Three sentences said
  otherwise: W09-9, limit 1 ("reaches the nodes it sends to itself"); the
  note on WP31 ("so nothing the store forgets circulates"); F74 above
  ("one delivery for each copy the sender itself sends"). **Resolution**:
  not closed, stated. The acceptance point in this form cannot tell a
  message it accepted and forgot from one it never saw, and a message the
  store can record is one the CIP has delivered and forwarded; refusing
  it needs a record of accepted positions that outlives the body, which
  is the tracker. It is limit 4 of W09-9, in the note on WP31, in ADR
  0058 and in the module's documentation; the three sentences are
  corrected, F74's in place;
  `until_positions_are_tracked_a_forgotten_message_crosses_the_mesh_again_in_a_later_epoch`
  and
  `until_positions_are_tracked_a_forgotten_message_is_forwarded_again_once_another_stream_is_larger`
  assert it, and T111 carries the tests that turn them round.
- **F82 (HIGH, inconsistency with the design; introduced by the fix of
  F74)** — the condition on forwarding makes the dissemination of new
  messages depend on the store's capacity. A topic over its share loses a
  body of its largest stream, so a new message that is alone in its
  stream is evicted in its own insertion when no other stream of the topic
  is larger, the lowest publisher key losing among equals; it is then
  delivered and sent on no link, at every node in the same state, the
  publisher's own included. Reproduced as the check ran it: store and
  stream bound at 131,584 bytes, one topic, publishers 1 and 2 holding one
  body of 60,000 bytes each. Publisher 4's sequence numbers 0 to 3 at
  60,001 bytes, and the node's own publications at 0 to 2, are answered
  `Ok` with a delivery and no send; among equal sizes the publisher with
  the lowest key of the three is the one not forwarded (the check's "3 and
  5 never, 0 and 4 forwarded" agrees with the order of the test keys, 1 <
  5 < 3 < 2 < 4 < 0, over a store that changes as it goes; the test takes
  two holders from the middle of that order and a newcomer from either
  side);
  between four nodes that are all linked, publisher 5's sequence numbers 0
  to 2 give one copy and one delivery each. These messages are below both
  byte bounds and at the head of their stream. Before the fix they were
  forwarded, and circulated like any message no node records: with the
  condition removed these tests fail on the copies per round. In the
  design's final form they are forwarded (appendix D 3.2, step 8) and the
  returning copy is refused by the tracker. Under the default settings and
  one topic it takes at least 8,160 other streams of one largest message
  each to stop a largest message, more for a smaller one, fewer as the
  share shrinks; on an open topic, enough registered identities stop a
  chosen publisher at the nodes whose stores they fill. W09-9 listed the
  case as "evicted with the rest of its slot" and called the replay below
  a full stream "the case that matters". **Resolution**: not closed,
  stated. The three ways to close it here were weighed and none taken
  (W09-13): forwarding what the store does not record is the loop of F74;
  exempting the body just inserted from the share is an alternative ADR
  0058 rejected, and lets one new stream push out a topic's other
  publishers; sending only the node's own unrecorded publications ends,
  and reaches the neighbours and no further where the stores are alike. It
  is limit 5 of W09-9, with three tests, in the notes on WP31 and WP26 and
  in ADR 0058. The note on WP31 said the condition on forwarding "may stay
  as it is" with the tracker; it cannot, and the note says what has to
  replace it and what has to keep holding when the tracker forgets.
- **F83 (MEDIUM, docs)** — the note on WP26 added with the fixes said
  that, with sequence numbers taken from the cursor, an unforwarded
  publication "needs a body larger than the stream bound or the topic's
  share". F82 is such a publication with a body below both. WP26 would
  have built the meaning of `forwarded_to: 0` on that. **Resolution**: the
  note is corrected and says that `forwarded_to: 0` with links up is an
  answer an ordinary publication can get until WP31; T095 has a test of
  it as an addition.
- **F84 (MEDIUM, underspecification)** — a message that is accepted and
  not forwarded left no trace: `record_and_fanout` returned `Ok` and
  logged nothing on that branch, and `publish_message` answered `Ok`.
  **Resolution**: the operator's half. The branch logs
  `publication_not_sent` (a warning) for a publication made at the node
  and `message_not_forwarded` (at the level of a drop) for a peer's
  delivery, with the topic, the publisher and the sequence number; no
  test reads a log. The caller's half is not built: `Node::publish`
  returns nothing for any publication, dropped or accepted, and the
  answer that carries `forwarded_to` is WP26's (DESIGN 8.4).
- **F85 (LOW, docs)** — W09-9, limit 3, and F75 above named the stream
  bound as what empties a slot and priced each further pair at about the
  stream bound in the publisher's own accepted bytes. The check read in
  the code, and did not run, that the topic's share empties a slot too,
  with other publishers' traffic. Confirmed by a test: the pair's stream
  being the largest of a topic at its share, five other publishers'
  bodies take both of its bodies, and a third and a fourth content are
  then accepted, forwarded and reported as a new pair, for two signatures.
  **Resolution**: limit 3 names either bound and both costs, F75's
  sentence is corrected in place, and
  `until_positions_are_tracked_the_ceiling_ends_when_other_publishers_fill_the_topic`
  asserts it for WP31 to turn round.

Shown to fail, one change at a time in a copy of the source outside the
checkout, against the tests of `state::tests::cip_message`: nine changes,
five to the condition on forwarding, three to what a topic over its share
loses, one to the epoch the store is given.
Each of the six new tests fails under at least two of them
(`deviations.md`, W09-13).

The gates pass at each of the two commits of tests and code; 1,105 tests
pass in the library (1,099 before: six more in `cip_message.rs`), and the
six of the pin with their recorded digests.

## Addendum 15 — 2026-12-06 (WP19 review findings F86–F92)

Numbered in the lane that built WP19, from the last number this lane's
ledger holds, like addenda 13 and 14.

The review of WP19 made eight findings: three majors, which say one thing
and a second, and five minors; they are seven. Each was checked against the
code, DESIGN 5.1, 8.1, 8.2, 12 and 13.3, appendix C 2.3.2 and ADR 0055, and
measured or reproduced by a test before anything was changed. All seven are
confirmed. None is a fault a peer could reach: the module has no caller,
and what a peer's bytes can make the decoder allocate was bounded by the
input and a constant at the reviewed commit. F86 and F87 are a wrong figure
and a missing bound in the tests and the record; F88 and F92 change the
code; F89 and F90 are a test and a comment; F91 is recorded and left to
the packages that give the conversion its caller. The record is ADR 0055,
"What the review of the package changed".

- **F86 (HIGH, test coverage and inconsistency; reported three times)** —
  the bound the package asserts in place of the plan's "never allocate more
  than the input length" was the input and 17 bytes in one request. It is
  18. Measured with the counting allocator of the test: a published
  message with sequence number 0, timestamp 0 and an empty payload is 174
  bytes and its largest request 192; with all three at 23, 197 and 215;
  with a payload of 24 bytes the excess is 17, and it falls by one for
  each byte a head grows. The cause: `cip::message::encode_cbor` reserves
  the 192 bytes around a payload at their widest for every message, the
  shortest message has 172, and the two bytes of the envelope are not
  encoded again. The comment on the constant described exactly this
  arithmetic and wrote 17 under it. The tests passed because they did not
  reach the case: the fixed messages had a sequence number of 42 and a
  timestamp of nine bytes, and the property drew both integers from all
  of `u64`. The same figure stood in ADR 0055, in T070 and in the message
  of commit `0b6c5d7`. **Resolution**: the constant is taken from
  `MAX_ENCODED_LEN − MAX_PAYLOAD_LEN` and the length of the shortest
  message, and held at 18 by a test; the shortest message with payloads of
  0, 5 and 23 bytes and the message with all three values at 23 are fixed
  cases that assert the excess exactly, with the cases where it is 17, 16
  and −2; the property draws the sequence number, the timestamp and the
  epoch over the five widths of a head and payloads over three. With the
  old figure three of the eleven tests fail on every run, and the property
  in about one run in three (corrected in place: "five of the eleven, the
  property among them" stood here until the check of the fixes, F93 and
  F94 in addendum 16). ADR 0055 and T070 are corrected.
- **F87 (HIGH, test coverage; part of the third report of F86)** — the one
  assertion made for every result, the input and the reserve, is false for
  a short input that the CIP decoder refuses for an item's type: `82 00 87
  00` and `82 00 87 5f` cost one request for the text of the CBOR
  library's error, more than 4 + 18 bytes. The property could reach such
  an input only by drawing kind 0, then `87`, then fewer than thirteen
  bytes, so it passed, and could have failed on a correct tree.
  **Resolution**: the bound for every result is the larger of the input
  and the reserve, and the 32 bytes of the text; each arm then asserts its
  own. The two inputs are fixed cases, with a message that is whole but
  for the type of its last item (the text does not grow with the input)
  and truncations, which cost nothing; the property has a branch for `82
  00 87` and up to fifteen bytes of any kind. Without the second bound the
  property fails.
- **F88 (MEDIUM, inconsistency with the design)** — a payload over the
  limit was `TooLarge` only while the whole body was within 65,728 bytes.
  Measured: 65,537 bytes of payload behind two integers of one byte is
  `TooLarge`, behind two of nine bytes `BadType`; with integers of one
  byte 65,552 is `TooLarge` and 65,553 `BadType`. The cause:
  `cip::message::decode_cbor` refuses an input longer than
  `MAX_ENCODED_LEN` as malformed before it reads it. Appendix C 2.3.2 rule
  4 and ADR 0055 say `TooLarge`; the two tests that held it used a
  sequence number and a timestamp of 0. **Resolution**: the answer is made
  uniform. `DecodedMessage::decode_body` answers a body longer than
  `MAX_ENCODED_LEN` with `TooLarge { field: "message", limit: 65,728 }`
  before the CIP decoder is called; a payload over the limit is then
  `TooLarge` at every length, with the field `payload` where the decoder
  reaches it. Any other body over that length has the same answer. Two
  unit tests hold both sides of the boundary and the largest message with
  a byte behind it; they failed before the change.
- **F89 (LOW, test coverage)** — in the test of an accepted message
  `assert!(usage.total >= len)` stood under "the payload itself is copied
  once"; it cannot fail for any decoder that encodes once, and the name
  said "no more than its own bytes" beside an allowance of four requests
  of the input and the reserve. **Resolution**: the measurement is
  compared as a whole with what the lengths give (three requests and one
  for a payload that is not empty; the largest 192 and the payload; the
  sum twice that, the payload and the body), for ten payload lengths at
  three widths of the integers, and for every accepted message of the
  property. The test is two, named for what they assert. With a second
  copy of the payload in the CIP decoder they fail.
- **F90 (LOW, constitution)** — a documentation comment on a test named
  the design's appendix by file and section. **Resolution**: an ordinary
  comment.
- **F91 (MEDIUM, underspecification)** — `from_wire` parses the publisher
  key of every published message, about 8 µs of work on the curve, before
  any check of the core: before the link is looked up (DESIGN 8.1, step
  0) and before the duplicate fast path (8.2), which exists so that a
  repeated copy costs no such work. Measured again here in a release
  build: `decode` 0.2 to 0.3 µs, `parse_public_key` 7.7 µs,
  `Ed25519Verifier::verify` 48 to 52 µs. **Resolution**: not changed,
  recorded. DESIGN 5.1 names wire frames among the places where
  `parse_public_key` is the only way bytes become a publisher key, and
  DESIGN 13.3 makes a failure of `from_wire` a violation of the session,
  so the parse belongs where the frame is read; leaving the key unparsed,
  as the review's first proposal has it, would follow appendix A against
  DESIGN.md. The data limit of a session bounds the cost at about 2 ms a
  second for each session. ADR 0055 has the figures and the order for
  WP21 and WP22.
- **F92 (MEDIUM, inconsistency)** — `to_wire` looked at the length of a
  key only, so for 32 bytes that are not a key, and for the mock key of an
  alias of 25 bytes, it built a message that the peer's `from_wire`
  refuses with `BadValue`, a violation that closes the session and cools
  the sender off; the module and ADR 0055 said a mock key has no
  encoding, and the property defined a value of the CIP profile by the
  length. No path of the core hands over such a message today.
  **Resolution**: for the emitter of a link message the conversion asks
  `parse_public_key`, and the answer is `NotEncodable`; a property holds
  that a link message has an encoding exactly when its emitter is a valid
  key, its topic an identifier and its signature 64 bytes, and that what
  has one is accepted back. For the publisher the length stays the only
  check: the core verifies before it hands a message to a network, the
  verifier parses the key, and a second parse for every copy sent would
  cost a sixth of a verification each. The module, ADR 0055 and the
  property say so, and a test holds that such a message is written and
  that the peer refuses it.

Shown to fail, one change at a time in a copy of the source outside the
checkout, against the tests of `wire` and `tests/wire_allocation.rs`:
eight changes to the code (four to the check of a body's length, the
emitter checked for its length only, a second copy of the payload in the
CIP decoder, the CIP encoder's reserve one byte larger, the buffer of the
envelope's comparison 19 bytes larger), each failing at least two tests;
and two to the tests: no bound for the text of an error, which fails the
property, and the reserve at 17, which fails three fixed tests and, as the
tests then stood, the property in one run of three (corrected in place;
F93).

The gates pass at each of the four commits of code and tests, each checked
in a copy of its tree before it was made; 1,170 tests pass in the library
(1,164 before: two more in `wire` for the body's length and four in
`wire::convert` for the keys on the way out), the 11 of
`tests/wire_allocation.rs` (7 before), and the six of the pin with their
recorded digests.

## Addendum 16 — 2026-12-06 (the check of the WP19 fixes: F93–F95)

Numbered in the lane that built WP19, like addendum 15.

The check of the fixes for F86–F92 made three findings, all minor: a
figure in the record of the fixes, the strength of the property, and two
summary sentences. Each was checked against the code and measured in a
copy of the source outside the checkout before anything was changed. All
three are confirmed. None is in the code of the decoder, which is
unchanged.

- **F93 (LOW, record; introduced with the fixes)** — ADR 0055 and F86
  above said, as measured, that with the reserve at 17 five of the eleven
  tests of `tests/wire_allocation.rs` fail, the property among them. Not
  so. Measured in 200 runs of the tests as they stood, with `const
  RESERVE: usize = 17`: three fail on every run
  (`the_reserve_is_what_the_shortest_message_leaves_of_the_widest`,
  `an_accepted_message_costs_its_bytes_three_times_and_its_payload_once`,
  `the_shortest_message_is_where_a_request_exceeds_the_input_most`), and
  the property in 64 runs; the check counted 8 of 40. Only four of the
  eleven can fail on that constant: the fifth that uses it,
  `a_refusal_by_the_cip_decoder_costs_at_most_the_text_of_an_error`,
  asserts that the text is larger than the input and the reserve, and a
  smaller reserve leaves that true. It is the kind of defect F86 was, a
  figure written down and not measured, in the record of its own fix.
  **Resolution**: the three sentences are corrected in place, in F86, in
  the paragraph under F92 and in ADR 0055, each saying what stood there.
  The other figure of that paragraph was measured again and holds: without
  the bound for the text of an error the property fails, in 200 runs of
  200.
- **F94 (LOW, test coverage)** — the property could draw the message in
  which a request exceeds the input most, and seldom did. The sequence
  number and the timestamp were below 24 in one draw of five each and the
  payload's length in three of nine, so one published message in 75 had all
  three heads in one byte, and it had to reach the decoder as it was or
  with a byte of content changed: less than one case in a run of 256. With
  the reserve at 17 the property passed 136 runs of 200, which is about one
  such case in 660. The fixed tests held the constant on every run, so what
  F86 found was covered; the property, which the fix said draws the
  extreme, held it one run in three. **Resolution**: published messages
  with both integers and the payload's length below 24 are drawn on their
  own, with a weight of two beside three each for link messages and
  published messages of any width. With the reserve at 17 the property
  fails, in 400 runs of 400; unchanged it passed 300 runs of 300.
- **F95 (LOW, docs; the sentence of ADR 0055 is older than the fixes)** —
  the comment at the head of `tests/wire_allocation.rs` said that "what the
  envelope or the body of a link message refuses costs nothing", and ADR
  0055 that "an input refused by the envelope or by the link body costs
  nothing". A link message in another form than its encoding is read
  without a request, encoded to be compared, and refused as
  `NonCanonical`: one request of the body's length. Reproduced: 140 bytes
  with the epoch written as `18 07`, one request of 138. The ADR's list
  also left out the published message in another form, which costs the
  one encoding the CIP decoder makes, 192 bytes and the payload; the input
  is at least a byte longer than the shortest, so that is the input and 17
  bytes at most. Reproduced with the sequence number 0 written as `18 00`
  and payloads of 0, 5, 23 and 1,000 bytes. The property's arm for
  `NonCanonical` (at most one request, of at most the input and the
  reserve) and the ADR's statement of what holds were right.
  **Resolution**: the comment and the list say it, and
  `a_message_in_another_form_than_its_encoding_costs_that_encoding`
  asserts the three cases exactly: the link message, the published
  message, and a header in another form, which is refused before the body
  is looked at and costs nothing.

Shown to fail, one change at a time in a copy of the source outside the
checkout, against `tests/wire_allocation.rs`: the reserve at 17 fails
five of the twelve tests, the property and the new test among them, on
every one of 400 runs; the CIP encoder's reserve one byte larger fails
four, the new test among them; the buffer of the envelope's comparison one
byte larger fails five, the new test among them.

The gates pass at the commit of the test and at the commit of the record;
the library's tests are unchanged, the allocation test has 12 (11 before),
and the six of the pin pass with their recorded digests.

## Addendum 17 — 2026-12-06 (WP12 review findings F96–F98)

WP12 was built beside WP09 and WP19, in another lane, and its review
numbered these findings F74 to F76 and this addendum 13: the commits of
that lane use those numbers. They are F96 to F98 and addendum 17 since the
merge of the lanes, each finding twenty-two higher and each addendum four,
so that a number names one finding.

The review of WP12 made three findings, all minor. Each was checked
against the code, the design and the CIP. All three are confirmed and
resolved. No function of the package answers differently than before: the
changes are to one test, to one comment and to the record. The package has
no ADR; the record of its decisions is `deviations.md`, W12-1 to W12-5.

- **F96 (LOW, a decision left open for the next package)** —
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
- **F97 (LOW, a test that cannot fail)** — the property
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
- **F98 (LOW, a citation the CIP does not bear)** — the documentation of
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

## Addendum 18 — 2026-12-06 (WP13 review findings F99–F111)

WP13 was built in the same lane as WP12, and its review numbered these
findings F77 to F89 and this addendum 14: the commits of that lane use
those numbers. They are F99 to F111 and addendum 18 since the merge of the
lanes, each finding twenty-two higher.

The review of WP13 made seventeen findings, two of them major. Several say
the same thing, and they are thirteen. Each was checked against the code,
DESIGN 11.3 to 11.5, `docs/contract-requirements.md` and the CIP ("Identity
and keys", "The node registry", "The topic registry", "Lifecycle and the
registration cutoff"). All thirteen are confirmed, F111 in part, and all are
resolved. Four change what the registry index answers: F106, F107, F108 and
F109. They are corrections to DESIGN 11.3, recorded in ADR 0054 as
differences 19 to 22. Nothing reads a chain yet, so no node behaved
differently for them. The record of the decisions is ADR 0054, which is
amended.

Single changes were tried in a copy of the crate outside the checkout,
with a target directory of its own; the copy is deleted.

- **F99 (MEDIUM, reported once as major and once as minor; test coverage,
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
- **F100 (LOW, test coverage; reported twice)** — `replace` removes a
  parameter output held under a reference that is given again as an
  entry, and nothing held that; the other direction had a test. Without
  the removal the entry could never be spent, since `spend` stops at the
  parameter output. **Resolution**:
  `an_entry_under_a_reference_given_twice_leaves_no_parameter_output_there`.
- **F101 (LOW, test coverage; reported three times)** — two behaviours of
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
- **F102 (LOW, a test that cannot fail for what it names)** —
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
- **F103 (LOW, underspecification)** — `MemoryChain` took the trait's
  default for `ensure_block_after`, so the call left no trace, and PLAN's
  test for WP17 ("`ensure_block_after` is called once the wall clock is
  past the cutoff") could not be written against it. DESIGN 11.5 calls it
  "the same model" as the devnet chain, which appends a tick; the
  difference was not in ADR 0054. **Resolution**: `MemoryChain` keeps the
  slot of every call (`block_requests()`) and makes no block, since its
  blocks are scripted by the test that holds it. ADR 0054, difference 17;
  the notes on WP16 and WP17.
- **F104 (LOW, inconsistency with the CIP; docs)** — requirement T3 of
  `docs/contract-requirements.md` said `ends_at` "is not changed
  afterwards". The CIP lets the owner move the end later or cancel it with
  notice ("Ending the topic", rule 5), and appendix B, R-B3, applies the
  notice to all three. **Resolution**: T3 is worded as P4 is: set, moved
  later or cleared only with notice, for a move of both epochs, never
  brought forward.
- **F105 (LOW, test coverage)** — every `build_snapshot` test gave every
  topic the retention 3, so a snapshot with a fixed retention passed.
  **Resolution**: the two topics of
  `a_view_becomes_the_snapshot_of_its_entries` have retentions 3 and 7.
- **F106 (MEDIUM, reported as major; inconsistency with the CIP, and a gap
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
- **F107 (LOW, robustness against a planted output)** — when a transaction
  spent two node outputs with one key, the continuation took its place
  and the operator's authorisation from the first in precedence, valid or
  not. An unsigned copy of a registration, paid to the registry ahead of
  it, was that first, and an operator who spent both lost the entry. For
  topics the same merge lost the topic for good. **Resolution**: the
  first in precedence among the valid ones is continued, and the first of
  all if none was valid; it gives no earlier place than continuing the
  valid output alone. For topics the case is gone with F108. Tests first:
  `a_continuation_of_two_outputs_continues_the_earlier_registered_that_was_valid`
  (which also holds the place, by a rival registered in between) and
  `a_continuation_of_two_outputs_that_were_no_entries_continues_the_earlier`.
  ADR 0054, difference 19; contract requirement C2.
- **F108 (LOW, an unbounded index at an attacker's choice)** — the index
  held every output at a registry whose datum decodes. A topic output
  whose identifier was not derived can never be an entry and neither can
  what continues it, yet each was held until spent and made `apply`
  report the real topic's policy again. **Resolution**: such an output is
  read as nothing and counted in `unread()`. A transaction that spends it
  spends nothing of the registry, so an output with its identifier is
  held to the derivation. The view differs from the design's rule in two
  cases, both of a copy planted before the topic was created (the second
  was left out here at first; F112): a creating transaction that also
  spends the copy now creates the topic, and a transaction that spends
  an output of the topic with the copy now continues that output, which
  is the topic case of F107. Node outputs that are no entries are
  still held, because a continuation can make an entry of one;
  `node_outputs()` gives their number for a status view, and the note on
  WP17 says that the index is cloned with them. ADR 0054, differences 9
  and 21.
- **F109 (LOW, a report that fails open)** — `Applied::policies` left out
  a touched topic that had no entry after the transaction. An entry spent
  after an epoch's cutoff with nothing valid in its place was passed over
  in silence, and the epoch would have kept its snapshot's publishers.
  **Resolution**: each touched topic is listed with `Some(policy)` or
  `None`. What the follower observes for `None` is WP17's; the note on
  that group gives a restricted policy with no keys as the reading that
  does not fail open. ADR 0054, difference 22.
- **F110 (NIT, work done before a cheap test)** — on a deployment with a
  token the datum of every output at the parameter script was decoded
  before the token was looked for. **Resolution**: the token test comes
  first. No test outcome changes.
- **F111 (LOW, docs) — confirmed in part** — ADR 0054 did not say that a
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
each failed one: the five of the review (F99, F100, the two of F101, F105),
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

## Addendum 19 — 2026-12-06 (the check of the WP13 fixes: F112–F113)

Numbered F90 and F91, and addendum 15, in the lane that built WP13: the
commits of that lane use those numbers. They are F112 and F113 and
addendum 19 since the merge of the lanes, each finding twenty-two higher.

The check of the fixes for F99–F111 made two findings, both of the
records and not of the code. Each was checked against the code, DESIGN
11.3, appendix E 7.2 and the CIP ("Lifecycle and the registration
cutoff", steps 2 to 4). Both are confirmed and resolved. No rule of the
reader changes.

- **F112 (MINOR, docs; a record that said more than is so)** — ADR 0054,
  difference 21, said that the topic rule as built and the rule of DESIGN
  11.3 agree "in every other case" than a creating transaction that also
  spends a planted copy, and F108 above called that "the one case". There
  is a second, which F107 names: a transaction that spends an output of a
  topic together with an underived copy paid to the registry before the
  topic was created. Under DESIGN 11.3, step 1, the copy is the smallest
  lineage root among those spent, the new output takes its place and its
  flag, and the topic is left without that output: without an entry, if
  it had one output. As built the copy is not held and the new output
  continues the topic's. Checked: the code is right and the change is
  for the better; the two sentences said too much. A copy paid after the
  topic was created stands behind every output of the topic and took
  nothing from one under either rule, so the two cases are all.
  **Resolution**: difference 21 and F108 name both cases and say why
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
- **F113 (MINOR, docs; a gap in the contract requirements that the
  wording for F106 rests on, and that was there before it)** — rule N as
  amended for F106 leaves every withdrawing state after registration to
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

## Addendum 20 — 2026-12-06 (WP16 review findings F114–F120)

WP16 was built in the same lane as WP12 and WP13, and its review numbered
these findings F92 to F98 and this addendum 16: the commits of that lane
use those numbers. They are F114 to F120 and addendum 20 since the merge
of the lanes, each finding twenty-two higher.

The review of WP16 made nine findings, which are seven: two were each
reported twice. Each was checked against the code, DESIGN 11.5, appendix
B 2.7 and the constitution. All seven are confirmed and all are resolved.
Three change what the file chain does: F114, F115 and F117. The chain is
read by no node yet, so no node behaved differently for them. The
package has no ADR; the record of the decisions is `deviations.md`,
W16-5 to W16-7 and W16-10.

Single changes were tried in a copy of the crate outside the checkout,
with a target directory of its own; the copy is deleted.

- **F114 (MAJOR, reported twice; a lock that two writers could hold)** — a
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
- **F115 (MINOR; the lock of another writer removed)** — a writer let go
  by removing whatever was at the lock's path. A writer whose lock had
  been taken for left behind so removed the next writer's lock, and a
  third writer could come in. Checked: confirmed; the reviewer's probe
  is now `a_writer_removes_no_lock_but_its_own`. **Resolution**: a lock
  file holds a token of its writer (the process, a count within it, the
  time), and a writer removes the lock file only if it still holds that
  token. To read the token and to remove the file are again two steps;
  what is left is the instant between them, for a writer already held
  up for ten seconds, and W16-6 and the module say so.
- **F116 (MINOR, reported twice; tests whose outcome rested on real time,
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
- **F117 (MINOR; `init` that could leave half a devnet)** — `genesis.toml`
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
- **F118 (MINOR; a claim no test held)** — that each line is written
  whole when the lock orders nobody rested on "one `write_all`", and the
  only test with several writers ran under a working lock, where an
  append in two writes also leaves whole lines. Checked: confirmed; the
  change passed all tests. **Resolution**:
  `writers_the_lock_does_not_order_still_write_whole_lines`, in which
  every lock file is taken for left behind at once. It fails under the
  change in every run made. It allows a line with nothing in it between
  records: a writer that reads the log while another's line is half
  written ends that line itself, as it would an unfinished one.
- **F119 (MINOR, docs, reported twice)** — W16-10 described the pinned
  transaction as having three outputs and two signers. It has two
  outputs, one with a token and a datum and one with neither, and one
  signer; a reviewer recomputed the identifier and the block hash from
  the code's vector and both are the pinned ones. **Resolution**: the
  sentence is corrected.
- **F120 (MINOR, docs)** — W16-5 cited ADR 0054, difference 16, for a
  repeated identifier taking no effect on `MemoryChain`; that is
  difference 13. And that `block_at` and `transactions` answer
  `ChainError::Unavailable` above the tip was in no entry, while the
  note for WP17 in `tasks.md` cited W16-1 for it. **Resolution**: the
  citation is corrected; W16-5 states the answers above the tip, with
  ADR 0054, difference 15, and the note for WP17 cites it.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1266 tests pass in the library (1254 before), and the
six of the pin with their recorded digests.

## Addendum 21 — 2026-12-06 (the check of the WP16 fixes: F121–F122)

Numbered F99 and F100, and addendum 17, in the lane that built WP16: the
commits of that lane use those numbers. They are F121 and F122 and
addendum 21 since the merge of the lanes, each finding twenty-two higher.

The check of the fixes for F114–F120 made two findings, one of a rule that
no test held and one of the module's documentation. Each was checked
against the code and DESIGN 11.5. Both are confirmed and resolved. No
code of the file chain changes.

- **F121 (MINOR; a rule no test held)** — a writer that has its turn at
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
- **F122 (MINOR, docs)** — the head of the module's documentation said
  that the directory has two files and two more that are there only for
  a moment. Since F117 `init` writes the genesis under
  `genesis.toml.<process>-<count>.new` before it names it, which was
  said in the documentation of `init` and in W16-7 only. Checked:
  confirmed. **Resolution**: the list has the file, as the third that is
  there only for a moment, and says where to read what a stopped process
  leaves of each.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1267 tests pass in the library (1266 before), and the
six of the pin with their recorded digests.

## Addendum 22 — 2026-12-06 (WP14 review findings F123–F130)

The review of WP14 made nine findings, one of them major. Two say the same
thing, and they are eight. Each was checked against the code, DESIGN 6.4,
7.2 and 9, the constitution and the CIP ("Link establishment"). All eight
are confirmed and all are resolved. One changes what a state does: F130,
in `into_cip`, on a state no caller builds. The record of the decisions is
ADR 0052, which is amended.

Single changes were tried in a copy of the crate outside the checkout,
with a target directory of its own; the copy is deleted.

- **F123 (MINOR, docs and test coverage; reported twice)** — ADR 0052,
  "Phases", said that a node in no epoch "drops every link message without
  an answer and without a report". It does not. The checks of a link
  message keep the order of DESIGN 7.2 and of the CIP, whose order "is
  normative because it determines what a refusal reveals": the emitter
  (1a) and the signature (1c) come before the epoch (2), and a failure of
  either is reported with `Effect::Misbehaved` in every phase, also before
  the first install. Only a message that passes both is dropped at check
  2 unreported. The module documentation of `src/state/epoch.rs` and of
  `src/state/link.rs` had it right, and no test held either behaviour for
  a node in no epoch but the one of a valid Request. Checked: confirmed by
  reading `link::handle`. **Resolution**: the sentence of the ADR is
  corrected and says who builds on it (`Stopped`, and the transport, which
  closes the session of a reported peer). Test:
  `a_node_in_no_epoch_reports_a_forwarded_message_and_a_bad_signature`,
  for each of the four actions, with the validly signed message as the
  control. It fails with the epoch looked at before check 1a, and with a
  failure of 1a not reported by a node in no epoch. No code changed.
- **F124 (MINOR, dead code)** — `handle_epoch` cleared the admitted peers,
  the refused dials and the node's own selections "of the CIP profile".
  Since this package `Event::Epoch` reaches the function in `Streams` mode
  only, which is the prototype profile, and the three sets are written in
  the CIP profile only (`src/state/link.rs` and the dial pass under
  `cip`). The statements were the interim of WP07 ("the epoch change that
  clears the two sets is `Event::Epoch` until WP14") and did nothing.
  Checked: confirmed; every write of the three sets was looked up.
  **Resolution**: the three statements and their comment are removed, the
  prototype's own counter is still cleared, and the function says where
  the CIP profile's epoch changes. The pin passes with its recorded
  digests.
- **F125 (MINOR, docs)** — the documentation of the field `synced` and of
  `is_synced` described the registry streams only, while a state of the
  CIP profile ignores `Synced` and is made ready by its first install.
  Checked: confirmed. **Resolution**: both say so.
- **F126 (MINOR, constitution: transitions that can be read from the
  log)** — three decisions of the engine left no record where their
  neighbours do: inputs kept as a prepared epoch, inputs that take the
  place of the ones kept for an index, and prepared epochs let go by the
  install of a later one. `epoch_installed` had no digest, so after the
  reader rebuilt an epoch the log did not say which of two snapshots for
  an index the node was in. Checked: confirmed. **Resolution**:
  `epoch_prepared` (index, first slot, snapshot digest, whether it
  replaced kept inputs), `epoch_inputs_dropped` with the cause
  `superseded` for each prepared epoch an install skips, and the snapshot
  digest in `epoch_installed`. ADR 0052, "Prepared epochs", lists the
  records. No test reads them.
- **F127 (MAJOR, a test that cannot fail for what it names)** — the plan's
  test "no dialling when idle", `an_idle_node_dials_nobody`, ran on a
  state with no subscription and no member, where the dial strategy has
  nobody to pick whatever guards the pass. The reviewer removed the guard
  of `handle_heartbeat` for a node in no epoch, alone and together with
  the question `advance` asks before a pass, and every test passed; with
  `epoch_context` always present six tests failed and this one was not
  among them. ADR 0052 and T054 named two single changes that pass every
  test, and the guard of the dial pass was a third they did not name.
  Checked: confirmed. A state in no epoch that an event can reach has
  nobody to dial, so the test has to write one. And the guard is not
  needed for what such a state sends: `control_message` builds no request
  without an epoch. What the guard alone prevents is that a pass
  remembers a pick it does not ask, a link held or a peer that refused,
  as a selection of an epoch the node is not in. **Resolution**: the test
  starts from a state in no epoch that is ready, subscribed and knows
  three members, holds a link with one and was refused by another
  (`idle_with_members`, written field by field as the message tests write
  theirs), and first shows that the node's selection picks all three. A
  heartbeat and a tick, sixty times each, send nothing, begin no dial and
  remember no pick, and only the clock's slot changes (`with_clock_at` on
  the fixtures' snapshot, in place of a second state that is ticked).
  Under the change the reviewer named: without the guard of the dial pass
  the test fails, alone and together with the question of `advance`; with
  `epoch_context` always present it fails at the first heartbeat; without
  the question of `advance` alone every test passes, which is the first of
  the two changes the record named, and its reason there now names the
  guard of the pass. Both guards are kept. ADR 0052, "Tests" and "Where the design documents differ", and
  the note on WP15 in `tasks.md`: `Stopped` keeps subscriptions, members
  and readiness, and its test of the dial pass can start from this one.
- **F128 (MINOR, test coverage)** —
  `of_two_prepared_epochs_that_have_started_the_later_is_installed` said
  in its comment that the earlier epoch is let go and asserted nothing
  between the install of the later one and the first slot of the next.
  With the earlier prepared epochs kept, only the property failed.
  Checked: confirmed. **Resolution**: one more tick in the installed
  epoch, after which the node is still in it and the dial pass due at
  that slot asks the members of that epoch. With the earlier epochs kept
  the unit test now fails beside the property.
- **F129 (MINOR, a test that restates another)** —
  `randomness_of_no_bytes_is_not_a_value` stood for the plan's "empty η"
  test, called `EpochRandomness::from_bytes` only, and repeated
  `randomness_rejects_zero_and_sixty_five_bytes` in
  `src/epoch/context.rs`; no change to the engine could fail it. The
  deviation it stood for is sound: the two constructors of the type give
  8 bytes or 1 to 64, so randomness of no bytes cannot reach the handler.
  Checked: confirmed. **Resolution**: the test is removed; a comment in
  its place, ADR 0052 and T054 name the test beside the type.
  `cip_epoch.rs` has 32 tests.
- **F130 (MINOR, a rule held by convention)** — "a state is never fed by
  both" was stated in `src/state/epoch.rs`, in the documentation of
  `apply` and in ADR 0052, and `into_cip` neither refused nor cleared a
  state the registry streams had fed. Such a state was in the CIP profile
  and in no epoch, and yet ready, subscribed and holding the prototype's
  pending dials; subscriptions given to `NodeState::new` stayed as well.
  No caller does this: the fixtures and the planned `Node::from_parts`
  call `into_cip` on a state just built, and the first install replaces
  all of it. Checked: confirmed by the reviewer's probe. **Resolution**:
  `into_cip` drops the topics, the members, the subscriptions, the links
  in both directions, the admission count and the readiness. Clearing was
  chosen over a new `ProfileError`: the error would be one no operator can
  cause and no caller can act on, and a function that cannot leave the
  state mixed needs no rule beside it. No peer is told of a dropped link.
  The epoch nonce, the recorded deliveries and the prototype's set of seen
  hashes are left: the first is read by nothing in a state that is in no
  epoch and replaced by the first install, and the other two are not what
  the streams feed. This differs from DESIGN 6.4, which lists the three
  things `into_cip` sets, and is recorded in ADR 0052. Test:
  `into_cip_drops_what_the_registry_streams_and_the_prototype_handshake_left`:
  a prototype state fed by the streams that dials one peer and admits
  another enters the profile as the state a fresh one becomes. Each of
  the seven statements left out fails it.

Thirteen single changes and one of two together were run against the 258
tests of `state::tests` built without the experiments feature: the seven
of F130, the two of F123, the one of F128, `epoch_context` always present
(eight tests fail) and the guard of the dial pass removed each fail a
test, and so do the two guards removed together; the question of
`advance` removed alone passes, as recorded. Against handlers of the two
events that do nothing, 28 of the 32 tests of `cip_epoch.rs` fail, and the
four that pass each hold that something does not happen.

Gates after the changes, at each of the round's commits: formatting clean;
clippy clean with all targets and all features; 1437 tests pass in the
library (1436 before: one removed, two added), and the six of the pin
with their recorded digests.

## Addendum 23 — 2026-12-07 (WP17 review findings F131–F140)

WP17 was built beside WP14 and WP15, in another lane, and its review
numbered these findings F123 to F132 and this addendum 22: the commits of
that lane use those numbers. They are F131 to F140 and addendum 23 since
the merge of the lanes, each finding eight higher and each addendum one,
so that a number names one finding.

The review of WP17 made eleven findings, which are ten: one was reported
twice. Each was checked against the code, DESIGN 9.2, 9.5, 9.6 and 11.7,
appendix B 2.9 and the CIP. Nine are confirmed and resolved; of one
(F140) a part is resolved and a part deferred; one (F136) is resolved by
the record, since the branch is not rewritten. Three change what the
follower gives: F131, F138 and F139. The follower is driven by no node
yet (`follower_loop` is WP18's), so no node behaved differently for them.
The package has no ADR of its own; the record is `deviations.md`, W17-1,
W17-7 to W17-9 and W17-13, summarised in ADR 0054 ("The follower").

Single changes were made to `src/chain/follower.rs` one at a time, the
module's tests run against each and the file restored from a copy kept
outside the checkout, since deleted.

- **F131 (MAJOR, reported twice; narrowings that never reached a node in
  the epoch)** — after a deep rollback an epoch given before was given
  again with the narrowings of the chain as it is, inside the `Inputs`
  only. The core drops `Inputs` whose index is at or below its current
  epoch (DESIGN 9.2) and takes narrowings from a `Tip` only (9.6), and
  the follower had dropped the narrowings last given with everything else
  read, so it saw no change and gave no `Tip`, in that poll or later. A
  revocation that only the replacing chain confirms after the cutoff was
  then not applied by a node that ran through the rollback, against the
  CIP's rule that a confirmed revocation makes every recipient refuse new
  messages from the key (topic registry, step 2); a narrowing the new
  chain does not hold stayed and dropped honest publishers. The test
  `after_a_rollback_the_narrowings_are_those_of_the_chain_as_it_is`
  pinned that shape. Checked: confirmed. **Resolution** (`387082e`): the
  narrowings last given for an epoch are kept while the chain is read
  again; when the epoch is given again with others, a `Tip` with the
  narrowings of every epoch followed that has been looked at again since
  the rollback comes after the inputs in the same poll, also when a later
  epoch ends the poll with a source that does not answer. Six tests and the property
  `a_node_in_an_epoch_holds_the_narrowings_of_the_chain_as_it_is`, in
  which a node that takes inputs once and narrowings from `Tip` ends with
  what a follower reading the chain for the first time gives; the test
  that pinned the old shape now expects the `Tip`. Six of these failed
  before the change. W17-8.
- **F132 (MAJOR; the decision of W17-1 held by a tautology)** — the one
  test of W17-1 called the private function that names the status and
  compared its answer with the constant it returns. With the call site
  changed to let the epoch wait in silence every test passed; no chain a
  test can write reaches it. Checked: confirmed. **Resolution**
  (`6718a46`): `FollowerCore` holds the function it makes a snapshot with
  as a private value, set to `build_snapshot` by `new`, and two tests
  through `step` replace it with one that answers either `SnapshotError`:
  the status at two polls, no keys or inputs, the next epoch not looked
  at though its cutoff is final, the epochs given once a snapshot is
  made; and an epoch given before a rollback that has the status and
  `SnapshotDiverged` at every poll. The test of the private function is
  removed. Of the beacon's errors, the one of a beacon's schedule now has
  a test through `step` (F133's commit); `DescriptorMismatch` and
  `MarginBelowFloor` are produced by nothing yet (WP38), and their
  mapping stays held by the table test only. W17-1, W17-7.
- **F133 (MAJOR; the slot the beacon is asked at)** — `beacon.eta(e,
  end)` in place of `start` passed every test: the test of the
  randomness used epochs whose slots all lie in one ledger epoch. Under
  that change an epoch that ends on a ledger epoch boundary takes the
  next ledger epoch's nonce, another topology than every other node's.
  Checked: confirmed. **Resolution** (`67ddd63`):
  `the_randomness_is_that_of_the_slot_the_epoch_starts_at`, the
  reviewer's geometry: epoch 12 from slot 2900 to 3000 is given with the
  nonce of ledger epoch 12, which is asked for, and that of 13 is not.
  W17-7.
- **F134 (MINOR; the nonces kept)** — that the ledger beacon keeps the
  nonces it read, across polls and a deep rollback (ADR 0053; W17-8),
  had no test: a beacon built again at every call passed. Checked:
  confirmed. **Resolution** (`67ddd63`):
  `the_beacon_keeps_the_nonces_it_has_read_also_when_the_chain_is_read_again`.
- **F135 (MINOR; three rules of the deep rollback)** — that the
  parameters read before a rollback are not used after it, that the poll
  goes on to the window after an epoch is let go, and the half of the
  "passed over" rule that applies after a rollback each had no test.
  Checked: confirmed. **Resolution** (`67ddd63`): a test of each. The
  first expected that no epoch given is looked at again on a chain with
  no deployment, which F138 then changed; its successor,
  `after_a_rollback_to_a_chain_with_no_deployment_an_epoch_given_is_measured_where_it_was_read`,
  holds the rule as well: with the parameters kept, a block is asked for
  at a cutoff of the replaced chain and the status for the horizon is not
  given, and the test fails.
- **F136 (MINOR; a code change in a commit typed as tests)** — `463a91c`,
  "test(chain): …", removed the exemption of a horizon at height 0 from
  the comparison of hashes, so that such a follower asks `block_at(0)` at
  every poll. Checked: confirmed. **Resolution**: the branch is not
  rewritten (no rebase or amend in this lane). W17-13 names the commit
  and the change.
- **F137 (MINOR, docs)** — ADR 0054 cited "W17-1 to W17-12" in its status
  line and in "The follower", while the record runs to W17-13 and the
  tests are in W17-13. **Resolution**: the status line cites W17-1 to
  W17-13 and this addendum; "The follower" says that W17-1 to W17-12 have
  the reasons and W17-13 the tests.
- **F138 (MINOR; no epoch looked at again while the horizon has no
  parameters)** — after a rollback to a chain whose parameters cannot be
  read at the horizon, the follower gave `ParameterUnreadable` for the
  epoch after the last given and looked at no epoch again, so
  `SnapshotDiverged` was never said for the running epoch, against
  DESIGN section 17 ("stop if the running epoch diverged"). W17-8 said
  the node stops at the end of its epoch; it also installed and ran an
  epoch prepared from the replaced chain. Checked: confirmed. This
  finding and F135's first test ask for different outputs of one case;
  both are met by reading an epoch given before at the cutoff of its
  snapshot, which needs no schedule from the horizon, while the
  parameters of the replaced chain stay unused. **Resolution**
  (`06daa8c`): with no parameters at the horizon each epoch given before
  is looked at in its order at that cutoff; the wall clock has left it
  once it is past the end it was given with, and such an epoch that
  cannot be read is let go as when there is a schedule; no other epoch
  is looked at; the status for the horizon follows unless an epoch ended
  the pass with its own, and names the epoch after the greatest ever
  given, which stays when that epoch is let go. Three tests, each failing
  before; six single changes each fail one (W17-13). What remains is the
  core's: a prepared epoch that has diverged and has no inputs to take
  its place stays prepared, since the core acts on `SnapshotDiverged`
  for its current epoch only (9.5) and installs a prepared epoch also
  when stopped (9.3); the node enters it and stops at the next poll.
  Recorded under W17-8 "Left open" and in the note for WP38.
- **F139 (MINOR; a divergence said of an epoch that had not diverged)** —
  after a promotion of an announced change (rule P5) the schedule at the
  horizon is anchored at a later epoch and has no start for the epochs
  before. After a deep rollback that left such an epoch's snapshot and
  randomness unchanged, the follower called it `ScheduleInconsistent`,
  said it had diverged and let it go; a node still in it would stop at
  once. Checked: confirmed. **Resolution** (`2e13038`, narrowed by
  `c8b7d7b`): an epoch given before for which the schedule at the
  horizon answers `BeforeAnchor` is read at the cutoff of its snapshot,
  where the parameters have to place it as they did. Any other schedule
  error is a schedule that places the epoch elsewhere and stays a
  divergence. Three tests; the first two failed before `2e13038`, the
  third before `c8b7d7b`. W17-8.
- **F140 (MINOR; work proportional to the registry on polls that change
  nothing)** — found by reading. Two parts. (a) The union of every
  snapshot's node keys was made at every poll with readable parameters.
  Checked: confirmed. **Resolution** (`c9a9930`): it is made where the
  epochs followed change, when one is given or let go; one test for the
  poll a source ends after an epoch is let go. W17-9. (b) A range that
  brings any transaction at a watched credential copies the index, takes
  a view (a copy of every winning datum) and parses every node key to
  compare the addresses. Checked: confirmed, at most once per poll that
  reads transactions, not per transaction. **Deferred**: to skip it, the
  index would have to report which ranges created or spent a node or
  parameter output (`Applied`, WP13's type), or keep a parsed key beside
  each entry. The copy of the index per range is the cost W17-3 states;
  whether either is worth its change is a question of measurement on the
  registry of a public network, which WP37, the indexer reader, is the
  first to read.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1498 tests pass in the library, and the six of the pin
with their recorded digests.

## Addendum 24 — 2026-12-07 (WP31: what became of F74, F75, F81, F82 and F84)

Not a review: the stream tracker was built, and five findings above were
left open for it. Their limits are gone from the code, and the tests that
asserted them assert the opposite (`deviations.md`, W09-9 as it now
stands, and W31-1 to W31-4).

- **F74, F81** — a message the store does not record, or has let go of,
  is accepted once. The track knows its position whatever the store kept,
  so a copy that arrives again is refused, at the node it was replayed to,
  in the epoch its body left in and in every later one in which the node
  tracks the stream. **Closed.**
- **F75** — the ceiling of two contents outlasts the bodies of a slot
  whichever byte bound took them: the track remembers the pair. **Closed**
  for the sixteen highest positions of a stream that have such a record.
  Beyond them, and for a first content the store recorded and a byte
  bound took later, the node refuses every further content for the
  position: no third content is accepted there, and no second either
  (W31-4, cases 1 and 2). That is short of the design's table (14.2) and
  within the CIP's "MUST NOT forward more than two".
- **F82** — forwarding does not depend on what the store can keep. A new
  message its topic's share evicts on arrival is forwarded once by every
  node, a node's own publication among them, whichever publisher key is
  the lowest. **Closed.**
- **F84** — the events `publication_not_sent` and `message_not_forwarded`
  are removed: no message is accepted and not forwarded.
- **New, stated by the package** (W31-2, W31-4 case 3): a stream stops
  being tracked only at an install, or to make room when it was idle at
  the last install and since. A message of such a stream whose body no
  store kept is the first of a new stream when it arrives later: refused
  while the topic has no room, accepted once when it has. It crosses a
  mesh once and stops
  (`a_message_of_a_stream_that_made_room_does_not_circulate`). The
  design's rule (appendix D 3.2), which removes a track
  at any moment, was not built: it reopens the loop of F74 for messages
  in flight.

Gates after the package: formatting clean; clippy clean with all targets
and all features; 1695 tests pass in the library (1588 before), and the
six of the pin with their recorded digests.

## Addendum 25 — 2026-12-07 (WP31 review findings F141–F154)

The review of WP31 made sixteen findings, which are fourteen: two were
reported twice, by two readers with different weights. Each was checked
against the code, DESIGN 8.2, 14.1 to 14.4 and 17, appendix D 2.5 and
3.2, and the CIP ("Dissemination, recovery and retention"). All fourteen
are confirmed. Thirteen are resolved, one of them (F152) in the part that
was this package's deviation, with the part that is the design's own
rule recorded; one (F153) is deferred. Three change what a node does
with a message: F141, F142 and F152. The package has no ADR of its own;
the record is `deviations.md`, W31-2, W31-3, W31-5, W31-6, W31-9, W31-12
and W31-13, and ADR 0058 ("Stream tracking, gaps and the second
content").

Single changes were made to the source one at a time in the checkout,
the tests of `recovery::`, `cip_recovery`, `cip_message` and `cip_epoch`
run against each, and the file put back; W31-12 lists the twenty-one
and what each fails.

- **F141 (MAJOR, reported twice, once as minor; a topic that ends and
  comes back)** — `on_epoch_installed` dropped every track of a topic
  the node no longer subscribes to and kept its bodies. Subscribed again
  within the retention, the first new message of a stream began a track
  that took every earlier position for missing: the application was
  told of a gap for positions whose bodies the store held, no copy could
  close it (a held copy is a duplicate before the track is asked), WP34
  would have asked for ranges the node has, and once the bodies had
  expired the same messages were accepted late and forwarded a second
  time. DESIGN 14.4 says to finalise the gaps and keep the bodies, not
  to drop the tracks. Checked: confirmed. **Resolution** (`23f18db`):
  a stream of an ended topic ends, every missing position given up and
  the floor past the head, and its track stays while the store holds a
  body of it and until the last message accepted on it would have
  expired. Five tests through `apply`, three in the tracker. W31-6;
  W31-4 case 3 now starts where the retention ends.
- **F142 (MAJOR, reported twice, once as minor; a stream's past spends
  the allowance of its present)** — the allowance check and the charge
  applied to every message a peer brings, a late one for a given-up
  position among them. A node that met a stream late has all its
  history as given-up positions, so a linked peer that is not the
  publisher replayed fifteen genuine old messages, each accepted and
  forwarded, and the stream's new messages were refused as
  `RateLimited`, for as long as one more was replayed per tick, at that
  node and at every node downstream that met the stream late. DESIGN 17
  has the per-publisher byte rate against store exhaustion; an outsider
  could spend it. This follows DESIGN 14.1 and 14.2 as written. Checked:
  confirmed. **Resolution** (`23f18db`): a message at or below the head
  of its stream is accepted only while half the allowance is left after
  it (`ACCEPT_HEAD_RESERVE`); one above the head may use all of it. One
  test with the sequence of the finding. W31-9; the note on WP39.
- **F143 (MINOR; "a refusal changes nothing" not checked on the track)**
  — the fingerprint compared the number of tracked streams and the gap
  report, so a refusal that spent the allowance or moved the floor
  passed. Charging the allowance before the `Duplicate` and `Settled`
  refusals failed no test. Checked: confirmed. **Resolution**
  (`23f18db`): the fingerprint holds the whole track and the tick; one
  test where a settled message and a held one are replayed against an
  allowance that is nearly spent. Both changes now fail (1 and 11
  tests).
- **F144 (MINOR; the fixtures' retention was the default)** — the
  topics stated 2 epochs and so does a topic that states none, so the
  horizon and the expiry of remembered contents passed with the topic's
  retention ignored. Checked: confirmed. **Resolution** (`23f18db`): the
  fixtures' nodes give a topic that states none 5 epochs; the worked
  example of appendix D 2.5 keeps its 2. Both changes of the finding now
  fail, and a constant 2 in place of the retention fails the test of
  F147.
- **F145 (MINOR; the topic's share at an install had no test through
  the state)** — deleting `set_subscribed_topics` from the install, or
  calling it before `evict_expired`, failed nothing. Checked: confirmed.
  **Resolution** (`23f18db`): two tests,
  `a_topics_share_of_the_store_follows_the_subscriptions_of_the_epoch`
  and `an_install_evicts_what_expired_before_it_divides_the_store`.
- **F146 (MINOR; "delivered once, late" held by the store)** — in the
  three examples the late body is held, so its copy is a duplicate
  whether or not the position leaves the given-up record. Checked:
  confirmed. **Resolution** (`23f18db`):
  `a_late_message_whose_body_is_not_kept_is_delivered_once`.
- **F147 (MINOR; the expiry of a remembered pair)** — the comment said a
  pair is kept as long as either body would have been held; for a first
  content that lived in the track's record only, the second's expiry
  took the place of the first's. With a retention lowered between the
  two the pair went early and later copies were settled instead of
  duplicates. Nothing was accepted twice. Checked: confirmed.
  **Resolution** (`23f18db`): `remember` keeps the later of the two. A
  test in the tracker and one through `apply` with a retention of five
  epochs, then one. W31-3.
- **F148 (MINOR; an invariant asserted on an empty record)** — neither
  property of the tracker called `remember`, so the bounds on the
  remembered contents could not fail there. Checked: confirmed.
  **Resolution** (`23f18db`): every position a script takes is
  remembered; the first property also runs under limits wide enough for
  more than sixteen. The three changes (no cap, not let go at the
  expiry, not at the floor) fail the properties alone.
- **F149 (MINOR; rustdoc citing a section of the design)** — two lines
  of the tests in `recovery::chain`. Checked: confirmed. **Resolution**
  (`2f299e0`): reworded.
- **F150 (MINOR; the reason of a lint expectation out of date)** — the
  expectation of dead code on the store named readers that exist.
  Checked: confirmed; without it the compiler names seven methods.
  **Resolution** (`23f18db`): the reason names the seven and their
  readers to come.
- **F151 (MINOR; a track removed left no log)** — a stream that made
  room, and the streams of an ended topic, went without an event from
  which a later second acceptance could be explained. Checked:
  confirmed. **Resolution** (`23f18db`): `stream_untracked`, with the
  cause, logged from the state transition; `make_room` names what went.
  No test reads the log.
- **F152 (MAJOR; a peer makes a node give up, and then refuse, genuine
  messages)** — the count rule ran after every fill (a deviation of this
  package, W31-5), so a peer that brought every other message of a
  missing range made each further fill give up the lowest range; the
  record of given-up ranges forgot all but 64, and the genuine messages
  for the forgotten positions were refused as settled: 384 of 512 in the
  finding's run, against the CIP's rule that a missing message that
  arrives later is delivered. Checked: confirmed. **Resolution**
  (`23f18db`): a fill gives nothing up; one strictly inside a range of a
  stream at its limit is refused (`GapLimit`) and stays missing. One
  test through `apply`, two in the tracker, and the property asserts it
  of every fill. **Not resolved, and recorded**: the second route of the
  finding, messages above the head in ascending order with one skipped
  each time, is appendix D 2.5 and DESIGN 14.2 as written; the two ways
  to close it stop the head of a stream or keep an unbounded record.
  W31-5; the note on WP39.
- **F153 (MINOR; a copy of a message whose body is not held is verified
  again)** — the fast path knows held bodies only, and the track's
  answer is asked after the verifier. Checked: confirmed by reading.
  **Deferred**: the remedy that covers a replay of settled positions
  drops before the verifier, which DESIGN 8.2 rules out for a forged
  copy; the one that keeps 8.2 covers sixteen positions of a stream. A
  decision for the owner. W31-13.
- **F154 (MINOR; the node's own publication refused at the limit on
  streams)** — every first message of a stream was held to
  `max_streams_per_topic`, a publication of the node's own included,
  and W31-2 lets a track go only if it is idle, so as many publishers
  as the limit, each with a body or a gap, locked the node's own stream
  out. Checked: confirmed; it is appendix D 3.2 as written, and it also
  held the node's own head back from catch-up, which the publication
  gate of DESIGN 14.6 waits for. **Resolution** (`23f18db`): the stream
  of the node's own key is tracked beyond the limit and never makes
  room; `make_room` removes as many tracks as it takes or none. Two
  tests through `apply`, two in the tracker. W31-2.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1713 tests pass in the library (1695 before), and the
six of the pin with their recorded digests.

## Addendum 26 — 2026-12-07 (the check of the WP31 fixes: F155–F156)

Numbered in the lane that built WP31, like addendum 25.

The check of the fixes for F141–F154 made two findings, both about the
reserve of F142 (`ACCEPT_HEAD_RESERVE`). Each was checked against the
code, DESIGN 14.1, 14.2 and 17, and the CIP ("Dissemination, recovery
and retention"), and reproduced by a test through `apply` before
anything was changed. Both are confirmed. One is resolved in the code,
at a price that is recorded; the other is recorded and left to the
owner.

- **F155 (F142 not closed; old messages above the head)** — the reserve
  applies to a message at or below the head the node has, and a message
  above it, or the first of a stream, uses the whole allowance. Old
  genuine messages that reach a node before any new message of the
  stream, in ascending order, are above its head. Checked: confirmed,
  default settings. A peer brings the sequence numbers 0 to 14 of a
  publisher at the largest payload and one message for what is left of
  the allowance, all accepted; the stream's new messages from another
  peer, of the largest payload and of four bytes, are refused as
  `RateLimited`; for twenty ticks one more old message per tick is
  accepted (20 of 20) and both new messages of the tick are refused (40
  of 40). The first new message that is accepted ends it: the head
  moves to it, what is left of the replay was given up, and the reserve
  holds. `deviations.md`, W31-9, said that what a stream publishes now
  "is never held up by its past", which is not so here, and the note on
  WP39 did not have the case. **Not resolved in the code, and
  recorded**: the two messages are both genuine and both above the
  head, and nothing the node holds tells an old one from a new one. A
  remedy is a decision the design has not made: a share of a stream's
  allowance per link, at the cost of a record per stream and link and
  of the burst one honest peer can deliver, or a rule on the signed
  timestamp, to which the CIP gives no consensus meaning. One test
  holds the case and its end,
  `a_stream_met_from_its_beginning_is_held_up_until_a_new_message_is_accepted`.
  W31-9 states it as the second thing the reserve does not cover; ADR
  0058; the note on WP39 beside feedback item 25.
- **F156 (MINOR to MODERATE, introduced by the fix of F142; an honest
  burst out of order is refused)** — a message that arrives after its
  successor fills a missing position, so under the reserve it needed its
  size and 524,288 bytes more. Checked: confirmed, default settings and
  no peer at fault. Fourteen messages of the largest payload from one
  peer, each pair in the wrong order (1, 0, 3, 2, and so on), 921,088
  bytes and within the capacity: the sequence numbers 6, 8, 10 and 12
  were refused as `RateLimited` and left as four missing ranges. Under
  reordering the burst of a stream was seven such messages, not the
  fifteen of DESIGN 14.1, and a refused message comes back only by
  recovery, which is held to the same reserve. **Resolution**: the
  reserve is for what the node knows to be past. A message for a
  position given up, one for a gap the application was told of, and a
  second content leave it; a message for a gap still in its grace
  period, which is messages in transit by DESIGN 14.2, uses the whole
  allowance like one above the head. Two tests, each failing before the
  change: `a_burst_that_arrives_out_of_order_has_the_whole_allowance`
  (fifteen messages in three orders, the sixteenth refused, nothing left
  missing) and `a_fill_leaves_the_reserve_once_its_gap_is_declared`.
  **The price, recorded for the owner to decide**: a node that meets a
  stream late by a new message suspects the `backfill_window` positions
  below it, and for the grace period, two ticks by default and without
  an upper bound in the settings, a peer that replays them has the whole
  allowance; the second test asserts where that ends. W31-9, the first
  thing the reserve does not cover; W31-14; ADR 0058.

Four single changes were made to `decide` in the checkout, the 46 tests
of `cip_recovery` run against each, and the file put back: no reserve (3
tests fail); every fill with the whole allowance (1); a given-up position
with the whole allowance (2); the reserve on a suspected gap and not on a
declared one (2).

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1716 tests pass in the library (1713 before), and the
six of the pin with their recorded digests.

## Addendum 27 — 2026-12-07 (WP32 review findings F157–F164)

Numbered in the lane that built WP32, like addenda 25 and 26.

The review of WP32 (`45c19a6` to `dac936a`) made thirteen findings,
which are eight: three name the unticked task, two the class of a peer,
two the order of the checks, and two the payload rule of `validate`.
Each was checked against the code, DESIGN 14.5 to 14.8, appendix D 2.7,
2.9, 3.5 to 3.7 and R12, and the CIP ("Dissemination, recovery and
retention": request and response formats, pagination and resource
limits are left to the activation requirements). All eight are
confirmed and all are resolved. Four change what a node does: F159,
F162, F163 and F164. The package has no ADR of its own; the bodies are
under ADR 0055, which is amended, and the rest is in `deviations.md`,
WP32, where W32-9 has the tests and the single changes.

- **F157 (MINOR; a peer's class per topic is not pinned)** — W32-4 has a
  peer selected on one topic and admitted on another draw on the half
  of the topic it asks about. Checked: confirmed. Every fixture wrote
  `selected` for the one topic, and a class read for any topic passed
  every test. **Resolution**: a test,
  `a_peers_class_is_that_of_the_topic_it_asks_about`, through `apply`
  with two subscribed topics and two peers, each selected on one and
  admitted on the other; it also has a peer that used up the admitted
  half through one topic served on the other.
- **F158 (MINOR; the order of a request's checks is not pinned)** — the
  module and W32-5 state the order; each refused request of the tests
  failed one check. Checked: confirmed, the four checks reversed
  passed every test. **Resolution**: a test,
  `a_request_that_fails_two_checks_is_dropped_for_the_first`, with a
  request for each pair of checks and one that fails all four.
- **F159 (MINOR; `validate` and the reader name different limits, and
  the payload rule of `validate` has no test)** — a response with a
  payload a byte over and both integers at their widest was `payload`
  to `validate` and `message` to the reader; behind three of the
  longest it was `payload` and `embedded messages`. The property that
  holds the two together drew four short messages at most, and
  deleting the payload rule passed every test. Checked: confirmed,
  both. **Resolution**: the rules of a list are stated once and
  applied in the reader's order by both (W32-1; ADR 0055). A second
  property draws responses around their limits, and
  `a_message_beyond_a_limit_is_refused_alike_by_validate_and_the_decoder`
  pins which limit is named where two are broken. The documentation of
  `to_wire` said a response beyond a limit is refused with the reader's
  error; `to_wire` converts the messages first, so a payload over the
  limit is refused for the payload, and it now says that, with a test.
- **F160 (MINOR; T116 not ticked)** — confirmed. Ticked, with the
  counts after the review.
- **F161 (MAJOR; "a stream whose publisher is not authorised is
  answered `Empty`" is tested for a publisher revoked at the tip
  only)** — a node holds the bodies of a publisher the next epoch's
  snapshot leaves out (`cip_recovery`), and a rule that served every
  stream not revoked at the tip passed every test; the test of a key
  that never published held nothing of it and passed whatever the
  rule. Checked: confirmed. The code was right; nothing held it.
  **Resolution**: a test,
  `a_stream_of_a_publisher_the_snapshot_does_not_permit_is_answered_empty`,
  which installs the next epoch from a snapshot without the publisher
  and asserts that the bodies stay, the range is `Empty`, the heads
  leave the publisher out, the request is charged, another publisher
  is served, and a snapshot that permits the publisher again has it
  served. The vacuous test is removed.
- **F162 (MINOR; two `Busy` answers to one peer in one tick)** — a
  `Busy` for an answer the allowance does not cover was sent every
  time, and a test pinned two in a tick; R12 and the package's own
  texts say once per peer and tick without exception. Checked:
  confirmed. Appendix D 2.9 and 3.7 have the same gap: `busy_sent_at`
  is written by `admit` alone. **Resolution**: the rule holds for
  both. `ServeBudget::tell_busy` is the one record; what would be a
  second `Busy` in a tick is not sent, its request stays charged, and
  it is dropped as `serve_budget_exhausted` (W32-5). The test that
  pinned two is rewritten, and a second has a `Busy` for an answer
  followed by a request the allowance does not cover. What it means
  for a requester with two requests at one peer is noted at WP33.
- **F163 (MAJOR; a catch-up request costs 512 bytes of allowance and
  can have the node walk every stream of the topic)** — `serve_heads`
  passed over streams the node does not serve without counting them,
  and looked on after a full page; a node keeps such bodies until they
  expire and holds up to 65,536 streams a topic. Checked: confirmed.
  Before the change one request over a store of 602 streams, 600 of
  them not served, asked about all 602; appendix D 2.9 has the same
  walk. The review's timings were not repeated. **Resolution**: a page ends after
  `MAX_HEAD_STREAMS_EXAMINED` streams, 256, included or passed over,
  and a partial page names the last publisher it dealt with (W32-6).
  Four tests, one with a predicate that counts what it is asked. The
  requester's check C6 and its limit on pages have to follow; noted at
  WP33 and for ADR 0059.
- **F164 (MINOR; an empty or busy response may carry messages)** — the
  reader and `validate` held a status against `next` only, so
  `[id, busy, 128 messages, null]` reached the core. Checked:
  confirmed. The design has the rule as the requester's check C1 and
  V1. **Resolution**: the reader refuses such a response at the head
  of the list, before a message is looked for, and `validate` refuses
  the same (W32-1; ADR 0055). Tests in the module, in the conversion
  and in the allocation test, which shows that it costs nothing.

Twenty-nine single changes were made in the checkout, the tests named
in W32-9 run against each, and the files put back; every one fails at
least one test.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1845 tests pass in the library (1831 before), 21 in
the allocation test (20), and the six of the pin with their recorded
digests.

## Addendum 28 — 2026-12-07 (the check of the WP32 fixes: F165–F167)

Numbered in the lane that built WP32, like addendum 27.

The check of the fixes for F157–F164 (`4a6362f` to `f9ef63b`) made
three findings, all minor and all about F163, the 256 streams a
catch-up request has the node look at. Each was checked against the
code, DESIGN 14.8 and `deviations.md`, W32-6. All three are confirmed.
Nothing a node does was changed.

- **F165 (MINOR, documentation; `next` is described as it was)** — the
  field documentation of `CatchUpResponse::next` and of
  `CatchUpResponseBody::next` in `src/recovery/wire.rs` said "the last
  publisher of the page". Since F163 the responder names the last
  publisher it included or passed over, which may be above the last
  head and may come with no head. Checked: confirmed; `serve.rs`,
  W32-6 and the note at WP33 had the new meaning, and the two comments
  a reader of the type meets did not. **Resolution**: both say what
  the responder sends: the last publisher looked at, above the
  request's `after` and at or above the publisher of the last head,
  perhaps with no head, and a bound that need not be the key of a
  publisher the responder serves. `ResponseStatus::Partial` says that
  a partial catch-up response may hold no message.
- **F166 (MINOR; a partial page may name a publisher the node does not
  serve)** — the fix of F163 follows the review's proposal, and with it
  `next` can be the key of a stream the node passed over. A linked
  peer learns that the node holds a body of that key on the topic;
  DESIGN 14.8 has a range request for such a stream answered as if
  nothing were held. Checked: confirmed, and shown by the test of
  F167, whose first page names such a key and whose range request for
  it is answered `Empty`. It discloses a public key that stood as
  authorised on the topic when the node accepted the body, and no
  body. **Not changed, and recorded**: the next page has to begin
  behind what the node looked at, and the count of pages without a
  head says how many such streams there are whatever a page names.
  W32-6 has it for ADR 0059, and the note at WP33 points there.
- **F167 (MINOR, test coverage; the bound is tested on `serve_heads`
  alone)** — no test drove the 256 streams through `apply`. Checked:
  confirmed; the behaviour was right. **Resolution**: a test,
  `a_catch_up_request_has_the_node_look_at_256_streams_whatever_it_holds`,
  in `cip_serving`. The node accepts a message of each of 300
  publishers, the snapshot of the next epoch permits the one with the
  highest key, and a linked peer is sent a partial page without a
  message that names the 256th publisher, charged as a request and
  nothing else, and then the one head; both cross the codec. The check
  had run 2,000 streams in a copy; the test has 300, because the node
  verifies a signature for each message it accepts and the test takes
  three seconds unoptimised as it is. A second page without a message
  would run the same code from another `after`, which the tests of
  `serve_heads` hold with a thousand streams.

Six single changes were made in the checkout, the new test run against
each, and the files put back; each fails it: no bound; one stream more;
one fewer; a stream passed over not named; a page that looked far
enough answered `Empty`; every stream served.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1846 tests pass in the library (1845 before), and the
six of the pin with their recorded digests.

## Addendum 29 — 2026-12-09 (WP26 review findings F168–F184)

Numbered in the lane that built WP26, like addenda 25 to 28.

The review of WP26 (`98c9cb4` and `f650ed6`) made seventeen findings,
three major and fourteen minor. Each was checked against the code,
DESIGN 6.2, 6.3, 8.4, 14.1, 14.6, 15.4 and 15.5, appendix E 2.4 and 2.7,
and the CIP ("Messages": a publisher signs one content for a sequence
number; "Acceptance criteria", item 5: publication-rate limits remain to
be defined). Sixteen are confirmed; one (F171) was right of the code as
it stood and has nothing left to apply to. Six change what a node does:
F168, F169, F170, F172, F174 and F180. Two wait for the owner: F168 as a
proposal, F182 as an acceptance. The package has no ADR of its own;
ADRs 0058 and 0062 are amended, and the rest is in `deviations.md`,
WP26, where W26-12 has the tests and the single changes as a table.

- **F168 (MAJOR; local publications are rate limited)** — the package
  gave every stream a publication allowance and refused a publication
  beyond it, against DESIGN 14.1 ("Local publications are exempt"); the
  WP31 test that pinned the exemption was replaced. Checked: confirmed.
  The sentence W26-1 quoted as the package's instruction is in no
  document of the feature, the note under the package in `tasks.md`
  says the acceptance allowance does not apply to a publication, and
  the CIP defines no publication rate. The design is neither wrong nor
  unbuildable here, so the plan's rule for a deviation does not cover
  it. **Resolution**: the exemption is back as WP31 built it
  (`b29ce1f`): the second allowance of a track is removed, WP31's test
  is restored, and three tests of the requests to publish hold the
  exemption for `PublishLocal`, for `PublishSigned`, and after a peer
  has spent the stream's allowance. **For the owner**: the case for a
  limit at the source stands as W26-1 states it (a publisher faster
  than the acceptance rate is told `Accepted` and loads every peer's
  recovery); bringing it back is the reverse of that commit, with
  DESIGN 14.1 and 8.4 amended and F171 heeded.
- **F169 (MAJOR; `Node::stopped()` is in scope and not built)** —
  appendix E 2.4 defines it among the additions the plan gives this
  package; W26-8 left it to WP35, and its first reader is WP28 (T101),
  which comes before. Checked: confirmed. The reason given (a future
  that never resolves would be a stub) does not hold: the loop's task
  ends on a panic today, and the guard it holds sees that end.
  **Resolution**: `Node::stopped()` resolves when the loop's task ended
  by a panic and stays pending for a node that was shut down or
  dropped; the guard (`EndOfLoop`) sets the flag as the panic unwinds.
  Test: `a_loop_that_ends_by_itself_is_told_to_whoever_awaits_it`, with
  a sink that panics, a node that is asked to shut down, and one that
  is dropped. Notes at WP28 and WP35.
- **F170 (MINOR; the cursor numbers over a message the node accepted
  under its own key)** — with a cursor, `next_publication` gave the
  position after it whatever the node had accepted there; the node
  signed a second content for a position it knew to be taken, and with
  two contents there every later request was refused for good.
  Checked: confirmed, and DESIGN 14.6 ("a known cursor ... is used as
  is") leads there: in this case the design contradicts the CIP's rule
  for a publisher. **Resolution**: while the stream's head is above the
  cursor the answer is `OwnEquivocation` and nothing is signed; a
  second content at the cursor's own position does not block; a signed
  message that continues the stream, handed in, moves the cursor on.
  Test: `a_message_of_the_nodes_key_above_its_last_publication_blocks_the_next`
  (at the next position and far above), and the property now holds that
  a local publication is never the second content of a position.
  Recorded in W26-4 and the note at WP33, with the block a cursor read
  from a file can meet at start.
- **F171 (MINOR; a publication is signed before the allowance is
  asked)** — a request refused as `RateLimited` had produced a signature
  for its sequence number already. Checked: right of the code as it
  was. **No longer applies**: F168 removed the allowance, and after
  F170 no check behind the signature refuses a message the node
  numbered itself, except a signer that signs wrongly. W26-1 keeps the
  point for whoever brings a limit back.
- **F172 (MINOR; a gap on the node's own stream after its topic was
  away)** — the cursor outlives the track; the first publication after
  the track was gone began a new one that took everything below for
  missing. Checked: confirmed, as the review ran it. **Resolution**:
  the track of a stream the node published on in this process stays
  through a topic's end, as the cursor does (`Recovery::end_topic`).
  This also keeps the node from taking a copy of its own earlier
  message as new. Test:
  `a_stream_the_node_published_on_is_tracked_when_its_topic_has_ended`.
- **F173 (MINOR; two behaviours the deviations claim have no test, and
  the tests followed the code)** — a head the track alone remembers,
  and no cursor for a key the node does not sign with. Checked:
  confirmed, both single changes passed. **Resolution**: two tests,
  `a_head_the_store_did_not_keep_is_the_parent_or_a_conflict` and
  `a_signed_message_of_another_publisher_moves_no_cursor`. The order of
  tests and code is F182.
- **F174 (MAJOR; the status channel is written under the state's
  lock)** — a watcher that held a borrow and called a getter stopped
  the node for good on a runtime of several threads; every test of the
  shell ran on one. Checked: confirmed; a test on two worker threads
  failed against the code as it was. **Resolution**: the status is read
  under the lock with the count of events applied and offered after
  the lock is released; an older reading never replaces a newer one;
  `watch_status` subscribes, reads, offers and marks the value seen.
  Tests: `a_getter_is_answered_while_a_watcher_holds_the_status` (two
  worker threads) and
  `an_older_reading_of_the_status_never_replaces_a_newer_one`; the test
  that held a borrow across `node.status()` clones the value out. What
  a held borrow still delays is in the rustdoc of `watch_status` and in
  W26-8. Appendix E 2.4 says "while still holding the lock"; W26-8
  records the difference.
- **F175 (MINOR; a local signer's stream that makes no room has no
  test)** — Checked: confirmed. **Resolution**:
  `a_stream_of_a_key_the_node_signs_with_makes_no_room`, in which the
  node's stream has the lowest head and would be the first to go.
- **F176 (MINOR; the track's memory of the head is not exercised)** —
  the same branch as the first half of F173. **Resolution**: the same
  test.
- **F177 (MINOR; `cached_bytes` is asserted as positive)** — Checked:
  confirmed. **Resolution**: the test asserts 783 bytes, three payloads
  of 15 bytes in all and 256 for each message.
- **F178 (MINOR; the admissions of a prototype state are not read by a
  test)** — Checked: confirmed. **Resolution**: the prototype's status
  test gives two kinds of one topic and one of another their counts and
  asserts each topic's sum.
- **F179 (MINOR; "the first of two signers is kept" has no test)** —
  Checked: confirmed. **Resolution**: the test gives key 6 its signer
  and one that names the key and signs with another, in both orders: a
  publication under the key is accepted in one and refused as
  `InvalidSignature` in the other.
- **F180 (MINOR; a refusal before the message path leaves no log)** —
  Checked: confirmed. **Resolution**: one info-level record,
  `publish_refused`, with the cause's name, the request, the topic and
  the publisher. No test reads it.
- **F181 (MINOR; the decision records do not follow the code)** —
  Checked: confirmed; no ADR 0060 is in the tree. **Resolution**: ADR
  0058 has an "as built by WP26" paragraph (the exemption kept, the
  streams of local signers, the track of a stream with a cursor, where
  `PublishBlocked` is defined), ADR 0062 names the package, and the
  section in `deviations.md` says that 0060 is WP25's and not written.
- **F182 (MINOR; T095 is ticked though the tests were not written
  first)** — Checked: confirmed; W26-11 declares it and it cannot be
  undone. **Recorded, for the owner to accept or not**: T095 says so in
  `tasks.md`. The holes the review found are closed (F173, F175 to
  F179), and the single changes of this round are a table in W26-12.
  The 33 of the first round stay a list in prose.
- **F183 (MINOR; a watcher sees the chain reader well for an instant)**
  — within one poll the follower pushes `Healthy` and then the trouble
  it found, and a watched status shows both. Checked: read from the
  code and the note from WP18, as the review did; not reproduced.
  **Not changed, and recorded**: W26-8 and the note at WP27. The order
  of the follower's events is WP17's.
- **F184 (MINOR; the message of `98c9cb4` names a refusal
  `NotCipProfile`)** — Checked: confirmed; the name is
  `UnsupportedProfile`. **Not changed**: the history of the lane is not
  rewritten. W26-9 has it.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 1,987 tests pass in the library (1,980 before), and
the six of the pin with their recorded digests.

## Addendum 30 — 2026-12-09 (the check of the WP26 fixes: F185)

Numbered in the lane that built WP26, like addendum 29.

The check of the fixes for F168–F184 (`aa9bc07` to `ae37226`) made one
finding, minor. It was checked against the code and reproduced by a
test before anything was changed. It is confirmed, and it changes what
a node does: a getter of a node that stopped inside a transition
answers where it panicked.

- **F185 (MINOR; the getters of a node that stopped inside a transition
  panic)** — the note at WP28 in `tasks.md` and a comment in
  `a_loop_that_ends_by_itself_is_told_to_whoever_awaits_it` said that
  the getters of a stopped node still answer. The test stops the loop
  with a notification sink that panics, and the sink runs after the
  state's lock is released. A panic inside `apply` is a panic with the
  lock held: the lock is poisoned, and every getter and `watch_status`
  took it with `expect`. WP28 (T101) is told it may read a stopped
  node; a status request served between the stop and the exit would
  have panicked the task that served it. Checked: confirmed. A test
  with a fan-out policy that panics in the transition saw `stopped()`
  resolve and the waiting request answered `NodeStopped`, and then
  failed in `Node::status` with `status: state mutex poisoned`.
  **Resolution**: of the two the check offered, the getters read
  through the poison (`Node::read_state`,
  `unwrap_or_else(PoisonError::into_inner)`), as `EndOfLoop::drop` does
  for the list of waiters; the other, to say that such getters panic,
  would have left WP28 to guard every reading of a node it is about to
  report on. What a getter reads then is the state as the transition
  left it, and the event it was applying may be applied in part: the
  rustdoc of `Node::stopped` and the note at WP28 say so, and that it
  is not a state to continue from. The loop keeps its `expect`. Test:
  `the_getters_of_a_node_that_stopped_inside_a_transition_still_answer`
  asks all thirteen readings (the twelve getters and `watch_status`),
  a watcher that began before the stop, and a request to publish made
  after it. W26-8 and W26-12 have it.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 1,988 tests pass in the library (1,987 before), and
the six of the pin with their recorded digests.

## Addendum 31 — 2026-12-09 (WP33 review findings F186–F203)

Numbered in the lane that built WP33.

The review of WP33 (`1b64cb2` to `ed48c1b`) made eighteen findings: two
blockers, six major and ten minor. Each was checked against the code,
DESIGN 14.6, 14.8 and 17, ADR 0059 and the CIP ("Dissemination, recovery
and retention": catch-up is attempted "as links for a new epoch become
available", and "an empty or incomplete response MUST NOT be treated as
proof that no publications were missed"). All eighteen are confirmed;
none is rejected. Two pairs are one defect seen twice (F186 with F201,
F187 with F198). Seventeen are resolved in the code, the tests or the
records; of F194 one behaviour of seven is left without a test, with its
reason, and of F202 the part that costs time and not safety is left
open. Five things wait for the owner (W33-16). The tests of the fixes
were written before the code was changed. Of the eighteen new tests, ten
were seen to fail against the code as the review found it, each for the
defect it holds. The other eight hold behaviour that was right and
unheld; each fails under a single change to the code (`deviations.md`,
W33-19). ADR 0059 is amended.

- **F186 (MAJOR; a busy peer is asked again while it is still in the
  tick of its `Busy`)** and **F201 (MAJOR; the same, from the clocks)** —
  the wait before a busy peer is asked again was one tick under the
  defaults, counted in the node's ticks. A responder says `Busy` once in
  a tick and then nothing, and each node reads its own clock, so the
  request of a node whose clock is ahead reached the peer in the tick of
  its `Busy`, was not answered, and timed out: a peer that had only been
  busy failed for the round. Checked: confirmed in `serve.rs`
  (`tell_busy`, `Charge::Silent`) and by a test of two states in which
  the peer is told the slot of the `Busy` first and the node the next.
  **Resolution**: the wait is the time for the cost and two ticks
  (`AskLimits::of`), two under the defaults, so the peer has passed the
  tick of its `Busy` for clocks less than a slot apart. Test:
  `a_busy_peer_is_asked_again_when_the_tick_of_its_busy_has_passed`.
- **F187 (MAJOR; `Busy` is counted over a whole round)** and **F198
  (BLOCKER; publication can be blocked for a whole topic)** — a peer was
  given up at its ninth `Busy` of a round, and a peer that serves a walk
  longer than its allowance says `Busy` between its pages. Under the
  defaults no peer could finish a walk of more than about 4.5 MiB of
  heads; no round on such a topic was answered, and a node without a
  record of its stream never published there. ADR 0059 and W33-6 gave
  the bound as 16,000 publishers. Checked: confirmed, with two states
  and a peer that holds 840,000 bytes of heads under the smallest
  allowance and half the default refill: `(1, 0)`. **Resolution**: the count is of `Busy` answers in
  a row and begins anew with every page (`Requester::page`). The
  setting's documentation, ADR 0059 and W33-6 give what bounds an
  answerable topic now: the serving allowance, in bytes, and the pages
  only for small heads. Test:
  `a_walk_larger_than_a_peers_allowance_ends_answered` (more than eight
  `Busy`, one round, answered, every head held).
- **F188 (MINOR; the request for the second stretch is counted as a
  further page)** — with `catchup_max_pages = 0`, which the settings'
  check takes, no peer could answer a topic. Checked: confirmed.
  **Resolution**: a further page is one asked for after a page that said
  there is more; the request that begins the walk again is not counted.
  Tests: `the_second_stretch_of_a_walk_is_not_a_further_page`;
  `a_peer_whose_pages_run_out_has_not_answered` reads with one page
  where it had two.
- **F189 (MINOR; a round that asked nobody is followed sixty ticks
  later)** — such a round ends in the slot of the fifth dial pass, and a
  link formed after it was asked nothing for `retry_ticks`. Checked:
  confirmed. **Resolution**: the round that follows one which turned to
  no peer begins at the first tick a peer is there to ask
  (`Requester::is_due`). Test:
  `a_round_that_asked_nobody_is_begun_again_when_a_link_is_there`.
- **F190 (MINOR; a forged head is reported as a severed relay link
  where no link was held)** — checked: confirmed by reading; reachable
  only through F203. **Resolution**: with F203 a response of a peer
  without a link is not looked at; and the report is made only of a link
  that was removed. Test:
  `a_response_of_a_peer_whose_link_is_gone_is_not_taken`, with a forged
  head.
- **F191 (MAJOR; the test of the known cursor cannot fail)** — its gate
  was open when it published. Checked: confirmed; a cursor made to wait
  for the gate passed every test. **Resolution**:
  `a_known_cursor_is_used_while_the_gate_of_its_topic_is_closed`: the
  node publishes on a topic, leaves it for an epoch and comes back, so
  the cursor exists and the gate is `Pending`. It fails with the cursor
  made to wait.
- **F192 (MAJOR; a peer that only says `Busy` is counted as asked)** —
  against DESIGN 14.6, and held by no test either way: six busy peers
  ended a round while a seventh was never asked. Checked: confirmed.
  **Resolution**: the design's reading. A peer given up as busy before
  it sent a page is not counted in `asked` and not against
  `catchup_peers_max`, and is not turned to again in the round. Test:
  `peers_that_only_say_busy_are_not_counted_as_asked` (seven peers, nine
  requests each, `(0, 0)`, the next round sixty ticks later). **For the
  owner** (W33-16).
- **F193 (MINOR; nothing holds that a round goes on until three peers
  answered)** — checked: confirmed. **Resolution**:
  `a_round_goes_on_until_three_peers_answered`.
- **F194 (MINOR; seven behaviours without a test)** — checked:
  confirmed. **Resolution**: a test for six
  (`a_cursor_that_is_behind_stays_blocked_after_a_round_nobody_answered`,
  `a_round_on_one_topic_does_not_move_a_cursor_on_another`,
  `a_node_whose_epoch_ended_waits_for_no_answer`,
  `a_round_does_not_wait_for_a_struck_peer`,
  `a_busy_peer_is_asked_again_only_when_it_has_room`,
  `the_round_after_an_answered_one_asks_whom_the_secret_names`). The
  seventh, that an install which leaves the node in no epoch begins no
  round, cannot be seen from outside: the next tick lets every round go,
  and a response in between is refused for the epoch. W33-14 names it.
- **F195 (MINOR; the tests were written after the code, and ADR 0059
  does not say so)** — checked: confirmed. **Resolution**: ADR 0059
  records it under its consequences, with what stood in for the order
  and that it did not hold. It cannot be made good, and is the owner's
  to take or not.
- **F196 (MINOR; the rounds leave no record in the operator's log)** —
  checked: confirmed. **Resolution**: three records at info level:
  `catch_up_peer_given_up` (peer, topic, and one of six causes),
  `peer_struck` (peer, topic, the rule broken or `invalid_signature`)
  and `own_stream_followed` (stream, from, to). No test reads them.
- **F197 (MINOR; "as the lead asked")** — checked: confirmed.
  **Resolution**: the record alone is cited.
- **F199 (BLOCKER; a sequence number can be forced to be signed
  twice)** — the peers a node selected serve it from the half of their
  allowance that others can draw down; kept busy, they were given up; a
  peer the node did not select answered that it holds nothing; and one
  answer with nobody left to ask opened the gate. Checked: confirmed by
  reading (`ask_more`, `pick`, `settle_among`, `admit_request`). The
  scripted test of that sequence failed against the code as it was, and
  the test of two answers beside a silent peer was answered
  `Accepted { sequence: 0 }` where it expects a refusal.
  **Resolution**: a round suffices with `catchup_peers` answers, or with
  an answer when every peer it turned to was heard; an answer beside a
  peer that was never heard does not open the gate, and the round is
  begun again after `retry_ticks`. The attack becomes a refusal to
  publish. Tests:
  `one_answer_does_not_open_the_gate_beside_a_peer_that_was_never_heard`
  (which then has the next round hear the selected peer and continue
  the stream) and
  `two_answers_do_not_open_the_gate_beside_a_peer_that_was_never_heard`.
  **For the owner** (W33-16): what is left.
- **F200 (MAJOR; one peer can hold the gate for some forty minutes)** —
  each page had its own time, and the gate waited for every walk.
  Checked: confirmed. **Resolution**: a round suffices before it ends:
  when a peer has answered, every other peer the round turned to was
  heard, and nobody else is to be asked, the gate opens and the node's
  record follows the heads; the walk goes on. Test:
  `a_peer_that_showed_its_first_page_does_not_hold_the_gate`. What a
  peer can still hold back is its first page, for the nine requests a
  busy peer is allowed.
- **F202 (MINOR; "own stream first" covers the identity key alone)** —
  checked: confirmed. **Resolution**, in part: a peer is heard when its
  pages have passed every key the node signs with, so a stream under a
  publisher key is not numbered on the word of peers whose walks had not
  reached it. Test:
  `a_peer_is_heard_when_its_pages_have_passed_every_key_the_node_signs_with`.
  **Left open**: a page asked at each such key before the walk, which
  would have a node with further keys wait no longer than one with its
  identity key alone (W33-17).
- **F203 (MINOR; a response is taken from a peer the node no longer
  holds a link with)** — checked: confirmed. **Resolution**: such a
  response is dropped as `not_linked`; the peer has failed in the round
  and is not struck. Test:
  `a_response_of_a_peer_whose_link_is_gone_is_not_taken`.

## Addendum 32 — 2026-12-09 (the check of the WP33 fixes: F204–F210)

Numbered in the lane that built WP33, like addendum 31.

The check of the fixes for F186–F203 (`c0514dc` and `effd9b3`) found two
of them resolved in part and five things the fixes had left or brought
in. Each was checked against the code, DESIGN 14.6 and 14.8 and ADR 0059,
and the two that change what the gate does were reproduced through
`apply` before anything was changed. All seven are confirmed; none is
rejected. The check's figures for the code as it was (2,314, 24,930 and
24,931 ticks) were not measured again; the mechanisms were reproduced.
Six tests were written before the code was changed and seen to fail
against it; eight more were written after, and each of the fourteen
fails under a single change to the code (`deviations.md`, W33-22). Six
things wait for the owner (W33-21). ADR 0059 is amended.

- **F204 (MAJOR; F200 is resolved for a node that signs with its
  identity key alone)** — a peer was heard only when its pages had
  passed every key the node signs with (F202), each page had its own
  time, and the count of `Busy` began anew with every page. For a node
  with a publisher key one slow peer of three held the gate for as long
  as its walk took to come to that key, and longer than before the
  review. Checked: confirmed in `Asked::heard` and `Requester::page`.
  **Resolution**: the second of the two the check named, the pages
  asked ahead, which W33-17 had left to the owner. A walk that begins
  below the node's own key is preceded by a page just below each
  further key the node signs with, one after the other in the order of
  the keys, by the request a walk has pending. A peer is heard after as
  many pages as the node has keys. A deadline for being heard was not
  taken: on a large topic an honest walk takes minutes to come to a
  publisher key, and the deadline would give up every peer. Tests:
  `a_page_is_asked_at_every_key_the_node_signs_with_before_the_walk`;
  `a_peer_that_answers_late_holds_the_gate_of_a_node_with_two_keys_for_two_pages`
  (the gate opens at the nineteenth tick beside a peer that answers
  each request nine ticks late); and beside the requester
  `a_page_is_asked_ahead_at_every_further_key`,
  `a_page_ahead_is_not_asked_at_a_key_another_page_has_passed`,
  `a_walk_from_the_lowest_key_is_heard_when_it_has_passed_every_key`
  and `a_key_without_a_page_ahead_is_passed_when_the_walk_comes_to_it`,
  which hold the rule of the keys where no page is asked ahead.
- **F205 (BLOCKER; F199 is closed in its one-link form alone)** — with
  `catchup_peers` answers the rule of the peer that was never heard was
  not asked. The node's selected peer was kept busy and given up, three
  peers the node had not selected answered that they hold nothing, the
  round ended `(3, 3)`, and the node signed at sequence number zero. A
  second route needed one link and no allowance drawn down: a node none
  of whose own selections held a link took the answer of one admitted
  peer, with nobody else to ask. Checked: both confirmed through `apply`
  against the code as it was; the gate read `Answered` in each. The
  second follows DESIGN 14.6's wording. **Resolution**: a round
  suffices only if the node's own selections stand behind it: every
  peer the round turned to that the node selected itself was heard, and
  one such peer at the least. Then the review's rule. The check named a
  smaller change, never to put a peer the node did not select in the
  place of a busy selected one; it leaves a node whose picks are busy
  with nobody to ask for the heads of others, and does not reach the
  second route. A round that asks one peer after a round that sufficed
  is not held to the rule. Tests:
  `enough_answers_do_not_open_the_gate_beside_a_selected_peer_that_was_never_heard`
  (a selected peer kept busy, and one that is silent; the next round
  hears it and the node continues its stream),
  `the_answers_of_peers_the_node_did_not_select_do_not_open_the_gate`
  (one admitted peer and three),
  `the_answer_of_one_selected_peer_does_not_stand_for_another_that_was_never_heard`;
  `the_round_after_an_answered_one_asks_whom_the_secret_names` gained
  the answer of a peer the node did not select to a round that asks
  one. **For the owner** (W33-21): the rule is narrower than the
  design's, and has two prices.
- **F206 (the count of `Busy` begins anew with every page, and no walk
  has a time)** — the fix for F187 and F198 was made without the
  deadline the review said must go with it. One peer that said `Busy`
  eight times before each of 257 pages kept a round open for 24,930
  ticks under the defaults. Checked: confirmed; nothing bounded a walk
  but its pages, each with a time of its own. **Resolution**: a walk
  has `request_timeout_ticks`, and the wait for a busy peer and one
  tick for each request it may be made of, from the first request to
  its peer: 784 ticks under the defaults. A peer that is not through
  has not answered (`walk_too_long` in the operator's log). The count
  of `Busy` is as it was. Tests: `a_walk_that_takes_too_long_is_cut`,
  `a_walk_has_the_time_of_the_requests_it_may_be_made_of`. **For the
  owner**: the time is reckoned from the node's own settings, and a
  slower honest peer is cut on the longest walks.
- **F207 (a round among busy peers has no bound)** — a peer given up as
  busy before a page counted against nothing, so a round turned to
  every linked peer, nine requests each. Checked: confirmed; the
  existing test has seven peers and 63 requests. **Resolution**: a
  round turns to at most twice `catchup_peers_max` peers, those it gave
  up as busy among them; such a peer is still not counted as asked.
  Tests: `a_round_turns_to_twice_as_many_peers_as_it_may_ask_and_to_no_more`,
  `a_round_turns_to_twice_the_peers_it_may_ask`. **For the owner**: the
  factor.
- **F208 (documentation left stale by the new rule of the gate)** —
  `fresh_start` and `PublishBlocked::CatchUpPending` spoke of a round
  that ended without a peer's answer, where a round can end `(1, 1)` or
  `(3, 2)`, and now `(3, 3)`, without having sufficed. Checked:
  confirmed, also in the module documentation of the local publish
  path. **Resolution**: the four places and
  `AppNotification::CatchUpCompleted` say what the code does. That
  `fresh_start` is read after a round that peers answered is held by
  `fresh_start_opens_the_gate_after_a_round_that_was_answered_and_did_not_suffice`.
  Nothing the application is told says whether a round sufficed; that
  stays, and is the owner's (W33-21).
- **F209 (MINOR; the wait for a busy peer is one tick under a timeout
  of one)** — the wait was capped at `request_timeout_ticks`, which may
  be 1, and F186 was back for that setting. Checked: confirmed.
  **Resolution**: the cap is that setting or two ticks, whichever is
  more. Tests:
  `the_wait_for_a_busy_peer_is_two_ticks_under_the_shortest_timeout`;
  `the_wait_for_a_busy_peer_follows_the_refill` reads two where it
  asserted one.
- **F210 (the test that could not fail is still in the file)** —
  `a_known_cursor_does_not_wait_for_a_round`, which F191 found vacuous
  and addendum 31 called replaced. Checked: confirmed. **Resolution**:
  removed.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 2,077 tests pass in the library (2,064 before), and
the six of the pin with their recorded digests.

## Addendum 33 — 2026-12-09 (WP34 review findings F211–F224)

Numbered in the lane that built WP33 and WP34.

The review of WP34 (`39bd2c4` to `11568a6`) made fourteen findings: two
blockers, five major and seven minor. Each was checked against the code,
DESIGN 14.7 and 17, the appendix (R10 and its scheduler), ADR 0059 and
the CIP ("Dissemination, recovery and retention"). All fourteen are
confirmed; none is rejected. One pair is one defect seen twice (F212
with F223). Thirteen are resolved in the code, the tests or the records;
of F221 the message of a commit is left as it is, with its reason. Four
of them change the schedule of the requests, and one of those changes an
order DESIGN 14.7 states: three more things wait for the owner
(`deviations.md`, W34-15, items 5 and 10 to 12). The tests of the fixes
were not all written before the code was changed: the schedule was
rebuilt and its tests written beside it. Run afterwards against the
code as the review found it, eight tests of `cip_range_recovery.rs`
fail, five of them new and each for the defect it holds (F211, F212
with F223, F213, F224); the other new tests hold behaviour that was
right and unheld, or cannot be run against that code, and each fails
under a single change (`deviations.md`, W34-18). The code and the tests
of the fixes are `d44878f`. ADR 0059 is amended.

- **F211 (BLOCKER; range recovery stalls at every epoch install)** — the
  tick that installs an epoch lets go of the links and looks at the
  ranges in the same transition. Every declared range ended a pass as
  `NoPeers` there, was reported to the application, and rested for
  `retry_ticks` beside the links that formed a slot later; under epochs
  no longer than `retry_ticks` a range that met an install was never
  asked for again. Against the appendix's R10, the documentation of
  `on_epoch_installed` and ADR 0059, and recorded nowhere. Checked:
  confirmed in `pursue` and in `handle_slot_tick`, and through `apply`
  in the order a running node installs (the inputs prepared, then the
  tick of the epoch's first slot, then a link); the package's tests
  installed in another order (`cip_install` ticks before it hands over
  the inputs) and wrote the links before the next tick. **Resolution**:
  the first of the two the review named. A range is not rested while
  the node holds no link with a peer it may ask: the first look that
  finds one asks. The application is told `NoPeers` once, and only when
  `catchup_fallback_ticks + request_timeout_ticks` have passed since
  the install (`Requester::epoch_began`, `Hunt::alone`), the time a
  round gives the links of an epoch. Waking a rested range from the
  handshake's transition (the appendix's `on_link_active`) was not
  taken: it puts the requester there. Tests:
  `a_range_is_asked_for_at_the_first_tick_with_a_link_after_an_install`
  (production order, a rest longer than the epoch),
  `an_epoch_install_takes_back_that_nobody_could_be_asked`,
  `a_range_nobody_can_be_asked_for_waits_for_a_link_and_is_told_after_a_while`
  (beside the requester); `a_node_without_a_link_reports_that_it_has_nobody_to_ask`
  reads with the report at the fifteenth tick and a request at the
  first tick with a link. The module's documentation, that of
  `retry_ticks`, of `UnrecoverableReason::NoPeers` and of
  `on_epoch_installed`, ADR 0059 and W34-5 say what is built.
- **F212 (MAJOR; a linked peer can keep a range to itself)** and **F223
  (MAJOR; the same, as an attack)** — after any answer that brought a
  message its peer was asked for the rest, with no bound: a peer that
  answered each request a tick before its time with the highest message
  alone was the only peer asked for the range, at one position in nine
  ticks under the defaults, with no strike and nothing told. Checked:
  confirmed in `Hunt::take` and `pursue`, and through `apply` with three
  linked peers of which one drips. **Resolution**: F223's rule, with
  one change. The peer is preferred after progress only if its answer
  came within a tick of the request (`RangeAsk::sent`, `PROMPT_TICKS`)
  or its run was every sequence number asked for
  (`RangeOutcome::Progress { whole }`, a `Complete` response);
  otherwise the turn passes. F223 named a run that reaches the first
  sequence number of the request: a peer that answers late with the
  lowest message alone meets that and keeps the range, which a test
  written before the rule was narrowed showed
  (`a_peer_that_drips_a_range_out_from_below_does_not_keep_it_either`:
  not filled in sixty ticks, six answers of the one peer). The
  preference is not dropped, which would give every slow peer its
  share of each chunk. Tests:
  `a_peer_that_drips_a_range_out_does_not_keep_it_from_the_others` (a
  range of 150 positions is filled at the tenth tick, one of them by
  the dripping peer),
  `a_peer_that_brought_little_and_late_is_not_asked_for_the_rest_first`,
  `a_slow_peer_that_brings_all_that_was_asked_is_asked_for_the_rest`.
  **Left, and for the owner** (W34-15, item 10): a peer that answers at
  once with one message keeps the preference, at one position for each
  exchange; and a peer that answers late with all of each request keeps
  it at sixty-four positions for each.
- **F213 (MINOR; an epoch install keeps the hints that wait)** — W34-4
  and the module's documentation said an install ends a hint;
  `begin_epoch` let go of those the ranges had and not of those that
  waited for a range to be declared. Checked: confirmed.
  **Resolution**: an install lets go of them. Test:
  `an_epoch_install_lets_go_of_the_hint_for_a_gap_that_is_not_declared`.
- **F214 (MINOR; `Busy` is not counted "in a row")** — the count ran
  from the range's last progress, so `Busy` answers with `Empty`
  answers or failures between them added up to the ninth. Checked:
  confirmed in `Hunt::take`. **Resolution**: any outcome that is not
  `Busy` ends the row. Test:
  `a_row_of_busy_answers_ends_with_an_answer_of_another_kind`.
- **F215 (MAJOR; the plan's test of a disconnect does not hold "without
  exclusion")** — a node that excludes a peer whose session ended as it
  excludes one that timed out passed it and every other test: under
  the fixture's timeout of two ticks the exclusion and the range's rest
  ended at one tick. The row of W34-16 that names the test was wrong in
  that form. Checked: confirmed by the times. **Resolution**: the test
  has a timeout of four ticks, and asserts that nothing is told and
  nothing rests while nobody is linked, and that the peer is asked at
  the first tick its link is back. It fails with the peer excluded and
  with the peer counted as asked. The row is corrected.
- **F216 (MAJOR; the hint is tested for a stream's first message
  alone)** — checked: confirmed; the three tests of the hint each bring
  the first message of a stream. **Resolution**:
  `the_peer_that_brought_a_message_above_the_head_is_asked_first`.
- **F217 (MINOR; no test holds the conflict in the one update of a
  response)** — checked: confirmed. **Resolution**:
  `a_run_that_does_not_lead_to_what_the_node_holds_is_told_as_a_conflict`.
- **F218 (MINOR; no test holds that a range revealed beside one that is
  being asked for is a range of its own)** — checked: confirmed.
  **Resolution**:
  `a_range_revealed_beside_one_that_is_being_asked_for_is_a_range_of_its_own`.
- **F219 (MINOR; seven behaviours stated as built and held by no
  test)** — checked: each confirmed by reading the tests there were.
  **Resolution**, a test for each: (a) a valid catch-up response ends
  the exclusion
  (`a_peer_excluded_from_range_requests_is_still_asked_for_heads`,
  which goes on to it); (b)
  `a_busy_to_a_range_request_ends_the_catch_up_requests_at_the_peer`;
  (c) `a_peer_whose_link_was_gone_when_it_answered_is_asked_again`;
  (d) `an_epoch_install_takes_back_that_nobody_could_be_asked`; (e)
  `of_two_ranges_met_at_one_look_the_higher_is_asked_for_first`; (f)
  `what_a_response_filled_below_a_missing_position_is_not_verified`;
  (g) `an_epoch_install_lets_go_of_the_waits_for_busy_peers_and_of_the_turns`.
- **F220 (MINOR; the property never moves the honest peer)** — the
  honest peer was the node numbered 7, whose key is the last of the
  six, in every case, and W34-16 said "anywhere in the order of the
  keys". Checked: confirmed. **Resolution**: the linked peers are a
  draw of some of the six and the honest one is any of them; sixty-four
  cases where there were thirty-two; the bound of eighteen ticks
  stands. W34-16 says what the property was.
- **F221 (MINOR; the tests came after the code, and the table that
  stands in for the order is wrong in one row and misses others)** —
  checked: confirmed. **Resolution**: the row is corrected, and W34-18
  has the single changes of this review with the tests each fails. The
  order cannot be undone, and stays the owner's to take or not (W34-15,
  item 9). **Not done**: the message of `fdb9a2b` says three tests came
  with it where it was two tests and assertions in a third. No commit
  of this lane is rewritten, so the message stands and W34-16 says what
  it should have said.
- **F222 (BLOCKER; the work for one answer grows with everything the
  node misses)** — every range response that answered a request had the
  node read the track of every stream with a missing range twice, copy
  every record of a range with the peers asked for it, and sort every
  range that was due; and every answer is followed by the next request.
  Sixty-four ranges for each of some registered keys on an open topic,
  which their publishers make by never publishing the even sequence
  numbers, cost every subscriber that work for every `Empty` answer:
  37 ms for a response beside 64,000 ranges in the review's
  measurement. Checked: confirmed by reading `range_response`,
  `sought`, `survey` and `ask_ranges`; the figures were not measured
  again. **Resolution**: a look reads the tracks that changed since the
  last one (`Tracks::take_changed`, which stands where the record of
  every gapped stream stood; `survey_ranges`), moves the record of a
  range and copies it only for the upper parts of one that a message
  split, keeps the streams that have a range to ask for in the order
  of their turns (`Requester::queue`) and the ranges that rest by the
  tick their rest ends (`Requester::wakes`), and turns to one stream
  for each request it makes and to `LOOK_SPAN` (32) more at the most.
  Whether a stream's allowance covers a message is asked for the
  streams a look turns to. Tests:
  `a_look_turns_to_a_bounded_number_of_streams_and_comes_to_each`,
  `the_streams_whose_missing_ranges_changed_are_named_once`,
  `a_request_for_a_range_that_is_gone_is_pending_no_longer` (a look
  that is handed no stream changes nothing). **Left**: an epoch install
  goes through every range once, and a review of the publishers'
  standing names every stream with a missing range as changed, once;
  what a look costs after the change was not measured, and the tests
  hold what it reads and turns to, not its time.
- **F224 (MAJOR; older ranges nobody can fill keep a later gap from
  being asked for)** — the ranges were asked for strictly by age under
  one bound of eight requests, a range that ended a pass rested for
  `retry_ticks` and kept its age, and so the planted ranges of F222
  came before every gap that an honest stream suffered after them. It
  is DESIGN 14.7's "in order of age", built as written; DESIGN 17
  lists the starving of range recovery as met. Checked: confirmed in
  `ask_ranges` and `begin_anew`. **Resolution**: the streams take turns, a
  turn is one request, the stream whose turn came longest ago is the
  next and a new one joins behind those that wait; within a stream the
  ranges go by age, and a range whose pass ended without a message of
  it is from then on the youngest of its stream. Tests:
  `a_gap_on_a_stream_of_its_own_is_not_kept_waiting_by_the_older_gaps_of_other_streams`,
  `a_new_stream_waits_for_one_turn_of_each_stream_and_not_for_every_older_range`
  (behind twenty streams of eight ranges each that nobody fills, the
  new stream's request is the twenty-first, where 160 ranges were older
  than its own),
  `a_range_whose_pass_ended_goes_behind_the_other_ranges_of_its_stream`.
  **For the owner** (W34-15, item 5): this is a correction to the
  order DESIGN 14.7 states, the smallest that meets section 17; a share
  of `max_inflight_total` for each topic would not reach the streams
  of one topic.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 2,159 tests pass in the library (2,138 before), and
the six of the pin with their recorded digests.

## Addendum 34 — 2026-12-09 (WP22 review findings F225–F238)

Numbered in the lane that built WP22, and renumbered when the lanes
were joined: the commit messages of the package call these findings
F168 to F181 and the two of addendum 35 F182 and F183, numbers the lane
that built WP26 had used at the same time.

The review of WP22 (`46aab56` to `0be81fe`) made fourteen findings, two
major and twelve minor; two of the minor ones are the same finding from
two reviewers (F228 and F234), and two more are one defect seen from
two sides (F227 and F235). Each was checked against the code, DESIGN
13.2 to 13.5, appendix C 2.6 and 2.7, and the source of tokio 1.52.3.
All fourteen are confirmed. Twelve are fixed in `6c3501c`, `c26e80d`,
`45da0dd`, `a7d33fb`, `6db240d` and `9817590`; F228 and F234 are about
a commit message, which the lead reworded before the push. The package has no ADR of
its own; what changed is in `deviations.md`, W22-5 to W22-7, W22-10,
W22-11 and W22-13.

- **F225 (MAJOR; a session's writer and its write deadline starved by
  the reader)** — `run_session` asks the close decision, the reading
  loop and the writing loop in one task, in that order. The reader
  uses up the task's count of operations (128, which is 64 small
  frames) whenever its peer keeps data ahead of it, and everything the
  writer waits on is then told to wait: its queue, the connection, and
  the timer inside `timeout(write_timeout, ..)`. Checked: confirmed,
  with two tests over the pipes in memory that fail on the code as it
  was (a frame offered to a peer that floods was never written in
  10,000 turns of the scheduler; a peer that floods and reads nothing
  kept its session past twice the write deadline). The design has two
  tasks (App C 2.7.1) and W22-7, which merged them, did not record
  this. **Resolution**: the writing loop runs under
  `tokio::task::unconstrained` and gives the task's turn back after 32
  frames of its own count; one task and one place for a session's end
  are kept. W22-7 records the cost and the remedy, and the note at
  WP23 says what the three queues have to keep.
- **F226 (MINOR; a replaced session can end as lost and send no
  `Close(Duplicate)`)** — `install` gives the reason and drops the
  handle in one step, and the queue's sending end goes with the
  handle; a session's task in the middle of a turn on another thread
  sees the queue close first. Checked: confirmed by reading; not
  reachable on the single thread the in-crate tests run on.
  **Resolution**: `write_frames` returns why it stopped, and
  `end_of_writing` ends a session whose handle is gone for the reason
  the handle was given. Tested as its two pieces (W22-13).
- **F227 (MINOR; `dns_timeout` bounds the dial's wait and not the
  lookup)** — the system's resolver runs on the runtime's blocking
  pool and a dial that gives up leaves the thread there. Checked:
  confirmed (`net/addr.rs` uses `spawn_blocking` for a name; the pool
  has 512 threads and the chain follower's poll uses it too). The
  sentence of W22-6 that a registry entry "costs the node one attempt
  at a time" did not hold for lookups. **Resolution**: with F235.
- **F228 (MINOR; the subject of `46aab56`)** — the commit has no blank
  line after its subject, so git reads its first paragraph as the
  subject. Checked: confirmed; the body and both trailers are intact
  and the commit was local only. **Resolution**: the lane does not
  amend or rebase; the lead reworded the message before the push, and
  the hashes in this addendum are the ones after it.
- **F229 (MAJOR; a handshake deadline of `Duration::MAX` refuses every
  connection)** — the accepting side added the deadline to the moment
  of the accept and read an overflow as that moment. Checked:
  confirmed by a test that fails on the code as it was (the Hello
  cannot be written: the pipe is closed). It contradicts `limits.rs`
  ("every other value is taken as it is") and the dialling side, where
  the runtime's timeout takes the same value as no deadline.
  **Resolution**: `peer::deadline` reads a time the clock cannot count
  to as thirty years; `limits.rs` and W22-10 say so.
- **F230 (MINOR; four rules no test held)** — a Hello deadline above
  the handshake's; the entry removed from the table at a session's end
  and at a failed dial; a frame of exactly the limit; the listener's
  pause after a failed accept. Checked: confirmed; each single change
  left every test passing. **Resolution**: a test for each, the last
  with a fabric of pipes that can be told to fail an accept; each
  change now fails its test (W22-13).
- **F231 (MINOR; an assertion on the wall clock)** —
  `a_connection_that_says_nothing_is_closed_at_the_hello_deadline` in
  `tests/tcp_transport.rs` compared elapsed real time with the
  deadline. Checked: confirmed; the constitution forbids it and the
  file's header denied it. **Resolution**: the comparison is removed;
  the state the test waits for still tells the Hello's deadline from
  the handshake's. Header and W22-11 reworded.
- **F232 (MINOR; decisions that leave no event)** — a failed dial, the
  frames dropped with it, in `offer`, in `install` and at a session's
  end, a connection refused for want of a handshake place, and a
  failed accept, which had no count either. Checked: confirmed
  against the constitution's rule on observable transitions.
  **Resolution**: an event at each point with the peer and the count
  (`dial.failed`, `dial.frames_dropped`, `dial.name_unresolved`,
  `send.dropped`, `handshake.no_place`, `accept.failed`,
  `accept.connection_failed`; `session.closed` carries the frames
  unwritten), and the count `accepts_failed`. Levels in W22-13. Host
  names stay out of the log. No test reads an event.
- **F233 (MINOR; a property's comment claims what it does not
  assert)** — `bytes_without_the_key_give_no_payload` said that no
  more is held than a frame may be. Checked: confirmed.
  **Resolution**: the clause is cut and the comment names the two
  tests that hold the bound. Asserting the reader's capacity in the
  property would pin how the runtime grows a buffer.
- **F234 (MINOR; the subject of `46aab56`, again)** — the same as
  F228, from a second reviewer, with CONTRIBUTING.md's rule on the
  summary line. As F228.
- **F235 (MINOR; lookups that outlive their deadline are not
  bounded)** — F227 as an attack: identities registered with names
  that a name server never answers, each dial starting up to three
  lookups, no backoff, and the pool filled. Checked: confirmed from
  the code and tokio's source; not run. **Resolution**:
  `TransportLimits::max_name_lookups` (8). The resolver is handed a
  place with the question; the system resolver moves it into the
  blocking call, so it is given back when the call returns. The time
  a lookup is given covers the wait for a place, and a name that gets
  none did not resolve. Two tests on the paused clock and one on
  sockets. What stays possible is recorded in W22-6 and at WP24: all
  eight places held by names that never resolve.
- **F236 (MINOR; a registered identity can flood the log)** —
  `session.established` and `session.closed` were at info and nothing
  limits how often a peer opens a session. Checked: confirmed.
  **Resolution**: both at debug, with the reason beside them, until
  WP24 limits sessions; both are counted.
- **F237 (MINOR; the listener sleeps after any accept error)** — on
  systems that report a connection reset before the accept as an
  error of `accept`, ten aborted connections a second keep the
  listener asleep. Checked: confirmed by reading; the reviewer found
  it not reachable on this Linux kernel. **Resolution**: the pause is
  for an error that is not known to be of one connection; an error of
  one connection is followed by the next accept at once. Tested with
  the fabric of pipes on the paused clock.
- **F238 (MINOR; a dial that panics leaves its peer out of reach)** —
  the table is told of a dial's end from `install` or `dial_failed`
  and from neither after a panic in the directory, the resolver or the
  signer. Checked: confirmed by a test with a directory that panics
  once, which fails on the code as it was. **Resolution**: a dial
  holds a guard that tells the table when it is dropped without a
  session.

Ten single changes were made in the checkout, the test written for
each run against it, and the files put back; every one fails its test
(W22-13 lists them).

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 2,018 tests pass in the library (2,005 before), the
twelve of `tests/tcp_transport.rs`, and the six of the pin with their
recorded digests.

## Addendum 35 — 2026-12-09 (the check of the WP22 fixes: F239–F240)

Numbered in the lane that built WP22, like addendum 34.

The check of the fixes for F225–F238 (`6c3501c` to `df222f3`) made two
findings, one minor and one a trade-off to be recorded. Each was checked
against the code and `deviations.md`, W22-6 and W22-13. Both are
confirmed. One log level was changed; nothing else a node does.

- **F239 (MINOR; a registered peer sets the rate of `dial.failed`, at
  info)** — `9817590` put the event at info, and its comment and W22-13
  said that a dial is started by a message of the node's own. The node
  answers a peer's requests (`accepted_reply` and `reject_over_capacity`
  in `src/state/handlers/mod.rs` send to the emitter). A peer registered
  with no endpoint, or with one the address policy refuses, opens a
  session, sends requests and closes; each answer finds no session and
  starts a dial, `reach` returns at its first poll, and one line is
  written. Two lines at info for a session before `9817590`, one for a
  request after it, and nothing limits requests until WP24: F236 half
  undone. Checked: confirmed by reading `offer`, `dial_failed`, `reach`
  and `accept_session`, which asks only whether the peer is registered;
  `a_peer_with_no_endpoint_is_a_peer_that_does_not_answer` shows one
  failed dial for each message sent. Nothing runs a node on
  `TcpNetwork` yet. **Resolution**: `dial.failed` at debug, with the
  reason beside it, until WP24 has a backoff; `dials_failed` counts as
  before. The other event at info, `dial.frames_dropped`, was looked
  at: with the limits as they are a peer cannot bring it about (W22-13).
  No test: the constitution keeps tests from reading the log, and the
  count already has its test.
- **F240 (a trade-off, recorded; eight lookups where there were 512)**
  — F227 and F235 bounded the name lookups in flight to eight places.
  Stalled lookups had to take the whole blocking pool before; now
  about eight leave every other named endpoint unresolved
  (`not_in_time`). One dial holds up to three places, and the next
  message starts another dial, so two or three registry entries with
  such names, to which the node keeps sending, are enough. Checked:
  confirmed; four endpoints, 5 s for a name and 15 s for a dial give
  three lookups, and a place is held until the system's resolver
  returns. The bound is still the better side: without it the same
  entries held the threads every blocking call of the process needs.
  **Not changed, and recorded**: W22-6 has the numbers, and the note
  at WP24 says what the backoff has to cover. Literal addresses are
  not affected.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 2,235 tests pass, 2,018 of them in the library and
the twelve of `tests/tcp_transport.rs` among the rest, as before, and
the six of the pin with their recorded digests.

## Addendum 36 — 2026-12-10 (WP23: what the build found in the design, F241–F245)

Numbered in the lane that built WP23. These are findings of the build
itself, not of a review: places where the design's documents could not
be built as written, or disagree with one another. Each is recorded
with what was built in `deviations.md` (W23-2 to W23-8), and the first
is a decision the owner has to confirm.

- **F241 (MAJOR; the design's rule for `PeerDisconnected` leaves a link
  one end holds and the other does not)** — DESIGN 6.2, App C 2.7.2 and
  T084 say the event when a session ends "without replacement". WP21
  reasoned two cases in which that is not enough (W21-4): a session
  replaced by one opened from the same side after the peer had seen the
  first one end, and a session closed as the duplicate of a collision
  after the peer had. Checked: confirmed by test. With two states of
  the CIP profile and a model of the network between them
  (`src/state/tests/cip_session_pairs.rs`), each case under the
  design's rule ends the epoch with the link `Active` in both
  directions at one node and absent at the other
  (`a_node_not_told_of_a_replaced_session_keeps_a_link_its_peer_dropped`),
  and the property over random schedules finds such a case by itself
  when it is run under that rule. **Resolution**: the node is told of
  the end of every session its network held (W23-2). Under it the same
  two cases, the six orders of a simultaneous open and 2,000 random
  schedules end with the same links at both nodes. The other repair,
  in the core's dial pass, is left to the owner.
- **F242 (MINOR; the plan and App C disagree on what a full data queue
  drops)** — T084 and PLAN have "a full data queue drops the oldest
  data"; App C 2.7.3 and its D10 have "drop the newest frame".
  **Resolution**: the oldest, with the reason in W23-6.
- **F243 (MINOR; App C 2.7.2 has a closed session go on delivering)** —
  "its reader keeps delivering until end of stream or `close_drain`",
  for a session that is replaced or closed. A frame delivered after
  the word that its session ended is what W21-4 forbids, and one
  delivered before it from a session already given up is undone by the
  word. The same paragraph has the replaced session's writer drain its
  control queue on the old session, where the peer may no longer read.
  **Resolution**: a session delivers nothing once its end is decided
  (W23-3, as W22-7 had it), and the frames that waited are moved to
  the session that stays (W23-5).
- **F244 (MAJOR until WP24; a dead session a node opened keeps the
  peer out)** — DESIGN 13.2 decides between two authenticated sessions
  by the keys alone. A session the smaller key opened, dead at the
  other end and not seen to be at this one, wins against every dial
  of the peer for as long as this node writes nothing on it, and for
  minutes when it writes and nothing answers (F248); no keep-alive
  exists before WP24. Checked: by reading `install` and
  `keeps_new`; the model of F241 has the case among its schedules and
  comes to rest only because it lets every end see a dead connection
  in the end. **Not changed, and recorded** (W23-4): the rule is the
  design's and is right for a simultaneous open; `dead_after` is
  WP24's, and the note there says what would bound it sooner.
- **F245 (MINOR; "no queued message is lost" is not had as worded)**
  — T084 asks it of a simultaneous open. A frame written on the
  session that goes, and not read before the peer gave that session
  up, is lost, and nothing in session version 1 tells the writer.
  **Resolution**: the frames that still waited are moved, and the
  test is of that (W23-5). *Corrected by the review (F246, addendum
  37)*: this entry first said "cannot be had", and gave as a
  possibility what is the outcome of the plan's own scenario. It can
  be had, in two ways W23-5 names, and is not, by decision; and the
  test named here is of a reconnect and not of a simultaneous open.

DESIGN 13.5 gives `flush_and_close` a `deadline` argument; the time is
the transport's `shutdown_flush` (W23-8). No finding: WP21 had already
noted it.

Gates after the package: formatting clean; clippy clean with all
targets and all features; 2,279 tests pass in the library (2,253
before), 13 in `tests/tcp_transport.rs` (12 before), and the six of the
pin with their recorded digests.

## Addendum 37 — 2026-12-10 (the review of WP23: F246–F254)

Numbered in the lane that built WP23, like addendum 36.

The review of WP23 (`f65c6b4` to `0c671e8`) made twelve findings.
Several say the same thing from different reviewers; counted once they
are nine, two of them major. Each was checked against the code, the
design and the CIP. All nine are confirmed. What changed is in
`deviations.md`, W23-13, and in the commits `cd5aa64` (F247) and
`a2e133c` (F246, F248, F250, F251).

- **F246 (MAJOR; a simultaneous open loses half of what was queued,
  and its test did not look)** — found twice. T084 and PLAN have
  "no queued message is lost", App C 4.3 "every frame queued on either
  side before the collision is delivered exactly once", and `spec.md`
  has the clause in acceptance scenario 3 of User Story 5 (*added by
  the check of the fixes, F255, addendum 38*).
  `a_simultaneous_open_ends_with_the_one_session_the_smaller_key_opened`
  asserted that no count of dropped frames moved and that what arrived
  was a part, in order, of what was sent; with nothing arriving it
  passed. Checked: confirmed by reading and by the test. Each node's
  dial completes at its own end first and writes there what waited for
  it (`install`); the smaller key's node refuses the other session
  when it is authenticated (`keeps_new`) and reads nothing from a
  refused session (`run_session`); so the three frames of the larger
  key's node are lost and no count moves. W23-5 and F245 gave this as
  a possibility and named a test of a reconnect as the test of the
  clause. **Resolution**: nothing a node does is changed. The test
  asserts the two mailboxes exactly (the word and three frames at the
  larger key's node, nothing at the smaller key's), W23-5 and F245
  say what is lost and in which order of events, and the two ways to
  keep the promise are put to the owner (W23-11) with the reason
  neither was built: writing again on the session that stays forms no
  link sooner while W23-2 stands and needs a store of written frames;
  a refused session that goes on delivering is what W23-3 decided
  against.
- **F247 (MAJOR; a shutdown does not wait for a dial that was asked
  for and has not run)** — found three times. `Running::new` was in the
  dial's task (`dial.rs`), which runs after `offer` has sent the
  request and `serve_dials` has spawned it; `flush_and_close` waits
  for the count to be zero, and it was. `Node::shutdown` calls the
  flush straight after its loop's last sends, so a notice for a peer
  with no session was not waited for (App C 2.7.6, G16). Checked:
  confirmed by a test written first, which fails on the code as it
  was: nothing written and no session over when the call returned.
  The review saw it on a runtime of four threads in 15 of 200 runs
  of the shape of `Node::shutdown`; that was not run again here.
  **Resolution**: the table counts a dial where `offer` asks for it,
  under its lock, and until `install` or `dial_failed` takes its
  entry; the dial's task counts nothing; the comment that said
  otherwise is gone (W23-8).
- **F248 (MINOR; `write_timeout` does not bound a dead session)** —
  W23-4, F244 and the note at WP24 said that a dead session this node
  opened is seen to fail after `write_timeout` when something is
  written and nothing answers. Checked: confirmed. `write_frames`
  bounds `finish_frame`, which returns when the socket has taken the
  bytes, and a socket takes a few hundred bytes at once. The transport
  tests reach that deadline with frames of 40,000 bytes on a small
  pipe only. **Resolution**: the three texts corrected. The case is
  bounded by the operating system giving up when the node writes, and
  by nothing when it does not; a Ping at the refusal needs a deadline
  for its Pong.
- **F249 (MINOR; the node's own dial can replace a working session
  the peer opened)** — `install` leaves the dial under way when it
  takes a session the peer opened. With the smaller key the dial's
  session then takes that session's place, and under W23-2 both ends
  drop the links formed over it until the next dial pass. Under the
  design's rule the replacement cost nothing. It needs no simultaneous
  open: a slow dial is enough. Checked: confirmed;
  `of_two_sessions_opened_from_opposite_sides_the_one_the_smaller_key_opened_stays`
  has the case and expects the word. **Not changed, and recorded**
  beside W23-2, with the remedy (give up a dial that has not written
  its Finish once an authenticated session is held), which changes a
  sentence of DESIGN 13.2 and is put to the owner (W23-11).
- **F250 (MINOR; the socket test of a simultaneous open asserts an
  order)** — it had each node either replace or refuse one session,
  and told exactly when it replaced one. A node that reads its peer's
  `Close(Duplicate)` on its own session before the peer's session is
  there does neither and is told. Checked: confirmed by reading; the
  reviewer drove that order by hand in the crate and could not make
  the socket test fail in 900 runs. **Resolution**: the test asserts
  at most one of the two, and that the node was told exactly when the
  session that went was not refused; the assertion that nothing was
  dropped at a session's end is gone, since in that order something
  can be. The exact counts stay in the test on the paused clock.
- **F251 (MINOR; three behaviours no test held)** — the recovery
  queue's own bound in `Shared::queue`; the queue a frame keeps while
  it waits for a dial, at `install` (W23-6 claims it; only `DialQueue`
  was tested); the early return of `begin_flush` (the text of
  `flush_and_close` claims it). Checked: confirmed, each change left
  every test of the transport passing. **Resolution**: a test for
  each (W23-13); each change now fails its test.
- **F252 (MINOR; T084 is ticked and says "tests first")** — the tests
  were written after the code (W23-10). Constitution Principle II and
  the plan's rule 2 have them first. Checked: confirmed; the record
  said so and the task line did not. **Resolution**: the line of T084
  says it, W23-10 names the departure, and it is put to the owner
  (W23-11). Nothing is redone.
- **F253 (MINOR; sessions that are closing are outside every count)**
  — a replaced or refused session reads and discards for up to
  `close_drain` after its `Close`, out of the table and with its
  handshake place given back; each replacement also puts one word in
  the mailbox without a place in the window. Checked: confirmed. 300
  sessions opened one after the other as one identity, the old
  connections kept open, on the paused clock: 300 established, none
  closed, 299 replaced, 299 words in the mailbox, one entry in the
  table. **Not changed, and recorded** at WP24: the cap on sessions
  has to count a session until its task ends, and the rate of
  authenticated sessions has to be bounded for an identity. Before
  this package a registered identity could already open sessions
  without limit (F236).
- **F254 (MINOR; the pace of the recovery exchange has no task)** —
  App C 2.7.3's `recovery_out_rate` is in WP23's scope in the plan,
  was left to WP24 (W23-6, W23-12), and is in neither the scope nor
  the tests of WP24 in `PLAN.md` and `tasks.md`. Checked: confirmed.
  **Resolution**: T087 has the test and T088 the scope. `PLAN.md` is
  the design's and is not edited.

Gates after the changes: formatting clean; clippy clean with all
targets and all features; 2,283 tests pass in the library (2,279
before), 13 in `tests/tcp_transport.rs`, and the six of the pin with
their recorded digests.

## Addendum 38 — 2026-12-10 (the check of the WP23 fixes: F255)

Numbered in the lane that built WP23, like addenda 36 and 37.

The check of the fixes for F246–F254 (`cd5aa64` to `91bc6ad`) made one
finding, minor and of the record only. It was checked against
`spec.md` and `deviations.md`, W23-5 and W23-11. Confirmed. No code
and no test changed.

- **F255 (MINOR; what is put to the owner about "no queued message is
  lost" understates what it departs from)** — W23-5, W23-11 and F246
  cite the clause of the plan's test (T084) and App C 4.3. The same
  promise is acceptance scenario 3 of User Story 5 in `spec.md`:
  "exactly one session remains, the one initiated by the smaller key,
  and no queued message is lost". No entry of WP23 named it. Checked:
  confirmed; the scenario is there in those words, and it is the
  scenario T084 serves. If the owner lets the loss stand, an
  acceptance scenario of the spec is not met as built in its last
  clause, not only a test of the plan. **Resolution**: W23-5 and
  W23-11 say so, F246 names the scenario, and so do the lines of WP23
  in `tasks.md` (`deviations.md`, W23-14). `spec.md` is not edited:
  the scenario stays as written until the owner decides whether it or
  the code changes, and the ADR of WP24 records which.

Gates after the change: formatting clean; clippy clean with all
targets and all features; the tests pass with the counts of addendum
37 and the six of the pin with their recorded digests.

## Addendum 39 — 2026-12-10 (WP24: what the build found in the design, F256–F260)

Numbered in the lane that built WP24. Like addendum 36 these are
findings of the build itself, not of a review: places where the
design's documents disagree with one another, do not say what is to be
built, or say something that cannot be built as written without a
fault. Each is recorded with what was built in ADR 0056 ("Where the
design documents differ, and what was built").

- **F256 (MINOR; the two documents give an evicted session different
  reasons)** — App C 2.7.4: "close (with `Unlinked`) the session whose
  peer is not in the link view and whose `last_protocol_frame` is
  oldest". DESIGN 13.3: "`Close(Busy)` is sent only when refusing or
  evicting a session that carries no link." Checked: confirmed, both
  texts as quoted. **Resolution**: DESIGN stands. An evicted session is
  told `Close(Busy)`, which is what happened to it: the node had no
  room. `Close(Unlinked)` is said to a session that carried no link for
  `unlinked_grace`
  (`a_full_table_of_sessions_evicts_the_longest_idle_and_the_newcomer_proceeds`,
  `a_session_with_no_link_for_a_minute_is_closed_with_close_unlinked`).

- **F257 (MINOR; the eviction rule does not say which session goes when
  the bound reached is that of the sessions peers opened)** — Both
  documents say that a session which "would exceed a cap" evicts the
  unlinked session that was idle the longest. There are two caps
  (`max_sessions`, and `max_inbound_sessions` of them), and when the
  second is the one reached the longest idle can be a session the node
  dialled: it goes, and the sessions peers opened are one more than
  they may be. Checked: by test. With three sessions allowed, one of
  them opened by a peer, a node that holds one it dialled (the idler)
  and one a peer opened, and is opened a third to, ends with two that
  peers opened under the rule as worded
  (`the_sessions_peers_opened_have_a_bound_of_their_own`, which fails
  when the one line that tells the two cases apart is taken out).
  **Resolution**: when the sessions peers opened are as many as there
  may be and the newcomer is one more of them, the one that gives way
  is one a peer opened. A session the node dials is not held to that
  bound and can make any unlinked session give way.

- **F258 (MAJOR; a backoff keyed on a socket address lets one registry
  entry delay the dials to another peer)** — DESIGN 13.4: "backoff is
  keyed on the identity and on each resolved socket address". Read as
  two keys, the second is shared by every peer whose registry entry
  names that address, and a registry entry is written by its operator.
  A registered peer M names the address of a peer V as its own
  endpoint. Each time the node's state addresses M, the dial to M
  connects to V's address and fails there (V answers no Hello that
  names M), the address waits, twice as long each time and up to a
  minute, and the node's own dials to V pass V's address over for that
  time. M pays one deposit and needs to share one topic with the node.
  Checked: by reasoning on the design's text; nothing was built that
  way. **Resolution**: an address, and a name, is remembered under the
  peer the dial was for (`admission::Unreached`), so the failures of
  one entry's endpoints touch the dials for that entry and no other
  (`a_wait_is_kept_for_each_address_of_each_peer`, in which the same
  address is dialled for a second peer while it waits under the first,
  and `a_wait_is_keyed_by_identity_and_by_address`). What is left: a
  registry entry can still point a node's dials at somebody else's
  address, once for each wait of that entry, which is what the address
  policy and the backoff of the peer bound.

- **F259 (MINOR; with waits of one length a dial whose time is used up
  by endpoints that never answer does not come to the peer's others)**
  — A dial looks at four endpoints in fifteen seconds and gives a
  connection five. Three endpoints that never answer use up the dial's
  time before the fourth. The per-address backoff is there to pass
  those over, and does not: the addresses and the peer fail in the
  same dial, wait from the same moment, and are free again together,
  so the dial that follows the peer's wait tries the same three. (With
  a random part drawn for each, as the design's text suggests, the
  three are passed over only when all three happened to draw longer
  than the peer.) Checked: by test,
  `a_dial_whose_time_ran_out_comes_to_the_other_endpoints_next_time`,
  which fails without the rule below. **Resolution**: when a dial's
  time ran out with endpoints of the peer it had not come to, the
  addresses it tried wait twice as long as the peer; the dial that
  follows passes them over and comes to the others. A dial that came
  to every endpoint has them wait as long as the peer
  (`the_addresses_of_a_dial_that_tried_them_all_wait_as_long_as_the_peer`).

- **F260 (MINOR; DESIGN 13.4 refuses with `Close(Busy)` where 13.3
  forbids it, and neither document says what happens beyond the
  headroom)** — DESIGN 13.4: "If nothing is evictable the new session
  is refused with `Close(Busy)`." DESIGN 13.3: "A session with a linked
  peer is never closed for capacity". App C 2.7.4 admits a linked
  newcomer and a session the node dialled "over the cap by at most 64"
  and is silent on the 65th. Checked: confirmed, the texts as quoted.
  **Resolution**: a session of a linked peer and one the node dialled
  is taken over the bound by at most `session_headroom`; beyond that
  it is closed without a word and never told that the node is busy,
  and a session the node dialled that found no room is a failure of
  the peer for the backoff
  (`a_linked_peer_is_taken_over_the_bound_and_never_told_busy`,
  `a_session_the_node_dialled_is_taken_over_the_bound`).

## Addendum 40 — 2026-12-10 (the review of WP24: F261–F275)

Numbered in the lane that built WP24, like addendum 39.

The review of WP24 (`54ae122` to `db1e3c5`) made sixteen findings. Two
say the same thing; counted once they are fifteen: one blocker, three
major, eleven minor. Each was checked against the code, the design and
the CIP. All fifteen are confirmed; none is rejected. Thirteen are
resolved in the code, the tests or the record, one is recorded as a
departure with its reason (F274), and one is put to the owner and not
changed (F266). What changed is in `deviations.md`, W24-4, in ADR 0056,
and in the commits `d3dc183` (F261), `e2a0121` (F262, F265), `128dbe6`
(F263, F264, F267) and `6b33635` (F268 to F273).

- **F261 (BLOCKER; two Hellos that only name an identity close the
  handshake that identity has under way)** — DESIGN 13.2 step 3:
  "fewer than two pending inbound handshakes already claim this
  initiator identity (a third closes the oldest of them)". DESIGN 17:
  "Unauthenticated input never affects another connection". The two
  cannot both hold: a Hello is 129 public bytes that anyone can write
  or replay, and `Pending::claim` counted every place that claimed the
  identity, wherever it came from. A party with no key and no
  registration that wrote two such Hellos from two addresses between a
  peer's Hello and its Finish had the peer's connection closed, each
  time, and the peer then counted a failure of the node and waited.
  Checked: confirmed by a test written first, which failed on the code
  as it was (`handshakes_evicted_inbound` 1, no session). The rule as
  built was the design's, and the package's own test asserted the
  eviction. **Resolution**: a design correction, recorded in ADR 0056
  (item 13). A claim counts, and evicts, only among the handshakes of
  the source it came from itself: a third from one source that claims
  one identity takes the place of that source's oldest. A Hello from
  elsewhere touches nothing
  (`hellos_that_name_a_peer_from_elsewhere_do_not_close_its_handshake`,
  `a_claim_from_another_source_evicts_nobody`; the property of the
  table holds the bound for each source and identity). What bounds the
  handshakes that claim one identity from many sources is the table
  (64) and each source's own bounds, as for any other Hello.

- **F262 (MAJOR; the protection of a young session can be renewed
  without end)** — `make_room` took a session's age from the moment
  that session was established. A peer with no link that opened its
  session again every 4.9 s was never `eviction_min_age` old, never
  gave way, and a newcomer was told `Close(Busy)`: DESIGN 17's "linked
  and young sessions protected" turned into a way to squat. Checked:
  confirmed by a test written first. The fix the review proposed (keep
  the age across a replacement) is not enough: a peer that closes its
  session and opens the next has no session to replace, and is young
  again. That was checked by a second test, which failed too.
  **Resolution**: the age is that of the peer's stay, not of a
  session. A session that takes the place of another goes on with the
  stay, and so does one that follows the end of the last within
  `stay_gap` (a new limit, 60 s), also when the last was evicted. The
  ends are remembered in a bounded map (`admission::Stays`, at most
  `max_remembered`, forgotten after `stay_gap`)
  (`a_session_opened_again_is_as_old_as_the_first`,
  `a_peer_that_comes_back_within_a_minute_goes_on_with_its_stay`, two
  tests of the map and a property of its bound).

- **F263 (MAJOR; a name that was never looked up counted as a name
  that did not resolve)** — a name waits for one of
  `max_name_lookups` places. When the places were all held by lookups
  that had not returned, the name's dial counted a failure of the name
  and, with no other endpoint, of the peer: doubling waits up to a
  minute in which everything for that peer is dropped. The places are
  held by the names of other peers' registry entries, which whoever
  wrote them can have never resolve. Checked: confirmed by a test
  written first; the package's own test of the bound needed the peer's
  wait let pass before the honest peer could be dialled. Also found in
  the check: the one `dns_timeout` covered the wait for a place and
  the lookup together, so a name that had its place late was given
  what was left of the time. **Resolution**: a name that had no place
  in `dns_timeout` is passed over and has not failed; the resolver was
  not asked, the peer is not held to a wait for it, and the next dial
  asks again. A name that has its place has `dns_timeout` whole for the
  lookup from then (`the_name_lookups_in_flight_are_bounded`, which
  sends to the honest peer four times with no wait between and finds
  it dialled each time and nothing dropped for a wait;
  `a_name_that_waited_for_a_place_has_the_time_of_a_lookup_from_then`).
  One name can so take twice `dns_timeout` of a dial's time. What
  F240 recorded stands: while every place is held, no other name is
  looked up, and a dial with nothing but names ends without a session
  and drops what waited for it.

- **F264 (MAJOR; the rule of F259 does not hold when the peer failed
  more often than its addresses, nor among the addresses of one
  name)** — the addresses of a dial whose time ran out waited twice
  their own wait, and the peer its own. (1) After a short session, or
  a dialled session dropped for want of room, the peer has failed once
  more than its addresses; twice the addresses' wait is then no longer
  than the peer's, and every dial that follows tries the same silent
  addresses. (2) Whether there was more to come to was kept for each
  endpoint only, so a dial whose time ran out among the addresses of
  one name never came to the later ones. Checked: confirmed by two
  tests written first, each of which failed. **Resolution**: the
  peer's wait is taken first, and what the dial tried waits twice as
  long as the peer does now; and there is more to come to while an
  endpoint or an address of a name is left
  (`a_dial_whose_time_ran_out_comes_to_the_others_though_the_peer_failed_more_often`,
  `a_dial_whose_time_ran_out_comes_to_the_other_addresses_of_a_name_next_time`).

- **F265 (MINOR; ends the node decided itself, or that anybody on the
  path can cause, counted as failures of the peer)** — every end of a
  held session before `stable_after` was a failure of the peer for the
  backoff: (a) also a frame whose tag did not verify, which DESIGN
  13.3 and ADR 0056 hold against nobody; (b) also `Close(Unlinked)`,
  which a session a second old could be told because the moment it was
  first found without a link stayed with the peer's entry across a
  replacement. Checked: confirmed by a test for each, written first.
  App C 2.7.5 counts every session that "ends without replacement"
  before `stable_after`, so (a) is the design at odds with itself
  (App C 2.5: a tag failure "is not attributed to the peer").
  **Resolution**: a session that did not last is a failure of the peer
  when the peer ended it: its `Close`, or a connection that was lost
  (ADR 0056, item 15).
  An end for a bad tag, and every end the node decided (a violation, a
  timeout, no link, no room, a duplicate, a shutdown), is none. A
  session that lasted forgets the peer's failures whoever ended it.
  For (b) the minute for a link is each session's own and begins at
  the first look that finds that session without one. The review
  proposed to judge it by the age kept with the peer; with the stay
  of F262 that would close at once a session that follows a long
  stay
  (`a_session_that_ended_for_a_bad_tag_is_no_failure_of_the_peer`,
  `a_session_the_node_closed_itself_is_no_failure_of_the_peer`,
  `a_session_that_takes_the_place_of_another_has_a_minute_of_its_own_for_a_link`).
  What follows from (b): a peer with no link that opens its session
  again within the minute is not closed for want of a link. It could
  do the same before by closing its session first; its stay is as old
  as it is (F262), so it gives way when room is needed.

- **F266 (MINOR; the cool-off of a source lets one registered identity
  keep the others behind its address from opening a connection)** — a
  violation of a session a peer opened leaves alone, for
  `violation_cooloff`, the identity and the source the connection came
  from (an IPv4 address, or an IPv6 /64). An admissible identity that
  shares the address with honest peers (a carrier's translation, a
  provider's shared /64) and writes one malformed frame a minute, or
  two identities in turn, keeps every connection from there closed at
  the accept. The node can still dial those peers. Checked: confirmed
  by reading, and `a_peer_is_left_alone_for_a_minute_after_a_violation`
  asserts that a cooled source is refused whoever it claims to be.
  DESIGN 13.2 step 3 asks that "the identity and the remote address
  are not in cool-off"; no document says when an address enters one,
  and App C 2.4.3 and 2.5 have the identity only. **Not changed, and put to the
  owner** (ADR 0056, "What is put to the owner"). The cool-off of the
  source is what keeps a host with several identities from spending
  one after the other; without it the violation is still bound to the
  identity by the session's tag. Which of the two weighs more is a
  decision about the design. The three ways the review names are
  recorded there with what each costs.

- **F267 (MINOR; a dial whose session found no room was not counted as
  a dial that failed)** — the frames that waited were counted in
  `dropped_outbound_dial_failed`; `dials_failed` did not move and
  nothing was logged, while the two counts are documented with the
  same condition. Checked: confirmed by reading and by the assertion
  added to the test, which failed. **Resolution**: the session goes
  through `dial_failed` with the cause `no_room` and the peer's wait,
  which counts and logs it
  (`a_session_the_node_dialled_is_taken_over_the_bound`).

- **F268 (MINOR; three rules of the table of sessions no test held)**
  — found twice for the first of them. A second session with a peer
  already held is not one more at a full table; a node that shuts down
  makes no room; an evicted peer's entry stays while a dial to it is
  under way. Checked: confirmed, each change left every test passing.
  **Resolution**: a test for each
  (`a_second_session_with_a_peer_held_makes_nobody_else_give_way`,
  `a_node_that_shuts_down_makes_no_room`,
  `the_dial_to_a_peer_whose_session_gave_way_goes_on`), and each
  change fails its test. One change still fails none: an entry that is
  never removed at the eviction. It is removed a moment later when the
  evicted session's task ends (`session_ended`), so no test can see
  the difference once that task has run; the eviction test asserts
  that nothing is kept for the peer that went, which fails only when
  both removals are gone.

- **F269 (MINOR; no test held that an identity's rate of sessions is
  charged after the proof)** — charged before the Finish is verified,
  a party that cannot prove an identity would use up what that
  identity may open and keep the peer out. Checked: confirmed, the
  change left every test passing. **Resolution**:
  `a_claim_that_is_not_proven_uses_up_nothing_of_what_the_identity_may_open`,
  which fails under the change.

- **F270 (MINOR; two halves of the cool-off no test held)** — that a
  violation the node's state reports leaves alone the source of the
  session too, and that a session a peer opened whose handshake ends
  while the peer is left alone is not taken. Checked: confirmed, both
  changes left every test passing. **Resolution**:
  `a_reported_peer_is_left_alone_and_a_bad_tag_is_held_against_nobody`
  asserts that a connection from the source is closed, and
  `a_handshake_of_a_peer_left_alone_meanwhile_gives_no_session` is
  new; each change fails its test.

- **F271 (MINOR; the bound on partings was tested for duplicates
  only)** — `max_closing_sessions` also bounds the sessions told
  `Close(Busy)`, which a party outside can bring about in number at a
  full table. Checked: confirmed, the change left every test passing.
  **Resolution**:
  `so_many_sessions_take_the_time_to_hear_that_the_node_is_busy`,
  which fails under the change.

- **F272 (MINOR; the assertions that a node is never admissible to
  itself could not fail)** — in both set-ups the node failed every
  other row already. Checked: confirmed, the rule taken out left every
  test passing. **Resolution**: the assertion is made where the row of
  a prepared epoch would answer yes for the node itself
  (`a_member_of_a_prepared_epoch_is_admissible_before_its_install`),
  and fails with the rule taken out.

- **F273 (MINOR; a property that restated what it tested)** — the
  first assertion of `every_linked_peer_is_admissible` computed the
  linked peers with the expression `linked_peers` uses. Checked:
  confirmed. **Resolution**: the restating assertion is gone; the
  property asks of every peer `linked_peers` gives that it is
  admissible, and what `linked_peers` gives is held by
  `the_linked_peers_are_those_of_every_link_in_either_direction_and_any_state`.

- **F274 (MINOR; a test asserts on what the operating system drew)**
  — `without_a_seed_two_books_differ` builds two books with no seed
  and asserts that their twenty random parts differ. The
  constitution's engineering standard has tests reproducible from a
  recorded seed; this one has none to record. Checked: confirmed. The
  chance that it fails with correct code is 501 to the power of −20.
  **Kept, and recorded as a departure** (`deviations.md`, W24-4): it
  is the one test that fails when a book with no seed is given a fixed
  one, which is the fault the absence of a seed exists to exclude (the
  nodes that lost one peer would all come back to it at one moment).
  Every other test of the backoff gives a seed.

- **F275 (MINOR; that every node on one address is one source was not
  recorded)** — the places for handshakes, the rate of connections and
  the cool-off are counted for a source. A network of several nodes on
  one loopback address shares `max_pending_per_source` (4),
  `accept_rate_per_source` (16 at once and 2 a second) and the
  cool-off, so one node's violation keeps all of them from opening a
  connection for a minute. This follows the design. Checked:
  confirmed; no entry named it. **Resolution**: the notes for WP25 and
  WP28 in `tasks.md`, W24-3 and the consequences of ADR 0056 say it,
  and that such a set-up raises those limits in its settings.

Gates after the changes: formatting clean; clippy clean with all
targets and all features; 2,398 tests pass in the library (2,379
before), 15 in `tests/tcp_transport.rs`, and the six of the pin with
their recorded digests.

## Addendum 41 — 2026-12-10 (the check of the WP24 fixes: F276)

Numbered in the lane that built WP24, like addenda 39 and 40.

The check of the fixes for F261–F275 (`d3dc183` to `f12493e`) found
one of them, F263, resolved in part: one finding, major. It was
checked against the code and reproduced by tests written before the
code changed. Confirmed. What changed is in `deviations.md`, W24-5,
and in ADR 0056, item 16.

- **F276 (MAJOR; a dial whose time ran out while a name waited for a
  place counted the name, and its peer, as failed)** — F263 passed
  over a name whose wait for a place ran to the end of `dns_timeout`.
  But `addresses_of` made the name what the dial was at before that
  wait began, and a dial whose time runs out in the middle of a step
  did not reach what it was at (`dial_is_over`). So when the dial's
  budget ended while a name waited for a place, the name, which the
  resolver was never asked for, was written into the book as failed,
  and because something had failed the peer was failed too, with
  waits that double. It takes a peer with more names than the dial's
  time has waits for a place: four with the limits as they are by
  default on the clock of a test, where the third wait ends at the
  moment the budget does and ends first, and by the check's reasoning
  three on a clock that runs; or two addresses where nothing answers
  and then a name. The places are held by the names of other peers'
  entries, as in F263. The package's tests had a peer with one name
  only. Checked: confirmed. The check's figures for the code as it
  was (dials of 15 s, the book growing from two entries to four, the
  wait after each dial growing from 0.8 s to 11.3 s) were not measured
  again; the mechanism was reproduced by four tests, each of which
  fails on that code. **Resolution**: a name is what the dial is at
  only from the moment it has its place. Until then the dial's record
  says that it waits for one (`Attempts::waits_for_a_place`), and a
  dial that ends in that wait has passed the name over, exactly as it
  would have with the wait at its end: the name has not failed, the
  peer has not failed for it and is held to no wait, also when the
  dial had passed nothing over before, and nothing is written into
  the book. What the dial did try before and did not reach has failed
  as ever, and then the peer with it.
  (`a_dial_cut_off_while_a_name_waits_for_a_place_has_failed_nothing`,
  four names and the default budget;
  `a_dial_cut_off_in_the_middle_of_a_wait_for_a_place_has_failed_nothing`,
  three names and 12 s;
  `a_dial_cut_off_in_its_first_wait_for_a_place_has_failed_nothing`,
  one name and 3 s, where nothing was passed over before; each sends
  to the peer four times with no wait between, finds it dialled each
  time, nothing dropped for a wait and nothing in the book for the
  peer or its names, and the first name resolved once the place is
  free.
  `a_name_that_waits_for_a_place_when_the_time_runs_out_is_not_among_what_failed`,
  two addresses where nothing answers and then the name.
  `a_name_that_was_asked_for_does_not_wait_for_a_place_any_more`,
  written with the change: a name that had its place and resolved to
  nothing the node may dial leaves its peer to wait.) What F240 and
  F263 recorded stands: while every place is held no other name is
  looked up, and such a dial takes its whole time, ends without a
  session, is counted in `dials_failed` and drops what waited for it.

Gates after the change: formatting clean; clippy clean with all
targets and all features; 2,403 tests pass in the library (2,398
before), 15 in `tests/tcp_transport.rs`, and the six of the pin with
their recorded digests.

## Addendum 50 — 2026-12-10 (the check of the WP34 fixes: F300–F304)

Numbered in the lane that built WP33 and WP34, like addendum 33. Two
lanes write to this ledger at once: this one numbers its findings from
F300 and its addenda from 50, and leaves F241 to F299 and the addenda
36 to 49 to the other.

The check of the fixes for F211–F224 (`d44878f`) made four findings:
one major, one medium, one minor and a nit. Each was checked against
the code, DESIGN 14.7, the appendix's R10 and ADR 0059. All four are
confirmed; none is rejected. A fifth was found while the second was
fixed (F304). Two change the schedule of the requests, one a look, and
three more things wait for the owner (`deviations.md`, W34-15, items 12
to 14). An earlier attempt at the four was interrupted and left changes
in the working tree, uncommitted; what of it was kept and what was
replaced is in W34-19. Three tests, for F301 and F304, were written
before the code was changed and seen to fail against it; those for
F300 came with the attempt's code and fail against the code without
the bound; two were written after the code they hold; each of the
twelve fails under a single change (W34-20). The code and its tests
are `be1f065`, `b100553`, `15d4583` and `cf7745c`. ADR 0059 is
amended.

- **F300 (MAJOR; what was left of F212 and F223: a peer that answers at
  once with one message keeps a range to itself)** — the review's rule
  prefers the peer that brought a message if its answer came within a
  tick of the request (`PROMPT_TICKS`) or brought all that was asked,
  and `Hunt::take` kept the preference for every such answer, with no
  bound. A linked peer that answered each request one tick later with
  the highest message alone was the only peer asked for the range: the
  check measured 150 missing positions filled at slot 151 by that peer,
  with no request to two peers that held all of it. W34-15 (item 10),
  W34-17 and ADR 0059 called it a preference kept "at one position for
  each exchange" and left a bound to the owner. Checked: confirmed in
  `Hunt::take` and `pursue`; against the code without the bound the
  test of 150 positions does not fill its range in the sixty slots it
  runs, after fifty-nine answers of the one peer and none of another.
  **Resolution**: a bound on parts in a row. After two answers in a
  row that each brought a part of what was asked (`PART_ANSWERS`,
  `Hunt::parts`), the next request for the range goes by the turns, to
  another peer than the one that brought them (`Requester::whom`). If
  that peer brings nothing the first is asked again, twice, and then
  the peer the turns come to next; if it brings a part at once, it is
  the one asked first from then on; an answer that brings all that was
  asked ends a row; and while no other peer can be asked at the tick
  the first is asked on. One request for a range in three at the least
  goes by the turns. Two and not one, because a part is what an honest
  peer sends where its response ended for its size or where it holds
  no more. The preference is not dropped after a part, for the reason
  addendum 33 gives. Tests:
  `a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another`
  (150 positions beside two peers that hold them: filled at the third
  slot, two answers of the one peer),
  `a_peer_that_drips_a_range_out_from_below_a_tick_at_a_time_is_asked_twice_too`,
  `a_peer_that_drips_a_range_out_has_it_for_two_slots_for_each_other_peer`
  (the stated bound: one peer that holds the range, the last the turns
  come to behind four that hold nothing; filled at the eleventh slot,
  ten answers of the one peer), and four beside the requester
  (W34-20). **Left, and for the owner** (W34-15, item 13): such a peer
  has two requests in three for a range until the turns have come to a
  peer that holds it; the turns are those of the topic, so the requests
  for its other ranges move them; and beside an honest peer whose
  answers are all parts every third request goes to another peer.
- **F301 (MEDIUM; made reachable by the fix for F211: a range that the
  peers linked first had nothing of rests for `reask_ticks` beside the
  links that form after)** — since `d44878f` a range is asked for at
  the first tick with a link after an install. The links of an epoch
  form one after the other, `pursue` ended the pass when every peer
  linked at that look was asked, and nothing wakes a resting range
  when a link becomes active: the range rested for 1,800 ticks under
  the defaults though a second link formed a tick later. Before
  `d44878f` the range rested at the install itself (F211), so the path
  was not reached. Checked: confirmed in `pursue`, and through `apply`
  in the order a running node installs (the inputs prepared, the tick
  of the first slot, the default settings but for the grace of a gap):
  the first peer's `Empty` answer ended the pass, the gap report read
  `NoPeerHadIt`, and the peer that linked a slot later was not asked.
  **Resolution**: the first of the two the check named. Until
  `catchup_fallback_ticks + request_timeout_ticks` have passed since
  the install (`AskLimits::forming_ticks`, the time after which
  `NoPeers` is told), a pass does not end because every linked peer
  was asked: the range waits, nobody is told, and the first look that
  finds a link with a peer that was not asked asks it. When the time
  is over and every linked peer was asked, the pass ends as before.
  Waking the resting ranges of a topic when a link on it becomes
  active, the second, was not taken: it puts the requester into the
  handshake's transition, which ADR 0059 rejects for the rounds and
  addendum 33 for F211. The interrupted attempt had ended the pass and
  rested the range until the links had had their time; that was
  replaced (W34-19). Tests:
  `a_link_that_forms_after_the_first_peer_had_nothing_is_asked_at_the_next_tick`
  (production order; the second peer is asked at the tick after its
  link formed, the application is told once at the fifteenth slot, and
  a third link after that is not asked in the epoch),
  `a_pass_does_not_end_with_every_linked_peer_asked_while_the_links_of_the_epoch_form`
  and `three_linked_peers_all_asked_do_not_end_a_pass_while_the_links_form`
  (beside the requester). Six tests through `apply` and one beside the
  requester, whose passes ended with every linked peer asked within
  the first fifteen ticks of an epoch, read with the end at the tick
  the links have had their time. **Left, and for the owner** (W34-15,
  item 14): a peer whose link forms after that time, beside peers that
  were all asked, is asked when the range's rest is over or in the
  next epoch; and `NoPeerHadIt` on the word of three linked peers or
  fewer, who are all there are, is told at the fifteenth tick of an
  epoch at the earliest.
- **F302 (MINOR; what `LOOK_SPAN` costs is not stated)** — the
  module's documentation, W34-2 and W34-15 (item 12) said that a look
  turns to thirty-two streams it cannot ask about and that "the looks
  that follow come to every stream", "some looks later". Checked:
  confirmed;
  the count follows from `ask_ranges`. A stream that can be asked
  about waits one look for every thirty-two streams before it that
  cannot: it is reached at look `n / 32 + 1` behind `n` of them, the
  32nd behind 1,000 and the 2,049th behind 65,536
  (`max_streams_per_topic`), for each request it makes, and a look is
  a tick while no request is pending. **Resolution**: stated with the
  numbers in the module's documentation, at the constant, in W34-2,
  W34-15 and ADR 0059, with the four kinds of stream that take a turn
  they cannot use. Nothing a node does is changed for it. Test:
  `a_stream_behind_others_that_cannot_be_asked_about_waits_a_look_for_every_thirty_two`
  (the count at 0, 31, 32, 63, 64, 999 and 1,000 streams, and the
  number given for the default bound). **For the owner** (W34-15, item
  12): whether thirty-two is the number, and whether a stream whose
  allowance covers no recovered message, which its publisher can hold
  it in, should stand in the line.
- **F303 (NIT; one line of the module's documentation over its
  width)** — line 194 of `src/recovery/requester.rs`, in the paragraph
  on whom the node asks, was 110 columns wide, where `rustfmt` leaves
  comments as they are. Checked: confirmed. **Resolution**: the
  paragraph is wrapped, and the rule of F300 has a paragraph of its
  own after it.
- **F304 (MINOR; found while F301 was fixed: a look stops before it
  has come to every stream that waits)** — `ask_ranges` ended a look
  when as many turns in a row had brought no request as streams were
  in the line. A stream whose ranges all went to rest at its turn left
  the line and was counted all the same. Of two streams whose passes
  ended at one tick the second was ended, and its application told, a
  look later; of `n`, about half at each look. In the code since
  `d44878f`; it shows where several passes end at one tick, which the
  fix for F301 makes the common case at the tick the links of an epoch
  have had their time. Checked: reproduced beside the requester before
  the change, and through `apply` in
  `a_timeout_excludes_the_peer_for_a_doubling_period_and_a_valid_answer_clears_it`,
  where one of two reports came a slot late. **Resolution**: a stream
  that left the line is not counted in that row; the bound of
  thirty-two turns in vain for a look is as it was. Test:
  `a_look_comes_to_the_stream_behind_one_whose_range_went_to_rest`.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 2,265 tests pass in the library (2,253 before), and
the six of the pin with their recorded digests.

## Addendum 51 — 2026-12-10 (the review of the check of the WP34 fixes: F305–F314)

Numbered in the lane that built WP33 and WP34, like addenda 33 and 50.

The fixes of the check (`be1f065`, `b100553`, `15d4583`, `cf7745c`) were
reviewed, and the review made ten findings: three major and seven
minor. Each was checked against the code, DESIGN 14.7, the appendix's
R10 and ADR 0059. All ten are confirmed and none is rejected. Two pairs
are one defect seen twice: F308 and F313, and F307 and F314. Two
change what a node does (F305; F308 with F313), three correct what the
records said (F306; F307 with F314), and four are tests that were
missing (F309 to F312). Nothing is deferred (*not so*, addendum 52:
F305 and F313 were not resolved by these fixes); what the fixes leave
to the owner is in `deviations.md`, W34-15, items 13 and 14. Ten tests
are added. Nine were written before the code was changed, and five of
them were seen to fail against it; the tenth was written after, when
a single change to the code was found to fail no test (W34-22). The
commits are `e52083a`, `e090777` and `d450fa1`. ADR 0059 is amended.

- **F305 (MAJOR; the bound of F300 costs an honest peer that answers
  in parts a request's time for every two answers)** — after two parts
  in a row the next request for a range went to another peer, and a
  range has one request at a time. Beside peers that do not answer,
  that request ran out each time. The review measured through `apply`,
  six linked peers of which five are silent, default settings but for
  the grace of a gap: 150 positions that come eight at a time filled
  at slot 91 where the code before the bound filled them at the first
  slot; thirty-two at a time, slot 21 against 1; and under the
  settings of the package's property, sixty-five positions that come
  one at a time at slot 65, where the property's bound is 18. The
  property did not see it, since its honest peer never answered in
  parts, and W34-4 and ADR 0059 gave "every third request goes to
  another peer" as the price without what it costs. Checked: confirmed
  in `Requester::whom` and `Hunt::take`; the test written for it read
  slot 91 and nine requests that ran out against the code as the
  review found it. **Resolution**: the first of the two the review
  named, in another measure. A request after a row that ends later
  than a tick after it was sent, without a message of the range, makes
  the rows of the peer asked first two parts longer (`Hunt::row`): two,
  four, six. Among the first `(n + 1) * (n + 2)` answers of a peer
  that answers in parts, `n` requests at the most are lost so. A
  request that comes back at once leaves the row as it was; one that
  ends with its peer's session is not held to be late; one that brings
  a message makes its peer the one asked first, with a row of two.
  **Two more, and not twice as many**, which the review proposed: the
  peer that hands a range over a message at a time has the longer rows
  too, `m * (m + 1)` messages beside `m` peers that answer late before
  the range was asked of them all, against `2^(m+1) - 2`; the honest
  peer loses three requests in nineteen answers either way. **Only
  after a late one**: lengthening after every request that brought
  nothing would give the peer that hands a range over four slots for
  the second of the other peers and six for the third. The second the
  review named, giving the range back after a tick, was not taken: the
  request is then pending beside the next for its range, or let go
  without its peer being excluded, and under short times it is the
  request's own time (ADR 0059, alternatives). Measured now: slot 31
  after three requests that ran out, slot 11 after one, slot 15 after
  seven. Tests:
  `an_honest_peer_that_answers_in_parts_loses_few_requests_to_peers_that_do_not_answer`,
  `a_row_is_two_parts_longer_after_a_request_in_its_stead_that_came_back_late`,
  `every_late_end_without_a_message_lengthens_the_row`,
  `a_late_request_by_the_turns_for_want_of_the_first_peer_leaves_its_row_as_it_was`
  (only a request in the stead of the peer asked first lengthens its
  row); the property
  `with_one_honest_peer_the_range_is_filled_within_a_bounded_number_of_ticks`
  has an honest peer that answers in parts in half of its cases, one
  to eight messages for each answer, with the bound stated for it, and
  `the_honest_peer_is_reached_behind_five_silent_ones` holds that
  bound behind five silent peers. **Left, and for the owner** (W34-15,
  item 13): the measure of the growth, and that an honest peer still
  loses the time of a request to peers that do not answer.
- **F306 (MINOR; the stated bound does not hold beside a peer at its
  limit of requests)** — the module's documentation said that the
  turns "pass over no peer", and W34-4 that the bound holds for a
  range that is the only one asked for on its topic. A peer with
  `max_inflight_per_peer` requests pending, of any topic and of the
  rounds, is passed over when the turn comes, and a peer that holds
  two other long ranges has a new request in the look in which its
  answer comes, so it has no room whenever the dripped range is idle.
  Checked: confirmed in `Requester::is_free` and `whom`. **Resolution**:
  the second of the two the review named, the claim. The documentation,
  W34-4, W34-15 (item 13) and ADR 0059 say that the bound holds for
  the peers that can be asked when the turn of the range comes, and
  that a peer kept at its limit at those moments is not reached. With
  the record of F308 such a peer is not among the peers asked, so once
  it has room the turns of the range come to it before they have come
  to any other peer twice. Keeping the range waiting for it was not
  taken: the range is then idle when that peer's answers come, and the
  streams those answers belong to are before it in the line (ADR
  0059, alternatives). Test:
  `a_peer_without_room_is_passed_over_and_asked_once_it_has_room`.
- **F307 and F314 (MINOR; what is said of a new link while the links
  of an epoch form is wrong once three peers were asked)** — the
  module's documentation, the documentation of
  `catchup_fallback_ticks` and ADR 0059 said that a waiting range is
  asked of a new peer by the first look that finds its link. With
  `range_peers_per_pass` peers asked, that look ends the pass: the
  application is told `NoPeerHadIt` at the tick the link arrives, on
  the word of the three that linked first, and the new peer is asked
  `retry_ticks` later. Only W34-5 said so, and
  `three_linked_peers_all_asked_do_not_end_a_pass_while_the_links_form`
  holds it. Checked: confirmed in `pursue`. **Resolution**: the three
  texts state the exception. What a node does is not changed: a pass
  of three is DESIGN 14.7's, and whether it should end by its count
  while the links form is put to the owner (W34-15, item 14).
- **F308 and F313 (MAJOR; F300 was not closed: the request after a row
  went by the turns of the topic, which other requests move)** — the
  request after two parts took its peer from the cursor of the topic,
  and the range kept nothing of the peers its turns had come to: the
  peers asked in a pass are cleared by every part. With a second range
  of the topic handed over in step by the same peer, the request after
  each row of the first range went to the same peer every time. The
  review ran it through `apply`: three linked peers, sixty positions
  of each of two streams, the peer first in turn holds the one; not
  filled in sixty slots, fifty-nine answers of the one peer, no
  request to the peer that holds the range. And when a request by the
  turns is made for another range is for a peer that may publish on
  the topic to arrange (a gap in a stream of its own, an answer of
  nothing at a moment it chooses, the message it withheld), so the
  bound did not hold against the peer it was built against. W34-4,
  W34-15 (item 13), W34-17 and W34-19 called it an accident of other
  requests, said that a peer which knows the order learns "nothing it
  can use", and that F300 "is closed". Checked: confirmed in `whom`
  and `pursue`; the test written for it was not filled in sixty slots
  against the code as the review found it, and beside the requester
  the three requests after the rows of a range went to one peer.
  **Resolution**: a range keeps the peers it was asked of
  (`Hunt::turned`). A request by the turns goes to the next peer after
  the cursor of the topic that can be asked and is not among them;
  when every peer that can be asked is among them, the record begins
  anew with that request. An answer that brings a message does not
  clear it; an epoch install does. The turns of a range so come to
  each peer that can be asked before they come to any a second time,
  wherever the cursor is. This holds for every request by the turns
  and not only for the one after a row: the same cursor served a
  range whose first peer has no room, which that peer can arrange
  too. The cursor of the topic is kept for where a request by the
  turns begins. A place among the peers kept by the range, the
  smaller change the review named, passes over for good a peer that
  has no room when the place comes to it, and was not taken. Tests:
  `a_peer_that_drips_two_ranges_of_a_topic_out_keeps_neither_from_the_peer_that_holds_it`
  (filled by the fifth slot, one request to the peer that holds it),
  `the_request_after_a_row_comes_to_every_other_peer_whatever_moves_the_turns_of_the_topic`,
  and the property of F311.
- **F309 (MINOR; no test holds the bound on a look for streams that
  leave the line)** — since F304 a stream whose ranges went to rest is
  not counted in the row that ends a look; that it still counts among
  the thirty-two turns in vain is what bounds the passes a look ends,
  and a single change that drops it passed every test. Checked:
  confirmed. **Resolution**:
  `a_look_ends_the_passes_of_thirty_two_streams_and_the_next_look_the_rest`:
  forty streams whose passes end at one tick, thirty-two ended by the
  look of that tick and eight by the next.
- **F310 (MINOR; no test holds what follows a request after a row
  that ends without an answer of the range)** — the row begins anew
  when that request is sent, so after `Busy`, an answer the allowance
  did not cover, or a lost session the first peer is asked again.
  Checked: confirmed; moving the reset to the answer passed every
  test. **Resolution**:
  `a_request_after_a_row_that_ends_without_an_answer_gives_the_range_back_to_the_first_peer`,
  with each of the three.
- **F311 (MINOR; the bound of F300 is a rule for all cases held by
  one)** — one test fixed the peer that drips, the peer that holds
  the range, four empty peers and one range, and no generated peer of
  the property brought a part at once. Checked: confirmed.
  **Resolution**: a second property,
  `beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound`:
  any subset of six peers, any of them the holder, the gap revealed by
  any or by none, one range or two on the topic, and for each other
  peer any pattern of five manners, two of which hand over one message
  a slot later, the highest or the lowest. The peer that holds a range
  of 150 positions is asked within `(m + 1) * (m + 2) + 4 * m + 10`
  slots for `m` other peers, 72 for five.
- **F312 (MINOR; the figure for 65,536 streams is arithmetic on two
  constants)** — the last assertion of the test for F302 ran no code
  of the requester. Checked: confirmed. **Resolution**: the test
  counts the looks behind 65,536 streams, and reads 2,049.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 2,275 tests pass in the library (2,265 before), and
the six of the pin with their recorded digests.

## Addendum 52 — 2026-12-10 (the check of the fixes of addendum 51: F315–F318)

Numbered in the lane that built WP33 and WP34, like addenda 33, 50 and
51.

The fixes of the review of the check (`e52083a`, `e090777`, `d450fa1`,
`df27fc0`) were checked in their turn, and the check found four things:
two of the findings of addendum 51 were not resolved, one of them
through a defect its fix introduced; the records said more than was
so; and what the rule chosen for F305 costs a long range was not in
them. Each was checked against the code and against the measurements
the check gave, which were taken again here by the tests written for
them. All four are confirmed and none is rejected. Two change what a
node does (F315, F316), two correct the records (F317, F318). Addendum
51 said "Nothing is deferred"; F305 and F313 were open when it said
so. One thing is for the owner to accept and is not the implementer's
to settle: a request over the limit of requests at one peer (F316;
`deviations.md`, W34-15, item 13). Twelve tests are added, one of
them in the place of a test that is removed, and two properties are
changed. The commits are `be93cd9` and `86ea84f`. ADR 0059 is
amended.

- **F315 (MAJOR; F305 was resolved only for a peer all of whose
  answers are parts: a whole answer of the peer asked first made its
  rows two parts long again)** — introduced by `e52083a`. `Hunt::take`
  called `Hunt::prefer` for every answer that brought all that was
  asked, and `prefer` had come to set the length of a row
  (`Hunt::row`) back to two as well as the count of its parts, for the
  peer that was asked first already like for another. An honest peer
  whose answers are parts for some requests and whole for others, as a
  stream of small and large messages makes them, lost a request's time
  for every two parts again, and the time to fill a range grew with
  its length. The check measured through `apply`, six linked peers of
  which five are silent, a gap declared at once, 1,000 positions, the
  honest peer answering at once: answers of one, one and sixty-four
  messages in turn, filled at slot 161 after sixteen requests that ran
  out; of one, one, one, one and sixty-four, slot 151 after fifteen;
  with the five answering late that they hold nothing, slots 33 and
  31. The records did not state the reset: the field's documentation
  had a row last "since the peer became the one asked first", W34-4
  said "and so does every other change of the peer asked first", and
  the bound was stated and tested for all-part answers alone. Checked:
  confirmed in `Hunt::take` and `Hunt::prefer`; the test written for
  it read slot 161 and sixteen requests against the code as the check
  found it, and beside the requester the third part after a whole
  answer went to another peer. **Resolution**: the change the check
  named. An answer of the peer asked first that brings all that was
  asked ends the row and leaves the rows as long as they had become; a
  whole answer of another peer makes that peer the one asked first,
  with rows of two, as before. A peer whose longest run of parts
  between two whole answers is `k` loses `k / 2` requests, rounded
  down, whatever the length of the range. The peer that hands a range
  over gains nothing by it: a whole answer is every sequence number a
  request named. Measured now: slot 11 after one request that ran out,
  and slot 21 after two. Tests:
  `a_whole_answer_of_the_peer_asked_first_leaves_its_rows_as_long_as_they_were`
  (at once and late),
  `a_whole_answer_of_another_peer_begins_rows_of_two`,
  `an_honest_peer_whose_answers_are_parts_and_whole_ones_loses_few_requests_too`;
  the property
  `with_one_honest_peer_the_range_is_filled_within_a_bounded_number_of_ticks`
  has an honest peer whose answers bring one to eight messages or all
  that was asked, in a pattern of one to three.
- **F316 (MAJOR; F313 was not closed: a peer that may publish keeps
  the holder of a range at its limit of requests, and the requests
  after the rows of the range do not reach it)** — the lever F313
  named, the cursor of the topic, was closed by the record of a range
  (`Hunt::turned`). The defect as F300 and F313 stated it was not. A
  peer with `max_inflight_per_peer` requests pending was not one that
  can be asked; when it was the only peer the range had not been asked
  of, the request went to a peer already asked and the record began
  anew without it. Requests to a peer are made for other ranges, and
  a peer that may publish has them made when it likes: a message of a
  stream of its own that reveals a gap, sent through the holder, makes
  the holder the first asked for the gap. The check measured through
  `apply`, four linked peers, the holder first in turn, the other peer
  answering a slot later with the highest message, two gaps of two
  other streams revealed through the holder so that two requests are
  pending at it when that answer comes: under the defaults, two such
  messages a slot, a range of sixty positions not filled in sixty
  slots, fifty-eight answers of the one peer, no request to the holder
  and all twenty-nine requests after a row to the two peers that hold
  nothing; with a gap declared at once and the messages at the odd
  slots alone, the same with fifty-nine answers. Without the other
  gaps: filled at slot 4, and at slot 3. That is about a tick for
  each position, which F300 was raised for. The fix before had named
  it (W34-21, "what is left to an adversary"; W34-15, item 13; ADR
  0059, alternatives) as a question for the owner and "not an open
  defect", had not measured it, and no test had a holder at its limit
  against a peer that hands a range over: the property never had.
  Checked: confirmed in `Requester::whom`; the test written for it
  read "not filled, none to the holder" against the code as the check
  found it, with fifty-nine requests to the one peer under the
  defaults and sixty with a gap declared at once, and the property
  fails against that code since its holder can be kept at its limit.
  **Resolution**: the first of the two the check named, a rule; the
  second, saying that F300 is open, is not taken.
  Where a request for a range would go to a peer the range was asked
  of already (the turns of the range would begin anew, or the peer
  asked first would be asked beyond its row for want of another) and
  a linked peer that the range was not asked of lacks nothing but
  room, the request goes to that peer, over `max_inflight_per_peer`
  (`Requester::whom`, `Requester::is_open`). Such a peer is not
  struck, not excluded, did not say `Busy` within the wait, and did
  not say since the range last made progress that it holds nothing of
  it. Once in a round of the turns of a range; a peer with room still
  comes first; and a range that has no peer it could be asked of a
  second time waits for room as before. **Narrower and wider than the
  example the check gave** (the request after a row not counted
  against the limit): a request goes over the limit only where every
  peer with room was asked, and the rule holds for a request by the
  turns of a range that has no peer asked first, whose turns began
  anew without the holder in the same way. **Not taken**: a place
  kept at the peer for the range, which keeps the limit whole and
  needs a record of claims that a peer handing ranges over can use to
  hold the places of an honest peer; and keeping the range waiting
  (ADR 0059, alternatives). **What it costs, and what is the
  owner's**: DESIGN 14.7 has "two per peer" without an exception. A
  peer can now have one request more for each range that would
  otherwise be asked of another peer a second time, and
  `max_inflight_total` for all ranges. Measured now: filled at slot 8
  under the defaults and at slot 7 with a gap declared at once, after
  one request to each of the two peers that hold nothing and one to
  the holder. Tests:
  `a_peer_that_keeps_the_holder_at_its_limit_does_not_keep_a_range_from_it`,
  `a_holder_with_room_is_asked_after_the_first_row` (the two
  controls),
  `a_peer_without_room_is_asked_over_its_limit_before_another_is_asked_again`
  (which replaces
  `a_peer_without_room_is_passed_over_and_asked_once_it_has_room`),
  `a_peer_without_room_is_asked_before_the_peer_that_brings_parts_is_asked_on`,
  `the_turns_of_a_range_come_to_a_peer_without_room_before_they_begin_anew`,
  `a_range_that_no_peer_would_be_asked_for_again_waits_for_room`,
  `a_peer_that_holds_nothing_of_a_range_is_not_asked_over_its_limit_again`,
  `a_peer_that_said_busy_or_did_not_answer_is_passed_over_until_it_can_be_asked`;
  the property
  `beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound`
  keeps its holder at its limit in half of its cases, with the bound
  it had. **Left, stated and not measured**: a peer that said `Busy`
  is passed over for its wait, and a peer that may publish could have
  the node draw down the allowance it has at a holder, by ranges of
  large messages revealed through that holder, until the holder says
  `Busy`; nobody ran that.
- **F317 (MINOR; the records said more than was so)** — W34-17 ended
  on "They are the range's own since the review of the check", after
  '"Closed" was said too soon', and read as if the bound against a
  peer that hands a range over then held; W34-21 named a holder kept
  at its limit among what is left, without a measurement and without
  saying that a peer which may publish can arrange it; and addendum 51
  and the summary of the fix said that nothing was deferred and that
  what was left were no open defects. Checked: confirmed; the probe of
  F316 shows a publishing peer defeating the bound under the defaults.
  **Resolution**: W34-17, W34-21, W34-4, W34-15 (item 13) and ADR 0059
  say what was found and what is built; W34-23 lists what is left with
  what of it was measured.
- **F318 (MINOR; what the growth by two parts costs a long range was
  not in the records)** — W34-15 (item 13) put the measure of the
  growth to the owner with the figures for 150 positions alone, where
  the two measures differ little. The check ran 1,000 positions that
  come a message at a time beside five silent peers: 420 of them
  after 191 slots, twenty requests run out, where twice as long a row
  each time needs about nine. Checked: confirmed, and taken again.
  Through `apply` the fixture's epoch ends the run at slot 191 with
  420 positions filled and twenty requests run out, as the check had
  it. Beside the requester, where the clock runs on, under the
  defaults: filled at tick 201 after twenty requests that ran out.
  The rows alone would let thirty-one run out among 1,000 answers;
  the exclusion of a peer that does not answer, which is eighty ticks
  after its fourth request, longer than the turns take to come back
  to it, leaves nobody else to ask from the twenty-first row on, and
  the peer that brings the parts is asked on. With twice as long a
  row each time, in a copy of the crate: filled at tick 91 after nine
  (a row is counted in eight bits, so the eighth is 255 parts and not
  256, and a ninth request runs out). **Resolution**:
  the figures are in W34-15 (item 13) and W34-4, and a test holds the
  first:
  `a_long_range_that_comes_a_part_at_a_time_loses_twenty_requests_to_silent_peers`.
  The rule is not changed: which measure is the owner's to say, and
  the price of the other, more than `2^m` messages to a peer that
  hands a range over beside `m` peers that answer late, is as ADR
  0059 has it.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 2,286 tests pass in the library (2,275 before), and
the six of the pin with their recorded digests.

## Addendum 53 — 2026-12-10 (the review of WP25: F320–F332; and F333, found by the gates)

Numbered in the lane that built WP25.

The review of WP25 (`5835266` to `e80f523`) made seventeen findings.
Several say the same thing from different reviewers; counted once they
are thirteen, two of them major. Each was checked against the code, the
design and the CIP before anything was changed: by a test written first
and seen to fail where the finding is of what the code does, and by a
single change to the code that the tests let pass where the finding is
of a test. All thirteen are confirmed, one of them in part (F329).
None is rejected and none is deferred. What changed is in
`deviations.md`, W25-5, in ADR 0060, and in the commits `c18d577`
(the configuration) and `95e3d0c` (the commands).

- **F320 (MAJOR; a refusal of the configuration shows what the file
  holds)** — `parse_at` wrapped the parser's error in
  `ConfigError::Parse`, whose message is the parser's and whose debug
  form holds the parser's copy of the whole text. `config::load` reads
  any regular file of UTF-8 text. DESIGN 17 has "never logged" for a
  secret key, and the module said that the file holds no secret, which
  says nothing of a file that is not the configuration. Checked:
  confirmed by three tests written first. A key file written by
  `write_new_secret` and read by `load` gave a message with the whole
  `pubsub_sk1…` text, and a debug form that holds it; `indexer_token =
  "s3cr3t-bearer-value"` in the preview file gave the line; a value of
  the wrong type gave the value in the parser's sentence. No command
  calls `load` yet; `run` and `ctl` will. **Resolution**:
  `ConfigError::Syntax { path, at, message }` for a node's
  configuration: the file, the line and column, and the parser's
  sentence without the value it found (ADR 0060, difference 13). A
  sentence that repeats a value keeps only what was expected, cut at
  the last "expected", so that a value which holds the word is not let
  through; a test states such a value. A key no table takes is still
  named. A property puts a marked text or number at any key of the
  every-key file and finds the mark in no refusal. `ConfigError::Parse`
  stays for the registry loaders of the prototype profile, whose
  messages do not change. This departs from `design/runtime-devnet.md`
  2.3, which names `Parse` for an unknown key.

- **F321 (MAJOR; the page for operators gives the digest's length
  prefix as eight bytes)** — found twice. `docs/configuration.md` said
  "`LP(x)` is the length of `x` as such a `u64`". The crate's prefix is
  four bytes (`cip::lp::lp_into`; DESIGN 4; the CIP, "Canonical
  encoding and domain separation"). Checked: confirmed by computing the
  digest of the page's own small file outside the crate, with four
  bytes `c3f5d9c8…67a753`, which is the value the page quotes and the
  test pins, and with eight `bf9d9468…927c99e6`. The page is the only
  definition of the digest an operator reads, and comparing digests is
  what the digest is for. **Resolution**: the page says four bytes,
  and gives the prefix of the tag in hexadecimal digits. The code and
  ADR 0060 were right and are unchanged.

- **F322 (MINOR; the second indexer was compared with the first by
  spelling)** — found twice. `check_base_url` returns the authority as
  written, and the rule of ADR 0060 (difference 4) compared the two
  kept strings. Checked: confirmed by the test, written first:
  `https://PREVIEW.koios.rest/api/v1` and
  `https://preview.koios.rest:443/api/v1` were each accepted beside
  `https://preview.koios.rest/api/v1`. The cross-check of DESIGN 11.9
  then asks one indexer twice. **Resolution**: the two are compared by
  scheme, host, port and path: a name without regard to letter case, an
  IPv6 address by its value, a port that is not written as its
  scheme's. A path is compared as written. `check_base_url`, which
  another package owns and the reader uses, is not changed, and the
  addresses are kept as before. Two different addresses of one server
  are not found, and the page says that choosing two parties is the
  operator's.

- **F323 (MINOR; the frame size was taken from 1)** — found twice.
  `transport.limits.max_frame_payload` had the range 1 to 1,048,576.
  A reader refuses a longer frame as `BadLength` and closes the
  session, and `send` refuses a longer message as `NotEncodable`, so a
  node with a limit below a frame its peers send closes the session of
  every honest peer that sends one and forwards nothing of that size:
  a message of the largest payload is 65,728 bytes encoded, a recovery
  response up to 262,144 bytes of messages. Checked: confirmed; 1,
  1,000 and the fixture's own 70,000 were accepted. `wire` already
  says of the limit that it is "the same in every node of a
  deployment". **Resolution**: the key has a floor,
  `config::MIN_FRAME_PAYLOAD` = `recovery::MAX_RESPONSE_BYTES` + 1,024
  = 263,168, which is the figure `design/recovery.md` asks of the
  transport's frame cap ("From area C"). A test builds the longest
  catch-up response (128 heads and a next page), the longest range
  response (64 and 64 messages) and the longest published message,
  each accepted by its own `validate`, and holds each frame to the
  floor. The fixture states 300,000 and its queues follow. Recovery
  has no key that turns it off, so the floor does not depend on one.

- **F324 (MINOR; a key file could be named where another path
  belongs)** — `control.token_file`, the path of a Unix control socket
  and `node.data_dir` were each accepted at the path of
  `node.key_file` or of a publisher's key file. Checked: confirmed by
  the test, written first. By DESIGN 15.4 a client of a TCP control
  address sends the content of the token file on its first line, so
  with the node's key file there the token is the secret key's text,
  sent to whatever holds the port. The interface is not built yet
  (WP27, WP30); the acceptance is what was verified. **Resolution**:
  the three are refused at the path of any secret key file the file
  names, the default socket in the node's directory included. Paths
  are compared as stated and resolved against the file's directory,
  component by component, as the publishers' files are compared with
  each other; the configuration opens no file but its own, so a link
  or a `..` that leads two paths to one file is not followed. WP27,
  which reads the token file, is told so (`tasks.md`).

- **F325 (MINOR; `key generate` took two spellings of one path for two
  files)** — `--out a.sk --public-out ./a.sk` passed the comparison
  and the look at the public path, wrote the secret key file, printed
  the public key, failed on the public file and exited with 2, leaving
  the key file. No key was replaced or shown. Checked: confirmed by a
  process test and a unit test, written first. **Resolution**: the
  two paths are compared with the directory of each resolved by the
  system, before a key is made, so a leading `./`, a path through `..`
  and a path through a link to the directory are found. On a file
  system that takes two letter cases for one name, two such names are
  not found; the late failure still prints the key and names the file
  that was written.

- **F326 (MINOR; the digest's sensitivity was tested by parts, not by
  field)** — PLAN has "its sensitivity to each field".
  `the_digest_changes_with_each_part_of_the_profile` replaced the
  population range whole and each fraction whole by those of another
  profile. Checked: confirmed by nine single changes to
  `ProfileSection::digest`, each a line taken out. The property passed
  with the numerators, the denominators, the lower end and the upper
  end of the population left out, four of the nine; the pinned vectors
  caught all four. **Resolution**: a second property,
  `the_digest_changes_with_each_single_number_of_the_profile`, changes
  one number at a time in every case: each term of each fraction with
  the other in lowest terms as it was, each end of the range, the
  count of identities apart from whether there is one. It fails for
  each of the nine. The first property stays for the direction it
  alone tests (equal parts, equal digest).

- **F327 (MINOR; two bounds were tested on the refused side only, and
  the records said otherwise)** — ADR 0060 (difference 4) has "each
  with a test at both edges" and W25-2 "none survived". The review
  made two single changes that every test let pass: the length of the
  name of the token's variable held to below 128, and a redial
  interval of one slot refused. Checked: confirmed by reading; no test
  stated a name of 128 characters or an interval of one slot.
  **Resolution**: both are tested as accepted, and each of the two
  changes, made here after that, fails the test that gained the edge
  and no other. ADR 0060 and W25-2 say what the first run had not
  covered.

- **F328 (MINOR; an assertion compared a constant with a constant)** —
  `assert_eq!(TABLES.len() + 1, 12)` beside an array declared with
  eleven entries. A table added to the format would have had to be
  stated by the fixture and not walked by the tests of unknown keys.
  Checked: confirmed by reading. **Resolution**: the tables walked are
  compared with the tables of the every-key fixture, found by walking
  it, which the lines before hold to the keys of the raw structures;
  the one array of tables is asserted to be `publisher`. The property
  of unknown keys takes its range from the list.

- **F329 (MINOR; the exits of the moved prototype command were tested
  for one case)** — confirmed in part. No process test read both
  files, reached the topic registry's failure, or interrupted a
  running prototype. Checked: confirmed by two single changes (the
  code of the topic registry's failure; the code after an interrupt),
  each of which fails one of the two tests added and none of the
  fourteen there were. **Resolution**: two process tests. A readable subscription list with a topic registry that is
  not there exits 2 and names the file. A prototype started with the
  two fixtures is interrupted and exits 0; the test sends the signal
  once `/proc` shows that the process catches it, and again until the
  process ends, since a signal sent before the handler is installed
  would end the process as the system ends any. It is compiled on
  Linux only. What stays untested, and why: the failure of the
  strategies and of the node's construction, which by reading no flags
  that pass the check reach; and that `node.shutdown().await` stands
  where `drop(node)` stood, which one node in one process with an
  in-memory network shows to nobody outside it. A change back to
  `drop` passes every test.

- **F330 (MINOR; the crate documentation said two things that were
  not so)** — found twice. "A key the node would not act on is an
  error" (`lib.rs`, `config/mod.rs`) beside eighteen limits and a seed
  that are read and acted on by nothing; and `cli` listed with
  `prototype` alone, where `key` came a commit later. Checked:
  confirmed. **Resolution**: "a key the format does not know", with
  the exception named and linked (`PendingTransportLimits`,
  `TransportSection::jitter_seed`); `key` and its three commands are
  in the entry.

- **F331 (MINOR; the program's help began with a sentence about the
  type)** — clap took the documentation line of `Cli`, "The command
  line of `pubsub-node`", for the description. Checked: confirmed by
  running `--help`. **Resolution**: the description is stated, "The
  pubsub node: its key files, and the single-process prototype", a
  process test holds the first line of the help to it, and the
  packages that add `run`, `devnet` and `ctl` extend it.

- **F332 (MINOR; the count of tests before the package was wrong in
  the records)** — T094 and W25-2 gave the library 2,322 tests before
  the package and 81 gained. Checked: the six flag tests were in
  `src/main.rs` at `6283c1f` (six `#[test]` there) and were moved into
  the library by the package's first commit, and 66, 15 and 6 are 87,
  not 81. The library's count at `6283c1f` was not taken again here;
  2,403 less 87 is the 2,316 the review counted on an extract of that
  commit. **Resolution**: the records say library 2,316 and binary 6
  before, library 2,403 and binary 0 after the package.

One more thing was found, by the gates and not by the review, and it
is not of this package:

- **F333 (not graded here; a property of WP23 has a case that fails,
  and the test gate is not reliably green)** — of five runs of the
  whole suite made for these fixes, four passed and one failed in
  `state::tests::cip_session_pairs::two_nodes_come_to_hold_the_same_links_whatever_becomes_of_their_sessions`
  (`4b9f04e`, 2,000 cases drawn anew in each run). The case, as the
  property shrank it: `picks = (1, 0), steps = [Complete { which: 0 },
  Write { at: 0 }, Read { at: 1, which: 0 }, DiesAt { at: 0 },
  Tick { at: 0, by: 1 }, DiesAt { at: 0 }]`, after which the smaller
  key holds its link on the topic as active and the larger key holds
  nothing: "topic 1: (Some(Active), true) at the smaller key, (None,
  false) at the larger". Checked: it is a case and not chance. With the
  line proptest wrote for it in
  `proptest-regressions/state/tests/cip_session_pairs.txt`,

  `cc ea858a0d0c5525789c7796ca0ad973155e67eed0a8254e63aa5596727fe183d8`

  the test fails in every run. WP25 changed nothing under `src/state`
  or `src/network` (`git diff 6283c1f..HEAD` is empty there), so the
  case fails at the package's starting commit as well. Whether the
  model of the network in that test file takes a step the transport
  cannot (the session dies a second time at the same end after a tick)
  or the state keeps a link it should let go was not looked into here.
  **Not resolved**: it is the property of another package, in the
  other lane's hands with WP24 building on it, and this task is the
  review of WP25. The file proptest wrote is not in the tree: with it
  every run of the gates fails. Whoever takes the finding puts the line
  above in that file to have the case back.

Gates after the change: formatting clean; clippy clean with all
targets and all features; 2,413 tests pass in the library (2,403
before: nine of the configuration, one of the key commands), 18 in
`tests/cli_commands.rs` (14 before), the other test binaries as they
were, and the six of the pin with their recorded digests, in the runs
that F333 did not fail. `cargo doc` gives no warning. `Cargo.lock` is
unchanged.

## Addendum 54 — 2026-12-10 (the check of the fixes of the WP25 review: F334–F336)

Numbered in the lane that built WP25, like addendum 53.

The fixes of the review of WP25 (`c18d577`, `95e3d0c`, `f67f24b`) were
checked in their turn, and the check found two things: a refusal that
breaks the rule the fix had just stated, and the exposure of F320 still
reachable through the one command the binary has that reads a file.
Each was checked against the code and by running the binary before
anything was changed. Both are confirmed and neither is rejected. One
more thing was found while the second was checked (F336); it is not
resolved and is put to the owner. What changed is in `deviations.md`,
W25-6, in ADR 0060 (difference 14), and in the commits `7a9b25c` (the
configuration) and `f31877c` (the command).

- **F334 (MINOR; introduced by the fix of F320: one refusal repeats a
  value of the file)** — `docs/configuration.md`, the module
  documentation of `config` and ADR 0060 state, without exception,
  that no refusal repeats a value of the file. `publisher_files`
  answered two `[[publisher]]` tables with one `key_file` by the path:
  `key_file = "S3CR3T"` stated twice gave `publisher.key_file:
  /etc/pubsub/S3CR3T is stated twice`. The property
  `no_refusal_shows_a_value_of_the_file` could not see it:
  `collect_leaves` skipped the array of the publishers' tables, and a
  mark put in one table is not a value stated twice. Checked:
  confirmed by a test written first, and by the property once it could
  reach the tables, which failed on its ninth case with the path in
  the message. Every other refusal of `validate.rs` was read for a
  value: the four that pass on another error's text (`check_base_url`,
  `Ratio`, `ControlAddr`, `RecoveryConfig::validate`) pass on sentences
  that hold none. **Resolution**: the refusal names the two tables by
  their places in the file, counted from 1, and no path ("tables 2 and
  4 of [[publisher]] name one file; a key file is stated once"). The
  property walks the keys of an array's tables, draws one of them in
  half its cases and puts the mark at that table alone or at the same
  key of every table of the array. The rule now holds as the three
  documents state it, and they state how a value stated twice is
  refused.

- **F335 (MAJOR; the class of F320, left open by its scope: `prototype`
  prints a secret key file that is named as a registry file)** — the
  loaders of the registry files
  (`subscription_registry/in_memory.rs`, `topic_registry/in_memory.rs`)
  refuse text their parser did not read with `ConfigError::Parse`, and
  `prototype` printed it. Checked: confirmed with a build of `f67f24b`.
  `pubsub-node key generate --out node.sk`, then `pubsub-node prototype
  --self-id a --subscription-list node.sk --topic-registry node.sk`,
  exits 2 and writes "failed to parse TOML config "node.sk": TOML parse
  error at line 1, column 69", the line of the file, which is the whole
  key, and "expected `.`, `=`"; the same with a subscription list that
  can be read and the key file as the topic registry. Addendum 53 and
  ADR 0060 (difference 13) said that no command calls `load` yet and
  that the loaders keep `Parse`; neither weighed that the binary which
  now makes secret key files has a command that reads any file as a
  registry file. DESIGN 17, "never logged", was not held by the binary.
  The loaders are older than the package and unchanged by it, and what
  they return is specified by features 001, 002 and 013 ("an unknown
  field ⇒ `ConfigError::Parse`") and held by their tests; the
  prototype profile is to keep what it does. **Resolution**: at the
  command, which is the package's. `prototype` passes a loader's
  refusal through `config::without_the_text`, which gives a `Parse`
  back as a `Syntax`: the file, the line and the column, and the
  parser's sentence without the value it found, on one line; every
  other refusal and every exit code is as it was. The loaders are not
  changed, and a caller of the library that prints their `Parse` shows
  the file. Two process tests were written first and failed; four
  tests hold the function; six single changes to it and to the two
  places it is called at each fail a test. Whether the loaders
  themselves should change is put to the owner (ADR 0060, difference
  14). This departs from DESIGN 15.1, "runs today's `main` body", in
  what one refusal looks like.

- **F336 (not graded here; found while F335 was checked: two more
  places where a secret key named or written by mistake is printed)**
  — neither is of the package's code, and neither is resolved.
  (a) A topic registry whose `publishers` holds an entry that is not
  hexadecimal digits is refused with the entry: with the text of a
  secret key file there, `prototype` writes "invalid publisher key in
  topic-registry file: …: invalid hex string "pubsub_sk1…"", the whole
  key. A node or a topic stated twice is printed with its name. These
  are the loaders' own sentences with the value in them
  (`InvalidPublisherKey`, `DuplicateSubscriptionEntry`,
  `DuplicateTopicEntry`); the command cannot cut the value out of them
  without guessing at their wording, and the remedy is in the loaders.
  (b) The `experiments` binary prints a sweep description it cannot
  parse with the parser's own error (`SweepConfigError::Parse`):
  `experiments --config node.sk --out …` exits 2 and writes the key
  file's line. Checked: both by running the binaries. **Not resolved**:
  (a) changes what the prototype profile's loaders say, and (b) what
  the experiments framework says, and both are held to what they do;
  it is the owner's to decide whether "never logged" is to hold for a
  key that is written into a registry file, and for the second binary
  of the crate.

Gates after the change: formatting clean; clippy clean with all
targets and all features; 2,418 tests pass in the library (2,413
before: five of the configuration), 20 in `tests/cli_commands.rs` (18
before), the other test binaries as they were, and the six of the pin
with their recorded digests. The whole suite was run three times for
these commits and F333 did not fail in them. `cargo doc` gives no
warning. `Cargo.lock` is unchanged.

## Addendum 55 — 2026-12-10 (found while WP27 was built: F337, F338)

Numbered in the lane that built WP27. Two things about records and
about the design of a later package, neither of them in the code of
this one. What WP27 itself corrected while it was built is in
`deviations.md`, section WP27 (W27-8, W27-11 and W27-16), and is not
repeated here.

- **F337 (MINOR; two records name different packages for `ctl`)** —
  `design/PLAN.md` and `tasks.md` have `src/cli/ctl.rs` and "`ctl` exit
  codes against an in-process node" in WP29 (T104, T105). ADR 0060
  names WP30: in its head ("the devnet commands by WP29 and `ctl` by
  WP30"), in its table of commands and in difference 1, and
  `deviations.md` W25-4 follows it. Checked: by reading the four
  places. Nothing is built from the ADR's line, and the plan is what a
  package is built from. **Not resolved**: the lines are WP25's and
  were left as they are; whichever package builds `ctl` amends the
  ADR with what it built, and can correct the head then.

- **F338 (not graded here; three errors of the runtime's design print
  values of the configuration)** — appendix E 2.5 gives `RuntimeError`
  the variants `Control { addr, source }` ("local interface {addr}:
  …"), `AlreadyRunning(String)` ("a node is already running on {0}")
  and `DataDir { path, source }`. The address, the socket's path and
  the data directory are values of the node's configuration, and ADR
  0060 has, since F320, "no refusal repeats a value of the file", for
  the reason that a secret may have been written where a name belongs.
  F334 held a path of the file to that rule. Checked: by reading the
  appendix against the ADR; the appendix is older than the rule.
  WP27's own errors were made to hold it (`deviations.md`, W27-8), so
  `ControlError` gives the runtime no path to print. **Not resolved**:
  the three variants are WP28's to build. Either they name the setting
  and not its value, as `ControlError` and `TokenFileError` do, or the
  owner decides that a path which the node has opened with success is
  no longer the kind of value the rule is about. The note at WP28 in
  `tasks.md` says so.

Gates after the package: formatting clean; clippy clean with all
targets and all features; 2,494 tests pass in the library (2,418
before), 23 in `tests/control_interface.rs`, the other test binaries as
they were, and the six of the pin with their recorded digests.
`Cargo.lock` is unchanged. F333 did not fail in the runs made for these
commits.

## Addendum 56 — 2026-12-10 (the review of WP27: F339–F354)

Numbered in the lane that built WP27. The review read the package's
commits (`92a9f61..94e102d`) and found sixteen things, four of them
graded major. Each was checked against the code, the design and the
records before anything was changed; each holds, and none was rejected.
What was built for them is in `deviations.md`, W27-18 and the entries it
names (W27-5, W27-6, W27-7, W27-11 to W27-15). The grades are the
review's.

- **F339 (MAJOR; a status that keeps changing is never shown to a
  watcher)** — the task that orders the watched statuses began a
  settling time of 25 ms for every status it had not seen, also when
  what woke it was the end of the settling time before. While the
  node's status changed more often than every 25 ms, which a node under
  load does for as long as the load lasts, a watcher was shown its
  first status and nothing after it. Checked: by reading `pump_status`,
  and by a test with the clock paused, 500 changes 10 ms apart, that
  fails with the old condition. **Resolution**: the end of a settling
  time shows the status as it then is. No change waits longer than
  25 ms; a status that changes without end is shown 25 ms after each
  first change not yet shown (not "every 25 ms", as this entry said
  until F358). The
  rule that a change the task meets at a tick settles first (F183's
  reason) stands. W27-11, ADR 0060 and the page said "within 25 ms" or
  "a few hundredths of a second" of something that had no bound; they
  state the bound now.

- **F340 (MINOR; `LineReader::next` was not cancel safe)** — the part of
  a line a call had read was in the call, and a caller that dropped the
  call (a stream read under a deadline, or in a `select!`) lost it and
  read the rest of the line as a line of its own, which is a protocol
  error or, worse, an event. Checked: a test written first, which
  failed on the code of `94e102d`. **Resolution**: the reader keeps the
  part. `EventStream::next` and `StatusStream::next` say that they may
  be dropped, and `request` that it may not.

- **F341 (MINOR; a command this version does not have, sent with a
  field it does not have, was `bad_request`)** — the fields were read
  before the command, so a client of a later protocol could not tell an
  older node from its own mistake; and the reader's sentence for an
  unknown field, which ends with the list of the fields it expected,
  was told as "a field is not of its form". Checked: a test written
  first, which failed on the code of `94e102d`. **Resolution**: the
  `cmd` is read before the fields and answered `unknown_command` if
  this version has none of that name; a field the protocol does not
  have is told so.

- **F342 (MINOR; the cut of the reader's sentence found "expected"
  inside "unexpected")** — and the refusal then began in the middle of
  a word. Checked: by reading; the test of F341 has a line whose
  reader's sentence holds "unexpected", and fails with the old cut put
  back. **Resolution**: the cut is at
  ", expected ", or the sentence is kept whole where it begins with
  "expected "; any other sentence is replaced by one of the
  interface's. A value of the line that itself holds ", expected " is
  still not repeated: the test states one.

- **F343 (MAJOR; a `shutdown` whose answer could not be written was
  lost)** — the signal to the runtime was given after the write, and
  the write's error ended the connection's task first. A client that
  sends the request and closes, which is what a script with a short
  timeout does, left the node running. Checked: by reading, and by two
  tests that fail with the old order. **Resolution**: the signal is
  given whatever became of the write.

- **F344 (MINOR; four things the code did had no test)** — that a
  stream which is closed gives its place back, the bound in bytes of a
  page of `messages` at the interface, the closing of the connections
  made before the socket's mode was set, and that bytes sent after
  `subscribe` or `watch_status` are ignored. Checked: by looking for a
  test of each; there was none. **Resolution**: a test for each; the third
  needed its loop as a function of its own.

- **F345 (MINOR; the client's bound on a line and the refusal of a
  token file that is no regular file had no test)** — **Resolution**: a
  test for each. The second names a pipe: with the check taken out the
  test would wait for a writer, so it runs under a deadline.

- **F346 (MINOR; the property of the rendering did not go back, and no
  answer or status was generated)** — the plan has "rendering is
  faithful"; the property compared chosen fields of the line.
  **Resolution**: the property builds the notification again from the
  event read back from its line, by a function written for the test,
  and compares the whole; two more properties do the round trip for any
  answer of every request and for any status.

- **F347 (MINOR; two scenarios of the plan's list were missing)** —
  `catch_up_pending` before the first catch-up round, and
  `publisher_not_authorized` on a topic with a list. **Resolution**:
  both are in `tests/control_interface.rs`.

- **F348 (MINOR; a test held a constant to its literal)** — it could
  fail only if somebody changed both. **Resolution**: removed; a test
  of what the constant does is in its place.

- **F349 (MINOR; ADR 0060 said one test was written first, the record
  two)** — two (W27-8). **Resolution**: the ADR says two.

- **F350 (MAJOR; a TCP connection took one of the 64 places before it
  had stated the token)** — DESIGN 15.4 has "at most 64 connections; a
  65th is answered `busy`" and does not say when a connection that has
  yet to be let in counts. As built, any user of the machine could hold
  all 64 with connections that say nothing, 5 seconds each and made
  again without end, and the owner's own `ctl shutdown` was told
  `busy`. W27-7 had recorded this as left. Checked: by reading `accept`,
  which took the place before the connection's task was started; a
  test that opens silent connections three times over, more than there
  are places, and then connects with the token fails with a place held
  from the first line on. **Resolution**: a connection takes its place
  when it has proven the token. Until then it is one of at most 64
  unproven connections, held apart, and the oldest of them is closed for one
  more; `busy` is told after the proof only. The deadline stays at 5
  seconds where the review proposed about one: with the pool its
  length does not decide who is served. **What is left**: whoever
  opens connections faster than a client answers its challenge, 64 in
  that time, can have the client's connection closed before it is
  proven; the client connects again. The Unix socket has no such
  neighbour, and the page says to prefer it where the machine has
  other users.

- **F351 (MAJOR; against DESIGN 15.4: the token was written to whoever
  listened on the port)** — the design's first line of a TCP connection
  is `{"token":"<content of token_file>"}`. A port on the loopback
  interface is bound by whichever process asks first. While the node
  is not running, between two starts or before the first, any user of
  the machine can listen on it, and a client that connects hands it
  the token; the node, started later on the same file, lets that user
  in, to publish under the node's key and to shut it down. Checked: by
  reading the client, which wrote the token before it had read
  anything. **Resolution, a departure from the design**: the token
  crosses no connection. The node writes a challenge of 32 random
  bytes drawn for the connection, and the client answers with
  HMAC-SHA-256 of the challenge's digits under the token. What a
  listener in the node's place is told of a challenge of its own
  answers no challenge the node will draw, and a test holds that: a
  client connects to a listener that is not the node, and what it
  wrote there is refused by the node. That closed less than this entry
  said until addendum 57: a listener that kept the client's connection
  until the node was up was let in by handing the node's challenge to
  the client (F355, where the proof is bound to the connection; F356
  for what the records had claimed). The other remedy the review
  names, a new token at every start,
  was not taken: it replaces a file the operator may have written, and
  every client's copy with it. **For the owner**: to confirm the
  challenge as protocol 1's, or to choose the other; DESIGN 15.4 and
  appendix E 2.6 still have the token's line. **What is left**: the
  proof shows the node that the client knows the token, and not the
  client that what answers is the node. A listener in the node's place
  can still answer `hello` and be handed a payload to publish. A proof
  in the other direction would close that and is a further line of the
  protocol; it is not built. (Since F355 that is all that is left: the
  listener cannot pass what it is handed on to the node.)

- **F352 (MINOR; the closing of early connections stopped at 4,096, and
  the directory of the socket is not looked at)** — after 4,096 the
  loop went on to serve, with whatever still waited. Checked: by
  reading. **Resolution**: it closes until none waits; if 1,048,576
  were closed and one still waits, the socket is removed and `bind`
  fails. **Not resolved**: `bind` does not refuse a socket path in a
  directory that grants something to group or other. The data
  directory and its mode are `run`'s, and the item is an acceptance
  item of WP28 (the note there in `tasks.md`; `deviations.md`,
  W27-17).

- **F353 (MINOR; the hub's bound in bytes counted payloads only)** — a
  message without a payload counted for nothing, so
  `notification_buffer = 1048576` and that many empty messages, which
  whoever may publish on a topic can send, held several hundred
  megabytes under a bound that read 0. **Resolution**: every
  notification counts for itself, its place in the ring and what it
  holds. A test fills a ring of the largest capacity with 200,000
  empty messages and finds fewer kept. A ring therefore keeps fewer
  notifications than `notification_buffer` says when that is large;
  `docs/configuration.md` says so.

- **F354 (MINOR; "the server keeps no token" did not hold for its
  memory)** — it kept a keyed digest, and the line in which a
  connection stated the token stayed in the reader's buffer and in the
  line read from it, neither of which is cleared. **Resolution**: with
  F351 no line holds the token. The server keeps the token itself, in
  memory that is cleared when it is dropped, and the records say that
  and no more.

Of the order of the tests: those of F340 and F341 were written first
and failed. The others were written with their changes; each was then
held against its fault put back, 25 single changes of which each made
a test fail (`deviations.md`, W27-18).

Gates after the change: formatting clean; clippy clean with all
targets and all features; 2,514 tests pass in the library (2,494
before), 30 in `tests/control_interface.rs` (23 before), the other
test binaries as they were, and the six of the pin with their recorded
digests. `Cargo.lock` is unchanged. `cargo doc` gives no warning. The
whole suite was run four times in the checkout for these commits, and
twice in a copy outside it for the two states between the commits.
F333 failed in the first of the six and in no other; the file proptest
wrote for it was removed, and nothing under `src/state` or
`src/network` is changed by these commits.

## Addendum 57 — 2026-12-10 (the check of the fixes of the WP27 review: F355–F358)

Numbered in the lane that built WP27, like addenda 55 and 56.

The fixes of the review of WP27 (`f789eca`, `56fd14e`, `30ddcd9`,
`a29bfee`) were checked in their turn. The check found F351 resolved in
part only, the records of it saying more than was built, a wrong
reference and a sentence of the page that the code does not keep. Each
was checked against the code before anything was changed, the first by
a test over the loopback interface that failed. All four hold and none is
rejected; two things the check names beside them are not done, with the
reason, under F355. What was built is in `deviations.md`, W27-7 and
W27-19, and in the commit `bb272dc`.

- **F355 (MAJOR; the proof was of the challenge alone, and a listener
  that kept a client's connection was let in with it)** — F351 closed
  the replay of a line. It left this: while the node is down another
  user's process listens on the node's port and accepts the owner's
  client, which waits for a challenge. The process closes its listening
  socket and keeps the accepted connection; the node starts and binds
  the port, which the open connection does not prevent. The process
  connects to the node, hands the node's challenge to the waiting
  client and the client's proof to the node, and is served: its `hello`
  was answered and its `shutdown` was told to the runtime, without the
  token. That is the harm F351 named. Checked: by the test
  `a_listener_that_passes_the_challenge_on_to_a_waiting_client_is_not_let_in`
  in `tests/control_interface.rs`, written first, which does exactly
  this over the loopback interface and failed at `30ddcd9` with the
  node's answer to `hello` in its hand.
  **Resolution, a second departure from DESIGN 15.4**: the proof is of
  the connection. Its message is the challenge's 64 digits, a space,
  the client's end, a space and the node's end, an end being the
  address and port as text (`127.0.0.1:50000`, `[::1]:50000`). Each
  side reads the two ends from its own socket: the client its local
  and its peer address, the node its peer and its local address
  (`control::token::Ends`). The node does not ask for them. The
  client's answer is of the client's connection; the node expects the
  proof of the connection it accepted, which is the process's own and
  comes from another port, so the answer is refused. The process
  cannot come to the node from the client's port: a system has no two
  TCP connections at once with the same two ends, and the client's
  connection is there for as long as the client answers on it. The
  test holds that too, with a socket that asks for the client's port
  with both reuse options set and is refused by the system.
  **What it costs**: a connection that reaches the node through
  something that forwards it (an SSH tunnel to the port, a proxy) is
  refused `unauthorized`, because the two sides see different ends.
  The page says to forward the Unix socket. Every client of another
  language computes the longer message; the page has it with two test
  values computed apart from the code.
  **Not done, with the reason**: (1) a deadline of the client's own
  for the challenge. The check names its absence as a condition of the
  relay and says itself that a deadline narrows the window and does
  not close it. With the proof bound to the connection the wait gives
  a listener nothing; it stays the caller's to bound, as the client's
  documentation says. (2) A new token at every start, which would also
  void such a proof: it replaces a file the operator may have written
  and every client's copy, and it is the owner's to choose (F351).
  **For the owner**: DESIGN 15.4 and appendix E 2.6 still have
  `{"token":…}` as the first line. The design documents are not edited
  by a package; the challenge, and now the ends in its proof, stand in
  `deviations.md` (W27-7) and ADR 0060 until the owner confirms them as
  protocol 1's or chooses otherwise.
  **What is left**: nothing shows the client that what answers is the
  node. A process in the node's place can answer every request as it
  likes and is handed what the client sends; it cannot pass it on.
  Whoever can change the machine's network (address translation on the
  loopback interface) is not held by the two ends; that takes the
  administrator's rights, which read the token file as well.

- **F356 (MINOR; the records of F351 said more than was built)** —
  `docs/local-interface.md` said that a process on the node's port
  "learns nothing from a client that connects to it that would let it
  in to the node later"; F351 above and W27-7 said the same in other
  words; and the page advised to "check `node_id` in the answer to
  `hello`" against a listener that is not the node. The first was
  untrue for a listener that keeps the client's connection (F355). The
  advice detects nothing: `node_id` is the node's public key, which a
  process in the node's place can state, and which a relay passes
  through as it is. **Resolution**: with F355 built the page says what
  the proof protects against, in three steps, and what it does not;
  the advice is gone, and the page says in its place that `node_id` is
  no secret. F351 above carries a pointer here, and W27-7 states what
  is built.

- **F357 (MINOR; a wrong reference in `deviations.md`)** — W27-7 named
  F339 for why the token's line was given up. F339 is the finding of
  the watched status; the token's is F351. **Resolution**: corrected.

- **F358 (MINOR; "shown every 25 milliseconds" is not what is built)**
  — the page, F339 above and W27-11 said that a status that keeps
  changing is shown every 25 ms. A status is shown 25 ms after the
  first change not yet shown, so the time from one status to the next
  is 25 ms and the time until the next change: with a change every
  24 ms a status every 48 ms, with one every 10 ms every 30 ms (the
  check measured both with the clock paused). The bound that matters,
  that no change waits longer than 25 ms, holds and is tested.
  **Resolution**: the page, W27-11, F339 and the comment at
  `pump_status` say what is built. No code changed for it.

Of the order of the tests: that of F355 was written first and failed.
The others were written with the change; each was then held against a
fault put back, eight single changes of which each made a test fail
(`deviations.md`, W27-19).

Gates after the change: formatting clean; clippy clean with all
targets and all features; 2,516 tests pass in the library (2,514
before), 32 in `tests/control_interface.rs` (30 before), the other
test binaries as they were, and the six of the pin with their recorded
digests. `Cargo.lock` is unchanged.

## Addendum 58 — 2026-12-11 (the review of WP28: F359–F373)

The review read `42222f4..ba8de5e` (the mapping of the transport's
limits and the runtime with `run`). It ran the gates, the runtime's tests
45 times without a failure, and one change in a copy (`node.shutdown()`
replaced by `drop`), which the Terminated test caught. Every finding was
checked against the code before anything was changed. What was changed
is in `deviations.md`, W28-10, and the commit `00a6b6c`.

- **F359 (MAJOR; persistence asked for and silently not had)** —
  `recovery.persistence` other than `"off"` started a node with no
  persistence and `persistence_degraded: false`: the node's publication
  cursor was not kept across a restart (CIP l.418). Resolved: refused
  with `Unsupported` until WP35, with a test (W28-2).
- **F360 (MAJOR; the records the notes ask for)** — ADR 0060 still
  described `PendingTransportLimits` and `command_queue`, and no W28
  entry recorded the departures from appendix E 2.5. Resolved: ADR 0060
  item 3 and "As built by WP28"; W28-1 to W28-10.
- **F361 (MINOR; a SIGTERM before the handler)** — the handlers were
  installed in `wait`, after the start-up line. Resolved: installed
  first in `start_with` (W28-6).
- **F362 (MINOR; the start-up line's path could be relative)** — E8 has
  an absolute path. Resolved, with a process test from a relative
  configuration path.
- **F363 (MINOR; the sources carried paths)** — `Key`, `Chain` and
  `Transport` exposed the wrapped error as `source()`, and the debug
  form held it. Resolved: descriptions without paths, no source; a test
  walks the sources and the debug form (W28-7).
- **F364 (MINOR; two refusals repeated a stated value)** — the relations
  of the limits said "which is N" of a stated value, and blamed a key the
  file might not state. Resolved: the stated key is named, and only a
  default is given as a value; tested.
- **F365 (MINOR; the devnet's limits for one host)** — the note of WP24
  asks the runtime of a devnet on one host to raise
  `max_pending_per_source` and `accept_rate_per_source`. Not done here:
  the runtime cannot tell a stated value from a default, and a devnet's
  `node.toml` is written by `devnet init`, which states them. The note is
  at WP29 in `tasks.md`.
- **F366 (MINOR; the leftover socket's race)** — removed only if still
  the file looked at; `NotFound` is nothing there. What is left of the
  race is recorded (W28-4).
- **F367 (MINOR; the Terminated test counts a proxy)** — kept, with the
  reason (W28-9): the peer has no observable cause of a link's end.
- **F368 (MINOR; the exit-code test incomplete)** — every variant now.
- **F369 (MINOR; the socket's failures named `node.data_dir`)** —
  `ControlSocket`, naming `control.listen`.
- **F370 (NIT; the start-up error twice on standard error)** — once.
- **F371 (NIT; a second signal did nothing)** — it ends the stop, exit 1.
- **F372 (NIT; the anchor test polled)** — it waits on a `Notify`. The
  tests that start a node with `start` take the test binary's signals
  over; since F377 those that use `start_with` do not.
- **F373 (NIT; the chain's detail, and standard output locked)** —
  standard output is no longer held locked; the devnet's message is
  reduced to its kind for the reason of F363, which is the rule's price.

Gates after the change: formatting clean; clippy clean with all
targets and all features; 2,922 tests pass, the six of the pin with
their recorded digests. `Cargo.lock` is unchanged.

## Addendum 59 — 2026-12-11 (the check of the fixes of the WP28 review: F374–F378)

The fixes (`00a6b6c`) and the records (`db6a49a`) were checked. F359,
F361, F362, F364, F366 and F371 hold as recorded; one delivery of a
signal is seen once, by `wait` or by the stop, never both. What was
changed is in `deviations.md`, W28-11.

- **F374 (MINOR; the chain's refusal still carried a path)** — only
  `ChainError::Io` was reduced; the devnet's `Malformed` names its
  genesis file. Resolved: `Malformed` and `Unavailable` are reduced too,
  and the redaction test opens a malformed devnet.
- **F375 (MINOR; the absolute path could pass the system's limit)** —
  the socket was bound at the path made absolute. Resolved: bound and
  checked as configured; absolute in the start-up line only.
- **F376 (NIT; a signal left pending cut the stop short)** — `wait`
  takes a signal first. Both signals sent is a second word and ends the
  stop, as recorded.
- **F377 (NIT; a library function took the process's signals over)** —
  only `start` and a caller that asks.
- **F378 (NIT; a count in W28-9)** — 13 tests.

Gates after the change: formatting clean; clippy clean with all
targets and all features; the tests as below.

## Addendum 60 — 2026-12-11 (the review of WP35: F379–F389)

The review read `bfdd162` (recovery persistence) against App D (R15,
R16, R17, 2.10, 3.8, 3.10, 3.11), DESIGN 14.9 and the notes at WP35. It
confirmed F379 and F381 with tests in a copy before anything was
changed. What was changed is in `deviations.md`, W35-11, and the commit
`cb13ba8`.

- **F379 (MAJOR; a shutdown wrote an empty snapshot)** — the restored
  tracks wait for the first install; a shutdown before it wrote the
  tracks held until then, none, over the snapshot on disk, and the next
  start told the application again of all it had. Resolved: no snapshot
  while a restore waits, with a test.
- **F380 (MAJOR; a stale cursor signs twice)** — a run with persistence
  off left the cursors as they stood; a later run keeping them numbered
  from a position the run between may have used. Resolved: refused at
  start (W35-8), with a test.
- **F381 (MINOR; the snapshot's streams said 10 items)** — 9 were
  written; the module's decoder ignored the count. Resolved: 9, and a
  test walks the file with a generic reader.
- **F382 (MINOR; a body kept at a missing position)** — a restored body
  whose fill does not fit the gap limit was stored while its track kept
  the position missing, and every answer for it was then a duplicate.
  Resolved: left out as an acceptance would leave it, with a test.
- **F383 (MINOR; a tracker-only node took bodies)** — segments left by
  an earlier run were taken and served, and never removed. Resolved
  (W35-4), with a test.
- **F384 (MINOR; the records)** — no W35 entries, the tasks not ticked,
  and the module said the `deployment` file's check covers 32 bytes
  where it covers 28. Resolved: W35-1 to W35-11, the ticks, the comment.
- **F385 (NIT; the evidence log's torn tail)** — appended after.
  Resolved: cut at open, with a test.
- **F386 (NIT; flushing)** — the recovery directory's entry was not
  flushed in its parent; a `deployment.tmp` was left. Resolved.
- **F387 (MINOR; tests that could not fail)** — no unauthorised
  publisher among the restored bodies; a gap report that was empty
  whatever the code did; P16 with no grace, so its check of declared
  ranges held by construction. Resolved.
- **F388 (NIT; the evidence after a restart)** — which pairs were
  written is not kept, so a restart within the epoch can write one
  again. Kept and recorded (W35-5).
- **F389 (NIT; `DropBodiesBefore` with an empty store)** — 3.8 has it
  only where a body is held. Kept and recorded (W35-5).

Gates after the change: formatting clean; clippy clean with all
targets and all features; 2,956 tests pass, the six of the pin with
their recorded digests. `Cargo.lock` is unchanged.

## Addendum 61 — 2026-12-11 (the check of the fixes of the WP35 review: F390–F392)

The fixes (`cb13ba8`) were checked; each of their tests was shown to
fail with its fix reverted, in a copy. F379 to F387 hold as recorded.
What was changed is in `deviations.md`, W35-5, W35-8 and W35-11, and
the commit `dc7d398`.

- **F390 (MINOR; a stopped node wrote no snapshot)** — the guard of F379
  also asked for an epoch context, which a node in `Stopped` has not:
  a stopped node shut down lost what it had tracked since its last
  snapshot. Resolved: only a waiting restore holds the snapshot back,
  and its epoch is the one installed last, with a test.
- **F391 (NIT; the refusal of F380 too broad)** — it refused any
  `recovery` directory, though only a cursor can make the node sign
  twice. Resolved: only where `recovery/publisher` holds a cursor, with
  a test of both.
- **F392 (MINOR; the operator's document said more than the code)** —
  every unsound file was said to be named in a refusal, and moving a
  cursor file away was offered. Resolved: `docs/configuration.md` says
  which files refuse the start and which are set aside or cut, and that
  a cursor file is not simply moved away.

Gates after the change: formatting clean; clippy clean with all
targets and all features; 2,957 tests pass, the six of the pin with
their recorded digests.

## Addendum 62 — 2026-12-11 (the review of WP38: F393–F401)

The review read `2d17fbe` and `48fc639` (the ledger-nonce wiring, the
cross-check, the deployment's rules, the windowed reads, ADR 0063)
against DESIGN 10.3, 11.7 to 11.9, 15.3 and 19, appendix B (2.8, R-B2,
R-B3) and the notes at WP38. It confirmed F395 by turning the rollback
check off in a copy. What was changed is in `deviations.md`, W38-8, and
the commit `e6a8ae2`.

- **F393 (MAJOR; the first indexer's token went to the second)** — the
  one token variable was read for both clients, and the guide asks for
  two indexers run by two parties. Resolved: a key of its own for the
  second (W38-2), and a test that each indexer sees only its token.
- **F394 (MINOR; the runtime's wiring untested)** — no test started a
  node over an indexer, so the lifted refusal, `CrossChecked` in
  `chain_parts` and the nonce source were not run. Resolved:
  `tests/runtime_indexers.rs` over two stubs. The refusals of the margin,
  the descriptor and the test beacon stay tested below the runtime
  (W38-7).
- **F395 (MINOR; a rollback test that could not fail)** — the rollback
  that changes no snapshot passed with rollbacks not noticed. Resolved:
  the test counts the readers' reads from the first block.
- **F396 (MINOR; the window never widened)** — one dense stretch kept the
  reader at one block for good. Resolved: the window doubles after four
  answers in a row (W38-5), with a test.
- **F397 (NIT; a read cut short by a rollback handed on its addresses)**
  — Resolved, with a test.
- **F398 (NIT; a refusal printed on a signal)** — the refusal was printed
  whenever one was held, also when a signal stopped the node and the
  exit was 0. Resolved: printed only when it is the reason.
- **F399 (NIT; ADR 0063 said more than the code)** — that the node is
  told nothing before the refusal, that every broken deployment is now
  refused, and nothing of T133a. Resolved in the ADR's "As built".
- **F400 (NIT; the guide said the clock is cross-checked throughout)** —
  it is compared once, at start. Resolved.
- **F401 (MINOR; no records)** — the W38 entries, the note at W28-2 and
  the ticks were missing. Resolved by this addendum's commit.

## Addendum 63 — 2026-12-11 (the check of the fixes of the WP38 review: F402–F411)

The fixes (`e6a8ae2`) were checked; each of their tests was run with its
fix reverted, in a copy. F393, F397 and F398 hold as fixed; what was
changed is in `deviations.md`, W38-8, and the commit `5dba7fd`.

- **F402 (MINOR; a race in the two-indexer test)** — it waited for a
  request and then asserted the clock was read, which is cleared only
  after the answer is parsed; a stub slow to answer failed it. Resolved:
  the test waits for the node to read the clock.
- **F403 (MINOR; the rollback count was not per reader)** — each reader
  reads the first range twice as the registries are named, so the
  count could grow with three readers of five noticing. Resolved: each
  reader is counted apart, and each must grow.
- **F404 (MINOR; the window helper did not hold the rule)** — it counted
  requests, not windows, with a literal 4, and nothing tested that a
  window cut short does not count. Resolved: windows counted against
  `WIDEN_AFTER`, and a test of the cut-short windows; each shown to fail
  with the rule broken.
- **F405 (NIT; a refusal of one block left the run counted)** —
  Resolved.
- **F406 (MINOR; the missing token variable unnamed)** — with two
  variables, `TokenEnv` did not say which, and named a key that does
  not exist. Resolved: it carries the key, with a test.
- **F407 (NIT; the token variables set by each test)** — set once for
  the binary.
- **F408 (NIT; the disagreement on the clock shows only as starting)** —
  the anchor's fault goes to the log, and the status has no chain while
  the node starts. Kept: the guide and the ADR say so; a status of the
  anchor is left to WP39's review of the operator's view.
- **F409 (NIT; the guide said the status names the disagreement)** —
  true once the node reads the chain, not for the clock. Resolved.
- **F410 (NIT; the ADR's timing of a refusal)** — a refusal can follow
  given epochs after a rollback that changes the parameters. Resolved.
- **F411 (NIT; the guide spoke of one token)** — Resolved.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 2,983 tests pass, the six of the pin with their
recorded digests.

## Addendum 64 — 2026-12-11 (the review of WP29: F412–F428)

The review read the package's diff (`9b80c69`, `55fe1df`) against the
tasks, DESIGN 16, appendix E and the contract's requirements, ran the
commands and made mutation experiments. The fixes are `b6983d3`.

- **F412 (MAJOR; the claim's epoch)** — `retire_node` set `claimable_from`
  to the current epoch plus the delay, so a node retired after a cutoff
  could claim its deposit in an epoch whose snapshot holds it. Resolved:
  `max(e_wait + delay, e_last + 1)` (W29-3), with a table of cases.
- **F413 (MAJOR; the genesis on a moving clock)** — the records took the
  clock's slot at each write; `--nodes 64 --ghosts 1024 --slot-ms 1` put
  the tip at slot 625, past the first cutoff. Resolved: the genesis is
  written at one slot (W29-4), with a test on a clock that moves at every
  reading.
- **F414 (MAJOR; two operators at once)** — 12 parallel `create-topic`:
  5 succeeded, the chain held 6 topics and the manifest 2; the rest spent
  one fuel input twice. Resolved: the lock (W29-7), with a test of 8 at
  once.
- **F415 (MINOR; the notice checked at an earlier slot)** — Resolved: the
  record is written at the slot the builder checked (W29-7), and the
  command prints it.
- **F416 (MINOR; a token file was exit 1)** — Resolved: 2.
- **F417 (MINOR; `register-node --key` was exit 1)** — Resolved: 2,
  without the path.
- **F418 (MINOR; `ctl wait` before the node listens)** — Resolved: it
  waits (W29-2).
- **F419 (MINOR; no deadline on a connection)** — Resolved: 10 s.
- **F420 (MINOR; a retry past the node's end)** — Resolved: the retry
  gives up when the node closes the connection. The phase `stopped`, which
  the review proposed, is lifted by an epoch, and is waited through.
- **F421 (MINOR; `ctl --config` printed the path)** — Resolved.
- **F422 (MINOR; the departures unrecorded)** — Resolved: W29-1 to W29-10.
- **F423 (MINOR; mutations that survived)** — an update that resets a
  withdrawal, the notice's last slot, a command's slot held at the anchor.
  Resolved: a test of each, each shown to fail with the mutation.
- **F424 (MINOR; promises untested)** — the deadline of `--retry-ms`
  (exit 4), concurrency, a claim after a cutoff. Resolved: tests. The
  retry test may find the tick already made; it passes either way and
  the deadline test covers the waiting.
- **F425 (MINOR; the guide)** — `ctl` takes no alias, the example order,
  "every node is in it", "the same at every run". Resolved.
- **F426 (NIT; `show` on the system's clock)** — the slot of the last
  record, which can be long past. Resolved: the guide says so.
- **F427 (NIT; "W29-n" in ADR 0061)** — Resolved.
- **F428 (NIT; the cutoff of the first epoch)** — DESIGN 16.1 says `s0 +
  1`, appendix E 2.8 `s0`. Recorded (W29-4): the formula gives `s0 + 1`.

Gates after the fixes: formatting clean; clippy clean with all targets
and all features; 3,017 tests pass, the six of the pin with their
recorded digests.

## Addendum 65 — 2026-12-11 (the check of the fixes of the WP29 review: F429–F435)

The fixes (`b6983d3`) were checked; each of their tests was run with its
fix reverted, in a copy. F412 to F415, F418, F421 and F423 hold as fixed;
what changed after the check is in `966e266`.

- **F429 (MINOR; the `e_last` term untested)** — with a delay of 1 it
  never decided a case of the table, and an off-by-one survived; two
  comments were wrong. Resolved: two cases where it decides, comments
  corrected.
- **F430 (MINOR; a manifest not written)** — the topic was on the chain,
  its identifier said nowhere, and a temporary file left. Resolved:
  `DevnetError::Unrecorded` names it, the file is removed, with a test.
- **F431 (MINOR; the retry's end untested)** — Kept: the end is now the
  node closing the connection (F420), and a test cannot order the first
  refusal before the shutdown without a signal the node does not give.
- **F432 (MINOR; the new exit codes untested)** — Resolved: a missing
  token file, none on TCP, a missing key file, each exit 2 without the
  path.
- **F433 (MINOR; `wait` on TCP before the first start)** — the token file
  does not exist yet and `wait` ends at once. Kept, and said in `ctl`'s
  documentation: a devnet's nodes listen on Unix sockets.
- **F434 (NIT; the system's slot never before the chain's)** — Resolved: a
  test.
- **F435 (NIT; `Held::chain` can append)** — an append through it waits
  for the held lock, and fails after 5 s. Kept, and documented; a hold of
  more than 10 s is taken for a lock left behind, as for `append`.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 3,019 tests pass, the six of the pin with their
recorded digests.

## Addendum 66 — 2026-12-11 (the review of WP30: F436–F448)

The package's first two commits (`0ac9433`, `ca228cc`) were reviewed
against T108 to T110, Appendix E 2.8, 2.9 and 4.4, and ADR 0061. The
thirteen scenarios ran in 8.6 s; clippy and formatting were clean. What
changed is in `946ae85`.

- **F436 (MINOR; two devnets)** — node 2 of the first devnet was pointed
  at a node of another identity, refused for its identity alone; the
  deployment binding was never reached. Resolved: the second devnet runs
  a node with node 2's identity (completed by F449).
- **F437 (MINOR; a node with no status yet)** — a wait over every running
  node passed over one that had not reported. Resolved: a node counts as
  started once its first status is read.
- **F438 (MINOR; a node's exit code hidden)** — `devnet up` killed a node
  whose output had ended and reported it as late. Resolved: the end of
  the output is told from the deadline, and the exit code is waited for.
- **F439 (MINOR; `devnet up`'s untested paths)** — Resolved in part: unit
  tests of a failed start (the nodes before it stopped), a second signal,
  and a signal during start-up, with stand-in scripts. The kill after 10
  s and `SIGTERM` at the command line are not tested (W30-5).
- **F440 (MINOR; five processes, delivered by all)** — Resolved:
  `publish_and_receive` runs five nodes and checks delivery on each.
- **F441 (NIT; a signal during start-up)** — waited up to 30 s.
  Resolved.
- **F442 (NIT; a read of standard error without a deadline)** — Resolved.
- **F443 (NIT; the directory removed before the nodes)** — Resolved: the
  nodes are declared first (and reaped, F456).
- **F444 (NIT; a retirement "changes nothing", read too early)** —
  Resolved: asserted once every node has read the slot after it.
- **F445 (NIT; a refused publication "never reaches node 2")** — cannot
  happen: the refusal is local. Resolved: the assertion is gone (W30-2).
- **F446 (NIT; the cutoff written as a number)** — Resolved: from the
  schedule.
- **F447 (NIT; comments)** — four untrue or unclear. Resolved.
- **F448 (NIT; the scenario list and the harness's shape not recorded)**
  — Resolved: W30-1 and W30-2.

Gates after the fixes: formatting clean; clippy clean with all targets
and all features; 3,038 tests pass, the six of the pin with their
recorded digests.

## Addendum 67 — 2026-12-11 (the check of the fixes of the WP30 review: F449–F456)

The fixes (`946ae85`) were checked; the scenarios ran three times, the
supervisor's tests fifteen, with no failure and no process left. F437,
F438, F441 to F446 hold as fixed; what changed after the check is in
`6a25b6b`.

- **F449 (MINOR; two devnets, again)** — the first devnet's nodes were not
  registered in the second, which refused them for that before the
  deployment mattered. Resolved: they are registered there, so only the
  deployment differs. Kept: the status cannot show that the twin was
  reached (W30-4).
- **F450 (MINOR; a late node "with no links", vacuously)** — a node not
  in the snapshot has no topic, so no topic of it had links. Resolved: it
  has no topic, and no other node names it in a link or a session.
- **F451 (NIT; `graceful_stop`'s comment)** — the goodbye and the closed
  session cannot be told apart. Resolved: reworded.
- **F452 (NIT; a signal while a node's output has ended)** — was left
  queued and taken as a second signal. Resolved.
- **F453 (NIT; a reader thread not started)** — was reported as an ended
  output. Resolved: said as it is.
- **F454 (NIT; a signal during start-up, one node)** — Resolved: two
  nodes, the first running.
- **F455 (NIT; a script executed while held open)** — another test's
  child could inherit the write handle (`ETXTBSY`). Resolved: the scripts
  are written by a process of their own.
- **F456 (NIT; nodes not reaped)** — Resolved: the harness kills and reaps
  them when dropped.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 3,038 tests pass, the six of the pin with their
recorded digests.

## Addendum 68 — 2026-12-11 (the review of WP36: F457–F465)

The package's first two commits (`e3b6304`, `fc15c98`) were reviewed
against T127 to T129 and Appendix E 4.4. The twenty scenarios ran in 11.2
and 11.0 s. What changed is in `cad8101`.

- **F457 (MAJOR; non-recovery after a revocation unproven)** — the
  assertions ran before node 2's round of the new epoch had ended, and
  the `gaps` assertion held over an empty list. Resolved: the scenario
  waits for that round, and `gaps` is asserted empty, which it is because
  the stream is never named to the node (W36-1).
- **F458 (MAJOR; the wait for catch-up not shown)** — the publisher
  restarted with nothing kept was retried over `catch_up_pending`
  unseen. Resolved (completed by F466).
- **F459 (MAJOR; a late joiner's case, not a missed final publication)**
  — Resolved (completed by F467).
- **F460 (MAJOR; a publication with no link)** — reaches the peers only
  with the next message or a round of theirs. Recorded (W36-2); the
  scenario publishes again once the mesh has re-formed.
- **F461 (MINOR; "the second marked as conflicting" not asserted)** —
  Resolved.
- **F462 (MINOR; `crash_and_catch_up`)** — m0's recovery and node 2's set
  were not asserted. Resolved.
- **F463 (NIT; a comment of the CLI test moved; the message not
  decoded)** — Resolved.
- **F464 (NIT; `ctl`'s stream queries matched twice)** — Resolved: two
  functions.
- **F465 (NIT; `persist` could write a key twice; records)** — Resolved;
  the records are this addendum and W36.

Gates after the fixes: formatting clean; clippy clean with all targets
and all features; 3,045 tests pass, the six of the pin with their
recorded digests.

## Addendum 69 — 2026-12-11 (the check of the fixes of the WP36 review: F466–F469)

The fixes (`cad8101`) were checked, with mutations of the serving side,
of node 2's own check, and of the kept state. F457, F461 to F465 hold as
fixed; what changed after the check is in `059c1b0`.

- **F466 (MAJOR; an assertion that failed two runs in fifteen)** — that a
  `catch_up_completed` precedes the restarted publisher's next
  publication: numbering opens when a round has sufficed, which can come
  before the round ends. Resolved: the publisher's stream shows the head
  of its own stream, learnt by catch-up, before the publication; ten
  runs without a failure.
- **F467 (MAJOR; a head not kept)** — node 3 was killed before its
  tracker was written, so it held no head, and the absence of a gap was
  read before the gap was told. Resolved: node 3 is stopped gracefully,
  and the scenario asserts no gap once its round has ended; with nothing
  kept it fails, as it should.
- **F468 (NIT; the revocation scenario)** — after the rotation the key is
  out of the snapshot, so the round of the new epoch shows "not in the
  snapshot" more than "revoked at the tip"; a mutation of both the
  serving side and node 2's check fails it. Kept, said in W36-1.
- **F469 (NIT; `persist` matched one spelling)** — Resolved: any line
  that begins with the key, indented or not.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 3,045 tests pass, the six of the pin with their
recorded digests.

## Addendum 70 — 2026-12-11 (the review of WP40: F470–F477)

The package's first commit (`227fcfd`) was reviewed against T141 to T144,
PLAN WP40 and Appendix F F.1.1, F.1.2 and F.2. Mutations tried: the
first entry of a key replaced by the last, the scheme left out of the
digest's layout, the identifier truncated to 16 bits, Ed25519 keys kept
in `schemes`; each was caught. What changed is in `53410db`.

- **F470 (DOC; the datum module doc)** — the layout still gave
  `List<B32>` and the malformed endpoint as the only thing not refused.
  Resolved: `PublisherEntry` in the layout, the skipped entry named.
- **F471 (GAP; deviations cited and not written)** — ADR 0065 named W40-1
  to W40-3. Resolved with the package's records (W40-1 to W40-7).
- **F472 (GAP; narrowings blind to a scheme)** — a key listed again under
  another scheme after the cutoff, or a node key listed under SLH-DSA on a
  topic restricted after the cutoff, stayed permitted under the
  snapshot's scheme. Resolved: `TipNarrowing::stated` and `permits_under`
  (W40-4); the follower passes each state's schemes.
- **F473 (GAP; `devnet show`)** — it listed every entry as hex, skipped
  ones and duplicates included, with no scheme. Resolved (W40-6).
- **F474 (NIT; the devnet's owner check)** — it compares the owner with
  every entry, skipped ones included: stricter than the reader, which is
  the safe side. Kept.
- **F475 (NIT; the `schemes` invariant)** — nothing enforced that every
  key in `TopicRecord::schemes` is one the policy names. Resolved: stated
  on the field, and a debug assertion where the digest is written (W40-3).
- **F476 (NIT; decode-then-encode)** — the new property starts from the
  encoder's bytes; a datum in another form (indefinite arrays, chunked
  strings) decodes to the same value, and the existing property over
  arbitrary bytes holds decode, encode and decode again. Kept: there is
  one encoding the node writes, and the identity holds for it.
- **F477 (NIT; a proptest regression file)** —
  `proptest-regressions/chain/snapshot.txt` keeps a seed from a run of
  the layout test before its model was written for version 2. Kept, as
  the crate keeps such files; it is an empty snapshot and passes.

## Addendum 71 — 2026-12-11 (the check of the fixes of the WP40 review: F478–F483)

The fixes (`53410db`) were checked. The narrowing still does not depend
on the order of the states or on their division between narrowings
absorbed: `listed_only` is an intersection, `stated` a union kept to
`listed_only`. Mutations tried: `stated` not kept to `listed_only`
(caught), the follower's states without their schemes (caught), absorb
without schemes (caught), and the epoch given with its narrowings built
without schemes (**not caught**). What changed is in `50c2aee`.

- **F478 (GAP; the given epoch)** — no test gave an epoch whose
  narrowings came from a list under another scheme. Resolved: the
  follower test goes on to give epoch 4, after both keys are listed under
  SLH-DSA past its cutoff; the mutation now fails it.
- **F479 (GAP; no property over schemes)** — every property generated
  bare policies. Resolved: a property generates states with schemes and
  checks `permits_under` against every state, and that absorbing a split
  gives the same narrowing.
- **F480 (GAP for WP41; the state has no schemes)** — the state builds
  `TopicEntry` from the policy alone (`src/state/epoch.rs`), so neither
  the snapshot's schemes nor `permits_under` reach the message path.
  Consistent with WP40's scope (every publisher still Ed25519 in
  behaviour); carried to WP41 as a note naming `src/state/epoch.rs` and
  `src/topic_registry/topic_entry.rs`.
- **F481 (DOC; `permits_under`)** — the doc said a re-listed key is
  permitted under neither scheme; it is refused under the snapshot's.
  Resolved.
- **F482 (NIT; the datum doc)** — T7's skipped duplicate was not named,
  and a line ran long. Resolved.
- **F483 (DOC; `devnet show`'s shape)** — Resolved:
  `docs/running-a-devnet.md` names the publisher's key and scheme.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 3,063 tests pass, the six of the pin with their
recorded digests.

## Addendum 72 — 2026-12-11 (the review of WP41: F484–F492)

The package's first commit (`1ca901d`) was reviewed against T145 to T148,
PLAN WP41 and Appendix F F.1.3 and F.3. The review found no bug in the
version 2 encoding, the decoder's dispatch by array length, or the order
of the path's checks. What changed is in `c792e1c`.

- **F484 (GAP; range timing for version 1)** — `pursue_ranges` waited for
  room for the largest message of any scheme, so a version 1 stream was
  recovered later than before. Resolved: the room needed is per the
  stream's publisher's scheme (W41-3); a test holds both sides of the
  threshold for each scheme.
- **F485 (GAP; `SchemeNotBuilt` on recovery)** — no test held that a node
  without the verifier drops a recovered version 2 head as a plain drop
  and keeps the peer. Resolved with one.
- **F486 (GAP; `permits_under` in the state)** — no test held that a key
  restated under another scheme at the tip is refused. Resolved with one.
- **F487 (GAP; local publication)** — `publish_signed` with a version 2
  message, accepted and refused for each cause, was untested. Resolved.
- **F488 (GAP; properties and allocation built version 1 only)** — the
  wire round-trip properties and `tests/wire_allocation.rs` generated no
  version 2 message. Resolved: the generators produce both versions, and
  the allocation cases include the largest version 2 frame.
- **F489 (DOC; changes to version 1 behaviour)** — the larger bounds
  change the cause given for a version 1-shaped input of 65,729 to 73,522
  bytes, and `MIN_STREAM_MAX_BYTES` refuses some configurations that were
  valid. Resolved: recorded (W41-2, W41-3); the older documents that give
  the old values are named and not edited.
- **F490 (NIT; tests that claimed more than they held)** — the test that
  signatures do not carry over between versions checked one direction,
  and the round-trip property never reached the largest payload.
  Resolved: both directions, and payloads up to the maximum.
- **F491 (NIT; leftovers)** — `SchemeVerifiers::has` was unused, a doc
  line was repeated, and `docs/local-interface.md`'s refusal table lacked
  the three new causes. Resolved.
- **F492 (GAP for WP42; the message event)** — an application's message
  event does not state the scheme. Carried to WP42 (W41-8).

## Addendum 73 — 2026-12-11 (the check of the fixes of the WP41 review: F493–F499)

The fixes (`c792e1c`) were checked. Mutations tried: the range threshold
moved by one byte either way, `SchemeNotBuilt` counted as forged on
recovery, `permits` in place of `permits_under`; each was caught. What
changed is in `0b702f3`.

- **F493 (BUG; a range request's publisher)** — the wire form parsed the
  publisher of a range request as an Ed25519 point, so a range request
  for an SLH-DSA publisher whose key is not a point had no encoding, and a
  received one was refused. Resolved: any 32 bytes in both directions
  (W41-5); with the old parse, three tests fail.
- **F494 (GAP; the conversion generators)** — `src/wire/convert.rs`'s
  generators built version 1 messages only, so the encodability property
  never met a version 2 one. Resolved.
- **F495 (GAP; the over-limit allocation test)** — it ran for version 1
  only. Resolved: it runs for both schemes.
- **F496 (DOC; drop causes)** — not every cause said whether it is
  reached before or after the verifier. Resolved (W41-6).
- **F497 (GAP; the publication test)** — it did not check that the
  Ed25519 verifier was not called for a refused version 2 publication.
  Resolved.
- **F498 (DOC; stale text)** — module and function docs in the wire and
  recovery modules still described version 1 only. Resolved.
- **F499 (NIT; wrapping)** — uneven doc wraps. Resolved.

Gates after the change: formatting clean; clippy clean with all targets
and all features; 3,101 tests pass, the six of the pin with their
recorded digests.

## Addendum 74 — 2026-12-11 (the review of WP42: F500–F510)

WP42 (`79e4499`) was reviewed against App F (F.1.3, F.4), ADR 0065 and
tasks T149–T152. The crypto use (pure, empty context, deterministic, the
consistency check of a read secret, redaction), the vectors' provenance,
the key file's parsing, the drain of the waiting queue, shutdown, and the
feature gating were found correct. What changed is in `f875b6e`.

- **F500 (BUG; the number of a slow signature)** — the number was taken
  when the message was handed out and not looked at again. A message of
  the stream accepted while the signature was made (from `publish_signed`,
  a peer, catch-up) could leave the node publishing a second message at a
  position of its own stream. Resolved: the number is read again when the
  signature comes back; the message is numbered anew and signed again, or
  refused (W42-1). Two tests fail without it.
- **F501 (RISK; the shell's message)** — the core published the message
  the shell handed back, comparing only its topic and publisher. Resolved:
  the core keeps the message and takes back the signature alone (W42-2).
- **F502 (DOC; the records)** — ADR 0065 did not yet hold the crate's
  facts that two comments pointed to. Resolved with the records.
- **F503 (GAP; CI)** — CI ran with all features only: no lint or test of
  the default build, no job at the minimum toolchain. Resolved (W42-11).
- **F504 (GAP; tests)** — no test of a revocation while signing, of
  failures in a row, or of a publication waiting behind one still signing
  at shutdown. Resolved. The cause of the drop at a node without the
  verifier is held by WP41's state test.
- **F505 (DOC; the answer's place)** — the module and the effect said each
  request is answered as the last effect of its own transition. Resolved.
- **F506 (RISK; the probe)** — the start-up probe signed on an async
  worker, and a signer that panicked stopped the start. Resolved: on a
  blocking thread, and a panic is a refusal (W42-5).
- **F507 (DOC; the log's topics)** — the configuration document said the
  log names every topic that lists such a key; it names those the node is
  a member of. Resolved (W42-8).
- **F508 (LEAK; the key text's error)** — a Bech32 prefix of the input
  could be repeated by `KeyTextError`. Resolved; see F516.
- **F509 (NOTE; wiping)** — the crate's `try_from_bytes` takes the secret
  by value. Accepted (ADR 0065).
- **F510 (DOC; smaller points)** — `set-policy`'s key forms, the
  `publisher` field's form, whether to ask again after `signing_failed`:
  resolved. `key show` without the feature, the unbounded wait and the
  experiments driver: accepted (W42-7, W42-13).

## Addendum 75 — 2026-12-11 (the check of the fixes of the WP42 review: F511–F520)

The fixes (`f875b6e`) were checked. Every path of a returned signature was
found to answer its request once or hand it out again, no request to be
left in flight, and the drain to stop at the next one handed out. Mutations
tried: the number not read again (the move ignored; every refusal
ignored), each caught. What changed is in `b21e2f1` and `c2d8fda`.

- **F511 (DOC; the departure from F.4)** — reading the number again
  instead of reserving it was not recorded. Resolved (W42-1, W42-2).
- **F512 (RISK; the event)** — `#[doc(hidden)]` did not stop code outside
  the crate from pushing `PublicationSigned`. Resolved: it carries a
  `SignedBack` only the crate can make.
- **F513 (DOC; the order of answers)** — `PublishLocal`, `publish_local`
  and the executor still promised the old order. Resolved.
- **F514 (RISK; signing again)** — a renumbered message was signed again
  without the checks a new request has. Resolved, with a test that fails
  without them. That the rounds are not bounded is recorded (W42-1).
- **F515 (RISK; a panicking Ed25519 signer)** — it still signs on the
  core and in the start-up check. Documented on `Signer` (W42-3).
- **F516 (LEAK; the guard)** — the prefix guard could never keep a
  prefix, and other callers repeat prefixes. Simplified; the other
  callers are WP39's (W42-13).
- **F517 (GAP; queue tests)** — a publication waiting behind one
  renumbered, following a head from elsewhere, every waiting publication
  refused on a stream that cannot be continued. Resolved.
- **F518 (NIT; wrapping)** — two doc lines. Resolved.
- **F519 (LOG; the request)** — `signing_failed` did not name the request.
  Resolved (W42-7).
- **F520 (BUG; a test's bound)** — while the gates ran, the allocation
  property of the recovery responses failed on a case it generated: its
  request bound left out the re-encoding of each message, which the same
  test's exact cost counts. Resolved (W42-12).

Gates after the change: formatting clean; clippy clean with all targets,
with and without all features; 3,140 tests pass with all features and
2,894 with the default ones, the six of the pin with their recorded
digests; `cargo check` with and without the feature on Rust 1.85.

## Addendum 76 — 2026-12-11 (the review of WP43: F521–F535)

The package (`daf49d4`, `e336f4d`) was reviewed against App F section
F.5, ADR 0052 and ADR 0066. Nothing was found to change under `Hold` or
`Stop`. What changed is in `e1b7656`; the departures are `deviations.md`,
W43-1 to W43-13.

- **F521 (BUG; the kept clock)** — the ticker started on the kept clock
  was aborted when the chain reader ended, so a node whose reader stopped
  no longer ticked. Resolved: it goes on after the reader (W43-7).
- **F522 (BUG; imports)** — an import older than the four kept epochs was
  pruned as it was written, an import of another snapshot than the pin's
  was written, and the pinned file could be pruned. Resolved: the pinned
  file is never let go, and an import the node would not start from is
  refused (W43-9).
- **F523 (BUG; the base after a restart)** — a chain install below the
  kept epoch replaced the base, and a node restarted after a long stop
  froze on its stale base while the chain was about to give the current
  epoch. Resolved: the base is never lowered, and a kept base freezes only
  once the chain is known to be away (W43-5).
- **F524 (BUG; a diverged snapshot)** — the chain naming the frozen index
  as diverged stopped a frozen node, whose snapshot is the base's, and a
  pinned node could be stopped that way. Resolved (W43-6).
- **F525 (BUG; tip views)** — a pinned node took tip views, and a frozen
  node folded a view of its frozen index into the base's narrowings.
  Resolved (W43-6).
- **F526 (RISK; a changed schedule)** — a frozen node leaves only for
  inputs its base's schedule places at the frozen index or later. Recorded
  as a limit (W43-13).
- **F527 (BUG; two clocks)** — a kept clock went on for the whole process
  even when the chain's clock gave other slots. Resolved: it gives way,
  logged (W43-7).
- **F528 (DOC; a pinned node with no clock)** — such a node does not tick
  until the chain's clock is read. Documented (W43-13, configuration).
- **F529 (RISK; unauthenticated files)** — the randomness and slots of a
  kept or imported file are not signed. The slots are checked against the
  schedule in the core; the randomness is documented as trusted
  (W43-9).
- **F530 (BUG; next epoch unreadable after a restart)** — a node restarted
  with a kept epoch did not act on the chain saying the next epoch was
  unreadable. Resolved (W43-5).
- **F531 (COST; the ratchet)** — the randomness was ratcheted from the
  base at every boundary. Resolved: it goes on from the frozen epoch the
  node is in (`frozen_inputs`'s `from`), with a test that both give the
  same randomness.
- **F532 (NIT; the floor)** — the freeze's floor could go below the base.
  Resolved: it is at least the base's index.
- **F533 (LOG; the cause)** — a kept epoch refused was logged with the
  wrong cause. Resolved: `wrong_deployment` or `slots_not_scheduled`.
- **F534 (DOC; ADR and module)** — ADR 0066 gave the status a digest it
  does not show, and the runtime's module doc said the ticker starts only
  after the anchor. Resolved (W43-8).
- **F535 (GAP; tests)** — the property used one snapshot and no diverged
  snapshot, tip view or kept epoch; no test imported under a pin; nothing
  tested the reader ending under a kept clock; `Stall::hold` failed if a
  node held the lock for a moment. Resolved, except the reader's end,
  which Addendum 77 resolves.

Gates after the change: formatting clean; clippy clean with all targets,
with and without all features; 3,180 tests pass with all features and
2,934 with the default ones; `cargo check` on Rust 1.85 both ways.

## Addendum 77 — 2026-12-11 (the check of the fixes of the WP43 review: F536–F545)

The fixes (`e1b7656`) were checked. Found correct: the ticker after the
reader, the diverged rule, tip views of prepared epochs while frozen, the
unreadable rule, the ratchet's starting point, the floor, the status
shape, and no refusal repeating a path or value. What changed is in
`d123474`.

- **F536 (BUG; a stopped chain read without fault)** — a reader that
  reaches a chain that has stopped says it is healthy and prepares
  nothing; a restarted node would never freeze while its peers did.
  Resolved: a tip an epoch's length behind the clock counts as away
  (W43-5).
- **F537 (BUG; narrowings below the base)** — a freeze from a chain epoch
  below the kept base carried that epoch's narrowings on the base's
  snapshot. Resolved: the base's, unless the node is frozen or in the base
  itself (W43-5).
- **F538 (GAP; slots in the store)** — the slot check was in the core
  only: the store loaded and imported a file whose slots were not its
  schedule's, and a start then had no base though an older sound file was
  kept. Resolved: `load` passes such a file over and `import` refuses it.
- **F539 (GAP; what an import is measured against)** — `Superseded` was
  decided from file names, so a damaged later file blocked an import; and
  an import of the kept epoch on another snapshot replaced the node's own
  file silently. Resolved: measured against what `load` takes, and the
  same epoch on another snapshot refused (W43-9).
- **F540 (GAP; a clock that ran ahead)** — the kept clock let go is now
  logged; the slot it reached stays, as the slot never goes back. Recorded
  (W43-7).
- **F541 (NIT; the order)** — the chain's status was kept after the node
  acted on it, so a restarted node froze on the next slot rather than on
  the status. Resolved, with a test.
- **F542 (RISK; the first poll)** — the away status pushed while the anchor
  could not be read stands until the reader's first poll ends. Recorded
  (W43-13, ADR 0066).
- **F543 (DOC)** — the ADR cited records not yet written; configuration
  did not name the unreadable trigger or the import rule as built.
  Resolved.
- **F544 (GAP; surviving mutants)** — the ticker after the reader, the
  equal-index install, unreadable at the base, the end slot. Resolved, with
  a runtime test of a reader that stops under a kept clock and three state
  tests. The kept ticker not let go on a different clock survives
  (W43-14).
- **F545 (FLAKE; `gate_with_ghost_registrations`)** — failed once in 3 runs
  during the gates, a link seen from one end only between the wait and the
  read. Resolved: the wait asks for links settled from both ends; 6 runs
  pass (W43-12).

Gates after the change: formatting clean; clippy clean with all targets,
with and without all features; 3,184 tests pass with all features and
2,938 with the default ones, the six of the pin with their recorded
digests; `cargo check` on Rust 1.85 both ways.

## Addendum 78 — 2026-12-12 (WP39: the consistency pass and its review, F546–F560)

WP39's consistency pass is the correspondence table itself
(`correspondence.md`), whose names and CIP lines `tests/correspondence.rs`
holds to the code and the CIP text, and two reviews that read its claims
and those of the other documents against the code (`1440cf4`). What
changed is in the commit with these records; the departures are
`deviations.md`, W39-1 to W39-7.

- **F546 (STATUS; the hold policy)** — the default hold keeps an ended
  epoch's links, forwarding and re-dials while the chain is unreachable;
  the table said so at l.412 only. Resolved: l.645 (three rows) and l.604
  are Partial and name it.
- **F547 (STATUS; frozen epochs)** — l.744 was Implemented though a frozen
  epoch is derived from an earlier snapshot. Resolved: Partial.
- **F548 (STATUS; refusals)** — l.455 and l.477 left out `GapLimit` and
  the allowance's reserve for a declared gap. Resolved (W31-5, W31-9,
  W31-14).
- **F549 (WRONG; the topic identifier)** — l.579 and l.617 named
  `derive_from_inputs`, which nothing outside tests calls. Resolved:
  `topic_id::derive` with `read_topic`.
- **F550 (WEAK; tests)** — l.481, l.617 and l.719 named tests of another
  rule. Resolved with tests of the rule; l.483's timestamp row says no
  test varies the timestamp.
- **F551 (CITATION; validator rows)** — l.532, l.552, l.710 named the
  wrong section of `contract-requirements.md`; l.643 left out `view`.
  Resolved.
- **F552 (NIT; the table)** — l.446's version check is after step 1;
  l.819's CIP line; the header's rule for code spans; ADR 0064's subject.
  Resolved.
- **F553 (WRONG; disagreeing indexers)** — `configuration.md` gave the
  status a value it has not. Resolved: `"chain":"unavailable"` and the
  log's reason.
- **F554 (MISSING; exit codes)** — code 2 has more causes than the table
  gave. Resolved (with F562).
- **F555 (MISSING; `ctl` and `run`)** — the socket and token flags,
  `subscribe`'s and `wait`'s defaults, `not_participating` under
  `--retry-ms`, and `run`'s log and standard-input flags were not
  documented. Resolved.
- **F556 (WRONG; N-043)** — it said the closing section of
  `cip-feedback.md` listed decisions it does not. Resolved.
- **F557 (STALE; W42-13)** — the prefix it left was fixed by this package.
  Resolved: noted there (W39-5).
- **F558 (NIT; feedback)** — recovery defaults written as constants;
  item 20's lines; item 22's "refuses to start". Resolved.
- **F559 (NIT; README and fixtures)** — the README's first line still
  called the crate a prototype; `every-key.toml` is a devnet file.
  Resolved.
- **F560 (LEAK; the prototype's loaders)** — they repeat identifiers and
  the path. Recorded: the prototype profile's, outside ADR 0060 (W39-6).

The documents found consistent: `local-interface.md` (every request,
event, status field, refusal code and limit), the configuration tables
(every key, default and range), `snapshot export`, the decisions index,
`contract-requirements.md`'s layouts, and `cip-feedback.md`'s constants,
tags and citations but for F558.

## Addendum 79 — 2026-12-12 (the check of the WP39 fixes: F561–F564, and the final run)

The fixes were checked; the header counts match the rows (50, 12, 26, 3,
3).

- **F561 (FORMAT; a bare function)** — the l.483 timestamp row named
  `insert` bare. Resolved: `src/recovery/store.rs::insert`.
- **F562 (MISSING; exit code 2)** — a token's environment variable and the
  permissions of the data directory and the interface's directory.
  Resolved.
- **F563 (NIT; `not_participating`)** — a stopped node answers it too.
  Resolved: "a node in no epoch".
- **F564 (NIT; wrap)** — lines of `cip-feedback.md` past the wrap.
  Resolved.

The final run, at the commit of these records: formatting clean; clippy
clean with all targets, with and without all features; 3,187 tests pass
with all features and 2,941 with the default ones; the doc tests pass;
`experiments_pin` passes with its six recorded digests, unedited since
WP01; `cargo check` with and without all features on Rust 1.85. The
correspondence test passes: 94 rows, every MUST of the Specification
cited, every named function and test found.

## Addendum 80 — 2026-12-14 (the reviews of PR 5: F565–F598)

Two reviews of PR 5 at 97f6647, and a review of the fixes. Each point
below names the deviation it is recorded under (`deviations.md`, PR 5
review fixes).

- **F565 (BUG; runtime)** — a restart right after `ctl shutdown` could
  run two processes on one data directory. Resolved: the data directory's
  lock (R5-1).
- **F566 (BUG; runtime)** — a local interface on TCP let a second node
  start on the directory. Resolved (R5-1).
- **F567 (WRONG; exit codes)** — an unusable token file was exit 1.
  Resolved: exit 2 (R5-2).
- **F568 (BUG; `ctl publish`)** — `--retry-ms` also cut short the
  publication it retried. Resolved (R5-2).
- **F569 (BUG; `ctl wait`)** — a connection closed during start-up ended
  `wait` with exit 1. Resolved (R5-2).
- **F570 (BUG; devnet)** — `devnet up --dir ./net` started no node.
  Resolved (R5-2).
- **F571 (MISSING; devnet)** — a manifest with indices out of place was
  taken. Resolved (R5-2).
- **F572 (BUG; epoch store)** — `keep` let go of files of other
  deployments, unsound files, and could let go of the file just kept.
  Resolved (R5-3).
- **F573 (BUG; transport)** — a short `ping_after` dropped idle sessions
  to peers on default settings. Resolved: the 5 s floor (R5-4).
- **F574 (RACE; transport)** — a session installed while its peer was
  being cooled off survived the cool-off. Resolved, untested (R5-4).
- **F575 (RISK; transport)** — one IPv6 /48 could take every handshake
  place. Resolved: the crowded network gives way (R5-4).
- **F576 (NIT; transport)** — a duplicate address was dialled twice.
  Resolved (R5-4).
- **F577 (BUG; recovery)** — a restarted publisher that learnt its head
  from a peer published nothing once the head's body expired. Resolved:
  `own_seen` (R5-5).
- **F578 (BUG; recovery)** — an own head refused by the acceptance point
  was numbered over. Resolved (R5-5).
- **F579 (BUG; recovery)** — a restore took a second content at a
  position for a first. Resolved (R5-5).
- **F580 (BUG; recovery)** — after a crash before a tracker snapshot the
  node reported gaps in its own stream. Resolved (R5-5).
- **F581 (LIMIT; recovery)** — an upstream peer can make a node give up
  positions above its head by the count rule. Recorded (R5-5).
- **F582 (DESIGN; recovery)** — with persistence off a publisher
  restarted after its bodies expired at its peers starts again at 0.
  Resolved by the operator's choice: tracker-only by default (R5-6).
- **F583 (RACE; chain)** — a fork switch between the horizon check and a
  range's read was taken for the chain. Resolved (R5-7).
- **F584 (BUG; chain)** — a lagging indexer was a deep rollback.
  Resolved (R5-7).
- **F585 (DESIGN; chain)** — a failed later range leaves earlier ones
  applied. Recorded as designed (R5-7).
- **F586 (BUG; Koios)** — indexers that order an output's tokens
  differently disagreed. Resolved (R5-7).
- **F587 (BUG; frozen mode)** — returning to the chain's epoch of the
  frozen index dropped links silently. Resolved: `Terminated` (R5-8).
- **F588 (BUG; frozen mode)** — the chain's prepared inputs, tip views
  and statuses for the frozen index changed or dropped the frozen
  epoch's narrowings. Resolved (R5-8).
- **F589 (BUG; frozen mode)** — prepared inputs could install an index
  below the frozen one. Resolved (R5-8).
- **F590 (BUG; frozen mode)** — a chain status before the first tick
  froze a restarted node at slot 0. Resolved (R5-8).
- **F591 (NIT; signing)** — `sign_message` did not compare schemes.
  Resolved (R5-9).
- **F592 (NIT; transport)** — frames moved onto a new session ignore a
  full control queue. Recorded (R5-4).
- The review of the fixes:
- **F593 (BUG; recovery)** — a peer bringing the own head first after a
  crash still left a gap. Resolved (R5-5).
- **F594 (BUG; recovery)** — a refused own head above the cursor blocked
  publication for good: the round followed only the accepted head.
  Resolved (R5-5).
- **F595 (DOC; transport)** — `MIN_PING_AFTER` split `Rate`'s doc
  comment. Resolved.
- **F596 (RISK; runtime)** — file systems with no locks refused the
  start; the stale-socket check ran before the lock; a shutdown given up
  released the lock while writes could go on. Resolved (R5-1).
- **F597 (RISK; `ctl wait`)** — what closes every connection was waited
  on until the deadline. Resolved (R5-2).
- **F598 (RISK; epoch store)** — `keep` reads every kept file. Recorded
  (R5-3).

## Addendum 81 — 2026-12-14 (the check of the review fixes: F599–F601)

- **F599 (BUG; recovery)** — following a head moved the cursor the node
  took for its own run, hiding positions it never received. Resolved: a
  separate run mark (R5-5).
- **F600 (RISK; runtime)** — `ENOTSUP` off Linux. Resolved (R5-1).
- **F601 (DOC)** — W28-9's `AlreadyRunning`, the unlocked file system and
  the lock kept after a given-up shutdown were not written down.
  Resolved (R5-1, `configuration.md`).

The final run, at the commit of these records: formatting clean; clippy
clean with all targets, with and without all features; 3,221 tests pass
with all features and 2,974 with the default ones; the doc tests pass;
`experiments_pin` passes, unedited; `cargo check` with and without all
features on Rust 1.85.
