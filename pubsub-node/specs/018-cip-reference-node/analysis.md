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

## Addendum 6 — 2026-12-04 (WP10 review findings F29–F34)

The review of WP10 made eleven findings, all minor; several say the same
thing, and they are six. Each was checked against the code, the design
and, where it bears on it, the CIP. Five are confirmed and resolved. One
(F34) is confirmed in part: what it says of the decoder is right, what it
says of the design is not. The record of the decisions is `deviations.md`,
W10-1, W10-3, W10-4 and W10-6.

- **F29 (LOW, inconsistency; reported three times)** — a big integer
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
- **F30 (LOW, docs; reported twice)** — W10-3 gave the memory `decode`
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
- **F31 (LOW, inconsistency; reported twice)** — the reader of datum bytes
  is written in the crate, where DESIGN 18 lists `minicbor` for datums
  and appendix B 2.1 names it for this area; `deviations.md` did not say
  so. **Resolution**: W10-6, with the reasons and the cost, and a note on
  the WP13 task group, whose ADR 0054 takes it up. Rebuilding the reader
  on the library's token reader, the review's alternative, was not done:
  the walk, the limits and the faults would be the same code.
- **F32 (LOW, docs; reported twice)** — documentation comments against the
  constitution's rule for them: the module documentation of `plutus_data`
  said what the ledger's decoder is understood to do and that it could
  not be checked, and two `///` comments on test items in `datum.rs`
  cited the design's appendix B. **Resolution**: the module documentation
  says what the encoder writes and what the decoder takes (the unchecked
  statement stays in W10-3); the two citations are in `//` comments.
- **F33 (LOW, robustness)** — two index expressions on the path of
  untrusted bytes in `plutus_data.rs` (`take(1)?[0]` and a slice of a big
  integer's content), both in bounds by construction. **Resolution**: a
  head reads its first byte through `peek`; the big integer is folded
  over its bytes with checked arithmetic and slices nothing. The lint
  `indexing_slicing` is not turned on for the crate: the prototype's code
  and the tests index throughout, and that is not this package's to
  change.
- **F34 (LOW, underspecification) — confirmed in part** — the decoder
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

## Addendum 7 — 2026-12-05 (WP11 review findings F35–F41)

The review of WP11 made eight findings, all minor; two say the same thing,
and they are seven. Each was checked against the code, the design and,
where it bears on it, the CIP. All seven are confirmed and resolved. No
function of the package answers differently than before: the changes are
to tests, to how one conversion is written, and to the record. The record
of the decisions is ADR 0053.

- **F35 (LOW, test coverage; reported twice)** —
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
- **F36 (LOW, test coverage)** — the text of a failing nonce source's
  error is all the ledger beacon passes on, and the test matched
  `Unavailable(_)` only: an empty text passed. **Resolution**: the test
  compares the whole value for each of the three failures.
- **F37 (LOW, inconsistency in the design)** — the design's ledger example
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
- **F38 (NIT, inconsistency)** — `ScheduleError::BeforeAnchor` prints
  `epoch 4 precedes the schedule anchor`; appendix B 2.2 writes the
  message with the debug form, which prints `epoch EpochIndex(4)`. ADR
  0053 listed the other differences of the type and not this one.
  **Resolution**: the number stays, as the text an operator reads; the ADR
  lists it, and a test holds the text.
- **F39 (LOW, coverage gap)** — appendix B, requirement R-B3, has the node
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
- **F40 (LOW, test coverage)** — three properties over the whole 64-bit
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
- **F41 (LOW, test coverage)** — the test of the nonce cache read its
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
four properties of F40, four against the first-ledger-epoch test and one
against the margin test of F37. One of the fifteen, a ledger fixing slot
that stops at slot 0, passed the test it was first run against, which
holds the cutoff and not the fixing slot; two tests of `beacon.rs` that
were there before fail under it.

Gates after the changes: formatting clean; clippy clean with all targets
and all features; 735 tests pass in the library (727 before), and the six
of the pin with their recorded digests.
