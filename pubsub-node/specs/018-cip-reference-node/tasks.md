# Tasks: CIP reference implementation of the pubsub node

**Input**: Design documents from `/specs/018-cip-reference-node/`

**Prerequisites**: plan.md, spec.md, and the design under `design/`:
`DESIGN.md` (authoritative; "DESIGN n" is its section n), `PLAN.md` (the work
packages), and the area documents ("App A" to "App E":
`encodings-keys-profile.md`, `epochs-chain.md`, `transport-wire.md`,
`recovery.md`, `runtime-devnet.md`)

**Tests**: MANDATORY-first in every package. The feature is protocol
behaviour throughout (Constitution Principle II): in each group the test task
comes first and its tests must fail, for the right reason, before the
implementation task. Protocol behaviour is tested through `apply` or a pure
function, never through logs; property tests where the rule is a "for all".

**ADRs**: sixteen, 0049 to 0064 (DESIGN 19), each written by the package
named in the summary table of `design/PLAN.md` and added to
`docs/decisions/README.md` by that package.

**Organization**: one task group per work package of `design/PLAN.md`, in the
plan's order, which is a valid order: a package starts only after every
package it depends on is merged, and nothing later is needed by anything
earlier. The groups are generated from `design/PLAN.md`: the test, scope,
file and EXP texts are the plan's own, so where a task and the plan differ
the plan wins and the task is the defect. Each group carries the user story
of `spec.md` it serves. Notes added to a group come from `analysis.md`.

**Every package** ends with the crate compiling and the three gates passing
at every commit, the pin test (`cargo test --features experiments --test
experiments_pin`) among them with the digests recorded in WP01 untouched.
Nothing under the repository's `docs/` or `formal_spec/` is written. A
correction to the design is the smallest sound one, recorded in the
package's ADR, or in `deviations.md` in this directory if the package has
none, and reported.

**What the pin does not guard** is listed in ADR 0064 (`analysis.md`, G1 and
F2): it sees the gate on both sides, the pick draws, admission with its cap
and refusal, fan-out, churn and the instrument, and nothing else. For the
rest of the prototype's behaviour the existing unit tests are the guard, and
they are part of what "prototype unchanged" means: a package may adapt them
to a renamed accessor or a changed constructor, and may not remove them or
weaken what they assert. The groups below name the tests that matter for the
code each package edits.

## Format: `[ID] [Story] Description`

- **[Story]**: the user story of `spec.md` (US1–US9) the task serves
- No task is marked parallel: a package is one sitting in the one shared
  checkout, and one package is worked on at a time (`design/PLAN.md`, rule 1)
- Paths are relative to `pubsub-node/`

---

## WP01 — Feature directory, experiments pin test, CI

**Story**: US1 · **Depends on**: nothing · **Size**: S · **ADR**: 0064

**Design**: DESIGN 1 (EXP, GATES), 18 (CI). The feature directory is written
by hand from the templates, not through the Spec Kit commands (`analysis.md`,
C3).

- [x] T001 [US1] Record the starting commit and run the three gates on the
      unmodified tree. Found: on clippy older than 1.98 the lint gate fails on
      the name of `clippy::unused_async_trait_impl` (see T004).
- [x] T002 [US1] Tests first: write `tests/experiments_pin.rs` — six sweeps
      through `run_sweep` with the tool-commit string `"pin"` (`m2-smoke`,
      `m3-smoke`, `m5-smoke` from `configs/experiments/`; three inline
      120-node sweeps: symmetric with `bucket_count` and `accept_cap`,
      `symmetric_ordered`, churn with per-node detail; in all three only the
      honest class is gated, so that honest acceptors are sent requests that
      fail the gate), SHA-256 of every
      output file, each sweep executed twice (one worker, three workers) and
      the two executions compared before the record. With an empty record it
      fails and prints the digests.
- [x] T003 [US1] Record the digests taken on the unmodified tree in
      `tests/experiments_pin.rs`. Show that the test can fail: change, one at
      a time, each of the four gate domains, the dialer's evaluation and the
      acceptor's verification of each of the four gates, the accept cap of
      each seam and the symmetric budget, the over-capacity refusal, the two
      pick-draw domains, the topic bytes in the gate and pick preimages,
      relay-link formation, fan-out, seeding over publisher links, the churn
      draw, the second publish, a detail column, the manifest's strings and
      the hex form of a key; see the named sweeps fail, restore. Note what
      the pin cannot see (the list in ADR 0064, each entry checked by a
      change that left the pin green).
- [x] T004 [US1] Make the lint gate pass on toolchains on both sides of clippy
      1.98: add `unknown_lints` to the four allowances in
      `src/subscription_registry/in_memory.rs` and
      `src/topic_registry/in_memory.rs`. Attributes and comments only; line
      numbers unchanged; pin digests unchanged.
- [x] T005 [US1] CI: in `../.github/workflows/pubsub-node-ci.yml` the build
      step becomes `cargo build --all-targets --all-features --locked` and the
      test step `cargo test --all-targets --all-features --locked`. No other
      step changes.
- [x] T006 [US1] Write ADR 0064 (Experiments pin test and all-features CI) in
      `docs/decisions/0064-experiments-pin-and-all-features-ci.md` and create
      `docs/decisions/README.md`, the index of all decision records, which did
      not exist.
- [x] T007 [US1] Copy `DESIGN.md`, `PLAN.md` and the five area documents into
      `specs/018-cip-reference-node/design/` byte for byte; verify the working
      copies and the committed blobs with `cmp`.
- [x] T008 [US1] Write `specs/018-cip-reference-node/spec.md`, `plan.md` and
      this file by hand from `.specify/templates/` and the conventions of
      `specs/017-unified-selection/`, with one task group per work package;
      point `.specify/feature.json` and the plan reference in `CLAUDE.md` at
      this feature.
- [x] T009 [US1] Consistency pass of `spec.md`, `plan.md` and `tasks.md`
      against `design/DESIGN.md`, `design/PLAN.md`, the code and the
      constitution; findings and resolutions in `analysis.md`.
- [x] T010 [US1] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; `git status` clean.

---

## WP02 — Epoch context types and the state's epoch field

**Story**: US2 · **Depends on**: WP01 · **Size**: M · **ADR**: none (covered
by 0049, written in WP04)

**Note**: the pin cannot see the byte order of the nonce, because the
experiments keep it at zero (`analysis.md`, G1). In the pick preimage it is
held by `draw_preimage_layout_is_pinned` in
`src/strategies/connection/selection.rs`; in the gate preimage no existing
test sees it. The property test against reference copies of the pre-change
gate and pick functions over random nonces is the only guard for the gate's
bytes and is not to be weakened because the pin is green. The EXP hint in
T013 is therefore advice for that property test, not for the pin.

**Note**: the pin cannot see the epoch fold either: the experiments never
fire `Event::Epoch` (`analysis.md`, F2). The guards for the fold this package
edits are `state::tests::setup::epoch_folds_nonce_for_the_next_heartbeat`
(the nonce is stored and used by the next dial) and
`state::tests::symmetric_links::epoch_rotation_refunds_the_admissions_budget`
(the budget is refunded). Only the way they read the nonce may change.

- [x] T011 [US2] Tests first, failing for the right reason before T012:
      `EpochRandomness` rejects 0 and 65 bytes; `from_nonce(n).as_nonce() ==
      Some(n)` and `as_bytes() == n.to_le_bytes()`; `EpochIndex::checked_next`
      at `u64::MAX`; property: for random nonces and keys the prototype gate
      and pick draws equal test-only reference copies of the pre-change
      functions. Done: the reference copies and their comparisons
      (`src/strategies/prototype_reference.rs`, `reference_seed` in
      `src/strategies/connection/selection.rs`,
      `src/state/tests/epoch_context.rs`) were committed against the
      unchanged code, where they pass, and shown to fail under a wrong byte
      order; the tests of the types and of the new field failed to compile
      until T012 (`deviations.md`, W02-5).
- [x] T012 [US2] Implement. Scope: DESIGN 3.2 (`EpochIndex`,
      `EpochRandomness`, `EpochContext`), 6.6 (`epoch` field); App A 3.2.
      Replace `epoch_nonce: u64` in `NodeState` and `NodeView` by
      `EpochContext`; the prototype's `Event::Epoch` sets
      `EpochContext::prototype(nonce)`. The public `is_valid_edge*` functions
      keep their `u64` signatures. Files: `src/epoch/mod.rs`,
      `src/epoch/context.rs`, `src/lib.rs`, `src/state.rs`,
      `src/strategies/view.rs`, `src/strategies/edge.rs`,
      `src/strategies/connection/selection.rs`, call sites under
      `src/experiments/` and `src/state/tests/` that read the nonce. Also
      changed: the unified acceptance strategy and the strategy test builders,
      which read and build the replaced field (`deviations.md`, W02-1 to
      W02-3).
- [x] T013 [US2] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: touches the state and both
      strategy seams. If the pin fails, compare the bytes fed to the prototype
      gate hash (`to_le_bytes` of the nonce). Record any correction to the
      design in this package's ADR, or in `deviations.md` if it has none; `git
      status` clean. Done: 410 tests pass, 32 of them new; the pin digests are
      untouched; `deviations.md` created with W02-1 to W02-5.

---

## WP03 — `TopicId` representation and the opaque payload

**Story**: US2 · **Depends on**: WP01 · **Size**: M · **ADR**: none (0049)

**Note**: the pin cannot see the signed bytes of messages and handshakes
(`analysis.md`, G1). The signed-bytes vector captured before the change is
their guard; capture it from the unchanged code first.

- [x] T014 [US2] Tests first, failing for the right reason before T015:
      property: for any valid name `as_bytes()` equals the name's UTF-8,
      `Display` is the name, and `Ord` between two names is string order;
      `Name < Id`; `from_id_hex` round trip, wrong length and non-hex
      rejected; a prototype `signed_bytes` vector for a `Ping` message
      captured before the change still matches; `Opaque(b)` signs as `0x01 ‖
      b`. Done: the vectors (`tests/prototype_signed_bytes.rs`: two `Ping`
      messages with hash and mock signature, and a handshake of each kind
      and action) were committed on the unchanged code, where they pass,
      agree with a computation outside the crate, and fail under sixteen
      single changes to the encoders; the tests of the new type and of the
      new payload failed to compile until T015 (`deviations.md`, W03-1,
      W03-5).
- [x] T015 [US2] Implement. Scope: DESIGN 3.2 (`TopicId`, the `as_str` removal
      table), 6.1 (`MessagePayload::Opaque`); App A 3.2. Files:
      `src/topic.rs`, `src/message.rs`, `src/strategies/edge.rs`,
      `src/strategies/connection/selection.rs`,
      `src/topic_registry/in_memory.rs`, `src/experiments/sweep.rs`,
      `src/state/tests/mod.rs`, `src/state/tests/apply_basics.rs`,
      `tests/common/mod.rs`. Also changed: two summary lines of `src/lib.rs`;
      `MessagePayload::opaque_bytes` of App A 3.2 is built here
      (`deviations.md`, W03-2, W03-3).
- [x] T016 [US2] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: touches prototype signed bytes,
      gate and pick preimages and the manifest's topic string. If the pin
      fails, diff `manifest.json` first, then the signed-bytes vector. Record
      any correction to the design in this package's ADR, or in
      `deviations.md` if it has none; `git status` clean. Done: 441 tests
      pass, 29 of them new; the pin digests and the vectors recorded on the
      starting commit are untouched; `deviations.md` gains W03-1 to W03-5.

---

## WP04 — CIP encodings: tags, length prefix, message, gate, Table 2, topic identifier

**Story**: US2 · **Depends on**: WP01 · **Size**: M · **ADR**: 0049

**Note**: the build check with Rust 1.75 needs that toolchain; where it is not
installed, compare each new dependency's declared `rust-version` with 1.75 and
say in ADR 0049 which check was made (`analysis.md`, U1). That comparison
was not enough here: the dependency that fails declares no `rust-version`
(`analysis.md`, F9). The task texts below are the plan's, word for word, and
so still name 1.75; the minimum is 1.85 since this package. "EXP: new module
only" has one exception, a line of `src/experiments/metrics.rs` rewritten
for a lint the new minimum turns on (`analysis.md`, F13 and F14). ADR 0049
also justifies `ed25519-dalek` and `bech32`, which arrive in WP05
(`analysis.md`, C2).

- [x] T017 [US2] Tests first, failing for the right reason before T018: the
      CIP message vector (150-byte preimage, hash `4f2a…906c`); the 186-byte
      CBOR; both gate vectors; the topic identifier vector; properties:
      `decode_cbor(encode_cbor(x)) == x`; a non-shortest integer, an
      indefinite array, trailing bytes and an oversize payload are rejected
      (the last before allocation); arbitrary bytes never panic;
      `bucket_count` at every band edge and monotone; small-topic functions at
      `n_t` 0, 1, 11, 12, 40, 41; gate symmetric in its two keys; tags
      pairwise distinct and their `LP` forms prefix-free. Done: unit tests in
      the files of `src/cip/`; those of the message, the gate, the table and
      the topic identifier were run against empty bodies first. Then 37
      single changes to the code, the length prefix and the tags among them:
      36 fail a test and one changes no result (ADR 0049). After the review
      two message properties were rewritten because they could not fail on
      what they name (`analysis.md`, F11 and F12).
- [x] T018 [US2] Implement. Scope: DESIGN 4.1, 4.3, 4.4, 4.5, 4.7, 18; App A
      3.4, 3.5. Adds `minicbor`, `blake2`, `hex`. All tags of both blocks are
      declared now so the distinctness test covers the final set. Check the
      crate still builds with Rust 1.75. Files: `Cargo.toml`, `Cargo.lock`,
      `src/cip/{mod,tags,lp,message,gate,table2,topic_id}.rs`, `src/lib.rs`,
      `docs/decisions/0049-two-profiles-and-cip-encodings.md`. Found: the
      crate does not build with 1.75, and `rust-version` is raised to 1.85
      (ADR 0049, amending ADR 0001). No older toolchain is installed, so no
      build with one was made; the result is read from the sources. The
      build script of `minicbor` 0.25.1 prints `cargo::` instructions, at
      which Cargo 1.75 and 1.76 stop the build, so this package's
      dependency needs 1.77. The committed `Cargo.lock` needs 1.85 and did
      before this feature (`clap` 4.6.1, `indexmap` 2.14.0, `hashbrown`
      0.17.1 and others declare 1.85 and edition 2024), and the minimum is
      the lock file's because that is what the gates build. One line of
      `src/experiments/metrics.rs` changes for a lint the new minimum turns
      on (`map_or(true, f)` to `is_none_or(f)`); the pin passes.
- [x] T019 [US2] Write ADR 0049 (Two protocol profiles and the CIP encodings)
      in `docs/decisions/0049-two-profiles-and-cip-encodings.md`, in the
      existing ADR format, with the decision summarised in DESIGN 19, and add
      it to `docs/decisions/README.md`.
- [x] T020 [US2] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only; run the pin.
      Record any correction to the design in this package's ADR, or in
      `deviations.md` if it has none; `git status` clean.

---

## WP05 — Keys: Ed25519, key files, Bech32, registration proof, link preimage

**Story**: US2 · **Depends on**: WP04 · **Size**: M · **ADR**: 0050

**Note**: minimum Rust version check as in WP04, recorded in ADR 0050
(`analysis.md`, U1 and F9). The crate's minimum is 1.85 since WP04 (ADR
0049, "Minimum Rust version"), not the 1.75 the design names.
`ed25519-dalek` 2.2.0, the release `"2"` resolves to today, declares
`rust-version = "1.81"`, which is within it; nothing has to be held back.
The check for this package is that no crate it adds to `Cargo.lock` needs
more than 1.85: by its declared `rust-version` where it has one, and by
reading its build script where it has one, since WP04's failure was the
build script of a crate that declares no minimum.

**Note**: the EXP text in T024 is wrong on one point (`analysis.md`, F4). The
experiments' keys do not take the alias branch of `PeerId`'s `Display`: they
are 39-byte mock keys (a seeded 32-byte draw followed by `_public`), and for
no key the pinned sweeps write is the draw valid UTF-8, so every one is
written by the hex fall-through, as 78 hex characters. The pin covers that
fall-through in all six sweeps (the `publisher` field of the run rows, and
the detail rows) and does not cover the alias branch. The new 32-byte branch
goes between the two. The guard for the alias branch is
`peer::tests::alias_round_trips_through_display`, with the many tests that
name nodes by alias; the guard for the fall-through is the pin, with
`peer::tests::non_alias_key_displays_as_hex`.

**Note**: after the review of this package (`analysis.md`, F16 to F28; ADR
0050) three things differ from the texts of T021 and T022 below.
`cip::bech32::encode` and `decode` under a given prefix are private to the
crate. `PeerId`'s `FromStr` reads the Bech32 text of a valid Ed25519 key as
that key before the alias rule, so that what such an identity prints as
reads back as it. The key-file readers read only a regular file. One
finding is open for the owner: the owner of a secret file is not checked,
only its mode (F24).

- [x] T021 [US2] Tests first, failing for the right reason before T022: RFC
      8032 tests 1 and 2; the signature over the CIP message vector; link v3
      vector (167 bytes and signature); registration proof vector; Bech32
      vectors, Bech32m and wrong prefix or length rejected; `parse_public_key`
      rejects off-curve, non-canonical and the small-order points; strict
      verification rejects a malleated signature; key file: refuses to
      overwrite, mode 0600, refuses a secret file readable by others, round
      trip; `Debug` shows no key material; property: sign then verify
      succeeds, and fails under any other key or message. Done: unit tests
      in the files they test (`src/crypto/{ed25519,keyfile,mod}.rs`,
      `src/cip/{bech32,link,registration}.rs`, `src/peer.rs`), each group
      run first against bodies that return nothing or a constant: 98 of the
      111 failed, and the 13 that passed are accounted for in ADR 0050
      ("Consequences"). Every vector was computed by a script independent
      of the crate before it was written into a test. Then 65 single
      changes to the code: 62 fail a test and three change no result (ADR
      0050). Three tests were added after the first round because a change
      left the tests green without them. The malleated signature (the group
      order added to the scalar) is refused by the library's permissive
      verification too, so it does not tell strict from permissive; a
      signature whose point has small order does, and is pinned beside it.
- [x] T022 [US2] Implement. Scope: DESIGN 5, 4.6, 4.8; App A 3.3, 3.4, 3.5.
      Adds `ed25519-dalek`, `bech32`. Files: `Cargo.toml`, `Cargo.lock`,
      `src/crypto/{mod,ed25519,keyfile}.rs`,
      `src/cip/{bech32,registration,link}.rs`, `src/peer.rs`,
      `docs/decisions/0050-node-keys-key-files-text-forms.md`. Found: three
      files outside that list change, `src/cip/mod.rs` (the three modules
      declared), `src/cip/tags.rs` (one lint allowance removed, the tag now
      has a reader) and `src/lib.rs` (the Ed25519 names at the crate root).
      `zeroize` is added as a direct dependency beside the two named: it was
      in the tree already through `ed25519-dalek`, and the seed copies the
      key files make need it. `Cargo.lock` gains 14 entries; none declares a
      minimum above 1.85 (`zeroize` 1.9.2 and `base64ct` 1.8.3 declare
      exactly 1.85), and the one build script among them, that of
      `curve25519-dalek` 4.1.3, prints only instructions an older Cargo
      reads. No older toolchain is installed, so no build with one was made.
      The corrections to the design are in ADR 0050 ("Where the design
      documents differ, and what was built"): the Bech32 functions are over 32 bytes, not over a slice;
      the decoder adds the 90-character limit and refuses text that is not
      what the encoder writes (the library ignores the padding bits); the
      seed accessor returns a zeroizing buffer; `write_public` checks the
      key and never overwrites; the draft link preimage is not built.
- [x] T023 [US2] Write ADR 0050 (Node keys, key files and text forms) in
      `docs/decisions/0050-node-keys-key-files-text-forms.md`, in the existing
      ADR format, with the decision summarised in DESIGN 19, and add it to
      `docs/decisions/README.md`.
- [x] T024 [US2] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: `PeerId`'s `Display` gains a
      branch for 32-byte keys after the existing alias rule. The experiments'
      mock keys take the alias branch; the pin confirms. Record any correction
      to the design in this package's ADR, or in `deviations.md` if it has
      none; `git status` clean. Done: the three gates pass at every commit
      of the package, 568 tests at the last; the pin passes with its
      recorded digests. The experiments' keys take the hex fall-through, not
      the alias branch (the note above); the new rule sits between the two
      and applies to neither. The corrections are in ADR 0050.

---

## WP06 — Profile seam and CIP strategies

**Story**: US3 · **Depends on**: WP02, WP03, WP05 · **Size**: M · **ADR**:
none (0049)

**Note**: `src/strategies/rules.rs` is a new file; "the unified acceptance
strategy file" is `src/strategies/acceptance/unified.rs` (`analysis.md`, I4).

**Note**: the pin sees the acceptor's gate verification through the builders
this package edits: in the three inline sweeps honest acceptors are sent
requests that fail the gate, and those three tests fail if an acceptor is
built without its gate (`analysis.md`, F1). The strategy itself is also
guarded by the tests in
`src/strategies/acceptance/unified.rs`
(`gate_rejects_predicate_failing_requests`, `gate_fires_before_the_cap`,
`publisher_instances_verify_under_the_publisher_domain`,
`symmetric_instances_verify_the_unordered_pair_predicate`,
`ordered_instances_verify_the_dialers_direction`) and by
`verifying_acceptor_drops_what_the_trusting_acceptor_admits` in
`tests/model_family.rs`. The pin does not see publisher authorisation, which
`TopicEntry` decides (`analysis.md`, F2): its guard is
`state::tests::membership::publisher_authorization_restricted_then_open` with
the tests in `src/topic_registry/topic_entry.rs`.

**Note**: after the review of this package (`analysis.md`, F29 to F33;
`deviations.md`, W06-9) two things differ from the texts of T026 and T027
below. A `TopicEntry` holds which source filled it, and
`apply_publishers_diff` leaves an entry built by `from_policy` as it is;
`from_policy` carries a lint allowance until WP14 calls it. The unit tests
are 628, not 620.

- [x] T025 [US3] Tests first, failing for the right reason before T026:
      `Profile::Cip` preimage and hash equal `cip::message`; `None` for a
      named topic or a mock key; sign and verify under Ed25519; property:
      `Profile::Prototype.message_preimage` equals `signed_bytes`;
      `edge_holds` under `Cip` equals `cip::gate::holds` and is symmetric;
      rule resolution (`Fixed` passes through; Table 2; small topic); under
      `cip` strategies a topic of at most 11 members picks every peer; pick
      order is stable for one secret and differs between secrets;
      `PublicationPolicy::authorises` truth table including `Restricted(∅)`.
      Found: every listed test exists, in the file of the code it holds
      (`src/profile.rs`, `src/strategies/{edge,rules,config}.rs`, the two
      policy files, `src/topic_registry/topic_entry.rs`), and each was shown
      to fail on a single change to that code (`deviations.md`, W06-8). The
      listed "`None` for a named topic" includes a name of 32 bytes, which
      has the bytes of an identifier and is not one. Beyond the list: the
      CIP's message vector and both gate vectors through the adapters; the
      prototype arm of `edge_holds` against the public predicates and the
      reference copies of WP02; the seed of the CIP profile's pick draw
      against a preimage written out by hand and a value computed outside
      the crate; what one node dials under the `cip` set the other end
      admits; the count builders set the `Fixed` rules.
- [x] T026 [US3] Implement. Scope: DESIGN 4.2, 4.9, 3.2 (`PublicationPolicy`);
      App A 3.2, 3.6. `Profile` and its methods; `NodeState.profile` (always
      `Prototype` so far); `edge_holds`; `BucketRule`, `PickRule`, `CapRule`;
      `NodeStrategies::cip`; `PublicationPolicy`, `OpenRule`,
      `TopicEntry::from_policy` with the existing `TopicEntry` API unchanged.
      Files: `src/profile.rs`, `src/lib.rs`, `src/state.rs`,
      `src/strategies/{view,edge,rules,config}.rs`,
      `src/strategies/connection/selection.rs`, the unified acceptance
      strategy file, `src/topic_registry/topic_entry.rs`.
      Found: five files outside that list change: `src/strategies/mod.rs`
      (the new module declared), `src/topic_registry/mod.rs` (the two policy
      types re-exported), `src/cip/tags.rs` (one lint allowance removed, the
      tag now has a reader), and for the tests
      `src/strategies/test_support.rs` and
      `src/state/tests/epoch_context.rs`. The existing `TopicEntry`
      interface reads as before; `is_open` is compiled for the tests only,
      having no other caller left. Nothing in the message path calls the
      profile yet, and `NodeState::new` is still the only constructor: a
      state in the CIP profile arrives with WP07. The corrections to the
      design are in `deviations.md`, W06-1 to W06-6.
- [x] T027 [US3] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: touches both strategy seams and
      `TopicEntry`. If the pin fails, check that the builder methods still set
      the `Fixed` variants. Record any correction to the design in this
      package's ADR, or in `deviations.md` if it has none; `git status` clean.
      Done: the three gates pass at every commit of the package, 620 unit
      tests at the last; the pin and `tests/prototype_signed_bytes.rs` pass
      unedited, with the pin's recorded digests. The builders set the
      `Fixed` rules, and a test in each policy file holds that. The
      corrections are in `deviations.md`, section WP06.

---

## WP07 — CIP-profile state constructor and link handshake

**Story**: US3 · **Depends on**: WP06 · **Size**: M · **ADR**: 0051, 0062

**Note**: `src/state/handlers/mod.rs`, among this package's files, holds
the prototype's shared handshake helpers. The pin does not see what a dialer
does with a `Rejected` answer, nor `Terminated` (`analysis.md`, F2). The
guards are `state::tests::connection::rejected_dial_removes_pending_upstream`,
`state::tests::publisher_links::publisher_rejected_removes_the_pending_publisher_dial`,
`state::tests::symmetric_links::symmetric_rejected_drops_the_pending_dial`
and `state::tests::connection::terminated_removes_held_entry_else_dropped`.

- [x] T028 [US3] Tests first (through `apply`), failing for the right reason
      before T029: each of checks 1a, 1b, 1c, 2 drops without changing state;
      a signature made for another recipient or another deployment fails 1c; a
      valid Request yields Accepted and an active link; over capacity yields
      Rejected; a crossing request is accepted without spending; a Rejected
      answer is remembered and the next dial pass skips that peer; **property:
      one peer cycling Request and Terminated any number of times spends one
      admission and is never rejected; with `m` peers interleaved
      `|admitted[T]| ≤ min(m, cap)`**; prototype connection messages are
      dropped by a CIP state and `Link` by a prototype state; `into_cip`
      refuses non-symmetric strategies, publisher strategies and a self id
      that is not 32 bytes.
      Found: every listed test exists in `src/state/tests/cip_link.rs`
      (42 tests, real Ed25519 keys; a reply counts only if its signature
      verifies for the peer it is sent to), with five tests of
      `PlainLink::signed_bytes` in `src/message.rs`. Against a link handler
      that did nothing, 28 of the tests failed; each of 29 single changes to
      the finished code fails at least one (ADR 0051, "Tests"; ADR 0062,
      "Consequences"). The property is two: one peer cycling beside others,
      and any interleaving of up to 120 steps of twelve kinds (requests,
      terminations, acceptances, refusals, dial passes, epoch changes,
      membership changes, another epoch's messages, relayed messages,
      messages made for another node, outsiders) compared step by step with
      a model of the admission set. The listed "a self id that is not 32
      bytes" includes 32 bytes that are not a valid key. Beyond the list:
      the order of the signature and epoch checks; a message with no CIP
      form; a budget of zero; a Request for a link the node selected and
      holds; a Request before readiness; an unsolicited Rejected; the epoch
      change clearing both sets; shutdown and the dial pass in the link
      vocabulary; the prototype's counter unchanged; the CIP strategy set
      on topics of 40 and of 41.
      After the review (`analysis.md`, F34 to F41) the file has 53 tests.
      Added: a peer the node selected is never charged and never refused,
      whatever it did with the node's dial, and the selections are of their
      epoch; a pending dial and a held link answer across an epoch change;
      the order of checks 1a, 1b and 1c; a dial with no CIP form; a report
      is marked as a handshake violation and a severed link is not;
      `into_cip` refuses an acceptance that counts the links still open.
      After the check of those fixes (`analysis.md`, F42) the file has 56
      tests. Added: a pick the dial pass does not ask, because it holds the
      link or the peer refused, is a selection of the epoch; an admitted
      peer the pass picks is selected and stays charged. The property's
      model takes the picks of a pass from the selection strategy.
- [x] T029 [US3] Implement. Scope: DESIGN 6.1 (`Message::Link`), 6.4
      (`into_cip` with `CipParts { profile }`), 6.5 (`epoch_context`, here
      always `Some`), 6.6 (`refused_dials`, `admitted`), 7.1, 7.2, 7.3, 7.5;
      App A 3.6, 3.7. Until WP14 a CIP test state takes its epoch from the
      existing `Event::Epoch`. Files: `src/message.rs`, `src/state.rs`,
      `src/state/link.rs`, `src/state/handlers/mod.rs`, `src/error.rs`,
      `src/state/tests/cip_link.rs`,
      `docs/decisions/0051-link-preimage-v3-and-admission-set.md`,
      `docs/decisions/0062-cip-profile-construction-and-core-accessors.md`.
      Found: five files outside that list change: `src/lib.rs` (the two
      message types and `ProfileError` exported), `src/profile.rs`
      (`ProfileError`), `src/state/handlers/symmetric.rs` (the visibility of
      `handle_accepted` only), and for the tests `src/state/tests/mod.rs`
      (the fixture `cip_state`) and `src/state/tests/epoch_context.rs` (two
      tests of WP06 now speak the link vocabulary to a CIP-profile state).
      The handshake is in `src/state/link.rs` as DESIGN 7 has it, not under
      `handlers/` as appendix A 3.7 does. `CipParts` has the one field
      `profile`; `into_cip` and `CipParts` carry a lint allowance until
      `Node::from_parts` calls them (WP18), `epoch_context` one until it can
      be `None` (WP14). The drop causes are log tags until the enum of WP09.
      The corrections to the design are in ADR 0051 and ADR 0062, each under
      "Where the design documents differ, and what was built": a Request for
      a link already held spends nothing; a Request before readiness is
      dropped; a message with no CIP form fails the signature check; the
      identity must be a valid key; the epoch change that clears the two
      sets is `Event::Epoch` until WP14.
      After the review: the state keeps the node's own selections of the
      epoch (`selected`), and a Request from one of them spends nothing;
      the acceptance strategy must count admissions as it grants them; the
      report of a handshake violation is marked and logged without its
      topic (`src/node.rs`, `src/strategies/acceptance/`); until WP14 the
      epoch index does not separate epochs.
      After the check of those fixes: the dial pass remembers as a selection
      every pick it does not ask as well as those it asks (`src/state.rs`).
- [x] T030 [US3] Write ADR 0051 (Link handshake preimage v3 and the admission
      set) in `docs/decisions/0051-link-preimage-v3-and-admission-set.md`, in
      the existing ADR format, with the decision summarised in DESIGN 19, and
      add it to `docs/decisions/README.md`.
- [x] T031 [US3] Write ADR 0062 (CIP-profile construction and core accessors)
      in `docs/decisions/0062-cip-profile-construction-and-core-accessors.md`,
      in the existing ADR format, with the decision summarised in DESIGN 19,
      and add it to `docs/decisions/README.md`.
- [x] T032 [US3] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: adds a dispatch arm and fields
      to `state.rs`; prototype handlers are not edited. Record any correction
      to the design in this package's ADR, or in `deviations.md` if it has
      none; `git status` clean.
      Done: the three gates pass at every commit of the package, 675 unit
      tests at the last (628 before); the pin and
      `tests/prototype_signed_bytes.rs` pass unedited, with the pin's
      recorded digests. No transition of a prototype handler is edited: the
      shared reply builders, the heartbeat and the shutdown build their
      messages through `control_message`, which in the prototype profile is
      the function they called before.

---

## WP08 — Message store and recovery value types

**Story**: US3 · **Depends on**: WP02, WP03 · **Size**: M · **ADR**: 0058

**Note**: after the review of this package (`analysis.md`, F43 to F50; ADR
0058) four things differ from the texts of T033 to T036 below. The second
content of a slot is recorded there even when its body cannot be held, so
that the ceiling holds for a publisher whose second content is larger than
a bound. The model of the store's main property decides the evictions
itself. A topic keeps its share until the topics are next named, also
after its last body left; the stream bound is applied before the topic's
share. And the counts: 624 unit tests, 72 for recovery, 45 of them the
store's. For WP09: `insert` can return the hash it was given for a second
content and the slot then records both, so the acceptance point must not
take "returned among the evicted" to mean "unknown to the slot".

- [x] T033 [US3] Tests first, failing for the right reason before T034:
      property: the store invariants of App D 2.4 after any sequence of
      inserts and expiries; verdicts `First`, `Conflict`, `Excess`,
      `Duplicate`; expiry exactly at `first_epoch + R + 1`; filling one topic
      never evicts another's bodies; early eviction takes the
      earliest-expiring bodies of the largest stream; the two-content ceiling
      survives eviction of one body; `SeqRange`; every
      `RecoveryConfig::validate` minimum. Done: the tests were run against
      bodies that return a constant. Values, settings and constants: 16 of 26
      failed; the ten that passed read a derive, a constant, or an accepting
      answer that a constant `Ok` also gives. The store: 37 of 37 failed.
      After T034, single changes to the code, one at a time in a copy outside
      the checkout: 47 to the values and settings (46 fail a test, one fails
      the build) and 84 to the store (83 fail a test, one changes no result).
      Three changes passed until a test told them apart and one guard had no
      test; the four tests are in the count below (ADR 0058, Consequences).
- [x] T034 [US3] Implement. Scope: DESIGN 14.1 (store, per-topic partition, no
      purge), 14.10, 3.2; App D 2.2, 2.3, 2.4. `recovery::types`,
      `recovery::config` (every field, `validate`, plus `fresh_start`),
      `recovery::store`. Pure; nothing is wired. Files:
      `src/recovery/{mod,types,config,store}.rs`, `src/lib.rs`,
      `docs/decisions/0058-message-store-stream-tracking-equivocation-ceiling.md`.
      Also changed: `src/message.rs` and `src/crypto/mod.rs`, where
      `PublisherId` and `MessageHash` gain `Ord` and `PartialOrd` (App D,
      section 4), each with its tests. The store is crate-internal and has no
      caller; outside the test build its module carries one `expect(dead_code)`
      that has to go when its last function has a caller. Where the code differs from DESIGN 14.1 and App D
      2.2 to 2.4 is listed in ADR 0058.
- [x] T035 [US3] Write ADR 0058 (Message store, stream tracking and the
      equivocation ceiling) in
      `docs/decisions/0058-message-store-stream-tracking-equivocation-ceiling.md`,
      in the existing ADR format, with the decision summarised in DESIGN 19,
      and add it to `docs/decisions/README.md`. Done: the record also says
      which parts WP09, WP31 and WP35 build under it, and what WP09 has to
      expect of a store without a tracker (a body evicted early is accepted
      again if it arrives again).
- [x] T036 [US3] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: 617 unit tests pass, 69 of them
      new (recovery 65, the two orders 4); the pin passes with its recorded
      digests; the corrections are in ADR 0058 under "Where the design
      documents differ, and what was built". Found: the message of the first
      commit of the package (the two orders) has no blank line after its
      subject, and the message of the commit that adds the store counts four
      single changes that passed where there were three; ADR 0058 has the
      right count. Neither can be changed without rewriting history.

---

## WP09 — CIP-profile message path, drop causes, notifications

**Story**: US3 · **Depends on**: WP07, WP08 · **Size**: M · **ADR**: none
(0058, 0062)

**Note**: the experiments send correctly signed messages from authorised
publishers only, so the pin sees the accepting path of the two functions this
package edits and none of their refusals (`analysis.md`, F2). The guards for
the prototype's refusals are the tests in `src/state/tests/severance.rs`,
`state::tests::apply_basics::invalid_signature_message_dropped`,
`state::tests::gated_receive::gate_first_then_signature_check_unchanged`,
`state::tests::membership::publisher_authorization_restricted_then_open` and
`state::tests::fanout::publish_drops_failed_checks_without_record_effects_or_severance`.

**Note (from WP07)**: the two causes a link-handshake violation is reported
with (`emitter_not_sender`, `invalid_link_signature`) are constants of
`src/state/link.rs`, read by `Effect::is_handshake_violation` and by nothing
else (ADR 0051; `analysis.md`, F37). They move into the enum of drop causes
with the other tags, and the marker then reads the enum.

**Note**: the EXP text in T039 names the `DropCause::log_tag` strings as a
place to look if the pin fails. They cannot make it fail: no log output
reaches an output file (`analysis.md`, F2). A changed tag changes what an
operator reads, and logs are not a test surface, so the prototype's tags are
compared with the strings in the code before the change by reading the diff.
If the pin fails after this package, look at the
guard `state.recovery.is_some()` and at the order and number of the effects
`record_and_fanout` returns.

- [x] T037 [US3] Tests first (through `apply`), failing for the right reason
      before T038: each check 0 to 6 yields its `DropCause` and no state
      change; an invalid signature severs the link on receive only; a
      byte-identical duplicate is not re-verified (counting verifier) while a
      known hash with a different invalid signature is verified and severs; a
      second content is delivered with `conflicts_with` and reported as
      `Equivocation`; a third is `SequenceConflict`; an open topic accepts
      registered node keys only; `Restricted(∅)` accepts nobody;
      `Notify(Delivered)` precedes the `Send` effects; a prototype state never
      emits `Notify` (property over random event sequences).
      Done: every test of the list exists, in
      `src/state/tests/cip_message.rs` (39 tests) and, for the causes of the
      prototype's path, `src/state/tests/drop_causes.rs` (11). Before the
      code of each of the three steps: the causes did not compile without
      the enum; five of eight tests of the standing failed against a
      predicate that authorises everybody; 18 of the 38 tests then in
      `cip_message.rs` failed against an acceptance point that refuses
      everything. After T038, 53 single changes to the code, one at a time
      in a copy outside the checkout, each fail at least one test
      (`deviations.md`, W09-11). Found: `apply` returns effects and a
      dropped message has none, so a cause cannot be read through `apply`;
      the two functions `apply` runs for a message return the cause beside
      the effects and the tests that name a cause call those (W09-1).
- [x] T038 [US3] Implement. Scope: DESIGN 6.3 (`Effect::Notify`, the driver's
      no-op arm), 6.5 (`publisher_standing` without the tip arm,
      `topic_retention`), 8.1, 8.2, 8.3, 14.3 (acceptance in its first form:
      store verdict and insert, `Delivered`, `Equivocation`; no tracker yet);
      `CipParts.recovery`; App A 3.7, App D 3. `record_and_fanout` and
      `validate_dissemination` are edited here, once. Files:
      `src/state/drop_cause.rs`, `src/state.rs`, `src/state/recovery.rs`,
      `src/recovery/mod.rs`, `src/node.rs` (sink field, `Notify` arm),
      `src/experiments/driver.rs`, `src/state/tests/cip_message.rs`.
      Done, in three commits: the causes as an enum; the standing; the
      store in the CIP profile with the acceptance point, the notifications
      and checks 4 to 7. Found: files outside the list change (`src/lib.rs`,
      `src/state/link.rs`, `src/profile.rs`,
      `src/topic_registry/topic_entry.rs`, a comment in
      `src/strategies/acceptance/mod.rs`, and four test files; W09-10).
      `into_cip` validates the recovery settings (W09-5). The acceptance
      point refuses with `Duplicate`, `Excess` or `NotParticipating`; the
      tracker's refusals come with the tracker (W09-6). The sink is the
      event loop's and not a field of `Node` (W09-8). `RevokedAtTip` and
      its cause exist and no state produces them (W09-3). Nothing installs
      the registered nodes, a topic's retention or the epoch's index yet;
      the tests write them (W09-4). The expectation on the store's module
      stays, with a new reason: the acceptance point calls `verdict`,
      `get` and `insert`, and the store's other functions wait for their
      callers.
- [x] T039 [US3] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: edits the two functions every
      experiment message passes through and adds an `Effect` variant. If the
      pin fails, the guard `state.recovery.is_some()` or the
      `DropCause::log_tag` strings are the places to look. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.
      Done: the three gates pass at every commit of the package, 1,093 unit
      tests at the last (1,031 before); the pin and
      `tests/prototype_signed_bytes.rs` pass unedited, with the pin's
      recorded digests, and so do the guards named in the first note above.
      The prototype's tags were compared with the strings before the change
      by reading the diff of the first commit, and a test writes each out a
      second time. The corrections are in `deviations.md`, W09-1 to W09-11.
      Found: the message of the third commit counts 18 of 41 tests of
      `cip_message.rs` where the file had 38 (W09-11); it cannot be changed
      without rewriting history.

**After the review** (`analysis.md`, addendum 13; `deviations.md`, W09-9 and
W09-12): a message is forwarded only if the store records it once it is
accepted, since one the store forgets is new again on every arrival and
circulated without end where the links form a cycle; what remains until
WP31 is stated as three limits, each with its test. The property over
random event sequences begins on a linked state and a test counts how far
its scripts get. The test that wrote every tag out a second time is gone:
one test writes out the three tags an effect carries, and the others are
log fields. `cip_message.rs` has 47 tests.

**After the check of the fixes** (`analysis.md`, addendum 14;
`deviations.md`, W09-9 and W09-13): the condition on forwarding ends the
loop and, until WP31, makes forwarding depend on what the store can keep.
Two limits are added to the three, each with its tests: a message the
store let go of crosses the mesh again once a store can record it, and a
new message its topic's share evicts on arrival is not forwarded, a node's
own publications included. Limit 3 names either byte bound. The operator's
log has an event for a message that is accepted and not forwarded. The
notes on WP26 and WP31 are corrected. `cip_message.rs` has 53 tests.

---

## WP10 — Chain value types, Plutus Data, datums

**Story**: US4 · **Depends on**: WP04 · **Size**: M · **ADR**: none (0054,
written in WP13)

- [x] T040 [US4] Tests first, failing for the right reason before T041: the
      four fixtures decode to the stated values (`parameters.hex` recomputed
      with `withdrawal_delay` and pinned); `topic-indefinite` equals `topic`;
      `encode(decode(x)) == x` for the definite fixtures; property:
      `decode(encode(d)) == d` for the three datums; rejected: trailing bytes,
      depth 17, more than 100,000 nodes, floats and text, negative or
      over-`u64` integers, wrong constructor or arity, `t_epoch = 0`,
      `retention = 0`, `withdrawal_delay = 0`, an empty topic list; a
      malformed endpoint is skipped and a ninth dropped; arbitrary bytes never
      panic. Done: 81 unit tests in the files they test (2 in `types.rs`, 26
      in `plutus_data.rs`, 53 in `datum.rs`), each group run first against
      bodies that refuse or write nothing: 24 of 27 and 45 of 51 failed, and
      the ones that passed are accounted for in `deviations.md` (W10-5). The
      four fixtures were computed by a script outside the crate and are the
      design's bytes; `parameters.hex` is appendix B's vector with the
      header `8b` and the delay `02`, and appendix B's own vector is refused
      for its ten fields. Then 94 single changes to the code, in a copy
      outside the checkout: every one fails a test. Four tests or cases were
      added or corrected because a change left the tests green without them
      (W10-5). After the review: 83 unit tests, 55 of them in `datum.rs`
      (`analysis.md`, Addendum 11).
- [x] T041 [US4] Implement. Scope: DESIGN 11.1 (types), 11.2; App B 2.4.
      Files: `src/chain/{mod,types,plutus_data,datum}.rs`, `src/lib.rs`,
      `tests/fixtures/datums/{parameters,node,topic,topic-indefinite}.hex`.
      Found: the error for bytes that are not Plutus Data carries a typed
      fault, not text (W10-1); `NetworkKind`, `ClockAnchor` and
      `BeaconSource` are here because WP11 needs them before WP13 (W10-2);
      what the decoder accepts and bounds where the design has one sentence
      (W10-3), with a note for WP16 and WP37 that the length of an inline
      datum is theirs to bound; the datum rules where the design is silent
      (W10-4), with a note for WP17 and WP22 that a host name is checked for
      length and characters only. No file beyond the plan's list, no
      dependency, `Cargo.lock` unchanged.
- [x] T042 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: all three pass at each of the
      package's commits; 629 tests in the library with all features (548
      before), the six pin tests with their recorded digests. After the
      review: 631.

---

## WP11 — Epoch schedule, beacons, clocks

**Story**: US4 · **Depends on**: WP02, WP10 · **Size**: M · **ADR**: 0053

**Note**: `BeaconSource` exists: WP10 defined it in `src/chain/datum.rs`,
where the parameters datum decodes into it, with `NetworkKind`, `ClockAnchor`
and `Slot` in `src/chain/types.rs`. The methods this package gives the type
are an inherent `impl` in `src/epoch/beacon.rs`; the type does not move
(`deviations.md`, W10-2). A decoded `ParametersDatum` already has
`t_epoch ≥ 1`, `cutoff_margin ≥ 1`, a pending change after the anchor and a
ledger `epoch_length ≥ 1`; one built by hand need not, so
`EpochSchedule::from_parameters` keeps its checks.

- [x] T043 [US4] Tests first, failing for the right reason before T044:
      properties: `start_slot` strictly increasing; `epoch_at(start(e)) == e`;
      `end(e) == start(e + 1)`; continuity across a pending change and
      equality with `promoted()`; cutoffs never decrease with `e`;
      `max_cutoff_lead` is reached and never exceeded. Vectors for both η
      derivations. `beacon_for` refuses the deterministic source off the
      devnet; the ledger beacon answers `NotYet` until its source has the
      nonce and then caches it; fixing slots at ledger epoch boundaries; the
      margin floor check; `SlotClock` round trip and saturation before the
      anchor. Done: 96 unit tests in the files they test (37 in
      `schedule.rs`, 41 in `beacon.rs`, 18 in `clock.rs`), run first against
      bodies that refuse or answer nothing: 87 of 95 failed. The eight that
      passed need nothing of those bodies (a schedule's accessors, two cases
      whose answer is `None`, five properties that hold of a function that
      always refuses); each fails under at least one of the single changes
      below. One of the 87 went with a bound on the seed's length that no
      test could reach, and two were added later. The properties run over
      the whole 64-bit range against arithmetic in 128 bits as well as over
      the numbers a network has. The four vectors of η are the design's,
      recomputed outside the crate before the code existed; three more,
      computed the same way, have fields whose bytes all differ, since in
      the design's every field repeats one byte. Then 122 single changes to
      the three files, in a copy outside the checkout: 121 fail a test, and
      the one that passes changes no value. One change to the time of a slot
      far from the anchor passed at first; two properties and the examples
      three thousand million slots from an anchor were added for it (ADR
      0053, Consequences). After the review (`analysis.md`, F67 to F73):
      104 unit tests (43, 41 and 20). The review found four single changes
      outside the 122 that passed and change a value; each now fails a
      test. Three of the properties over the whole 64-bit range had few
      cases with an answer to assert on, so the sentence above on the whole
      range held for the others only; the three now draw the epoch, the
      descriptor and the margin from what the schedule leaves room for and
      assert on every case, and two tests with a fixed seed hold the
      spread of the cases. No test reads the machine's clock.
- [x] T044 [US4] Implement. Scope: DESIGN 10.2, 10.3, 11.6 (`WallClock`,
      `ManualClock`, `SlotClock`; the ticker comes in WP18); App B 2.2, 2.10.
      Files: `src/epoch/{schedule,beacon,clock}.rs`, `src/epoch/mod.rs`,
      `docs/decisions/0053-epoch-randomness-beacons.md`. Found, each with
      its reason in ADR 0053 ("Where the design documents differ, and what
      was built"): `ChainError` is defined here, in `src/chain/source.rs`,
      because the nonce source's signature names it and WP13 comes later;
      the deployment is taken as its 28 bytes, `DeploymentId` being WP06's;
      `ScheduleError` has `BeforeLedgerZero` and `BeaconError` has
      `NonceSourceMissing`, `Schedule` and `MarginBelowFloor`; the margin
      floor is `cutoff_margin_floor` and `check_cutoff_margin`;
      `EpochSchedule` has private fields, `new` and four accessors;
      `SlotClock::new` refuses a slot length of zero; the nonce cache holds
      at most eight ledger epochs; the two beacons have no public
      constructor; the module `epoch` is public. No formula and no byte of
      the design is changed. Files beyond the plan's list:
      `src/chain/source.rs`, `src/chain/mod.rs`, `src/lib.rs`,
      `docs/decisions/README.md`. No dependency, `Cargo.lock` unchanged.
- [x] T045 [US4] Write ADR 0053 (Epoch randomness: deterministic test beacon
      and ledger epoch nonce) in
      `docs/decisions/0053-epoch-randomness-beacons.md`, in the existing ADR
      format, with the decision summarised in DESIGN 19, and add it to
      `docs/decisions/README.md`. Done: the ADR has the decision of DESIGN
      19, the schedule and the cutoff, the vectors, the differences from the
      design with their reasons, and what the later packages find.
- [x] T046 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: all three pass at each of the
      package's commits; 727 tests in the library with all features (631
      before), the six pin tests with their recorded digests. After the
      review: 735 tests in the library.

---

## WP12 — Epoch inputs, snapshot digest, narrowing

**Story**: US4 · **Depends on**: WP06, WP11 · **Size**: S · **ADR**: none
(0052, 0054)

**Note**: `EpochSchedule` has private fields. The digest reads the four
numbers through `t_epoch()`, `anchor_epoch()`, `anchor_slot()` and
`pending()` (ADR 0053).

- [x] T047 [US4] Tests first, failing for the right reason before T048: the
      digest vector (405-byte preimage); property: changing any one field
      changes the digest, and insertion order does not; `topic_live` at its
      boundaries; `members` excludes and `node_keys` includes a withdrawing
      entry; property: `permits` never becomes true again along any sequence
      of observed policies (remove then re-add stays removed), and the
      accumulated result does not depend on how the sequence is split.
      Done: 49 unit tests in the files they test (24 in
      `src/epoch/inputs.rs`, 25 in `src/chain/snapshot.rs`). The 48 written
      first were run against bodies that answer nothing: 39 failed, and 42
      once three tests of a snapshot with no digest had a control beside
      them; the six that pass against such bodies need nothing of them
      (`deviations.md`, W12-5). The design's vector is held as its 405
      bytes and its digest, recomputed outside the crate before the
      function existed, with three more computed the same way. "Changing
      any one field" is 23 named kinds of change, each made to the
      design's vector and, in the property, wherever a generated snapshot
      has a place for it; a test on a fixed run holds how often that is.
      The digest is also compared with the layout written a second time
      from raw bytes. Then 104 single changes to the two files, in a copy
      outside the checkout: every one fails a test. The round added the
      fourth vector and strengthened one example of the accumulator.
      After the review (`analysis.md`, Addendum 17): the insertion-order
      property compared two equal snapshots and could not fail on the
      order; it now compares with the layout as the tests write it, and
      fails under each of eight single changes it passed before (F97).
- [x] T048 [US4] Implement. Scope: DESIGN 10.1, 9.6 (the `TipNarrowing` rule),
      11.4 (`snapshot_digest`, `NarrowingAccumulator`); App B 2.3. Files:
      `src/epoch/inputs.rs`, `src/chain/snapshot.rs`. Found, each with its
      reason in `deviations.md`: `snapshot_digest` returns an `Option`,
      `None` for a snapshot with a key that is not 32 bytes or a topic
      identified by a name, which the snapshot's types can hold and the
      layout cannot (W12-1); where DESIGN 10.1 and appendix B 2.3 differ
      the names, the deployment's type and the sixth `ChainStatus` are
      DESIGN's (W12-2); `members` does not look at liveness, the
      accumulator holds no epoch and hands out a shared map that a later
      observation does not change, and the layout is hashed as it is
      written (W12-3). No byte of the layout and no rule of the narrowing
      is changed. `build_snapshot` is WP13's. Files beyond the plan's
      list: `src/epoch/mod.rs`, `src/chain/mod.rs`, `src/lib.rs` (W12-4).
      No dependency, `Cargo.lock` unchanged.
- [x] T049 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: all three pass at each of the
      package's commits; 1080 tests in the library with all features (1031
      before), the six pin tests with their recorded digests.

---

## WP13 — Chain source, memory chain, registry index and reader rules

**Story**: US4 · **Depends on**: WP05, WP12 · **Size**: M · **ADR**: 0054

**Note**: ADR 0054 records that datums are read by the crate's own reader in
`src/chain/plutus_data.rs` and not by `minicbor`, which DESIGN 18 lists for
them (`deviations.md`, W10-6).

**Note**: `src/chain/source.rs` exists and holds `ChainError`, as appendix B
2.5 states it: WP11 defined it for `LedgerNonceSource`, whose signature
names it (ADR 0053). This package adds `ChainSource` beside it. `MemoryChain`
implements `epoch::LedgerNonceSource` for its ledger nonces.

**Note (from WP12)**: `src/chain/snapshot.rs` exists and holds
`snapshot_digest` and `NarrowingAccumulator`; this package adds
`build_snapshot` beside them. `snapshot_digest` returns an `Option`: `None`
for a snapshot with a key that is not 32 bytes or a topic identified by a
name (`deviations.md`, W12-1). In what `build_snapshot` makes (node keys
through `parse_public_key`, publisher keys from the datum's 32 bytes, topics
through `TopicId::from_id`) every key and every topic has its place in the
layout, and the one cause of `None` no type excludes is a list of more than
2^32 − 1 elements. The arm is settled (W12-1; `analysis.md`, F96):
`build_snapshot` returns `Result<RegistrySnapshot, SnapshotError>`, not the
`ScheduleError` of DESIGN 11.4 and appendix B 2.6. `SnapshotError` is new in
`src/chain/snapshot.rs`: `Schedule(ScheduleError)`, with a `From`, and
`NoDigest` for a snapshot `snapshot_digest` answers with `None`; it derives
what `ScheduleError` derives. No `expect`, no `unreachable!`, no variant
added to `ScheduleError`, no digest of zeroes. The arm has a test: the step
that computes the digest and writes it to the field is a function of its
own over a snapshot, tested with a snapshot that has a key of 31 bytes
(`NoDigest`) beside a control, since no test brings `build_snapshot` itself
to it. ADR 0054 records the changed signature as a correction to DESIGN
11.4. The digest does not read the snapshot's `digest` field, so it is
computed on the snapshot with the field at any value and then written to
it.

- [x] T050 [US4] Tests first, failing for the right reason before T051: rule
      P: absent, ambiguous, token required, each immutable field changed
      (including `withdrawal_delay`); rule N: bad proof, operator not among
      the required signers, script operator, short deposit, duplicate node id
      (earliest lineage wins whatever happens later), continuation keeps its
      root, operator change re-checked; rule T: wrong derivation, no inputs,
      duplicate topic id; a withdrawing entry stays a node key and is not a
      member; `build_snapshot` drops an entry whose id is not a valid key;
      properties: the view does not depend on how transactions are batched,
      and an index rebuilt after a rollback equals a fresh one; `MemoryChain`
      tips beyond the confirmed prefix, `rollback_to`, ledger nonces.
      Done: 93 unit tests in the files they test (56 in
      `src/chain/index.rs`, 29 in `src/chain/memory.rs`, 8 for
      `build_snapshot` in `src/chain/snapshot.rs`), seven of them
      properties. Every rule has a test in which a transaction anyone could
      submit tries to pass it. The 52 tests of the index written first were
      run against bodies that read nothing: 50 failed, and the two that
      passed, the batching and the rollback property, hold for a reader of
      nothing. The eight of `build_snapshot` failed before its body. The
      tests of `MemoryChain` were written with it and not run against empty
      bodies. Afterwards 137 single changes to the three files, in a copy
      outside the checkout, were each run against the tests; the four that
      first passed, and three gaps found while listing the changes, each
      got a test, and each of the 137 then failed one in the run that was
      made of it (ADR 0054, "How the tests were shown to be able to fail").
      After the review (`analysis.md`, Addendum 18, F99 to F111): that
      record was of one run each, and the review made five single changes
      that passed every test, one of them only in some runs of a generated
      property; each has an example test now. The rollback property
      compared two indexes built from nothing and so held nothing of the
      index; it now also goes on from a copy kept at the fork. Three rules
      changed, tests first (ADR 0054, differences 19 to 22): a
      registration that says it is withdrawing is no entry, so "a
      withdrawing entry stays a node key" holds for an entry that retired
      by a continuation; of several spent node outputs with one key the
      valid one is continued; a topic output that derives nothing is not
      held; and `apply` reports a topic left without an entry. 105 unit
      tests then (64, 33 and 8), seven of them properties. After the
      check of those fixes (Addendum 19, F112 and F113): one example more,
      for an output of a topic spent with a copy planted before the
      topic, which is the second case in which the topic rule differs
      from the design's; 106 unit tests now (65, 33 and 8).
- [x] T051 [US4] Implement. Scope: DESIGN 11.1 (`ChainSource`), 11.3, 11.4
      (`build_snapshot`), 11.5 (`MemoryChain`); App B 2.5, 2.6. First version
      of `docs/contract-requirements.md`: the validator rules the reader
      relies on. Files: `src/chain/{source,memory,index,snapshot}.rs`,
      `docs/decisions/0054-chain-access-reader-rules-devnet-indexer.md`,
      `docs/contract-requirements.md`. Found, each with its reason in ADR
      0054 ("Where the design documents differ, and what was built"):
      `apply` returns `Result<Applied, OutOfOrder>` and reports the
      policies of the topics a transaction touched; outputs are read by
      index and the parameter outputs of a transaction before its others;
      registry outputs count from the first parameter output on, so the
      range that creates it is fetched again with the registries watched,
      and the index is `Clone` for that; `unread()`; a reference seen twice
      holds what came last; the token quantity is summed with a check;
      `build_snapshot` returns `SnapshotError`; `publication_policy` is
      public; `CipRules`, the `RegistryRules` of a node, is built here;
      `MemoryChain` takes `MemoryTx` with the identifier given, has a block
      hash of its own, and refuses a range above its tip. No rule of DESIGN
      11.3 is changed. File beyond the plan's list: `src/chain/mod.rs`. No
      dependency, `Cargo.lock` unchanged. After the review, three rules of
      DESIGN 11.3 are corrected and `Applied::policies` carries an
      `Option` (ADR 0054, differences 19 to 22); `MemoryChain` keeps the
      slots it was asked for a block after (`block_requests`, difference
      17); `RegistryIndex::node_outputs` counts the node outputs held; the
      parameter token is tested before the datum is decoded.
- [x] T052 [US4] Write ADR 0054 (Chain access: source trait, reader rules,
      devnet file chain, indexer reader) in
      `docs/decisions/0054-chain-access-reader-rules-devnet-indexer.md`, in
      the existing ADR format, with the decision summarised in DESIGN 19, and
      add it to `docs/decisions/README.md`. Done. The devnet file chain and
      the indexer reader are stated there as decided and are built by WP16
      and WP37; WP37 amends the record.
- [x] T053 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: all three pass at each of the
      package's commits; 1173 tests in the library with all features (1080
      before), the six pin tests with their recorded digests. The
      corrections are in ADR 0054; `deviations.md` has no entry for this
      package. After the review: all three pass at each of its commits;
      1185 tests in the library, the six pin tests with their recorded
      digests. After the check of the review's fixes: all three pass;
      1186 tests in the library, the six pin tests with their recorded
      digests.

---

## WP14 — Core epoch engine I: events, install, advance, dial retries

**Story**: US4 · **Depends on**: WP09, WP12 · **Size**: M · **ADR**: 0052

**Note (from WP12)**: `EpochInputs`, `RegistrySnapshot`, `TipView`,
`ChainStatus` and `DegradedPolicy` exist in `src/epoch/inputs.rs`.
`RegistrySnapshot::members` gives the active entries that list a topic and
does not look at whether the topic is live or has an entry, so the install
intersects with the live topics first, as DESIGN 9.4 orders it.
`DegradedPolicy` has no `Default`; the default of `EpochConfig` is this
package's to state. The state shows `snapshot.digest` and does not compute
it (`deviations.md`, W12-1 to W12-3).

**Note**: the install is the first caller of `TopicEntry::from_policy`
outside the tests, so the lint allowance on it goes with this package. An
entry built by it is not changed by `apply_publishers_diff`
(`analysis.md`, F29), and that is all the entry guards: a `Registered`
event replaces an entry whole, by `from_publishers`, in which the empty set
is an open topic. The test that the four stream events are ignored in
`Snapshots` mode therefore includes a `Registered` event with no publishers
for a topic the snapshot has as `Restricted(∅)`, after which nobody is
authorised.

**Note (from WP09)**: the message path of the CIP profile reads three
things that only a test writes so far: `NodeState.registered_nodes` (an
open topic accepts these keys and no other, so a state with none accepts
nothing on an open topic), a topic's retention
(`TopicEntry::with_retention`, which carries a lint expectation until the
install calls it) and the index of the epoch, from which a message's
retention is counted. The install sets all three. When `epoch_context` can
be `None`, the acceptance point refuses with `NotParticipating`
(`deviations.md`, W09-4 and W09-6); the test of that refusal is then
written against a CIP-profile state between epochs, where today it uses a
state with no store.

**Note (from WP07)**: `Event::Epoch` leaves a CIP-profile state at index
zero, so until this package no event moves the index and a link message
signed before a change of epoch is in the node's epoch after it (ADR 0051,
"The admission set"; `analysis.md`, F41). The tests of T054 therefore
include, through `apply` and for each of the four actions: a link message
signed in the epoch before an install changes nothing after it and is not
reported. The install clears `selected`, the node's own selections of the
epoch, beside the admissions and the refusals (`analysis.md`, F34): a peer
selected in the epoch before, and not by the install's dial pass, is an
admission again. A dial pass remembers every pick as a selection, also one
it does not ask because it holds the link or the peer refused
(`analysis.md`, F42); an install clears the links and the refusals before
its pass, which therefore asks every pick it has a message for. The tests
of `src/state/tests/cip_link.rs` that write `state.epoch.index` reach their
index by installs from then on.

- [x] T054 [US4] Tests first (through `apply`), failing for the right reason
      before T055: install clears links, admissions and refusals and sets
      topics, registered nodes, subscriptions (own active entry ∩ live topics)
      and candidates, then dials; inputs dropped for a wrong deployment, empty
      η, `start ≥ end`, an index not above the current one; eviction beyond
      four prepared; with two prepared epochs already started the later is
      installed; dial retries at 1, 2, 4, 8, 16 then every 30 slots; no
      dialling when idle; a Request for an epoch not yet installed is ignored
      and succeeds after the install (two states in one test); a node absent
      from the snapshot or withdrawing has no subscriptions; property: for any
      interleaving of ticks and inputs the current index never decreases and
      equals the greatest prepared index whose start has passed; a prototype
      state ignores the new events.
      Done: 32 tests in `src/state/tests/cip_epoch.rs` (33 before the
      review, see the note below), through `apply`, on
      states built by `into_cip` with Ed25519 keys; the fixtures for a
      snapshot, the inputs of an epoch and an install are in
      `src/state/tests/mod.rs` (`cip_snapshot`, `cip_inputs`,
      `cip_install`). Against handlers of the two events that do nothing,
      28 of the 32 fail; the four that pass hold that something does not
      happen, and each fails under a single change of the list in ADR
      0052, "Tests". Empty randomness has no test through `apply`: the
      type of the field has no such value, and the test of that is with
      the type (`randomness_rejects_zero_and_sixty_five_bytes`,
      `src/epoch/context.rs`).
      Beyond the list: the clock keeps the greatest slot; a topic that ends
      is dropped at its last boundary; inputs for a prepared index replace
      the ones kept; a pass is made once and the next gap counted from it;
      the configured interval, and zero read as one; what an install gives
      the message path (the node keys of an open topic, the retention
      counted from the epoch's index, `NotParticipating` for a state in no
      epoch); a link message of the epoch before an install, for each of
      the four actions; a `Registered` event with no publishers for a topic
      the snapshot restricts to nobody; the streams do not bring an idle
      state into an epoch. 61 single changes were made, one at a time, to
      the engine, to the arms of `apply`, to `into_cip` and to the dial
      pass: 59 fail a test, and the two that pass change nothing a test
      could see (ADR 0052, "Tests"). One test was strengthened by that
      round (an interval of zero). The review found a third change that
      passed and that this record did not name, the guard of the dial pass
      removed; it fails a test since (the note below).
      The tests of earlier packages that fed a CIP-profile state by the
      registry streams, by `Event::Epoch` or by writing `state.epoch.index`
      are on installs: `cip_link.rs` (with a test dial strategy whose picks
      the test sets), `cip_message.rs`, `epoch_context.rs` (ADR 0052, "What
      changed in the tests of earlier packages").
- [x] T055 [US4] Implement. Scope: DESIGN 6.2 (`SlotTick`, `EpochInputs`),
      9.1, 9.2, 9.3, 9.4, 6.5 (`epoch_context` gated by phase,
      `epoch_status`), `CipParts.epoch`; App B 2.11. In `Snapshots` mode the
      four stream events are ignored; in `Streams` mode the new ones are.
      Files: `src/event.rs`, `src/state.rs`, `src/state/epoch.rs`,
      `src/state/tests/cip_epoch.rs`,
      `docs/decisions/0052-epoch-engine-phases-degraded-mode.md`.
      Found, each with its reason in ADR 0052 ("Where the design documents
      differ, and what was built"): no check for empty randomness, which
      the type excludes; the install clears `selected` beside the sets of
      DESIGN 9.4; the retries are a count of passes (`dial_passes`) and not
      a step value, which cannot tell the ladder from an interval of 16 or
      less; an interval of zero is read as one slot; `EpochConfig` is
      comparable and its default is `Hold`, 30, 1; the recovery hooks of
      DESIGN 9.3 and 9.4 step 9 are not called, since they do not exist;
      the guard of the dial pass is the gate on `epoch_context`, unchanged;
      the readiness check of a link Request (ADR 0051) is removed, since
      check 2 answers it. Not built here, as the plan divides the engine:
      rule 2 of `advance` with `Overrun` and `Stopped`, the narrowings, the
      chain status and the tip view (WP15). Until then a node whose epoch
      ended with nothing prepared stays `Running`, `EpochStatus` has
      `overrun_slots` and `chain` at `None`, and the inputs' narrowings are
      carried and not read. Files beyond the plan's list: `src/lib.rs` (the
      three public types and a line of documentation),
      `src/state/link.rs`, `src/topic_registry/topic_entry.rs` (two lint
      allowances gone), `src/state/tests/mod.rs`, `cip_link.rs`,
      `cip_message.rs` and `epoch_context.rs`, and
      `docs/decisions/0051-link-preimage-v3-and-admission-set.md` (a line
      that names ADR 0052). No dependency, `Cargo.lock` unchanged.
- [x] T056 [US4] Write ADR 0052 (Epoch engine: prepared inputs, phases and
      degraded mode) in
      `docs/decisions/0052-epoch-engine-phases-degraded-mode.md`, in the
      existing ADR format, with the decision summarised in DESIGN 19, and add
      it to `docs/decisions/README.md`. Done. The record states the whole
      decision, degraded mode and the narrowing at the tip included, and
      says which of the two packages builds what; WP15 adds what it finds
      to the same record.
- [x] T057 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: adds arms to `apply` and a
      guard in `handle_heartbeat`. If the pin fails, check that the guard is
      inactive in `Streams` mode. Record any correction to the design in this
      package's ADR, or in `deviations.md` if it has none; `git status` clean.
      Done: all three pass at each of the package's commits; 1436 tests in
      the library with all features (1406 before), the 12 of the allocation
      test and the six pin tests with their recorded digests.

**Note**: after the review of this package (`analysis.md`, Addendum 22, F123
to F130). `into_cip` drops what the state held of topics, members,
subscriptions, links, the admission count and readiness, so a state of the
CIP profile holds of them only what an install wrote. `handle_epoch` no
longer clears the three sets of the CIP profile, which it cannot reach. The
engine logs the inputs it keeps (`epoch_prepared`), the prepared epochs an
install skips (`epoch_inputs_dropped`, cause `superseded`) and the snapshot
digest of the epoch it installs. The test of "no dialling when idle" starts
from a state in no epoch that has members to dial, a link and a refusal
(`idle_with_members`), and fails without the guard of the dial pass; the
test of two prepared epochs holds that the earlier one is let go; the test
of the randomness type that was repeated here is removed. Two tests are new
in `cip_link.rs`: a node in no epoch reports a forwarded message and a bad
signature (ADR 0052, "Phases", said it reports nothing), and what
`into_cip` drops. 32 tests in `cip_epoch.rs`, 1437 in the library. All
three gates pass at each commit of the round, the pin with its recorded
digests.

---

## WP15 — Core epoch engine II: tip narrowing, chain status, degraded mode

**Story**: US4 · **Depends on**: WP14 · **Size**: M · **ADR**: none (0052)

**Note (from WP14)**: ADR 0052 states the decision for both packages and
lists, under "What each of the two packages builds", what is left: rule 2
of `advance` (it goes between the install and the dial pass), the phases
`Overrun` and `Stopped`, the two events, the narrowings and
`RevokedAtTip`. `EpochState` has no `narrowings`, `unreadable` or `chain`
field yet. `EpochStatus` has all its fields, with `overrun_slots` and
`chain` at `None`. `install_epoch` takes the inputs apart by name and
binds `narrowings` to nothing: that is the place where a prepared epoch's
narrowing comes into force. The retries are counted in `dial_passes`, not
stepped. `EpochState::in_epoch` is the one place that says which phases
are in an epoch, and `epoch_context` reads it, so a stopped node needs no
check of its own anywhere else: its dial pass, its link handler and its
acceptance point refuse already. Clearing the links of a stopped node is
this package's. The fixtures `cip_snapshot`, `cip_inputs`, `cip_install`,
`tick` and `prepared` are in `src/state/tests/mod.rs`; `state_under` in
`cip_epoch.rs` builds a state with a given `EpochConfig`.

**Note (from the review of WP14)**: "refuse already" has one exception to
keep for `Stopped`. The link handler looks at the epoch at check 2, after
the emitter (1a) and the signature (1c), so a node in no epoch still
reports a forwarded message and a bad signature
(`a_node_in_no_epoch_reports_a_forwarded_message_and_a_bad_signature`, on
an idle node; ADR 0052, "Phases"). A stopped node, unlike an idle one an
event can reach, has subscriptions, members and readiness: the test that
it dials nobody can start from `idle_with_members` in `cip_epoch.rs`,
which writes such a state by hand, and from the assertions of
`an_idle_node_dials_nobody` (no effect, no pending entry, no pick
remembered). The reasons for stopping belong in the log beside the
records the engine writes now (`epoch_prepared`, `epoch_inputs_dropped`,
`epoch_installed`).

- [x] T058 [US4] Tests first, failing for the right reason before T059:
      `Overrun` at the end slot when nothing is prepared; `Stopped` after
      `max_hold_epochs`; the `Stop` policy; `ParameterUnreadable` and
      `ScheduleInconsistent` stop the node at the end of its epoch;
      `SnapshotDiverged` for the current epoch stops it at once; a stopped
      node resumes at the next install; a tip view replaces narrowings
      wholesale and is ignored for unknown epochs; a revoked publisher's
      message is dropped with `PublisherRevoked`; property: remove then re-add
      stays revoked until the next install; a prepared epoch's narrowing is in
      force from its install; `epoch_status` including `overrun_slots`.
      Done: 15 tests in `src/state/tests/cip_epoch.rs` (47 in the file),
      through `apply` on states built by `into_cip`. Against handlers of the
      two events that do nothing, an `advance` without rule 2 and a standing
      that does not read the narrowing, all 15 fail, and so does the
      interleaving property of WP14 once its model has the phases. Beyond
      the list: a stopped node dials nobody, answers no link message and
      refuses at the acceptance point, keeping its subscriptions, members
      and readiness (from `idle_with_members`' assertions, as the note
      below asks); the statuses `Healthy`, `Unavailable` and `DeepRollback`
      change nothing but the report; a removed and re-listed publisher as a
      unit test beside the property; the engine holds narrowings for the
      current and prepared epochs only. 25 single changes were made, one at
      a time: 24 fail a test, and the one that passes (the install not
      clearing `unreadable`) changes nothing a test could see (ADR 0052,
      "Tests").
- [x] T059 [US4] Implement. Scope: DESIGN 6.2 (`TipView`, `ChainStatus`), 9.5,
      9.6, 6.5 (`publisher_standing` with `RevokedAtTip`), 8.1 check 3. Files:
      `src/event.rs`, `src/state.rs`, `src/state/epoch.rs`,
      `src/state/tests/cip_epoch.rs`.
      Found, each with its reason in ADR 0052 ("Where the design documents
      differ, for WP15") and summarised in `deviations.md`, WP15: the hold
      is bounded from the end slot in every phase; a bound the slots cannot
      express is never reached; inputs sent again replace the narrowings
      held for the epoch, the install puts in force those held, a view's
      narrowings for an unknown epoch are not kept, a view is folded into
      the current epoch's narrowings; `SnapshotDiverged` stops
      a node in its epoch and lets a prepared epoch it names go; only the two statuses that can
      stop a node run `advance`; `recovery::on_authorisation_changed` is not
      called, since it does not exist. Files beyond the plan's list:
      `src/lib.rs` (a line of documentation), `src/state/tests/mod.rs` (the
      imports), `src/state/tests/cip_link.rs` (`Snapshot::with_chain`). No
      dependency, `Cargo.lock` unchanged.
- [x] T060 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: `state.rs` and `state/epoch.rs`
      only, behind the mode. Record any correction to the design in this
      package's ADR, or in `deviations.md` if it has none; `git status` clean.
      Done: all three pass at each of the package's commits; 1452 tests in
      the library with all features (1437 before), and the six pin tests
      with their recorded digests.

---

## WP16 — Devnet file chain

**Story**: US4 · **Depends on**: WP13 · **Size**: M · **ADR**: none (0054,
0061)

**Note**: `plutus_data::decode` bounds nesting and the number of values, not
the length of its input. The record reader bounds the size of an inline
datum before it becomes a `TxOutput::inline_datum` (`deviations.md`, W10-3).
One decoded datum holds about 128 bytes for each byte of a small input, and
up to 12.8 MB and its byte strings whatever its length; the bound, and how
many datums are decoded at once, are sized from that.

**Note (from WP13)**: `MemoryChain::push_block(slot, Vec<MemoryTx>)` takes a
transaction with its identifier given; `DevnetTx`, its identifier and the
pinned vector are this package's. For the property, a record of the file is
a block of one `MemoryTx` and a tick is an empty block. Some things differ
between the two chains, and the property is written with them in mind (ADR
0054, differences 13 to 18). The block hash: `MemoryChain`'s is over the
parent's hash and the block's content, the file's over the parent's hash and
the line, so the property compares heights, slots, which transactions took
effect and the views, not hashes. The identifier: `MemoryChain` gives no
effect to a transaction with the identifier of an earlier one that took
effect. The file's rules skip a transaction that spends a spent input, so a
record repeated whole is skipped if it has an input; a record with no input
repeated whole would take effect twice under the rules of DESIGN 11.5 and
make one output reference twice (the index then holds the later output).
Whether the file reader skips it, as the chain in memory does, is this
package's to state. The range: `MemoryChain` answers `Unavailable` for a
height or a range above its tip. A block on request: the file chain's
`ensure_block_after` appends a tick, `MemoryChain`'s makes no block and
keeps the slot it was asked for (`block_requests()`), so the property does
not call it on the chain in memory. The transaction index: 0 on the file
chain, the place in the block as pushed on `MemoryChain`, which is 0 for a
block of one. The views compared are those of the rules as corrected after
the review of WP13 (ADR 0054, differences 19 to 21): the devnet tools that
write registrations write them active.

- [x] T061 [US4] Tests first, failing for the right reason before T062: the
      block-hash vector; a `devnet_tx_hash` vector computed and pinned here; a
      partial last line is ignored until completed; effective slots never
      decrease; a double spend is skipped but counted as a block; a
      transaction whose hash does not match is skipped; an over-long line is
      rejected; two writers interleave whole lines; a stale lock is removed;
      `ensure_block_after` appends at most one tick; `init` refuses an
      existing genesis; property: a random history read through the file
      equals the same history in `MemoryChain`, and two readers of one file
      agree block by block.
- [x] T062 [US4] Implement. Scope: DESIGN 11.5 (file format with `signers`,
      lock, `Durability`); App B 2.7. Files: `src/chain/devnet.rs`,
      `src/chain/mod.rs`.
- [x] T063 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.

**Note**: after the review of this package (`analysis.md`, Addendum 20, F114
to F120). A lock left behind is removed under a second file,
`chain.lock.break`, so that of several writers that find it one removes it;
a lock file holds its writer's token and a writer removes only its own; the
lock's time is behind a seam and its tests run on a scripted clock; `init`
writes the genesis under another name and names it once the log is created
(`deviations.md`, W16-6, W16-7). The file has 80 tests, and 34 single
changes to the lock and to `init` were run against them, of which 31 fail a
test (W16-10). All three gates pass at each commit of the round, the pin
with its recorded digests.

**Note**: after the check of those fixes (`analysis.md`, Addendum 21, F121
and F122). No code changed. The file has 81 tests: new is the rule that a
writer that cannot remove a lock left behind ends its turn all the same,
which three single changes passed without (W16-10). The module's
documentation lists the file `init` writes the genesis under among those
that are there only for a moment.

---

## WP17 — Follower and address book

**Story**: US4 · **Depends on**: WP13 · **Size**: M · **ADR**: none (0054)

**Note (from WP12)**: a `NarrowingAccumulator` holds the narrowings of one
epoch and no epoch index: the follower keeps one for each epoch it has
prepared. `current()` hands out the map the accumulator holds, and the next
observation changes a copy, so a map already sent in a `TipView` or in
`EpochInputs` is never changed afterwards and a poll that observes nothing
copies nothing. The narrowings depend only on which policy states were
observed for which topic, not on their order nor on the poll they came in
(`deviations.md`, W12-3). `build_snapshot` answers a failure with
`SnapshotError`, which is a `ScheduleError` or `NoDigest` (W12-1; WP13
builds it). DESIGN 11.7, step 4.4, says nothing of a build that fails, so
what the follower emits for either is this package's to state.

**Note (from WP15)**: the state replaces a prepared epoch's narrowings
whole with each `TipView` that names it, folds a view into the narrowings
of the epoch it is in (a topic the view omits keeps its narrowing), and
keeps a view's map only for those epochs. The follower should still send
the cumulative map of each epoch, which the fold leaves as it is; a
prepared epoch's map is in force from its install as last sent. Inputs sent again for a prepared
epoch replace the narrowings held for it, a view's among them, so rebuilt
inputs carry the narrowings as of their build. `ParameterUnreadable` or
`ScheduleInconsistent` naming an epoch later than the node's stops it at
the end of its epoch, whatever the policy, and lets go the prepared
epochs from the one named on (WP17 sends them again once it has checked
them); the greatest epoch so named is kept; `SnapshotDiverged` stops it at
once when it names the epoch the node is in, lets a prepared epoch it
names go (the follower sends no rebuilt inputs after it, so WP17 need not
send any), and is only reported otherwise; the other three statuses are only reported (ADR 0052, "Where
the design documents differ, for WP15").

**Note (from WP13)**: `RegistryIndex::apply` returns `Result<Applied,
OutOfOrder>`. `OutOfOrder` is a source that returned transactions out of the
chain's order; what the follower emits for it is this package's to state.
The index has to be given every output at a credential it watches *once the
transaction is applied*, and the transaction that creates the first
parameter output adds the two registries to `watched()`. So a range is
fetched with `index.watched()` and applied to a clone of the index; if the
clone's `watched()` differs afterwards, the clone is dropped and the same
range fetched again with the new set (ADR 0054, "What is watched, and
when"). The registries of an index never change after that, so one rebuild
fetches a range twice at most once. `Applied::policies` lists, for every
topic the transaction touched, the policy of the topic's entry after it,
or `None` if the topic has no entry after it:
for each prepared epoch whose cutoff is before the transaction's slot these
go to `NarrowingAccumulator::observe` through `TopicId::from_id` and
`publication_policy`. What is observed for `None` is this package's to
state. A topic's entry that goes away after the cutoff authorises nobody,
and the reading that does not fail open is
`PublicationPolicy::Restricted` with an empty list, after which the
narrowing permits no key (ADR 0054, difference 22). The case arises when
an entry is spent with nothing valid in its place, and also when an ended
topic's entry is removed as the CIP allows; by then the topic's epochs
are over. `unread()` counts outputs read as nothing and `node_outputs()`
the node outputs the index holds, entries or not, for a status view: the
second has no bound but what the ledger asks for an output (ADR 0054,
difference 9), and the index is cloned for every fetched range.
`CipRules` is the `RegistryRules` of a node. `MemoryChain` is
both a `ChainSource` and a `LedgerNonceSource`; a test that gives one chain
to the follower and to the beacon shares it behind a wrapper of its own.
`MemoryChain::ensure_block_after` makes no block: it keeps the slot of
every call (`block_requests()`), which is how the test of T064 sees that
the follower asked, and the test pushes the block itself (ADR 0054,
difference 17).

**Note**: the tree has the file `src/network.rs`, not a directory. This
package moves it to `src/network/mod.rs` unchanged before adding
`directory.rs` beside it (`analysis.md`, I3).

**Note**: `beacon_for` takes the deployment as its 28 bytes and, for the
ledger epoch nonce, the nonce source; without one it answers
`NonceSourceMissing`. `Beacon::eta` answers `Schedule(..)` for an epoch that
starts before the descriptor's first ledger epoch; `cutoff_slot` refuses the
same epoch first, so a follower that computes the cutoff before it asks for
η does not reach it. The ledger beacon keeps the nonces of at most eight
ledger epochs and does not drop them on a rollback (ADR 0053).

**Note**: an `Endpoint` decoded from a datum has a port from 1 to 65535 and,
for a host name, 1 to 255 ASCII letters, digits, `-` and `.`; nothing else
about the name is checked (`deviations.md`, W10-4). The decoder holds an
endpoint to no class of address: an address may be loopback, link-local,
private, unspecified, multicast or broadcast, and a name may be the text of
an address in a spelling that some resolvers read as one (`127.0.0.1`,
`0x7f.1`, `2130706433`). The address book passes on
what the datum says; the address policy is the dialler's, on each resolved
socket address (App C 2.6, step 3).

**Note (from WP16)**: the file chain answers as `MemoryChain` does where
the two can be compared (`deviations.md`, W16-1): a height or a range above
its tip is `ChainError::Unavailable` (W16-5). It reads the log again on every
question, so a tip is never older than the call. A devnet whose `chain.log`
is away answers every question with `ChainError::Io` of kind `NotFound`
(W16-7). `ensure_block_after` appends a tick only when the clock the chain
was opened with reads a slot after the one asked for, and under the lock
only if no other process appended such a block meanwhile (W16-6); with a
clock that follows the log it never appends.

- [x] T064 [US4] Tests first (MemoryChain and ManualClock; no timers), failing
      for the right reason before T065: inputs are emitted only when the
      horizon has passed the cutoff and η is ready; `ensure_block_after` is
      called once the wall clock is past the cutoff; confirmation depth is
      respected; `ParameterUnreadable` for each `ViewError`;
      `ScheduleInconsistent`; epochs sharing a cutoff share one snapshot;
      property: narrowings are the same whatever the poll boundaries;
      `Addresses` only on change; `SnapshotKeys`; deep rollback with unchanged
      content re-emits inputs with the same digest, with changed content emits
      `SnapshotDiverged`; `Unavailable` withdraws nothing;
      `AddressBook::is_registered` is the union of horizon and snapshot keys.
      Written before the bodies and run against bodies that answer nothing:
      of 66 tests 65 failed (`deviations.md`, W17-13).
- [x] T065 [US4] Implement. Scope: DESIGN 11.7 (`FollowerCore::step`,
      `AddressBook`, `PeerDirectory`); App B 2.9. Files:
      `src/chain/{follower,address_book}.rs`, `src/network/directory.rs`,
      `src/network/mod.rs`. Also changed: `src/chain/mod.rs` and
      `src/lib.rs` (the modules, their names, documentation), and
      `src/chain/follower/tests.rs`, the follower's tests in a file of
      their own. `src/network.rs` was moved to `src/network/mod.rs`
      unchanged first, in a commit of its own. `follower_loop` is not
      built: it needs `Event` and is WP18's (W17-12).
- [x] T066 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new modules only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Recorded in `deviations.md`, W17-1 to
      W17-13, and summarised in ADR 0054 ("The follower").

**Note**: what the design left to this package, as built (`deviations.md`,
W17-1 to W17-4). Registries that make no snapshot at a final cutoff
(`SnapshotError`, either kind) make the epoch `ParameterUnreadable`. A
topic a transaction leaves with no entry is observed as
`PublicationPolicy::Restricted` with an empty list. The follower puts no
bound on the node outputs an index holds. A range is applied to a copy of
the index and fetched a second time when the copy watches other
credentials than were asked for; a second answer that does not settle it
is refused. Transactions out of the chain's order (`OutOfOrder`), outside
the blocks asked for or in slots that go back are a source that did not
answer: `Unavailable`, nothing applied (W17-5).

**Note**: after the review of this package (`analysis.md`, Addendum 23, F131
to F140): an epoch given again after a deep rollback with other narrowings
than were last given for it has them in a `Tip` after the inputs, in the
same poll; an epoch the schedule at the horizon has no start for, and every
epoch given before while the parameters cannot be read at the horizon, is
read at the cutoff of its snapshot; the snapshot keys are made where the
epochs followed change. The follower has 82 tests (63 at the review). The
review's finding on commit `463a91c`, which removed the exemption of a
horizon at height 0 under a `test(chain)` subject, is recorded in W17-13;
the branch is not rewritten (W17-8, W17-9, W17-13).

---

## WP18 — Shell: `Node::from_parts`, slot ticker, follower loop; first end-to-end test

**Story**: US4 · **Depends on**: WP15, WP16, WP17 · **Size**: M · **ADR**:
none (0062)

**Note (from WP07)**: the executor already logs a `Misbehaved` that
`Effect::is_handshake_violation` marks as its own event, `link_violation`,
with the peer and the cause and without the topic: nothing was severed, and
the topic of such a report is whatever the offending message named (ADR
0051; `analysis.md`, F37). The mapping of these reports to
`report_violation(peer)` (DESIGN 7.2) branches on the same marker, and no
log line of the shell prints a topic taken from a message that failed its
checks. The strategy set of `NodeParts` is checked by `into_cip`, which
refuses an acceptance that does not count admissions as it grants them, and
`into_cip` does not check that the key and the verifier are Ed25519's: that
is `from_parts`' to hand in (ADR 0062, "Not checked"; `analysis.md`, F39
and F40).

**Note (from WP11)**: `SlotClock::new` returns a `Result`: an anchor with a
slot length of zero is refused (`ClockError::ZeroSlotLength`). `slot_ticker`
is not built; it goes into `src/epoch/clock.rs` beside the clocks (ADR 0053).

**Note (from WP14)**: a CIP-profile state ignores `MembershipUpdate`,
`TopicRegistryUpdate`, `Synced` and `Epoch`, and is ready from its first
install; `Node::from_parts` starts no registry indexer for it. The engine
needs a `SlotTick` for each slot and the `EpochInputs` of an epoch before
its first slot; inputs that come late are installed when they come, and
the state keeps four prepared epochs at most (ADR 0052). `Event::Heartbeat`
still makes a dial pass in a CIP-profile state that is in an epoch, and
is not counted among the engine's retries: the shell of the CIP profile
has no need to send it. `CipParts.epoch` takes an `EpochConfig`, whose default
is `Hold`, 30 slots, one epoch length; a `redial_interval_slots` of zero
is read as one by the engine, and the configuration (WP25) may refuse it
earlier.

**Note (from WP15)**: the follower's tip views and statuses reach the state
as `Event::TipView` and `Event::ChainStatus`, which a prototype state
ignores. A node of the CIP profile that stops (the `Stop` policy, a hold
of `max_hold_epochs` epoch lengths spent, an unreadable next epoch, a
diverged snapshot) clears its links without telling its peers and sends
nothing until the next install; `epoch_status` says so (`Stopped`) and,
while it holds an ended epoch, for how many slots (`overrun_slots`).

**Note (from WP09)**: under `DeliveryRecord::Both`, the default of
`RecoveryConfig`, every message a CIP-profile state accepts is appended to
`NodeState.received`, which nothing bounds or drains and which the store's
byte bounds do not reach (`deviations.md`, W09-12; `analysis.md`, F80). A
node built by `Node::from_parts` with `Both` keeps every accepted message
for as long as it runs. That is what the in-process tests of this package
want (`Node::received_messages`) and what no node on a network may do: the
documentation of `NodeParts` says so where it takes the recovery settings,
and the runtime sets `NotificationsOnly` (WP28). A message is an entry in
that list once: WP31 closed the limit by which a linked peer could have
one message delivered any number of times (W09-9, limit 1).

**Note (from WP17)**: `FollowerCore::step(source, wall_slot)` returns the
outputs of one poll in the order in which they are to be acted on, and
`follower_loop` keeps that order: `SnapshotKeys` comes before the `Inputs`
whose snapshot changes the keys, so the book knows a snapshot's keys by the
time the core can act on the snapshot; after a deep rollback
`Status(SnapshotDiverged)` for an epoch comes before the `Inputs` that
replace what was given for it, and a `Tip` comes after `Inputs` given again
with other narrowings, since the core drops those inputs for its current
epoch (`deviations.md`, W17-8, W17-9). `Addresses`
and `SnapshotKeys` are given only when they change, and both go to
`AddressBook` (`replace_horizon`, `set_snapshot_keys`); a new book holds
nothing. A status that names an epoch is given at every poll for as long
as it holds, so the loop sends the same `ChainStatus` event again and
again and the core has to take that as one. A source error ends the poll
with `Status(Unavailable)` and takes nothing back. The nonce source is
handed to `FollowerCore::new`, not to `step`, and `poll_interval` is the
loop's to read: the follower does not. `step` asks the source and returns;
it is the blocking call the loop puts on the blocking pool. The follower
follows the epochs it gave up to a count of `prepare_ahead + 1 +
chain::follower::EPOCHS_KEPT_BEHIND` (4), which is what `Tip` and the
snapshot keys cover: a deployment whose `max_hold_epochs` is above 4 holds
an epoch longer than the follower narrows it, and this package, which has
both numbers, is where that is refused or the constant raised (W17-9).
Before the schedule's first epoch starts the follower prepares that epoch
when `prepare_ahead` is at least 1 and nothing when it is 0 (W17-7).
`FollowerCore::registries()` is the index at the horizon, for a status
view (`unread()`, `node_outputs()`). The follower logs nothing: what an
operator is told of a status is the shell's to log.

- [x] T067 [US4] Tests first (tokio time paused, a manual clock, waits on
      getters), failing for the right reason before T068: five nodes reach the
      full mesh in epoch 0; a CIP-signed message published at one node reaches
      all with the same hash; the next epoch has a different η and re-forms
      the links; a policy change at the tip revokes a publisher; a node
      registered after the cutoff participates from the next epoch; the
      existing `Node::new` tests are untouched. Each part was run against
      bodies that answer nothing before its body was kept: of the ticker's
      12 tests 11 failed, of the loop's 10 all, of the constructor's 14
      unit tests 12, and of the 8 end-to-end tests all (`deviations.md`,
      W18-9).
- [x] T068 [US4] Implement. Scope: DESIGN 6.4 (`NodeParts`, `from_parts`,
      shared `Node::start`), 11.6 (`slot_ticker`), 11.7 (`follower_loop`). The
      first end-to-end slice: CIP-profile nodes in one process over the
      in-memory network and one shared chain, with real keys and CIP bytes.
      Files: `src/node.rs`, `src/epoch/clock.rs`, `src/chain/follower.rs`,
      `tests/common/cip.rs`, `tests/cip_in_process.rs`. Also changed
      (W18-8): `Cargo.toml` (tokio's `test-util` for the tests),
      `src/error.rs` (three refusals of the constructor), `src/state.rs`
      (three lint allowances gone), `src/event.rs`, `src/lib.rs`,
      `src/epoch/mod.rs` and `src/chain/mod.rs` (names and documentation),
      `src/chain/follower/tests/driven.rs` (the loop's tests),
      `src/state/tests/mod.rs` (a comment), `tests/common/mod.rs` (the
      module).
- [x] T069 [US4] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: `node.rs` is refactored to
      share `Node::start`. The experiments do not use `Node`, so the pin
      cannot be affected; the existing node tests guard the prototype shell.
      Record any correction to the design in this package's ADR, or in
      `deviations.md` if it has none; `git status` clean. Recorded in
      `deviations.md`, W18-1 to W18-9, and summarised in ADR 0062 ("The
      shell's constructor, as built"). 1819 tests pass (1775 before the
      package).

**Note**: what the package built beyond the three signatures of the
design (`deviations.md`, W18-1 to W18-7). The ticker reads the wall clock
once in each period and tells the slot the clock is in when it is later
than the last one told, so a slot the clock jumps over is not told; the
engine takes the greatest slot it was told. The loop pushes every status
of every poll and, itself, logs a trouble when it begins and when it
ends. `Node::from_parts` refuses, before it registers on the network, a
signer whose signatures are not Ed25519 signatures of the identity key
(`NodeError::SignerNotEd25519`), a verifier that does not verify them
(`VerifierNotEd25519`) and link strategies built for another identity
than the node's (`StrategyIdentityMismatch`). It takes every `max_hold_epochs`: the follower
follows the last epoch it gave for as long as it gives no later one, so
the bound the note from WP17 asks about is not needed (`deviations.md`,
W18-10). That is so while the reader can read the chain. A reader that
reports `Unavailable`, or one that has ended after a poll that panicked,
tells a node that keeps an ended epoch nothing of what the chain revokes,
for the whole hold, and `max_hold_epochs` is then the only limit on the
time the node goes on with the policies it knew last. `Node` has two
getters for the CIP profile, `epoch_status` and `epoch_context`.

---

## WP19 — Wire codec

**Story**: US5 · **Depends on**: WP09 · **Size**: M · **ADR**: 0055

**Note**: after the review of this package (`analysis.md`, F86 to F92; ADR
0055, "What the review of the package changed") the code differs from the
texts of T070 to T073 below in these ways. The bound on what reading any
bytes allocates is the input's length and 18 bytes in one request, not 17,
and the text of an error, at most 32 bytes, is a bound of its own for a
short input; T070 is corrected in place. A dissemination body longer than
the longest message is `TooLarge`, so a payload over the limit is
`TooLarge` at every length. A link message whose emitter is not a valid
key is `NotEncodable`; the publisher key of a published message is checked
for its length only on the way out, and the record says why. What
`from_wire` costs for each frame, and that it is spent before the checks of
the core, is recorded for WP21 and WP22. The counts of T073 are those of
the package as it was built: after the review `src/wire/` has 65 unit
tests and `tests/wire_allocation.rs` 11, and 12 after the check of the
review's fixes (`analysis.md`, F93 to F95), which also made the property
draw the shortest messages on their own.

- [x] T070 [US5] Tests first, failing for the right reason before T071: exact
      bytes of a link control message (139 bytes for a small epoch); the
      188-byte dissemination message of the CIP vector; property round trips;
      every non-shortest integer form, trailing bytes and each truncation
      length are rejected without panicking; kinds 6 and 2^40 are
      `UnknownKind`; action 4 is rejected; prototype values are
      `NotEncodable`; `from_wire` rejects an emitter that is not a valid key;
      arbitrary bytes never panic and never allocate more than the input
      length. Done: the tests were run against bodies that return a
      constant. In `src/wire/`: 53 of 59 failed; the six that passed compare
      the two pinned vectors with the encoder held in the tests, read the
      constants, map the CIP decoder's errors, or hold when nothing decodes.
      In `tests/wire_allocation.rs`: 6 of 7 failed; the one that passed
      tests the instrument. The last line of the list is held as a bound
      that can be measured and not as written: reading any bytes makes at
      most four requests to the allocator, each of at most the length of
      the input plus 18 bytes, or of at most the 32 bytes of the text a
      refusal by the CIP decoder may carry, where that is more (ADR 0055;
      this line said 17 bytes and gave the text no bound of its own until
      the review, F86 and F87). After T071, single changes were
      made to the code, one at a time in a copy outside the checkout: 57 of
      them, 32 to the envelope, 9 to the link body and 16 to the
      conversion; every one fails a test. The three vectors, the lengths by
      the width of the epoch and the length of the largest message were
      also computed a second time outside the crate, with another library
      and an encoder written for it, and agree.
- [x] T071 [US5] Implement. Scope: DESIGN 12 (envelope, kinds 0 and 1,
      `UnknownKind`, `convert`); App C 2.3. Files:
      `src/wire/{mod,link,convert}.rs`, `src/lib.rs`, `src/error.rs`,
      `docs/decisions/0055-wire-codec-envelope-and-kinds.md`. Also changed:
      `tests/wire_allocation.rs`, a test binary of its own because it
      counts what the allocator is asked for, and
      `docs/decisions/README.md`. `Cargo.toml` and `Cargo.lock` are
      unchanged. The module is public and has no caller yet;
      `wire::convert` is crate-internal and carries, outside the test
      build, one `expect(dead_code)` that has to go when a network sends
      and receives over sessions (WP21, WP22). Pure: no socket, clock or
      random number generator is read. Kinds 2 to 5 are unknown kinds until
      WP32 adds them. Where the code differs from DESIGN 12 and App C 2.3
      is listed in ADR 0055.
- [x] T072 [US5] Write ADR 0055 (Wire codec: deterministic CBOR envelope and
      message kinds) in
      `docs/decisions/0055-wire-codec-envelope-and-kinds.md`, in the existing
      ADR format, with the decision summarised in DESIGN 19, and add it to
      `docs/decisions/README.md`. Done: the record also says what a peer's
      bytes can make a node spend, and which refusals of a dissemination
      message carry the CIP decoder's answer and not this module's.
- [x] T073 [US5] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: 1164 unit tests pass, 59 of
      them new (the envelope 31, the link body 11, the conversion 17), and
      the 7 of `tests/wire_allocation.rs`; the pin passes with its recorded
      digests; the corrections are in ADR 0055 under "Where the design
      documents differ, and what was built".

---

## WP20 — Session handshake and frame layer

**Story**: US5 · **Depends on**: WP05 · **Size**: M · **ADR**: 0057

**Note**: minimum Rust version check as in WP04, recorded in ADR 0057
(`analysis.md`, U1 and F9). The crate's minimum is 1.85 since WP04 (ADR
0049), not the 1.75 of the task text below; the check is that no crate this
package adds to `Cargo.lock` needs more than 1.85, by its declared
`rust-version` and by its build script.

**Note**: after the review of this package (`analysis.md`, F51 to F60; ADR
0057) the code differs from the texts of T074 to T077 below in these ways.
`Responder::reply` takes the node's deployment, `reply(hello, deployment,
eph_secret, signer)`, and refuses a Hello for another deployment or with
the responder's own key as its initiator before it signs; the caller still
runs `Hello::check_addressed_to` first, ahead of its policy.
`Initiator::start` and `Responder::reply` take the ephemeral secret as
`Zeroizing<[u8; 32]>`: WP22 draws the 32 bytes into the `Zeroizing` it
passes. The secret is an `EphemeralSecret` whose one Diffie–Hellman
computation uses it up. `SessionKeys` derives its overwriting, and `zeroize`
declares its `derive` feature (`Cargo.lock` unchanged). A field's place in
a message is checked at build time. `Opener::open` without the comparison
of the lengths is not harmless, as T074 said: the tests now hold it. And
the counts: 703 unit tests, 79 of them this package's (the frame layer 34,
the handshake 45). For WP23: the forged Hello that the first rule of
appendix C let through claims the smaller key of the pair, not the larger.

- [x] T074 [US5] Tests first, failing for the right reason before T075: the
      vectors (hello bytes, transcript, signature preimages, keys, a sealed
      frame); two in-memory parties derive matching keys; any flipped bit in
      Hello, Reply or Finish fails; wrong deployment, wrong responder, self as
      initiator; a responder signature reflected as an initiator's fails; a
      low-order ephemeral key is `NonContributory`; a Reply replayed against a
      new Hello fails; frames: wrong sequence, reorder, replay and truncation
      fail the tag; lengths 0 and above the maximum are refused before
      reading; property: seal then open round trips; `resolve_collision` makes
      both sides keep the same session. Done: the tests were run against
      bodies that return a constant. The frame layer: 30 of 32 failed; the
      two that passed compare a helper that was not replaced (the tag from
      its parts) and two outputs of the same sealer. The handshake: 36 of 39
      failed; the three that passed read the constants and compare the
      pinned inputs and values with the formulas held in the tests. After
      T075, two properties over arbitrary bytes were added to the handshake
      (41 tests), and single changes were made to the code, one at a time in
      a copy outside the checkout: 38 to the frame layer and 50 to the
      handshake; 87 fail a test and one passed every test (`Opener::open`
      without the comparison of the length read with the length announced).
      That one was recorded here as changing no result. It does change one:
      the peer holds the key and can tag a payload of another length than
      its header states, and the comparison is what refuses it; the review
      found it and the tests now hold it (`analysis.md`, F54). The vectors
      were also computed a second time outside the crate, with another
      library, and agree.
- [x] T075 [US5] Implement. Scope: DESIGN 13.1, 13.3 (the pure parts); App C
      2.4.6, 2.5 and its Appendix A vectors. Adds `x25519-dalek`; checks the
      build with Rust 1.75. Files: `Cargo.toml`, `Cargo.lock`,
      `src/network/tcp/{mod,session,frame}.rs`,
      `docs/decisions/0057-session-authentication-and-frame-integrity.md`.
      Also changed: `src/network.rs`, which declares the `tcp` module; the
      file is not moved to `src/network/mod.rs`, which is WP17's change
      (`analysis.md`, I3). `Cargo.lock` gains `x25519-dalek` 2.0.1 and
      `zeroize_derive` 1.5.0; their declared minimum Rust versions are 1.60
      and 1.85, and neither has a build script. The two modules are
      crate-internal and have no caller; outside the test build the `tcp`
      module carries one `expect(dead_code)` that has to go when its last
      function has a caller. Pure: no socket, clock or random number
      generator is read; the ephemeral secret is passed in. Where the code
      differs from DESIGN 13.1 and 13.3 and App C 2.4.6 and 2.5 is listed in
      ADR 0057.
- [x] T076 [US5] Write ADR 0057 (Session authentication and frame integrity)
      in `docs/decisions/0057-session-authentication-and-frame-integrity.md`,
      in the existing ADR format, with the decision summarised in DESIGN 19,
      and add it to `docs/decisions/README.md`. Done: the record also says
      what an unauthenticated Hello can make a node spend, that sessions of
      version 1 are not confidential, and that the handshake has not been
      reviewed by a cryptographer.
- [x] T077 [US5] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: 697 unit tests pass, 73 of them
      new (the frame layer 32, the handshake 41); the pin passes with its
      recorded digests; the corrections are in ADR 0057 under "Where the
      design documents differ, and what was built".

---

## WP21 — Network seam reshaping and `PeerDisconnected`

**Story**: US5 · **Depends on**: WP18, WP19 · **Size**: M · **ADR**: none
(0056, written in WP24)

**Note**: `src/network/in_memory.rs` does not exist yet: the in-memory network
is split out of `src/network/mod.rs` here (`analysis.md`, I3).

**Note (from WP18)**: `Node::from_parts` registers on the network of its
parts after every check has passed, and the tests of each refusal register
the identity afterwards to show that nothing was left behind
(`src/node.rs`, `from_parts::refused`). The handle of the in-memory network
does not give its registration back when it is dropped; those tests use a
network of their own for each refusal. The harness of the in-process tests
is `tests/common/cip.rs` (`World`): it builds its nodes over
`InMemoryNetwork` and is where a second network kind would be chosen.

**Note (as built)**: the package has no decision record; what it decides
is in `deviations.md` (W21-1 to W21-10). In short: the seam is as DESIGN
13.5 has it, with the parts that need a type of a later package left to
that package (the `Tcp` sender to WP22, `flush_and_close` to WP23,
`attach_session_policy` to WP24); a lost session takes the links with its
peer and nothing the epoch fixed, the node's own selections included;
recovery is not told yet (the note at WP34); and the event loop releases
a place of the window once for every frame the network delivered, after
it has applied it, and for no other event (the queue marks those frames;
W21-2, since the review of the package, W21-10).

- [x] T078 [US5] Tests first, failing for the right reason before T079: the
      in-memory network's existing tests pass unchanged; `InboundWindow`:
      `admit` waits at capacity, `release_one` once per frame, no underflow
      for injected events; through `apply`: `PeerDisconnected` removes the
      peer's links in both directions on every topic, emits no `Misbehaved`,
      keeps `admitted`, the next dial pass re-requests, and the peer's own
      re-request is granted without spending; a prototype state ignores the
      event. Done, and which test is which, what was added beyond the list
      and what each was shown to fail against is in `deviations.md`, W21-8.
      Against bodies that do nothing: of the 15 tests of the session loss
      through `apply` (`src/state/tests/cip_session_loss.rs`) 9 failed, and
      the six that passed are the ones that hold a handler back from doing
      too much, each of which a single change to the handler fails; the
      interleaving property of the link handshake, which gained the session
      loss as a step, failed; of the 7 tests of the window 7 failed; of the 5
      tests of the event loop's releases 2 failed and the other three fail
      against a loop that releases too much; the test of the mailbox
      producer failed; both tests of the report failed. The integration
      tests under `tests/` are unedited and pass. One line of one existing
      unit test changed: the executor's test in `src/node.rs` reads the frame
      out of the `Inbound` its mailbox now holds.
- [x] T079 [US5] Implement. Scope: DESIGN 13.5, 6.2 (`PeerDisconnected`), 7.4;
      App C 2.2, 2.9. `Inbound`, the `NetworkSender` enum, `InboundWindow`,
      the mailbox producer's mapping, the shell's mapping of link-signature
      misbehaviour to `report_violation`. Files: `src/network/mod.rs`,
      `src/network/in_memory.rs`, `src/node.rs`, `src/event.rs`,
      `src/state.rs`, `src/state/link.rs`, `src/error.rs`. Also changed:
      `src/network/probe.rs` (new, tests only), `src/state/tests/mod.rs`,
      `src/state/tests/cip_link.rs` and `src/state/tests/cip_session_loss.rs`
      (new). `Cargo.toml` and `Cargo.lock` are unchanged.
- [x] T080 [US5] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: `network` and `node.rs` are
      refactored; the experiments use neither. Run the pin and the existing
      integration tests. Record any correction to the design in this package's
      ADR, or in `deviations.md` if it has none; `git status` clean. Done:
      1,860 tests pass, 34 of them new (1,664 in the library, 1,630 before);
      the six pin tests pass with their recorded digests and nothing under
      `tests/` changed; no file under `src/experiments/` or
      `src/bin/experiments.rs` names the network or the node.

---

## WP22 — TCP network I: listener, dial, handshake, session I/O

**Story**: US5 · **Depends on**: WP20, WP21 · **Size**: M · **ADR**: none
(0056)

**Note**: the tokio features added here are recorded by ADR 0056, written in
WP24; name them in this package's commit message (`analysis.md`, C2).

**Note**: a host name from the registry is untrusted text: the datum
decoder checks its length and characters only, not its labels
(`deviations.md`, W10-4). It holds an endpoint to no class of address
either: an address may be loopback, link-local, private, unspecified,
multicast or broadcast, and a name may be the text of an address in a
spelling that some resolvers read as one (`127.0.0.1`, `0x7f.1`,
`2130706433`), or `localhost`. The address policy of App C 2.6 (step 3) is
therefore applied to every socket address after resolution, of a literal and
of a name alike, never to the kind of host the datum gave; an address it
refuses is a failed attempt for that identity (backoff), not a reason to
resolve again.

**Note (from WP17)**: the transport asks `network::PeerDirectory`
(`src/network/directory.rs`), which `chain::AddressBook` implements.
`endpoints(peer)` is the entry's list at the confirmed horizon in the
datum's order, and empty both for a peer with no entry there and for one
whose entry lists none. `is_registered(peer)` is true for a key at the
horizon or in a snapshot of an epoch the follower follows: active and
withdrawing entries alike, since a withdrawing node still serves its
epochs. It is a guard on what a stranger can make the transport do and not
the membership check of a link. A key in a snapshot alone has no endpoint:
it can be accepted and not dialled. Both answers copy two pointers under a
read lock and wait on nothing else. Before the first poll of the follower
the book holds nothing and nobody is registered; while the chain cannot be
read the book stays as last written (`deviations.md`, W17-10).

**Note (from WP21)**: what this package finds built in `src/network/mod.rs`
(`deviations.md`, W21-1, W21-2). `NetworkSender` is an enum with the
variant `InMemory` and, in the test build, `Probe`; the `Tcp` variant is
added here with `TcpSender`, and each method of the enum (`send`,
`report_violation`) gains its arm. `NetworkHandle::new(id, sender, mailbox,
window)` is private to `network` and so reachable from `network::tcp`; the
mailbox takes `Inbound`, and `Inbound::PeerDisconnected` is not said by any
network yet. `InboundWindow::new` and `admit` have no caller outside the
tests. Four attributes expect dead code until a network that reads sockets
exists and have to go when it does: on `mod tcp`, on
`Inbound::PeerDisconnected`, on `InboundWindow::new` and on
`InboundWindow::admit` (and the one in `wire::convert`, from WP19).
`NetworkError::Closed` and `IdentityMismatch` exist and nothing returns
them. A reader takes its place in the window before it puts a frame in the
mailbox, one `admit` for one `Inbound::Frame`; the event loop gives one
place back for each such frame once it has applied it, and for nothing
else (the mailbox producer's push marks the frame on the queue).
`Inbound::PeerDisconnected` takes no place, so the network has to bound
how often it says it by other means (a session costs a handshake). And so
the end of a session can overtake that session's last frame: a reader
that is waiting in `admit` when its session ends, and delivers afterwards,
puts a frame of the ended session in the mailbox behind the word that it
ended, and peers that keep the window full can hold a reader there for as
long as they like. A reader whose session has ended therefore delivers
nothing more: it gives up the frame it is waiting to deliver (`admit`
takes nothing from a caller that stops waiting), and
`Inbound::PeerDisconnected` goes in the mailbox only once that session's
reader has ended (`deviations.md`, W21-4; the test is asked of WP23).
`report_violation(peer)` is called by
the executor with the identity the network delivered the offending message
under; what the TCP sender does with it is this package's and WP24's (the
cool-off). The test network `network::probe` gives a test the other end of
one node's handle, with a window or without.

**Note (as built)**: the package has no decision record; what it decides
is in `deviations.md` (W22-1 to W22-12). In short: the network is
`TcpNetwork`, a transport over a `Fabric` (`src/network/tcp/fabric.rs`),
which is the only file that names a TCP socket; the table of sessions is
a map under a lock in `src/network/tcp/mod.rs` and there is no manager
task yet (W22-3); the newest authenticated session with a peer replaces
the one held, whoever opened each (W22-4); the limits that exist are in
`src/network/tcp/limits.rs` (W22-10); and the tests of everything that
depends on time are inside the crate, over pipes in memory and a paused
clock, while `tests/tcp_transport.rs` runs on loopback sockets through
the public interface (W22-11). The owner's question whether another
transport than TCP could be supported is answered in W22-2, for ADR 0056
to record.

**Note (after the review)**: fourteen findings, F225 to F238
(`analysis.md`, addendum 34; `deviations.md`, W22-13). Twelve are fixed:
a session's writer runs outside the runtime's count of operations and
keeps its own; a dropped handle's reason stands; a deadline the clock
cannot count to is none; the name lookups in flight are bounded
(`max_name_lookups`); the listener pauses only for a failure of its own;
a dial that panics is a dial that failed; the transport's decisions have
events, and a session's two are at debug; four rules gained tests and
one test lost its wall-clock assertion. Two are one finding about the
subject line of `46aab56`, which the lead reworded before the push
with the trailer of `6c3501c`. 106 tests of the package where there were 93; 2,235 pass in
all.

**Note (after the check of those fixes)**: two findings, F239 and F240
(`analysis.md`, addendum 35; `deviations.md`, W22-13 and W22-6).
`dial.failed` is at debug: the node answers a peer's requests, so a peer
that cannot be dialled had the event said once for each request it sent.
And the bound on name lookups lowered what it takes to leave names
unresolved from 512 lookups that never return to eight, which two or
three registry entries can hold; recorded, and left to the backoff of
WP24. No test added or changed.

- [x] T081 [US5] Tests first (loopback, ephemeral ports, waits on state not on
      time), failing for the right reason before T082: two networks exchange
      link and dissemination messages; a different deployment yields no
      session; an unregistered initiator is refused; a hello slower than one
      second is closed; a bad tag closes without cool-off; a malformed
      protocol body closes with `Close(Violation)`; the address policy table;
      endpoints are tried in order and the first success wins; a send before
      the session exists is queued and delivered after the handshake;
      registering an identity other than the signer's fails. Done, with two
      differences that `deviations.md` records (W22-11). The tests were
      not written first: the bodies came before them, and in place of a
      failing first run each rule was broken in the code, one change at a
      time, to see a test fail: 52 changes, of which 50 fail a test, and
      the two that fail nothing are explained there. And the tests of
      every rule that depends on time run inside the crate, over pipes in
      memory and a paused clock (`src/network/tcp/tests.rs`), not on
      sockets; `tests/tcp_transport.rs` has twelve tests on loopback
      sockets through the public interface. 93 tests in all, each of the
      plan's ten among them by the name W22-11 gives.
- [x] T082 [US5] Implement. Scope: DESIGN 13.2 (both procedures and their
      deadlines), 13.4 (`TcpConfig`, `TcpNetwork::bind`), 13.5 (send path);
      App C 2.6 (dial procedure, address policy). One session per peer,
      protocol frames in both directions, the registered check. No limits
      beyond the frame size yet. Adds tokio features `net`, `io-util`. Files:
      `Cargo.toml`, `src/network/tcp/{mod,peer,dial}.rs`,
      `tests/tcp_transport.rs`. Also new: `src/network/tcp/fabric.rs`,
      `src/network/tcp/limits.rs` and `src/network/tcp/tests.rs`; also
      changed: `Cargo.lock`, `src/network/mod.rs`, `src/lib.rs`,
      `src/wire/mod.rs`, and an attribute each on five items of
      `src/network/tcp/frame.rs` and `src/network/tcp/session.rs`
      (W22-1). "No limits beyond the frame size" was not kept to the
      letter: every read, every handshake under way, every deadline and
      every queue the code has is bounded (W22-5 to W22-8, W22-10), since
      what arrives before a handshake completes comes from anyone; the
      limits on sessions and on what a session sends are WP24's.
- [x] T083 [US5] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: new module only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: 2,222 tests pass, 93 of them
      new (2,005 in the library, 1,924 before, and the twelve of
      `tests/tcp_transport.rs`); the six pin tests pass with their recorded
      digests and no other file under `tests/` changed; no file under
      `src/experiments/` or `src/bin/experiments.rs` names the network.
      The lock file was resolved once without `--locked` for the two tokio
      features and is committed with them.

---

## WP23 — TCP network II: peer table, collision, queues, disconnect, shutdown

**Story**: US5 · **Depends on**: WP22 · **Size**: M · **ADR**: none (0056)

**Note (from WP21)**: what the core does with `Event::PeerDisconnected`,
and what it needs of the network that says it (`deviations.md`, W21-3,
W21-4). The core drops every link with the peer, a pending dial among
them, keeps the admission, the refusal and its own selection, and emits
nothing; the links come back by the handshake, at the node's next dial
pass (30 slots apart at most by default) and at the peer's own request,
both free. So the event is cheap to say and costly to leave out, and it
has to be said at both ends of a session or at neither: a node that
drops a link its peer selected, while the peer keeps it, is not asked
again (the peer's dial pass skips a link it holds) and has no reason to
ask itself. Three things follow for this package.

1. **Order.** `Inbound::PeerDisconnected(P)` has to reach the mailbox after
   every frame of the session that ended and before any frame of a later
   session with `P`: said late, it drops the links the new session's
   handshake just formed. One path breaks it as the seam is built: a
   reader waits in `InboundWindow::admit` for a place, the end of a
   session takes none, and peers that keep the window full can hold the
   reader there. If the session ends meanwhile and the reader delivers
   afterwards, a `Request` of the ended session is applied after the
   word that it ended: it forms a link, and spends an admission for a new
   peer, with a peer that has restarted and knows nothing of it. So a
   reader whose session has ended gives up the frame it is waiting to
   deliver, and the event goes in the mailbox only once that reader has
   ended. A test is asked for: a window of one that is full, a reader
   waiting with a `Request`, the session's end; the mailbox then holds the
   session's end and no frame of that session after it.
2. **A session that is closed while another with the peer goes on.** The
   design has the event for a session that "ended and was not replaced"
   (DESIGN 6.2), and the plan's test says it is "delivered once when the
   last session ends and not on replacement". Two cases leave links only
   one end holds, and nothing in the core repairs either before the epoch
   ends.
   - *A session replaced in the same direction.* When the session that
     is replaced is one the peer had already seen end (it lost the
     connection, or restarted, and dialled again before this node
     noticed), the peer's core was told and dropped its links, and this
     node's core, not told, keeps them: for the links this node selected
     it holds `Active` entries the peer no longer has, the dial pass does
     not ask again for a link it holds, and the peer drops what this node
     forwards to it.
   - *A session closed as the duplicate of a collision.* P and H are
     honest, P's key is the greater, and P selected H on a topic over a
     session P opened. That session dies on H's side only (`dead_after`,
     say): H's core is told and drops both halves of the link. H's next
     send to P opens a session of its own. P has not noticed and now
     holds two authenticated sessions, one opened by each side;
     `resolve_collision` keeps the one the smaller key opened, and P
     closes its own as a duplicate. Told nothing, P's core keeps a link
     that H dropped and did not select. Saying the event on a replacement
     in the same direction does not reach this case. (This note first
     said the plan's rule is right for a collision, both sessions being
     alive; that holds for two sessions opened at the same moment only.)

   What the core needs is to be told of the end of every established
   session the network closes or sees closed, a replaced one and the
   duplicate of a collision among them, before the next frame of the
   session that goes on. The other end sees the same session end and is
   told too; both drop, and the links form again at the next dial pass of
   whichever end selected them, at the cost of a handshake of messages.
   In a collision the two ends say it at different moments relative to
   the frames of the surviving session: that they come to hold the same
   links in every such order wants a test here. The other way, which
   leaves the design's rule as it is, is in the core: a dial pass that
   asks again, every so many passes, for the links it holds and selected,
   which a peer that holds them answers for free. Which of the two is
   this package's decision with the owner, and the record of it belongs
   in ADR 0056; the texts of `Inbound::PeerDisconnected`,
   `Event::PeerDisconnected` and `handle_peer_disconnected` follow it.
3. **`flush_and_close`.** `NetworkSender` has no such method yet and
   `Node::shutdown` awaits nothing after its loop: the deadline is a limit
   of the transport (`shutdown_flush`), which this package brings.

**Note (from WP22)**: what this package finds built (`deviations.md`,
W22-3, W22-4, W22-7, W22-9). There is no `manager.rs`: the table is
`Shared::table` in `src/network/tcp/mod.rs`, a map from peer to an entry
of an optional session and an optional queue of frames that wait for a
dial, changed by `offer`, `install`, `dial_failed`, `session_ended` and
`close_session` and by nothing else. `install` is where a second
authenticated session with a peer meets the first: today the newest
replaces the one held and that one is closed with `Close(Duplicate)`,
its queued frames lost; `resolve_collision` and `Collision`
(`session.rs`) are not called and expect dead code, as do
`ping_payload`, `pong_payload` and `nonce_payload` (`frame.rs`) and, in
`src/network/mod.rs`, `Inbound::PeerDisconnected`: each attribute goes
with the package that uses the item. `install` is told which side
opened the session (`dialled`) and does not keep it; the collision rule
needs it kept. An inbound Hello touches nothing the node holds for the
identity it claims: the frames that wait for a dial are taken by an
inbound session only once it is authenticated, and the dial is never
cancelled, so the forged-Hello test of T084 can be written against the
code as it is. A session is one task (`peer::run_session`) that waits
on the node's decision to close, the reading loop and the writing loop;
the reader is dropped when the session's end is decided, so a frame it
was waiting to deliver is given up (the first of the three things the
note from WP21 asks), and the place to say `Inbound::PeerDisconnected`
is after that point, where `session_ended` is called. A session has one
queue (`peer::OutboundQueue`, bounded in frames and bytes, the newest
dropped when full); the writer is safe to stop in the middle of a frame
(`FrameWriter` keeps how much was written), which the three queues and
`flush_and_close` can rely on, and `say_close` finishes the frame under
way before the Close. After its end is decided a session reads and
discards for at most `close_drain` and delivers nothing. Dropping the
network and its handles ends every task without a Close;
`flush_and_close` is this package's. The harness of the in-crate tests
is `src/network/tcp/tests.rs` (`World`, `Node`, and `Raw`, the test's
own end of a session, which can say what no node would); the loopback
tests through the public interface are in `tests/tcp_transport.rs`.

**Note (from the review of WP22)**: three things the session loop needs
kept (`deviations.md`, W22-7, W22-13). The writing loop runs under
`tokio::task::unconstrained`, because the reader, asked before it in the
same task, uses up the runtime's count of operations whenever its peer
keeps sending; in return the writer gives its turn back after
`FRAMES_PER_TURN` frames. Whatever the three queues and
`flush_and_close` make of `write_frames`, both have to stay true, and
`a_peer_that_floods_is_still_written_to` and
`a_peer_that_floods_and_reads_nothing_loses_its_session_at_the_write_deadline`
(`tests.rs`) hold them; a test with a flood steps the clock by hand
(`until_stepped`), since a runtime that is never idle does not move a
paused clock. A session that is replaced can see its queue close before
it sees its reason (`Stopped::HandleGone`, `end_of_writing`): moving the
queued frames has to work in that order. And `Raw::flood` and
`DuplexNet::fail_accept` are there for the tests of this package.

- [X] T084 [US5] Tests first, failing for the right reason before T085: a
      simultaneous open from both sides ends with exactly one session, the one
      initiated by the smaller key, and no queued message is lost; **a forged
      hello naming a victim identity, left unfinished, neither cancels nor
      delays the node's own dial to the victim**; a reconnect in the same
      direction replaces the old session; `PeerDisconnected` is delivered once
      when the last session ends and not on replacement; control frames
      overtake queued data; a full data queue drops the oldest data and never
      a control frame; `flush_and_close` delivers queued frames and then
      `Close(Shutdown)`; the peer's `Close(Shutdown)` yields
      `PeerDisconnected`.
      **Ticked for the tests being there, each shown able to fail; they
      were not written first**, which departs from Principle II and is
      put to the owner (`deviations.md`, W23-10, W23-11; F252). Two
      clauses are not held as worded: "no queued message is lost" does
      not hold in a simultaneous open and the test asserts what is lost
      (W23-5, F246), and `PeerDisconnected` is said on a replacement
      too (W23-2). The first is also the last clause of acceptance
      scenario 3 of User Story 5 in `spec.md`, which is not met as
      built (F255).
- [X] T085 [US5] Implement. Scope: DESIGN 13.2 (collision and replacement
      rule), 13.5 (`PeerDisconnected` emission, `flush_and_close`); App C
      2.7.1 to 2.7.3. Files: `src/network/tcp/{manager,peer,mod}.rs`,
      `tests/tcp_transport.rs`.
- [X] T086 [US5] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: transport only. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.

**As built** (`deviations.md`, W23-1 to W23-12; `analysis.md`, addendum
36). The tests were not written first; each was shown to fail
afterwards (W23-10). Four things are not as the tasks word them.

- `PeerDisconnected` is said for every session the network held, a
  replaced one and the duplicate of a collision among them, and never
  for one it refused at once: the first of the two repairs the note
  from WP21 names, decided here and put to the owner (W23-2, W23-11).
  `src/state/tests/cip_session_pairs.rs` shows both ends coming to the
  same links under it, and the design's rule failing.
- "No queued message is lost" does not hold. In a simultaneous open
  the larger key's node writes what waited for its dial on the session
  it dialled, the other node refuses that session unread, and those
  frames are lost: 3 of 6 in the test of it, which asserts exactly
  that. What holds is that the frames that still waited on a session
  another one replaces are moved to that one (W23-5, F246). The
  clause is also the last of acceptance scenario 3 of User Story 5 in
  `spec.md`, so a scenario of the spec is not met as built, not only
  a test of the plan; put to the owner with the rest (W23-11, F255).
- Files beyond the list: `limits.rs`, `dial.rs`, `session.rs` and
  `tests.rs` under `src/network/tcp/`, `src/network/{mod,probe}.rs`,
  `src/node.rs`, the texts in `src/event.rs` and `src/state/link.rs`,
  and the tests of the state (W23-1).
- `flush_and_close` takes no time of its own: the transport's
  `shutdown_flush` (W23-8). The pace of the recovery exchange and the
  Ping of an idle writer, which App C 2.7.3 has beside the queues, are
  WP24's (W23-6).

Gates: formatting clean; clippy clean with all targets and all
features; `cargo test --all-targets --all-features --locked` passes,
2,279 tests in the library and 13 in `tests/tcp_transport.rs`, with the
six of the pin and their recorded digests. No dependency changed.

**After the review** (`analysis.md`, addendum 37, F246 to F254;
`deviations.md`, W23-13). Nine findings, two of them major. One is a
fault in the code and is fixed with a test that failed first: a dial
was counted among what a shutdown waits for only when its task first
ran, so a shutdown straight after the send that asked for it returned
at once (F247). The other major is that the test of a simultaneous
open asserted nothing about the queued messages while half of them
were lost (F246): the test now asserts what each mailbox holds, the
record says what is lost and when, and the two ways to keep the plan's
promise are put to the owner, neither built. Three behaviours that no
test held have one each (F251), and the socket test of a simultaneous
open asserts what holds in every order (F250). Recorded and not
changed in the code: the node's own dial that runs on beside a session
the peer opened and can replace it (F249), and the sessions that are
closing and hold a socket outside the table (F253), both in the note
at WP24. The records said that `write_timeout` bounds a dead session;
it does not (F248). The pace of the recovery exchange is in T087 and
T088 now (F254).

Gates after the review: formatting clean; clippy clean with all
targets and all features; `cargo test --all-targets --all-features
--locked` passes, 2,283 tests in the library and 13 in
`tests/tcp_transport.rs`, with the six of the pin and their recorded
digests. No dependency changed.

**After the check of the fixes** (`analysis.md`, addendum 38, F255;
`deviations.md`, W23-14). One finding, of the record only: "no queued
message is lost" is also the last clause of acceptance scenario 3 of
User Story 5 in `spec.md`, and no entry of this package named it. The
entries name it now, and what is put to the owner says that a scenario
of the spec is not met as built if the loss stands. No code and no
test changed; the gates pass with the same counts.

---

## WP24 — TCP network III: limits, admission policy, eviction, backoff

**Story**: US5 · **Depends on**: WP23 · **Size**: M · **ADR**: 0056

**Note (from WP21)**: `NetworkSender::attach_session_policy` is not built:
it takes a `SessionPolicy`, which is this package's (`deviations.md`,
W21-1). The window's size is a limit of the transport (`inbound_window`,
1,024 by default); `InboundWindow::new` takes any size, reads zero as one
and a size above what its semaphore counts as that maximum, and its places
add up to the size whatever the loop releases. A message event that the
node's application puts on the queue directly takes no place and frees
none: the queue marks the frames the network delivered and the loop
releases for those alone, so what the queue holds of frames is at most
the window (W21-2). After a session loss the core holds no
pending dial with the peer until its next dial pass, so the first clause
of `session_admissible` ("a pending or active dial to the peer") does not
hold for a peer that reconnects in between; the second clause (a candidate
that passes the gate) is the one that can admit it, and the truth table
of this package should have that row.

**Note (from WP22)**: what this package finds built, and what ADR 0056
has to record of it (`deviations.md`, W22-2, W22-5, W22-6, W22-10).

- *For the ADR.* The tokio features `net` and `io-util` were added by
  WP22 (`analysis.md`, C2). And W22-2: the owner asked whether the node
  is bound to TCP. The transport is bound to an ordered, reliable byte
  stream behind `Fabric`, not to TCP; QUIC with one bidirectional
  stream for a connection would be a second fabric with nothing above
  the seam changed; bare UDP would need a new session version. What a
  second fabric needs and nothing has: the registry endpoint has no
  protocol tag (a host and a port), so a dialler cannot tell which
  fabric listens there, and that is a question for the datum and the
  CIP; the network holds one fabric and is named for TCP; and the
  limits and the backoff this package keys on a source or a socket
  address have to include the fabric, and over UDP hold only after the
  address is validated. The ADR should state the seam as a decision and
  these as its open ends.
- *The pending handshakes* are bounded by a count
  (`max_pending_inbound`, a semaphore in `Shared`): a connection beyond
  it is closed at once. The table with eviction of the oldest and two
  per claimed identity (DESIGN 13.2) takes its place; the place is held
  from the accept to the end of the handshake and not during the
  session.
- *After a refused Hello, a violation or a failed dial nothing is
  remembered*: no cool-off, no backoff. `Shared::dial_failed` drops the
  waiting frames and the next send dials again; `End::Violation` in
  `peer::run_session` and `TcpSender::report_violation` are where a
  cool-off starts. `accept_session` asks `is_registered` and nothing
  else; `SessionPolicy::admissible` belongs after it.
- *Ping and Pong* are read and dropped and no Ping is sent; the session
  has no idle or dead timer. A silent peer is noticed when a write is
  not taken for `write_timeout`.
- *The address policy* refuses more than App C 2.6 lists (W22-6); the
  backoff keyed on a socket address sees addresses after it.
- *`TransportLimits`* has the fields WP22 reads, `TransportStats` the
  counts it makes, and `TcpConfig` no `jitter_seed`. `effective()` is
  where a new limit that could make the code panic is clamped.
- *From the review of WP22* (`deviations.md`, W22-6, W22-13). The name
  lookups in flight are bounded by `max_name_lookups` (8), and a lookup
  the dial gave up on holds its place until the system's resolver
  returns. Names that never resolve can therefore hold every place
  while the node keeps sending to their peers: the backoff has to
  cover a name that did not resolve (keyed on the identity and the
  endpoint, there being no address), so that it is not looked up again
  at once. `session.established` and `session.closed` are at debug
  because nothing limits how often a registered peer opens a session;
  with the limits of this package they can be at info. `dial.failed`
  is at debug for the same reason: the node answers a peer's requests,
  so a peer that cannot be dialled has it said once for each request
  (F239). With the backoff it is said once for a backoff period and
  can be at info. Until the backoff exists, two or three registry
  entries with names that never resolve can hold all eight places
  (one dial holds up to three), where it took 512 such lookups before
  the bound (F240, W22-6).
- The tokio dev feature `test-util` is already in `Cargo.toml`.

**Note (from WP23)**: what this package finds built, and what ADR 0056
has to record of it (`deviations.md`, W23-2 to W23-9).

- *For the ADR.* The rule for `PeerDisconnected` (W23-2): the node is
  told of the end of every session its network held, also one that
  another session replaced; never of one refused at once. It departs
  from DESIGN 6.2 and App C 2.7.2, and the owner has it to confirm
  (W23-11). With it: only the session held delivers, and nothing once
  its end is decided (W23-3); the data queue drops its oldest (W23-6);
  no manager task (W23-7); `flush_and_close` takes no time of its own
  (W23-8).
- *The table* is `manager::Table` under `Shared::table`, changed by
  `offer`, `install`, `dial_failed`, `session_ended`, `close_session`
  and `begin_flush`, each a method of `Shared` in `manager.rs`. An
  entry is a session, a dial with its queue, or both; it has no state
  for a backoff or a cool-off yet. `install` is where a session
  becomes the one held or is refused (`Installed`), and where a
  session admission policy and the count of sessions belong:
  `Installed::Refused` takes a reason, and `Close(Busy)` is one.
- *A session delivers through its gate* (`peer::Gate`), and the word
  that it ended is said by the table under the gate's lock. Whatever
  this package makes a session do when it ends one (an eviction, an
  unlinked session, a dead one), `SessionHandle::close` with the
  reason is the way: the task says the reason to the peer, and
  `session_ended` tells the node. Nothing else may put
  `Inbound::PeerDisconnected` in the mailbox.
- *A dead session that wins a collision* (W23-4). A session this node
  opened, dead at the peer's end and not yet seen to be, is kept
  against the peer's new dial for as long as nothing shows this node
  that it is dead. Before this package's keep-alive that is until the
  peer's machine answers a write with a reset, or, when nothing
  answers, until the operating system gives up sending again, which
  takes minutes; when the node writes nothing, never. `write_timeout`
  does not bound it: a socket takes a small frame into its send buffer
  at once, whoever is there (F248). `dead_after` bounds it. A Ping
  written on the held session at the moment an inbound one is refused
  for it bounds it sooner only when the Pong has a deadline of its own
  (or `dead_after` counts from that Ping); writing it is not enough.
  Worth a line of the ADR either way.
- *The node's own dial runs on beside a session the peer opened*
  (W23-2, F249). When it then gives a session and the node's key is
  the smaller, that session replaces the working one and both ends
  drop the links formed over it until the next dial pass; a dial
  slowed by an endpoint that does not answer is enough. Giving up a
  dial that has not written its Finish once the node holds an
  authenticated session with the peer avoids it and gives a Hello no
  weight; it changes a sentence of DESIGN 13.2 and what W22-4
  recorded, and is the owner's to decide with the rule of W23-2. If
  it is built, the backoff must not count such a dial as failed.
- *What a simultaneous open loses* (W23-5, F246): everything the
  larger key's node had waiting for its dial, in the usual order. The
  two ways to keep "no queued message is lost", which the plan's
  test and acceptance scenario 3 of User Story 5 in `spec.md` both
  have, are in W23-5, neither built; the ADR records which stands,
  and if the loss stands the scenario's text changes with it (F255).
- *Sessions that are closing* (F253). A session that was replaced or
  refused says its `Close` and then reads and discards for up to
  `close_drain` (2 s). It is not in the table any more and its place
  among the pending handshakes was given back, so no count sees it,
  and each replacement also puts one `Inbound::PeerDisconnected` in
  the mailbox without a place in the window. One registered identity
  that reconnects as fast as it can holds a socket and a task for each
  of those two seconds (299 at once after 300 handshakes on the
  paused clock). So: the cap on sessions has to count a session until
  its task ends, not until it leaves the table; and the rate of
  authenticated sessions has to be bounded for an identity, not only
  for a source address, which bounds both the sockets and the words in
  the mailbox.
- *The queues* (`peer::Outbound`): a Pong belongs in the control queue
  (App C 2.7.3), and a Ping wherever the writer's idle timer puts it;
  `Outbound::take` is where the recovery queue's pace would be asked,
  and `Writing::Out` leaves that queue alone in a shutdown. A full
  control queue closes the session with `Close(Timeout)` today; the
  inbound limits of this package decide whether a peer can fill it.
- *Shutdown*: `Shared::begin_flush` sets the moment for the table, the
  listener and the dials; a task this package adds that runs for the
  life of the network (a maintenance tick, a backoff timer) has to end
  at `flush_begun` or be left out of the count `Running` keeps, or the
  call waits its whole time. A dial is counted by the table from the
  send that asks for it until `install` or `dial_failed` takes its
  entry (`manager::Dialling`, F247): a state this package adds between
  the two (a backoff that holds frames, a dial that is given up) has
  to keep or release that count on purpose.
- *The pace of the recovery exchange* (App C 2.7.3, `recovery_out_rate`)
  was in WP23's scope and is this package's now, in T087 and T088
  (F254). Until it is built, strict priority holds within one session
  only: a peer that asks for recovery has the answers written as fast
  as its link takes them, beside every other session's forwarding.
- *Counters*: `sessions_replaced`, `sessions_refused`,
  `disconnects_reported` exist; a session refused for want of room
  wants a count of its own beside `sessions_refused`.

- [X] T087 [US5] Tests first, failing for the right reason before T088: a full
      pending table evicts the oldest and the newest proceeds; a third pending
      hello for one claimed identity evicts the oldest of the three; a
      registered but inadmissible peer is refused; a linked peer and a young
      session are never evicted; with nothing evictable the newcomer gets
      `Close(Busy)`, and a linked peer never does; per-class inbound limits;
      cool-off after a violation; the backoff sequence is repeatable under
      `jitter_seed` and keyed by identity and address; a ping timeout closes
      with `Close(Timeout)`; two outstanding recovery requests per peer;
      `session_admissible` truth table through the core (pending dial;
      candidate passing the gate; member of a prepared epoch; none);
      **recovery frames are paced node-wide (`recovery_out_rate`) and never
      delay a data frame on another session** (deferred from WP23: W23-6,
      F254).
      **Since the review**: the second clause holds as tested for three
      Hellos from one source, and a Hello from another source evicts
      nobody, which corrects DESIGN 13.2 step 3 (F261; `deviations.md`,
      W24-4; ADR 0056, item 13).
- [X] T088 [US5] Implement. Scope: DESIGN 13.2 (pending-handshake table), 13.3
      (`Close(Busy)` rule), 13.4 (`SessionPolicy`, `session_admissible`,
      `linked_peers`, eviction, backoff, `jitter_seed`); App C 2.7.4, 2.7.5,
      2.8, and of 2.7.3 the node-wide pace of the recovery exchange, which
      WP23 left (F254). Adds the tokio dev feature `test-util`. Files:
      `src/network/tcp/{limits,manager,dial}.rs`, `src/network/directory.rs`,
      `src/state.rs`, `src/node.rs`, `tests/tcp_transport.rs`,
      `docs/decisions/0056-connection-manager-admission-policy-network-seam.md`.
- [X] T089 [US5] Write ADR 0056 (Connection manager, admission policy and the
      network seam) in
      `docs/decisions/0056-connection-manager-admission-policy-network-seam.md`,
      in the existing ADR format, with the decision summarised in DESIGN 19,
      and add it to `docs/decisions/README.md`.
- [X] T090 [US5] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: two read-only getters on
      `NodeState`. Record any correction to the design in this package's ADR,
      or in `deviations.md` if it has none; `git status` clean.

**As built** (ADR 0056; `deviations.md`, W24-1 to W24-3; `analysis.md`,
addendum 39, F256 to F260). Every test the tasks list exists, by the
names in W24-2, each limit at its bound and one past it and each time
a millisecond before its end and at its end. Where the design's
documents differ from one another or from what was built is in the ADR
("Where the design documents differ, and what was built"), twelve
items. The ones a later package or the owner meets:

- The backoff is keyed under the peer: a peer, each socket address of
  it and each host name of it wait apart, and the same address under
  another peer is another entry, so that one registry entry cannot
  delay the dials to another peer (F258). The failures of one dial
  share one random part; the addresses of a dial whose time ran out
  before it had come to every endpoint wait twice as long as the peer
  (F259). A session that ended before `stable_after` is a failure of
  the peer when the peer ended it (changed by the review, F265; it was
  "whoever ended it").
- An evicted session is told `Close(Busy)`, as DESIGN 13.3 has it and
  App C 2.7.4 does not (F256); the session that gives way is one a
  peer opened when the bound on those is the one reached (F257); a
  linked peer and a session the node dialled are taken over the bound
  by `session_headroom` and closed without a word beyond it (F260).
- The sessions that are closing (F253) are bounded by a rate of
  sessions for an identity and by `max_closing_sessions`, not counted
  among the sessions held.
- The recovery classes take two at once (DESIGN 13.4), not App C's 32
  and 64.
- Files beyond the list: `admission.rs`, `peer.rs`, `mod.rs`,
  `frame.rs`, the text of `fabric.rs` and the tests under
  `src/network/tcp/`, `src/network/{mod,probe}.rs`,
  `src/state/epoch.rs`, the tests of the state, `src/lib.rs` (W24-1).
- Not written first: the tests of the bounds on sessions, whose code
  an interrupted run had left written; the tests of the backoff were
  written before its code. Each rule was changed alone and shown to
  fail a test (W24-2).
- Not decided here and put to the owner, as WP23 left them: the rule
  for `PeerDisconnected`, the loss in a simultaneous open against
  acceptance scenario 3 of User Story 5, the node's own dial beside a
  session the peer opened, a Ping at a refusal (ADR 0056, "What is put
  to the owner"). The tokio feature `process` is not added: nothing
  starts a process yet.

Gates: formatting clean; clippy clean with all targets and all
features; `cargo test --all-targets --all-features --locked` passes,
2,379 tests in the library and 15 in `tests/tcp_transport.rs`, with the
six of the pin and their recorded digests. No dependency changed.

**After the review** (`analysis.md`, addendum 40, F261 to F275;
`deviations.md`, W24-4; ADR 0056, items 13 to 16). Fifteen findings,
one a blocker and three major; all confirmed. Four are faults in what
a node does, each fixed with tests that failed first:

- Two Hellos that only named an identity closed the handshake that
  identity had under way, from anywhere and with no key (F261, the
  blocker). The rule was the design's (DESIGN 13.2 step 3) and
  contradicts DESIGN 17; the handshakes that claim one identity are
  now counted for each source, and a Hello displaces only a connection
  from where it came from itself. The plan's line "a third pending
  hello for one claimed identity evicts the oldest of the three" holds
  for three from one source; T087's test of it says so.
- A session's age, where a young session never gives way, was that of
  the session, so a peer that opened its session again every few
  seconds never gave way (F262). It is the age of the peer's stay,
  which goes on across a replacement and across an absence shorter
  than the new limit `stay_gap` (60 s).
- A name that found every place for lookups held counted as a name
  that did not resolve, and its peer waited (F263). It is passed over
  and has not failed.
- The rule of F259 did not hold when the peer had failed more often
  than its addresses, nor among the addresses of one name (F264).

Also changed: a session that did not last counts against the peer only
when the peer ended it, and the minute for a link is each session's own
(F265); a dial whose session found no room counts in `dials_failed`
(F267). Six rules that no test held have one each (F268 to F273). Kept
and recorded: one test that asserts on what the operating system drew
(F274). **Put to the owner and not changed**: the cool-off of a source,
with which one admissible identity keeps the other peers behind its
address from opening a connection to the node (F266; ADR 0056, "What
is put to the owner").

Gates after the review: formatting clean; clippy clean with all targets
and all features; the tests pass, 2,398 in the library and 15 in
`tests/tcp_transport.rs`, with the six of the pin and their recorded
digests. No dependency changed.

**After the check of the fixes** (`analysis.md`, addendum 41, F276;
`deviations.md`, W24-5; ADR 0056, item 16). One finding, major: F263
was resolved in part. A dial whose time ran out while a name waited
for a place for its lookup still counted that name as one that did
not resolve, and its peer as failed, with waits that double; a peer
with more names than a dial's time has such waits, or with two
addresses where nothing answers before a name, was failed so at every
dial. A name is now what the dial tries only once it has its place,
and a dial that ends in the wait has passed it over: nothing is held
against the name or the peer. Four tests failed first and a fifth
holds the mark that was added; the gates pass, 2,403 tests in the
library and 15 in `tests/tcp_transport.rs`, with the six of the pin
and their recorded digests. No dependency changed.

---

## WP25 — Configuration, command skeleton, key commands

**Story**: US6 · **Depends on**: WP18, WP24 · **Size**: M · **ADR**: 0060

**Note (from WP24)**: what the configuration finds in the transport
(`deviations.md`, W24-3; ADR 0056). `TcpConfig` has `jitter_seed:
Option<u64>`, the seed of the random part of the waits between dials:
the `jitter_seed` of DESIGN 15.2 goes there, and a node that runs leaves
it out. `TransportLimits` has every bound as a field with the value the
reference implementation runs with as its default, and `effective()`
turns a value the code could not run with into the nearest it can; the
ones an operator is most likely to set are `max_sessions` (512 covers
fifteen topics at the candidate profile), `max_inbound_sessions`,
`backoff_base` and `backoff_max`. `eviction_min_age` is not an
operator's setting: it follows the interval the node polls the chain
with (see the note at WP28). **Several nodes on one address are one
source** (the review of WP24, F275): `max_pending_per_source` (4) and
`accept_rate_per_source` (16 at once, 2 a second) are counted for an
IPv4 address or an IPv6 /64, so a configuration for several nodes on
one host has to be able to raise them, and the two belong among the
settings the file can carry.

**Note (from WP26)**: `NodeParts` has two more fields (`deviations.md`,
W26-5 and W26-7). `population` is a `PopulationRange`, made with
`PopulationRange::new(min, max)`, which answers `None` when the lower end
is above the upper: the deployment profile's `population_min` and
`population_max` go there, and the status says of each topic whether its
population is in the range; nothing else reads it. `local_signers` are
the signers of the publisher keys the node publishes under besides its
identity; `Node::from_parts` refuses one that does not produce Ed25519
signatures of the key it names (`NodeError::LocalSignerNotEd25519`), so
a key file that does not match is found at start.

**Note (from WP18)**: two settings have bounds the configuration can
refuse before a node is built, and `max_hold_epochs` has none: every
value is taken by `Node::from_parts` and by the engine (`deviations.md`,
W18-10). The hold is the time a node may act on publication policies it
cannot refresh. While the reader can read the chain a node that keeps an
ended epoch is told what the chain revokes, however long the hold is;
while the reader reports `Unavailable`, or after it has ended on a poll
that panicked (W18-2), no revocation reaches the node, `max_hold_epochs`
is the only limit on that time, and `u64::MAX` is none. A long hold is
therefore not without cost, and what the configuration says of the
setting has to say so. With a `prepare_ahead` of 4 or more the
follower can give a state more epochs than it keeps prepared (four,
`MAX_PREPARED` in `src/state/epoch.rs`: with 4, when the inputs of the
running epoch and of the four after it come before the first slot is
told, or when a poll made in a new epoch gives the inputs of the fourth
epoch after it before the state is told a slot of the new epoch), and
the state then lets go of the one that starts first; nothing
refuses that yet. The slot ticker and the
follower loop read a period and a poll interval below one millisecond as
one millisecond (`epoch::SHORTEST_TICK_PERIOD`,
`chain::follower::SHORTEST_POLL_INTERVAL`); the ticker's default is
`epoch::DEFAULT_TICK_PERIOD`, 100 ms (`deviations.md`, W18-1, W18-2).

**Note (from WP37)**: "plain HTTP only to loopback" is
`chain::koios::check_base_url`, which exists with the `indexer` feature and
answers `KoiosConfigError` (`Scheme`, `NotLoopback`, `Form`). It is stricter
than the sentence: over `http://` only a loopback address written out
passes, so `http://localhost:…` is refused, and an address with user
information, a query or a fragment is refused over either scheme (ADR 0054,
difference 31). `KoiosClient::new` holds the address to the same check, the
token to the characters a header can carry and every limit to being above
zero, and answers the same error. The `indexer` feature enables
`serde_json` beside `ureq` until this package makes `serde_json`
unconditional (ADR 0054, difference 38).

- [x] T091 [US6] Tests first, failing for the right reason before T092: golden
      files parse to the expected `NodeConfig`; an unknown key anywhere is
      rejected; each validation rule (indexer needs magic and token; plain
      HTTP only to loopback; TCP control needs loopback and a token file;
      confirmation depth floor on Cardano networks; population range order;
      chain-log clock only on a devnet; indexer configured in a build without
      the feature); the profile digest vector and its sensitivity to each
      field; the moved prototype flag tests pass; `key generate` refuses to
      overwrite and prints Bech32 then hex; `key show` round trip; the printed
      registration proof verifies. Done: 66 tests of the configuration
      (`src/config/tests.rs`), 15 of the key commands (`src/cli/key.rs`),
      the six moved flag tests (`src/cli/prototype.rs`) and 14 process
      tests (`tests/cli_commands.rs`). The process tests failed against the
      binary before each command existed; the tests of the configuration
      could not compile before the code and were shown to fail by 48
      single changes to it, those of the key commands by 15
      (`deviations.md`, W25-2).
      After the review of the package (addendum 53, F320–F332): nine
      tests of the configuration, one of the key commands and four
      process tests are added, which makes 75, 16 and 18. The property
      of the digest's sensitivity changed parts and not fields, and
      passed with four numbers left out of the digest; a second
      property changes one number at a time. Two bounds had no test of
      their accepted edge and have one (`deviations.md`, W25-5).
      After the check of those fixes (addendum 54, F334–F336): five
      tests of the configuration and two process tests are added, which
      makes 80, 16 and 20. The property that no refusal shows a value
      of the file did not reach the tables of `[[publisher]]`, and does
      (`deviations.md`, W25-6).
- [x] T092 [US6] Implement. Scope: DESIGN 15.1, 15.2, 18 (`serde_json`
      unconditional, feature table); App E 2.2, 2.3. The `prototype`
      subcommand is today's `main` moved; `key generate | show |
      registration-proof`. Files: `Cargo.toml`, `src/main.rs`,
      `src/cli/{mod,prototype,key}.rs`, `src/config/{mod,raw,validate}.rs`,
      `src/error.rs`, `src/lib.rs`, `tests/fixtures/config/*.toml`,
      `tests/cli_commands.rs`,
      `docs/decisions/0060-node-runtime-commands-configuration-local-interface.md`,
      `docs/configuration.md`. Done, with the tests in
      `src/config/tests.rs`. `Command` has `Key` and `Prototype`; `run`,
      `devnet` and `ctl` come with WP28, WP29 and WP30. The limits of the
      transport that this tree's transport has no field for are checked
      and kept apart for WP28 to map (the note at WP28).
- [x] T093 [US6] Write ADR 0060 (Node runtime: commands, configuration and the
      local interface) in
      `docs/decisions/0060-node-runtime-commands-configuration-local-interface.md`,
      in the existing ADR format, with the decision summarised in DESIGN 19,
      and add it to `docs/decisions/README.md`. Done; ADR 0037 says that it
      is superseded on one point.
- [x] T094 [US6] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: `main.rs` becomes a dispatcher
      and its body moves to `cli/prototype.rs`; the experiments binary is
      separate and untouched. Record any correction to the design in this
      package's ADR, or in `deviations.md` if it has none; `git status` clean.
      Done: the three gates pass, and `cargo doc` without a warning; 2,403
      tests in the library where 2,316 were and none in the binary where
      six were (the six flag tests moved; this line had 2,322, the
      library after the package's first commit: F332), 14 in
      `tests/cli_commands.rs`,
      a new test binary, the other test binaries as they were, the six pin
      tests with their recorded digests. `Cargo.lock` is unchanged. The
      corrections are in ADR 0060 ("As built by WP25", twelve differences);
      `deviations.md`, section WP25, has how the tests were shown to fail
      and what is left to later packages.
      After the review of the package (addendum 53, F320–F332; commits
      `c18d577`, `95e3d0c`): all three gates pass and `cargo doc` gives
      no warning; 2,413 tests in the library, 18 in
      `tests/cli_commands.rs`, the six pin tests with their recorded
      digests, `Cargo.lock` unchanged. ADR 0060 has thirteen differences:
      a refusal of text that is not a configuration is
      `ConfigError::Syntax` and repeats no value of the file (13), and
      difference 4 has three more rules (a floor of 263,168 bytes for
      `transport.limits.max_frame_payload`; a second indexer compared by
      scheme, host, port and path; no token file, socket or node's
      directory at the path of a secret key file).
      After the check of those fixes (addendum 54, F334–F336; commits
      `7a9b25c`, `f31877c`): all three gates pass and `cargo doc` gives
      no warning; 2,418 tests in the library, 20 in
      `tests/cli_commands.rs`, the six pin tests with their recorded
      digests, `Cargo.lock` unchanged. ADR 0060 has fourteen
      differences: a `[[publisher]]` key file stated twice is refused
      by the places of its two tables and not by its path (4), and
      `prototype` prints a registry file its loader could not parse
      without the file's text (14). Three things are put to the owner
      there: the loaders' own `Parse`, a secret key written into a
      registry file, and the `experiments` binary.

---

## WP26 — Local publish path and status

**Story**: US6 · **Depends on**: WP18 · **Size**: M · **ADR**: none (0060,
0062)

**Note (from WP14)**: `NodeState::epoch_status` carries a lint expectation
(`dead_code` outside the tests) that names the status view as its reader.
The expectation fails the build once the view reads the function, and goes
then.

**Note (from WP18)**: the expectation is gone: `Node::epoch_status` reads
the function, and `Node::epoch_context` gives the epoch the node is in
with its randomness (`deviations.md`, W18-5). Within the events of one
poll a reader of `epoch_status().chain` can see `Healthy` and, an event
later, the trouble the same poll found for an epoch: the follower gives
the status of the horizon before the statuses of the epochs, and the loop
pushes them as given. A status view that samples between the two shows a
reader that is well for an instant. The loop ends when a poll panics, and
says so once with `ChainStatus::Unavailable` whose reason is
`chain::follower::READER_STOPPED` (W18-2).

**Note (from WP09, rewritten by WP31)**: a publication the store does not
record is delivered to the node's application and sent on every link of
the topic, as any publication is (`deviations.md`, W31-1): forwarding
follows the acceptance, not the store's record. Step 10 of DESIGN 8.4
answers `Accepted` with `forwarded_to` the number of links, whatever the
store kept. `forwarded_to: 0` then means that the node has no link on the
topic and nothing else. The events `publication_not_sent` and
`message_not_forwarded` are gone. A publication can be refused by the
acceptance point for a cause the earlier form did not have: `StreamLimit`,
when the node's own stream would be one more than the topic tracks and no
tracked stream may go (`deviations.md`, W31-2). The stream's acceptance
allowance does not apply to a publication.

- [x] T095 [US6] Tests first (through `apply`), failing for the right reason
      before T096: each rejection in its order, with no state change;
      sequences 0 then 1 with the parent linked; a publisher key from
      `local_signers`; `NoLocalKey`; a 65,537-byte payload; not participating
      when idle or stopped; `publish_signed` duplicate, bad signature, third
      content; `PublishOutcome` is the last effect; `forwarded_to` equals the
      number of sends; a prototype state answers `UnsupportedProfile`; the
      status of a known state (links, members, bucket count, admissions,
      revoked keys capped at 16, `population_in_range`); `watch_status`
      changes only when the status does.
      Added after the check of the WP09 fixes (`analysis.md`, F83), and
      restated after WP31: a local publication at the cursor's sequence
      number that the store does not record answers `Accepted` with
      `forwarded_to` the number of links the node has on the topic.
      Done, with one difference in the order: the tests were written beside
      and after the code, and each was then shown to fail by a single change
      to the code, 33 in all (`deviations.md`, W26-11). 31 tests in
      `src/state/tests/cip_publish.rs`, one of them a property (a request is
      answered once, last, and a refusal changes nothing), 13 in
      `src/state/tests/cip_status.rs`, and 11 of the shell in `src/node.rs`,
      where `watch_status` is. A prototype state answers `UnsupportedProfile`.
      After the review (`analysis.md`, F182): the box is ticked for the
      tests that exist, not for their order, which the plan's rule 2 asks
      for and which cannot be made good; it is the owner's to accept. The
      review's fixes were written tests first, and their single changes
      are a table (`deviations.md`, W26-12). 35 tests are now in
      `cip_publish.rs` and 14 of the shell, 15 after the check of the
      fixes (`analysis.md`, F185).
- [x] T096 [US6] Implement. Scope: DESIGN 6.2 (`PublishLocal`,
      `PublishSigned`), 6.3 (`PublishOutcome`), 8.4, 15.5 (`CoreStatus`,
      `watch_status`), `CipParts.local_signers`; App E 2.4, 2.7.
      `next_publication` in its first form: a known cursor, else the stream's
      head plus one, else sequence 0 (the catch-up gate arrives in WP33).
      Files: `src/event.rs`, `src/state.rs`, `src/state/{publish,status}.rs`,
      `src/recovery/mod.rs`, `src/node.rs`, `src/experiments/driver.rs`.
      Done. Where the build differs from the design is in `deviations.md`,
      W26-1 to W26-10, as the review left them (W26-12): a publication is
      exempt from the acceptance allowance as designed, and a limit of its
      own is a proposal for the owner (W26-1); the answer is read off the
      message path's outcome (W26-2); `publish_signed` begins with the
      profile, the epoch and the payload bound (W26-3); the cursor's first
      form, which blocks where a message of the node's key lies above it,
      and what it cannot do yet (W26-4); the local signers and their probe
      (W26-5); the status as typed values (W26-6); the population range as
      a part of the construction (W26-7); the requests, the watcher, whose
      value is never written under the state's lock, and
      `Node::stopped()` in the shell (W26-8); the files beyond this list
      (W26-10).
- [x] T097 [US6] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: two `apply` arms and one
      `Effect` variant with a no-op driver arm. Record any correction to the
      design in this package's ADR, or in `deviations.md` if it has none; `git
      status` clean. Done: the three gates pass; 1,980 tests in the library
      where 1,924 were (1,987 after the review), the other test binaries as
      they were, the six pin tests with their recorded digests. The driver's
      arm is one with `Effect::Notify` (W26-9). The corrections are in
      `deviations.md`, section WP26, and ADR 0062 says what the shell's
      constructor takes now.

---

## WP27 — Local control interface and notification hub

**Story**: US6 · **Depends on**: WP25, WP26 · **Size**: M · **ADR**: none
(0060)

**Note (from WP26)**: what the interface is built on (`deviations.md`,
section WP26). `Node::publish_local` and `Node::publish_signed` queue the
request when they are called and return a future of the answer;
`PublishRejection::code` is the stable name of a refusal. No request to
publish is answered `rate_limited`: a publication is exempt from its
stream's acceptance allowance, as DESIGN 14.1 has it, and an application
that publishes faster than its peers accept is told `Accepted` each time
(W26-1, where a limit at the source is a proposal for the owner). The
code is still one `code` can give, as it gives every cause of the message
path. `own_equivocation` is also answered when a message under the node's
key lies above the node's last publication; it does not pass by waiting,
so a client does not retry it (W26-4). `NodeStopped` is the answer of a
node whose loop has ended, and `Node::stopped()` resolves when the loop
ended by itself. A request refused before the message path is in the log
as `publish_refused`. `Node::status` gives a `CoreStatus` of typed values
with no serde, and the conversion to the interface's strings is this
package's; it has no `horizon_height` (the height is in `chain` when the
reader is healthy), `retention` is an `Option`, and `recovery` is
`RecoveryStatus`, whose `outstanding_requests` and `struck_peers` are 0
until WP34 (W26-6). While a receiver of `Node::watch_status` exists the
loop computes a status after every event, which for a topic with a
narrowing at the tip asks once for every key the policy names (every
registered node, for an open topic): hold one receiver for the interface
and not one for each connection, and drop it when nobody reads, or read
`Node::status` on a timer (W26-8). Clone the `Arc` out of the receiver
and drop the borrow at once: while a borrow is held the node's loop waits
with its next status and applies no further event, and `watch_status`
called while the caller holds a borrow never returns. Within one poll of
the chain follower the status can show `ChainStatus::Healthy` and, an
event later, the trouble the same poll found (the note from WP18 above
WP26): a watcher is woken for both, and the interface must not show the
first as the end of a trouble (`analysis.md`, F183). A publication
appears to the application through the notification sink as any delivery
does, with the local origin; the answer to the request comes after it in
the same batch of effects.

**Note (from WP25)**: what the configuration gives the interface (ADR
0060, "As built by WP25"). `NodeConfig.control` is a `ControlSection`:
`listen` is a `ControlAddr`, `Unix(path)` or `Tcp(LoopbackAddr)`, and a
`LoopbackAddr` cannot hold another address than a loopback one, so the
listener needs no check of its own; `token_file` is `Some` exactly when
the address is TCP; `notification_buffer` is between 16 and 1,048,576.
The token file is a path and nothing more: the configuration does not
open it. Reading it (a bound on its size before it is read, its mode,
what a token may consist of), comparing a presented token without a
time that depends on it, and never logging it are this package's.
Since the review of WP25 (F324) the configuration refuses a
`token_file`, a socket path and a `data_dir` that is the stated path of
a secret key file, the node's or a publisher's. It follows no link, so
a token file that is a key file by another path passes it: this
package, which opens the file, is where what the file holds can be
looked at (the text of a secret key begins with `pubsub_sk`) and a key
never sent as a token.
`ProfileSection::digest` is the digest `hello` shows. `serde_json` is a
dependency of every build since this package.

- [x] T098 [US6] Tests first (one process, in-memory network, memory chain),
      failing for the right reason before T099: golden request and response
      lines; `publish` then a `message` event with `origin: local`; topic
      filter and cursor on `subscribe`; property on the hub: cursors strictly
      increase, no entry is delivered twice, and a reader that falls behind
      gets `lagged` with the exact count; a non-object line gets `bad_request`
      and the connection closes; an over-long line; the 65th connection is
      `busy`; TCP without a token, with a wrong token, with the right one; the
      token file is created with mode 0600; an unknown notification variant
      renders as `unknown`; the status view golden.
      Done, with one difference in the order: the lines of the fixtures
      were written by hand from the design's examples before the code was
      compared with them, and the other tests were written beside and
      after the code. Each was then shown to fail by a single change to
      the code, 53 in all, of which three passed every test and were
      dealt with (`deviations.md`, W27-16). The box is ticked for the
      tests that exist, not for their order, which the plan's rule 2 asks
      for and which cannot be made good; it is the owner's to accept, as
      for T095. Every item above has its test; "an unknown notification
      variant" is a notification protocol 1 has no line for, because a
      variant that does not exist cannot be made (W27-9). 11 tests of the
      hub (the property among them), 27 of the lines (four properties),
      12 of the token file, 10 of the server over a pipe in memory, 4 of
      the client, 12 of the queries and the handle, and 23 in
      `tests/control_interface.rs`; four fixture files in
      `tests/fixtures/control/`.
- [x] T099 [US6] Implement. Scope: DESIGN 15.4, 15.5 (`StatusView`); App E 2.5
      (hub), 2.6. Requests `hello`, `status`, `watch_status`, `publish`,
      `publish_signed`, `subscribe`, `shutdown`; `gaps`, `equivocation` and
      `messages` answer from what exists and are completed in WP36. Files:
      `src/control/{mod,codec,server,client}.rs`, `src/runtime/{mod,hub}.rs`,
      `src/lib.rs`, `tests/control_interface.rs`,
      `tests/fixtures/control/*.jsonl`, `docs/local-interface.md`.
      Done. Where the build differs from the design is in `deviations.md`,
      W27-1 to W27-15, and ADR 0060 has "As built by WP27": a handle on
      the node for the server's tasks (W27-2); the three queries answered
      in full (W27-3); a page of `messages` and the hub's ring bounded by
      bytes as well (W27-4, W27-5); `id` and `topics` bounded and a
      request read into typed values (W27-6); on TCP a challenge and
      its proof in place of the token's line, the code `unauthorized`,
      a deadline and the rule for a token file (W27-7); no error names
      a path or an address (W27-8); the status flat, and watched
      through one task (W27-10, W27-11); `shutdown` tells the runtime and stops nothing
      (W27-12); the socket never takes the place of a file (W27-13); the
      files beyond this list (W27-1). No command binds the interface
      yet: that is `run`, WP28.
- [x] T100 [US6] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: not touched. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean. Done: the three gates pass; 2,494
      tests in the library where 2,418 were, 23 in
      `tests/control_interface.rs`, the other test binaries as they were,
      the six pin tests with their recorded digests; no dependency
      changed. The corrections are in `deviations.md`, section WP27, and
      two findings for later packages in `analysis.md`, addendum 55.

**Note (the review of WP27)**: the review found sixteen things, four of
them major, and each was confirmed and dealt with (`analysis.md`,
addendum 56, F339 to F354; `deviations.md`, W27-18). What changed for
whoever uses the interface: a TCP connection answers a challenge with
the proof of its token and never writes the token (F351, which departs
from DESIGN 15.4 and is the owner's to confirm); it takes a place only
once it has proven the token (F350); a watched status is shown within
25 ms however often it changes (F339); `shutdown` is told though its
answer could not be written (F343); a `cmd` this version does not have
is `unknown_command` whatever else the request holds (F341); the hub's
64 MiB count every notification with what it holds (F353). The library
has 2,514 tests where it had 2,494, and `tests/control_interface.rs` 30
where it had 23.

**Note (the check of the fixes of the WP27 review)**: the check found
the fix of F351 open in one way and three things in the records, and
each was confirmed and dealt with (`analysis.md`, addendum 57, F355 to
F358; `deviations.md`, W27-19). What changed for whoever uses the
interface: the proof a TCP connection answers the challenge with is of
the challenge and of the connection's two ends, the address and port of
each side as its own socket has them, so a proof lets nobody in on
another connection (F355); a connection that is forwarded to the node's
port is therefore refused, and the page says to forward the Unix
socket. Like the challenge itself this departs from DESIGN 15.4 and is
the owner's to confirm.

---

## WP28 — Runtime assembly and `run`

**Story**: US6 · **Depends on**: WP24, WP27 · **Size**: M · **ADR**: none
(0060)

**Note (from WP24)**: what the runtime finds in the transport
(`deviations.md`, W24-3; ADR 0056). A session younger than
`TransportLimits::eviction_min_age` never gives way to another, because
it may be about to carry a link the core has not recorded: the default
is 5 s, the poll interval of a Cardano chain, and the runtime sets it to
the interval it polls with (200 ms on a devnet), as DESIGN 13.4 words
the rule. The node gives its network the answers about its peers when
it starts (`attach_session_policy`, in `src/node.rs`); until then a
registered peer is answered as it is. A send to a peer the node waits
to dial again is dropped without an error and counted in
`dropped_outbound_backoff`; `TransportStats` has twelve counts more
than WP23 left, for a status that names them. `session.established`,
`session.closed` and `dial.failed` are logged at info.
**A devnet on one host** (the review of WP24, F275): every node on the
loopback address is the same source to every other. Together they have
four handshakes under way at a node and sixteen connections at once and
two more a second, which a network of more than a few nodes that start
together exceeds, and a violation by one of them keeps all of them from
opening a connection to that node for `violation_cooloff` (60 s; the
node still dials them). The runtime of such a network raises
`max_pending_per_source` and `accept_rate_per_source`; whether a source
is left alone at all is put to the owner (F266). `stay_gap` (60 s) is
new: a peer that is back within it is as old as it was where
`eviction_min_age` is asked.

**Note (from WP18)**: the runtime attaches two producers to the node it
builds with `Node::from_parts`, as `tests/common/cip.rs` does
(`World::start_node`): `epoch::slot_ticker(queue, clock, wall, period)` and
`chain::follower_loop(queue, core, source, clock, wall, book)`, with the
`SlotClock` made from the source's `clock_anchor`. The node takes no part
until both run. The follower loop logs what an operator is told of the
reading, under the target `pubsub_node::chain`: a trouble when it begins
(`chain_source_unavailable`, `chain_history_changed`, `epoch_unreadable`,
`epoch_schedule_inconsistent`, `epoch_snapshot_diverged`), the end of all
trouble (`chain_reader_well`), each epoch read (`epoch_read`: the node's
own `epoch_prepared`, under `pubsub_node::node`, says which of them it
kept) and a reader that ended (`chain_reader_stopped`); the runtime adds
no log of its own for a status. The node keeps the greatest slot it was
told, so a wall clock that read too far ahead, even once, leaves the node
at that slot: it installs each epoch it is handed and stops it at once,
with a reader that reports `Healthy`, until the clock is past that slot or
the node is started again. The ticker logs `wall_clock_behind` (warn) when
the clock first reads a slot before the last one told and
`wall_clock_caught_up` when it no longer does; whether the runtime does
more (restarts the node, refuses a jump) is this package's to decide
(`deviations.md`, W18-1, W18-10). `NodeParts.recovery` defaults
to `DeliveryRecord::Both`, under which a node keeps every accepted message
for as long as it runs; the runtime sets `NotificationsOnly`.

**Note**: appendix B has the node check
`min_notice ≥ max_cutoff_lead(beacon, cutoff_margin)` at start (R-B3), over
the parameter output as first read; `epoch::max_cutoff_lead` exists.
DESIGN 15.3 does not list the check and the plan's test lists do not name
it. It is WP38's, with the refusal of a margin below the floor
(`epoch::check_cutoff_margin`, ADR 0053): T134 and T135 carry it as an
addition to the plan's text (`analysis.md`, F71). This package assembles
the start-up sequence without it; a devnet's genesis satisfies it with
equality (`min_notice = lead + cutoff_margin`, DESIGN 16.1).

**Note (from WP09)**: start-up step 4 of appendix E sets
`recovery.delivery_record` to `NotificationsOnly`. No test list of the plan
names it, and with `Both` the list of received deliveries of a running node
grows without bound (`deviations.md`, W09-12; `analysis.md`, F80). T101
carries a test of it as an addition to the plan's text.

**Note (from the review of WP26)**: `Node::stopped()` exists
(`deviations.md`, W26-8; `analysis.md`, F169) and T101 depends on it for
"a stopped event loop gives `StopReason::EventLoopStopped`". It returns
a future that resolves when the loop's task ended by a panic, and stays
pending for a node that was shut down or dropped, so `wait` can select
on it beside the signals. A test makes a loop stop by itself with a
notification sink that panics (`src/node.rs`,
`a_loop_that_ends_by_itself_is_told_to_whoever_awaits_it`). The getters
of a stopped node still answer, and `watch_status` with them, wherever
the loop panicked. A panic inside a transition poisons the state's
lock, and the getters read through that
(`the_getters_of_a_node_that_stopped_inside_a_transition_still_answer`;
`analysis.md`, F185). What they report then is the state as the
transition left it, in which the event it was applying may be applied
in part: a status request served between the stop and the exit is
answered, and the answer shows where the node stood, not a state to
continue from. `Node::shutdown` on a stopped node returns without
sending a notice, the loop that would send them being gone.

**Note (from WP25)**: what the runtime gets from the configuration and
what it still has to do with it (ADR 0060, "As built by WP25").
`config::load(path)` gives a `NodeConfig` or a `ConfigError`, which is
exit code 2 (`cli::EXIT_USAGE`). The configuration opens no file but its
own: the key files, the data directory and the token file are paths, and
that they exist and can be used is found at start. Since the review of
WP25 (F320, and F334 for a key file stated twice) no `ConfigError` of
`load` repeats a value of the file, in its message or in its debug form,
so the error can be printed and logged as it is; text that is not a
configuration is `ConfigError::Syntax`. A `ConfigError` of another
reader of TOML is not so: the registry loaders of the prototype profile
return `Parse`, which holds the file's text, and a command that prints
one passes it through `config::without_the_text` first, as `prototype`
does (F335).
`limits.max_frame_payload` is at least `config::MIN_FRAME_PAYLOAD`
(F323).

*The transport settings await mapping.* `NodeConfig.transport` is a
`TransportSection { listen, allow_private_addresses, jitter_seed, limits,
pending }`. `limits` is a complete `TransportLimits` as the transport of
WP22 and WP23 has it. `pending` is a `PendingTransportLimits`: the
limits of DESIGN 13.4 that this transport had no field for when the
configuration was built, each an `Option` that is `None` when the file
does not state the key. They are `max_sessions`, `max_inbound_sessions`,
`max_pending_per_source`, `accept_rate_per_source`, `ping_after`,
`dead_after`, `unlinked_grace`, `maintenance_interval`, `stable_after`,
`violation_cooloff`, `command_queue`, `control_in`, `data_in_frames`,
`data_in_bytes`, `recovery_request_in`, `recovery_response_in_frames`,
`recovery_response_in_bytes` and `recovery_out_rate`. **Nothing reads
them yet**, and `transport.jitter_seed` has no field in `TcpConfig` to
go to either. Once WP24's fields are in the same tree, each key moves in
`src/config/validate.rs` from the `pending_*!` list to the `counted!`,
`timed!` or `queued!` list of the field it now has, `PendingTransportLimits`
loses the field, and the type goes when it is empty; the every-key
fixture and its expected value in `src/config/tests.rs` say which keys
are where. What to look at when doing so:
- a key whose limit WP24 names otherwise than DESIGN 13.4 follows the
  field's name, as the built queues do (`control_queue`, `data_queue`
  and `recovery_queue` are the design's `control_out_frames`, `data_out`
  and `recovery_out`); the fixtures and `docs/configuration.md` change
  with it;
- `command_queue` bounds the manager task of the design, which the
  transport does not have (`deviations.md`, W23-7). If WP24 does not add
  one, the key bounds nothing and is to be removed from the file format,
  with ADR 0060 saying so;
- the two relations (`max_inbound_sessions` not above `max_sessions`,
  `dead_after` above `ping_after`) are checked only when the file states
  both values. Against a default they can be checked once the default is
  a field of `TransportLimits`;
- `docs/configuration.md` says of the eighteen keys that the transport
  does not act on them yet. That sentence goes when they are mapped.

The runtime builds the `TcpConfig` (`listen`, `allow_private_addresses`,
`limits`, and the jitter seed when there is a field for it).

*The rest.* `NodeConfig.epoch` is the engine's `EpochConfig` as it is.
`NodeConfig.recovery` is a `RecoveryConfig` that passed its own
`validate` and always has `DeliveryRecord::NotificationsOnly`: a file
cannot state otherwise, so the test T101 adds holds for every node
started from a file. `profile.population` is the `PopulationRange` of
`NodeParts.population`; `publishers` are the paths of the key files of
`NodeParts.local_signers`, read with `crypto::keyfile::read_secret`.
`ChainSection::Koios.token_env` is the name of a variable: the runtime
reads the variable, and the token is never logged or printed.
`node.worker_threads` is `None` when the file leaves it to the machine.
`cli::Command` has `Key` and `Prototype`; `Run` is added here, and all
five exit codes exist in `cli`.

**Note (from WP27)**: what the runtime gets from the local interface and
what it still has to do (`deviations.md`, W27-17; ADR 0060, "As built by
WP27"). The hub is `runtime::NotificationHub::new(control.notification_buffer)`,
handed to the node as its sink and to the server. The server is
`control::ControlServer::bind(&config.control, ServerParts { node:
node.handle(), hub, profile_digest, shell })`, called inside the
runtime; it refuses with `ControlError::SocketExists` when anything is
at the socket's path and removes nothing, so E9's check (connect, ask
`hello`, remove a leftover) comes before it, with
`control::ControlClient`. For a TCP address `ControlClient::connect`
waits for the node's challenge for as long as whatever listens there
takes, so E9's check puts it under a deadline; a listener that asks for
anything but the proof is `ClientError::NoChallenge`, and is not the
node. The data directory's mode 0700 is what protects the socket between
its creation and its `chmod` (W27-13). **Acceptance item from the
review of WP27** (`analysis.md`, F352): `ControlServer::bind` does not
look at the directory a Unix socket is in. `run` either refuses a
`control.listen` whose directory grants anything to group or other, or
this package records why it does not; a test holds whichever it is.
`shell` is the runtime's `ShellStatusSource`: `starting` until the clock
anchor is read, the transport's bound address and connected peers, and
whether persistence was given up; it is read at every status and must
not wait. `wait` selects on `server.shutdown_requested()`, which
resolves once a `shutdown` request was read, whether or not its answer
could be written, and stops nothing;
`shutdown` calls `server.stop()`, which closes every connection and
removes the socket if it is still the server's own. The server's tasks
hold a `NodeHandle`, not the node: `Node::shutdown(self)` is the
runtime's to call (W27-2). The interface logs nothing; what `run` logs
of it is this package's, and no line may hold the token or a line of a
connection. `ControlError` and `TokenFileError` name no path and no
address, and three variants of the design's `RuntimeError` would
(`analysis.md`, F338): they are this package's to word under ADR 0060's
rule that no refusal repeats a value of the file.

- [x] T101 [US6] Tests first, failing for the right reason before T102:
      started on a temporary devnet directory the node reaches phase
      `running`; while the clock anchor is unavailable (a source that fails a
      set number of times) the phase is `starting` and the local interface
      answers; a second instance on the same data directory is
      `AlreadyRunning`; shutdown sends `Terminated` on every link and removes
      the socket; a stopped event loop gives `StopReason::EventLoopStopped`;
      each `RuntimeError` maps to its exit code.
      Added after the review of WP09 (`analysis.md`, F80): the node the
      runtime starts keeps no list of received deliveries, whatever its
      configuration (`DeliveryRecord::NotificationsOnly`): after a message
      is delivered to it, `Node::received_messages` is empty.
- [x] T102 [US6] Implement. Scope: DESIGN 15.3; App E 2.5, E8 (start-up line),
      E9 (single instance); signals and end-of-input on standard input. Files:
      `src/runtime/{mod,signals}.rs`, `src/cli/run.rs`, `src/cli/mod.rs`,
      `tests/runtime_start.rs`.
- [x] T103 [US6] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: not touched. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.

---

## WP29 — Devnet tooling

**Story**: US6 · **Depends on**: WP16, WP25 · **Size**: M · **ADR**: 0061

**Note (from WP13)**: a devnet has no validators, so its builders are what
keeps to `docs/contract-requirements.md`. `register_node` writes an active
entry (ADR 0054, difference 20). `update_node` leaves the state of the
entry as it is, active or withdrawing with its `claimable_from` (N2;
`analysis.md`, F113). The reader reads no `claimable_from`, so the property
of T104 that compares the ledger scan with the index's view does not see a
builder that changes it; that takes a test of the builder.

**Note (from WP16)**: what the builders and the commands get from
`DevnetChain` (`deviations.md`, W16-2 to W16-7). `submit` writes the record
at the slot of the clock the chain was opened with and returns the height
of its line, whether or not the transaction takes effect; `took_effect`
says which. Skipped are a double spend, a record that misstates its
identifier, and a transaction with the identifier of an earlier one that
took effect: the same inputs, outputs and signers submitted twice take
effect once. `submit` refuses, with `ChainError::Io` of kind `InvalidInput`
and nothing written, a transaction whose line would be longer than
`MAX_LINE_LEN` or that has a datum longer than `MAX_DATUM_LEN` (16 KiB).
`init` refuses a directory that has a `genesis.toml` or a `chain.log`; one
that was stopped half way leaves an empty `chain.log` and a
`genesis.toml.*.new` to remove by hand, and one that fails leaves nothing
(W16-7). A writer that was stopped while it removed a lock left behind
leaves `chain.lock.break`, which no writer removes: appends then answer
`ChainError::Unavailable`, with both files named, until it is removed by
hand (W16-6). A command that tidies a devnet's directory is the place for
both.
`tick` as appendix E has it, `ensure_block_after(tip.slot)` on a chain
opened with a manual clock, appends one tick, or none if another process
appended a block after that slot between the two looks: the slot it
returns is read from the tip afterwards. A chain opened with a clock fixed
at 0, as `LogClock` holds one, appends nothing when it is read. For ADR
0061: the devnet verifies no signature and runs no script; a line that is
not a record is a block with nothing in it; the lock is a file and orders
only the writers that keep to it.

**Note (from WP25)**: what the commands of this package find (ADR 0060,
"As built by WP25"). "Every written `node.toml` validates" is
`config::parse(text, base)`, which reads text without a file and resolves
relative paths against `base`; `tests/fixtures/config/devnet-node.toml`
is a file of a devnet node that the tests read into an exact value. A
devnet file sets `allow_private_addresses`, states no `network_magic`
(refused on a devnet) and states all ten keys of `[profile]`.
`DevnetClockKind` derives `clap::ValueEnum`. `cli::Command` has `Key` and
`Prototype`; `Devnet` and `Ctl` are added here. `cli::EXIT_REFUSED` (3)
and `cli::EXIT_TIMEOUT` (4) exist and nothing returns them until `ctl`
does. `cli::key::parse_hash28` reads 56 hexadecimal digits for a command
line. `tests/cli_commands.rs` has a `run` that stops a command that does
not end, and one module of tests for each command.

**Note (from WP27)**: `ctl` is a use of `control::ControlClient`
(`deviations.md`, W27-15; `docs/local-interface.md`).
`ControlClient::connect(&addr, token_file)` states the token of a TCP
address itself and never sends a file that holds a secret key; each
request has a method, and `request` sends any `control::Request`. A
refusal is `ClientError::Refused { code, message }`, whose code is the
stable name an exit code is chosen by (`ClientError::code`); the
message repeats nothing of the request. `subscribe` and `watch_status`
consume the client and give a stream; `EventStream::cursor` is the
cursor to go on from. No error of the client names a path or an
address (W27-8), so what `ctl` prints of one is `ctl`'s to word under
the same rule. ADR 0060 names WP30 for `ctl` where the plan names this
package (`analysis.md`, F337).

**Note (from WP28)**: what `run` finds and what this package lifts
(`deviations.md`, W28-2, W28-10; `analysis.md`, F365). `runtime::start`
refuses `chain.devnet_clock = "chain-log"` with
`RuntimeError::Unsupported` (in `chain_parts`, `src/runtime/mod.rs`);
this package builds `LogClock` and opens the devnet with it there, and
the refusal and its sentence in ADR 0060 go. Every node of a devnet on
one host is one source to every other: the `node.toml` files `devnet
init` writes state `transport.limits.max_pending_per_source` and
`accept_rate_per_source` raised for the number of nodes (the note of
WP24 at WP28), since the runtime cannot tell a stated value from a
default. `run` writes one start-up line with the absolute socket path
and the bound port; SIGINT and SIGTERM are the node's from the start.
`runtime::start_with` takes `StartParts { chain, also_notify }` for an
in-process node of a test.

**Note (from WP38)**: a node refuses a deployment whose parameters break a
rule of its beacon and stops with exit 2 (`deviations.md`, W38-3). The
parameters the tooling writes keep them: `min_notice` at least
`max_cutoff_lead(beacon, cutoff_margin)` (for the deterministic beacon,
`lead + cutoff_margin`), the margin at least the beacon's floor
(`epoch::check_cutoff_margin`), and the deterministic beacon only on a
devnet. `chain::follower::deployment_refusal(parameters, network)` says whether a
datum would be refused, and a test of the tooling can hold every
deployment it writes to it.

**As built** (`deviations.md`, WP29; ADR 0061, "As built by WP29"): the
builders take `tx::Registries` (W29-1); `retire_node` sets the CIP's
`claimable_from`, not DESIGN 16.2's (W29-3); the genesis is written at
slot 0 whatever the clock does (W29-4); every `devnet tx` reads, builds
and writes under the chain's lock (`devnet::transact`, W29-7); `devnet up`
is WP30's; `claim-node` and `ctl --token-file` are added (W29-2). The
`ctl` exit codes are tested against a node run as a process (W29-8).

- [x] T104 [US6] Tests first, failing for the right reason before T105: `init`
      with a seed is reproducible byte for byte; every written `node.toml`
      validates; every genesis entry is in the epoch 0 snapshot (cutoff `s0 +
      1`); each builder's refusals, including a claim before `claimable_from`
      and an operator missing from the signers; property: after any sequence
      of builder transactions the ledger scan equals the registry index's
      view; `LogClock` never goes back and `tick` appends exactly one record;
      `ctl` exit codes against an in-process node.
- [x] T105 [US6] Implement. Scope: DESIGN 16.1, 16.2, 16.3; App E 2.8. `devnet
      init | tx | tick | show` and `ctl`. Files:
      `src/devnet/{mod,tx,ledger,log_clock}.rs`, `src/cli/{devnet,ctl}.rs`,
      `src/lib.rs`, `tests/cli_commands.rs`,
      `docs/decisions/0061-local-devnet-and-process-tests.md`,
      `docs/running-a-devnet.md`.
- [x] T106 [US6] Write ADR 0061 (Local devnet and process tests) in
      `docs/decisions/0061-local-devnet-and-process-tests.md`, in the existing
      ADR format, with the decision summarised in DESIGN 19, and add it to
      `docs/decisions/README.md`.
- [x] T107 [US6] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: not touched. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.

---

## WP30 — Process harness, devnet scenarios, `devnet up`

**Story**: US6 · **Depends on**: WP28, WP29 · **Size**: M · **ADR**: none
(0061)

**Note**: the 40 s bound is measured at the end of the package and recorded in
`analysis.md`; it is not a test assertion, because no assertion may depend on
wall-clock time (`analysis.md`, C1).

**Note (from WP29)**: what the harness finds (`deviations.md`, W29-1 to
W29-8; ADR 0061; `docs/running-a-devnet.md`). `devnet::init(dir, &spec,
&wall)` writes a devnet and returns its `Manifest`: `nodes[i].config` is
node `i`'s `node.toml` relative to the directory, `nodes[i].control` its
socket (`unix:node-<i>/data/control.sock`, relative), `topics[k].id` the
topic's hex. With `base_port: 0` every node binds a port of the
system's choosing and registers no endpoint: `devnet up` (or the harness)
registers it with `devnet tx update-node --endpoint` once the start-up
line gives the port, and the change reaches the nodes at the first epoch
whose cutoff is after it. On a chain-log devnet nothing happens without a
tick: `devnet::tick(&chain_dir, n)` appends one, and `devnet::transact`
writes at the slot of the last record, so a transaction moves no time.
The genesis is at slot 0, the first epoch starts at slot 4 (cutoff 1).
A lone node publishes about `catchup_fallback_ticks +
request_timeout_ticks` (15) slots into its first epoch; a node of a
larger devnet, once a catch-up round with its peers has sufficed. `ctl
wait` waits for a node that does not listen yet; `ctl publish --retry-ms`
tries again at each status change, so a test that ticks never polls.
Every write to the chain takes its lock, `chain.lock`, for as long as a
command reads, builds and writes; a harness that appends ticks from
several threads is ordered by it. `src/cli/devnet.rs` has a
`DevnetCommand` without `Up`; `run_at` takes the wall clock `init` writes
at.

**As built** (`deviations.md`, WP30; ADR 0061, "As built by WP30"): the
harness writes through `devnet::tick` and `devnet::transact`, and a node
counts once its first status is read (W30-1); thirteen scenarios, the
three recovery ones left to WP36 and `koios_configuration` not built
(W30-2); the gate scenario publishes through a node that can number its
stream (W30-3); two devnets differ only in their deployment (W30-4);
`devnet up` as W30-5; the file runs in about 9 s (W30-6).

**Note (from WP16)**: for `degraded_hold`. While `chain.log` is renamed
away every question to the chain is `ChainError::Io` of kind `NotFound`, and
no append creates a new log (`deviations.md`, W16-7). A reader that finds
the log shorter than it last read it answers `ChainError::Malformed` for as
long as it is, so the harness puts back the file it took away and not a
shorter copy made earlier.

- [x] T108 [US6] Tests first (separate processes, chain-log clock, no sleeps),
      failing for the right reason before T109: five processes form the full
      mesh; a message published through one node's local interface is
      delivered by all with a verified signature; epoch rotation; a late
      joiner participates from the next epoch; retirement; a policy change
      revokes a publisher at the tip and the publisher stays revoked when
      re-added; topic end; a killed and restarted node re-forms its links and
      receives new messages; two devnets on one machine form no session with
      each other. Acceptance: the suite completes within 40 s.
- [x] T109 [US6] Implement. Scope: DESIGN 16.4; App E 2.9 and the non-recovery
      scenarios of its section 4; `src/devnet/supervisor.rs`. Adds the tokio
      feature `process`. Files: `Cargo.toml`, `tests/common/procnet.rs`,
      `tests/devnet_process.rs`, `src/devnet/supervisor.rs`,
      `src/cli/devnet.rs`.
- [x] T110 [US6] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: not touched. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.

---

## WP31 — Stream tracker, chain checks, gap reporting

**Story**: US7 · **Depends on**: WP15 · **Size**: M · **ADR**: none (0058)

**What the earlier packages left for this one, and where it went**:

- *From WP14.* `recovery::on_tick` is called after `advance` in
  `handle_slot_tick`, with the slot the engine holds. `on_epoch_installed`
  is called from `advance`, after the install and after the check that
  stops a node whose epoch has already ended: `advance` discards the
  install's dial pass in that case, and what the install did to the
  node's streams the application is told all the same. It takes the index
  installed; the one before has no reader yet (`deviations.md`, W31-6).
- *From WP15.* `recovery::on_authorisation_changed` is called from
  `handle_tip_view` when the narrowings held for the current epoch differ
  from those held before the view, and from `on_epoch_installed`.
- *From WP09.* The five limits of the earlier acceptance point are closed
  (`deviations.md`, W09-9 and W31-1 to W31-4). The tests named
  `until_positions_are_tracked_` are turned round and renamed; the tests
  of `state::tests::cip_message` that asserted "delivered and not
  forwarded" assert "delivered and forwarded once, then dropped".
  Forwarding follows every acceptance, and the events
  `publication_not_sent` and `message_not_forwarded` went with the
  condition. `a_message_no_node_records_does_not_circulate` passes with
  the message crossing the mesh once.

**What remains bounded, stated once** (`deviations.md`, W31-3 and W31-4):
the hashes accepted at a position are remembered without a body for
sixteen positions of a stream; beyond that, and for a position whose body
a byte bound took after the store had recorded it, the node knows that
the position is accepted and refuses every further content for it, the
second of a pair among them. A stream is no longer tracked once it made
room for another, or once its topic has stayed ended for the node beyond
the retention of what was accepted on it, and a message of it that
arrives later is the first of a new stream.

**After the review** (`analysis.md`, addendum 25, F141 to F154;
`deviations.md`, W31-2, W31-3, W31-5, W31-6, W31-9, W31-12, W31-13):
a topic that ends for the node keeps the tracks of its streams through
their retention, so a topic that comes back is not met anew; a fill
gives no position up, and one that would split a range of a stream at
its limit is refused (`DropCause::GapLimit`); a message at or below the
head of its stream leaves half the allowance to what is above it; the
stream of the node's own key is not held to the limit on streams; a
track that goes is logged. Deferred: a copy of a message whose body is
not held costs a signature verification (F153, W31-13). 66 tests in
`src/recovery/tracker.rs`, 43 in `src/state/tests/cip_recovery.rs`; 1713
in the library.

- [x] T111 [US7] Tests first, failing for the right reason before T112:
      property: tracker invariants under random sequences; the grace period;
      `Detected`, `Updated`, `Finalised`; the horizon example of App D 2.5; a
      message for a given-up position is delivered once with `late: true`, a
      settled one is dropped, the bounded record forgets its lowest range; the
      chain vectors `m0` to `m3` with the fork; an empty rate bucket drops and
      the message is accepted later; evidence map pruning and cap; an
      authorisation change parks gaps, keeps bodies, stops forwarding; bodies
      of an ended topic stay until expiry; property: every accepted message is
      notified exactly once.
      Added after the review of WP09 (`analysis.md`, F74 to F76), by turning
      round the tests of W09-9: a message replayed below the
      lowest held sequence number of a stream at its bound is dropped and
      not delivered a second time; a third content for a slot whose two
      bodies a byte bound evicted is refused, and a second one there is
      reported against the first; no message is notified twice across a
      store that overflows (the property above, run with streams at their
      bound and bodies larger than a share); between four nodes that are
      all linked, a message none of them records stops.
      Added after the check of the WP09 fixes (`analysis.md`, F81 to F85),
      by turning round the tests of limits 3 to 5 of W09-9: a
      message every node accepted and whose body the topic's share took
      is dropped at the node it is replayed to, in the epoch it left in
      and in a later one, and crosses no link; a third content for a slot
      the topic's share emptied is refused; a new message that the share
      evicts in its own insertion is forwarded once by each of four nodes
      that are all linked (copies per round 1, 3, 6, four deliveries) and
      its returning copies are dropped, for a peer's delivery and for a
      publication of the node's own, whichever publisher key is the
      lowest; the same mesh after the track of that stream was removed
      for the limit on streams per topic: the message does not circulate.
      Done: 60 tests in `src/recovery/tracker.rs` (the invariants under
      random sequences among them), 16 in `src/recovery/chain.rs`, 31 in
      `src/state/tests/cip_recovery.rs` through `apply`, and the tests of
      W09-9 turned round in `src/state/tests/cip_message.rs` (53 as
      before). What failed before the implementation, the ten single
      changes that each fail a test, and the tests beyond this list are in
      `deviations.md`, W31-11.
- [x] T112 [US7] Implement. Scope: DESIGN 14.1 (rate bucket, evidence
      pruning), 14.2, 14.3 (acceptance in full, `ChainCheck`, `on_tick`),
      14.4; App D 2.5, 2.6 and the `accept`, `on_tick`, `on_epoch_installed`
      and `on_authorisation_changed` algorithms of its section 3. Files:
      `src/recovery/{tracker,chain,mod,types}.rs`, `src/state/recovery.rs`,
      `src/state/epoch.rs`, `src/state/tests/cip_recovery.rs`.
      Found, each with its reason in `deviations.md`, WP31: which stream
      makes room for a new one is narrower than appendix D 3.2 has it
      (W31-2); the record of conflicting pairs also holds a first content
      the store did not record, and a second content there stays out of
      the store (W31-3); three cases in which a node no longer knows what
      it accepted (W31-4); the tracker's types without the fields of the
      requests (W31-5); `on_epoch_installed` takes the index installed and
      is called from `advance` (W31-6); the order of the notifications
      follows DESIGN 14.3 (W31-8). Files beyond the plan's list: W31-10.
      No dependency, `Cargo.lock` unchanged.
- [x] T113 [US7] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: the record path, behind
      `state.recovery.is_some()`. Record any correction to the design in this
      package's ADR, or in `deviations.md` if it has none; `git status` clean.
      Done: all three pass at each of the package's commits; 1695 tests in
      the library with all features (1588 before), and the six pin tests
      with their recorded digests.

---

## WP32 — Recovery wire bodies and serving

**Story**: US7 · **Depends on**: WP19, WP31 · **Size**: M · **ADR**: none
(0055, 0059)

- [x] T114 [US7] Tests first, failing for the right reason before T115: the
      body vectors of App D 2.7, with the two response vectors re-pinned using
      real signatures; limits enforced before allocation; property round
      trips; `serve_range` exactly (consecutive, parent-linked run; conflicts;
      `Complete`, `Partial`, `Empty`, `Busy`); `serve_heads` paging; requests
      refused from an unlinked peer, for another epoch, for an unsubscribed
      topic; budgets per peer and global; admitted peers that exhaust their
      half leave a self-selected peer's allowance intact; a revoked
      publisher's stream is answered `Empty`.
      Done: 36 tests in `src/recovery/wire.rs` (the vectors, the limits,
      three properties), 9 more in `src/wire/convert.rs`, 8 more in
      `tests/wire_allocation.rs`, 50 in `src/recovery/serve.rs` (four
      properties) and 20 in `src/state/tests/cip_serving.rs` through
      `apply`. The tests of the bodies came first: 31 of 35 failed against
      bodies that do nothing. The tests of serving were written after its
      code, against this task's rule; what shows that they can fail is the
      list of single changes in `deviations.md`, W32-8.
- [x] T115 [US7] Implement. Scope: DESIGN 12 (kinds 2 to 5), 14.5, 14.8, 6.1
      (`Message::Recovery`); App D 2.7, 2.9. Files:
      `src/recovery/{wire,serve,mod}.rs`, `src/wire/{mod,convert}.rs`,
      `src/message.rs`, `src/state/recovery.rs`, `src/state.rs`.
      Done. The bodies are recorded under ADR 0055. Found, each with its
      reason in `deviations.md`, WP32: the bodies under the one codec and
      what its decoder enforces (W32-1); the node's allowance as two halves
      that are kept apart, refilled when drawn on (W32-3); the class of a
      peer read from the handshake's selections (W32-4); the checks of a
      request, with the subscription checked and no strike for a malformed
      range (W32-5); a full page of heads is partial only if a publisher is
      left (W32-6). Files beyond the plan's list: W32-7. No dependency,
      `Cargo.lock` unchanged.
- [x] T116 [US7] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: one `Message` variant, dropped
      by a prototype state. Record any correction to the design in this
      package's ADR, or in `deviations.md` if it has none; `git status` clean.
      Done: all three pass at each of the package's commits; 1831 tests in
      the library with all features (1713 before), 20 in the allocation
      test (12), and the six pin tests with their recorded digests. A
      prototype state drops the variant as `recovery_disabled` and sends
      nothing (`a_node_in_the_prototype_profile_drops_the_exchange`).
      After the review (`analysis.md`, addendum 27; `deviations.md`,
      W32-9): all three pass at each of its commits; 1845 tests in the
      library (1831), 21 in the allocation test (20), and the six pin
      tests with their recorded digests.
      After the check of the fixes (addendum 28): all three pass at each
      of its commits; 1846 tests in the library (1845).

---

## WP33 — Catch-up and the publisher cursor

**Story**: US7 · **Depends on**: WP26, WP32 · **Size**: M · **ADR**: 0059

**Note (from WP26)**: the cursor exists in its first form
(`Recovery::cursors`, `next_publication`, `note_publication` in
`src/recovery/mod.rs`; `deviations.md`, W26-4). It is kept for the
streams of the keys the node signs with, moves when the acceptance point
accepts a publication made at the node under such a key, by either
request, and holds the hash beside the sequence number. Three things are
left to this package. The gate: a node that restarts and publishes
before it has asked its peers begins a stream again at sequence 0;
`CatchUpPending` is answered today only for a tracked stream whose head
message the node no longer knows by its hash. A head above the cursor
blocks (after the review of WP26, `analysis.md`, F170): when the node
has accepted a message under its own key above its last publication,
`next_publication` answers `OwnEquivocation` and the node signs nothing,
where DESIGN 14.6 has the cursor "used as is" and the first form
numbered over the message. The block lasts until the application hands
in a signed message that continues the stream, or the node restarts
without its cursor; which message the node continues from by itself is
this package's to decide, and with a cursor read from a file (WP35) the
same block can meet a node at start, when the catch-up brings a head
above it. And a stream the node has a cursor for is one whose head the
catch-up may learn to be further on than the cursor; `note_publication`
moves the cursor forward only for publications, so the catch-up needs
its own way to set it. The track of a stream with a cursor is kept
through a topic's end (`Recovery::end_topic`, F172), so a stream the
node numbers is always one it tracks.

**Note (from the review of WP32)**: what a responder sends differs from
appendix D 2.9 and 3.5 in three places the requester has to follow
(`deviations.md`, W32-1, W32-5, W32-6). A partial page of heads names
the last publisher the responder looked at, which is at or above the
last publisher of the page and not always equal to it, and the page may
hold no head at all: check C6 is "`next` is at or above the last
group's publisher and above the request's `after`". A responder looks at
256 streams for one request, so a topic of which it holds many streams
it does not serve takes a page for every 256; `catchup_max_pages` has
to allow for that. A peer is told `Busy` once in a tick: of two requests
at one peer that the peer's allowance does not cover, one is answered
`Busy` and the other is not answered, so a `Busy` from a peer says of
every request pending at that peer what it says of its own. Checks C1
and V1 (an empty or busy response carries no message) are the codec's
now and cannot fail for a response that came over a session.
What a partial page names may be the key of a publisher the responder
does not serve; ADR 0059 has to record that serving discloses it
(`deviations.md`, W32-6).

- [x] T117 [US7] Tests first (through `apply`, several states exchanging
      effects), failing for the right reason before T118: a round starts at
      every install; the peer order differs between secrets and is stable for
      one; the first page starts just below the node's own key; `Busy` re-asks
      the same peer after the refill and is not counted; fallback up to six
      peers; `CatchUpCompleted` counts; heads go through the whole message
      path (an unauthorised head is dropped, a forged one strikes the peer);
      the publication gate: known cursor; pending until a round is answered;
      no answering peer keeps `CatchUpPending`; `fresh_start` gives sequence
      0; a known head gives head plus one with its hash as parent; two heads
      give `OwnEquivocation`; a state restarted without a cursor learns its
      own head and continues the sequence.
      Done, and not in the order this task names: the tests were written
      after the code (`deviations.md`, W33-14). Every item has its test in
      `src/state/tests/cip_catch_up.rs` (44 tests; the last item between
      two states that ask each other), with 11 more beside
      `src/recovery/requester.rs` and 3 beside the selection policy. What
      shows that they can fail is the table of 35 single changes to the
      code in W33-14, each of which fails the tests it names.
      After the review (`analysis.md`, addendum 31, F186–F203): the
      table did not hold. The test of the known cursor could not fail
      and eight behaviours had no test (F191, F193, F194); eighteen
      tests are added, written before the code was changed, ten of them
      seen to fail for the defect they hold and eight shown to fail
      under a single change (`deviations.md`, W33-15 and W33-19). That
      the first tests came after the code is in ADR 0059 now (F195) and
      is the owner's to take or not.
      After the check of the fixes (addendum 32, F204–F210): fourteen
      tests are added and the one that could not fail is removed; six
      were written before the code was changed and seen to fail, and
      each of the fourteen fails under a single change (W33-22).
- [x] T118 [US7] Implement. Scope: DESIGN 14.6; App D 2.8 and the catch-up
      algorithm of its section 3. Files: `src/recovery/{requester,mod}.rs`,
      `src/state/recovery.rs`, `src/state/publish.rs`,
      `docs/decisions/0059-catch-up-range-recovery-serving-persistence.md`.
      Done. Found, each with its reason in `deviations.md`, WP33: the
      secret reaches a round through the selection policy (W33-2); the
      tick asks, and the node's own selections come first (W33-3); "the
      first round" is every round until one was answered, and the walk
      comes round (W33-4); what `Busy` leaves open, with one tick more
      than the refill of the cost (W33-5); a peer whose pages ran out has
      not answered, and `catchup_max_pages` stays 256 (W33-6); a timeout
      fails a peer for its round and nothing more (W33-7); check C6, no
      strike for a response nobody asked for, and no report of a response
      that is refused (W33-8); a forged head gives up every link with its
      peer on the topic (W33-9); a round nobody answered is begun again
      after `retry_ticks` (W33-10); `fresh_start` is read once a round has
      ended, and a cursor that is behind follows the head an answered
      round found, which ends the block of F170 (W33-11). Files beyond the
      plan's list: W33-1; what changed in the tests of other packages:
      W33-13. No dependency, `Cargo.lock` unchanged.
      After the review: a busy peer is asked again two ticks later, is
      given up for nine `Busy` in a row and not in a round, and is not
      counted as asked if it said nothing else (W33-5); the request for
      the second stretch is no further page, and what bounds an
      answerable topic is the serving allowance (W33-6); a response is
      taken only from a peer that still holds its link (W33-9); a round
      that turned to nobody is begun again when a peer is there
      (W33-10); the gate opens when a round has sufficed: with
      `catchup_peers` answers, or with one when every peer the round
      turned to was heard, which can be before the round ends and is not
      the case beside a peer that was never heard (W33-11); three
      records in the operator's log (W33-18). Five things for the owner:
      W33-16. Not built: W33-17.
      After the check of the fixes (W33-20): a round suffices only if
      the node's own selections stand behind it, so the answers of
      peers the node did not select open the gate neither beside a
      selected peer that was never heard nor alone; a page is asked
      ahead at every further key the node signs with; a walk has a
      time; a round turns to twice `catchup_peers_max` peers at most;
      the wait for a busy peer is two ticks at the least. Six things
      for the owner: W33-21.
- [x] T119 [US7] Write ADR 0059 (Catch-up, range recovery, serving budgets and
      persistence) in
      `docs/decisions/0059-catch-up-range-recovery-serving-persistence.md`, in
      the existing ADR format, with the decision summarised in DESIGN 19, and
      add it to `docs/decisions/README.md`. Done: the record also takes up
      what WP32 left for it (the two halves of the allowance, what serving
      discloses, the pages a round may take), and says what WP34 and WP35
      build under it and find in the requester.
      After the review: amended for the wait, the count of `Busy`, what
      bounds an answerable topic, when a peer is heard and a round
      suffices, the round that asked nobody, and the response of a peer
      without a link; its consequences record that the tests came after
      the code, and what is left to an adversary.
      After the check of the fixes: amended for the selections behind a
      round, the pages asked ahead, the time of a walk and the peers a
      round turns to; two alternatives are rewritten, one is built and
      gone from the list, and four are added.
- [x] T120 [US7] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: CIP-only code. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.
      Done: all three pass at each of the package's commits; 2046 tests in
      the library with all features (1988 before), and the six pin tests
      with their recorded digests. A prototype state has no recovery state,
      asks nobody and drops a response as `recovery_disabled`
      (`a_prototype_state_takes_no_response`).
      After the review (addendum 31): all three pass at each of its
      commits; 2064 tests in the library (2046), and the six pin tests
      with their recorded digests.
      After the check of the fixes (addendum 32): all three pass at
      each of its commits; 2077 tests in the library (2064), and the
      six pin tests with their recorded digests.

---

## WP34 — Range recovery

**Story**: US7 · **Depends on**: WP33 · **Size**: M · **ADR**: none (0059)

**Note (from WP21)**: DESIGN 7.4 has the session-loss handler tell recovery
(`on_peer_disconnected`, 14.7). It does not yet (`deviations.md`, W21-3):
`handle_peer_disconnected` in `src/state/link.rs` drops the links with the
peer and returns no effects, and nothing named `on_peer_disconnected`
exists. This package adds that function and the call to it from the
handler, so `src/state/link.rs` joins the files of T122, which the plan's
list for the package does not have. The test "a disconnect fails pending
requests without exclusion" is the one to drive through `apply` with
`Event::PeerDisconnected`.

**Note (from WP33)**: the requester exists, for the catch-up rounds
alone (`src/recovery/requester.rs`; ADR 0059; `deviations.md`, WP33),
and this package finds five things in it. `on_peer_disconnected` is
there and is called from `handle_peer_disconnected`: it fails what a
round asked the peer, without a strike, and has the ranges to add. The
catch-up rounds know no exclusion: a request that timed out fails its
peer for the round, and whether a peer this package excludes is also
kept out of a round is this package's to say (W33-7).
`max_inflight_total` is not held against the requests of a round, and
`max_inflight_per_peer` is, over all topics (`Requester::pending_at`);
whether a peer's requests of both kinds are counted together is this
package's to say when it keeps the ranges' requests. A
response the checks refuse strikes its peer and is dropped as
`malformed_response`, and is not reported; the report DESIGN 14.7 asks
for is a meaning of `Effect::Misbehaved` this package introduces, for
both kinds of response (W33-8). A response that answers no pending
request of its peer is dropped and strikes nobody, where DESIGN 14.7
lists "an unknown or reused request id" among what strikes: a response
that comes a tick after its request's time is one, and this package
decides for the range response with that before it. A range response is
dropped as unsolicited until this package asks for ranges. `Busy` is
handled for a round as W33-5 says (the wait, the eight attempts); the
ranges have their own rule in DESIGN 14.7.

**Note (from the review of WP33)**: four things in the requester read
differently now (`analysis.md`, addendum 31; `deviations.md`, W33-15).
The wait before a busy peer is asked again is two ticks more than the
time for the cost and not one: a peer says `Busy` once in a tick and
nothing more in it, and the two clocks are not in step, which holds for
a range request sent again as well (W33-5). A catch-up response is
taken only from a peer the node still holds a link with on the topic,
and is dropped as `not_linked` otherwise; a range response wants the
same check (W33-9). A round's failures carry their reason
(`Requester::failed` with a `Lapse`), and the state's transitions write
them to the operator's log after every call that reaches the rounds
(`log_lapses`, W33-18): the ranges' failures belong there too. And a
look at a round returns two things, that it has sufficed and that it
ended (`Settled`); only the first moves the node's record of its own
streams.

**Note (from the check of the WP33 fixes)**: three more
(`analysis.md`, addendum 32; `deviations.md`, W33-20). A round suffices
only with the word of the peers the node selected itself, and the
requester keeps for each peer it turned to whether the node selected it
(`Asked::selected`). A peer's walk has a time of its own beside the
time of each request (`AskLimits::walk_ticks`, `Lapse::WalkedTooLong`);
whether a peer that was cut is excluded like one that timed out is this
package's to say with W33-7. And the wait before a busy peer is asked
again is never less than two ticks, whatever `request_timeout_ticks`
is, which holds for a range request sent again as well.

**Note (from the review of WP31)**: two rules of the acceptance point
bear on a recovered run (`deviations.md`, W31-5 and W31-9). A message
strictly inside a missing range of a stream that has
`max_gaps_per_stream` ranges is refused (`GapLimit`), so a run for such
a stream is applied from an end of the range it lies in, the last
message first for the highest chunk, or its first message is refused
and the rest with it. And a recovered message is for a gap the
application was told of or for a position given up, so it is accepted
only while half the stream's allowance is left after it: a refusal as
`RateLimited` is a reason to ask again later, not a strike. The property
of T121 holds for a stream that is not publishing at the full rate of
its allowance meanwhile.

- [x] T121 [US7] Tests first, failing for the right reason before T122: a gap
      filled from one peer; chunks of 64; at most eight requests in flight and
      two per peer; three peers asked without progress give one report, the
      range is parked and retried with a fresh pass; the hint is asked once; a
      timeout excludes with doubling and a valid answer clears it; a
      disconnect fails pending requests without exclusion; each kind of
      structurally invalid response strikes and is reported; property: with
      one honest linked peer holding the range and the others silent, empty or
      busy in any pattern, the range is filled within a bounded number of
      ticks.
      Done, and **not first**: the tests were written after the code they
      hold, which breaks rule 2 and cannot be undone (`deviations.md`,
      W34-16; put to the owner, W34-15). Every item has its test, in
      `src/state/tests/cip_range_recovery.rs` (new; `cip_recovery.rs`
      keeps the tracker's behaviour), through `apply`: the gap filled
      between two states, the rest against scripted peers, the property
      against one honest state and up to five peers that are silent,
      empty or busy in a repeating pattern. Beside them: tests of
      `check_run`, of the hunts and of the exclusion in `requester.rs`,
      among them a property that what `serve_range` serves passes
      `check_run`, and three tests in `tracker.rs`. Fifty-one single
      changes to the code each fail a named test (W34-16).
      After the review (addendum 33, F211–F224): the table had a row
      that did not fail in the form the review ran, and ten behaviours
      no test held. Twenty-one tests are added (fifteen through `apply`,
      six beside the requester), one of `tracker.rs` is replaced, and
      the disconnect test and the property are changed so that the
      first holds "without exclusion" and the second moves the honest
      peer; W34-18 has the single change each fails under and which of
      them failed against the code as the review found it.
      After the check of the review's fixes (addendum 50, F300–F304):
      twelve tests are added, four through `apply` and eight beside the
      requester, and seven are changed that had a pass end with every
      linked peer asked within the first fifteen ticks of an epoch.
      Three, for F301 and F304, were written before the code was
      changed and seen to fail against it; W34-20 has that, and the
      single change each of the twelve fails under.
      After the review of that check (addendum 51, F305–F314): ten
      tests are added, three through `apply` (one a property over
      peers that hand a range over a message at a time) and seven
      beside the requester, and three are changed: the property has an
      honest peer that answers in parts, with its bound; the test
      behind five silent peers holds that bound; and the count of
      looks behind 65,536 streams is measured. Nine were written
      before the code was changed, and five of them were seen to fail
      against it; the tenth was written after, when a single change
      was found to fail no test. W34-22 has that, and the single
      change each fails under.
      After the check of those fixes (addendum 52, F315–F318): twelve
      tests are added, three through `apply` and nine beside the
      requester, one of which takes the place of a test that held the
      rule the check found wrong; the two properties are changed, so
      that the honest peer of the first answers with parts and whole
      answers in turn and the holder of the second is kept at its
      limit of requests in half of its cases. Ten were written before
      the code was changed, and six of them were seen to fail against
      it; two were written after. W34-24 has that, and the single
      change each fails under.
- [x] T122 [US7] Implement. Scope: DESIGN 14.7; the scheduling, range-response
      and timeout algorithms of App D section 3. Files:
      `src/recovery/requester.rs`, `src/state/recovery.rs`,
      `src/state/tests/cip_recovery.rs`.
      Done, in those two source files and seven more (W34-1). Where the
      built behaviour differs from the appendix or decides what DESIGN
      leaves open: the record of a range's requests is the requester's
      (W34-2); the ranges by age, looked at on the tick and after an
      answer (W34-3); the hint, the peer that brought progress, the
      turns, and both kinds of request counted at a peer (W34-4); a
      range waits and is not rested while a peer is left that cannot be
      asked now, and `Busy` is no answer (W34-5); the exclusion is for
      range requests and not for the rounds (W34-6); a late or unknown
      id strikes nobody (W34-8); a structurally invalid response of
      either kind strikes and is reported as a third meaning of
      `Effect::Misbehaved`, which the executor logs and does not hand to
      the network (W34-9); a run is applied from an end of its range and
      a refusal for the allowance asks again later (W34-10, W34-11, the
      note from the review of WP31); one `GapUpdated` per range and
      response (W34-12). ADR 0059 is amended. Nine things for the owner:
      W34-15.
      After the review (W34-17): the streams take turns and age orders
      the ranges of one stream, where DESIGN 14.7 has the ranges by age
      (W34-3); a range is not rested for want of a link and `NoPeers`
      is told once the links of an epoch had their time (W34-5); the
      peer that brought a message is asked for the rest only after a
      prompt or a whole answer (W34-4); a look reads the tracks that
      changed and turns to a bounded number of streams (W34-2,
      W34-13); `Busy` is counted in a row, and an install ends the
      hints that wait. Twelve things for the owner: W34-15.
      After the check of the review's fixes (W34-19): a peer that
      brings a part at once is asked for the rest twice in a row, and
      the request after that goes by the turns to another peer
      (W34-4); a pass does not end with every linked peer asked while
      the links of an epoch form (W34-5); a look comes to every stream
      that waits, and what its bound costs is stated with its numbers
      (W34-2). Fourteen things for the owner: W34-15.
      After the review of that check (W34-21): a range keeps the peers
      it was asked of, and its turns come to each peer that can be
      asked before they come to any a second time, wherever the turns
      of the topic are; and a row of parts is two parts longer after
      each request in its stead that came back late (W34-4). The
      fourteen things for the owner stand, two of them reworded (items
      13 and 14).
      After the check of those fixes (W34-23): a whole answer of the
      peer asked first leaves its rows as long as they had become; and
      a peer that lacks nothing but room is asked over
      `max_inflight_per_peer` where the range would otherwise be asked
      of another peer a second time, which DESIGN 14.7 does not
      provide for (W34-4). The fourteen things for the owner stand;
      item 13 has that request over the limit in the place of a
      question that was a defect, and the figures for a long range.
- [x] T123 [US7] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: CIP-only code. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.
      Done: all three pass at each of the package's commits; 2138 tests
      in the library with all features (2077 before), and the six pin
      tests with their recorded digests. A prototype state keeps no
      recovery state, asks for no range and drops a range response as
      `recovery_disabled` (`a_node_in_the_prototype_profile_drops_the_exchange`).
      After the review (addendum 33): all three pass at each of its
      commits; 2159 tests in the library (2138), and the six pin tests
      with their recorded digests.
      After the check of the review's fixes (addendum 50): all three
      pass at each of its commits; 2265 tests in the library (2253,
      with what was merged from the other lane since), and the six pin
      tests with their recorded digests.
      After the review of that check (addendum 51): all three pass at
      each of its commits; 2275 tests in the library (2265), and the
      six pin tests with their recorded digests.
      After the check of those fixes (addendum 52): all three pass at
      each of its commits; 2286 tests in the library (2275), and the
      six pin tests with their recorded digests.

---

## WP35 — Recovery persistence

**Story**: US7 · **Depends on**: WP28, WP33 · **Size**: M · **ADR**: none
(0059)

**Note (from WP28)**: `runtime::start_with` refuses
`recovery.persistence` other than `"off"` with `RuntimeError::Unsupported`
(`deviations.md`, W28-2; F359); this package opens the persistence at
start-up step 4, lifts the refusal, adds `RuntimeError::Persistence`, and
reports `persistence_degraded` through the runtime's `Shell`
(`src/runtime/mod.rs`), which says `false` until then. `StopReason::EventLoopStopped`
(exit 1) is what a failed cursor write gives; `RunningNode::shutdown`
skips nothing the node does not skip itself.

**Note (from WP26)**: the publisher cursor is in memory only, and no
`Persist` effect precedes the sends of a publication (`deviations.md`,
W26-4): the acceptance point calls `Recovery::note_publication`, which
is where the write-ahead write of the cursor belongs, before the
delivery and the sends in the effect order. `NodeParts::persistence`
(App E 2.4) is not built (W26-8). `Node::stopped()` is (after the review
of WP26, F169): it resolves when the loop's task ended by a panic, which
is the one way a loop stops by itself until this package. A loop that
stops because a write failed leaves by a `break`, without a panic, so
this package has the guard the loop's task holds (`EndOfLoop` in
`src/node.rs`) told of that end as well; the guard already answers
every waiting request to publish with `NodeStopped` and refuses later
ones without queueing them.

**Note (from WP16)**: `Durability` is defined in `src/chain/devnet.rs` and
public as `pubsub_node::chain::Durability` (`deviations.md`, W16-8). This
package uses it from there or moves it to where both can reach it.

**Note (from WP33)**: the gate of the node's numbering is built
(`Recovery::next_publication`; `deviations.md`, W33-11). A stream with a
cursor does not wait for a round, so a cursor read from a file has the
node publish at once. When a round on the topic ends with a peer's
answer and the node holds one message under its key above the cursor,
the cursor moves to that message (`Recovery::follow_heads`); until then
the node refuses with `OwnEquivocation`, as F170 has it. `follow_heads`
writes nothing: it is not a publication, and the cursor is written when
the node's next publication is accepted. If this package wants the moved
cursor on disk before that, `follow_heads` is where the effect starts.
What a round said of a topic (`Gate`) is in memory only and is not part
of what this package persists: a restarted node asks again.

**Note (from WP34)**: range recovery is built (`deviations.md`, WP34).
What the node is doing about a missing range, whom it asked, how its
pass stands, which peers it leaves alone, is the requester's and in
memory only (W34-2): a restored range is asked for as one nobody was
asked for. One thing of it is in the track: `MissingRange::parked`
carries `NoPeerHadIt` or `NoPeers` while the last pass for the range
failed (W34-13), beside `PublisherNotAcceptable` for a range that is
set aside. The first two are said of the links of an epoch and an epoch
install takes them back; a snapshot that carries them should not bring
them back after a restart.

**Note (from the review of WP34)**: the requester learns of a range
through the streams the tracks name as changed (`Tracks::take_changed`;
`deviations.md`, W34-13), and no longer by reading every track. A track
that is restored with a missing range is named when it is put in
(`Tracks::insert`); a restore that writes tracks another way has to
name them, or their ranges are not asked for until something else
changes them.

- [x] T124 [US7] Tests first, failing for the right reason before T125: the
      48-byte cursor vector; a torn segment tail is truncated; a corrupt
      tracker file is set aside, a corrupt cursor file is an error; another
      deployment's state is refused; the cursor write precedes the sends in
      the effect order, and with a persistence that fails the loop stops and
      nothing is sent; property: snapshot then restore yields the same tracker
      and cursors; `DropBodiesBefore`; the evidence log rotates at its cap and
      holds one record per stream per epoch.
- [x] T125 [US7] Implement. Scope: DESIGN 14.9, 6.3 (`Effect::Persist`),
      `CipParts.restored`, `NodeParts.persistence`; App D 2.10 and the restore
      algorithm. Files: `src/recovery/persist.rs`, `src/state/recovery.rs`,
      `src/state.rs`, `src/node.rs`, `src/runtime/mod.rs`,
      `src/experiments/driver.rs`, `tests/recovery_persistence.rs`.
- [x] T126 [US7] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: one `Effect` variant with a
      no-op driver arm. Record any correction to the design in this package's
      ADR, or in `deviations.md` if it has none; `git status` clean.
      Done (`deviations.md`, WP35; `analysis.md`, addenda 60 and 61):
      all three pass at each commit of the package; 2,957 tests, the six
      pin tests with their recorded digests.

---

## WP36 — Recovery process scenarios and control queries

**Story**: US7 · **Depends on**: WP30, WP34, WP35 · **Size**: S · **ADR**:
none

**Note**: the 40 s bound is measured again and recorded, as in WP30
(`analysis.md`, C1).

**Note (from WP30)**: the harness the recovery scenarios run on
(`tests/common/procnet.rs`; `deviations.md`, W30-1 to W30-4). `kill(i)`
SIGKILLs and reaps a node and leaves its data directory; `start(i)`
starts it again on a new port and registers that endpoint; within the
same epoch the restarted node's links re-form (`kill_and_restart`),
which does not tell whether its peers dialled the new address or it
dialled them. `publish` and `Recorder::until`/`message` move the chain-log
clock a slot after 100 ms of nothing changing; `message_in_place` and
`await_status(.., false, ..)` move none. A node none of whose own picks
answered stays `catch_up_pending` (W30-3): with few nodes and no ghosts
every pick is a running node. `revocation_at_tip`'s part with node 2
killed before the revocation and restarted after it is this package's
(W30-2). The 40 s bound was 8.6 to 8.9 s for thirteen scenarios.

**Note (from WP34)**: three things the scenarios of T127 meet
(`deviations.md`, WP34). A gap is asked for at the tick after it is
declared, and a gap revealed by a live message is declared after
`gap_grace_ticks`; the peer whose delivery revealed it is asked first.
The messages of a recovered run are delivered from the highest sequence
number down for the most part, each marked late, and the application is
told once per response what became of the gap (W34-10, W34-12). And an
entry of the `gaps` query says in `unrecoverable` how the last pass of
requests for a range ended while the node is still asking for it
(`NoPeerHadIt`, `NoPeers`), beside the reason of a range it is not
asking for (W34-5, W34-13).

**Note (from the review of WP34)**: two of these read differently now
(`analysis.md`, addendum 33). A node that holds no link on a topic says
`NoPeers` of a range once `catchup_fallback_ticks` and
`request_timeout_ticks` have passed since the install, fifteen ticks
under the defaults, and asks at the first tick it holds a link; a
scenario that waits for `NoPeers` waits that long. And the ranges of
several streams are asked for in turns, one request for each stream,
so a scenario with gaps on more than one stream does not see them
asked for in the order they went missing (W34-3).

**Note (from the check of the WP34 fixes)**: one more
(`analysis.md`, addendum 50; `deviations.md`, W34-5). A node says
`NoPeerHadIt` of a range on the word of every peer it holds a link
with, where they are three or fewer, only once
`catchup_fallback_ticks` and `request_timeout_ticks` have passed since
the install, fifteen ticks under the defaults: until then the range
waits for another link, and a scenario with two nodes that waits for
`NoPeerHadIt` waits that long. A peer whose link forms within that
time is asked at the next tick.

**Note (from WP27)**: the three queries answer in full already
(`deviations.md`, W27-3, W27-4): `gaps` from the tracker's entries,
`equivocation` with the two signed messages the store holds at one
sequence number, and `messages` as a page of at most 64 messages and
1 MiB of payload with `next`, the sequence number to ask from for the
rest. They are held by tests in one process
(`src/state/tests/cip_queries.rs`, `tests/control_interface.rs`). What
this package adds is its scenarios across processes and whatever they
show to be missing; a scenario that reads a long range follows `next`.

**Note (from WP35)**: persistence is built (`deviations.md`, WP35). A
node with `persistence` other than `"off"` keeps its state in
`<data_dir>/recovery` and, restarted on it, goes on from its cursor at
once, without waiting for a round (W33-11); a restarted node that keeps
nothing waits for a round to suffice. A node with `persistence = "off"`
does not start where an earlier run kept a cursor
(`RuntimeError::StaleRecovery`, exit 2; W35-8), so a scenario that
restarts a node without persistence after one with it gives it a fresh
data directory or moves `recovery` away. The tracker is written every
`snapshot_interval_ticks` (30), at each install and at shutdown: a node
killed rather than stopped can be told again of what it accepted since
the last snapshot, and a scenario that kills a node asserts no more than
that. `tests/runtime_start.rs` has a restart on one host in one process
(`a_node_restarted_on_its_data_directory_goes_on_with_its_stream`), whose
peer could also have told the node its place; the process scenario of
T127 is where a publisher restarts with no peer that holds its head.

**As built** (`deviations.md`, WP36): seven scenarios (W36-1); a
publication made while its publisher holds no link reaches its peers
with the next message or a round of theirs (W36-2); `ctl messages` and
`ctl equivocation` are added (W36-3); the twenty scenarios run in about
11 s (W36-4).

- [x] T127 [US7] Tests first (separate processes), failing for the right
      reason before T128: a node that was down during publications reports the
      gap and fills it after restart; a restarted publisher continues its
      sequence with persistence, and after catch-up without it; two
      conflicting signed messages submitted at two nodes are both delivered
      everywhere and the evidence is returned by `equivocation`; `messages`
      returns a retained range; the whole process suite still completes within
      40 s.
- [x] T128 [US7] Implement. Scope: DESIGN 15.4 (`gaps`, `equivocation`,
      `messages`), 16.4; the recovery scenarios of App E section 4. Files:
      `src/control/{mod,server,client}.rs`, `src/cli/ctl.rs`,
      `tests/devnet_process.rs`, `tests/control_interface.rs`.
- [x] T129 [US7] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: not touched. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.

---

## WP37 — Indexer-backed reader

**Story**: US8 · **Depends on**: WP13 · **Size**: M · **ADR**: none (amends
0054 with the verified endpoint list)

**Note**: `plutus_data::decode` bounds nesting and the number of values, not
the length of its input. The response reader bounds the size of an inline
datum before it becomes a `TxOutput::inline_datum` (`deviations.md`, W10-3).
One decoded datum holds about 128 bytes for each byte of a small input, and
up to 12.8 MB and its byte strings whatever its length; the bound, and how
many datums are decoded at once, are sized from that.

**Note (from WP13)**: the reader's rules take three things from a source on
trust (ADR 0054, "The source"). `ChainTx::inputs` is every ordinary
spending input of the transaction and no reference or collateral input: the
topic identifier is derived from the smallest of them, and an entry is spent
only by one of them. `ChainTx::required_signers` is the transaction body's
required-signers field, not the keys that happened to witness it: a node
registration counts only with its operator's key hash there. Only
transactions the ledger applied in full are returned: one that failed its
scripts spends its collateral and creates none of its outputs. The first
step of T131 checks that the Koios responses give each of the three. A
transaction's `tx_index` is the ledger's index of it in its block; the
index asks only that positions increase along the chain (ADR 0054,
difference 18).

**Note (from WP17)**: the follower holds a source to the chain's order and
refuses an answer that breaks it, as a source that did not answer
(`deviations.md`, W17-5): `block_at(h)` answers a block of height `h`; the
slot of a later block is not below that of an earlier one;
`transactions(watched, after, upto)` answers only transactions of blocks
above `after` up to `upto`, in the chain's order, each with the slot of
its block. The follower asks for `block_at(upto)` before the range, so a
reader that pages has to answer for the chain up to that block and not
for a tip that moved meanwhile. It also asks `block_at` of its horizon at
every poll, to see whether that block is still on the chain; a height
above the tip is `Unavailable`, and a tip below the horizon is taken as a
deep rollback (W17-8). The first poll asks for the range from height 0 to
the horizon in one call, and again after every deep rollback: how the
reader bounds what it holds for one such answer is this package's (W17-3,
"Left open"). The same range is asked for twice when it names the
registries (W17-4), with one and then three credentials.

- [x] T130 [US8] Tests first (feature `indexer`; a stub HTTP server on a
      loopback port serving fixtures), failing for the right reason before
      T131: tip, block at a height, genesis to `ClockAnchor`; transactions
      paged and ordered by height then index; inline datum bytes; required
      signers; the ledger nonce; malformed, oversize and error responses map
      to `Malformed` or `Unavailable`; the URL policy; the bearer token
      header; the same registry history served by the stub and by
      `MemoryChain` gives the same snapshot digest.
- [x] T131 [US8] Implement. Scope: DESIGN 11.8, 18; App B 2.8. First step,
      before any code: check each endpoint and field of DESIGN 11.8 against
      the Koios API documentation, correct the table and the fixtures, and
      check that `ureq` with `tls` builds; record the outcome in ADR 0054.
      Files: `Cargo.toml`, `Cargo.lock`, `src/chain/koios.rs`,
      `src/chain/mod.rs`, `tests/fixtures/koios/*.json`,
      `tests/koios_reader.rs`, `docs/decisions/0054-…md`.
- [x] T132 [US8] Amend ADR 0054 with the verified endpoint list, the corrected
      field table and the outcome of the TLS build check.
- [x] T133 [US8] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: behind a feature that is off by
      default. Record any correction to the design in this package's ADR, or
      in `deviations.md` if it has none; `git status` clean.
- [ ] T133a [US8] Confirm the reader against a Koios instance, the first
      step of T131 and the "verified" of T132, which could not be done
      (`deviations.md`, W37-1). It gates the first use on a testnet, and
      WP38's wiring is not accepted before it: confirm each row of the
      table in ADR 0054 against an instance of the network's current
      version, with the column "Not confirmed by anything read" emptied or
      corrected; record the fixtures under `tests/fixtures/koios/` again
      from it; confirm that `tx_cbor` answers the transaction's bytes for
      every transaction from height 0, so that its body hashes to its
      identifier; confirm that the ledger reads an input of indefinite
      length and go through every refusal of the transaction decoder
      against the ledger's decoder (ADR 0054, difference 43). Amend ADR
      0054 with the outcome.

**Note**: as built (ADR 0054, "The indexer reader, as built", differences
23 to 45; `deviations.md`, WP37). **The first step could not be done**: the
Koios documentation is served by the Koios instances, which this machine
cannot reach. The reader is built against the design's table as corrected
from three second-hand sources, and every endpoint and field is marked
unverified in ADR 0054, in the documentation of `src/chain/koios.rs` and in
`tests/fixtures/koios/README.md`. Of the three things a source is trusted
for, none comes from `tx_info`: the inputs, the required signers and
whether the scripts passed are read from the transaction's own bytes
(`tx_cbor`), whose body has to hash to the identifier. T132's "verified
endpoint list" is therefore a list of what is relied on and what each line
rests on. **The first run against an instance has to confirm it and record
the fixtures again**; until then nothing says that a node reads a Cardano
network. T130's order was not kept: the reader was written before its
tests. The tests were shown to fail afterwards, against bodies that
answer nothing and against 95 single changes (ADR 0054, "How the tests
were shown to be able to fail").

---

## WP38 — Ledger-nonce wiring, cross-check, rollback hardening

**Story**: US8 · **Depends on**: WP17, WP28, WP37 · **Size**: M · **ADR**:
0063

**Note (from WP28)**: `runtime::start_with` refuses
`chain.indexer_url_secondary` with `RuntimeError::Unsupported`
(`deviations.md`, W28-2); this package wraps the source in `CrossChecked`
in `chain_parts` (`src/runtime/mod.rs`) and lifts it. The follower gets
`None` for its ledger-nonce source there, and the start-up check of
`min_notice` (T134, T135) belongs in `start_with` after the anchor is
read, where the parameter output is first known.

**Note (from WP37)**: the values a beacon descriptor is compared with are in
`chain::koios::KoiosGenesis`, which `KoiosClient::genesis()` answers and
keeps: the network magic, the system start, the slot length, the length of
a ledger epoch, the security parameter and the active slot coefficient as
an exact fraction (`Fraction::numerator`, `denominator`), so that
`ceil(4·k / f)` is integer arithmetic. The client refuses an instance of
another network magic itself, at its first question. The tip's `epoch_no`
and `epoch_slot`, which appendix B 2.8 compares with the descriptor, are in
`chain::koios::KoiosTip`, which `KoiosClient::ledger_tip()` answers; the
comparison is this package's.
`KoiosClient` is `Clone`, and a clone shares the genesis: one can be the
chain source and another the nonce source. `CrossChecked` compares the full
`transactions` result of two instances; the reader gives a transaction's
inputs and signers in the order of its body and its outputs by index, so
two instances that hold the same chain answer the same value. Every
endpoint the reader uses is unverified (ADR 0054), and T133a, the check
against an instance, comes before this package's wiring is accepted.

**Note (from the review of WP37)**: the follower asks for its ranges in
windows of heights. DESIGN 11.7 step 2 fetches everything from the last
height to the target in one range, from height 0 at the first poll and
after a deep rollback; the indexer reader answers a range with more than
`max_range_txs` transactions, or more than `max_range_bytes` held, with
`ChainError::RangeTooLarge { after, upto }` (ADR 0054, difference 39),
which the follower now maps to `Unavailable` and asks again unchanged,
for good. The follower halves a window on that answer; a window of one
block is within the reader's default bounds. The reader assumes one
consistent instance per client (difference 41): the cross-check of two
instances is where an instance that lags behind a balanced address shows,
and the confirmation depth is to exceed the greatest lag of such an
address. `block_at(0)` is the chain before any block on every source
(difference 40).

**Note**: `BeaconError::DescriptorMismatch` is declared and nothing produces
it yet: comparing the beacon descriptor with the network's genesis is this
package's. The margin floor is `epoch::check_cutoff_margin`, a pure function
that answers `MarginBelowFloor { margin, floor }`; `beacon_for` already
refuses the deterministic source off a devnet (ADR 0053). The check of
`min_notice` (appendix B, R-B3) is this package's too: no step of
DESIGN 15.3 and no test list of the plan names it, so T134 and T135 carry
it after the plan's text (`analysis.md`, F71). It holds for either beacon
source and is made where the margin floor is, over the parameter output as
first read.

The design's ledger example (appendix B, D3, and the pinned parameters
datum of appendix B 2.4: a window of 34,560 slots, a margin of 600,
`min_notice` 130,000, a schedule anchored at slot 1,000 with the
descriptor's first ledger epoch at slot 0) shows the arithmetic of the
cutoff and is not a deployment a node runs: the margin is below the floor
of 25,920, every epoch that starts in the descriptor's first ledger epoch
has `CutoffUnderflow`, and with a margin at the floor `min_notice` is below
`max_cutoff_lead` (146,879). A test that starts a node with the
ledger-nonce beacon on that geometry takes a margin of at least 25,920, a
`min_notice` of at least `max_cutoff_lead(beacon, cutoff_margin)`, and a
schedule whose anchor epoch starts in a ledger epoch whose first slot is
at least `stabilisation_window + cutoff_margin` (ADR 0053, "Vectors";
`analysis.md`, F69).

**Note (from WP17)**: the deep rollback of DESIGN 11.7 is built
(`deviations.md`, W17-8), and this package hardens it and does not start
it. As built: a rollback is noticed by the hash of the block at the
horizon, by a tip below the horizon, and by the source's
`ChainError::DeepRollback`; the chain is read again from height 0; every
epoch given before is looked at again once its cutoff is final, also those
the wall clock has left; the same `(digest, eta)` gives the `Inputs` again,
another gives `Status(SnapshotDiverged)` and then the `Inputs` as they are
now; an epoch that cannot be prepared any more has its status and
`SnapshotDiverged` at every poll, or, if the wall clock has left it,
`SnapshotDiverged` once. An epoch the schedule at the horizon has no start
for (it lies before the anchor), or that is looked at while the parameters
cannot be read at the horizon, is read at the cutoff of its snapshot. An
epoch given again with other narrowings than were last given has them in
a `Tip` after the inputs. Left open there: an epoch given before that lies
after the window is not looked at until the window reaches it; a prepared
epoch that has diverged with no inputs to replace it stays prepared in the
core, which acts on `SnapshotDiverged` for its current epoch only, so the
node enters it and then stops (the core is WP15's); and the follower
believes the one source it has. The beacon
is built again only when the parameters at a cutoff name another
descriptor, so the ledger beacon keeps the nonces it has read across a
rollback (ADR 0053). `without_randomness` in `src/chain/follower.rs` maps
`DescriptorMismatch` and `MarginBelowFloor` to `ParameterUnreadable` for
the epoch; nothing produces either yet.

**As built** (`deviations.md`, WP38; ADR 0063, "As built by WP38"): the
rules of the beacon are checked by the follower when it reads the
parameters, not by `start_with`, and a refused deployment stops a running
node with exit 2 (W38-3); each indexer has its own token, under
`chain.indexer_token_env_secondary` (W38-2); the window widens again
after four answers, so the "same range" of T134 may be asked again once
in four (W38-5). T133a is still open: the wiring is tested against the
recorded answers only.

- [x] T134 [US8] Tests first, failing for the right reason before T135:
      `CrossChecked` passes agreement and turns a differing block hash or
      transaction list into `Unavailable`, on which the node holds; the
      runtime refuses a margin below the floor, a descriptor that does not
      match the network, and the deterministic beacon on a Cardano network; a
      node on `MemoryChain` with the ledger-nonce beacon rotates across a
      ledger epoch boundary (`NotYet`, brief overrun, install); a rollback
      deeper than the confirmation depth with unchanged content continues,
      with a changed running snapshot stops the node, which resumes at the
      next epoch. Added to the plan's list after the review of WP11
      (`analysis.md`, F71): the runtime refuses a deployment whose
      `min_notice` is below `max_cutoff_lead(beacon, cutoff_margin)`, under
      either beacon source, and runs one where the two are equal. Added
      after the review of WP37 (ADR 0054, difference 39): a follower over a
      source that answers `RangeTooLarge` for a range with more than a few
      transactions reads the whole history, from height 0 and after a
      deep rollback, in windows it halves on that answer, and does not ask
      for the same range again on the next poll.
- [x] T135 [US8] Implement. Scope: DESIGN 10.3 (rules), 11.7 (deep rollback),
      11.9, 15.3 (steps 5 and 10). Files:
      `src/chain/{cross_check,follower,mod}.rs`, `src/runtime/mod.rs`,
      `src/config/validate.rs`, `tests/cip_in_process.rs`,
      `docs/decisions/0063-indexer-trust-cross-checking-rollback.md`. Added
      to the plan's scope after the review of WP11 (`analysis.md`, F71):
      the start-up check `min_notice ≥ max_cutoff_lead(beacon,
      cutoff_margin)` of appendix B, requirement R-B3, made with the margin
      floor. Added after the review of WP37: the follower asks for its
      ranges in windows of heights and halves a window on
      `ChainError::RangeTooLarge` (the note from the review of WP37, above).
- [x] T136 [US8] Write ADR 0063 (Indexer trust, cross-checking and rollback
      handling) in
      `docs/decisions/0063-indexer-trust-cross-checking-rollback.md`, in the
      existing ADR format, with the decision summarised in DESIGN 19, and add
      it to `docs/decisions/README.md`.
- [x] T137 [US8] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: not touched. Record any
      correction to the design in this package's ADR, or in `deviations.md` if
      it has none; `git status` clean.

---

## WP40 — Signature scheme tags in the registry

**Story**: US10 · **Depends on**: WP30, WP38 · **Size**: M · **ADR**: 0065
(begun)

**Note**: added on 2026-12-09 with `design/post-quantum-frozen.md` (App F),
after the owner agreed to post-quantum publisher signatures: one signature
per message, a scheme per publisher key (Ed25519 or SLH-DSA-SHA2-128s), no
hybrid, node identity and sessions unchanged. Read App F sections F.1 and
F.2 first. CIP-0206 gives the identifier and the envelope; read it on the
CIPs repository's master (an anonymous shallow fetch of
`https://github.com/cardano-foundation/CIPs.git` works where the network
allows it) and record the commit in ADR 0065. If it cannot be read, build
against App F, mark the identifier unverified in the ADR and in
`src/crypto/scheme.rs`, and report it.

- [x] T141 [US10] Tests first: the publisher entry's round trip, the skip
  rules, rule T7 in both orders, the refusal of the bare form, the digest
  that moves with a scheme, the pinned all-Ed25519 digest (PLAN, WP40)
- [x] T142 [US10] `SignatureScheme`; the datum entry, the reader rules, the
  scheme in `TopicRecord`, the policy and the snapshot digest; devnet tooling
  and fixtures in the new form
- [x] T143 [US10] `docs/contract-requirements.md`: the entry layout, T7, and
  that nothing proves possession of a listed key; ADR 0065 begun and indexed
- [x] T144 [US10] Gates; the experiments pin unedited

**As built** (`227fcfd`, `53410db`, `50c2aee`): CIP-0206 read at
`348bf84c`; it reserves `algId` 0, which the publisher list keeps for
Ed25519 (W40-1). The datum keeps every entry as written;
`DatumPolicy::publishers` applies the skip rules and T7;
`TopicRecord::schemes` holds the non-Ed25519 publishers (W40-3); the
snapshot digest is `pubsub/snapshot/v2` with `alg_id` before each key,
its vectors written again (W40-5); narrowings record each key's schemes
and `permits_under` refuses a change of scheme (W40-4). Deviations W40-1
to W40-7; analysis addenda 70 and 71.

## WP41 — Message version 2 and the scheme-aware message path

**Story**: US10 · **Depends on**: WP36, WP40 · **Size**: M · **ADR**: none
(0065)

**Note (from WP40)**: the state does not yet hold publishers' schemes: it
builds `TopicEntry` from the policy alone (`src/state/epoch.rs`). Carry
`TopicRecord::schemes` into the state (`src/state/epoch.rs`,
`src/topic_registry/topic_entry.rs`), verify under `scheme_of`, and switch
`standing_under` (`src/state.rs`) from `TipNarrowing::permits` to
`permits_under(key, node_keys, scheme_of(key))`, so that a key listed
again under another scheme after the cutoff is refused (W40-4, F480).

**Note**: App F sections F.1.3 and F.3. No new dependency: SLH-DSA
verification is stood in for by a test-only verifier. State for each drop
cause whether it is reached before or after the verifier; an SLH-DSA
verification costs about twenty Ed25519 ones, so what reaches it matters
(`deviations.md` W31-13 is the same concern for replays).

- [x] T145 [US10] Tests first: the version 2 vectors, the decoder's
  refusals, the message path through `apply` with a counting verifier,
  recovery of a version 2 stream, allocation at the largest frame
- [x] T146 [US10] `src/cip/message_v2.rs`, `SchemeVerifiers`, the message
  path's checks in App F's order, the new drop causes
- [x] T147 [US10] Every bound derived from the encoded length restated for
  version 2: wire, store, tracker, recovery pages, persistence
- [x] T148 [US10] Gates; the experiments pin unedited

**As built** (`1ca901d`, `c792e1c`, `0b702f3`): the signature is bytes of
the scheme's length in the core and on the wire (W41-1); every bound
derived from the encoded length is stated in `MAX_ENCODED_LEN_V2`, 73,522
(W41-2); the store charges the signature beyond 64 bytes, so the least
stream budget is 147,168, and range timing is per scheme (W41-3); the
request line is 160,000 (W41-4); a range request names any 32-byte
publisher, a bug the check found (W41-5); the three new drops are plain
and come before the verifier (W41-6). Deviations W41-1 to W41-9; analysis
addenda 72 and 73.

## WP42 — SLH-DSA behind `pq-signatures`, keys and local publication

**Story**: US10 · **Depends on**: WP28, WP41 · **Size**: M · **ADR**: 0065

**Note**: App F sections F.1.3 and F.4. The choice of crate is this
package's: when the assessment looked, the pure-Rust crates were unaudited
and below 1.0. Record the crate, version, licence, minimum Rust and audit
state in ADR 0065. The NIST known-answer vectors are the acceptance test of
the dependency; if they cannot be fetched on the machine, say so and do not
substitute vectors generated by the crate under test.

**Note (from WP41)**: the seam is built and unused. The runtime must call
`State::install_verifier` with the SLH-DSA verifier when the feature is
on; without it every version 2 message is dropped as `SchemeNotBuilt`.
App F's "`run` logs once per topic" whose scheme it cannot verify is not
built. Local publication (`sign_local`) signs Ed25519 only, so a topic
listing the node's key under SLH-DSA refuses it with `scheme_mismatch`
until signing takes the scheme. The application's message event does not
state the scheme (W41-7, W41-8). The test fixtures in
`src/state/tests/cip_message_v2.rs` (a stub verifier, `pq_key()`, which
is not an Ed25519 point) are a starting point for the real verifier's
path tests.

- [x] T149 [US10] Tests first: the NIST vectors; key file and text form;
  two publications on one stream; shutdown while signing
- [x] T150 [US10] `src/crypto/slh_dsa.rs` behind the feature; tagged key
  files; `key generate --scheme`; the devnet tooling lists a tagged
  publisher; local publication signs off the core's task
- [x] T151 [US10] End to end in one process and as a devnet of processes: a
  topic with one publisher of each scheme, a restart and catch-up; the
  build without the feature
- [x] T152 [US10] ADR 0065 finished; gates with and without the feature at
  the minimum toolchain

**As built** (`cbbeb2b`, `79e4499`, `f875b6e`, `c2d8fda`, `b21e2f1`):
`fips205` 0.5.0 (MIT OR Apache-2.0, Rust 1.85, unaudited), pure, empty
context, deterministic, checked by NIST's ACVP vectors and CIP-0206's; the
key file's scheme is the line's first word, a key without Bech32 form is
written as its CIP-0206 object in hexadecimal (W42-4); the node refuses a
publisher key it cannot verify or whose signer does not sign as it
(W42-5); a local SLH-DSA publication is signed off the core, its number
read again when the signature comes back (W42-1, a bug the review found)
and the signature alone handed back (W42-2); `signing_failed` (W42-7);
the message event's `scheme` (W42-9); the devnet takes a publisher of
each scheme (W42-6). The crate builds on Rust 1.85 again and CI checks it
(W42-11). Deviations W42-1 to W42-14; analysis addenda 74 and 75.

## WP43 — Frozen-snapshot mode

**Story**: US11 · **Depends on**: WP35, WP38 · **Size**: M · **ADR**: 0066

**Note**: App F section F.5, and ADR 0052 for the engine it extends. The
default policy stays `Hold`, and every existing test of `Hold` and `Stop`
passes unedited. `Freeze` carries a parameter value forward, which CIP-0201
forbids; the ADR and the operator documents say that it is outside the CIP.
The case of an attacker who chooses when the chain stops is not analysed
(F-D5) and the ADR says so.

**Note (from WP42)**: a frozen epoch is installed as any epoch is, so the
once-per-topic `scheme_not_built` log (`src/state/epoch.rs`,
`tell_unverifiable_schemes`) and the per-scheme verifiers carry over with
no change; a publication still signing off the core when a frozen epoch
is installed is checked again when its signature comes back (W42-1), as
on any boundary.

**Note (from WP35)**: the recovery state is in `<data_dir>/recovery`
(`src/recovery/persist.rs`), with a `deployment` file that names whose
state it is (W35-2) and files written whole or not at all (a file
beside it, flushed, renamed, the directory flushed; W35-7). Persisted
epoch inputs are not recovery state and go beside it, not in it; the
same way of writing, and `pubsub_node::chain::Durability`, serve them.
A refusal names the file within its directory and no path (ADR 0060).

**Note (from WP38)**: the rules of the deployment's beacon are checked in
the follower's poll (`FollowerCore::check_deployment`; `deviations.md`,
W38-3), when it reads parameters other than those last found sound. A
frozen epoch carries parameters forward without a poll that reads them:
the parameters it carries were checked when they were read, and a
`Freeze` that took parameters from elsewhere (an imported snapshot) has
to check them with `chain::follower::deployment_refusal` itself. A refused
deployment ends the follower's loop, and the runtime stops the node
(`StopReason::DeploymentRefused`); `Freeze` is no answer to a refusal.

- [x] T153 [US11] Tests first: the derived randomness vector; the frozen
  install, the late freezer, the return to the chain, the interleaving
  property, the pin, the epoch store (PLAN, WP43)
- [x] T154 [US11] `DegradedPolicy::Freeze`, `src/epoch/frozen.rs`, the
  engine's frozen installs and the exception that lets chain inputs replace
  a frozen epoch
- [x] T155 [US11] Configuration and the pin; persisted epoch inputs;
  `ctl snapshot export`, `run --import-snapshot`; status and notifications
- [x] T156 [US11] In-process and process scenarios; ADR 0066; gates

## WP39 — Documentation and correspondence update

**Story**: US9 · **Depends on**: WP36, WP38, WP42, WP43 · **Size**: M ·
**ADR**: none

**Note (from WP40)**: CIP feedback: CIP-0206 reserves `algId` 0 and
assigns Ed25519 none, and the publisher list uses 0 for Ed25519 (W40-1,
F-D1). The design's snapshot layout and vector are version 1 (W40-5).

**Note (from WP36)**: `ctl` has two commands Appendix E does not list,
`messages` and `equivocation` (`deviations.md`, W36-3), and
`docs/running-a-devnet.md` lists them. A publication made while its
publisher holds no link is read by its peers with the next message or a
catch-up round of theirs, up to `catchup_refresh_ticks` later (W36-2):
the operator documentation of recovery says so.

**Note (from WP30)**: one scenario of Appendix E 4.4 is not built,
`koios_configuration` (`deviations.md`, W30-2): it needs a Koios
stand-in that serves a devnet's chain from its log
(`/genesis`, `/tip`, `/blocks`, `/credential_txs`, `/tx_info`,
`/tx_cbor`, `/epoch_params`). The final review decides whether it is
built or the correspondence names it as open. `docs/running-a-devnet.md`
has a section on `devnet up`.

**Note (from WP38)**: the operator documents say that the indexer is
trusted for confirmed history (ADR 0063), what a second indexer checks and
that it has its own token (`docs/configuration.md` has the keys), and that
a node whose two indexers disagree on the clock stays starting with no
chain in its status, the disagreement in the log only (`analysis.md`,
F408): the review of the operator's view decides whether the anchor's
fault goes into the status. T133a, the check of the indexer reader against
an instance, is still open and comes before any use on a public network.

**Note (from WP29)**: two corrections of the design wait for this
package's pass over the documents (`deviations.md`, W29-3, W29-4): DESIGN
16.2's `claimable_from = current epoch + withdrawal_delay` is the CIP's
`max(e_wait + delay, e_last + 1)` as built, and appendix E 2.8's first
cutoff "at `s0`" is `s0 + 1`. `docs/running-a-devnet.md` is the
operator's guide to a devnet, and `docs/local-interface.md` does not yet
mention `ctl`. Two limits that stay (`analysis.md`, F433,
F435): `wait` on a TCP interface ends at once before the node's first
start, and `Held::chain` can be appended through.

**Note (from WP42)**: the operator documents already describe
`pq-signatures`, the SLH-DSA key file, `key generate --scheme`, the key's
text form, `signing_failed` and the message event's `scheme`
(`docs/configuration.md`, `docs/local-interface.md`,
`docs/running-a-devnet.md`); `README.md` still says signing is a mock
scheme. Left from WP42 (`deviations.md`, W42-13): `Bech32Error::WrongPrefix`
repeats the input's prefix in the peer list, the devnet's node names and
the key file reader, which ADR 0060 does not allow; `key show` without the
feature refuses an SLH-DSA file. CIP feedback from WP42: F.4's reservation
of the number before signing cannot hold against messages from elsewhere,
and the node reads the number again (W42-1); a CIP that adds a stateful
scheme would need a real reservation.

**Note (from WP43)**: frozen-snapshot mode is built (ADR 0066,
`deviations.md` W43-1 to W43-14). The settings are in `[epoch]`
(`degraded_policy = "freeze"`, `pinned_epoch`, `pinned_snapshot`), not a
`[degraded]` table (W43-1): the documents and the correspondence say so.
`docs/configuration.md` ("Frozen epochs") and `docs/local-interface.md`
(`frozen_entered`, `frozen_left`, the status's `frozen`) already describe
it, with export and import. CIP feedback: the exception to "a parameter
value must not be carried forward", the randomness ratchet (with every
input length-prefixed, W43-2), and the unanalysed gain of an attacker who
chooses when the chain stops (F-D5). Known limits for the final review:
W43-13.

**Note (with App F)**: WP40 to WP43 were added after this package was
numbered and are built before it. `docs/cip-feedback.md` also carries what
a CIP change for publisher signature schemes and for frozen-snapshot mode
would have to say, the operator documents describe `pq-signatures`, tagged
keys and the `[degraded]` table, and `correspondence.md` marks both as
extensions with no CIP MUST behind them. The decisions F-D1 to F-D6 of App
F.6 join the owner's list of DESIGN 21.

**Note**: one item of CIP feedback beside the 35 of DESIGN 20, from the
review of WP05 (`analysis.md`, F28; ADR 0050, Consequences). The
registration proof signs the node key and the operator credential and
nothing else, so it is a bearer token for that pair: it is public once
registered, and that operator can present it again in another deployment,
or in the same one after the node's holder withdrew, without the holder
taking part. The feedback is that a later version of the proof bind the
deployment's script hash and say whether a proof outlives a withdrawal.
`docs/cip-feedback.md` carries it with the others. The review of WP13
added what the reader's rules make of it (`analysis.md`, F111; ADR 0054,
Consequences): the earliest registration of a key is the entry, so a
registration by such an operator cannot be displaced by the key's holder
while its output stands. The feedback names both remedies: the deployment
in the proof, or a way for a key to revoke an operator.

**Note**: two more, from the review of WP31 (`analysis.md`, F142 and
F152; `deviations.md`, W31-5 and W31-9), each beside an item of DESIGN
20. *Beside item 15* (a late message for a position the node no longer
remembers is dropped): the bounded record can be driven by a peer that
is not the publisher. Messages brought in ascending order with one
position skipped each time reveal one missing range each; beyond the
bound the lowest is given up, and beyond the bound of the given-up
record it is forgotten, so the genuine message for it is refused when it
arrives. The CIP's "a missing message that arrives later MUST be
delivered" and any bound on what a node tracks per stream meet here; the
feedback is that the CIP say which gives way, or give the bound.
*Beside item 25* (the acceptance rate is this implementation's): one
byte rate per publisher is not enough. Old messages of a publisher,
genuine and replayed by any peer to a node that met the stream late,
are accepted late and draw on the same rate as its new ones. This
implementation keeps half the allowance from the messages it knows to
be old, those for positions it gave up or declared missing; the
feedback is that a rate limit in the CIP, if it names one, distinguish
the two. From the check of that fix (`analysis.md`, F155 and F156;
`deviations.md`, W31-9), what the feedback also has to say: a node can
make the distinction only below the head it has. Old messages brought
in ascending order to a node that has not yet accepted a new message of
the stream are above its head, are taken for the stream, and hold its
new messages up until one of them is accepted; and a message that
arrives after its successor cannot be held to the smaller share without
refusing honest bursts out of order, so for the grace period of a gap
its old messages are taken as new. Nothing in a message says when it
was published except a timestamp to which the CIP gives no consensus
meaning. The feedback is that the CIP say whether a rate limit is per
publisher or also per link, or give a node a way to tell a message's
age.

- [ ] T138 [US9] Tests first, failing for the right reason before T139: no new
      behaviour. Doc tests pass; every test named in `correspondence.md`
      exists (checked by a small test that reads the table and greps the test
      names); all gates.
- [ ] T139 [US9] Implement. Scope: DESIGN 20 and 21; the constitution's
      traceability and analysis-ledger rules. Write `docs/cip-feedback.md`
      (the 35 items), finish `docs/contract-requirements.md`, complete the
      three operator documents, update the README and `specs/ROADMAP.md` and
      `specs/IMPLEMENTATION_NOTES.md`, and write
      `specs/018-cip-reference-node/correspondence.md`: for every CIP MUST,
      the function that implements it and the test that checks it. Run the
      consistency pass that verifies those claims against the code and record
      it in `analysis.md`. Files: `docs/cip-feedback.md`,
      `docs/contract-requirements.md`, `docs/running-a-devnet.md`,
      `docs/configuration.md`, `docs/local-interface.md`,
      `docs/decisions/README.md`, `README.md`, `specs/ROADMAP.md`,
      `specs/IMPLEMENTATION_NOTES.md`,
      `specs/018-cip-reference-node/{correspondence.md,analysis.md}`.
- [ ] T140 [US9] Gates: `cargo fmt --all -- --check`, `cargo clippy
      --all-targets --all-features -- -D warnings`, `cargo test --all-targets
      --all-features --locked`; the pin test `experiments_pin` is part of the
      run and its digests are not edited. EXP: not touched; the final pin run
      is recorded in `analysis.md`. Record any correction to the design in
      this package's ADR, or in `deviations.md` if it has none; `git status`
      clean.

---

## Dependencies & Execution Order

156 tasks in 43 groups. The dependencies are those of the summary table
of `design/PLAN.md`:

| Package | Story | Depends on | Tasks |
| --- | --- | --- | --- |
| WP01 | US1 | nothing | T001–T010 |
| WP02 | US2 | WP01 | T011–T013 |
| WP03 | US2 | WP01 | T014–T016 |
| WP04 | US2 | WP01 | T017–T020 |
| WP05 | US2 | WP04 | T021–T024 |
| WP06 | US3 | WP02, WP03, WP05 | T025–T027 |
| WP07 | US3 | WP06 | T028–T032 |
| WP08 | US3 | WP02, WP03 | T033–T036 |
| WP09 | US3 | WP07, WP08 | T037–T039 |
| WP10 | US4 | WP04 | T040–T042 |
| WP11 | US4 | WP02, WP10 | T043–T046 |
| WP12 | US4 | WP06, WP11 | T047–T049 |
| WP13 | US4 | WP05, WP12 | T050–T053 |
| WP14 | US4 | WP09, WP12 | T054–T057 |
| WP15 | US4 | WP14 | T058–T060 |
| WP16 | US4 | WP13 | T061–T063 |
| WP17 | US4 | WP13 | T064–T066 |
| WP18 | US4 | WP15, WP16, WP17 | T067–T069 |
| WP19 | US5 | WP09 | T070–T073 |
| WP20 | US5 | WP05 | T074–T077 |
| WP21 | US5 | WP18, WP19 | T078–T080 |
| WP22 | US5 | WP20, WP21 | T081–T083 |
| WP23 | US5 | WP22 | T084–T086 |
| WP24 | US5 | WP23 | T087–T090 |
| WP25 | US6 | WP18, WP24 | T091–T094 |
| WP26 | US6 | WP18 | T095–T097 |
| WP27 | US6 | WP25, WP26 | T098–T100 |
| WP28 | US6 | WP24, WP27 | T101–T103 |
| WP29 | US6 | WP16, WP25 | T104–T107 |
| WP30 | US6 | WP28, WP29 | T108–T110 |
| WP31 | US7 | WP15 | T111–T113 |
| WP32 | US7 | WP19, WP31 | T114–T116 |
| WP33 | US7 | WP26, WP32 | T117–T120 |
| WP34 | US7 | WP33 | T121–T123 |
| WP35 | US7 | WP28, WP33 | T124–T126 |
| WP36 | US7 | WP30, WP34, WP35 | T127–T129 |
| WP37 | US8 | WP13 | T130–T133, T133a (open) |
| WP38 | US8 | WP17, WP28, WP37 | T134–T137 |
| WP40 | US10 | WP30, WP38 | T141–T144 |
| WP41 | US10 | WP36, WP40 | T145–T148 |
| WP42 | US10 | WP28, WP41 | T149–T152 |
| WP43 | US11 | WP35, WP38 | T153–T156 |
| WP39 | US9 | WP36, WP38, WP42, WP43 | T138–T140 |

Within a group the order is fixed: tests, implementation, ADR, gates.

The packages are worked on one at a time, in the plan's order, in the one
shared checkout (`design/PLAN.md`, rule 1; `spec.md`, Assumptions). The
"Depends on" column says what must be merged first; it is not a licence to
run packages side by side (`analysis.md`, F3).

## Implementation Strategy

Slice by slice, in the plan's order; each slice ends with something that
works and can be shown (the table in `plan.md`):

1. **WP01** — the pin and CI. Nothing else starts before it.
2. **WP02–WP05** — CIP bytes and keys, pinned by vectors.
3. **WP06–WP09** — the CIP profile in the core, through `apply`.
4. **WP10–WP18** — epochs from a chain; the first end-to-end test in one
   process.
5. **WP19–WP24** — the wire codec and the TCP transport.
6. **WP25–WP30** — the runtime, the devnet and the process tests.
7. **WP31–WP36** — recovery.
8. **WP37–WP38** — the indexer reader and the ledger-nonce beacon.
9. **WP40–WP42** — publisher signature schemes: the tag in the registry,
   message version 2, SLH-DSA behind a feature (App F).
10. **WP43** — frozen-snapshot mode (App F).
11. **WP39** — the documents and the correspondence table; the final
   consistency pass against the code goes into `analysis.md`.

A package that cannot be completed as designed stops at its last green
commit and reports why; it does not leave stubs or ignored tests behind.
