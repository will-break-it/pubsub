# ADR 0064: Experiments pin test and all-features CI

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (work package WP01)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 1 and 18

## Context

The experiments framework drives the node core (`NodeState` and `apply`)
directly, and its output contract (ADR 0036) is that the three artifacts are
byte-reproducible from the sweep description, the master seed and the tool
commit. Every earlier refactor that touched the core was checked against that
contract by hand: re-run the recorded baseline sweeps, compare `runs.jsonl`
and `aggregates.json` with `cmp`. The baselines and the procedure were kept
outside the repository, so nothing in the tree pinned a value across commits.
The tests that exist prove self-consistency only: a sweep written twice is
identical, the worker count does not matter, one record's schema is golden.

Feature 018 adds a second protocol profile (CIP encodings, Ed25519, epochs
from a chain, a TCP transport, recovery) beside the prototype profile the
experiments run on. It edits the state, both strategy seams and the message
types, in thirty-nine packages. "The experiments are unchanged" has to be
something a machine decides on every commit, with one meaning.

The CI workflow ran clippy with all features but built and tested without
them. Everything behind the `experiments` feature, the existing
`tests/experiments_framework.rs` included, was compiled for linting and never
executed in CI.

## Decision

**One test, `tests/experiments_pin.rs`, defines "experiments unchanged", and
CI builds and tests with all features so that it runs on every push.**

- The test runs six sweeps through the public `run_sweep` entry point with
  the tool-commit string `"pin"`, takes the SHA-256 of every file each sweep
  writes, and compares the list of `(file name, digest)` pairs with a list
  recorded in the test. The file names are part of the comparison: an
  artifact that appears or disappears fails the pin as surely as a changed
  byte.

  | Sweep | Source | Shape |
  |---|---|---|
  | `m2-smoke` | `configs/experiments/m2-smoke.toml` | relay links, seeded picks |
  | `m3-smoke` | `configs/experiments/m3-smoke.toml` | publisher links seeding a relay mesh |
  | `m5-smoke` | `configs/experiments/m5-smoke.toml` | forwarding over both link kinds |
  | `symmetric-gated-capped` | inline, 120 nodes | symmetric handshake; the honest class sets `pick_count`, `bucket_count` and `accept_cap`; the adversarial class is ungated and dials every node, so honest acceptors drop its requests that fail the gate and the budget binds on the rest |
  | `symmetric-ordered` | inline, 120 nodes | the same under `symmetric_ordered` |
  | `churn-detail` | inline, 120 nodes | directional links; the honest class gates and caps the relay and the publisher seam; the adversarial class picks on both seams without a gate; honest churn, two publishes per run, per-node detail files |

- In the three inline sweeps only the honest class is gated. A dialer and an
  acceptor that are gated alike never disagree, so with both classes gated
  no acceptor is ever sent a request that fails the predicate, and the
  acceptor's verification decides no output byte. With the adversarial
  class dialing outside the gate, honest acceptors have to verify and drop,
  and between them the three sweeps make them do it under each of the four
  predicates.
- Each sweep is executed twice inside its test, once on one worker and once
  on three. The two executions must agree before either is compared with
  the record, so a failure distinguishes output that stopped being
  deterministic from output that moved.
- The digests were recorded on the tree as it stood before feature 018
  changed anything. They are not edited by any later package of that
  feature. A change that is meant to move the experiments' output (a new
  record field, a different instrument model) is a decision of its own: its
  ADR names the digests it replaces and why, as ADR 0044 did for the
  arrival order.
- `m4-uniform-symmetric.toml` and the other shipped descriptions are not in
  the pin: they take minutes, and the pin has to be cheap enough to run on
  every commit. The six sweeps take about four seconds in a debug build.
- The gates for every commit are
  `cargo fmt --all -- --check`,
  `cargo clippy --all-targets --all-features -- -D warnings` and
  `cargo test --all-targets --all-features --locked`. In
  `.github/workflows/pubsub-node-ci.yml` the build step becomes
  `cargo build --all-targets --all-features --locked` and the test step
  `cargo test --all-targets --all-features --locked`.

## Consequences

- The pin is exactly as wide as the experiments' output. Each of the
  following was changed on purpose, one at a time, on a copy of the source,
  and the named tests failed:
  - the four gate domains (the directional relay gate and the publisher
    gate move `churn-detail`; the unordered and the ordered symmetric gate
    move their own sweep), and the topic bytes in the gate preimage (the
    three inline sweeps);
  - the dialer's evaluation of the gate, switched off for each predicate
    alone (the directional relay gate and the publisher gate:
    `churn-detail`; the unordered and the ordered symmetric gate: its own
    sweep);
  - the acceptor's verification of the gate, switched off for all four
    predicates together (the three inline sweeps) and for each alone (the
    same tests as on the dialer's side);
  - the accept cap, switched off on the relay seam and on the publisher
    seam (`churn-detail`) and for the symmetric admissions budget (both
    symmetric sweeps);
  - the over-capacity refusal, made a silent drop (the three inline
    sweeps);
  - the relay pick-draw domain and the topic bytes in the pick preimage
    (all six), and the publisher pick-draw domain (`m3-smoke`, `m5-smoke`,
    `churn-detail`);
  - relay-link formation: the acceptor no longer records the link it
    admits (`m2-smoke`, `m3-smoke`, `m5-smoke`, `churn-detail`);
  - fan-out without the split-horizon exclusion, under `forward-to-relays`
    (the five sweeps whose honest class uses it: all but `m5-smoke`) and
    under `forward-to-all` (`m5-smoke`);
  - fan-out withheld: altogether (all six), on relay links under
    `forward-to-relays` (the same five), on publisher links under
    `forward-to-all` (`m5-smoke`). These three fail in another way than
    every other entry of this list. The sweep stops at the instrument's own
    check that the drain reached every node the link graph reaches, and the
    test fails there, before a digest is compared;
  - seeding over publisher links, withheld under `forward-to-relays`
    (`m3-smoke`, `churn-detail`);
  - the churn draw, skipped (`churn-detail`);
  - the second publish of a run: dropped everywhere as a duplicate of the
    first, by a content hash that is the same for every message, and not
    made at all (`churn-detail` both times);
  - one column of the per-node detail rows (`churn-detail`, in its detail
    files only);
  - the manifest's strings: the seed-derivation text (all six, in
    `manifest.json` only) and the topic name (all six, in every file, since
    a run takes its topic from the same field);
  - the hex text form of a key (all six).
- The sweeps start from registration state written directly and drive the
  core with `Heartbeat`, `Publish` and `MessageReceived` only, carrying
  correctly signed messages from authorised publishers. Whatever that does
  not exercise, or does not carry to an output file, the pin cannot see.
  Each of the following was changed alone and all six tests stayed green:

  | Not seen by the pin | Why | Guard |
  |---|---|---|
  | Byte order of the epoch nonce in the gate and pick preimages | the experiments keep the nonce at zero, and zero has the same bytes in either order | for the pick preimage, `draw_preimage_layout_is_pinned` in `src/strategies/connection/selection.rs`; for the gate preimage none exists. WP02 adds a property test of both against reference copies of the unchanged functions over random nonces |
  | Signed-byte layouts of messages and of the connection handshake | mock signatures only meet their own verifier, so a uniform change moves no count | for the handshake, `signed_bytes_layout_is_stable` in `src/message.rs`; for messages none exists, and WP03 captures a vector before changing them |
  | The epoch fold: the nonce it stores, the admissions budget it refunds | `Event::Epoch` is never fired | `state::tests::setup::epoch_folds_nonce_for_the_next_heartbeat`, `state::tests::symmetric_links::epoch_rotation_refunds_the_admissions_budget` |
  | Removal of the pending dial on `Rejected` | a pending dial is in no artifact | `rejected_dial_removes_pending_upstream`, `publisher_rejected_removes_the_pending_publisher_dial`, `symmetric_rejected_drops_the_pending_dial` under `state::tests` |
  | Drop and severance on a signature that does not verify | no such message is sent | `state::tests::severance`, `state::tests::apply_basics::invalid_signature_message_dropped` |
  | Publisher authorisation | every publisher is authorised | `state::tests::membership::publisher_authorization_restricted_then_open` |
  | Registry folds (membership, topic registry), `Synced`, `Shutdown`, receipt of `Terminated`: each made to do nothing | not driven | the tests of those events in `src/state/tests/` and the integration tests that start from the folds; each of the five changes fails some of them |
  | Log output: the drop-cause tags on the paths the sweeps run (`illegitimate_request`, `downstream_capacity_reached`, `duplicate`, `not_connected`) and the receive trace, all renamed | logs are not written to an artifact, and are not a test surface | none: the whole suite stays green too |
  | The alias branch of a peer id's text form | experiment keys are 39-byte mock keys whose 32-byte prefix is not UTF-8; they are written as hex | `peer::tests::alias_round_trips_through_display` |

  The tests in the last column are part of what "prototype unchanged"
  means. A package that edits the code they cover keeps them, with what
  they assert, and a green pin is no reason to do otherwise.
- The manifest is pinned too (the manual procedure excluded it because it
  embeds the tool commit). With a fixed tool-commit string the topic name
  and the strategy tables in the manifest become pinned channels.
- The digests were recorded on x86-64 Linux, which is also what CI runs.
  The artifacts hold integers and floats produced by addition, subtraction,
  multiplication, division, square root and rounding only, printed in
  `serde_json`'s shortest round-trip form, so other platforms are expected
  to agree; none is checked.
- With `--all-features` in CI, the existing experiments suite runs there for
  the first time, and so will every later optional feature. A feature whose
  tests need the network cannot be added without changing this decision;
  the planned `indexer` feature is tested against a local stub server.
- No dependency is added: the test uses `sha2` (already a dependency) and
  `tempfile` (already a development dependency).

## Alternatives rejected

- **Keep the manual comparison against baselines kept outside the tree.**
  It is not run by CI, cannot be run by someone without the baselines, and
  leaves "unchanged" to whoever remembers the procedure.
- **Commit the expected output files and compare bytes.** Easier to diff on
  failure, but it adds the artifacts (the per-node tables are the bulk) to
  the repository for no extra detection. On a failure the experiments
  binary reproduces the files from the descriptions in the test, at the
  failing commit and at the one before, and those can be diffed.
- **Pin `runs.jsonl` and `aggregates.json` only.** That is what the manual
  procedure compared. The manifest is the one place the topic name is
  written out, and the topic's representation changes in this feature.
- **A separate CI job with `--features experiments`.** It would run the pin,
  but each later optional feature would need its own job or be forgotten.
- **Add the long sweeps to the pin.** They would notice nothing the six
  small ones do not, at minutes per commit.

## Corrections made while landing this

- `docs/decisions/README.md` did not exist, although the plan has every
  package add its ADRs to it. It is created here as the index of all
  decision records.
- On a toolchain older than 1.98 the clippy gate failed before any change:
  four attributes allow `clippy::unused_async_trait_impl`, a lint that
  clippy 1.97 does not know, and an unknown lint name is an error under
  `-D warnings`. `unknown_lints` was added to the same four attributes in
  `src/subscription_registry/in_memory.rs` and
  `src/topic_registry/in_memory.rs`. These are the only edits under `src/`
  in this package; they change no compiled code, and the pin digests, taken
  before them, are unchanged after them.
- The three inline descriptions first gated both classes alike. Review
  showed that the acceptor's verification could then be removed without
  moving a byte. Before the package was accepted, `bucket_count` was taken
  out of the adversarial class in all three (on both seams in
  `churn-detail`) and their digests were recorded again, on a copy of the
  tree as it stood at the starting commit. The digests of the three shipped
  smoke sweeps did not change. In the two symmetric sweeps the run rows
  differ from the earlier ones in `dial_sends` alone and `aggregates.json`
  is the same file: the honest acceptors drop exactly the requests the
  adversarial class used to withhold.
- Three of the plan's hints about the pin do not hold as written. WP02's
  reads as if the pin would notice a wrong byte order of the nonce; WP05's
  says the experiments' keys take the alias branch of a peer id's text
  form, and they take the hex one; WP09's names the drop-cause log tags as
  a place to look when the pin fails, and no log reaches an artifact. The
  plan is not edited; `specs/018-cip-reference-node/tasks.md` carries a
  note on each of those task groups, and `analysis.md` (G1, F2, F4) the
  evidence.
- The header of the pin test said of every entry of its two lists that it
  had been changed, while the record of changes covered the gate, the caps,
  the pick draws and the key form only; link formation, fan-out, seeding,
  the refusal, churn, the second publish, the detail rows and the manifest
  were argued from the shape of the sweeps, and the registry folds,
  `Synced`, `Shutdown`, `Terminated` and log output from their not being
  driven. Those were then changed too, and the dialer's side of each gate
  alone, and every earlier change was repeated on the same tree; the two
  lists under Consequences are that record. One thing came out of it that
  the header had not said: withheld fan-out fails the test at the
  instrument's cross-check and not on a digest.
- The feature directory was written by hand from the Spec Kit templates
  rather than by running the Spec Kit commands, which create branches and
  ask questions; `specs/018-cip-reference-node/analysis.md` records what
  that leaves out.
