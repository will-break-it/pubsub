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
  | `symmetric-gated-capped` | inline, 120 nodes | symmetric handshake with `bucket_count` and `accept_cap`; the adversarial class dials its whole gate pool, so the budget binds |
  | `symmetric-ordered` | inline, 120 nodes | the same under `symmetric_ordered` |
  | `churn-detail` | inline, 120 nodes | directional links, relay and publisher seams both gated and capped, honest churn, two publishes per run, per-node detail files |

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
  following was changed on purpose, one at a time, and the named tests
  failed: the four gate domains (directional relay and publisher gates move
  `churn-detail`; the unordered and the ordered symmetric gate move their
  own sweep), the topic bytes in the gate preimage (the three gated sweeps),
  the relay pick-draw domain and the topic bytes in the pick preimage (all
  six), the publisher pick-draw domain (`m3-smoke`, `m5-smoke`,
  `churn-detail`).
- Two prototype inputs do not reach an output file, and the pin cannot see
  them:
  - the byte order of the epoch nonce in the gate and pick preimages. The
    experiments never advance the nonce from zero, and zero has the same
    bytes in either order;
  - the signed-byte layouts of messages and of the connection handshake.
    Mock signatures only meet their own verifier, so a uniform change to the
    signed bytes leaves every count as it was.

  Packages that touch those bytes carry their own guard: a property test
  against reference copies of the unchanged gate and pick functions over
  random nonces (WP02), and a signed-bytes vector captured before the change
  (WP03). Those tests are part of what "prototype unchanged" means and are
  not optional because the pin is green.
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
- The feature directory was written by hand from the Spec Kit templates
  rather than by running the Spec Kit commands, which create branches and
  ask questions; `specs/018-cip-reference-node/analysis.md` records what
  that leaves out.
