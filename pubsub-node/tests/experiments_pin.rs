//! The experiments pin: the definition of "experiments unchanged".
//!
//! The prototype profile (mock signing, the prototype's own encodings and
//! gate domains, a `u64` epoch nonce) must keep producing byte-identical
//! experiment output while the crate grows a second profile beside it. This
//! suite runs six small sweeps through the public `run_sweep` entry point
//! with the fixed tool-commit string `"pin"`, hashes every file each sweep
//! writes, and compares the digests with the values recorded below.
//!
//! The recorded digests were taken on the tree as it stood before any of
//! that work began and are never edited afterwards: a change that moves one
//! of them has changed prototype behaviour or bytes and is itself the
//! defect. A deliberate instrument change that is meant to move the output
//! needs its own decision record, which replaces the affected digests and
//! says why.
//!
//! The six sweeps, and the prototype inputs whose change moves their
//! digests (the gate domains, the pick-draw domains and the topic bytes were
//! each changed in turn, and the tests named for them failed):
//!
//! | Sweep | Source | Moves when this changes |
//! |---|---|---|
//! | `m2-smoke` | shipped file | the relay pick draw (its domain and the topic bytes in its preimage), relay-link formation and fan-out, the manifest's strings |
//! | `m3-smoke` | shipped file | the above, and the publisher pick draw and seeding over publisher links |
//! | `m5-smoke` | shipped file | the above, with forwarding over both link kinds |
//! | `symmetric-gated-capped` | inline, 120 nodes | the unordered symmetric gate (its domain and the topic bytes in its preimage), the admissions budget and the explicit refusal |
//! | `symmetric-ordered` | inline, 120 nodes | the ordered symmetric gate |
//! | `churn-detail` | inline, 120 nodes | the directional relay gate and the publisher gate, honest churn, a second publish per run, the per-node detail files |
//!
//! What the pin cannot see is whatever never reaches an output file. The
//! experiments keep the epoch nonce at zero, so the nonce's byte order in
//! the gate and pick preimages is invisible here; and the signed-byte
//! layouts of messages and handshakes only ever meet their own mock
//! verifier, so a uniform change to them leaves every count as it was. Those
//! bytes need byte vectors and reference copies of their own, in the tests
//! of the code that produces them; this suite does not guard them.
//!
//! Every sweep is executed twice inside its test, once on one worker and
//! once on three, into separate directories; the two executions must agree
//! byte for byte before either is compared with the record, so a failure
//! says whether the output stopped being deterministic or merely moved.
#![cfg(feature = "experiments")]

use std::fmt::Write as _;
use std::path::Path;

use pubsub_node::experiments::config::parse_sweep_description;
use pubsub_node::experiments::sweep::{run_sweep, SweepOptions};
use sha2::{Digest, Sha256};

/// The tool-commit string every pinned manifest carries, in place of the
/// commit hash the experiments binary records.
const TOOL_COMMIT: &str = "pin";

/// One pinned sweep: its description text, whether the per-node detail files
/// are written, and the recorded `(file name, SHA-256)` pairs in file-name
/// order — exactly the files the sweep writes, no more and no fewer.
struct PinnedSweep {
    name: &'static str,
    description: &'static str,
    per_node_detail: bool,
    recorded: &'static [(&'static str, &'static str)],
}

const M2_SMOKE: PinnedSweep = PinnedSweep {
    name: "m2-smoke",
    description: include_str!("../configs/experiments/m2-smoke.toml"),
    per_node_detail: false,
    recorded: &[
        (
            "aggregates.json",
            "0cf2f73dbe1506a5cd9ee4d2fe82fbc02bf96b01e71b6590d9c72f5deedc6d92",
        ),
        (
            "manifest.json",
            "df474ce9763beb33ebadee2a00627dc10be826e25e618d2180497b0c2af805c6",
        ),
        (
            "runs.jsonl",
            "bc00f945f8a5f6f32d66a692b428c7ea35b28510a9fd4253c14974fe9c59c0a7",
        ),
    ],
};

const M3_SMOKE: PinnedSweep = PinnedSweep {
    name: "m3-smoke",
    description: include_str!("../configs/experiments/m3-smoke.toml"),
    per_node_detail: false,
    recorded: &[
        (
            "aggregates.json",
            "64782ac2798202bc3292037ac4cd19251681673fcb107059323dbf97e6fcd2cd",
        ),
        (
            "manifest.json",
            "f283e7c2851bbe7b8235d4db3441f9fe1e496ef66d99cdee064cca8fabec0873",
        ),
        (
            "runs.jsonl",
            "ba82a1b9a94274a3b15cb36e28215b64611fd9abba653d0755d2d297cbd8d48c",
        ),
    ],
};

const M5_SMOKE: PinnedSweep = PinnedSweep {
    name: "m5-smoke",
    description: include_str!("../configs/experiments/m5-smoke.toml"),
    per_node_detail: false,
    recorded: &[
        (
            "aggregates.json",
            "8a105c0dfba45a95a4e45d32ef9a61fbe0f1e51d9e154ad0dbee4a6dd4665d0d",
        ),
        (
            "manifest.json",
            "c1034a2629e2805db78a45c04ab1c9fe12a6f249867ffc5b18f8179f433b109c",
        ),
        (
            "runs.jsonl",
            "4f000975135871d06938601932cdb2fb8bb0796f58506134c841e1b33c4aaf03",
        ),
    ],
};

/// The symmetric handshake with both selection knobs and the admissions
/// budget set; the adversarial class dials its whole gate pool, so the
/// budget binds and the explicit refusal path runs.
const SYMMETRIC_GATED_CAPPED: PinnedSweep = PinnedSweep {
    name: "symmetric-gated-capped",
    description: r#"
        model = "m4"
        master_seed = 2001

        [population]
        size = 120
        adversarial = 24
        topic = "t0"

        [strategies.honest]
        pick_count = 6
        bucket_count = 4
        accept_cap = 8
        symmetric = true
        fanout = "forward-to-relays"

        [strategies.adversarial]
        bucket_count = 4
        symmetric = true
        fanout = "silent-relay"

        [execution]
        runs_per_experiment = 6
    "#,
    per_node_detail: false,
    recorded: &[
        (
            "aggregates.json",
            "f53aa4c27a489e431cf6dec05e00244b01133e878693a26e19edc8d4a6cc8b76",
        ),
        (
            "manifest.json",
            "39d410ec4b2196cc1c7e6a15ae957d6133483173aa3a75e6c19bceae7ca9a99e",
        ),
        (
            "runs.jsonl",
            "adbc363976201a16b12229a48369aae3d6a9fad2d626e269e893929c9b2673ef",
        ),
    ],
};

/// The same shape under the ordered symmetric comparison predicate, which
/// draws under its own gate domain.
const SYMMETRIC_ORDERED: PinnedSweep = PinnedSweep {
    name: "symmetric-ordered",
    description: r#"
        model = "m4"
        master_seed = 2002

        [population]
        size = 120
        adversarial = 24
        topic = "t0"

        [strategies.honest]
        pick_count = 6
        bucket_count = 4
        accept_cap = 8
        symmetric = true
        symmetric_ordered = true
        fanout = "forward-to-relays"

        [strategies.adversarial]
        bucket_count = 4
        symmetric = true
        symmetric_ordered = true
        fanout = "silent-relay"

        [execution]
        runs_per_experiment = 6
    "#,
    per_node_detail: false,
    recorded: &[
        (
            "aggregates.json",
            "670baac11f30452afd6aa613302532e027fc0a605af1d100684dca7274dfac03",
        ),
        (
            "manifest.json",
            "1d23efb576aa013c2899e95a4ba97b1779d693dce1906a353e8827d50450f8e0",
        ),
        (
            "runs.jsonl",
            "f802c8510351cc1eca833ad72507f0fca78e2b0647f5dc2b76b33d3eb4a721b4",
        ),
    ],
};

/// Directional links with the relay and the publisher seam both gated and
/// capped, honest churn, two publishes per run, and the per-node detail
/// files — one per run — pinned beside the three main artifacts.
const CHURN_DETAIL: PinnedSweep = PinnedSweep {
    name: "churn-detail",
    description: r#"
        model = "m3"
        master_seed = 2003

        [population]
        size = 120
        adversarial_fraction = 0.2
        churn = 0.1
        topic = "t0"

        [strategies.honest]
        pick_count = 6
        bucket_count = 4
        accept_cap = 12
        publisher = { pick_count = 3, bucket_count = 3, accept_cap = 6 }
        fanout = "forward-to-relays"

        [strategies.adversarial]
        pick_count = 6
        bucket_count = 4
        publisher = { pick_count = 3, bucket_count = 3 }
        fanout = "silent-relay"

        [execution]
        runs_per_experiment = 4
        publishes_per_run = 2
    "#,
    per_node_detail: true,
    recorded: &[
        (
            "aggregates.json",
            "d8908c304b9a9d119c006dd376565eb396432692e6e0488aea7b59dcbeae3027",
        ),
        (
            "manifest.json",
            "312cf8fb446ba996c4e326d7c771775c760c7b4d2f8a963ed8d7636ce1a3f10c",
        ),
        (
            "run-000000-detail.jsonl",
            "a19d8bc7bde2a9d7237e23c355b1b86e9f56e35260c221fcb4713f3538c82ec5",
        ),
        (
            "run-000001-detail.jsonl",
            "13f0b8c05cfc7a4a5cf02ae2091784b9e57696b844cdcb43c326bda75929ced7",
        ),
        (
            "run-000002-detail.jsonl",
            "ddead08ebcba5695c424ceb19ea61b0102d8105b53d854dafadf042a71b7fa92",
        ),
        (
            "run-000003-detail.jsonl",
            "ee93e3fd39532e087eb2fd1f256b200d89b162de4802b0e0c29daf832d0ce040",
        ),
        (
            "runs.jsonl",
            "de906ae9d9568583495e0ef33cc8c5fcbeff4823790f18ab8c4fb2c6f375c24f",
        ),
    ],
};

/// Lowercase hex of the SHA-256 of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    hex
}

/// Every file directly under `dir` with the digest of its content, in
/// file-name order. The sweeps write flat directories, so anything that is
/// not a regular file is itself a change in the output and fails the pin.
fn digest_directory(dir: &Path) -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = std::fs::read_dir(dir)
        .expect("the sweep wrote its output directory")
        .map(|entry| {
            let entry = entry.expect("readable directory entry");
            let name = entry
                .file_name()
                .into_string()
                .expect("sweep output names are UTF-8");
            assert!(
                entry.file_type().expect("readable file type").is_file(),
                "unexpected non-file output entry {name}",
            );
            let content = std::fs::read(entry.path()).expect("readable output file");
            (name, sha256_hex(&content))
        })
        .collect();
    files.sort();
    files
}

/// Execute `sweep` once on `workers` workers and digest everything it wrote.
fn execute(sweep: &PinnedSweep, workers: usize) -> Vec<(String, String)> {
    let description =
        parse_sweep_description(sweep.description).expect("the pinned description is valid");
    let out = tempfile::tempdir().expect("temporary output directory");
    let options = SweepOptions {
        workers,
        per_node_detail: sweep.per_node_detail,
    };
    run_sweep(&description, out.path(), TOOL_COMMIT, &options).expect("the pinned sweep runs");
    digest_directory(out.path())
}

/// One line per file: its name and digest, for the failure message.
fn render(files: &[(String, String)]) -> String {
    files
        .iter()
        .fold(String::new(), |mut text, (name, digest)| {
            writeln!(text, "    (\"{name}\", \"{digest}\"),")
                .expect("writing to a String cannot fail");
            text
        })
}

/// Run `sweep` twice and compare: the two executions with each other, then
/// the output with the record.
fn assert_pinned(sweep: &PinnedSweep) {
    let first = execute(sweep, 1);
    let second = execute(sweep, 3);
    assert!(
        first == second,
        "sweep {} is not deterministic: two executions of the same description wrote different \
         bytes\nfirst execution (1 worker):\n{}second execution (3 workers):\n{}",
        sweep.name,
        render(&first),
        render(&second),
    );

    let recorded: Vec<(String, String)> = sweep
        .recorded
        .iter()
        .map(|(name, digest)| ((*name).to_string(), (*digest).to_string()))
        .collect();
    assert!(
        first == recorded,
        "sweep {} no longer writes the pinned bytes: prototype behaviour or encodings changed. \
         The recorded digests are the reference and are not to be edited; find the change that \
         moved the output.\nrecorded:\n{}written now:\n{}",
        sweep.name,
        render(&recorded),
        render(&first),
    );
}

#[test]
fn m2_smoke_output_is_pinned() {
    assert_pinned(&M2_SMOKE);
}

#[test]
fn m3_smoke_output_is_pinned() {
    assert_pinned(&M3_SMOKE);
}

#[test]
fn m5_smoke_output_is_pinned() {
    assert_pinned(&M5_SMOKE);
}

#[test]
fn symmetric_gated_capped_output_is_pinned() {
    assert_pinned(&SYMMETRIC_GATED_CAPPED);
}

#[test]
fn symmetric_ordered_output_is_pinned() {
    assert_pinned(&SYMMETRIC_ORDERED);
}

#[test]
fn churn_detail_output_is_pinned() {
    assert_pinned(&CHURN_DETAIL);
}
