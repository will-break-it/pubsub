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
//! The six sweeps, and the prototype inputs whose change fails their tests.
//! Every entry of the last column was changed in turn, alone, and the tests
//! of the rows that name it failed; ADR 0064 lists each change with the
//! tests it failed:
//!
//! | Sweep | Source | Fails when this changes |
//! |---|---|---|
//! | `m2-smoke` | shipped file | the relay pick draw (its domain and the topic bytes in its preimage), relay-link formation and fan-out, the manifest's strings |
//! | `m3-smoke` | shipped file | the above, and the publisher pick draw and seeding over publisher links |
//! | `m5-smoke` | shipped file | the two pick draws, relay-link formation and the manifest's strings as above; forwarding over both link kinds |
//! | `symmetric-gated-capped` | inline, 120 nodes | the unordered symmetric gate (its domain and the topic bytes in its preimage), as the dialer evaluates it and as the acceptor verifies it; the admissions budget and the explicit refusal |
//! | `symmetric-ordered` | inline, 120 nodes | the ordered symmetric gate, on both sides likewise; the admissions budget |
//! | `churn-detail` | inline, 120 nodes | the directional relay gate and the publisher gate, each on both sides; the accept cap of each seam; honest churn, a second publish per run, the per-node detail files |
//!
//! All but one kind of those failures is a moved digest. When fan-out is
//! withheld (altogether, on relay links, or on publisher links where both
//! kinds forward), the sweep stops at the instrument's own check that the
//! drain reached every node the link graph reaches, and the test fails
//! there, before a digest is compared. Fan-out that still reaches every
//! node but sends differently (no split horizon) moves the digests.
//!
//! In the three inline sweeps the honest class dials through the gate and the
//! adversarial class sets no `bucket_count`: it dials outside the gate, so
//! every honest acceptor is sent requests that fail the predicate and has to
//! drop them. That is what puts the acceptor's verification under the pin:
//! with it switched off, for the four predicates together or for any one
//! alone, the sweeps named above fail. Were both classes gated alike, no
//! acceptor would ever be shown a failing request and only the dialer's side
//! would be pinned.
//!
//! The pin sees what reaches an output file and nothing else. The sweeps
//! start from registration state written directly and drive the core with
//! three events only (`Heartbeat`, `Publish`, `MessageReceived`), carrying
//! correctly signed messages from authorised publishers. So the pin covers
//! the gate on both sides, the pick draws, admission with its cap and
//! explicit refusal, fan-out, honest churn, and the instrument itself (the
//! artifacts, the detail rows, mock keys written as hex). It does not cover
//! the following; each was changed alone and all six tests stayed green:
//!
//! - the byte order of the epoch nonce in the gate and pick preimages (the
//!   experiments keep the nonce at zero);
//! - the signed-byte layouts of messages and handshakes (mock signatures
//!   only ever meet their own verifier, so a uniform change moves no count);
//! - the epoch fold: the nonce it stores and the admissions budget it
//!   refunds (`Event::Epoch` is never fired);
//! - the removal of a pending dial when the peer answers `Rejected`;
//! - the drop and severance on a signature that does not verify, and the
//!   publisher-authorisation check (no such message is ever sent);
//! - the registry folds, `Synced`, `Shutdown` and the receipt of
//!   `Terminated` (not driven; each was made to do nothing);
//! - log output: the drop-cause tags on the paths the sweeps do run, and the
//!   receive trace (no log reaches an artifact);
//! - the alias branch of a peer id's text form (experiment keys are 39-byte
//!   mock keys whose prefix is not UTF-8; they are written as hex).
//!
//! Those behaviours and bytes are guarded by the unit tests of the code that
//! produces them, and by byte vectors and reference copies where no test
//! exists yet; this suite does not guard them.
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
/// budget set on the honest class. The adversarial class is ungated and
/// dials every node: about three in four of its requests to an honest node
/// fail the gate and are dropped by the acceptor's verification, the rest take
/// part in the race for the budget, which binds, so the explicit refusal
/// path runs.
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
            "c9d719f734b889ec8ec202b9ba3b27d7fd18be17ba6bd4e1fa161dbca29aabd2",
        ),
        (
            "runs.jsonl",
            "11c297b19a1449f8fc8ea7f2a6bb9851f0ce9247a0572fd8bea2b92de26981e6",
        ),
    ],
};

/// The same shape under the ordered symmetric comparison predicate, which
/// draws under its own gate domain and is verified by the acceptor in the
/// dialer's direction.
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
            "88a89a9d4fd96f9773cdaedc0765004b06184caea7e5d72e036a78ebdfc65ba3",
        ),
        (
            "runs.jsonl",
            "a26c121bcb97b272a01030171113fb7d543ae7dcadb2f849c11943f1dbea9b77",
        ),
    ],
};

/// Directional links with the relay and the publisher seam both gated and
/// capped on the honest class, honest churn, two publishes per run, and the
/// per-node detail files — one per run — pinned beside the three main
/// artifacts. The adversarial class picks on both seams without a gate, so
/// honest acceptors verify and drop most of its requests on either seam, and
/// both caps bind.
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
        publisher = { pick_count = 3 }
        fanout = "silent-relay"

        [execution]
        runs_per_experiment = 4
        publishes_per_run = 2
    "#,
    per_node_detail: true,
    recorded: &[
        (
            "aggregates.json",
            "7d6f09b61ce282325091267f03520039b8a746457910abfa771dfcc3c6bb999d",
        ),
        (
            "manifest.json",
            "73c5b4cd8086e3c22b5f2aa3614ef0e36a6ccf9c9b8e3bb5efed4a1336e23a06",
        ),
        (
            "run-000000-detail.jsonl",
            "c8ba05066a3a89298f65fee2b9599438afa2ab8eca0bd1e6036cc1ed063ca6b3",
        ),
        (
            "run-000001-detail.jsonl",
            "94940c1f47ce641bf7c75904fae493ec1e6524a7f5a71c7a7dc2da93b3fb6668",
        ),
        (
            "run-000002-detail.jsonl",
            "365a9ab8f84463407dcecd7f77e9ea6086dd29b4afb662f0f5208e56dd6dcf01",
        ),
        (
            "run-000003-detail.jsonl",
            "db7d067fcc25b519483d2eeee32539357f5e4a72e612f1739c693d302c71f637",
        ),
        (
            "runs.jsonl",
            "5e4f0bba6445e6d493deef291968c78bd12a5adc6fedc5fec1ae026c9e84baca",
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
