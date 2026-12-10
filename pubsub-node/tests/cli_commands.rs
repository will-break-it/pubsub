//! The commands of the `pubsub-node` binary, run as a process: what each
//! prints, where it prints it, and the code it exits with.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The binary under test, as cargo built it for this test run.
fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pubsub-node"))
}

/// How long a command of these tests may run. Each of them ends by itself
/// in well under a second; one that has not ended by then waits for
/// something that will not come.
const PATIENCE: Duration = Duration::from_secs(60);

/// Runs the binary with `args` and waits for it to end. A command that does
/// not end is stopped, and the test fails.
fn run(args: &[&str]) -> Output {
    let mut child = binary()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary under test starts");
    let started = Instant::now();
    loop {
        if child
            .try_wait()
            .expect("the child can be waited for")
            .is_some()
        {
            return child.wait_with_output().expect("the output is read");
        }
        if started.elapsed() > PATIENCE {
            child.kill().expect("the child is stopped");
            child.wait().expect("the child ended");
            panic!("`pubsub-node {}` did not end", args.join(" "));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("standard output is UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("standard error is UTF-8")
}

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .to_str()
        .expect("the fixture path is UTF-8")
        .to_owned()
}

mod prototype {
    use super::{fixture, run, stderr, stdout};

    // The flags of the command that had no subcommands are the flags of
    // `prototype`, and of nothing else.
    #[test]
    fn the_former_flat_flags_are_refused_at_the_top_level() {
        let output = run(&[
            "--self-id",
            "alice",
            "--subscription-list",
            &fixture("subscription-list.toml"),
            "--topic-registry",
            &fixture("topic-registry.toml"),
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert!(stdout(&output).is_empty());
    }

    #[test]
    fn its_help_lists_the_flags_it_always_had() {
        let output = run(&["prototype", "--help"]);
        assert_eq!(output.status.code(), Some(0));
        let help = stdout(&output);
        for flag in [
            "--self-id",
            "--subscription-list",
            "--topic-registry",
            "--genesis",
            "--relay-bucket-count",
            "--relay-pick-count",
            "--relay-accept-cap",
            "--relay-symmetric",
            "--relay-accept-unverified",
            "--publisher-bucket-count",
            "--publisher-pick-count",
            "--publisher-accept-cap",
            "--publisher-accept-unverified",
            "--selection-seed",
            "--fanout-strategy",
            "--log-level",
        ] {
            assert!(help.contains(flag), "the help does not name {flag}");
        }
    }

    // A flag combination the prototype refuses ends the process with the
    // code of a usage error, before any file is read.
    #[test]
    fn a_refused_flag_combination_exits_with_the_usage_code() {
        let output = run(&[
            "prototype",
            "--self-id",
            "alice",
            "--subscription-list",
            "no-such-file.toml",
            "--topic-registry",
            "no-such-file.toml",
            "--relay-bucket-count",
            "1",
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).contains("--relay-bucket-count must be at least 2"));
        assert!(stdout(&output).is_empty());
    }

    // A registry file that cannot be read is a usage error too, as it was.
    #[test]
    fn a_missing_registry_file_exits_with_the_usage_code() {
        let output = run(&[
            "prototype",
            "--self-id",
            "alice",
            "--subscription-list",
            "no-such-file.toml",
            "--topic-registry",
            &fixture("topic-registry.toml"),
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).contains("no-such-file.toml"));
    }

    // Without a subcommand nothing runs, and the usage names the commands.
    #[test]
    fn a_missing_subcommand_is_a_usage_error() {
        let output = run(&[]);
        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).contains("prototype"));
        assert!(stderr(&output).contains("key"));
    }
}

mod key {
    use std::path::Path;

    use pubsub_node::cip::bech32::decode_public_key;
    use pubsub_node::cip::registration::verify_proof;
    use pubsub_node::crypto::keyfile::{read_secret, write_new_secret, SECRET_HRP};
    use pubsub_node::{Ed25519Signer, Ed25519Verifier};

    use super::{run, stderr, stdout};

    fn text(path: &Path) -> &str {
        path.to_str().expect("the path is UTF-8")
    }

    /// The public key on the two lines a command printed: Bech32, then the
    /// same 32 bytes in hexadecimal digits.
    fn printed_key(out: &str) -> [u8; 32] {
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "two lines: {out:?}");
        assert!(lines[0].starts_with("pubsub1"), "{}", lines[0]);
        let key = decode_public_key(lines[0]).expect("the first line is a Bech32 key");
        assert_eq!(
            lines[1],
            hex::encode(key),
            "the second line is the key in hex"
        );
        key
    }

    #[test]
    fn generate_writes_a_key_file_and_prints_bech32_then_hex() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let output = run(&["key", "generate", "--out", text(&path)]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(stderr(&output).is_empty());
        let printed = printed_key(&stdout(&output));
        let signer = read_secret(&path).expect("the file is a secret key file");
        assert_eq!(signer.public_key_bytes(), printed);
    }

    #[test]
    fn generate_refuses_to_overwrite() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let first = run(&["key", "generate", "--out", text(&path)]);
        assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
        let before = std::fs::read(&path).expect("the key file");

        let second = run(&["key", "generate", "--out", text(&path)]);
        assert_eq!(second.status.code(), Some(2));
        assert!(stdout(&second).is_empty());
        assert!(
            stderr(&second).contains("already exists"),
            "{}",
            stderr(&second)
        );
        assert_eq!(std::fs::read(&path).expect("the key file"), before);
    }

    #[test]
    fn show_prints_what_generate_printed() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let generated = run(&["key", "generate", "--out", text(&path)]);
        let shown = run(&["key", "show", "--key", text(&path)]);
        assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
        assert_eq!(stdout(&shown), stdout(&generated));
        printed_key(&stdout(&shown));
    }

    #[test]
    fn the_printed_registration_proof_verifies() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let node_id = printed_key(&stdout(&run(&["key", "generate", "--out", text(&path)])));
        let operator = [0xdd_u8; 28];
        let output = run(&[
            "key",
            "registration-proof",
            "--key",
            text(&path),
            "--operator",
            &hex::encode(operator),
        ]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let out = stdout(&output);
        assert_eq!(out.len(), 129, "128 digits and a line end: {out:?}");
        let proof = hex::decode(out.trim_end()).expect("the proof is hex");
        assert!(verify_proof(&Ed25519Verifier, &node_id, &operator, &proof));
        assert!(!verify_proof(
            &Ed25519Verifier,
            &node_id,
            &[0xde; 28],
            &proof
        ));
    }

    // The key of a known seed, through the process: the public key and the
    // proof are the values another Ed25519 implementation gives.
    #[test]
    fn a_known_key_prints_its_known_public_key_and_proof() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("seed-one.sk");
        write_new_secret(&path, &Ed25519Signer::from_seed(&[1; 32])).expect("a key file");
        let shown = run(&["key", "show", "--key", text(&path)]);
        assert_eq!(
            stdout(&shown),
            "pubsub132yw8ht5p8cetl2jmvknewjawt9xwzdlrk2pyxlnwjyqrdq0dawq6aq2vn\n\
             8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\n"
        );
        let proof = run(&[
            "key",
            "registration-proof",
            "--key",
            text(&path),
            "--operator",
            &"dd".repeat(28),
        ]);
        assert_eq!(
            stdout(&proof),
            "2b2d55ffdf7a0108945c39e6f357e3015973c5fb549cb5d28946b16e662ce7cc\
             9bb27e0e6e9c22c2343cb3328d63de531c9d6623fb799e89f9f5212d8807670d\n"
        );
    }

    #[test]
    fn an_operator_that_is_no_hash_is_a_usage_error() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        assert_eq!(
            run(&["key", "generate", "--out", text(&path)])
                .status
                .code(),
            Some(0)
        );
        for operator in ["", "dd", &"dd".repeat(29), &"zz".repeat(28)] {
            let output = run(&[
                "key",
                "registration-proof",
                "--key",
                text(&path),
                "--operator",
                operator,
            ]);
            assert_eq!(output.status.code(), Some(2), "{operator:?}");
            assert!(stdout(&output).is_empty());
            assert!(stderr(&output).contains("56 hexadecimal digits"));
        }
    }

    #[test]
    fn a_key_file_that_cannot_be_used_is_a_usage_error() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let absent = dir.path().join("absent.sk");
        for args in [
            vec!["key", "show", "--key", text(&absent)],
            vec![
                "key",
                "registration-proof",
                "--key",
                text(&absent),
                "--operator",
                "00000000000000000000000000000000000000000000000000000000",
            ],
        ] {
            let output = run(&args);
            assert_eq!(output.status.code(), Some(2));
            assert!(stdout(&output).is_empty());
            assert!(stderr(&output).contains("absent.sk"), "{}", stderr(&output));
        }
    }

    // What the process writes, on either stream, never holds the secret.
    #[test]
    fn no_command_prints_the_secret_key() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let path = dir.path().join("node.sk");
        let public = dir.path().join("node.pub");
        let mut printed = String::new();
        for args in [
            vec![
                "key",
                "generate",
                "--out",
                text(&path),
                "--public-out",
                text(&public),
            ],
            vec!["key", "generate", "--out", text(&path)],
            vec!["key", "show", "--key", text(&path)],
            vec![
                "key",
                "registration-proof",
                "--key",
                text(&path),
                "--operator",
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            ],
        ] {
            let output = run(&args);
            printed.push_str(&stdout(&output));
            printed.push_str(&stderr(&output));
        }
        let file = std::fs::read_to_string(&path).expect("the key file");
        assert!(file.starts_with(SECRET_HRP));
        assert!(!printed.contains(SECRET_HRP), "{printed}");
        assert!(!printed.contains(file.trim_end()));
    }

    #[test]
    fn the_help_names_the_three_key_commands() {
        let output = run(&["key", "--help"]);
        assert_eq!(output.status.code(), Some(0));
        let help = stdout(&output);
        for command in ["generate", "show", "registration-proof"] {
            assert!(help.contains(command), "the help does not name {command}");
        }
    }
}
