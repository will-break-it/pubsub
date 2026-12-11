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
    finish(binary().args(args), args, |_| {})
}

/// The same, started in the directory `dir`.
fn run_in(dir: &Path, args: &[&str]) -> Output {
    finish(binary().args(args).current_dir(dir), args, |_| {})
}

/// Starts `command` and waits for it to end, calling `meanwhile` with the
/// process's id every few milliseconds until it has. A command that does
/// not end is stopped, and the test fails.
fn finish(command: &mut Command, args: &[&str], mut meanwhile: impl FnMut(u32)) -> Output {
    let mut child = command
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
        meanwhile(child.id());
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

// What the program says it is, to whoever asks for its help.
#[test]
fn the_help_begins_with_what_the_program_is() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    let help = stdout(&output);
    assert_eq!(
        help.lines().next(),
        Some("The pubsub node: run a node, its key files, and the single-process prototype")
    );
    assert!(help.contains("Usage: pubsub-node <COMMAND>"), "{help}");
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

    // The same for the second file the command reads, once the first was
    // read: the topic registry.
    #[test]
    fn a_missing_topic_registry_exits_with_the_usage_code() {
        let output = run(&[
            "prototype",
            "--self-id",
            "alice",
            "--subscription-list",
            &fixture("subscription-list.toml"),
            "--topic-registry",
            "no-such-registry.toml",
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert!(stdout(&output).is_empty());
        let said = stderr(&output);
        assert!(said.contains("no-such-registry.toml"), "{said}");
    }

    /// Runs the prototype with the two registry files and returns what it
    /// wrote to standard error. It is to end at once with the code of a
    /// usage error and nothing on standard output.
    fn refused_with(subscription_list: &str, topic_registry: &str) -> String {
        let output = run(&[
            "prototype",
            "--self-id",
            "alice",
            "--subscription-list",
            subscription_list,
            "--topic-registry",
            topic_registry,
        ]);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stdout(&output).is_empty());
        stderr(&output)
    }

    // A secret key file named as either registry file is refused, and
    // nothing of the key is written: the same binary makes key files, and
    // what it writes to standard error is read on a terminal and kept in
    // logs. The refusal still says which file, and where in it.
    #[test]
    fn a_key_file_named_as_a_registry_file_is_refused_and_not_shown() {
        use pubsub_node::crypto::keyfile::{write_new_secret, SECRET_HRP};

        let dir = tempfile::tempdir().expect("a directory for the test");
        let key = dir.path().join("node.sk");
        write_new_secret(&key, &pubsub_node::Ed25519Signer::from_seed(&[7; 32]))
            .expect("a key file");
        let secret = std::fs::read_to_string(&key).expect("the key file is text");
        let secret = secret.trim_end();
        assert!(secret.starts_with(SECRET_HRP) && secret.len() > 40);
        let key = key.to_str().expect("the path is UTF-8");

        for said in [
            refused_with(key, &fixture("topic-registry.toml")),
            refused_with(&fixture("subscription-list.toml"), key),
        ] {
            assert!(!said.contains(secret), "{said}");
            assert!(!said.contains(SECRET_HRP), "{said}");
            let data = &secret[SECRET_HRP.len()..];
            for part in [&data[..12], &data[20..32], &data[data.len() - 12..]] {
                assert!(!said.contains(part), "{said}");
            }
            assert!(said.contains("node.sk"), "{said}");
            assert!(said.contains("line 1"), "{said}");
            assert_eq!(said.lines().count(), 1, "{said}");
        }
    }

    // A registry file with a value of another type than its key takes, or
    // with a key the format does not have: the refusal says where, what
    // the key takes and which key is not known, and not what the file has
    // there.
    #[test]
    fn a_refused_registry_file_is_told_by_place_and_key_and_not_by_value() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).expect("the file is written");
            path.to_str().expect("the path is UTF-8").to_owned()
        };

        let wrong_type = "[[entry]]\nnode_id = \"a\"\ntopics = \"s3cr3t\"\n";
        let said = refused_with(
            &write("subscriptions.toml", wrong_type),
            &fixture("topic-registry.toml"),
        );
        assert!(!said.contains("s3cr3t"), "{said}");
        assert!(said.contains("subscriptions.toml"), "{said}");
        assert!(said.contains("line 3, column 10"), "{said}");
        assert!(said.contains("expected a sequence"), "{said}");

        let unknown_key = "[[topic]]\nid = \"weather\"\nowner = \"s3cr3t\"\n";
        let said = refused_with(
            &fixture("subscription-list.toml"),
            &write("topics.toml", unknown_key),
        );
        assert!(!said.contains("s3cr3t"), "{said}");
        assert!(said.contains("topics.toml"), "{said}");
        assert!(said.contains("line 3"), "{said}");
        assert!(said.contains("unknown field `owner`"), "{said}");
    }

    // Started with files it can read, the prototype runs until it is
    // interrupted, and then ends by itself with the code of success.
    //
    // The interrupt is sent once the process has installed its handler,
    // which `/proc` shows: one sent earlier would end the process the way
    // the system ends any, and say nothing of the command.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_interrupt_ends_the_running_prototype_with_success() {
        use std::process::Command;

        /// Whether the process catches the interrupt signal, which is
        /// number 2 and the second bit of the mask `SigCgt`.
        fn catches_interrupt(pid: u32) -> bool {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            status
                .lines()
                .find_map(|line| line.strip_prefix("SigCgt:"))
                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                .is_some_and(|mask| mask & 0b10 != 0)
        }

        let (subscriptions, topics) = (
            fixture("subscription-list.toml"),
            fixture("topic-registry.toml"),
        );
        let args = [
            "prototype",
            "--self-id",
            "alice",
            "--subscription-list",
            &subscriptions,
            "--topic-registry",
            &topics,
        ];
        let mut interrupts = 0_u32;
        let output = super::finish(super::binary().args(args), &args, |pid| {
            // Again while it runs: the handler stays, and a signal that
            // came between its installation and the command's wait for
            // it is not the last.
            if catches_interrupt(pid) {
                let sent = Command::new("kill")
                    .args(["-INT", &pid.to_string()])
                    .status()
                    .expect("kill runs");
                interrupts += u32::from(sent.success());
            }
        });
        assert!(interrupts >= 1, "the process never waited for an interrupt");
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(stdout(&output).is_empty());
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

    // The two files of `generate` are one file by two spellings: nothing
    // is written, where the secret key file would be left without its
    // public file.
    #[test]
    fn generate_writes_nothing_when_its_two_files_are_one() {
        let dir = tempfile::tempdir().expect("a directory for the test");
        for (out, public_out) in [("a.sk", "./a.sk"), ("./a.sk", "a.sk"), ("a.sk", "a.sk")] {
            let output = super::run_in(
                dir.path(),
                &["key", "generate", "--out", out, "--public-out", public_out],
            );
            assert_eq!(output.status.code(), Some(2), "{out} and {public_out}");
            assert!(stdout(&output).is_empty(), "{}", stdout(&output));
            assert!(stderr(&output).contains("same file"), "{}", stderr(&output));
            assert!(!dir.path().join("a.sk").exists(), "{out} and {public_out}");
        }
        // Two files are written.
        let output = super::run_in(
            dir.path(),
            &[
                "key",
                "generate",
                "--out",
                "a.sk",
                "--public-out",
                "./a.pub",
            ],
        );
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(dir.path().join("a.sk").exists() && dir.path().join("a.pub").exists());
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

mod run {
    use std::path::Path;

    use pubsub_node::chain::{DevnetChain, DevnetGenesis};
    use pubsub_node::crypto::keyfile::write_new_secret;
    use pubsub_node::Ed25519Signer;

    use super::{binary, run, run_in, stderr, stdout, PATIENCE};

    /// A devnet in `root` and the configuration file of one node on it,
    /// whose key file is written if `with_key`. Returns the file's path.
    fn node_files(root: &Path, with_key: bool) -> String {
        DevnetChain::init(
            &root.join("chain"),
            &DevnetGenesis {
                system_start_unix_ms: 1_700_000_000_000,
                slot_length_ms: 1_000,
            },
        )
        .expect("a devnet");
        let node = root.join("node");
        std::fs::create_dir(&node).expect("the node's directory");
        if with_key {
            write_new_secret(&node.join("node.sk"), &Ed25519Signer::from_seed(&[7; 32]))
                .expect("the key file");
        }
        let text = r#"
[node]
key_file = "node.sk"
data_dir = "data"

[deployment]
parameter_script_hash = "50505050505050505050505050505050505050505050505050505050"

[chain]
source = "devnet"
devnet_dir = "../chain"
devnet_clock = "system"

[transport]
listen = "127.0.0.1:0"
allow_private_addresses = true

[profile]
pick_count = 10
admission_budget = 24
adversarial_fraction = "1/5"
failure_target = "1/10000"
honest_downtime = "0/1"
adversary_identities = "all"
confirmation_depth = 0
population_min = 1
population_max = 40
beacon_bias_bits = 0
"#;
        let path = node.join("node.toml");
        std::fs::write(&path, text).expect("the configuration file");
        path.to_str().expect("UTF-8").to_owned()
    }

    // The node writes one line to standard output, the node's identifier
    // and its two addresses, and nothing else; at the end of its input it
    // stops, with code 0.
    #[test]
    fn the_node_writes_one_start_up_line_and_stops_at_the_end_of_its_input() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let config = node_files(root.path(), true);
        let output = run(&["run", "--config", &config, "--exit-on-stdin-eof"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let out = stdout(&output);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 1, "{out}");
        let line: serde_json::Value = serde_json::from_str(lines[0]).expect("JSON");
        let keys: Vec<&String> = line.as_object().expect("an object").keys().collect();
        assert_eq!(keys, ["control", "listen", "node_id"]);
        assert_eq!(
            line["node_id"],
            serde_json::Value::from(hex::encode(
                Ed25519Signer::from_seed(&[7; 32]).public_key_bytes()
            ))
        );
        let control = line["control"].as_str().expect("text");
        assert!(control.starts_with("unix:"), "{control}");
        assert!(control.ends_with("node/data/control.sock"), "{control}");
        let listen = line["listen"].as_str().expect("text");
        assert!(
            listen.starts_with("127.0.0.1:") && !listen.ends_with(":0"),
            "{listen}"
        );
        // The socket went with the node.
        assert!(!root.path().join("node/data/control.sock").exists());
    }

    #[test]
    fn a_configuration_that_cannot_be_read_is_exit_code_2() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let missing = root.path().join("absent.toml");
        let output = run(&["run", "--config", missing.to_str().expect("UTF-8")]);
        assert_eq!(output.status.code(), Some(2));
        assert!(stdout(&output).is_empty());
    }

    // A key file that is not there is a refusal of the file, exit code 2,
    // and the refusal names the setting, not the path.
    #[test]
    fn a_missing_key_file_is_exit_code_2_and_names_the_setting() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let config = node_files(root.path(), false);
        let output = run(&["run", "--config", &config, "--exit-on-stdin-eof"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(stdout(&output).is_empty());
        let err = stderr(&output);
        assert!(err.contains("node.key_file: "), "{err}");
        assert!(!err.contains("node.sk"), "{err}");
    }

    // A configuration named by a relative path makes relative paths of
    // the node; the start-up line names the socket by an absolute one.
    #[test]
    fn the_start_up_line_names_the_socket_by_an_absolute_path() {
        let root = tempfile::tempdir().expect("a temporary directory");
        node_files(root.path(), true);
        let output = run_in(
            &root.path().join("node"),
            &["run", "--config", "node.toml", "--exit-on-stdin-eof"],
        );
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let line: serde_json::Value =
            serde_json::from_str(stdout(&output).trim_end()).expect("JSON");
        let control = line["control"].as_str().expect("text");
        let path = control.strip_prefix("unix:").expect("a Unix socket");
        assert!(Path::new(path).is_absolute(), "{control}");
    }

    // A SIGTERM sent as soon as the start-up line is read is a graceful
    // stop: exit code 0, and the socket is removed.
    #[cfg(unix)]
    #[test]
    fn a_sigterm_right_after_the_start_up_line_stops_the_node_gracefully() {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        use std::time::Instant;

        let root = tempfile::tempdir().expect("a temporary directory");
        let config = node_files(root.path(), true);
        let mut child = binary()
            .args(["run", "--config", &config])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the node starts");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("its output"))
            .read_line(&mut line)
            .expect("the start-up line");
        assert!(line.starts_with('{'), "{line}");
        let killed = std::process::Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .expect("kill runs");
        assert!(killed.success());
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("the child can be waited for") {
                break status;
            }
            if started.elapsed() > PATIENCE {
                child.kill().expect("the child is stopped");
                panic!("the node did not stop on SIGTERM");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(0), "{status:?}");
        assert!(!root.path().join("node/data/control.sock").exists());
    }
}
