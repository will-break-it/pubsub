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
        Some(
            "The pubsub node: run a node, its key files, a local devnet, a running node's \
             local interface, and the single-process prototype"
        )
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

mod devnet {
    use std::path::Path;

    use super::{run, stderr, stdout};

    fn text(path: &Path) -> &str {
        path.to_str().expect("UTF-8")
    }

    /// `devnet init` with `args` in `dir`; the run must succeed.
    fn init(dir: &Path, args: &[&str]) -> String {
        let mut all = vec!["devnet", "init", "--dir", text(dir)];
        all.extend_from_slice(args);
        let output = run(&all);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        stdout(&output)
    }

    fn show(dir: &Path) -> serde_json::Value {
        let output = run(&["devnet", "show", "--dir", text(dir), "--json"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        serde_json::from_str(stdout(&output).trim_end()).expect("one JSON object")
    }

    fn tx(dir: &Path, args: &[&str]) -> std::process::Output {
        let mut all = vec!["devnet", "tx", "--dir", text(dir)];
        all.extend_from_slice(args);
        run(&all)
    }

    // `init` prints the devnet and a line per node; a second `init` on the
    // same directory is exit code 2, and the refusal does not repeat the
    // path.
    #[test]
    fn init_twice_on_one_directory_is_exit_code_2() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("net");
        let out = init(&dir, &["--nodes", "2", "--seed", "1", "--base-port", "0"]);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        assert!(lines[0].starts_with("devnet "), "{out}");
        assert!(lines[1].starts_with("node 0 pubsub1"), "{out}");
        assert!(lines[2].starts_with("node 1 pubsub1"), "{out}");

        let again = run(&["devnet", "init", "--dir", text(&dir), "--nodes", "1"]);
        assert_eq!(again.status.code(), Some(2));
        assert!(stdout(&again).is_empty());
        let err = stderr(&again);
        assert!(err.contains("not empty"), "{err}");
        assert!(!err.contains(text(&dir)), "{err}");
    }

    // `show --json` is one object: the manifest, the slot and epoch, and
    // the registries as the chain holds them.
    #[test]
    fn show_json_parses_and_lists_the_genesis() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("net");
        init(
            &dir,
            &[
                "--nodes",
                "2",
                "--ghosts",
                "1",
                "--seed",
                "2",
                "--clock",
                "chain-log",
            ],
        );
        let shown = show(&dir);
        assert_eq!(shown["tip_slot"], 0);
        assert_eq!(shown["epoch"], 0);
        assert_eq!(shown["manifest"]["clock"], "chain-log");
        assert_eq!(shown["topics"].as_array().expect("topics").len(), 1);
        assert_eq!(shown["topics"][0]["alias"], "t0");
        let nodes = shown["nodes"].as_array().expect("nodes");
        assert_eq!(nodes.len(), 3, "two nodes and a ghost");
        assert_eq!(
            nodes.iter().filter(|node| node["index"].is_null()).count(),
            1,
            "the ghost has no index"
        );
        let text = run(&["devnet", "show", "--dir", text(&dir)]);
        assert_eq!(text.status.code(), Some(0));
        assert!(stdout(&text)
            .lines()
            .any(|line| line.starts_with("topic t0 ")));
    }

    // `tick` moves a chain-log devnet's time, and is refused on a devnet
    // of the system's clock; zero slots is not a tick.
    #[test]
    fn tick_moves_a_chain_log_devnet_and_is_refused_on_the_system_clock() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let log = root.path().join("log");
        init(
            &log,
            &["--nodes", "1", "--clock", "chain-log", "--base-port", "0"],
        );
        let ticked = run(&["devnet", "tick", "--dir", text(&log), "--slots", "5"]);
        assert_eq!(ticked.status.code(), Some(0), "{}", stderr(&ticked));
        assert_eq!(stdout(&ticked).trim_end(), "slot 5");
        assert_eq!(show(&log)["tip_slot"], 5);
        let zero = run(&["devnet", "tick", "--dir", text(&log), "--slots", "0"]);
        assert_eq!(zero.status.code(), Some(2));

        let system = root.path().join("system");
        init(&system, &["--nodes", "1", "--base-port", "0"]);
        let refused = run(&["devnet", "tick", "--dir", text(&system), "--slots", "1"]);
        assert_eq!(refused.status.code(), Some(2));
        assert!(
            stderr(&refused).contains("system's clock"),
            "{}",
            stderr(&refused)
        );
    }

    /// A one-node chain-log devnet in `root`, with a second, open topic
    /// `news` that `create-topic` made.
    fn with_news(root: &Path) -> std::path::PathBuf {
        let dir = root.join("net");
        init(
            &dir,
            &[
                "--nodes",
                "1",
                "--seed",
                "4",
                "--clock",
                "chain-log",
                "--base-port",
                "0",
            ],
        );
        // A new topic, in the manifest under its alias.
        let created = ok(&tx(
            &dir,
            &["create-topic", "--alias", "news", "--policy", "open"],
        ));
        assert!(created.starts_with("created topic news "), "{created}");
        let shown = show(&dir);
        assert_eq!(shown["manifest"]["topic"][1]["alias"], "news");
        assert_eq!(shown["topics"].as_array().expect("topics").len(), 2);

        dir
    }

    fn ok(output: &std::process::Output) -> String {
        assert_eq!(output.status.code(), Some(0), "{}", stderr(output));
        stdout(output)
    }

    // A topic's transactions as `show` sees them.
    #[test]
    fn the_topic_transactions_change_what_show_lists() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = with_news(root.path());
        // A restricted policy lists its publisher keys.
        let publisher = "11".repeat(32);
        ok(&tx(
            &dir,
            &[
                "set-policy",
                "--topic",
                "news",
                "--policy",
                "restricted",
                "--publisher",
                &publisher,
            ],
        ));
        let topic = show(&dir)["topics"]
            .as_array()
            .expect("topics")
            .iter()
            .find(|topic| topic["alias"] == "news")
            .cloned()
            .expect("news");
        assert_eq!(topic["policy"], "restricted");
        assert_eq!(
            topic["publishers"],
            serde_json::json!([{ "key": publisher, "scheme": "ed25519" }])
        );

        // An end, and its withdrawal.
        ok(&tx(
            &dir,
            &["announce-end", "--topic", "news", "--at-epoch", "3"],
        ));
        let ends = |shown: serde_json::Value| {
            shown["topics"]
                .as_array()
                .expect("topics")
                .iter()
                .find(|topic| topic["alias"] == "news")
                .expect("news")["ends_at"]
                .clone()
        };
        assert_eq!(ends(show(&dir)), 3);
        ok(&tx(&dir, &["cancel-end", "--topic", "news"]));
        assert!(ends(show(&dir)).is_null());
    }

    // Operators who create topics at once each get theirs, in the chain
    // and in the manifest.
    #[test]
    fn concurrent_transactions_are_written_one_after_another() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = with_news(root.path());
        let children: Vec<_> = (0..8)
            .map(|i| {
                super::binary()
                    .args([
                        "devnet",
                        "tx",
                        "--dir",
                        text(&dir),
                        "create-topic",
                        "--alias",
                        &format!("c{i}"),
                        "--policy",
                        "open",
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("the command starts")
            })
            .collect();
        for child in children {
            ok(&child.wait_with_output().expect("it ends"));
        }
        let shown = show(&dir);
        assert_eq!(shown["topics"].as_array().expect("topics").len(), 10);
        let aliases = shown["manifest"]["topic"]
            .as_array()
            .expect("aliases")
            .len();
        assert_eq!(aliases, 10, "{}", shown["manifest"]);
    }

    // On a chain-log devnet a transaction is written at the slot of the
    // log's last record, and moves no time.
    #[test]
    fn a_transaction_is_written_at_the_logs_last_slot() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = with_news(root.path());
        ok(&run(&[
            "devnet",
            "tick",
            "--dir",
            text(&dir),
            "--slots",
            "7",
        ]));
        let ended = ok(&tx(
            &dir,
            &["announce-end", "--topic", "news", "--at-epoch", "1"],
        ));
        assert!(ended.trim_end().ends_with("at slot 7"), "{ended}");
        assert_eq!(show(&dir)["tip_slot"], 7);
        // Epoch 1 starts at slot 34; at slot 31 the notice of 3 slots is
        // still met, at slot 32 it is not.
        ok(&run(&[
            "devnet",
            "tick",
            "--dir",
            text(&dir),
            "--slots",
            "24",
        ]));
        ok(&tx(&dir, &["cancel-end", "--topic", "news"]));
        ok(&run(&[
            "devnet",
            "tick",
            "--dir",
            text(&dir),
            "--slots",
            "1",
        ]));
        let late = tx(
            &dir,
            &["announce-end", "--topic", "news", "--at-epoch", "1"],
        );
        assert_eq!(late.status.code(), Some(2), "{}", stderr(&late));
    }

    // A node's transactions as `show` sees them; a transaction the registry
    // would refuse is exit code 2 and writes nothing.
    #[test]
    fn the_node_transactions_change_what_show_lists() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = with_news(root.path());
        // A node registered from a key file of its own, on that topic.
        let key = root.path().join("extra.sk");
        let generated = run(&["key", "generate", "--out", text(&key)]);
        assert_eq!(generated.status.code(), Some(0));
        let bech32 = stdout(&generated).lines().next().expect("a key").to_owned();
        ok(&tx(
            &dir,
            &[
                "register-node",
                "--key",
                text(&key),
                "--topics",
                "t0,news",
                "--endpoint",
                "127.0.0.1:4999",
            ],
        ));
        let registered = |shown: &serde_json::Value| {
            shown["nodes"]
                .as_array()
                .expect("nodes")
                .iter()
                .find(|node| node["bech32"] == bech32.as_str())
                .cloned()
                .expect("the new node")
        };
        let node = registered(&show(&dir));
        assert_eq!(node["topics"], serde_json::json!(["t0", "news"]));
        assert_eq!(node["endpoints"], serde_json::json!(["127.0.0.1:4999"]));

        // A key file that is not there is the command's to fix, and the
        // refusal does not repeat its path.
        let absent = root.path().join("absent-key.sk");
        let unread = tx(
            &dir,
            &["register-node", "--key", text(&absent), "--topics", "t0"],
        );
        assert_eq!(unread.status.code(), Some(2), "{}", stderr(&unread));
        assert!(
            !stderr(&unread).contains("absent-key"),
            "{}",
            stderr(&unread)
        );

        // Registered twice is refused, and the log does not grow.
        let log = dir.join("chain/chain.log");
        let before = std::fs::read(&log).expect("the log");
        let twice = tx(
            &dir,
            &["register-node", "--key", text(&key), "--topics", "t0"],
        );
        assert_eq!(twice.status.code(), Some(2));
        assert_eq!(std::fs::read(&log).expect("the log"), before);

        ok(&tx(
            &dir,
            &["update-node", "--node", &bech32, "--topics", "news"],
        ));
        assert_eq!(
            registered(&show(&dir))["topics"],
            serde_json::json!(["news"])
        );

        // A withdrawal, and a claim before its epoch, which is refused.
        ok(&tx(&dir, &["retire-node", "--node", &bech32]));
        assert!(!registered(&show(&dir))["claimable_from"].is_null());
        let early = tx(&dir, &["claim-node", "--node", &bech32]);
        assert_eq!(early.status.code(), Some(2), "{}", stderr(&early));
    }
}

mod up {
    use std::io::{BufRead, BufReader};
    use std::path::Path;
    use std::process::{Child, Stdio};
    use std::time::Instant;

    use super::{binary, run, run_in, stderr, stdout, PATIENCE};

    fn text(path: &Path) -> &str {
        path.to_str().expect("UTF-8")
    }

    /// The lines of a process's standard error.
    fn errors_of(errors: BufReader<std::process::ChildStderr>) -> impl Iterator<Item = String> {
        errors.lines().map_while(Result::ok)
    }

    /// A `devnet up` that is stopped if the test ends before it does.
    struct Up(Child);

    impl Drop for Up {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // `devnet up` starts the nodes, registers the addresses they bound,
    // says where each is reached, reports a node that stops by itself, and
    // at SIGINT stops every other node and ends with 0.
    #[test]
    fn up_runs_the_nodes_until_interrupted() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("net");
        let init = run(&[
            "devnet",
            "init",
            "--dir",
            text(&dir),
            "--nodes",
            "2",
            "--clock",
            "chain-log",
            "--base-port",
            "0",
            "--seed",
            "7",
        ]);
        assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

        let mut up = Up(binary()
            .args(["devnet", "up", "--dir", text(&dir)])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("`devnet up` starts"));
        let mut lines = BufReader::new(up.0.stdout.take().expect("its output")).lines();
        let mut read = || lines.next().expect("a line").expect("UTF-8");
        let (first, second, ready) = (read(), read(), read());
        assert!(first.starts_with("node 0 pubsub1"), "{first}");
        assert!(second.starts_with("node 1 pubsub1"), "{second}");
        assert!(ready.starts_with("2 node(s) run"), "{ready}");
        let control = first
            .split_whitespace()
            .skip_while(|word| *word != "control")
            .nth(1)
            .expect("a control address")
            .to_owned();

        let status = run(&["ctl", "--socket", &control, "status"]);
        assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));

        // Each node's endpoint is the address it bound.
        let shown = run(&["devnet", "show", "--dir", text(&dir), "--json"]);
        let shown: serde_json::Value =
            serde_json::from_str(stdout(&shown).trim_end()).expect("one JSON object");
        let listen = first.rsplit(' ').next().expect("an address");
        assert!(shown.to_string().contains(listen), "{shown}");

        // A node that stops by itself is reported, and the others run on.
        let second_control = second
            .split_whitespace()
            .skip_while(|word| *word != "control")
            .nth(1)
            .expect("a control address")
            .to_owned();
        let shutdown = run(&["ctl", "--socket", &second_control, "shutdown"]);
        assert_eq!(shutdown.status.code(), Some(0), "{}", stderr(&shutdown));
        let stderr_of_up = BufReader::new(up.0.stderr.take().expect("its errors"));
        let (said, errors) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in errors_of(stderr_of_up) {
                if said.send(line).is_err() {
                    return;
                }
            }
        });
        let report = errors.recv_timeout(PATIENCE).expect("a report in time");
        assert_eq!(
            report,
            "pubsub-node: node 1 stopped by itself (exit code 0); the others run on"
        );
        let status = run(&["ctl", "--socket", &control, "status"]);
        assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));

        let interrupted = std::process::Command::new("kill")
            .args(["-INT", &up.0.id().to_string()])
            .status()
            .expect("kill runs");
        assert!(interrupted.success());
        let started = Instant::now();
        let ended = loop {
            if let Some(status) = up.0.try_wait().expect("the child can be waited for") {
                break status;
            }
            assert!(started.elapsed() < PATIENCE, "`devnet up` did not end");
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        reader.join().expect("the reader ends");
        let err: Vec<String> = errors.try_iter().collect();
        assert_eq!(ended.code(), Some(0), "{err:?}");
        assert!(err.is_empty(), "{err:?}");
        // The nodes stopped with it: their socket is gone.
        let gone = run(&["ctl", "--socket", &control, "status"]);
        assert_eq!(gone.status.code(), Some(1), "{}", stderr(&gone));
    }

    // `--only` starts the nodes it names; once every one of them has
    // stopped by itself, `devnet up` ends with 1.
    #[test]
    fn up_ends_when_every_node_it_runs_has_stopped() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("net");
        let init = run(&[
            "devnet",
            "init",
            "--dir",
            text(&dir),
            "--nodes",
            "2",
            "--clock",
            "chain-log",
            "--base-port",
            "0",
            "--seed",
            "8",
        ]);
        assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
        let mut up = Up(binary()
            .args(["devnet", "up", "--dir", text(&dir), "--only", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("`devnet up` starts"));
        let mut lines = BufReader::new(up.0.stdout.take().expect("its output")).lines();
        let first = lines.next().expect("a line").expect("UTF-8");
        assert!(first.starts_with("node 1 pubsub1"), "{first}");
        let ready = lines.next().expect("a line").expect("UTF-8");
        assert!(ready.starts_with("1 node(s) run"), "{ready}");
        assert!(
            !dir.join("node-0/node.log").exists(),
            "node 0 was not started"
        );
        let control = first
            .split_whitespace()
            .skip_while(|word| *word != "control")
            .nth(1)
            .expect("a control address")
            .to_owned();
        let shutdown = run(&["ctl", "--socket", &control, "shutdown"]);
        assert_eq!(shutdown.status.code(), Some(0), "{}", stderr(&shutdown));
        let started = Instant::now();
        let ended = loop {
            if let Some(status) = up.0.try_wait().expect("the child can be waited for") {
                break status;
            }
            assert!(started.elapsed() < PATIENCE, "`devnet up` did not end");
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let mut err = String::new();
        std::io::Read::read_to_string(&mut up.0.stderr.take().expect("its errors"), &mut err)
            .expect("UTF-8");
        assert_eq!(ended.code(), Some(1), "{err}");
        assert!(err.contains("node 1 stopped by itself"), "{err}");
        assert!(err.contains("every node has stopped"), "{err}");
    }

    // A devnet named by a relative directory, as the guide names it, runs
    // its nodes: their files are found from the devnet's directory.
    #[test]
    fn up_runs_a_devnet_named_by_a_relative_directory() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let init = run_in(
            root.path(),
            &[
                "devnet",
                "init",
                "--dir",
                "./net",
                "--nodes",
                "1",
                "--clock",
                "chain-log",
                "--base-port",
                "0",
                "--seed",
                "9",
            ],
        );
        assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
        let mut up = Up(binary()
            .args(["devnet", "up", "--dir", "./net"])
            .current_dir(root.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("`devnet up` starts"));
        let mut lines = BufReader::new(up.0.stdout.take().expect("its output")).lines();
        let first = lines.next().expect("a line").expect("UTF-8");
        assert!(first.starts_with("node 0 pubsub1"), "{first}");
        let ready = lines.next().expect("a line").expect("UTF-8");
        assert!(ready.starts_with("1 node(s) run"), "{ready}");
    }

    // A manifest edited so that a node's index is not its place is refused
    // as a manifest that cannot be used, not followed into a panic.
    #[test]
    fn up_refuses_a_manifest_whose_indices_are_out_of_place() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("net");
        let init = run(&[
            "devnet",
            "init",
            "--dir",
            text(&dir),
            "--nodes",
            "2",
            "--base-port",
            "0",
        ]);
        assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
        let manifest = dir.join("devnet.toml");
        let edited = std::fs::read_to_string(&manifest)
            .expect("the manifest")
            .replace("index = 1", "index = 5");
        std::fs::write(&manifest, edited).expect("written");
        let refused = run(&["devnet", "up", "--dir", text(&dir)]);
        assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
        assert!(!dir.join("node-0/node.log").exists(), "no node was started");
    }

    // A node `--only` names that the devnet does not have is a usage
    // error, said without the directory.
    #[test]
    fn up_refuses_a_node_the_devnet_does_not_have() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("net");
        let init = run(&[
            "devnet",
            "init",
            "--dir",
            text(&dir),
            "--nodes",
            "1",
            "--base-port",
            "0",
        ]);
        assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
        let refused = run(&["devnet", "up", "--dir", text(&dir), "--only", "0,3"]);
        assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
        assert!(stderr(&refused).contains("0 to 0"), "{}", stderr(&refused));
        assert!(
            !stderr(&refused).contains(text(&dir)),
            "{}",
            stderr(&refused)
        );
        assert!(!dir.join("node-0/node.log").exists(), "no node was started");
    }
}

mod ctl {
    use std::io::{BufRead, BufReader};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Stdio};

    use super::{binary, run, stderr, stdout};

    fn text(path: &Path) -> &str {
        path.to_str().expect("UTF-8")
    }

    /// A node of a one-node chain-log devnet, run as a process. It stops
    /// when its input ends, that is, when this is dropped.
    struct Running {
        _root: tempfile::TempDir,
        dir: PathBuf,
        config: PathBuf,
        topic: String,
        child: Child,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// A one-node chain-log devnet, its node not started: the devnet's
    /// directory, the node's configuration file and the topic's identifier.
    fn devnet() -> (tempfile::TempDir, PathBuf, PathBuf, String) {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("net");
        let output = run(&[
            "devnet",
            "init",
            "--dir",
            text(&dir),
            "--nodes",
            "1",
            "--clock",
            "chain-log",
            "--base-port",
            "0",
            "--seed",
            "5",
        ]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let manifest: toml::Value =
            toml::from_str(&std::fs::read_to_string(dir.join("devnet.toml")).expect("manifest"))
                .expect("TOML");
        let topic = manifest["topic"][0]["id"]
            .as_str()
            .expect("an id")
            .to_owned();
        let config = dir.join("node-0/node.toml");
        (root, dir, config, topic)
    }

    fn start() -> Running {
        let (root, dir, config, topic) = devnet();
        spawn(root, dir, config, topic)
    }

    fn spawn(root: tempfile::TempDir, dir: PathBuf, config: PathBuf, topic: String) -> Running {
        let mut child = binary()
            .args(["run", "--config", text(&config), "--exit-on-stdin-eof"])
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
        Running {
            _root: root,
            dir,
            config,
            topic,
            child,
        }
    }

    fn ctl(node: &Running, args: &[&str]) -> std::process::Output {
        let mut all = vec!["ctl", "--config", text(&node.config)];
        all.extend_from_slice(args);
        run(&all)
    }

    /// `messages`, `equivocation` and `gaps` on a stream of one message,
    /// published by `id`: the message held, no evidence, no gap; a range
    /// that runs downwards is a usage error.
    fn stream_queries(node: &Running, id: &str) {
        let held = ctl(
            node,
            &[
                "messages",
                "--topic",
                &node.topic,
                "--publisher",
                id,
                "--first",
                "0",
                "--last",
                "9",
            ],
        );
        assert_eq!(held.status.code(), Some(0), "{}", stderr(&held));
        let held: serde_json::Value =
            serde_json::from_str(stdout(&held).trim_end()).expect("one JSON object");
        let messages = held["messages"].as_array().expect("a list");
        assert_eq!(messages.len(), 1, "{held}");
        let cbor = hex::decode(messages[0].as_str().expect("hexadecimal")).expect("hexadecimal");
        let message =
            pubsub_node::control::codec::message_from_cbor(&cbor).expect("a message's CBOR");
        assert_eq!(message.plain.sequence, 0);
        assert_eq!(message.plain.payload.opaque_bytes().as_ref(), b"hello");
        assert!(held["next"].is_null(), "{held}");
        let evidence = ctl(
            node,
            &[
                "equivocation",
                "--topic",
                &node.topic,
                "--publisher",
                id,
                "--sequence",
                "0",
            ],
        );
        assert_eq!(evidence.status.code(), Some(0), "{}", stderr(&evidence));
        assert_eq!(stdout(&evidence).trim_end(), r#"{"evidence":null}"#);
        let gaps = ctl(node, &["gaps", "--topic", &node.topic, "--publisher", id]);
        assert_eq!(gaps.status.code(), Some(0), "{}", stderr(&gaps));
        assert_eq!(stdout(&gaps).trim_end(), "[]");
        let backwards = ctl(
            node,
            &[
                "messages",
                "--topic",
                &node.topic,
                "--publisher",
                id,
                "--first",
                "5",
                "--last",
                "4",
            ],
        );
        assert_eq!(backwards.status.code(), Some(2), "{}", stderr(&backwards));
    }

    // What `ctl` exits with: 0 done, 3 refused, 4 past its deadline, 1
    // with no node to talk to, 2 for a command it cannot use.
    #[test]
    fn ctl_exit_codes_against_a_running_node() {
        let node = start();

        let status = ctl(&node, &["status"]);
        assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
        let view: serde_json::Value =
            serde_json::from_str(stdout(&status).trim_end()).expect("one JSON object");
        assert!(view.get("phase").is_some(), "{view}");

        // The log stays before the first epoch: the node never runs it.
        let waited = ctl(
            &node,
            &["wait", "--phase", "running", "--timeout-ms", "300"],
        );
        assert_eq!(waited.status.code(), Some(4), "{}", stderr(&waited));

        // Before its first epoch the node takes no publication.
        let refused = ctl(
            &node,
            &["publish", "--topic", &node.topic, "--text", "early"],
        );
        assert_eq!(refused.status.code(), Some(3), "{}", stderr(&refused));
        assert!(
            stderr(&refused).contains("the node refused: "),
            "{}",
            stderr(&refused)
        );

        let unusable = ctl(&node, &["publish", "--topic", "zz", "--text", "x"]);
        assert_eq!(unusable.status.code(), Some(2));
        let unknown_phase = ctl(&node, &["wait", "--phase", "dancing"]);
        assert_eq!(unknown_phase.status.code(), Some(2));

        // Past the first epoch's start the node runs it, and publishes.
        let ticked = run(&["devnet", "tick", "--dir", text(&node.dir), "--slots", "5"]);
        assert_eq!(ticked.status.code(), Some(0), "{}", stderr(&ticked));
        let running = ctl(
            &node,
            &["wait", "--phase", "running", "--timeout-ms", "60000"],
        );
        assert_eq!(running.status.code(), Some(0), "{}", stderr(&running));
        // A lone node ends its first catch-up round when the round's
        // time, counted in slots, has passed: the publication waits for
        // it, and goes out once the log is ticked that far.
        let retrying = binary()
            .args([
                "ctl",
                "--config",
                text(&node.config),
                "publish",
                "--topic",
                &node.topic,
                "--text",
                "hello",
                "--retry-ms",
                "50000",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("ctl starts");
        let ticked = run(&["devnet", "tick", "--dir", text(&node.dir), "--slots", "20"]);
        assert_eq!(ticked.status.code(), Some(0), "{}", stderr(&ticked));
        let published = retrying.wait_with_output().expect("ctl ends");
        assert_eq!(published.status.code(), Some(0), "{}", stderr(&published));
        let answer: serde_json::Value =
            serde_json::from_str(stdout(&published).trim_end()).expect("one JSON object");
        assert_eq!(answer["sequence"], 0, "{answer}");

        // The stream's queries: the message held, no evidence, no gap.
        let id = view["node_id"].as_str().expect("the node's identity");
        stream_queries(&node, id);

        let shutdown = ctl(&node, &["shutdown"]);
        assert_eq!(shutdown.status.code(), Some(0), "{}", stderr(&shutdown));
    }

    // What listens and closes each connection before it answers (as a
    // node that has just bound its socket closes what came too early) is
    // waited past: `wait` ends at its deadline, not with a failure.
    #[cfg(unix)]
    #[test]
    fn wait_waits_past_connections_closed_before_an_answer() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let path = root.path().join("node.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bound");
        let closing = std::thread::spawn(move || {
            let mut closed = 0_u32;
            for connection in listener.incoming() {
                drop(connection);
                closed += 1;
                if closed >= 2 {
                    break;
                }
            }
        });
        let socket = format!("unix:{}", text(&path));
        let waited = run(&[
            "ctl",
            "--socket",
            &socket,
            "wait",
            "--phase",
            "running",
            "--timeout-ms",
            "1500",
        ]);
        assert_eq!(waited.status.code(), Some(4), "{}", stderr(&waited));
        closing.join().expect("the listener ends");
    }

    // What closes every connection for as long as `wait` tries is not a
    // node that is starting: `wait` fails, well before its deadline.
    #[cfg(unix)]
    #[test]
    fn wait_fails_on_what_closes_every_connection() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let path = root.path().join("node.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bound");
        // It closes connections until the test process ends.
        std::thread::spawn(move || {
            for connection in listener.incoming() {
                drop(connection);
            }
        });
        let socket = format!("unix:{}", text(&path));
        let began = std::time::Instant::now();
        let waited = run(&[
            "ctl",
            "--socket",
            &socket,
            "wait",
            "--phase",
            "running",
            "--timeout-ms",
            "20000",
        ]);
        assert_eq!(waited.status.code(), Some(1), "{}", stderr(&waited));
        assert!(began.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn ctl_with_no_node_is_exit_code_1_and_without_an_address_exit_code_2() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let socket = format!("unix:{}", text(&root.path().join("absent.sock")));
        let absent = run(&["ctl", "--socket", &socket, "status"]);
        assert_eq!(absent.status.code(), Some(1), "{}", stderr(&absent));
        assert!(
            !stderr(&absent).contains("absent.sock"),
            "{}",
            stderr(&absent)
        );
        let nameless = run(&["ctl", "status"]);
        assert_eq!(nameless.status.code(), Some(2));
        let malformed = run(&["ctl", "--socket", "tcp:", "status"]);
        assert_eq!(malformed.status.code(), Some(2));
        // A configuration file that is not there is the command's to fix,
        // and the refusal does not repeat its path.
        let missing = root.path().join("secret-name.toml");
        let unread = run(&["ctl", "--config", text(&missing), "status"]);
        assert_eq!(unread.status.code(), Some(2));
        assert!(
            !stderr(&unread).contains("secret-name"),
            "{}",
            stderr(&unread)
        );
        // A TCP interface takes a token file: none, or one that is not
        // there, is the command's to fix.
        let tokenless = run(&["ctl", "--socket", "tcp:127.0.0.1:9", "status"]);
        assert_eq!(tokenless.status.code(), Some(2), "{}", stderr(&tokenless));
        let token = root.path().join("token-name");
        let unread = run(&[
            "ctl",
            "--socket",
            "tcp:127.0.0.1:9",
            "--token-file",
            text(&token),
            "status",
        ]);
        assert_eq!(unread.status.code(), Some(2), "{}", stderr(&unread));
        assert!(
            !stderr(&unread).contains("token-name"),
            "{}",
            stderr(&unread)
        );
    }

    // `wait` started before the node waits for it to listen, and ends when
    // the node runs.
    #[test]
    fn wait_waits_for_a_node_that_does_not_listen_yet() {
        let (root, dir, config, topic) = devnet();
        let waiting = binary()
            .args([
                "ctl",
                "--config",
                text(&config),
                "wait",
                "--phase",
                "running",
                "--timeout-ms",
                "50000",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("ctl starts");
        let node = spawn(root, dir, config, topic);
        let ticked = run(&["devnet", "tick", "--dir", text(&node.dir), "--slots", "5"]);
        assert_eq!(ticked.status.code(), Some(0), "{}", stderr(&ticked));
        let waited = waiting.wait_with_output().expect("ctl ends");
        assert_eq!(waited.status.code(), Some(0), "{}", stderr(&waited));
    }

    // A publication the node keeps refusing for want of time is exit code
    // 4 once `--retry-ms` has passed.
    #[test]
    fn publish_retry_ends_at_its_deadline() {
        let node = start();
        let late = ctl(
            &node,
            &[
                "publish",
                "--topic",
                &node.topic,
                "--text",
                "x",
                "--retry-ms",
                "300",
            ],
        );
        assert_eq!(late.status.code(), Some(4), "{}", stderr(&late));
    }
}
