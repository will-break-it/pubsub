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
    }
}
