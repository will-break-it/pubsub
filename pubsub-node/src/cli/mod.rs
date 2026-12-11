//! The commands of the `pubsub-node` binary.
//!
//! `main` parses a [`Cli`] and hands it to [`run()`], which returns the
//! process's exit code. Every command's logic is here, in the library, so
//! that a test can call it without starting a process.
//!
//! | Command | What it does |
//! | --- | --- |
//! | `run` | runs a node of the reference implementation from its configuration file |
//! | `key` | writes a new key file, prints the public key of one, prints a registration proof |
//! | `devnet` | writes a local devnet, appends its registry transactions, moves its time, shows it |
//! | `ctl` | talks to a running node through its local interface |
//! | `prototype` | the single-process command of the prototype profile, with the flags it always had |

pub mod ctl;
pub mod devnet;
pub mod key;
pub mod prototype;
pub mod run;

pub use ctl::{CtlArgs, CtlCommand};
pub use devnet::{DevnetCommand, DevnetTxCommand};
pub use key::KeyCommand;
pub use prototype::PrototypeArgs;
pub use run::RunArgs;

/// The command line of `pubsub-node`.
// What `--help` begins with is stated here and not taken from the line
// above, which describes the type to a reader of the code. It names what
// the binary can do, and grows with the commands.
#[derive(clap::Parser)]
#[command(
    name = "pubsub-node",
    version,
    about = "The pubsub node: run a node, its key files, a local devnet, a running node's local interface, and the single-process prototype",
    long_about = None
)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// One command of `pubsub-node`.
#[derive(clap::Subcommand)]
pub enum Command {
    /// Run a node of the reference implementation.
    Run(RunArgs),
    /// Node and publisher key files.
    #[command(subcommand)]
    Key(KeyCommand),
    /// A local multi-process network on a file-backed chain.
    #[command(subcommand)]
    Devnet(DevnetCommand),
    /// Talk to a running node's local interface.
    Ctl(CtlArgs),
    /// The single-process prototype (in-memory network, mock signing).
    Prototype(Box<PrototypeArgs>),
}

/// The command did what it was asked.
pub const EXIT_OK: u8 = 0;
/// The command failed while it ran: a node that could not be built, an
/// event loop that stopped.
pub const EXIT_FAILURE: u8 = 1;
/// The command was not understood, or what it was pointed at cannot be
/// used: flags, a configuration file, a key file.
pub const EXIT_USAGE: u8 = 2;
/// A running node refused what it was asked.
pub const EXIT_REFUSED: u8 = 3;
/// A running node did not reach, in the time given, what was waited for.
pub const EXIT_TIMEOUT: u8 = 4;

/// Runs one command to its end and returns the process's exit code.
///
/// A command writes what it was asked for to standard output and what went
/// wrong to standard error. The commands that keep a node running build
/// their own asynchronous runtime; the others need none.
#[must_use]
pub fn run(cli: Cli) -> u8 {
    match cli.command {
        Command::Run(args) => run::run(&args),
        Command::Key(command) => key::run(
            &command,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ),
        Command::Devnet(command) => devnet::run(
            &command,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ),
        Command::Ctl(args) => ctl::run(
            &args,
            &mut std::io::stdout().lock(),
            &mut std::io::stderr().lock(),
        ),
        Command::Prototype(args) => {
            if let Err(code) = prototype::check(&args) {
                return code;
            }
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("pubsub-node: cannot start the asynchronous runtime: {error}");
                    return EXIT_FAILURE;
                }
            };
            runtime.block_on(prototype::run(*args))
        }
    }
}
