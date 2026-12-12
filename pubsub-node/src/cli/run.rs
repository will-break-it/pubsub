//! `pubsub-node run`: runs a node of the reference implementation from its
//! configuration file until it is asked to stop.
//!
//! The command reads the file, starts the node ([`runtime::start`]),
//! writes one line to standard output once the node's two listeners are
//! bound, and nothing more there, ever (appendix E, E8):
//!
//! ```text
//! {"node_id":"<hex64>","control":"unix:/abs/path/control.sock","listen":"127.0.0.1:41873"}
//! ```
//!
//! Logs go to standard error. The node stops gracefully on `SIGINT`,
//! `SIGTERM`, a `shutdown` request on its local interface, and, with
//! `--exit-on-stdin-eof`, the end of standard input. A second signal while
//! it stops ends it at once, with exit code 1.
//!
//! | Exit code | When |
//! | --- | --- |
//! | 0 | the node was asked to stop, and stopped |
//! | 1 | the node could not be started, its event loop stopped by itself, or a second signal cut its stop short |
//! | 2 | the configuration or a key file cannot be used |

use std::io::Write;
use std::path::PathBuf;

use crate::config::{self, LogFormat, NodeConfig};
use crate::runtime::{self, StartParts, StopReason};

use super::{EXIT_FAILURE, EXIT_USAGE};

/// The arguments of `run`.
#[derive(clap::Args, Debug)]
pub struct RunArgs {
    /// The node's configuration file.
    #[arg(long)]
    pub config: PathBuf,
    /// The least level of what is logged, in place of `[log].level`:
    /// trace, debug, info, warn or error.
    #[arg(long)]
    pub log_level: Option<tracing::Level>,
    /// How the log is written, in place of `[log].format`.
    #[arg(long, value_enum)]
    pub log_format: Option<LogFormat>,
    /// Shut down gracefully when standard input ends.
    #[arg(long)]
    pub exit_on_stdin_eof: bool,
    /// An epoch file, as `ctl snapshot export` writes one, to keep beside
    /// the epochs the node kept itself before it starts. Taken only with
    /// `epoch.degraded_policy = "freeze"`; a pinned checkpoint is found
    /// among them.
    #[arg(long)]
    pub import_snapshot: Option<PathBuf>,
}

/// Runs `run` to its end and returns the process's exit code.
#[must_use]
pub fn run(args: &RunArgs) -> u8 {
    let config = match config::load(&args.config) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("pubsub-node: {error}");
            return EXIT_USAGE;
        }
    };
    init_logging(
        args.log_level.unwrap_or(config.log.level),
        args.log_format.unwrap_or(config.log.format),
    );
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();
    if let Some(threads) = config.node.worker_threads {
        builder.worker_threads(threads.get());
    }
    let runtime = match builder.build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("pubsub-node: cannot start the asynchronous runtime: {error}");
            return EXIT_FAILURE;
        }
    };
    let code = runtime.block_on(serve(
        config,
        StartParts {
            take_signals: true,
            import_snapshot: args.import_snapshot.clone(),
            ..StartParts::default()
        },
        args.exit_on_stdin_eof,
        &mut std::io::stdout(),
    ));
    // A task that does not end by itself (a read of the chain under way)
    // does not hold the process.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    code
}

/// Starts the node of `config` with `parts`, writes the start-up line to
/// `out`, waits for a reason to stop and stops the node. Returns the exit
/// code.
pub async fn serve(
    config: NodeConfig,
    parts: StartParts,
    exit_on_stdin_eof: bool,
    out: &mut impl Write,
) -> u8 {
    let mut node = match runtime::start_with(config, parts).await {
        Ok(node) => node,
        Err(error) => {
            // Said once, on standard error, whatever the log's level.
            eprintln!("pubsub-node: {error}");
            return error.exit_code();
        }
    };
    if writeln!(out, "{}", node.startup_line())
        .and_then(|()| out.flush())
        .is_err()
    {
        // Whoever started the node does not read what it says; it runs
        // all the same, and can be asked for its addresses through its
        // local interface.
        tracing::warn!(
            target: "pubsub_node::runtime",
            "the start-up line could not be written to standard output"
        );
    }
    tracing::info!(
        target: "pubsub_node::runtime",
        event = "node_started",
        listen = %node.listen_addr(),
        "the node runs; it takes part once the chain's clock is read"
    );
    let reason = node.wait(exit_on_stdin_eof).await;
    if let (StopReason::DeploymentRefused, Some(refusal)) = (reason, node.refusal()) {
        eprintln!("pubsub-node: the deployment is refused: {refusal}");
    }
    match reason {
        StopReason::EventLoopStopped => tracing::error!(
            target: "pubsub_node::runtime",
            event = "node_stopping",
            reason = "event_loop_stopped",
            "the node's event loop stopped by itself; the node stops without notice to its peers"
        ),
        other => tracing::info!(
            target: "pubsub_node::runtime",
            event = "node_stopping",
            reason = reason_name(other),
            "the node stops"
        ),
    }
    if !node.shutdown_unless_signalled().await {
        tracing::warn!(
            target: "pubsub_node::runtime",
            event = "node_stopped_abruptly",
            "a second signal came while the node stopped; it stops at once"
        );
        return EXIT_FAILURE;
    }
    tracing::info!(target: "pubsub_node::runtime", event = "node_stopped", "the node stopped");
    reason.exit_code()
}

/// The name of a reason to stop, for the log.
const fn reason_name(reason: StopReason) -> &'static str {
    match reason {
        StopReason::Signal => "signal",
        StopReason::StdinClosed => "stdin_closed",
        StopReason::ControlRequest => "control_request",
        StopReason::EventLoopStopped => "event_loop_stopped",
        StopReason::DeploymentRefused => "deployment_refused",
    }
}

/// Logs to standard error at `level`, as text or as JSON lines. Under a
/// test harness a subscriber may already be installed; the command then
/// logs to that one.
fn init_logging(level: tracing::Level, format: LogFormat) {
    let builder = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(std::io::stderr);
    let _ = match format {
        LogFormat::Text => builder.try_init(),
        LogFormat::Json => builder.json().try_init(),
    };
}
