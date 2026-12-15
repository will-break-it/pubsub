//! `pubsub-node ctl`: talks to a running node through its local interface.
//!
//! | Command | What it prints |
//! | --- | --- |
//! | `status [--watch]` | the node's status as one JSON line; with `--watch`, one per change |
//! | `wait [--phase P] [--timeout-ms T]` | nothing: it ends when the node is in phase `P` (default `running`) |
//! | `publish --topic T (--text X \| --hex X \| --file F) [--publisher K] [--retry-ms T]` | `{"sequence","hash","forwarded_to","duplicate"}` |
//! | `publish-signed --message-hex X` | the same |
//! | `subscribe [--topics T,…] [--after C]` | one JSON line per notification, until the node closes the stream |
//! | `gaps --topic T --publisher K` | the ranges the node misses of a stream, as JSON |
//! | `messages --topic T --publisher K [--first N] [--last M]` | `{"messages":[<CBOR hex>,…],"next":<N or null>}`: the stream's messages the node holds, at most 64; `next` is where the rest begins |
//! | `equivocation --topic T --publisher K --sequence N` | `{"evidence":{"first_hex","second_hex"} or null}`: the two messages the node holds at `N` |
//! | `shutdown` | nothing: the node stops |
//! | `snapshot export --out F [--epoch N]` | `{"epoch","snapshot_digest"}`: the kept epoch written to `F`, read from the data directory of `--config`'s node, which need not run |
//!
//! The node is named by `--socket unix:<path>` or `--socket tcp:<address>`
//! (with `--token-file`), or by `--config <node.toml>`, whose `[control]`
//! table says where it listens. A topic and a key are 64 hexadecimal
//! digits; a key may also be given as `pubsub1…`.
//!
//! Exit codes: 0 done; 1 the node could not be reached or the connection
//! failed; 2 the command or what it names (a configuration file, a token
//! file) is not usable; 3 the node refused (the refusal's code is
//! printed); 4 the deadline of `wait` or of `publish --retry-ms` passed.
//! No message repeats a path or an address.
//!
//! `wait` waits for a node that does not listen yet, too: it is the command
//! to run after starting one. (On TCP, the token file has to exist: a node
//! writes it when it first starts.) `publish --retry-ms` gives up early,
//! with the refusal, when the node closes the connection.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;

use super::{EXIT_FAILURE, EXIT_OK, EXIT_REFUSED, EXIT_TIMEOUT, EXIT_USAGE};
use crate::config::{self, ControlAddr};
use crate::control::{ClientError, ControlClient, PhaseView};
use crate::epoch::EpochIndex;
use crate::runtime::epoch_store::{EpochStore, EPOCHS_DIR};

/// The arguments of `ctl`.
#[derive(clap::Args, Clone, Debug)]
pub struct CtlArgs {
    /// `unix:<path>` or `tcp:<address>:<port>`: where the node's local
    /// interface listens.
    #[arg(long, conflicts_with = "config")]
    pub socket: Option<String>,
    /// The file that holds the token of a TCP interface.
    #[arg(long, conflicts_with = "config")]
    pub token_file: Option<PathBuf>,
    /// The node's configuration file: its `[control]` table names the
    /// interface.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// What to ask.
    #[command(subcommand)]
    pub op: CtlCommand,
}

/// The payload of `publish`: exactly one of the three.
#[derive(clap::Args, Clone, Debug)]
#[group(required = true, multiple = false)]
pub struct PayloadArg {
    /// The payload as UTF-8 text.
    #[arg(long)]
    pub text: Option<String>,
    /// The payload in hexadecimal.
    #[arg(long)]
    pub hex: Option<String>,
    /// A file whose bytes are the payload.
    #[arg(long)]
    pub file: Option<PathBuf>,
}

/// One request of `ctl`.
#[derive(clap::Subcommand, Clone, Debug)]
pub enum CtlCommand {
    /// One status object as JSON; `--watch` prints one per change until interrupted.
    Status {
        /// Print the status again whenever it changes.
        #[arg(long)]
        watch: bool,
    },
    /// Block until the node is in `phase` (default `running`); exit 4 on timeout.
    Wait {
        /// `starting`, `idle`, `running`, `overrun` or `stopped`.
        #[arg(long, default_value = "running")]
        phase: String,
        /// How long to wait, in milliseconds.
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
    },
    /// Publish bytes; prints `{"sequence":…,"hash":…,"forwarded_to":…,"duplicate":…}`.
    Publish {
        /// The topic, 64 hexadecimal digits.
        #[arg(long)]
        topic: String,
        /// The payload.
        #[command(flatten)]
        payload: PayloadArg,
        /// The publisher key to sign with, if not the node's own.
        #[arg(long)]
        publisher: Option<String>,
        /// Retry while the node answers `catch_up_pending` or
        /// `not_participating`, up to this long.
        #[arg(long, default_value_t = 0)]
        retry_ms: u64,
    },
    /// Publish an already signed message (CIP CBOR, hex).
    PublishSigned {
        /// The message's CBOR in hexadecimal.
        #[arg(long)]
        message_hex: String,
    },
    /// Print one JSON line per notification until interrupted.
    Subscribe {
        /// The topics; every topic if none.
        #[arg(long, value_delimiter = ',')]
        topics: Vec<String>,
        /// The cursor to go on from.
        #[arg(long, default_value_t = 0)]
        after: u64,
    },
    /// The ranges the node misses of a stream.
    Gaps {
        /// The topic.
        #[arg(long)]
        topic: String,
        /// The publisher key.
        #[arg(long)]
        publisher: String,
    },
    /// The messages the node holds of a stream, from `--first` to `--last`;
    /// prints `{"messages":[<CBOR hex>…],"next":…}`, at most 64 at a time.
    Messages {
        /// The topic.
        #[arg(long)]
        topic: String,
        /// The publisher key.
        #[arg(long)]
        publisher: String,
        /// The first sequence number.
        #[arg(long, default_value_t = 0)]
        first: u64,
        /// The last sequence number.
        #[arg(long, default_value_t = u64::MAX)]
        last: u64,
    },
    /// The two messages the node holds at one sequence number of a stream,
    /// if it holds two; prints `{"evidence":…}`.
    Equivocation {
        /// The topic.
        #[arg(long)]
        topic: String,
        /// The publisher key.
        #[arg(long)]
        publisher: String,
        /// The sequence number.
        #[arg(long)]
        sequence: u64,
    },
    /// Ask the node to stop.
    Shutdown,
    /// The epochs a node under `epoch.degraded_policy = "freeze"` keeps,
    /// read from its data directory; the node need not run. Takes
    /// `--config`.
    Snapshot {
        /// What to do with them.
        #[command(subcommand)]
        op: SnapshotCommand,
    },
}

/// What `ctl snapshot` does.
#[derive(clap::Subcommand, Clone, Debug)]
pub enum SnapshotCommand {
    /// Write a kept epoch to a file that `run --import-snapshot` takes;
    /// prints `{"epoch":…,"snapshot_digest":…}`.
    Export {
        /// The file to write.
        #[arg(long)]
        out: PathBuf,
        /// The epoch to write; the greatest kept if not given.
        #[arg(long)]
        epoch: Option<u64>,
    },
}

/// Why `ctl` did not do what it was asked.
#[derive(Debug, thiserror::Error)]
enum CtlError {
    /// The command, or something it names, is not usable.
    #[error("{0}")]
    Usage(String),
    /// The node refused.
    #[error("the node refused: {code}: {message}")]
    Refused { code: String, message: String },
    /// The deadline passed.
    #[error("{0}")]
    Timeout(&'static str),
    /// The node could not be reached, or the connection failed.
    #[error("{0}")]
    Client(ClientError),
    /// The connection was not made in time.
    #[error("the node did not answer in time")]
    Unreachable,
    /// What was asked for could not be printed.
    #[error("cannot write to standard output: {0}")]
    Output(std::io::Error),
}

impl From<ClientError> for CtlError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::Refused { code, message } => Self::Refused { code, message },
            // The token file is named on the command line or in the
            // configuration: a file to fix, as a key file is.
            error @ (ClientError::NoTokenFile | ClientError::Token(_)) => {
                Self::Usage(error.to_string())
            }
            other => Self::Client(other),
        }
    }
}

impl CtlError {
    const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => EXIT_USAGE,
            Self::Refused { .. } => EXIT_REFUSED,
            Self::Timeout(_) => EXIT_TIMEOUT,
            Self::Client(_) | Self::Unreachable | Self::Output(_) => EXIT_FAILURE,
        }
    }
}

/// Runs `ctl` on a runtime of its own. What was asked for goes to `out`, a
/// failure to `err`; the exit code is returned.
pub fn run(args: &CtlArgs, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = writeln!(
                err,
                "pubsub-node: cannot start the asynchronous runtime: {error}"
            );
            return EXIT_FAILURE;
        }
    };
    match runtime.block_on(ctl(args, out)) {
        Ok(()) => EXIT_OK,
        Err(error) => {
            let _ = writeln!(err, "pubsub-node: {error}");
            error.exit_code()
        }
    }
}

/// `ctl snapshot export`: the kept epoch, from the data directory the
/// configuration names, written to `file`.
fn export_snapshot(
    args: &CtlArgs,
    file: &std::path::Path,
    epoch: Option<u64>,
    out: &mut dyn Write,
) -> Result<(), CtlError> {
    let Some(path) = &args.config else {
        return Err(CtlError::Usage(
            "snapshot export reads the node's data directory: name the node with --config"
                .to_owned(),
        ));
    };
    let config = config::load(path).map_err(|error| CtlError::Usage(without_path(error)))?;
    let deployment = crate::DeploymentId::from_script_hash(config.deployment.parameter_script_hash);
    let store = EpochStore::at(&config.node.data_dir.join(EPOCHS_DIR));
    let wanted = epoch.map(EpochIndex::new);
    let (index, bytes) = store
        .export(wanted, &deployment)
        .map_err(|error| {
            CtlError::Usage(format!("the kept epochs cannot be read ({})", error.kind()))
        })?
        .ok_or_else(|| {
            CtlError::Usage(match wanted {
                Some(_) => "the data directory keeps no sound file of that epoch".to_owned(),
                None => "the data directory keeps no sound epoch file".to_owned(),
            })
        })?;
    let digest = crate::runtime::epoch_store::decode_epoch_file(&bytes)
        .map(|inputs| inputs.snapshot.digest)
        .ok_or_else(|| CtlError::Usage("the kept epoch does not read back".to_owned()))?;
    std::fs::write(file, &bytes).map_err(|error| {
        CtlError::Usage(format!(
            "--out: the file cannot be written ({})",
            error.kind()
        ))
    })?;
    print(
        out,
        &serde_json::json!({
            "epoch": index.get(),
            "snapshot_digest": hex::encode(digest),
        }),
    )
}

/// Where the node listens, and the token file of a TCP interface.
fn address(args: &CtlArgs) -> Result<(ControlAddr, Option<PathBuf>), CtlError> {
    match (&args.socket, &args.config) {
        (Some(socket), None) => {
            let addr = socket
                .parse::<ControlAddr>()
                .map_err(|error| CtlError::Usage(format!("--socket: {error}")))?;
            Ok((addr, args.token_file.clone()))
        }
        (None, Some(path)) => {
            let config =
                config::load(path).map_err(|error| CtlError::Usage(without_path(error)))?;
            Ok((config.control.listen, config.control.token_file))
        }
        _ => Err(CtlError::Usage(
            "name the node with --socket or with --config".to_owned(),
        )),
    }
}

/// What is wrong with the configuration file, without its path.
fn without_path(error: crate::ConfigError) -> String {
    use crate::ConfigError;
    match error {
        ConfigError::Io { source, .. } => {
            format!("--config: the file cannot be read ({})", source.kind())
        }
        ConfigError::Syntax { at, message, .. } => {
            let place = at.map_or_else(String::new, |(line, column)| {
                format!(" at line {line}, column {column}")
            });
            format!("--config: the file is not a configuration{place}: {message}")
        }
        ConfigError::Parse { .. } => "--config: the file is not a configuration".to_owned(),
        ConfigError::FileTooLarge { limit, .. } => {
            format!("--config: the file is longer than {limit} bytes")
        }
        other => format!("--config: {other}"),
    }
}

/// How long a connection, with the proof of a TCP interface's token, may
/// take before the node is taken for one that does not answer.
const CONNECT_PATIENCE: Duration = Duration::from_secs(10);

/// How long `wait` lets pass between two attempts to reach a node that is
/// not listening yet.
const WAIT_RETRY: Duration = Duration::from_millis(50);

async fn connect(args: &CtlArgs) -> Result<ControlClient, CtlError> {
    let (addr, token_file) = address(args)?;
    tokio::time::timeout(
        CONNECT_PATIENCE,
        ControlClient::connect(&addr, token_file.as_deref()),
    )
    .await
    .map_err(|_| CtlError::Unreachable)?
    .map_err(CtlError::from)
}

/// How many connections in a row `wait` lets close before an answer: a
/// node that has just bound its socket closes those that came before the
/// socket was narrowed to its owner, a few at most.
const CLOSED_RETRIES: u32 = 10;

/// Connects and watches the node's status. While nothing listens where
/// the node will (it has not bound its interface yet), tries again. What
/// listens and closes the connection before it answers (a node that has
/// just bound its socket) is tried again [`CLOSED_RETRIES`] times in a
/// row. The caller bounds the time.
async fn watch_when_listening(args: &CtlArgs) -> Result<crate::control::StatusStream, CtlError> {
    use std::io::ErrorKind;
    let mut closed = 0_u32;
    loop {
        let watched = async { Ok::<_, CtlError>(connect(args).await?.watch_status().await?) };
        let closed_early = match watched.await {
            Err(CtlError::Client(ClientError::Io(error)))
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) =>
            {
                false
            }
            Err(CtlError::Client(ClientError::Closed)) if closed < CLOSED_RETRIES => true,
            Err(CtlError::Client(ClientError::Io(error)))
                if closed < CLOSED_RETRIES
                    && matches!(
                        error.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::BrokenPipe
                            | ErrorKind::UnexpectedEof
                    ) =>
            {
                true
            }
            other => return other,
        };
        closed = if closed_early { closed + 1 } else { 0 };
        tokio::time::sleep(WAIT_RETRY).await;
    }
}

fn hex32(what: &str, text: &str) -> Result<[u8; 32], CtlError> {
    let mut bytes = [0_u8; 32];
    hex::decode_to_slice(text, &mut bytes)
        .map(|()| bytes)
        .map_err(|_| CtlError::Usage(format!("{what} is 64 hexadecimal digits")))
}

fn key(what: &str, text: &str) -> Result<[u8; 32], CtlError> {
    crate::devnet::publisher_key(text)
        .map(|(_, key)| key)
        .ok_or_else(|| {
            CtlError::Usage(format!(
                "{what} is a pubsub1… key, 64 hexadecimal digits, or the hexadecimal CIP-0206 \
                 object of a key of another scheme"
            ))
        })
}

fn print(out: &mut dyn Write, value: &impl Serialize) -> Result<(), CtlError> {
    let line = serde_json::to_string(value).expect("a reply serialises");
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(CtlError::Output)
}

fn phase(text: &str) -> Result<PhaseView, CtlError> {
    Ok(match text {
        "starting" => PhaseView::Starting,
        "idle" => PhaseView::Idle,
        "running" => PhaseView::Running,
        "overrun" => PhaseView::Overrun,
        "stopped" => PhaseView::Stopped,
        _ => {
            return Err(CtlError::Usage(
                "a phase is starting, idle, running, overrun or stopped".to_owned(),
            ))
        }
    })
}

fn payload(arg: &PayloadArg) -> Result<Vec<u8>, CtlError> {
    match (&arg.text, &arg.hex, &arg.file) {
        (Some(text), None, None) => Ok(text.as_bytes().to_vec()),
        (None, Some(text), None) => {
            hex::decode(text).map_err(|_| CtlError::Usage("--hex is hexadecimal".to_owned()))
        }
        (None, None, Some(path)) => std::fs::read(path)
            .map_err(|error| CtlError::Usage(format!("--file cannot be read: {}", error.kind()))),
        _ => Err(CtlError::Usage(
            "the payload is one of --text, --hex and --file".to_owned(),
        )),
    }
}

/// The refusals after which a publication can succeed if tried again.
const RETRIED: [&str; 2] = ["catch_up_pending", "not_participating"];

async fn ctl(args: &CtlArgs, out: &mut dyn Write) -> Result<(), CtlError> {
    match &args.op {
        CtlCommand::Snapshot {
            op: SnapshotCommand::Export { out: file, epoch },
        } => export_snapshot(args, file, *epoch, out),
        CtlCommand::Status { watch: false } => {
            let status = connect(args).await?.status().await?;
            print(out, &status)
        }
        CtlCommand::Status { watch: true } => {
            let mut stream = connect(args).await?.watch_status().await?;
            while let Some(status) = stream.next().await? {
                print(out, &status)?;
            }
            Ok(())
        }
        CtlCommand::Wait {
            phase: want,
            timeout_ms,
        } => {
            let want = phase(want)?;
            let reached = async {
                let mut stream = watch_when_listening(args).await?;
                while let Some(status) = stream.next().await? {
                    if status.phase == want {
                        return Ok(());
                    }
                }
                Err(CtlError::Client(ClientError::Closed))
            };
            tokio::time::timeout(Duration::from_millis(*timeout_ms), reached)
                .await
                .unwrap_or(Err(CtlError::Timeout(
                    "the node did not reach the phase in time",
                )))
        }
        CtlCommand::Publish {
            topic,
            payload: arg,
            publisher,
            retry_ms,
        } => {
            let topic = hex32("--topic", topic)?;
            let publisher = publisher
                .as_deref()
                .map(|text| key("--publisher", text))
                .transpose()?;
            let bytes = payload(arg)?;
            let answer = publish(args, topic, &bytes, publisher, *retry_ms).await?;
            print(out, &answer)
        }
        CtlCommand::PublishSigned { message_hex } => {
            let message = hex::decode(message_hex)
                .map_err(|_| CtlError::Usage("--message-hex is hexadecimal".to_owned()))?;
            let published = connect(args).await?.publish_signed(&message).await?;
            print(out, &published)
        }
        CtlCommand::Subscribe { topics, after } => {
            let topics = topics
                .iter()
                .map(|topic| hex32("a topic", topic))
                .collect::<Result<Vec<_>, _>>()?;
            let mut stream = connect(args)
                .await?
                .subscribe(&topics, Some(*after))
                .await?;
            while let Some(event) = stream.next().await? {
                print(out, &event)?;
            }
            Ok(())
        }
        CtlCommand::Gaps { topic, publisher } => {
            let topic = hex32("--topic", topic)?;
            let publisher = key("--publisher", publisher)?;
            let gaps = connect(args).await?.gaps(topic, publisher).await?;
            print(out, &gaps)
        }
        CtlCommand::Messages {
            topic,
            publisher,
            first,
            last,
        } => messages(args, out, (topic, publisher), *first, *last).await,
        CtlCommand::Equivocation {
            topic,
            publisher,
            sequence,
        } => equivocation(args, out, (topic, publisher), *sequence).await,
        CtlCommand::Shutdown => Ok(connect(args).await?.shutdown().await?),
    }
}

/// `messages`: the stream's messages the node holds from `first` to
/// `last`.
async fn messages(
    args: &CtlArgs,
    out: &mut dyn Write,
    (topic, publisher): (&str, &str),
    first: u64,
    last: u64,
) -> Result<(), CtlError> {
    let topic = hex32("--topic", topic)?;
    let publisher = key("--publisher", publisher)?;
    if first > last {
        return Err(CtlError::Usage(
            "--first is after --last; a range runs upwards".to_owned(),
        ));
    }
    let held = connect(args)
        .await?
        .messages(topic, publisher, first, last)
        .await?;
    print(out, &held)
}

/// `equivocation`: the two messages the node holds at `sequence` of a
/// stream, if it holds two.
async fn equivocation(
    args: &CtlArgs,
    out: &mut dyn Write,
    (topic, publisher): (&str, &str),
    sequence: u64,
) -> Result<(), CtlError> {
    let topic = hex32("--topic", topic)?;
    let publisher = key("--publisher", publisher)?;
    let evidence = connect(args)
        .await?
        .equivocation(topic, publisher, sequence)
        .await?;
    print(out, &crate::control::EquivocationReply { evidence })
}

/// Publishes, and while the node answers with a refusal that time can
/// lift, waits for its status to change and tries again, until `retry_ms`
/// have passed.
async fn publish(
    args: &CtlArgs,
    topic: [u8; 32],
    payload: &[u8],
    publisher: Option<[u8; 32]>,
    retry_ms: u64,
) -> Result<crate::control::Published, CtlError> {
    let mut client = connect(args).await?;
    let first = client.publish(topic, payload, publisher).await;
    if retry_ms == 0 || !retried(&first) {
        return Ok(first?);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(retry_ms);
    let watch = async { Ok::<_, CtlError>(connect(args).await?.watch_status().await?) };
    let Ok(status) = tokio::time::timeout_at(deadline, watch).await else {
        return Err(PUBLISH_LATE);
    };
    let mut attempts = Publishing {
        client,
        status: status?,
        topic,
        payload,
        publisher,
    };
    retry_until(deadline, first, &mut attempts).await
}

/// The refusals of `publish` that time can lift.
fn retried<T>(result: &Result<T, ClientError>) -> bool {
    matches!(result, Err(error) if error.code().is_some_and(|code| RETRIED.contains(&code)))
}

/// What `publish --retry-ms` says at its deadline.
const PUBLISH_LATE: CtlError = CtlError::Timeout("the node did not take the publication in time");

/// A request that is tried again at each change of something watched.
trait Attempts {
    /// What a request that succeeds answers.
    type Answer;
    /// Resolves at the next change: `false` if nothing will change again.
    async fn changed(&mut self) -> Result<bool, CtlError>;
    /// Makes the request once.
    async fn attempt(&mut self) -> Result<Self::Answer, ClientError>;
}

/// The publication of `publish`, tried at each change of the node's
/// status (its slot moves with every tick): each is a moment the refusal
/// may have been lifted.
struct Publishing<'a> {
    client: ControlClient,
    status: crate::control::StatusStream,
    topic: [u8; 32],
    payload: &'a [u8],
    publisher: Option<[u8; 32]>,
}

impl Attempts for Publishing<'_> {
    type Answer = crate::control::Published;

    async fn changed(&mut self) -> Result<bool, CtlError> {
        Ok(self.status.next().await?.is_some())
    }

    async fn attempt(&mut self) -> Result<Self::Answer, ClientError> {
        self.client
            .publish(self.topic, self.payload, self.publisher)
            .await
    }
}

/// Tries `attempts` again at each change while it is refused as time can
/// lift, until `deadline`. The wait for a change ends at the deadline; a
/// request that is under way does not: the node may already have done
/// what it asks, and its answer is what is said.
async fn retry_until<A: Attempts>(
    deadline: tokio::time::Instant,
    first: Result<A::Answer, ClientError>,
    attempts: &mut A,
) -> Result<A::Answer, CtlError> {
    let mut last = first;
    loop {
        let Ok(changed) = tokio::time::timeout_at(deadline, attempts.changed()).await else {
            return Err(PUBLISH_LATE);
        };
        if !changed? {
            // The node went away: its last word is the refusal.
            return Ok(last?);
        }
        last = attempts.attempt().await;
        if !retried(&last) {
            return Ok(last?);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Attempts whose changes and answers come after the delays given.
    struct Scripted {
        /// How long until each change; `None`: no change comes, ever.
        changes: Vec<Option<Duration>>,
        /// How long each request takes, and its answer.
        answers: Vec<(Duration, Result<u32, ClientError>)>,
    }

    impl Attempts for Scripted {
        type Answer = u32;

        async fn changed(&mut self) -> Result<bool, CtlError> {
            match self.changes.remove(0) {
                Some(after) => {
                    tokio::time::sleep(after).await;
                    Ok(true)
                }
                None => std::future::pending().await,
            }
        }

        async fn attempt(&mut self) -> Result<u32, ClientError> {
            let (takes, answer) = self.answers.remove(0);
            tokio::time::sleep(takes).await;
            answer
        }
    }

    fn pending() -> Result<u32, ClientError> {
        Err(ClientError::Refused {
            code: "catch_up_pending".to_owned(),
            message: String::new(),
        })
    }

    // A request under way at the deadline is not cut off: the node took
    // the publication, and that is what is said.
    #[tokio::test(start_paused = true)]
    async fn a_request_under_way_at_the_deadline_is_answered() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut attempts = Scripted {
            changes: vec![Some(Duration::from_millis(900))],
            answers: vec![(Duration::from_secs(5), Ok(7))],
        };
        let answer = retry_until(deadline, pending(), &mut attempts).await;
        assert!(matches!(answer, Ok(7)), "{answer:?}");
    }

    // Waiting for a change ends at the deadline.
    #[tokio::test(start_paused = true)]
    async fn no_change_before_the_deadline_is_a_timeout() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut attempts = Scripted {
            changes: vec![Some(Duration::from_millis(10)), None],
            answers: vec![(Duration::from_millis(10), pending())],
        };
        let answer = retry_until(deadline, pending(), &mut attempts).await;
        assert!(matches!(answer, Err(CtlError::Timeout(_))), "{answer:?}");
    }

    // A refusal time does not lift ends the retries at once.
    #[tokio::test(start_paused = true)]
    async fn another_refusal_ends_the_retries() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut attempts = Scripted {
            changes: vec![Some(Duration::ZERO)],
            answers: vec![(
                Duration::ZERO,
                Err(ClientError::Refused {
                    code: "unknown_topic".to_owned(),
                    message: String::new(),
                }),
            )],
        };
        let answer = retry_until(deadline, pending(), &mut attempts).await;
        assert!(
            matches!(&answer, Err(CtlError::Refused { code, .. }) if code == "unknown_topic"),
            "{answer:?}"
        );
    }
}
