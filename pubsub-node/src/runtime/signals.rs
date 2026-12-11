//! What asks a running node to stop from outside it: the signals of the
//! operating system, and the end of standard input.
//!
//! Each is a future that resolves once, when the stop is asked for.
//! Neither stops anything: [`RunningNode::wait`](super::RunningNode::wait)
//! selects on them, and the runtime shuts the node down gracefully,
//! whatever asked.

use std::io::Read;

/// The process's `SIGINT` and `SIGTERM` (on Windows, Ctrl-C), taken over
/// from their default action, which ends the process at once.
///
/// [`install`](Self::install) takes them over; from then on a signal
/// waits for [`recv`](Self::recv), however late it is called. The node
/// installs them before anything else at start, so that a signal sent as
/// soon as the start-up line is read is a graceful stop and not the end
/// of the process.
pub struct Terminate {
    #[cfg(unix)]
    interrupt: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
    #[cfg(not(unix))]
    ctrl_c: bool,
}

impl Terminate {
    /// No signal taken over: [`recv`](Self::recv) never resolves.
    #[must_use]
    pub fn none() -> Self {
        Self {
            #[cfg(unix)]
            interrupt: None,
            #[cfg(unix)]
            terminate: None,
            #[cfg(not(unix))]
            ctrl_c: false,
        }
    }

    /// Takes the two signals over. A signal whose handler cannot be
    /// installed is logged and keeps its default action; the node can
    /// still be stopped by the other, by its local interface and by
    /// `SIGKILL`. Must be called inside the asynchronous runtime.
    #[must_use]
    pub fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let take = |kind: SignalKind, name: &'static str| match signal(kind) {
                Ok(signal) => Some(signal),
                Err(error) => {
                    tracing::warn!(
                        target: "pubsub_node::runtime",
                        %error,
                        signal = name,
                        "a signal handler could not be installed; that signal ends the \
                         node without a graceful stop"
                    );
                    None
                }
            };
            Self {
                interrupt: take(SignalKind::interrupt(), "SIGINT"),
                terminate: take(SignalKind::terminate(), "SIGTERM"),
            }
        }
        #[cfg(not(unix))]
        {
            Self { ctrl_c: true }
        }
    }

    /// Resolves at the next signal, or at once for one that came since
    /// the last call. Never resolves if neither was taken over.
    pub async fn recv(&mut self) {
        #[cfg(unix)]
        {
            async fn next(signal: Option<&mut tokio::signal::unix::Signal>) {
                match signal {
                    Some(signal) => {
                        if signal.recv().await.is_none() {
                            std::future::pending::<()>().await;
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            }
            tokio::select! {
                () = next(self.interrupt.as_mut()) => {}
                () = next(self.terminate.as_mut()) => {}
            }
        }
        #[cfg(not(unix))]
        {
            if !self.ctrl_c || tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Resolves when standard input ends: it is closed, or reading it fails.
/// What is read from it is dropped.
///
/// Standard input is read on a thread of its own, which is not one of the
/// asynchronous runtime's: a read of standard input cannot be cancelled,
/// and a task of the runtime blocked in one would keep the runtime from
/// ending. The thread is left to the end of the process.
pub async fn stdin_closed() {
    let (closed, ended) = tokio::sync::oneshot::channel::<()>();
    let spawned = std::thread::Builder::new()
        .name("pubsub-node-stdin".to_owned())
        .spawn(move || {
            read_to_end(std::io::stdin().lock());
            let _ = closed.send(());
        });
    if spawned.is_err() {
        tracing::warn!(
            target: "pubsub_node::runtime",
            "standard input cannot be watched: no thread could be started for it"
        );
        std::future::pending::<()>().await;
    }
    // An error is the thread gone without a word: it ended, and with it
    // the reading.
    let _ = ended.await;
}

/// Reads `input` until it ends or fails, keeping nothing.
fn read_to_end(mut input: impl Read) {
    let mut buffer = [0_u8; 4096];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_to_end;

    struct Failing(u8);

    impl std::io::Read for Failing {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0 += 1;
            match self.0 {
                1 => Err(std::io::ErrorKind::Interrupted.into()),
                2 => {
                    buffer[0] = b'x';
                    Ok(1)
                }
                _ => Err(std::io::ErrorKind::BrokenPipe.into()),
            }
        }
    }

    #[test]
    fn input_is_read_to_its_end_or_its_first_failure() {
        read_to_end(&b"some lines\nand more\n"[..]);
        let mut failing = Failing(0);
        read_to_end(&mut failing);
        // Interrupted is read again; a failure ends the reading.
        assert_eq!(failing.0, 3);
    }
}
