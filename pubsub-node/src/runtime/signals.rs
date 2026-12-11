//! What asks a running node to stop from outside it: the signals of the
//! operating system, and the end of standard input.
//!
//! Each is a future that resolves once, when the stop is asked for.
//! Neither stops anything: [`RunningNode::wait`](super::RunningNode::wait)
//! selects on them, and the runtime shuts the node down gracefully,
//! whatever asked.

use std::io::Read;

/// Resolves on the first `SIGINT` or `SIGTERM` (on Windows, the first
/// Ctrl-C). A signal whose handler cannot be installed never resolves:
/// the node can still be stopped by the others, and `SIGKILL`.
pub async fn terminate() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        let interrupt = signal(SignalKind::interrupt());
        let terminate = signal(SignalKind::terminate());
        match (interrupt, terminate) {
            (Ok(mut interrupt), Ok(mut terminate)) => {
                tokio::select! {
                    _ = interrupt.recv() => {}
                    _ = terminate.recv() => {}
                }
            }
            (Ok(mut one), Err(error)) | (Err(error), Ok(mut one)) => {
                tracing::warn!(
                    target: "pubsub_node::runtime",
                    %error,
                    "a signal handler could not be installed; the node stops on the other"
                );
                one.recv().await;
            }
            (Err(error), Err(_)) => {
                tracing::warn!(
                    target: "pubsub_node::runtime",
                    %error,
                    "no signal handler could be installed; the node stops by its local \
                     interface, or by the end of standard input where that was asked for"
                );
                std::future::pending::<()>().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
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
