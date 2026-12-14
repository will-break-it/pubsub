//! The lock of a data directory: one node at a time keeps its state there.
//!
//! The local interface's socket tells a second node that a first one runs
//! only while the socket is there: a local interface on TCP has none, and
//! a node that stops removes its socket before it has written its last
//! state. The lock is held from before the node touches anything in the
//! directory until the node has stopped, and the system releases it when
//! the process ends, however it ends: a node that was killed leaves
//! nothing to clear away.

use std::fs::File;
use std::io;
use std::path::Path;

/// The lock file's name in the data directory. The file stays when the
/// lock is released: removing it would let a node that opened it a moment
/// before hold a lock on a file nobody else finds.
pub const LOCK_FILE: &str = "node.lock";

/// Why the lock was not taken.
#[derive(Debug)]
pub enum LockError {
    /// Another process holds it.
    Held,
    /// The lock file cannot be opened or locked.
    Io(io::Error),
}

/// The lock of a data directory, held until dropped.
#[derive(Debug)]
pub struct DataDirLock {
    _file: File,
}

impl DataDirLock {
    /// Takes the lock of `dir`, without waiting.
    pub fn acquire(dir: &Path) -> Result<Self, LockError> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(dir.join(LOCK_FILE)).map_err(LockError::Io)?;
        lock(&file)?;
        Ok(Self { _file: file })
    }
}

#[cfg(unix)]
fn lock(file: &File) -> Result<(), LockError> {
    use rustix::fs::{flock, FlockOperation};
    match flock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(()),
        Err(error) if error == rustix::io::Errno::WOULDBLOCK => Err(LockError::Held),
        Err(error) => Err(LockError::Io(error.into())),
    }
}

/// Elsewhere the directory is not locked: the local interface's check is
/// all there is (`deviations.md`, R5-1).
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn lock(_file: &File) -> Result<(), LockError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_lock_on_the_same_directory_is_refused_until_the_first_goes() {
        let dir = tempfile::tempdir().expect("a directory");
        let first = DataDirLock::acquire(dir.path()).expect("the first takes it");
        assert!(matches!(
            DataDirLock::acquire(dir.path()),
            Err(LockError::Held)
        ));
        drop(first);
        let _again = DataDirLock::acquire(dir.path()).expect("free once the first is gone");
    }

    #[test]
    fn two_directories_do_not_share_a_lock() {
        let one = tempfile::tempdir().expect("a directory");
        let two = tempfile::tempdir().expect("a directory");
        let _a = DataDirLock::acquire(one.path()).expect("one");
        let _b = DataDirLock::acquire(two.path()).expect("two");
    }
}
