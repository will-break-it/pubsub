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
    held: bool,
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
        let held = lock(&file)?;
        Ok(Self { _file: file, held })
    }

    /// Whether the directory is locked. It is not where the system or the
    /// file system has no locks to give: there the node runs as it did
    /// before it took one, and only the local interface's check stands
    /// between two nodes.
    #[must_use]
    pub fn is_held(&self) -> bool {
        self.held
    }
}

/// Locks `file`; `false` if the file system has no locks to give.
#[cfg(unix)]
fn lock(file: &File) -> Result<bool, LockError> {
    use rustix::fs::{flock, FlockOperation};
    taken(flock(file, FlockOperation::NonBlockingLockExclusive))
}

/// What the answer to a lock request says: taken, `Ok(true)`; none to
/// give on this file system (a network or user-space one may have none),
/// `Ok(false)`; another process holds it, or something else failed.
#[cfg(unix)]
fn taken(answer: rustix::io::Result<()>) -> Result<bool, LockError> {
    use rustix::io::Errno;
    match answer {
        Ok(()) => Ok(true),
        Err(Errno::WOULDBLOCK) => Err(LockError::Held),
        // `NOTSUP` is `OPNOTSUPP` on Linux, and another number elsewhere.
        Err(none)
            if [Errno::NOLCK, Errno::OPNOTSUPP, Errno::NOTSUP, Errno::NOSYS].contains(&none) =>
        {
            Ok(false)
        }
        Err(error) => Err(LockError::Io(error.into())),
    }
}

/// Elsewhere the directory is not locked: the local interface's check is
/// all there is (`deviations.md`, R5-1).
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn lock(_file: &File) -> Result<bool, LockError> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_file_system_with_no_locks_to_give_leaves_the_directory_unlocked() {
        use rustix::io::Errno;
        assert!(matches!(taken(Ok(())), Ok(true)));
        assert!(matches!(
            taken(Err(Errno::WOULDBLOCK)),
            Err(LockError::Held)
        ));
        for none in [Errno::NOLCK, Errno::OPNOTSUPP, Errno::NOTSUP, Errno::NOSYS] {
            assert!(matches!(taken(Err(none)), Ok(false)), "{none:?}");
        }
        assert!(matches!(taken(Err(Errno::IO)), Err(LockError::Io(_))));
    }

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
