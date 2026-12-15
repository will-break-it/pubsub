//! Recovery persistence: what a node keeps of its recovery state across a
//! restart (appendix D, R15, R17 and 2.10; DESIGN 14.9).
//!
//! The core says what is to be made durable with
//! [`Effect::Persist`](crate::state::Effect), one [`PersistOp`] at a time,
//! and the shell hands each to a [`RecoveryPersistence`]. What a store
//! read back at start-up ([`RestoredRecovery`]) is handed to the core when
//! the node is built.
//!
//! - [`NoPersistence`] keeps nothing: `recovery.persistence = "off"`.
//! - [`MemoryPersistence`] keeps everything in memory, for tests: a
//!   restart reads back what the node before it wrote.
//! - [`FilePersistence`] keeps the files below, in a directory of the
//!   node's data directory.
//!
//! # The files
//!
//! | File | Layout |
//! | --- | --- |
//! | `deployment` | `"PSD1"` ‖ the deployment's 28 bytes ‖ check |
//! | `tracker.snapshot` | `"PST1"` ‖ u32 BE length ‖ CBOR `tracker_snapshot` ‖ check |
//! | `bodies/<first epoch as 16 hex digits>.seg` | records: u32 BE length ‖ message CBOR ‖ check |
//! | `publisher/<topic hex>.<publisher hex>.cursor` | `"PSC2"` ‖ next sequence u64 BE ‖ last hash ‖ own run: u8 flag ‖ u64 BE ‖ check |
//! | `equivocations.log`, `equivocations.log.1` | records: u32 BE length ‖ CBOR `[epoch, message, message]` ‖ check |
//!
//! A check is the first four bytes of the SHA-256 of what it follows: of
//! the CBOR in a record and in the snapshot, of the 53 bytes before it in
//! a cursor file, of the deployment's 28 bytes in the deployment file. A message's CBOR is
//! the CIP's, the bytes a session carries for it. A cursor file of the
//! first layout, `"PSC1"` without the own run, is still read
//! ([`decode_cursor`]).
//!
//! ```cddl
//! tracker_snapshot = [ 1, deployment : bytes .size 28, epoch : uint, streams : [* stream_track] ]
//! stream_track     = [ topic : bytes .size 32, publisher : bytes .size 32, floor : uint, head : uint
//!                    , missing : [* range], epoch_heads : [* [ epoch : uint, head : uint ]]
//!                    , abandoned : [* range]
//!                    , contents : [* [ sequence : uint, first : hash, second : hash / null, expires_at : uint ]]
//!                    , held_until : uint ]
//! range            = [ first : uint, last : uint ]
//! hash             = bytes .size 32
//! ```
//!
//! # How each is written
//!
//! - The snapshot and a cursor file are written whole to a file beside
//!   them, flushed, and renamed over the old one, and the directory is
//!   flushed: a crash leaves the old file or the new one. A cursor file
//!   is written at every publication, before anything of the publication
//!   is sent.
//! - A body is appended to the segment of the epoch it was first accepted
//!   in, and the segment is flushed with each snapshot. A crash can leave
//!   a record cut short at the end; loading reads records up to the first
//!   that is not whole and sound and cuts the file there.
//! - The evidence log is appended to and flushed at each record. A record
//!   that would take it beyond [`EVIDENCE_LOG_CAP`] starts a new one: the
//!   old is renamed to `equivocations.log.1`, over any earlier one. The
//!   node writes one record per stream per epoch. Nothing reads the log
//!   back: it is the operator's.
//!
//! With [`Durability::NoSync`] nothing is flushed to the disk, for tests.
//!
//! # What loading refuses
//!
//! The files belong to one deployment, which the `deployment` file names:
//! another deployment's directory is refused ([`PersistError::WrongDeployment`]).
//! A snapshot that is not sound is set aside as `tracker.snapshot.corrupt`,
//! and the node starts without one. A cursor file that is not sound is
//! refused ([`PersistError::Corrupt`]): the node must not guess where its
//! own numbering stands.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use super::types::{SeqRange, StreamKey};
use super::PublisherCursor;
use crate::chain::Durability;
use crate::cip::message::MAX_ENCODED_LEN_V2;
use crate::crypto::{MessageHash, PublicKey};
use crate::epoch::EpochIndex;
use crate::message::{PublisherId, SignedMessage};
use crate::profile::DeploymentId;
use crate::topic::TopicId;
use crate::wire::convert::{published_bytes, published_from_bytes};

/// The size at which the evidence log is set aside and a new one begun:
/// 16 MiB.
pub const EVIDENCE_LOG_CAP: u64 = 16 * 1024 * 1024;

/// The length of a cursor file.
pub const CURSOR_FILE_LEN: usize = 57;

/// The length of a cursor file of the first layout, which is still read.
const CURSOR_V1_LEN: usize = 48;

const DEPLOYMENT_FILE: &str = "deployment";
const DEPLOYMENT_MAGIC: &[u8; 4] = b"PSD1";
const TRACKER_FILE: &str = "tracker.snapshot";
const TRACKER_CORRUPT: &str = "tracker.snapshot.corrupt";
const TRACKER_MAGIC: &[u8; 4] = b"PST1";
const CURSOR_MAGIC: &[u8; 4] = b"PSC2";
const CURSOR_V1_MAGIC: &[u8; 4] = b"PSC1";
const BODIES_DIR: &str = "bodies";
/// The directory of the publisher cursors, in the recovery directory.
pub(crate) const PUBLISHER_DIR: &str = "publisher";
const SEGMENT_SUFFIX: &str = ".seg";
const CURSOR_SUFFIX: &str = ".cursor";
const TEMP_SUFFIX: &str = ".tmp";
const EVIDENCE_FILE: &str = "equivocations.log";
const EVIDENCE_ROTATED: &str = "equivocations.log.1";

/// The first item of a snapshot: the version of its layout.
const SNAPSHOT_FORMAT: u64 = 1;
/// The items of a snapshot, and of each stream in it.
const SNAPSHOT_ITEMS: u64 = 4;
const STREAM_ITEMS: u64 = 9;
/// The length of a check, and of the head of a record.
const CHECK_LEN: usize = 4;
const LENGTH_LEN: usize = 4;

/// Something the core asks to be made durable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PersistOp {
    /// Where a stream the node publishes on stands, after a publication.
    /// Written ahead: it is durable before any later effect of the same
    /// transition runs, the sends of the publication among them, and a
    /// node that cannot write it stops.
    PublisherCursor {
        /// The stream.
        stream: StreamKey,
        /// Its last publication.
        cursor: PublisherCursor,
    },
    /// A message the store took, first accepted in `first_epoch`. Only
    /// under `tracker-and-bodies`.
    Body {
        /// The epoch the message was first accepted in.
        first_epoch: EpochIndex,
        /// The message.
        message: SignedMessage,
    },
    /// What the node knows of its streams.
    Tracker(Box<TrackerSnapshot>),
    /// No body first accepted before `first_epoch` is held any more: their
    /// segments can go.
    DropBodiesBefore {
        /// The oldest first acceptance the store holds a body of, or the
        /// current epoch if it holds none.
        first_epoch: EpochIndex,
    },
    /// Two contents accepted for one position of a stream in `epoch`:
    /// the evidence, for the operator.
    Equivocation {
        /// The epoch the second was accepted in.
        epoch: EpochIndex,
        /// The content accepted first.
        first: SignedMessage,
        /// The content accepted second.
        second: SignedMessage,
    },
}

/// What the node knows of its streams, as a snapshot keeps it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrackerSnapshot {
    /// The deployment the node runs in.
    pub deployment: DeploymentId,
    /// The epoch the node was in when the snapshot was taken (0 if none).
    pub epoch: EpochIndex,
    /// Every stream the node tracks, in the order of the streams.
    pub streams: Vec<StreamSnapshot>,
}

/// What the node knows of one stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamSnapshot {
    /// The stream.
    pub stream: StreamKey,
    /// Below it every position is settled.
    pub floor: u64,
    /// The highest sequence number accepted.
    pub head: u64,
    /// The missing ranges between the floor and the head, ascending.
    pub missing: Vec<SeqRange>,
    /// The head at the install of each recent epoch, ascending.
    pub epoch_heads: Vec<(EpochIndex, u64)>,
    /// The ranges below the floor given up without being accepted,
    /// ascending.
    pub abandoned: Vec<SeqRange>,
    /// The contents remembered of a few positions, ascending.
    pub contents: Vec<ContentsSnapshot>,
    /// The epoch at whose install the last message accepted on the stream
    /// expires, or would have.
    pub held_until: EpochIndex,
}

/// The contents accepted at one position, as a track remembers them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentsSnapshot {
    /// The position.
    pub sequence: u64,
    /// The content accepted first.
    pub first: MessageHash,
    /// The content accepted second, if there is one.
    pub second: Option<MessageHash>,
    /// The epoch at whose install the record is let go.
    pub expires_at: EpochIndex,
}

/// What a store read back at start-up, for the core.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RestoredRecovery {
    /// The last snapshot, if there is a sound one.
    pub tracker: Option<TrackerSnapshot>,
    /// The bodies, each with the epoch it was first accepted in, oldest
    /// segment first and in the order they were written.
    pub bodies: Vec<(EpochIndex, SignedMessage)>,
    /// Where each stream the node published on stands.
    pub cursors: Vec<(StreamKey, PublisherCursor)>,
}

/// Why something could not be made durable, or read back.
#[derive(Debug, thiserror::Error)]
pub enum PersistError {
    /// The system refused.
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    /// A file is not what was written there. `file` is its name within
    /// the persistence's directory.
    #[error("{file}: corrupt")]
    Corrupt {
        /// The file, relative to the persistence's directory.
        file: String,
    },
    /// The directory holds the state of another deployment.
    #[error("the stored state belongs to another deployment")]
    WrongDeployment,
    /// The operation has no byte form: a message of the prototype profile.
    #[error("the message has no byte form in the CIP profile")]
    NotEncodable,
}

/// Where the shell makes durable what the core asks.
pub trait RecoveryPersistence: Send + 'static {
    /// Make `op` durable. Returns when it is, or with why it is not.
    fn apply(&mut self, op: PersistOp) -> Result<(), PersistError>;

    /// Keep the inputs of an epoch the node installed from the chain, the
    /// base of frozen epochs after a restart ([`Effect::KeepEpoch`]).
    /// They are not recovery state and are kept apart from it, if at all:
    /// by default they are not.
    ///
    /// [`Effect::KeepEpoch`]: crate::state::Effect::KeepEpoch
    fn keep_epoch(&mut self, _inputs: &crate::epoch::EpochInputs) -> Result<(), PersistError> {
        Ok(())
    }
}

/// Keeps nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPersistence;

impl RecoveryPersistence for NoPersistence {
    fn apply(&mut self, _op: PersistOp) -> Result<(), PersistError> {
        Ok(())
    }
}

/// Keeps everything in memory: every operation in order, and what a
/// restart would read back. Clones share what they keep, so a test holds
/// one and hands another to a node.
#[derive(Clone, Debug, Default)]
pub struct MemoryPersistence {
    kept: Arc<Mutex<MemoryKept>>,
}

#[derive(Debug, Default)]
struct MemoryKept {
    ops: Vec<PersistOp>,
    tracker: Option<TrackerSnapshot>,
    bodies: Vec<(EpochIndex, SignedMessage)>,
    cursors: BTreeMap<StreamKey, PublisherCursor>,
}

impl MemoryPersistence {
    /// A store that holds nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every operation applied, in order.
    #[must_use]
    pub fn ops(&self) -> Vec<PersistOp> {
        self.kept().ops.clone()
    }

    /// What a node restarted on this store reads back.
    #[must_use]
    pub fn restored(&self) -> RestoredRecovery {
        let kept = self.kept();
        RestoredRecovery {
            tracker: kept.tracker.clone(),
            bodies: kept.bodies.clone(),
            cursors: kept
                .cursors
                .iter()
                .map(|(stream, cursor)| (stream.clone(), cursor.clone()))
                .collect(),
        }
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, MemoryKept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl RecoveryPersistence for MemoryPersistence {
    fn apply(&mut self, op: PersistOp) -> Result<(), PersistError> {
        let mut kept = self.kept();
        kept.ops.push(op.clone());
        match op {
            PersistOp::PublisherCursor { stream, cursor } => {
                kept.cursors.insert(stream, cursor);
            }
            PersistOp::Body {
                first_epoch,
                message,
            } => kept.bodies.push((first_epoch, message)),
            PersistOp::Tracker(snapshot) => kept.tracker = Some(*snapshot),
            PersistOp::DropBodiesBefore { first_epoch } => {
                kept.bodies.retain(|(epoch, _)| *epoch >= first_epoch);
            }
            PersistOp::Equivocation { .. } => {}
        }
        Ok(())
    }
}

/// Keeps the files of the [module](self) in one directory.
#[derive(Debug)]
pub struct FilePersistence {
    dir: PathBuf,
    durability: Durability,
    /// The segment bodies are appended to now.
    segment: Option<Appender>,
    /// The evidence log, once a record was written in this process.
    evidence: Option<Appender>,
}

/// A file records are appended to, with the length of what it holds
/// whole: a write that fails is cut back to it.
#[derive(Debug)]
struct Appender {
    /// The epoch of a segment; unused for the evidence log.
    epoch: EpochIndex,
    file: File,
    len: u64,
}

impl Appender {
    /// Open `path` for appending, creating it.
    fn open(path: &Path, epoch: EpochIndex) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { epoch, file, len })
    }

    /// Append `record` whole, or leave the file as it was.
    fn append(&mut self, record: &[u8]) -> io::Result<()> {
        match self.file.write_all(record) {
            Ok(()) => {
                self.len = self.len.saturating_add(record.len() as u64);
                Ok(())
            }
            Err(error) => {
                // What was written of the record is cut off. If that fails
                // too, the next load cuts it as a torn tail.
                let _ = self.file.set_len(self.len);
                Err(error)
            }
        }
    }
}

impl FilePersistence {
    /// Open the store in `dir`, creating the directory (mode 0700 on
    /// Unix) and what it holds as needed, and read back what it holds for
    /// `deployment`. A torn tail of a segment is cut off; a snapshot that
    /// is not sound is renamed to `tracker.snapshot.corrupt` and reported
    /// as none.
    ///
    /// # Errors
    ///
    /// [`PersistError::WrongDeployment`] if the directory holds another
    /// deployment's state; [`PersistError::Corrupt`] for a cursor file or
    /// a `deployment` file that is not sound; [`PersistError::Io`] for
    /// what the system refuses.
    pub fn open(
        dir: &Path,
        deployment: DeploymentId,
        durability: Durability,
    ) -> Result<(Self, RestoredRecovery), PersistError> {
        let new = !dir.exists();
        create_private_dir(dir)?;
        create_private_dir(&dir.join(BODIES_DIR))?;
        create_private_dir(&dir.join(PUBLISHER_DIR))?;
        let store = Self {
            dir: dir.to_path_buf(),
            durability,
            segment: None,
            evidence: None,
        };
        if new {
            // The directory's entry in its parent, and the entries in it.
            if let Some(parent) = dir.parent() {
                store.sync_dir(parent)?;
            }
            store.sync_dir(dir)?;
        }
        remove_if_present(&dir.join(format!("{DEPLOYMENT_FILE}{TEMP_SUFFIX}")))?;
        store.claim(deployment)?;
        repair_log(&dir.join(EVIDENCE_FILE), durability)?;
        let tracker = store.read_tracker(deployment)?;
        let cursors = store.read_cursors()?;
        let bodies = store.read_bodies()?;
        Ok((
            store,
            RestoredRecovery {
                tracker,
                bodies,
                cursors,
            },
        ))
    }

    /// The directory is the deployment's: the `deployment` file says so,
    /// or is written to say so.
    fn claim(&self, deployment: DeploymentId) -> Result<(), PersistError> {
        let path = self.dir.join(DEPLOYMENT_FILE);
        match fs::read(&path) {
            Ok(bytes) => {
                let stored = decode_deployment(&bytes).ok_or_else(|| PersistError::Corrupt {
                    file: DEPLOYMENT_FILE.to_owned(),
                })?;
                if stored == deployment {
                    Ok(())
                } else {
                    Err(PersistError::WrongDeployment)
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.replace(&self.dir, DEPLOYMENT_FILE, &encode_deployment(deployment))?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    fn read_tracker(
        &self,
        deployment: DeploymentId,
    ) -> Result<Option<TrackerSnapshot>, PersistError> {
        remove_if_present(&self.dir.join(format!("{TRACKER_FILE}{TEMP_SUFFIX}")))?;
        let path = self.dir.join(TRACKER_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        match decode_tracker_file(&bytes) {
            Some(snapshot) if snapshot.deployment == deployment => Ok(Some(snapshot)),
            Some(_) => Err(PersistError::WrongDeployment),
            None => {
                tracing::warn!(
                    target: "pubsub_node::recovery",
                    event = "tracker_snapshot_corrupt",
                    "the tracker snapshot is not sound; it is set aside and the node starts without it",
                );
                fs::rename(&path, self.dir.join(TRACKER_CORRUPT))?;
                self.sync_dir(&self.dir)?;
                Ok(None)
            }
        }
    }

    fn read_cursors(&self) -> Result<Vec<(StreamKey, PublisherCursor)>, PersistError> {
        let dir = self.dir.join(PUBLISHER_DIR);
        let mut cursors = Vec::new();
        for name in file_names(&dir)? {
            if name.ends_with(TEMP_SUFFIX) {
                remove_if_present(&dir.join(&name))?;
                continue;
            }
            let Some(stem) = name.strip_suffix(CURSOR_SUFFIX) else {
                continue;
            };
            let corrupt = || PersistError::Corrupt {
                file: format!("{PUBLISHER_DIR}/{name}"),
            };
            let stream = parse_cursor_stem(stem).ok_or_else(corrupt)?;
            let bytes = fs::read(dir.join(&name))?;
            let cursor = decode_cursor(&bytes).ok_or_else(corrupt)?;
            cursors.push((stream, cursor));
        }
        cursors.sort_by(|(a, _), (b, _)| a.cmp(b));
        Ok(cursors)
    }

    fn read_bodies(&self) -> Result<Vec<(EpochIndex, SignedMessage)>, PersistError> {
        let dir = self.dir.join(BODIES_DIR);
        let mut segments: Vec<(EpochIndex, String)> = file_names(&dir)?
            .into_iter()
            .filter_map(|name| Some((parse_segment_name(&name)?, name)))
            .collect();
        segments.sort();
        let mut bodies = Vec::new();
        for (epoch, name) in segments {
            for message in repair_segment(&dir.join(name), self.durability)? {
                bodies.push((epoch, message));
            }
        }
        Ok(bodies)
    }

    /// Write `bytes` as `name` in `dir`, whole or not at all: to a file
    /// beside it, flushed, renamed over it, and the directory flushed.
    fn replace(&self, dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
        let temp = dir.join(format!("{name}{TEMP_SUFFIX}"));
        let mut file = File::create(&temp)?;
        file.write_all(bytes)?;
        if self.durability == Durability::Sync {
            file.sync_all()?;
        }
        drop(file);
        fs::rename(&temp, dir.join(name))?;
        self.sync_dir(dir)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        if self.durability == Durability::Sync {
            sync_directory(dir)?;
        }
        Ok(())
    }

    fn write_cursor(
        &self,
        stream: &StreamKey,
        cursor: &PublisherCursor,
    ) -> Result<(), PersistError> {
        let stem = cursor_stem(stream).ok_or(PersistError::NotEncodable)?;
        let name = format!("{stem}{CURSOR_SUFFIX}");
        self.replace(&self.dir.join(PUBLISHER_DIR), &name, &encode_cursor(cursor))?;
        Ok(())
    }

    fn append_body(
        &mut self,
        first_epoch: EpochIndex,
        message: &SignedMessage,
    ) -> Result<(), PersistError> {
        let bytes = published_bytes(message).map_err(|_| PersistError::NotEncodable)?;
        let record = record(&bytes);
        if self
            .segment
            .as_ref()
            .is_none_or(|segment| segment.epoch != first_epoch)
        {
            self.flush_segment()?;
            self.segment = None;
            let path = self.dir.join(BODIES_DIR).join(segment_name(first_epoch));
            // Cut whatever a write that failed before left at the end.
            repair_segment(&path, self.durability)?;
            self.segment = Some(Appender::open(&path, first_epoch)?);
            self.sync_dir(&self.dir.join(BODIES_DIR))?;
        }
        let Some(segment) = self.segment.as_mut() else {
            return Ok(());
        };
        if let Err(error) = segment.append(&record) {
            // Opened again, and repaired, at the next body.
            self.segment = None;
            return Err(error.into());
        }
        Ok(())
    }

    fn flush_segment(&mut self) -> io::Result<()> {
        if let Some(segment) = &self.segment {
            if self.durability == Durability::Sync {
                segment.file.sync_data()?;
            }
        }
        Ok(())
    }

    fn write_tracker(&mut self, snapshot: &TrackerSnapshot) -> Result<(), PersistError> {
        // The bodies accepted before the snapshot are durable with it.
        self.flush_segment()?;
        let file = encode_tracker_file(snapshot);
        self.replace(&self.dir, TRACKER_FILE, &file)?;
        Ok(())
    }

    fn drop_bodies_before(&mut self, first_epoch: EpochIndex) -> Result<(), PersistError> {
        let dir = self.dir.join(BODIES_DIR);
        for name in file_names(&dir)? {
            let Some(epoch) = parse_segment_name(&name) else {
                continue;
            };
            if epoch >= first_epoch {
                continue;
            }
            if self
                .segment
                .as_ref()
                .is_some_and(|segment| segment.epoch == epoch)
            {
                self.segment = None;
            }
            remove_if_present(&dir.join(&name))?;
        }
        Ok(())
    }

    fn append_evidence(
        &mut self,
        epoch: EpochIndex,
        first: &SignedMessage,
        second: &SignedMessage,
    ) -> Result<(), PersistError> {
        let first = published_bytes(first).map_err(|_| PersistError::NotEncodable)?;
        let second = published_bytes(second).map_err(|_| PersistError::NotEncodable)?;
        let mut encoder = Encoder::new(Vec::new());
        encoder
            .array(3)
            .and_then(|e| e.u64(epoch.get()))
            .and_then(|e| e.bytes(&first))
            .and_then(|e| e.bytes(&second))
            .expect("writing into a Vec does not fail");
        let record = record(&encoder.into_writer());
        let path = self.dir.join(EVIDENCE_FILE);
        if self.evidence.is_none() {
            self.evidence = Some(Appender::open(&path, EpochIndex::ZERO)?);
        }
        let full = self.evidence.as_ref().is_some_and(|log| {
            log.len > 0 && log.len.saturating_add(record.len() as u64) > EVIDENCE_LOG_CAP
        });
        if full {
            self.evidence = None;
            fs::rename(&path, self.dir.join(EVIDENCE_ROTATED))?;
            self.sync_dir(&self.dir)?;
            self.evidence = Some(Appender::open(&path, EpochIndex::ZERO)?);
            self.sync_dir(&self.dir)?;
        }
        let Some(log) = self.evidence.as_mut() else {
            return Ok(());
        };
        let written = log.append(&record).and_then(|()| {
            if self.durability == Durability::Sync {
                log.file.sync_data()
            } else {
                Ok(())
            }
        });
        if let Err(error) = written {
            self.evidence = None;
            return Err(error.into());
        }
        Ok(())
    }
}

impl RecoveryPersistence for FilePersistence {
    fn apply(&mut self, op: PersistOp) -> Result<(), PersistError> {
        match op {
            PersistOp::PublisherCursor { stream, cursor } => self.write_cursor(&stream, &cursor),
            PersistOp::Body {
                first_epoch,
                message,
            } => self.append_body(first_epoch, &message),
            PersistOp::Tracker(snapshot) => self.write_tracker(&snapshot),
            PersistOp::DropBodiesBefore { first_epoch } => self.drop_bodies_before(first_epoch),
            PersistOp::Equivocation {
                epoch,
                first,
                second,
            } => self.append_evidence(epoch, &first, &second),
        }
    }
}

// ---- the byte forms ---------------------------------------------------------------------

/// The first four bytes of the SHA-256 of `bytes`.
fn check(bytes: &[u8]) -> [u8; CHECK_LEN] {
    let digest = Sha256::digest(bytes);
    [digest[0], digest[1], digest[2], digest[3]]
}

/// A record: the length of `body`, `body`, and its check.
fn record(body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("a record is far below 4 GiB");
    let mut out = Vec::with_capacity(LENGTH_LEN + body.len() + CHECK_LEN);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&check(body));
    out
}

/// The 57 bytes of a cursor file: `"PSC2"`, the next sequence number, the
/// last hash, the node's own run ([`PublisherCursor::published_through`]:
/// a byte that is 1 if there is one and 0 if not, and the position it
/// reaches, 0 if none) and the check of the 53 bytes before it.
///
/// The next sequence number after `u64::MAX` is written as 0: a cursor
/// file always names a last hash, and no hash is 32 zero bytes, so the
/// two cannot be confused with a stream that has no publication.
#[must_use]
pub fn encode_cursor(cursor: &PublisherCursor) -> [u8; CURSOR_FILE_LEN] {
    let mut out = [0_u8; CURSOR_FILE_LEN];
    out[..4].copy_from_slice(CURSOR_MAGIC);
    out[4..12].copy_from_slice(&cursor.sequence.wrapping_add(1).to_be_bytes());
    out[12..44].copy_from_slice(cursor.hash.as_bytes());
    if let Some(run) = cursor.published_through {
        out[44] = 1;
        out[45..53].copy_from_slice(&run.to_be_bytes());
    }
    let sum = check(&out[..53]);
    out[53..].copy_from_slice(&sum);
    out
}

/// The cursor a cursor file holds, if it is sound and names a last hash.
///
/// A file of the first layout, `"PSC1"` (48 bytes: the next sequence
/// number, the last hash and the check of the 44 bytes before it), has no
/// own run: it is read as a run up to the last publication, as the node
/// that wrote it took it.
#[must_use]
pub fn decode_cursor(bytes: &[u8]) -> Option<PublisherCursor> {
    /// The last publication a cursor file names after its magic.
    fn last(bytes: &[u8]) -> Option<(u64, MessageHash)> {
        let next = u64::from_be_bytes(bytes[4..12].try_into().ok()?);
        let hash: [u8; 32] = bytes[12..44].try_into().ok()?;
        (hash != [0; 32]).then(|| (next.wrapping_sub(1), MessageHash::new(hash)))
    }
    if let Ok(v1) = <&[u8; CURSOR_V1_LEN]>::try_from(bytes) {
        if &v1[..4] != CURSOR_V1_MAGIC || v1[44..] != check(&v1[..44]) {
            return None;
        }
        let (sequence, hash) = last(v1)?;
        return Some(PublisherCursor {
            sequence,
            hash,
            published_through: Some(sequence),
        });
    }
    let bytes: &[u8; CURSOR_FILE_LEN] = bytes.try_into().ok()?;
    if &bytes[..4] != CURSOR_MAGIC || bytes[53..] != check(&bytes[..53]) {
        return None;
    }
    let (sequence, hash) = last(bytes)?;
    let run = u64::from_be_bytes(bytes[45..53].try_into().ok()?);
    let published_through = match bytes[44] {
        0 if run == 0 => None,
        1 if run <= sequence => Some(run),
        _ => return None,
    };
    Some(PublisherCursor {
        sequence,
        hash,
        published_through,
    })
}

fn encode_deployment(deployment: DeploymentId) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + DeploymentId::LEN + CHECK_LEN);
    out.extend_from_slice(DEPLOYMENT_MAGIC);
    out.extend_from_slice(deployment.as_bytes());
    let sum = check(deployment.as_bytes());
    out.extend_from_slice(&sum);
    out
}

fn decode_deployment(bytes: &[u8]) -> Option<DeploymentId> {
    if bytes.len() != 4 + DeploymentId::LEN + CHECK_LEN || &bytes[..4] != DEPLOYMENT_MAGIC {
        return None;
    }
    let id = &bytes[4..4 + DeploymentId::LEN];
    if bytes[4 + DeploymentId::LEN..] != check(id) {
        return None;
    }
    Some(DeploymentId::from_script_hash(id.try_into().ok()?))
}

/// The name of the segment of bodies first accepted in `epoch`.
fn segment_name(epoch: EpochIndex) -> String {
    format!("{:016x}{SEGMENT_SUFFIX}", epoch.get())
}

fn parse_segment_name(name: &str) -> Option<EpochIndex> {
    let digits = name.strip_suffix(SEGMENT_SUFFIX)?;
    if digits.len() != 16
        || !digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u64::from_str_radix(digits, 16).ok().map(EpochIndex::new)
}

/// `<topic hex>.<publisher hex>` of a stream, if both are 32 bytes.
fn cursor_stem(stream: &StreamKey) -> Option<String> {
    let topic = stream.topic.id()?;
    let publisher = stream.publisher.as_public_key().ed25519_bytes()?;
    Some(format!("{}.{}", hex::encode(topic), hex::encode(publisher)))
}

fn parse_cursor_stem(stem: &str) -> Option<StreamKey> {
    let (topic, publisher) = stem.split_once('.')?;
    let lower = |text: &str| text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !lower(topic) || !lower(publisher) {
        return None;
    }
    let topic: [u8; 32] = hex::decode(topic).ok()?.try_into().ok()?;
    let publisher: [u8; 32] = hex::decode(publisher).ok()?.try_into().ok()?;
    Some(StreamKey {
        topic: TopicId::from_id(topic),
        publisher: PublisherId::new(PublicKey::new(publisher.to_vec())),
    })
}

/// The snapshot file: `"PST1"`, the length of the CBOR, the CBOR and its
/// check.
#[must_use]
pub fn encode_tracker_file(snapshot: &TrackerSnapshot) -> Vec<u8> {
    let body = encode_snapshot(snapshot);
    let mut out = Vec::with_capacity(4 + LENGTH_LEN + body.len() + CHECK_LEN);
    out.extend_from_slice(TRACKER_MAGIC);
    out.extend_from_slice(&record(&body));
    out
}

/// The snapshot a snapshot file holds, if it is sound.
#[must_use]
pub fn decode_tracker_file(bytes: &[u8]) -> Option<TrackerSnapshot> {
    let rest = bytes.strip_prefix(TRACKER_MAGIC.as_slice())?;
    let (body, tail) = read_record(rest)?;
    if !tail.is_empty() {
        return None;
    }
    decode_snapshot(body)
}

/// The CBOR of a snapshot. A stream whose topic or publisher is not 32
/// bytes has no place in it, and is left out: the CIP profile has none.
fn encode_snapshot(snapshot: &TrackerSnapshot) -> Vec<u8> {
    let streams: Vec<(&[u8; 32], &[u8; 32], &StreamSnapshot)> = snapshot
        .streams
        .iter()
        .filter_map(|stream| {
            Some((
                stream.stream.topic.id()?,
                stream.stream.publisher.as_public_key().ed25519_bytes()?,
                stream,
            ))
        })
        .collect();
    let mut e = Encoder::new(Vec::new());
    write_snapshot(&mut e, snapshot, &streams).expect("writing into a Vec does not fail");
    e.into_writer()
}

fn write_snapshot(
    e: &mut Encoder<Vec<u8>>,
    snapshot: &TrackerSnapshot,
    streams: &[(&[u8; 32], &[u8; 32], &StreamSnapshot)],
) -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
    e.array(SNAPSHOT_ITEMS)?
        .u64(SNAPSHOT_FORMAT)?
        .bytes(snapshot.deployment.as_bytes())?
        .u64(snapshot.epoch.get())?
        .array(streams.len() as u64)?;
    for (topic, publisher, stream) in streams {
        e.array(STREAM_ITEMS)?
            .bytes(topic.as_slice())?
            .bytes(publisher.as_slice())?
            .u64(stream.floor)?
            .u64(stream.head)?;
        write_ranges(e, &stream.missing)?;
        e.array(stream.epoch_heads.len() as u64)?;
        for (epoch, head) in &stream.epoch_heads {
            e.array(2)?.u64(epoch.get())?.u64(*head)?;
        }
        write_ranges(e, &stream.abandoned)?;
        e.array(stream.contents.len() as u64)?;
        for contents in &stream.contents {
            e.array(4)?
                .u64(contents.sequence)?
                .bytes(contents.first.as_bytes())?;
            match &contents.second {
                Some(second) => e.bytes(second.as_bytes())?,
                None => e.null()?,
            };
            e.u64(contents.expires_at.get())?;
        }
        e.u64(stream.held_until.get())?;
    }
    Ok(())
}

fn write_ranges(
    e: &mut Encoder<Vec<u8>>,
    ranges: &[SeqRange],
) -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
    e.array(ranges.len() as u64)?;
    for range in ranges {
        e.array(2)?.u64(range.first())?.u64(range.last())?;
    }
    Ok(())
}

/// Reads a snapshot's CBOR, exactly as [`encode_snapshot`] writes it.
fn decode_snapshot(bytes: &[u8]) -> Option<TrackerSnapshot> {
    let mut d = Decoder::new(bytes);
    if d.array().ok()? != Some(SNAPSHOT_ITEMS) || d.u64().ok()? != SNAPSHOT_FORMAT {
        return None;
    }
    let deployment = DeploymentId::from_script_hash(fixed::<{ DeploymentId::LEN }>(&mut d)?);
    let epoch = EpochIndex::new(d.u64().ok()?);
    let count = d.array().ok()??;
    let mut streams = Vec::new();
    for _ in 0..count {
        streams.push(decode_stream(&mut d)?);
    }
    (d.position() == bytes.len()).then_some(TrackerSnapshot {
        deployment,
        epoch,
        streams,
    })
}

fn decode_stream(d: &mut Decoder<'_>) -> Option<StreamSnapshot> {
    if d.array().ok()? != Some(STREAM_ITEMS) {
        return None;
    }
    let topic = TopicId::from_id(fixed::<32>(d)?);
    let publisher = PublisherId::new(PublicKey::new(fixed::<32>(d)?.to_vec()));
    let floor = d.u64().ok()?;
    let head = d.u64().ok()?;
    let missing = read_ranges(d)?;
    let mut epoch_heads = Vec::new();
    for _ in 0..d.array().ok()?? {
        if d.array().ok()? != Some(2) {
            return None;
        }
        epoch_heads.push((EpochIndex::new(d.u64().ok()?), d.u64().ok()?));
    }
    let abandoned = read_ranges(d)?;
    let mut contents = Vec::new();
    for _ in 0..d.array().ok()?? {
        if d.array().ok()? != Some(4) {
            return None;
        }
        let sequence = d.u64().ok()?;
        let first = MessageHash::new(fixed::<32>(d)?);
        let second = if d.datatype().ok()? == Type::Null {
            d.null().ok()?;
            None
        } else {
            Some(MessageHash::new(fixed::<32>(d)?))
        };
        let expires_at = EpochIndex::new(d.u64().ok()?);
        contents.push(ContentsSnapshot {
            sequence,
            first,
            second,
            expires_at,
        });
    }
    let held_until = EpochIndex::new(d.u64().ok()?);
    Some(StreamSnapshot {
        stream: StreamKey { topic, publisher },
        floor,
        head,
        missing,
        epoch_heads,
        abandoned,
        contents,
        held_until,
    })
}

fn read_ranges(d: &mut Decoder<'_>) -> Option<Vec<SeqRange>> {
    let mut ranges = Vec::new();
    for _ in 0..d.array().ok()?? {
        if d.array().ok()? != Some(2) {
            return None;
        }
        ranges.push(SeqRange::new(d.u64().ok()?, d.u64().ok()?)?);
    }
    Some(ranges)
}

/// A definite-length byte string of exactly `N` bytes.
fn fixed<const N: usize>(d: &mut Decoder<'_>) -> Option<[u8; N]> {
    d.bytes().ok()?.try_into().ok()
}

/// The body of the record at the start of `bytes`, if it is whole and
/// sound, and what follows it.
fn read_record(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (head, rest) = bytes.split_first_chunk::<LENGTH_LEN>()?;
    let len = usize::try_from(u32::from_be_bytes(*head)).ok()?;
    let (body, rest) = rest.split_at_checked(len)?;
    let (sum, rest) = rest.split_first_chunk::<CHECK_LEN>()?;
    (*sum == check(body)).then_some((body, rest))
}

/// Read the messages of a segment, up to the first record that is not
/// whole and sound, and cut the file there, flushed under `durability`. A
/// segment that is not there holds nothing.
fn repair_segment(path: &Path, durability: Durability) -> Result<Vec<SignedMessage>, PersistError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let (messages, good) = read_segment(&bytes);
    if good < bytes.len() {
        tracing::warn!(
            target: "pubsub_node::recovery",
            event = "segment_tail_cut",
            kept = good,
            cut = bytes.len() - good,
            "a body segment ended in a record that is not whole; it is cut there",
        );
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(good as u64)?;
        if durability == Durability::Sync {
            file.sync_all()?;
        }
    }
    Ok(messages)
}

/// Cut the evidence log at its first record that is not whole and
/// sound, flushed under `durability`: a record torn by a crash would hide
/// every record appended after it from a reader that reads the log from
/// its start.
fn repair_log(path: &Path, durability: Durability) -> Result<(), PersistError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut rest = bytes.as_slice();
    while let Some((_, after)) = read_record(rest) {
        rest = after;
    }
    if !rest.is_empty() {
        tracing::warn!(
            target: "pubsub_node::recovery",
            event = "evidence_tail_cut",
            kept = bytes.len() - rest.len(),
            cut = rest.len(),
            "the evidence log ended in a record that is not whole; it is cut there",
        );
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len((bytes.len() - rest.len()) as u64)?;
        if durability == Durability::Sync {
            file.sync_all()?;
        }
    }
    Ok(())
}

/// The messages of a segment's bytes, up to the first record that is not
/// whole and sound, and how many bytes they take.
fn read_segment(bytes: &[u8]) -> (Vec<SignedMessage>, usize) {
    let mut messages = Vec::new();
    let mut rest = bytes;
    while let Some((body, after)) = read_record(rest) {
        if body.len() > MAX_ENCODED_LEN_V2 {
            break;
        }
        let Ok(message) = published_from_bytes(body) else {
            break;
        };
        messages.push(message);
        rest = after;
    }
    (messages, bytes.len() - rest.len())
}

// ---- the file system ----------------------------------------------------------------------

/// Create `dir` and its parents, mode 0700 on Unix, if it is not there.
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// The names of the files in `dir` that are valid Unicode, in no order.
fn file_names(dir: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    Ok(names)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Flush a directory's entries to the disk, so that a rename in it
/// survives a crash. A no-op where directories cannot be opened as files.
pub(crate) fn sync_directory(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
