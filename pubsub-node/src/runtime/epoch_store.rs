//! Where a node under `epoch.degraded_policy = "freeze"` keeps the last
//! epochs it installed from the chain, and the chain's clock, so that a
//! node restarted while the chain is away can still freeze on them
//! (ADR 0066).
//!
//! The directory is `epochs` in the node's data directory:
//!
//! | File | Layout |
//! | --- | --- |
//! | `<epoch as 16 hex digits>-<snapshot digest hex>.epoch` | `"PSE1"` ‖ u32 BE length ‖ CBOR `epoch_file` ‖ check |
//! | `clock` | `"PSK1"` ‖ slot u64 BE ‖ unix ms u64 BE ‖ slot length ms u64 BE ‖ check |
//!
//! A check is the first four bytes of the SHA-256 of what is between the
//! magic and it.
//!
//! ```cddl
//! epoch_file = [ 1, index : uint, start_slot : uint, end_slot : uint, eta : bytes
//!              , snapshot : bytes            ; the layout its digest is taken over
//!              , narrowings : [* narrowing] ]
//! narrowing  = [ topic : bytes .size 32, node_keys_only : bool
//!              , listed_only : [* key] / null
//!              , stated : [* [ key, [* alg_id : uint] ]] ]
//! key        = bytes
//! ```
//!
//! Each file is written whole beside its name, flushed, renamed and the
//! directory flushed, so a crash leaves the old file or the new one. The
//! four with the greatest epochs are kept, one file for an epoch.
//!
//! A file is taken only if it is whole and sound, its snapshot's layout
//! reads back and hashes to the digest its name states, and its snapshot is
//! of the node's deployment. Any other is passed over, and an older file
//! is taken in its place: what the store holds is never more than a
//! fallback.
//!
//! An exported file (`pubsub-node ctl snapshot export`) is one of these
//! files; an imported one (`pubsub-node run --import-snapshot`) is checked
//! as any and put beside them.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};

use crate::chain::{snapshot_from_layout, snapshot_layout, ClockAnchor, Durability, Slot};
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::PublicKey;
use crate::epoch::inputs::{Narrowings, TipNarrowing};
use crate::epoch::{EpochIndex, EpochInputs, EpochRandomness};
use crate::profile::DeploymentId;
use crate::recovery::{
    create_private_dir, sync_directory, PersistError, PersistOp, RecoveryPersistence,
};
use crate::topic::TopicId;

/// The directory of the store, in the node's data directory.
pub const EPOCHS_DIR: &str = "epochs";

/// How many epochs the store keeps.
pub const KEPT_EPOCHS: usize = 4;

const EPOCH_MAGIC: &[u8; 4] = b"PSE1";
const CLOCK_MAGIC: &[u8; 4] = b"PSK1";
const EPOCH_SUFFIX: &str = ".epoch";
const CLOCK_FILE: &str = "clock";
const TEMP_SUFFIX: &str = ".tmp";
const CHECK_LEN: usize = 4;
const FILE_VERSION: u64 = 1;

/// The last epochs a node installed from the chain, and the chain's clock.
#[derive(Clone, Debug)]
pub struct EpochStore {
    dir: PathBuf,
    durability: Durability,
    /// The epoch and snapshot digest the operator pinned, whose file is
    /// never let go.
    pinned: Option<(EpochIndex, [u8; 32])>,
}

impl EpochStore {
    /// The store in `dir`, which is created, mode 0700, if it is not
    /// there.
    ///
    /// # Errors
    ///
    /// The directory cannot be created.
    pub fn open(dir: &Path, durability: Durability) -> io::Result<Self> {
        create_private_dir(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            durability,
            pinned: None,
        })
    }

    /// The store in `dir`, to read: nothing is created. A directory that
    /// is not there holds no epoch.
    #[must_use]
    pub fn at(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            durability: Durability::Sync,
            pinned: None,
        }
    }

    /// The store, keeping the file of the pinned epoch `pinned` (its index
    /// and snapshot digest) whatever is kept after it, and importing no
    /// other.
    #[must_use]
    pub fn pinned(self, pinned: Option<(EpochIndex, [u8; 32])>) -> Self {
        Self { pinned, ..self }
    }

    /// Keeps `inputs`, in place of any file of the same epoch, and lets go
    /// of the files beyond the [`KEPT_EPOCHS`] greatest epochs. Only the
    /// sound files of the deployment of `inputs` are counted and let go:
    /// a file that is not one is left as it is. The file just kept, and
    /// the pinned epoch's, are kept whatever their place.
    ///
    /// # Errors
    ///
    /// The file cannot be written, or the snapshot has no layout
    /// ([`io::ErrorKind::InvalidData`]).
    pub fn keep(&self, inputs: &EpochInputs) -> io::Result<()> {
        let bytes = encode_epoch_file(inputs)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no layout"))?;
        let name = epoch_file_name(inputs.index, &inputs.snapshot.digest);
        self.replace(&name, &bytes)?;
        let epochs: Vec<(EpochIndex, String)> = self
            .load(&inputs.snapshot.deployment)?
            .iter()
            .map(|kept| {
                (
                    kept.index,
                    epoch_file_name(kept.index, &kept.snapshot.digest),
                )
            })
            .collect();
        // `load` gives the greatest first.
        let kept: BTreeSet<EpochIndex> = epochs
            .iter()
            .map(|(index, _)| *index)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .rev()
            .take(KEPT_EPOCHS)
            .collect();
        let pinned = self
            .pinned
            .map(|(index, digest)| epoch_file_name(index, &digest));
        for (index, file) in epochs {
            if file == name || pinned.as_ref() == Some(&file) {
                continue;
            }
            // Another file of the epoch just kept is of a snapshot the
            // chain no longer gives it.
            if !kept.contains(&index) || index == inputs.index {
                remove_if_present(&self.dir.join(file))?;
            }
        }
        self.sync_dir()
    }

    /// The kept epochs that are sound and of `deployment`, the greatest
    /// first.
    ///
    /// # Errors
    ///
    /// The directory cannot be read.
    pub fn load(&self, deployment: &DeploymentId) -> io::Result<Vec<EpochInputs>> {
        let mut epochs = self.epoch_files()?;
        epochs.sort();
        let mut loaded = Vec::new();
        for (index, name) in epochs.into_iter().rev() {
            let Ok(bytes) = fs::read(self.dir.join(&name)) else {
                continue;
            };
            let Some(inputs) = decode_epoch_file(&bytes) else {
                continue;
            };
            if inputs.index == index
                && name == epoch_file_name(index, &inputs.snapshot.digest)
                && inputs.snapshot.deployment == *deployment
                && inputs.slots_scheduled()
            {
                loaded.push(inputs);
            }
        }
        Ok(loaded)
    }

    /// Puts `bytes`, an epoch file made elsewhere, beside the kept ones,
    /// if they are one that [`load`](Self::load) takes for `deployment`
    /// and that a node would start from: the pinned epoch, if one is
    /// pinned, and otherwise one that no sound kept epoch comes after or
    /// has on another snapshot. Returns its
    /// epoch and snapshot digest.
    ///
    /// # Errors
    ///
    /// The bytes are not such a file ([`ImportError::NotAnEpoch`],
    /// [`ImportError::WrongDeployment`]), the node would not start from
    /// it ([`ImportError::NotPinned`], [`ImportError::Superseded`]), or it
    /// cannot be written.
    pub fn import(
        &self,
        bytes: &[u8],
        deployment: &DeploymentId,
    ) -> Result<(EpochIndex, [u8; 32]), ImportError> {
        let inputs = decode_epoch_file(bytes)
            .filter(EpochInputs::slots_scheduled)
            .ok_or(ImportError::NotAnEpoch)?;
        if inputs.snapshot.deployment != *deployment {
            return Err(ImportError::WrongDeployment);
        }
        match self.pinned {
            Some(pinned) if pinned != (inputs.index, inputs.snapshot.digest) => {
                return Err(ImportError::NotPinned);
            }
            Some(_) => {}
            None => {
                // Of what a start takes: a later epoch, or the same epoch on
                // another snapshot, which the chain gave the node itself.
                let superseded = self
                    .load(deployment)
                    .map_err(|error| ImportError::Io(error.kind()))?
                    .iter()
                    .any(|kept| {
                        kept.index > inputs.index
                            || (kept.index == inputs.index
                                && kept.snapshot.digest != inputs.snapshot.digest)
                    });
                if superseded {
                    return Err(ImportError::Superseded);
                }
            }
        }
        self.keep(&inputs)
            .map_err(|error| ImportError::Io(error.kind()))?;
        Ok((inputs.index, inputs.snapshot.digest))
    }

    /// Keeps the chain's clock, in place of any kept before.
    ///
    /// # Errors
    ///
    /// The file cannot be written.
    pub fn keep_clock(&self, anchor: ClockAnchor) -> io::Result<()> {
        self.replace(CLOCK_FILE, &encode_clock(anchor))?;
        self.sync_dir()
    }

    /// The clock kept, if one is and its file is sound.
    #[must_use]
    pub fn clock(&self) -> Option<ClockAnchor> {
        decode_clock(&fs::read(self.dir.join(CLOCK_FILE)).ok()?)
    }

    /// The bytes of the kept file of `epoch` (or of the greatest, if
    /// `None`) that [`load`](Self::load) takes for `deployment`, with its
    /// epoch.
    ///
    /// # Errors
    ///
    /// The directory cannot be read.
    pub fn export(
        &self,
        epoch: Option<EpochIndex>,
        deployment: &DeploymentId,
    ) -> io::Result<Option<(EpochIndex, Vec<u8>)>> {
        Ok(self
            .load(deployment)?
            .into_iter()
            .find(|inputs| epoch.is_none_or(|epoch| inputs.index == epoch))
            .and_then(|inputs| Some((inputs.index, encode_epoch_file(&inputs)?))))
    }

    fn epoch_files(&self) -> io::Result<Vec<(EpochIndex, String)>> {
        let mut files = Vec::new();
        let entries = match fs::read_dir(&self.dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(files),
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if let Some(index) = parse_epoch_file_name(&name) {
                files.push((index, name));
            }
        }
        Ok(files)
    }

    /// Write `bytes` as `name`, whole or not at all.
    fn replace(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let temp = self.dir.join(format!("{name}{TEMP_SUFFIX}"));
        let mut file = File::create(&temp)?;
        file.write_all(bytes)?;
        if self.durability == Durability::Sync {
            file.sync_all()?;
        }
        drop(file);
        fs::rename(&temp, self.dir.join(name))
    }

    fn sync_dir(&self) -> io::Result<()> {
        if self.durability == Durability::Sync {
            sync_directory(&self.dir)?;
        }
        Ok(())
    }
}

/// Why an epoch file is not imported. No variant names the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ImportError {
    /// The bytes are not an epoch file that is whole and sound, whose
    /// snapshot reads back.
    #[error("the file is not an epoch the node exported, whole and sound")]
    NotAnEpoch,
    /// The file's snapshot is of another deployment.
    #[error("the file's snapshot is of another deployment")]
    WrongDeployment,
    /// The file is not of the pinned epoch and snapshot.
    #[error("the file is not of the pinned epoch and snapshot")]
    NotPinned,
    /// A later epoch, or the same on another snapshot, is kept already,
    /// which the node would start from.
    #[error("the node keeps a later epoch, or this one on another snapshot; pin the file's epoch and snapshot to start from it")]
    Superseded,
    /// It could not be written beside the kept epochs.
    #[error("it cannot be kept in the data directory ({0})")]
    Io(io::ErrorKind),
}

/// The name of the file of `index` whose snapshot has `digest`.
fn epoch_file_name(index: EpochIndex, digest: &[u8; 32]) -> String {
    format!("{:016x}-{}{EPOCH_SUFFIX}", index.get(), hex::encode(digest))
}

/// The epoch an epoch file's name states, or `None` for any other name.
fn parse_epoch_file_name(name: &str) -> Option<EpochIndex> {
    let stem = name.strip_suffix(EPOCH_SUFFIX)?;
    let (index, digest) = stem.split_once('-')?;
    if index.len() != 16
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u64::from_str_radix(index, 16).ok().map(EpochIndex::new)
}

fn check(bytes: &[u8]) -> [u8; CHECK_LEN] {
    let digest = Sha256::digest(bytes);
    [digest[0], digest[1], digest[2], digest[3]]
}

/// The bytes of the epoch file of `inputs`, or `None` if its snapshot has
/// no layout.
#[must_use]
pub fn encode_epoch_file(inputs: &EpochInputs) -> Option<Vec<u8>> {
    let layout = snapshot_layout(&inputs.snapshot)?;
    // A topic named and not identified has no place in the file, as in the
    // layout.
    let narrowings: Vec<(&[u8], &TipNarrowing)> = inputs
        .narrowings
        .iter()
        .map(|(topic, narrowing)| Some((topic.id()?.as_slice(), narrowing)))
        .collect::<Option<_>>()?;
    let mut body = Vec::new();
    let mut e = Encoder::new(&mut body);
    let ok: Result<(), minicbor::encode::Error<std::convert::Infallible>> = (|| {
        e.array(7)?
            .u64(FILE_VERSION)?
            .u64(inputs.index.get())?
            .u64(inputs.start_slot.0)?
            .u64(inputs.end_slot.0)?
            .bytes(inputs.eta.as_bytes())?
            .bytes(&layout)?;
        e.array(narrowings.len() as u64)?;
        for (topic, narrowing) in &narrowings {
            e.array(4)?.bytes(topic)?.bool(narrowing.node_keys_only)?;
            match &narrowing.listed_only {
                None => {
                    e.null()?;
                }
                Some(keys) => {
                    e.array(keys.len() as u64)?;
                    for key in keys {
                        e.bytes(key.as_bytes())?;
                    }
                }
            }
            e.array(narrowing.stated.len() as u64)?;
            for (key, schemes) in &narrowing.stated {
                e.array(2)?.bytes(key.as_bytes())?;
                e.array(schemes.len() as u64)?;
                for scheme in schemes {
                    e.u16(scheme.alg_id())?;
                }
            }
        }
        Ok(())
    })();
    ok.ok()?;
    let len = u32::try_from(body.len()).ok()?;
    let mut file = Vec::with_capacity(body.len() + 12);
    file.extend_from_slice(EPOCH_MAGIC);
    file.extend_from_slice(&len.to_be_bytes());
    file.extend_from_slice(&body);
    file.extend_from_slice(&check(&body));
    Some(file)
}

/// The epoch an epoch file holds, or `None` if the bytes are not one that
/// is whole and sound, or its snapshot does not read back.
#[must_use]
pub fn decode_epoch_file(bytes: &[u8]) -> Option<EpochInputs> {
    let rest = bytes.strip_prefix(EPOCH_MAGIC)?;
    let (len, rest) = rest.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if rest.len() != len.checked_add(CHECK_LEN)? {
        return None;
    }
    let (body, sum) = rest.split_at(len);
    if sum != check(body) {
        return None;
    }
    let mut d = Decoder::new(body);
    if d.array().ok()? != Some(7) || d.u64().ok()? != FILE_VERSION {
        return None;
    }
    let index = EpochIndex::new(d.u64().ok()?);
    let start_slot = Slot(d.u64().ok()?);
    let end_slot = Slot(d.u64().ok()?);
    let eta = EpochRandomness::from_bytes(d.bytes().ok()?)?;
    let snapshot = snapshot_from_layout(d.bytes().ok()?)?;
    let mut narrowings = Narrowings::new();
    for _ in 0..d.array().ok()?? {
        if d.array().ok()? != Some(4) {
            return None;
        }
        let topic = TopicId::from_id(d.bytes().ok()?.try_into().ok()?);
        let node_keys_only = d.bool().ok()?;
        let listed_only = if d.datatype().ok()? == Type::Null {
            d.null().ok()?;
            None
        } else {
            let mut keys = BTreeSet::new();
            for _ in 0..d.array().ok()?? {
                keys.insert(PublicKey::new(d.bytes().ok()?.to_vec()));
            }
            Some(keys)
        };
        let mut stated = std::collections::BTreeMap::new();
        for _ in 0..d.array().ok()?? {
            if d.array().ok()? != Some(2) {
                return None;
            }
            let key = PublicKey::new(d.bytes().ok()?.to_vec());
            let mut schemes = BTreeSet::new();
            for _ in 0..d.array().ok()?? {
                schemes.insert(SignatureScheme::from_alg_id(d.u64().ok()?)?);
            }
            stated.insert(key, schemes);
        }
        narrowings.insert(
            topic,
            TipNarrowing {
                node_keys_only,
                listed_only,
                stated,
            },
        );
    }
    if d.position() != body.len() || start_slot >= end_slot {
        return None;
    }
    Some(EpochInputs {
        index,
        start_slot,
        end_slot,
        eta,
        snapshot: Arc::new(snapshot),
        narrowings: Arc::new(narrowings),
    })
}

fn encode_clock(anchor: ClockAnchor) -> Vec<u8> {
    let mut body = Vec::with_capacity(24);
    body.extend_from_slice(&anchor.slot.0.to_be_bytes());
    body.extend_from_slice(&anchor.unix_ms.to_be_bytes());
    body.extend_from_slice(&anchor.slot_length_ms.to_be_bytes());
    let mut file = CLOCK_MAGIC.to_vec();
    file.extend_from_slice(&body);
    file.extend_from_slice(&check(&body));
    file
}

fn decode_clock(bytes: &[u8]) -> Option<ClockAnchor> {
    let rest = bytes.strip_prefix(CLOCK_MAGIC)?;
    let (body, sum) = rest.split_first_chunk::<24>()?;
    if sum != check(body) {
        return None;
    }
    let word = |at: usize| {
        let mut b = [0; 8];
        b.copy_from_slice(&body[at..at + 8]);
        u64::from_be_bytes(b)
    };
    Some(ClockAnchor {
        slot: Slot(word(0)),
        unix_ms: word(8),
        slot_length_ms: word(16),
    })
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// A node's persistence, with the epochs it installs from the chain kept
/// in a store beside it.
pub struct KeepingEpochs {
    inner: Box<dyn RecoveryPersistence>,
    store: EpochStore,
}

impl KeepingEpochs {
    /// `inner`, keeping epochs in `store`.
    #[must_use]
    pub fn new(inner: Box<dyn RecoveryPersistence>, store: EpochStore) -> Self {
        Self { inner, store }
    }
}

impl RecoveryPersistence for KeepingEpochs {
    fn apply(&mut self, op: PersistOp) -> Result<(), PersistError> {
        self.inner.apply(op)
    }

    fn keep_epoch(&mut self, inputs: &EpochInputs) -> Result<(), PersistError> {
        self.store.keep(inputs).map_err(PersistError::Io)
    }
}

#[cfg(test)]
mod tests;
