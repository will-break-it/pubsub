//! The devnet's operator: appends registry transactions to its chain.

use std::path::Path;
use std::sync::Arc;

use super::{
    chain_dir, fuel, load_manifest, save_manifest, DevnetError, DevnetLedger, Manifest,
    ManifestClock, ManifestTopic,
};
use crate::chain::{ChainSource, ClockAnchor, DevnetChain, DevnetTx, Durability, OutputRef, Slot};
use crate::epoch::{ManualClock, SystemClock, WallClock};

/// What a transaction of the devnet's operator is built from: the
/// manifest, the registries and the slot, as they stand while the chain's
/// lock is held ([`transact`]).
pub struct Turn<'a> {
    manifest: &'a mut Manifest,
    /// What was added to the manifest, said for an operator who has to
    /// add it by hand.
    added: Vec<String>,
    /// The registries as the chain holds them.
    pub ledger: DevnetLedger,
    /// The slot the transaction is written at.
    pub now: Slot,
    /// The fuel input the transaction may spend, which no other
    /// transaction spends.
    pub fuel: OutputRef,
}

impl Turn<'_> {
    /// The devnet's manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        self.manifest
    }

    /// Adds `topic` to the manifest, which is written once the
    /// transaction is.
    pub fn add_topic(&mut self, topic: ManifestTopic) {
        self.added.push(format!(
            "topic {} {} ({})",
            topic.alias, topic.id, topic.policy
        ));
        self.manifest.topics.push(topic);
    }
}

/// The slot the system's clock reads under `anchor`.
fn system_slot(anchor: &ClockAnchor) -> Slot {
    let elapsed = SystemClock.now_unix_ms().saturating_sub(anchor.unix_ms);
    Slot(
        anchor
            .slot
            .0
            .saturating_add(elapsed / anchor.slot_length_ms.max(1)),
    )
}

/// Builds one transaction of the devnet in `dir` with `build` and appends
/// it, all while holding the chain's lock, so that what `build` reads is
/// still the chain when the transaction is written, and two operators'
/// transactions, and their changes of the manifest, follow each other.
///
/// The transaction is written at the slot the devnet's clock reads: the
/// system's clock, or, on a chain-log devnet, the slot of the log's last
/// record, so that a transaction never moves the time of such a devnet.
/// Returns that slot and what `build` gave besides the transaction.
pub fn transact<T>(
    dir: &Path,
    build: impl FnOnce(&mut Turn<'_>) -> Result<(DevnetTx, T), DevnetError>,
) -> Result<(Slot, T), DevnetError> {
    let path = chain_dir(dir, &load_manifest(dir)?);
    // The chain's own clock is not read: every record is written at the
    // slot chosen below.
    let mut chain = DevnetChain::open(&path, Arc::new(ManualClock::new(0)), Durability::Sync)?;
    let anchor = chain.clock_anchor()?;
    let mut held = chain.hold()?;
    // Read again under the lock: another operator may have changed it.
    let mut manifest = load_manifest(dir)?;
    let tip = held.chain().tip()?;
    let now = match manifest.clock {
        ManifestClock::System => system_slot(&anchor).max(tip.slot),
        ManifestClock::ChainLog => tip.slot,
    };
    let ledger = DevnetLedger::scan(held.chain(), &manifest)?;
    let mut turn = Turn {
        fuel: fuel(&manifest.devnet_id()?, tip.height),
        manifest: &mut manifest,
        added: Vec::new(),
        ledger,
        now,
    };
    let (tx, value) = build(&mut turn)?;
    let added = std::mem::take(&mut turn.added);
    let height = held.submit_at(now, tx)?;
    if !held.chain().took_effect(height)? {
        return Err(DevnetError::Chain(
            "the transaction took no effect".to_owned(),
        ));
    }
    if !added.is_empty() {
        save_manifest(dir, &manifest).map_err(|error| match error {
            DevnetError::Io { source, .. } => DevnetError::Unrecorded {
                note: added.join(", "),
                source,
            },
            other => other,
        })?;
    }
    Ok((now, value))
}

/// The devnet in `dir` as it stands: its manifest, its registries and the
/// slot of its chain's last record.
pub fn read(dir: &Path) -> Result<(Manifest, DevnetLedger, Slot), DevnetError> {
    let manifest = load_manifest(dir)?;
    let mut chain = DevnetChain::open(
        &chain_dir(dir, &manifest),
        Arc::new(ManualClock::new(0)),
        Durability::NoSync,
    )?;
    let ledger = DevnetLedger::scan(&mut chain, &manifest)?;
    let tip = chain.tip()?.slot;
    Ok((manifest, ledger, tip))
}
