//! The devnet's operator: appends registry transactions to its chain.

use std::path::Path;
use std::sync::Arc;

use super::{
    chain_dir, load_manifest, next_fuel, DevnetError, DevnetLedger, LogClock, Manifest,
    ManifestClock,
};
use crate::chain::{ChainSource, ClockAnchor, DevnetChain, DevnetTx, Durability, OutputRef, Slot};
use crate::epoch::{SystemClock, WallClock};

/// The devnet in a directory, open to append the transactions of its
/// operator.
///
/// A transaction is written at the slot the devnet's clock reads: the
/// system's clock, or, on a chain-log devnet, the slot of the log's last
/// record, so that a transaction never moves the time of such a devnet.
pub struct Writer {
    manifest: Manifest,
    chain: DevnetChain,
    wall: Arc<dyn WallClock>,
    anchor: ClockAnchor,
    devnet_id: [u8; 16],
}

impl Writer {
    /// Opens the devnet in `dir`.
    pub fn open(dir: &Path) -> Result<Self, DevnetError> {
        let manifest = load_manifest(dir)?;
        let path = chain_dir(dir, &manifest);
        let wall: Arc<dyn WallClock> = match manifest.clock {
            ManifestClock::System => Arc::new(SystemClock),
            ManifestClock::ChainLog => Arc::new(LogClock::open(&path)?),
        };
        let mut chain = DevnetChain::open(&path, Arc::clone(&wall), Durability::Sync)?;
        let anchor = chain.clock_anchor()?;
        let devnet_id = manifest.devnet_id()?;
        Ok(Self {
            manifest,
            chain,
            wall,
            anchor,
            devnet_id,
        })
    }

    /// The devnet's manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The devnet's manifest, to change before [`save_manifest`](super::save_manifest).
    pub fn manifest_mut(&mut self) -> &mut Manifest {
        &mut self.manifest
    }

    /// The slot the devnet's clock reads, at which a transaction is
    /// written.
    #[must_use]
    pub fn now(&self) -> Slot {
        let elapsed = self.wall.now_unix_ms().saturating_sub(self.anchor.unix_ms);
        Slot(
            self.anchor
                .slot
                .0
                .saturating_add(elapsed / self.anchor.slot_length_ms.max(1)),
        )
    }

    /// The registries as the chain holds them now.
    pub fn ledger(&mut self) -> Result<DevnetLedger, DevnetError> {
        DevnetLedger::scan(&mut self.chain, &self.manifest)
    }

    /// The slot of the chain's last record.
    pub fn tip(&mut self) -> Result<Slot, DevnetError> {
        Ok(self.chain.tip()?.slot)
    }

    /// The fuel input of the next transaction.
    pub fn fuel(&mut self) -> Result<OutputRef, DevnetError> {
        Ok(next_fuel(&mut self.chain, &self.devnet_id)?)
    }

    /// Appends `tx` and returns the slot it was written at. A transaction
    /// the chain skips (one of its inputs was spent meanwhile) is an error.
    pub fn submit(&mut self, tx: DevnetTx) -> Result<Slot, DevnetError> {
        let height = self.chain.submit(tx)?;
        if !self.chain.took_effect(height)? {
            return Err(DevnetError::Chain(
                "the transaction took no effect: what it spends was spent meanwhile".to_owned(),
            ));
        }
        Ok(self.chain.tip()?.slot)
    }
}
