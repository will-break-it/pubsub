//! The chain-log clock of a devnet, and the tick that advances it.
//!
//! With `chain.devnet_clock = "chain-log"` a node's wall clock is the
//! devnet's own log: "now" is the slot of the last complete record of
//! `chain.log`, so that time passes only when some process appends a record
//! with a later slot ([`tick`], or the test harness). A group of processes
//! on such a devnet does not depend on real time at all.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::chain::{ChainError, ChainSource, ClockAnchor, DevnetChain, Durability, Slot};
use crate::epoch::{ManualClock, WallClock};

/// A [`WallClock`] whose time is the slot of the last complete record of a
/// devnet's `chain.log`.
pub struct LogClock {
    chain: Mutex<DevnetChain>,
    anchor: ClockAnchor,
    /// The last time read, which the clock never goes back from.
    last: AtomicU64,
}

impl LogClock {
    /// The clock of the devnet in `dir`, the chain's directory.
    pub fn open(dir: &Path) -> Result<Self, ChainError> {
        // A chain opened with a clock that stays at 0 never reads ahead of
        // its log, and so never appends a tick of its own.
        let mut chain = DevnetChain::open(dir, Arc::new(ManualClock::new(0)), Durability::NoSync)?;
        let anchor = chain.clock_anchor()?;
        let clock = Self {
            chain: Mutex::new(chain),
            anchor,
            last: AtomicU64::new(anchor.unix_ms),
        };
        clock.now_unix_ms();
        Ok(clock)
    }

    /// The time of `slot` under the devnet's anchor.
    fn time_of(anchor: &ClockAnchor, slot: Slot) -> u64 {
        slot.0
            .saturating_sub(anchor.slot.0)
            .saturating_mul(anchor.slot_length_ms)
            .saturating_add(anchor.unix_ms)
    }
}

impl WallClock for LogClock {
    /// The time of the slot of the log's last record; the last time read if
    /// the log cannot be read; never earlier than a time read before.
    fn now_unix_ms(&self) -> u64 {
        let tip = self
            .chain
            .lock()
            .map_err(|_| ())
            .and_then(|mut chain| chain.tip().map_err(|_| ()));
        if let Ok(tip) = tip {
            self.last
                .fetch_max(Self::time_of(&self.anchor, tip.slot), Ordering::SeqCst);
        }
        self.last.load(Ordering::SeqCst)
    }
}

impl std::fmt::Debug for LogClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogClock")
            .field("anchor", &self.anchor)
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

/// Advances the devnet in `dir`, the chain's directory, by `slots`: appends
/// one tick `slots` beyond the slot of its last record, unless another
/// process appended a later record meanwhile. Returns the slot of the last
/// record afterwards.
pub fn tick(dir: &Path, slots: u64) -> Result<Slot, ChainError> {
    let mut reader = DevnetChain::open(dir, Arc::new(ManualClock::new(0)), Durability::NoSync)?;
    let anchor = reader.clock_anchor()?;
    let tip = reader.tip()?;
    let target = Slot(tip.slot.0.saturating_add(slots));
    let clock = Arc::new(ManualClock::new(LogClock::time_of(&anchor, target)));
    let mut writer = DevnetChain::open(dir, clock, Durability::Sync)?;
    writer.ensure_block_after(tip.slot)?;
    Ok(writer.tip()?.slot)
}

#[cfg(test)]
mod tests;
