//! Two chain sources read as one, which answers only where they agree
//! (DESIGN 11.9).
//!
//! The indexer is trusted for the content of confirmed history: one that
//! lies can forge a snapshot for the nodes that read it. A node that reads
//! two independent indexers and takes an answer only when both give it
//! raises the cost of that lie to two indexers. [`CrossChecked`] is that
//! reading: it asks both sources every question and compares
//!
//! - the block at a height, whole (height, slot and hash),
//! - the full result of a range of transactions,
//! - the clock: both anchors have to place the slots at the same times,
//! - whether a beacon's descriptor is the network's: a mismatch either
//!   finds is one,
//! - and, as a [`LedgerNonceSource`], the nonce of a ledger epoch.
//!
//! Where they differ the answer is [`ChainError::Unavailable`] with the
//! reason [`DISAGREE`] and what they differ on, on which the node holds as
//! it does on any source that does not answer. The tip is the lower of
//! the two: two indexers are seldom at the same block, and only the blocks
//! up to the lower tip can be asked of both. Whatever either source
//! refuses (a deep rollback, a range too large, an error) is the answer.
//!
//! A ledger nonce that one source has and the other has not yet is not
//! had: the epoch has not begun for both.

use super::datum::BeaconSource;
use super::source::{ChainError, ChainSource};
use super::types::{BlockRef, ChainTx, ClockAnchor, Hash28, NetworkKind, Slot};
use crate::epoch::LedgerNonceSource;

/// The reason of the [`ChainError::Unavailable`] of two sources that do
/// not agree, before what they differ on.
pub const DISAGREE: &str = "sources disagree";

/// Two chain sources that answer as one where they agree. See the module.
pub struct CrossChecked<A, B> {
    first: A,
    second: B,
}

impl<A, B> CrossChecked<A, B> {
    /// The two sources, read as one.
    pub const fn new(first: A, second: B) -> Self {
        Self { first, second }
    }
}

/// The refusal of two answers that differ on `what`.
fn disagree(what: &str) -> ChainError {
    ChainError::Unavailable(format!("{DISAGREE} on {what}"))
}

/// Whether two anchors place every slot at the same time: the same slot
/// length, and the slot of one begins where the other has it begin.
fn same_clock(a: &ClockAnchor, b: &ClockAnchor) -> bool {
    if a.slot_length_ms != b.slot_length_ms {
        return false;
    }
    let (early, late) = if a.slot.0 <= b.slot.0 { (a, b) } else { (b, a) };
    let slots = late.slot.0 - early.slot.0;
    slots
        .checked_mul(early.slot_length_ms)
        .and_then(|ms| early.unix_ms.checked_add(ms))
        == Some(late.unix_ms)
}

impl<A: ChainSource, B: ChainSource> ChainSource for CrossChecked<A, B> {
    fn network(&self) -> NetworkKind {
        self.first.network()
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        if self.first.network() != self.second.network() {
            return Err(disagree("the network"));
        }
        let first = self.first.clock_anchor()?;
        let second = self.second.clock_anchor()?;
        if same_clock(&first, &second) {
            Ok(first)
        } else {
            Err(disagree("the clock"))
        }
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        let first = self.first.tip()?;
        let second = self.second.tip()?;
        Ok(if second.height < first.height {
            second
        } else {
            first
        })
    }

    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        let first = self.first.block_at(height)?;
        let second = self.second.block_at(height)?;
        if first == second {
            Ok(first)
        } else {
            Err(disagree(&format!("the block at height {height}")))
        }
    }

    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        let first = self.first.transactions(watched, after, upto)?;
        let second = self.second.transactions(watched, after, upto)?;
        if first == second {
            Ok(first)
        } else {
            Err(disagree(&format!(
                "the transactions above height {after} up to {upto}"
            )))
        }
    }

    fn beacon_mismatch(&mut self, beacon: &BeaconSource) -> Result<Option<String>, ChainError> {
        match self.first.beacon_mismatch(beacon)? {
            Some(mismatch) => Ok(Some(mismatch)),
            None => self.second.beacon_mismatch(beacon),
        }
    }

    fn ensure_block_after(&mut self, slot: Slot) -> Result<(), ChainError> {
        self.first.ensure_block_after(slot)?;
        self.second.ensure_block_after(slot)
    }
}

impl<A: LedgerNonceSource, B: LedgerNonceSource> LedgerNonceSource for CrossChecked<A, B> {
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError> {
        match (
            self.first.ledger_epoch_nonce(ledger_epoch)?,
            self.second.ledger_epoch_nonce(ledger_epoch)?,
        ) {
            (Some(first), Some(second)) if first != second => Err(disagree(&format!(
                "the nonce of ledger epoch {ledger_epoch}"
            ))),
            (Some(first), Some(_)) => Ok(Some(first)),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests;
