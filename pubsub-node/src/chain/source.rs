//! Where the chain is read from, and what can go wrong when it is.
//!
//! A chain source is whatever answers the reader's questions about the
//! chain: a chain held in memory, a devnet's file, or an indexer of a
//! Cardano network. [`ChainSource`] is those questions. There are four: how
//! slots relate to wall-clock time, where the chain's tip is, which block
//! stands at a height, and which transactions in a range of blocks touch
//! one of a set of payment credentials. The registries at any position are
//! rebuilt from the answers to the last ([`RegistryIndex`]), so a source is
//! never asked for the state of the chain at a position.
//!
//! [`ChainError`] is what a source answers when it cannot. The ledger epoch
//! nonce, which a beacon reads, comes from the same place and fails in the
//! same ways.
//!
//! [`RegistryIndex`]: super::index::RegistryIndex

use super::datum::BeaconSource;
use super::types::{BlockRef, ChainTx, ClockAnchor, Hash28, NetworkKind, Slot};

/// Why a chain source could not answer.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// The source could not be reached or did not answer. Asking again
    /// later may succeed.
    #[error("chain source unavailable: {0}")]
    Unavailable(String),
    /// The source answered with something that is not what was asked for.
    #[error("chain source returned malformed data: {0}")]
    Malformed(String),
    /// History the reader had taken as confirmed is no longer on the
    /// source's chain.
    #[error("confirmed history changed at height {height}")]
    DeepRollback {
        /// The height at which the source's chain differs from what the
        /// reader holds.
        height: u64,
    },
    /// The source does not answer this many blocks at once. Asking for
    /// the range in narrower parts may succeed.
    #[error("the chain source does not answer the blocks above height {after} up to {upto} at once; ask for fewer")]
    RangeTooLarge {
        /// The height the range is above.
        after: u64,
        /// The last height of the range.
        upto: u64,
    },
    /// Reading or writing the chain's storage failed.
    #[error("chain storage: {0}")]
    Io(#[from] std::io::Error),
}

/// Blocking access to chain data, held by one owner.
///
/// What a source returns is taken as the chain's content. It is not taken
/// as well-formed: the reader's rules decide what a transaction's outputs
/// mean, and a transaction that is out of order is refused where it is
/// applied.
pub trait ChainSource: Send + 'static {
    /// Which kind of chain this is.
    fn network(&self) -> NetworkKind;

    /// The relation between slots and wall-clock time on this chain.
    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError>;

    /// The chain's current tip. Blocks near the tip can still be replaced.
    fn tip(&mut self) -> Result<BlockRef, ChainError>;

    /// The block at `height` on the source's current chain.
    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError>;

    /// Every valid transaction in the blocks with a height above `after`
    /// and up to `upto` that spends an output paying to one of `watched` or
    /// pays to one of them, ascending by position.
    ///
    /// A source may bound how much it answers at once: a range over that
    /// bound is [`ChainError::RangeTooLarge`], and the caller asks for it
    /// again in narrower ranges of heights. The chain in memory and the
    /// devnet chain have no such bound; the indexer reader has one, which
    /// a range of one block is within at its default limits.
    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError>;

    /// Whether the descriptor of a beacon does not describe the network
    /// this source reads: `Some` with what differs. A source that knows
    /// nothing of the network's ledger epochs, a devnet or a chain in
    /// memory, finds nothing ([`BeaconError::DescriptorMismatch`]).
    ///
    /// [`BeaconError::DescriptorMismatch`]: crate::epoch::BeaconError::DescriptorMismatch
    fn beacon_mismatch(&mut self, _beacon: &BeaconSource) -> Result<Option<String>, ChainError> {
        Ok(None)
    }

    /// Asks the source to bring about a block with a slot after `slot`, if
    /// it can do so itself, so that everything up to `slot` is final. A
    /// devnet can, by adding an empty block; other sources do nothing.
    fn ensure_block_after(&mut self, _slot: Slot) -> Result<(), ChainError> {
        Ok(())
    }
}
