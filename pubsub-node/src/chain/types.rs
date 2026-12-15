//! Chain value types: positions on the chain and the parts of a transaction
//! the registry reader looks at.
//!
//! These are plain records. A chain source fills them from what it reads
//! (a devnet file, an indexer) and the reader's rules are functions over
//! them, so nothing here knows where its content came from. A transaction is
//! reduced to what those rules need: the outputs it spends, the outputs it
//! pays to a watched credential with their inline datums, and the key hashes
//! that had to sign it.
//!
//! A slot is a position in chain time; a height is a position in the
//! sequence of blocks. Neither is a dissemination epoch, and neither is a
//! ledger epoch.

pub use crate::cip::topic_id::OutputRef;

/// A 28-byte hash: a payment credential (a key hash or a script hash) or a
/// minting policy.
pub type Hash28 = [u8; 28];

/// A 32-byte hash: a transaction identifier or a block hash.
pub type Hash32 = [u8; 32];

/// A slot number on the chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Slot(pub u64);

/// Where a confirmed transaction stands on the chain: the height of its
/// block, then its index within the block.
///
/// The derived order is the order in which confirmed transactions take
/// effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TxPosition {
    /// The height of the block that holds the transaction.
    pub height: u64,
    /// The transaction's index within that block.
    pub tx_index: u32,
}

/// One block, named by its height, its slot and its hash.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockRef {
    /// The block's height.
    pub height: u64,
    /// The block's slot.
    pub slot: Slot,
    /// The block's hash.
    pub hash: Hash32,
}

/// A quantity of one native token in an output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Token {
    /// The minting policy.
    pub policy: Hash28,
    /// The asset name under that policy.
    pub name: Vec<u8>,
    /// How many the output holds.
    pub quantity: u64,
}

/// One output of a transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxOutput {
    /// The output's index in its transaction.
    pub index: u32,
    /// The payment credential of the output's address.
    pub payment: Hash28,
    /// The lovelace the output holds.
    pub lovelace: u64,
    /// The native tokens the output holds.
    pub tokens: Vec<Token>,
    /// The inline datum as the chain holds it, undecoded. `None` if the
    /// output has no datum or carries only a datum hash.
    pub inline_datum: Option<Vec<u8>>,
}

/// A confirmed transaction, reduced to what the registry reader needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainTx {
    /// Where the transaction stands on the chain.
    pub position: TxPosition,
    /// The slot of the transaction's block.
    pub slot: Slot,
    /// The transaction identifier.
    pub tx_hash: Hash32,
    /// Every ordinary spending input. Collateral inputs and reference inputs
    /// are not among them.
    pub inputs: Vec<OutputRef>,
    /// The outputs that pay to a watched credential. Other outputs are left
    /// out.
    pub outputs: Vec<TxOutput>,
    /// The key hashes the transaction body requires as signers, which the
    /// ledger verified.
    pub required_signers: Vec<Hash28>,
}

/// Which kind of chain a source reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkKind {
    /// A devnet chain kept in a file.
    Devnet,
    /// A Cardano network, named by its network magic.
    Cardano {
        /// The network magic.
        magic: u32,
    },
}

/// The relation between slots and wall-clock time: slot `slot` begins at
/// `unix_ms`, and every slot lasts `slot_length_ms`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockAnchor {
    /// The anchored slot.
    pub slot: Slot,
    /// When that slot begins, in milliseconds since the Unix epoch.
    pub unix_ms: u64,
    /// The length of a slot in milliseconds.
    pub slot_length_ms: u64,
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Slot, TxPosition};

    proptest! {
        /// Transactions take effect block by block, and within a block by
        /// index.
        #[test]
        fn positions_order_by_height_then_index(
            a in (0_u64..4, 0_u32..4),
            b in (0_u64..4, 0_u32..4),
        ) {
            let left = TxPosition { height: a.0, tx_index: a.1 };
            let right = TxPosition { height: b.0, tx_index: b.1 };
            prop_assert_eq!(left.cmp(&right), a.cmp(&b));
        }

        #[test]
        fn slots_order_as_their_numbers(a in any::<u64>(), b in any::<u64>()) {
            prop_assert_eq!(Slot(a).cmp(&Slot(b)), a.cmp(&b));
        }
    }
}
