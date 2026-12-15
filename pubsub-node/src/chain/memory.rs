//! A chain held in memory.
//!
//! [`MemoryChain`] is a [`ChainSource`] whose history is written by calls:
//! a test, or whatever holds the chain, pushes blocks of transactions, and
//! can take the blocks above a height away again and push others in their
//! place, as a chain does when it rolls back. It also answers for ledger
//! epoch nonces, which are set by a call.
//!
//! It is a model of a ledger and no more than the reader needs of one:
//!
//! - Block `n` is the `n`-th block pushed. Height 0 is the chain before any
//!   block: slot 0 and a hash of zeroes.
//! - A block's slot is the slot it was pushed with, or the slot of the
//!   block before it if that is greater: slots never decrease.
//! - A block's hash is SHA-256 over the hash of the block before it and
//!   everything the block was pushed with, so two chains agree on the hash
//!   at a height exactly when they agree on every block up to it.
//! - A transaction one of whose inputs an earlier transaction has spent
//!   does not take effect, and neither does one with the identifier of an
//!   earlier transaction. It stays in its block and is never returned.
//! - A transaction's index is its place in its block as the block was
//!   pushed, from 0, counting the transactions before it that took no
//!   effect. A reader may rely on the order of the indices and on nothing
//!   else: a source over a ledger gives the ledger's index.
//! - A transaction spends an output at a credential if an earlier
//!   transaction that took effect created the output there, in an earlier
//!   block or earlier in the same one.
//! - The chain makes no block of its own. Asked to bring one about
//!   ([`ChainSource::ensure_block_after`]), it notes the slot it was asked
//!   for and answers with success; whoever holds the chain pushes the
//!   block.
//! - Nothing else is checked. A transaction may spend an output that no
//!   transaction created, its identifier is whatever it was given, and
//!   whoever it names as a required signer is taken to have signed. No
//!   script runs: what an output at a registry means is for the reader's
//!   rules.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use super::source::{ChainError, ChainSource};
use super::types::{
    BlockRef, ChainTx, ClockAnchor, Hash28, Hash32, NetworkKind, OutputRef, Slot, Token, TxOutput,
    TxPosition,
};
use crate::epoch::LedgerNonceSource;

/// One output of a [`MemoryTx`]. Its index is its place in the
/// transaction's list of outputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryOutput {
    /// The payment credential of the output's address.
    pub payment: Hash28,
    /// The lovelace the output holds.
    pub lovelace: u64,
    /// The native tokens the output holds.
    pub tokens: Vec<Token>,
    /// The inline datum, if the output has one.
    pub inline_datum: Option<Vec<u8>>,
}

/// A transaction as it is pushed onto a [`MemoryChain`]: whole, with every
/// output it has, and with its identifier given.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryTx {
    /// The transaction identifier.
    pub tx_hash: Hash32,
    /// The outputs the transaction spends.
    pub inputs: Vec<OutputRef>,
    /// The outputs the transaction creates, in order.
    pub outputs: Vec<MemoryOutput>,
    /// The key hashes the transaction requires as signers.
    pub required_signers: Vec<Hash28>,
}

/// One block of the chain.
#[derive(Clone, Debug)]
struct Block {
    /// The block's slot, never below that of the block before it.
    slot: Slot,
    hash: Hash32,
    txs: Vec<Placed>,
}

/// A transaction in its block.
#[derive(Clone, Debug)]
struct Placed {
    tx: MemoryTx,
    /// Whether the transaction took effect.
    took_effect: bool,
    /// The payment credentials of the outputs the transaction spent, as far
    /// as earlier transactions created them. Empty if it did not take
    /// effect.
    spent_at: BTreeSet<Hash28>,
}

/// A chain held in memory. See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct MemoryChain {
    anchor: ClockAnchor,
    network: NetworkKind,
    /// The blocks, the one at height `n` at index `n − 1`.
    blocks: Vec<Block>,
    /// Every output a transaction that took effect has spent, with the
    /// height of the spending block.
    spent: BTreeMap<OutputRef, u64>,
    /// Every output a transaction that took effect has created, with its
    /// payment credential and the height of the creating block.
    created: BTreeMap<OutputRef, (Hash28, u64)>,
    /// The identifier of every transaction that took effect, with the
    /// height of its block.
    applied: BTreeMap<Hash32, u64>,
    nonces: BTreeMap<u64, [u8; 32]>,
    /// The slots a block was asked for after, in the order of the calls.
    block_requests: Vec<Slot>,
}

impl MemoryChain {
    /// A chain with no block, on which slots relate to wall-clock time as
    /// `anchor` says.
    #[must_use]
    pub fn new(anchor: ClockAnchor, network: NetworkKind) -> Self {
        Self {
            anchor,
            network,
            blocks: Vec::new(),
            spent: BTreeMap::new(),
            created: BTreeMap::new(),
            applied: BTreeMap::new(),
            nonces: BTreeMap::new(),
            block_requests: Vec::new(),
        }
    }

    /// Adds a block with these transactions, in this order, as the new tip,
    /// and returns it. The block's slot is `slot`, or the slot of the block
    /// before it if that is greater.
    pub fn push_block(&mut self, slot: Slot, txs: Vec<MemoryTx>) -> BlockRef {
        let parent = self.tip_ref();
        let height = parent.height.saturating_add(1);
        let hash = block_hash(&parent.hash, slot, &txs);
        let slot = slot.max(parent.slot);

        let mut placed = Vec::with_capacity(txs.len());
        for tx in txs {
            let took_effect = self.takes_effect(&tx);
            let spent_at = if took_effect {
                self.record(&tx, height)
            } else {
                BTreeSet::new()
            };
            placed.push(Placed {
                tx,
                took_effect,
                spent_at,
            });
        }
        self.blocks.push(Block {
            slot,
            hash,
            txs: placed,
        });
        BlockRef { height, slot, hash }
    }

    /// Takes away every block above `height`, with all its transactions
    /// did. A height at or above the tip changes nothing. Ledger epoch
    /// nonces stay as they were set.
    pub fn rollback_to(&mut self, height: u64) {
        let keep = usize::try_from(height).unwrap_or(usize::MAX);
        if keep >= self.blocks.len() {
            return;
        }
        self.blocks.truncate(keep);
        self.spent.retain(|_, at| *at <= height);
        self.created.retain(|_, (_, at)| *at <= height);
        self.applied.retain(|_, at| *at <= height);
    }

    /// Sets the nonce of ledger epoch `ledger_epoch`. Until it is set the
    /// chain answers that the ledger epoch has not begun.
    pub fn set_ledger_nonce(&mut self, ledger_epoch: u64, nonce: [u8; 32]) {
        self.nonces.insert(ledger_epoch, nonce);
    }

    /// Every slot the chain was asked to bring a block about after
    /// ([`ChainSource::ensure_block_after`]), in the order of the calls.
    /// The chain made no block for any of them, and a rollback leaves the
    /// list as it is.
    #[must_use]
    pub fn block_requests(&self) -> &[Slot] {
        &self.block_requests
    }

    /// The tip: the last block, or the chain before any block.
    fn tip_ref(&self) -> BlockRef {
        let height = u64::try_from(self.blocks.len()).unwrap_or(u64::MAX);
        self.blocks.last().map_or(GENESIS, |block| BlockRef {
            height,
            slot: block.slot,
            hash: block.hash,
        })
    }

    /// The block at `height`, if the chain has one. Height 0 is the chain
    /// before any block.
    fn block_ref(&self, height: u64) -> Option<BlockRef> {
        if height == 0 {
            return Some(GENESIS);
        }
        let index = usize::try_from(height - 1).ok()?;
        self.blocks.get(index).map(|block| BlockRef {
            height,
            slot: block.slot,
            hash: block.hash,
        })
    }

    /// Whether `tx` takes effect on the chain as it stands: no earlier
    /// transaction has its identifier, and none has spent one of its
    /// inputs.
    fn takes_effect(&self, tx: &MemoryTx) -> bool {
        !self.applied.contains_key(&tx.tx_hash)
            && tx
                .inputs
                .iter()
                .all(|input| !self.spent.contains_key(input))
    }

    /// Records what `tx`, which takes effect in the block at `height`,
    /// spends and creates. Returns the payment credentials of the outputs
    /// it spends, which are those the chain holds when the transaction
    /// takes effect: an output created later is not one it spent.
    fn record(&mut self, tx: &MemoryTx, height: u64) -> BTreeSet<Hash28> {
        self.applied.insert(tx.tx_hash, height);
        let mut spent_at = BTreeSet::new();
        for input in &tx.inputs {
            self.spent.insert(*input, height);
            if let Some((payment, _)) = self.created.get(input) {
                spent_at.insert(*payment);
            }
        }
        for (output, index) in tx.outputs.iter().zip(0_u32..) {
            let reference = OutputRef {
                tx_id: tx.tx_hash,
                index,
            };
            self.created.insert(reference, (output.payment, height));
        }
        spent_at
    }

    /// The transaction `placed`, which took effect, as the reader is given
    /// it, if it touches one of `watched`: it pays to one, or it spent an
    /// output that pays to one. Of its outputs only those that pay to one
    /// are kept, each with its index.
    fn reduced(
        placed: &Placed,
        watched: &BTreeSet<Hash28>,
        position: TxPosition,
        slot: Slot,
    ) -> Option<ChainTx> {
        let tx = &placed.tx;
        let outputs: Vec<TxOutput> = tx
            .outputs
            .iter()
            .zip(0_u32..)
            .filter(|(output, _)| watched.contains(&output.payment))
            .map(|(output, index)| TxOutput {
                index,
                payment: output.payment,
                lovelace: output.lovelace,
                tokens: output.tokens.clone(),
                inline_datum: output.inline_datum.clone(),
            })
            .collect();
        let spends_watched = !placed.spent_at.is_disjoint(watched);
        (spends_watched || !outputs.is_empty()).then(|| ChainTx {
            position,
            slot,
            tx_hash: tx.tx_hash,
            inputs: tx.inputs.clone(),
            outputs,
            required_signers: tx.required_signers.clone(),
        })
    }
}

/// The chain before any block.
const GENESIS: BlockRef = BlockRef {
    height: 0,
    slot: Slot(0),
    hash: [0; 32],
};

fn no_block(height: u64) -> ChainError {
    ChainError::Unavailable(format!("the chain has no block at height {height}"))
}

impl ChainSource for MemoryChain {
    fn network(&self) -> NetworkKind {
        self.network
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        Ok(self.anchor)
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        Ok(self.tip_ref())
    }

    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        self.block_ref(height).ok_or_else(|| no_block(height))
    }

    /// An `upto` above the tip is refused: the answer would otherwise read
    /// as if the chain had those blocks and nothing was in them.
    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        if upto > self.tip_ref().height {
            return Err(no_block(upto));
        }
        let watched: BTreeSet<Hash28> = watched.iter().copied().collect();
        let skip = usize::try_from(after).unwrap_or(usize::MAX);
        let take = usize::try_from(upto.saturating_sub(after)).unwrap_or(usize::MAX);

        let mut found = Vec::new();
        let blocks = self.blocks.iter().zip(1_u64..).skip(skip).take(take);
        for (block, height) in blocks {
            for (placed, tx_index) in block.txs.iter().zip(0_u32..) {
                if placed.took_effect {
                    let position = TxPosition { height, tx_index };
                    found.extend(Self::reduced(placed, &watched, position, block.slot));
                }
            }
        }
        Ok(found)
    }

    /// Notes the request and makes no block: the blocks of a chain in
    /// memory are pushed by whoever holds it.
    fn ensure_block_after(&mut self, slot: Slot) -> Result<(), ChainError> {
        self.block_requests.push(slot);
        Ok(())
    }
}

impl LedgerNonceSource for MemoryChain {
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError> {
        Ok(self.nonces.get(&ledger_epoch).copied())
    }
}

/// The hash of a block pushed with `slot` and `txs` onto a block with the
/// hash `parent`: SHA-256 over the parent's hash and all of the block's
/// content, every list preceded by its count and every byte string of no
/// fixed length by its length, as 64-bit big-endian integers.
fn block_hash(parent: &Hash32, slot: Slot, txs: &[MemoryTx]) -> Hash32 {
    fn count(hash: &mut Sha256, elements: usize) {
        hash.update(u64::try_from(elements).unwrap_or(u64::MAX).to_be_bytes());
    }

    let mut hash = Sha256::new();
    hash.update(parent);
    hash.update(slot.0.to_be_bytes());
    count(&mut hash, txs.len());
    for tx in txs {
        hash.update(tx.tx_hash);
        count(&mut hash, tx.inputs.len());
        for input in &tx.inputs {
            hash.update(input.tx_id);
            hash.update(input.index.to_be_bytes());
        }
        count(&mut hash, tx.outputs.len());
        for output in &tx.outputs {
            hash.update(output.payment);
            hash.update(output.lovelace.to_be_bytes());
            count(&mut hash, output.tokens.len());
            for token in &output.tokens {
                hash.update(token.policy);
                count(&mut hash, token.name.len());
                hash.update(&token.name);
                hash.update(token.quantity.to_be_bytes());
            }
            match &output.inline_datum {
                None => hash.update([0]),
                Some(datum) => {
                    hash.update([1]);
                    count(&mut hash, datum.len());
                    hash.update(datum);
                }
            }
        }
        count(&mut hash, tx.required_signers.len());
        for signer in &tx.required_signers {
            hash.update(signer);
        }
    }
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{MemoryChain, MemoryOutput, MemoryTx};
    use crate::chain::{
        BlockRef, ChainError, ChainSource, ChainTx, ClockAnchor, Hash28, NetworkKind, OutputRef,
        Slot, Token, TxOutput, TxPosition,
    };
    use crate::epoch::LedgerNonceSource;

    const ANCHOR: ClockAnchor = ClockAnchor {
        slot: Slot(40),
        unix_ms: 1_796_342_400_000,
        slot_length_ms: 1000,
    };

    /// Two credentials the tests watch and one they do not.
    const WATCHED: Hash28 = [0xaa; 28];
    const ALSO_WATCHED: Hash28 = [0xbb; 28];
    const ELSEWHERE: Hash28 = [0xcc; 28];

    fn chain() -> MemoryChain {
        MemoryChain::new(ANCHOR, NetworkKind::Devnet)
    }

    fn id(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn out(tx: u8, index: u32) -> OutputRef {
        OutputRef {
            tx_id: id(tx),
            index,
        }
    }

    fn pays(payment: Hash28, lovelace: u64) -> MemoryOutput {
        MemoryOutput {
            payment,
            lovelace,
            tokens: Vec::new(),
            inline_datum: None,
        }
    }

    fn tx(hash: u8, inputs: &[OutputRef], outputs: Vec<MemoryOutput>) -> MemoryTx {
        MemoryTx {
            tx_hash: id(hash),
            inputs: inputs.to_vec(),
            outputs,
            required_signers: Vec::new(),
        }
    }

    /// Every transaction of the whole chain that touches one of `watched`.
    fn all(chain: &mut MemoryChain, watched: &[Hash28]) -> Vec<ChainTx> {
        let tip = chain.tip().expect("a memory chain has a tip").height;
        chain
            .transactions(watched, 0, tip)
            .expect("the range ends at the tip")
    }

    fn hashes(txs: &[ChainTx]) -> Vec<u8> {
        txs.iter().map(|tx| tx.tx_hash[0]).collect()
    }

    fn is_unavailable<T: std::fmt::Debug>(answer: &Result<T, ChainError>) -> bool {
        matches!(answer, Err(ChainError::Unavailable(_)))
    }

    // ---- the chain before any block ----

    #[test]
    fn a_chain_with_no_block_has_its_start_as_tip() {
        let mut chain = chain();
        let start = BlockRef {
            height: 0,
            slot: Slot(0),
            hash: [0; 32],
        };
        assert_eq!(chain.tip().expect("a tip"), start);
        assert_eq!(chain.block_at(0).expect("height 0"), start);
        assert!(is_unavailable(&chain.block_at(1)));
        assert_eq!(chain.transactions(&[WATCHED], 0, 0).expect("no block"), []);
        assert!(is_unavailable(&chain.transactions(&[WATCHED], 0, 1)));
    }

    #[test]
    fn the_chain_says_what_it_was_made_with() {
        let mut devnet = chain();
        assert_eq!(devnet.network(), NetworkKind::Devnet);
        assert_eq!(devnet.clock_anchor().expect("an anchor"), ANCHOR);

        let other = ClockAnchor {
            slot: Slot(7),
            unix_ms: 9,
            slot_length_ms: 20,
        };
        let mut cardano = MemoryChain::new(other, NetworkKind::Cardano { magic: 2 });
        assert_eq!(cardano.network(), NetworkKind::Cardano { magic: 2 });
        assert_eq!(cardano.clock_anchor().expect("an anchor"), other);
    }

    /// The trait can be held as an object, and a source that cannot bring
    /// about a block answers the request with success.
    #[test]
    fn the_source_is_usable_as_an_object() {
        let mut source: Box<dyn ChainSource> = Box::new(chain());
        assert!(source.ensure_block_after(Slot(5)).is_ok());
        assert_eq!(source.tip().expect("a tip").height, 0);
    }

    /// Asked to bring a block about, the chain makes none: it keeps what
    /// it was asked, call by call, for whoever pushes its blocks.
    #[test]
    fn a_request_for_a_block_is_noted_and_makes_no_block() {
        let mut chain = chain();
        let tip = chain.push_block(Slot(3), Vec::new());
        assert_eq!(chain.block_requests(), []);

        chain.ensure_block_after(Slot(5)).expect("noted");
        chain.ensure_block_after(Slot(4)).expect("noted");
        chain.ensure_block_after(Slot(5)).expect("noted");
        assert_eq!(chain.block_requests(), [Slot(5), Slot(4), Slot(5)]);
        assert_eq!(chain.tip().expect("a tip"), tip);

        // The list is of the calls, not of the chain.
        chain.rollback_to(0);
        assert_eq!(chain.block_requests(), [Slot(5), Slot(4), Slot(5)]);
    }

    // ---- blocks ----

    #[test]
    fn blocks_are_numbered_from_one_and_the_last_is_the_tip() {
        let mut chain = chain();
        let first = chain.push_block(Slot(3), Vec::new());
        let second = chain.push_block(Slot(5), Vec::new());
        assert_eq!((first.height, first.slot), (1, Slot(3)));
        assert_eq!((second.height, second.slot), (2, Slot(5)));
        assert_eq!(chain.tip().expect("a tip"), second);
        assert_eq!(chain.block_at(1).expect("block 1"), first);
        assert_eq!(chain.block_at(2).expect("block 2"), second);
        assert!(is_unavailable(&chain.block_at(3)));
        assert!(is_unavailable(&chain.block_at(u64::MAX)));
    }

    #[test]
    fn a_block_s_slot_is_never_below_that_of_the_block_before_it() {
        let mut chain = chain();
        chain.push_block(Slot(10), Vec::new());
        let late = chain.push_block(Slot(7), Vec::new());
        let equal = chain.push_block(Slot(10), Vec::new());
        let later = chain.push_block(Slot(11), Vec::new());
        assert_eq!(late.slot, Slot(10));
        assert_eq!(equal.slot, Slot(10));
        assert_eq!(later.slot, Slot(11));
    }

    #[test]
    fn a_block_s_hash_covers_the_blocks_before_it() {
        let mut left = chain();
        let mut right = chain();
        left.push_block(Slot(1), Vec::new());
        right.push_block(Slot(2), Vec::new());
        let same = vec![tx(1, &[], vec![pays(WATCHED, 5)])];
        let on_left = left.push_block(Slot(3), same.clone());
        let on_right = right.push_block(Slot(3), same);
        assert_ne!(on_left.hash, on_right.hash);
    }

    #[test]
    fn two_chains_pushed_alike_have_the_same_hashes() {
        let mut left = chain();
        let mut right = chain();
        for chain in [&mut left, &mut right] {
            chain.push_block(Slot(1), vec![tx(1, &[out(9, 0)], vec![pays(WATCHED, 5)])]);
            chain.push_block(Slot(4), Vec::new());
        }
        assert_eq!(left.tip().expect("a tip"), right.tip().expect("a tip"));
        assert_ne!(left.tip().expect("a tip").hash, [0; 32]);
    }

    /// One change to a transaction.
    type Change = Box<dyn Fn(&mut MemoryTx)>;

    /// Every part of a block is under its hash: a chain that differs in any
    /// one of them has another hash at that height.
    #[test]
    fn a_block_s_hash_covers_all_of_its_content() {
        let full = || MemoryTx {
            tx_hash: id(1),
            inputs: vec![out(9, 2)],
            outputs: vec![MemoryOutput {
                payment: WATCHED,
                lovelace: 5,
                tokens: vec![Token {
                    policy: [3; 28],
                    name: vec![4, 5],
                    quantity: 6,
                }],
                inline_datum: Some(vec![7, 8]),
            }],
            required_signers: vec![[9; 28]],
        };
        let hash_of = |slot: u64, txs: Vec<MemoryTx>| chain().push_block(Slot(slot), txs).hash;
        let base = hash_of(1, vec![full()]);

        let changes: Vec<(&str, Change)> = vec![
            ("identifier", Box::new(|tx| tx.tx_hash = id(2))),
            (
                "input identifier",
                Box::new(|tx| tx.inputs[0].tx_id = id(8)),
            ),
            ("input index", Box::new(|tx| tx.inputs[0].index = 3)),
            ("an input more", Box::new(|tx| tx.inputs.push(out(9, 3)))),
            ("no input", Box::new(|tx| tx.inputs.clear())),
            ("payment", Box::new(|tx| tx.outputs[0].payment = ELSEWHERE)),
            ("lovelace", Box::new(|tx| tx.outputs[0].lovelace = 6)),
            (
                "policy",
                Box::new(|tx| tx.outputs[0].tokens[0].policy = [4; 28]),
            ),
            (
                "name",
                Box::new(|tx| tx.outputs[0].tokens[0].name = vec![4]),
            ),
            (
                "name of the same length",
                Box::new(|tx| tx.outputs[0].tokens[0].name = vec![4, 6]),
            ),
            (
                "quantity",
                Box::new(|tx| tx.outputs[0].tokens[0].quantity = 7),
            ),
            ("no token", Box::new(|tx| tx.outputs[0].tokens.clear())),
            (
                "datum",
                Box::new(|tx| tx.outputs[0].inline_datum = Some(vec![7])),
            ),
            (
                "datum of the same length",
                Box::new(|tx| tx.outputs[0].inline_datum = Some(vec![7, 9])),
            ),
            ("no datum", Box::new(|tx| tx.outputs[0].inline_datum = None)),
            (
                "empty datum",
                Box::new(|tx| tx.outputs[0].inline_datum = Some(Vec::new())),
            ),
            ("no output", Box::new(|tx| tx.outputs.clear())),
            ("signer", Box::new(|tx| tx.required_signers[0] = [8; 28])),
            ("no signer", Box::new(|tx| tx.required_signers.clear())),
        ];
        let mut seen = vec![base];
        for (what, change) in changes {
            let mut other = full();
            change(&mut other);
            let hash = hash_of(1, vec![other]);
            assert!(!seen.contains(&hash), "{what}");
            seen.push(hash);
        }
        for (what, hash) in [
            ("slot", hash_of(2, vec![full()])),
            ("no transaction", hash_of(1, Vec::new())),
            ("a transaction twice", hash_of(1, vec![full(), full()])),
        ] {
            assert!(!seen.contains(&hash), "{what}");
            seen.push(hash);
        }
    }

    /// The hash is SHA-256 over the bytes written out here: the parent's
    /// hash and the block's content, each count and each length as eight
    /// bytes, an output with no datum marked by a zero byte and one with a
    /// datum by a one.
    #[test]
    fn a_block_s_hash_is_sha256_over_its_content_written_out() {
        let block = vec![MemoryTx {
            tx_hash: id(1),
            inputs: vec![out(9, 2)],
            outputs: vec![
                pays(WATCHED, 5),
                MemoryOutput {
                    payment: ELSEWHERE,
                    lovelace: 6,
                    tokens: vec![Token {
                        policy: [3; 28],
                        name: vec![4, 5],
                        quantity: 7,
                    }],
                    inline_datum: Some(vec![8, 9, 10]),
                },
            ],
            required_signers: vec![[11; 28]],
        }];

        let n = |count: u64| count.to_be_bytes();
        let mut written = Vec::new();
        written.extend([0; 32]); // the hash of the chain before any block
        written.extend(n(77)); // the slot
        written.extend(n(1)); // transactions
        written.extend(id(1));
        written.extend(n(1)); // inputs
        written.extend(id(9));
        written.extend(2_u32.to_be_bytes());
        written.extend(n(2)); // outputs
        written.extend(WATCHED);
        written.extend(n(5));
        written.extend(n(0)); // tokens
        written.push(0); // no datum
        written.extend(ELSEWHERE);
        written.extend(n(6));
        written.extend(n(1)); // tokens
        written.extend([3; 28]);
        written.extend(n(2));
        written.extend([4, 5]);
        written.extend(n(7));
        written.push(1); // a datum
        written.extend(n(3));
        written.extend([8, 9, 10]);
        written.extend(n(1)); // required signers
        written.extend([11; 28]);
        let expected: [u8; 32] = Sha256::digest(&written).into();

        assert_eq!(chain().push_block(Slot(77), block).hash, expected);
    }

    /// The slot under the hash is the one the block was pushed with, so
    /// what a block's hash is does not depend on the block before it other
    /// than through that block's hash.
    #[test]
    fn a_block_pushed_with_an_earlier_slot_keeps_its_own_hash() {
        let mut chain = chain();
        chain.push_block(Slot(10), Vec::new());
        let early = chain.push_block(Slot(7), Vec::new());
        chain.rollback_to(1);
        let on_time = chain.push_block(Slot(10), Vec::new());
        assert_eq!(early.slot, on_time.slot);
        assert_ne!(early.hash, on_time.hash);
    }

    // ---- transactions ----

    #[test]
    fn a_transaction_is_returned_if_it_pays_to_a_watched_credential() {
        let mut chain = chain();
        chain.push_block(
            Slot(6),
            vec![
                tx(1, &[out(9, 0)], vec![pays(ELSEWHERE, 1)]),
                MemoryTx {
                    tx_hash: id(2),
                    inputs: vec![out(9, 1), out(9, 2)],
                    outputs: vec![
                        pays(ELSEWHERE, 10),
                        MemoryOutput {
                            payment: WATCHED,
                            lovelace: 20,
                            tokens: vec![Token {
                                policy: [1; 28],
                                name: b"t".to_vec(),
                                quantity: 1,
                            }],
                            inline_datum: Some(vec![0xd8, 0x79, 0x80]),
                        },
                        pays(ALSO_WATCHED, 30),
                        pays(WATCHED, 40),
                    ],
                    required_signers: vec![[7; 28], [8; 28]],
                },
            ],
        );
        let expected = ChainTx {
            position: TxPosition {
                height: 1,
                tx_index: 1,
            },
            slot: Slot(6),
            tx_hash: id(2),
            inputs: vec![out(9, 1), out(9, 2)],
            outputs: vec![
                TxOutput {
                    index: 1,
                    payment: WATCHED,
                    lovelace: 20,
                    tokens: vec![Token {
                        policy: [1; 28],
                        name: b"t".to_vec(),
                        quantity: 1,
                    }],
                    inline_datum: Some(vec![0xd8, 0x79, 0x80]),
                },
                TxOutput {
                    index: 3,
                    payment: WATCHED,
                    lovelace: 40,
                    tokens: Vec::new(),
                    inline_datum: None,
                },
            ],
            required_signers: vec![[7; 28], [8; 28]],
        };
        assert_eq!(all(&mut chain, &[WATCHED]), [expected]);
        assert_eq!(all(&mut chain, &[]), []);
    }

    #[test]
    fn a_transaction_is_returned_if_it_spends_an_output_at_a_watched_credential() {
        let mut chain = chain();
        chain.push_block(
            Slot(1),
            vec![tx(1, &[], vec![pays(ELSEWHERE, 1), pays(WATCHED, 2)])],
        );
        // Spends the unwatched output of transaction 1.
        chain.push_block(Slot(2), vec![tx(2, &[out(1, 0)], vec![pays(ELSEWHERE, 1)])]);
        // Spends the watched one and pays nothing to a watched credential.
        chain.push_block(Slot(3), vec![tx(3, &[out(1, 1)], vec![pays(ELSEWHERE, 2)])]);

        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(hashes(&found), [1, 3]);
        assert_eq!(found[1].inputs, [out(1, 1)]);
        assert_eq!(found[1].outputs, []);
        assert_eq!(found[1].position.height, 3);
    }

    /// The output is created and spent in one block: the spending
    /// transaction is returned although it pays nothing to the credential.
    #[test]
    fn a_transaction_is_returned_if_it_spends_an_output_of_its_own_block() {
        let mut chain = chain();
        chain.push_block(
            Slot(1),
            vec![
                tx(1, &[], vec![pays(WATCHED, 1)]),
                tx(2, &[out(1, 0)], vec![pays(ELSEWHERE, 2)]),
            ],
        );

        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(hashes(&found), [1, 2]);
        assert_eq!(
            found[1].position,
            TxPosition {
                height: 1,
                tx_index: 1,
            },
        );
        assert_eq!(found[1].inputs, [out(1, 0)]);
        assert_eq!(found[1].outputs, []);
    }

    /// An output a later transaction of the block creates is not one an
    /// earlier transaction spent, whatever reference the earlier one names.
    #[test]
    fn a_transaction_does_not_spend_what_a_later_one_of_its_block_creates() {
        let mut chain = chain();
        chain.push_block(
            Slot(1),
            vec![
                tx(2, &[out(1, 0)], vec![pays(ELSEWHERE, 2)]),
                tx(1, &[], vec![pays(WATCHED, 1)]),
            ],
        );
        assert_eq!(hashes(&all(&mut chain, &[WATCHED])), [1]);
    }

    /// A transaction's index is its place in the block as pushed: the
    /// transactions before it that took no effect are counted.
    #[test]
    fn a_transaction_s_index_counts_those_that_took_no_effect() {
        let mut chain = chain();
        chain.push_block(
            Slot(1),
            vec![
                tx(1, &[out(9, 0)], vec![pays(WATCHED, 1)]),
                // Spends what transaction 1 spent.
                tx(2, &[out(9, 0)], vec![pays(WATCHED, 2)]),
                // Has the identifier of transaction 1.
                tx(1, &[], vec![pays(WATCHED, 3)]),
                tx(4, &[], vec![pays(WATCHED, 4)]),
            ],
        );

        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(hashes(&found), [1, 4]);
        let positions: Vec<TxPosition> = found.iter().map(|tx| tx.position).collect();
        assert_eq!(
            positions,
            [
                TxPosition {
                    height: 1,
                    tx_index: 0,
                },
                TxPosition {
                    height: 1,
                    tx_index: 3,
                },
            ],
        );
    }

    #[test]
    fn transactions_come_in_the_order_of_the_chain_and_within_the_range() {
        let mut chain = chain();
        chain.push_block(Slot(1), vec![tx(1, &[], vec![pays(WATCHED, 1)])]);
        chain.push_block(
            Slot(2),
            vec![
                tx(4, &[], vec![pays(WATCHED, 1)]),
                tx(2, &[], vec![pays(ELSEWHERE, 1)]),
                tx(3, &[], vec![pays(WATCHED, 1)]),
            ],
        );
        chain.push_block(Slot(2), Vec::new());
        chain.push_block(Slot(5), vec![tx(5, &[], vec![pays(WATCHED, 1)])]);

        let whole = all(&mut chain, &[WATCHED]);
        assert_eq!(hashes(&whole), [1, 4, 3, 5]);
        let positions: Vec<(u64, u32)> = whole
            .iter()
            .map(|tx| (tx.position.height, tx.position.tx_index))
            .collect();
        assert_eq!(positions, [(1, 0), (2, 0), (2, 2), (4, 0)]);
        let slots: Vec<u64> = whole.iter().map(|tx| tx.slot.0).collect();
        assert_eq!(slots, [1, 2, 2, 5]);

        let range = |chain: &mut MemoryChain, after, upto| {
            hashes(
                &chain
                    .transactions(&[WATCHED], after, upto)
                    .expect("in range"),
            )
        };
        assert_eq!(range(&mut chain, 0, 1), [1]);
        assert_eq!(range(&mut chain, 1, 2), [4, 3]);
        assert_eq!(range(&mut chain, 1, 4), [4, 3, 5]);
        assert_eq!(range(&mut chain, 2, 3), [0_u8; 0]);
        assert_eq!(range(&mut chain, 3, 4), [5]);
        assert_eq!(range(&mut chain, 4, 4), [0_u8; 0]);
        assert_eq!(range(&mut chain, 3, 2), [0_u8; 0]);
        assert_eq!(range(&mut chain, u64::MAX, 4), [0_u8; 0]);
    }

    #[test]
    fn a_range_that_ends_above_the_tip_is_refused() {
        let mut chain = chain();
        chain.push_block(Slot(1), vec![tx(1, &[], vec![pays(WATCHED, 1)])]);
        assert!(is_unavailable(&chain.transactions(&[WATCHED], 0, 2)));
        assert!(is_unavailable(&chain.transactions(&[WATCHED], 1, 2)));
        assert!(is_unavailable(&chain.transactions(&[WATCHED], 5, u64::MAX)));
        assert!(chain.transactions(&[WATCHED], 0, 1).is_ok());
    }

    // ---- what does not take effect ----

    #[test]
    fn a_transaction_that_spends_a_spent_output_does_not_take_effect() {
        let mut chain = chain();
        chain.push_block(Slot(1), vec![tx(1, &[out(9, 0)], vec![pays(WATCHED, 1)])]);
        // Spends the same output again, beside one that is unspent.
        let second = chain.push_block(
            Slot(2),
            vec![tx(2, &[out(9, 1), out(9, 0)], vec![pays(WATCHED, 2)])],
        );
        // What the second would have spent and created: both untouched.
        chain.push_block(Slot(3), vec![tx(3, &[out(9, 1)], vec![pays(ELSEWHERE, 3)])]);
        chain.push_block(Slot(4), vec![tx(4, &[out(2, 0)], vec![pays(ELSEWHERE, 4)])]);

        // Its block counts all the same.
        assert_eq!(second.height, 2);
        assert_eq!(chain.tip().expect("a tip").height, 4);
        // Transaction 3 took effect, so the second spent nothing; neither 3
        // nor 4 touches a watched credential, so the second created nothing.
        assert_eq!(hashes(&all(&mut chain, &[WATCHED])), [1]);
        assert_eq!(hashes(&all(&mut chain, &[ELSEWHERE])), [3, 4]);
    }

    #[test]
    fn a_double_spend_within_one_block_is_decided_by_the_order() {
        let mut chain = chain();
        chain.push_block(
            Slot(1),
            vec![
                tx(1, &[out(9, 0)], vec![pays(WATCHED, 1)]),
                tx(2, &[out(9, 0)], vec![pays(WATCHED, 2)]),
            ],
        );
        assert_eq!(hashes(&all(&mut chain, &[WATCHED])), [1]);
    }

    #[test]
    fn a_transaction_with_the_identifier_of_an_earlier_one_does_not_take_effect() {
        let mut chain = chain();
        chain.push_block(Slot(1), vec![tx(1, &[], vec![pays(WATCHED, 1)])]);
        chain.push_block(Slot(2), vec![tx(1, &[out(9, 0)], vec![pays(WATCHED, 2)])]);
        // The second spent nothing: its input is still there to spend.
        chain.push_block(Slot(3), vec![tx(3, &[out(9, 0)], vec![pays(WATCHED, 3)])]);

        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(hashes(&found), [1, 3]);
        assert_eq!(found[0].outputs[0].lovelace, 1);
    }

    /// One that did not take effect leaves its identifier free.
    #[test]
    fn the_identifier_of_a_transaction_that_did_not_take_effect_can_be_used() {
        let mut chain = chain();
        chain.push_block(Slot(1), vec![tx(1, &[out(9, 0)], vec![pays(WATCHED, 1)])]);
        chain.push_block(Slot(2), vec![tx(2, &[out(9, 0)], vec![pays(WATCHED, 2)])]);
        chain.push_block(Slot(3), vec![tx(2, &[out(9, 1)], vec![pays(WATCHED, 3)])]);

        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(hashes(&found), [1, 2]);
        assert_eq!(found[1].outputs[0].lovelace, 3);
    }

    // ---- rollback ----

    #[test]
    fn a_rollback_takes_the_blocks_above_a_height_away() {
        let mut chain = chain();
        let first = chain.push_block(Slot(1), vec![tx(1, &[], vec![pays(WATCHED, 1)])]);
        chain.push_block(Slot(2), vec![tx(2, &[], vec![pays(WATCHED, 2)])]);
        chain.push_block(Slot(3), vec![tx(3, &[], vec![pays(WATCHED, 3)])]);

        chain.rollback_to(1);
        assert_eq!(chain.tip().expect("a tip"), first);
        assert!(is_unavailable(&chain.block_at(2)));
        assert!(is_unavailable(&chain.transactions(&[WATCHED], 0, 2)));
        assert_eq!(hashes(&all(&mut chain, &[WATCHED])), [1]);
    }

    #[test]
    fn a_rollback_to_the_tip_or_above_changes_nothing() {
        let mut chain = chain();
        chain.push_block(Slot(1), vec![tx(1, &[], vec![pays(WATCHED, 1)])]);
        let tip = chain.push_block(Slot(2), vec![tx(2, &[], vec![pays(WATCHED, 2)])]);
        for height in [2, 3, u64::MAX] {
            chain.rollback_to(height);
            assert_eq!(chain.tip().expect("a tip"), tip);
            assert_eq!(hashes(&all(&mut chain, &[WATCHED])), [1, 2]);
        }
    }

    #[test]
    fn a_rollback_to_height_zero_leaves_the_chain_before_any_block() {
        let mut chain = chain();
        chain.push_block(Slot(4), vec![tx(1, &[out(9, 0)], vec![pays(WATCHED, 1)])]);
        chain.rollback_to(0);
        assert_eq!(chain.tip().expect("a tip").height, 0);
        assert_eq!(chain.tip().expect("a tip").slot, Slot(0));
        // Nothing of the block is left: the same transaction takes effect.
        chain.push_block(Slot(2), vec![tx(1, &[out(9, 0)], vec![pays(WATCHED, 1)])]);
        assert_eq!(hashes(&all(&mut chain, &[WATCHED])), [1]);
    }

    /// What the blocks taken away spent can be spent again, what they
    /// created is no longer there to be spent from a watched credential,
    /// and their transactions' identifiers are free.
    #[test]
    fn a_rollback_undoes_what_the_blocks_did() {
        let mut chain = chain();
        chain.push_block(Slot(1), Vec::new());
        chain.push_block(Slot(2), vec![tx(2, &[out(9, 0)], vec![pays(WATCHED, 2)])]);
        chain.rollback_to(1);

        // The output transaction 2 created is gone: a transaction that
        // names it as an input spends nothing at a watched credential.
        chain.push_block(Slot(2), vec![tx(5, &[out(2, 0)], vec![pays(ELSEWHERE, 5)])]);
        // The output it spent is unspent, and its identifier is free.
        chain.push_block(Slot(3), vec![tx(2, &[out(9, 0)], vec![pays(WATCHED, 6)])]);

        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(hashes(&found), [2]);
        assert_eq!(found[0].outputs[0].lovelace, 6);
        assert_eq!(found[0].position.height, 3);
    }

    /// What a rollback keeps is kept whole: a spend below the height still
    /// counts, and so does what was created there.
    #[test]
    fn a_rollback_keeps_what_the_remaining_blocks_did() {
        let mut chain = chain();
        chain.push_block(Slot(1), vec![tx(1, &[out(9, 0)], vec![pays(WATCHED, 1)])]);
        chain.push_block(Slot(2), Vec::new());
        chain.rollback_to(1);

        chain.push_block(
            Slot(2),
            vec![
                // The input is spent by transaction 1, which stands.
                tx(2, &[out(9, 0)], vec![pays(WATCHED, 2)]),
                // The identifier is transaction 1's.
                tx(1, &[], vec![pays(WATCHED, 3)]),
                // Spends what transaction 1 created, at a watched credential.
                tx(4, &[out(1, 0)], vec![pays(ELSEWHERE, 4)]),
            ],
        );
        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(hashes(&found), [1, 4]);
        // The two before it took no effect and are counted.
        assert_eq!(
            found[1].position,
            TxPosition {
                height: 2,
                tx_index: 2,
            },
        );
    }

    /// Blocks beyond a confirmed height can be replaced: the heights up to
    /// it answer as before, and the replaced ones have other hashes.
    #[test]
    fn a_tip_beyond_a_confirmed_height_can_be_replaced() {
        let mut chain = chain();
        chain.push_block(Slot(1), vec![tx(1, &[], vec![pays(WATCHED, 1)])]);
        chain.push_block(Slot(2), vec![tx(2, &[], vec![pays(WATCHED, 2)])]);
        let confirmed = chain.block_at(2).expect("block 2");
        let confirmed_txs = chain.transactions(&[WATCHED], 0, 2).expect("in range");

        let third = chain.push_block(Slot(3), vec![tx(3, &[], vec![pays(WATCHED, 3)])]);
        let fourth = chain.push_block(Slot(4), Vec::new());
        assert_eq!(chain.tip().expect("a tip"), fourth);

        chain.rollback_to(2);
        let other_third = chain.push_block(Slot(3), vec![tx(7, &[], vec![pays(WATCHED, 7)])]);
        let other_fourth = chain.push_block(Slot(4), Vec::new());
        let fifth = chain.push_block(Slot(9), Vec::new());

        assert_eq!(chain.tip().expect("a tip"), fifth);
        assert_eq!(chain.block_at(2).expect("block 2"), confirmed);
        assert_eq!(
            chain.transactions(&[WATCHED], 0, 2).expect("in range"),
            confirmed_txs,
        );
        assert_ne!(other_third.hash, third.hash);
        // The fourth block has the same content on both and another block
        // before it.
        assert_ne!(other_fourth.hash, fourth.hash);
        assert_eq!(hashes(&all(&mut chain, &[WATCHED])), [1, 2, 7]);
    }

    // ---- ledger epoch nonces ----

    #[test]
    fn a_ledger_epoch_has_no_nonce_until_one_is_set() {
        let mut chain = chain();
        assert_eq!(chain.ledger_epoch_nonce(4).expect("an answer"), None);
        chain.set_ledger_nonce(4, [0x44; 32]);
        chain.set_ledger_nonce(6, [0x66; 32]);
        assert_eq!(
            chain.ledger_epoch_nonce(4).expect("an answer"),
            Some([0x44; 32])
        );
        assert_eq!(chain.ledger_epoch_nonce(5).expect("an answer"), None);
        assert_eq!(
            chain.ledger_epoch_nonce(6).expect("an answer"),
            Some([0x66; 32])
        );
        chain.set_ledger_nonce(4, [0x45; 32]);
        assert_eq!(
            chain.ledger_epoch_nonce(4).expect("an answer"),
            Some([0x45; 32])
        );
    }

    #[test]
    fn a_rollback_leaves_the_ledger_epoch_nonces() {
        let mut chain = chain();
        chain.push_block(Slot(1), Vec::new());
        chain.set_ledger_nonce(4, [0x44; 32]);
        chain.rollback_to(0);
        assert_eq!(
            chain.ledger_epoch_nonce(4).expect("an answer"),
            Some([0x44; 32])
        );
    }

    // ---- properties ----

    /// A block of a generated history: its slot, and transactions over a
    /// small set of identifiers and outputs, so that double spends, reused
    /// identifiers and spends of earlier outputs all occur.
    fn any_block() -> impl Strategy<Value = (u64, Vec<MemoryTx>)> {
        let any_ref = (0_u8..6, 0_u32..2).prop_map(|(tx, index)| out(tx, index));
        let any_output = (0_usize..3, 1_u64..4).prop_map(|(which, lovelace)| {
            pays([WATCHED, ALSO_WATCHED, ELSEWHERE][which], lovelace)
        });
        let any_tx = (
            0_u8..6,
            proptest::collection::vec(any_ref, 0..3),
            proptest::collection::vec(any_output, 0..3),
        )
            .prop_map(|(hash, inputs, outputs)| tx(hash, &inputs, outputs));
        (0_u64..6, proptest::collection::vec(any_tx, 0..3))
    }

    fn any_blocks(max: usize) -> impl Strategy<Value = Vec<(u64, Vec<MemoryTx>)>> {
        proptest::collection::vec(any_block(), 0..max)
    }

    fn pushed(blocks: &[(u64, Vec<MemoryTx>)]) -> MemoryChain {
        let mut chain = chain();
        for (slot, txs) in blocks {
            chain.push_block(Slot(*slot), txs.clone());
        }
        chain
    }

    /// Everything a reader can ask a chain: every block, and the
    /// transactions under several sets of watched credentials.
    fn everything(chain: &mut MemoryChain) -> (Vec<BlockRef>, Vec<Vec<ChainTx>>) {
        let tip = chain.tip().expect("a tip").height;
        let blocks = (0..=tip)
            .map(|height| chain.block_at(height).expect("a block up to the tip"))
            .collect();
        let watched: [&[Hash28]; 3] = [
            &[WATCHED],
            &[ALSO_WATCHED, ELSEWHERE],
            &[WATCHED, ELSEWHERE],
        ];
        let txs = watched.iter().map(|set| all(chain, set)).collect();
        (blocks, txs)
    }

    proptest! {
        /// A chain that was rolled back and pushed onto again is, to a
        /// reader, the chain that only ever had the blocks it has now.
        #[test]
        fn a_chain_after_a_rollback_is_the_chain_that_never_had_the_blocks(
            kept in any_blocks(6),
            dropped in any_blocks(6),
            then in any_blocks(6),
        ) {
            let mut rolled = pushed(&kept);
            for (slot, txs) in &dropped {
                rolled.push_block(Slot(*slot), txs.clone());
            }
            rolled.rollback_to(u64::try_from(kept.len()).expect("a small count"));
            for (slot, txs) in &then {
                rolled.push_block(Slot(*slot), txs.clone());
            }

            let mut fresh = pushed(&[kept, then].concat());
            prop_assert_eq!(everything(&mut rolled), everything(&mut fresh));
        }

        /// Reading a chain in ranges gives what reading it at once gives.
        #[test]
        fn the_ranges_of_a_chain_add_up_to_the_whole(
            blocks in any_blocks(10),
            cuts in proptest::collection::vec(0_u64..11, 0..4),
        ) {
            let mut chain = pushed(&blocks);
            let tip = chain.tip().expect("a tip").height;
            let whole = all(&mut chain, &[WATCHED, ALSO_WATCHED]);

            let mut cuts: Vec<u64> = cuts.into_iter().map(|cut| cut.min(tip)).collect();
            cuts.push(tip);
            cuts.sort_unstable();
            let mut after = 0;
            let mut parts = Vec::new();
            for upto in cuts {
                parts.extend(
                    chain
                        .transactions(&[WATCHED, ALSO_WATCHED], after, upto)
                        .expect("a range up to the tip"),
                );
                after = upto;
            }
            prop_assert_eq!(parts, whole);
        }

        /// What the reader is given is in the order of the chain, has no
        /// output at a credential it did not ask for, and no output spent
        /// twice.
        #[test]
        fn what_a_chain_returns_is_ordered_and_spends_nothing_twice(blocks in any_blocks(10)) {
            let mut chain = pushed(&blocks);
            let found = all(&mut chain, &[WATCHED, ALSO_WATCHED, ELSEWHERE]);
            for pair in found.windows(2) {
                prop_assert!(pair[0].position < pair[1].position);
                prop_assert!(pair[0].slot <= pair[1].slot);
            }
            let mut spent = std::collections::BTreeSet::new();
            let mut identifiers = std::collections::BTreeSet::new();
            for tx in &found {
                prop_assert!(identifiers.insert(tx.tx_hash));
                for input in &tx.inputs {
                    prop_assert!(spent.insert(*input) || tx.inputs.iter().filter(|i| *i == input).count() > 1);
                }
            }
            let only_watched = all(&mut chain, &[WATCHED]);
            prop_assert!(only_watched
                .iter()
                .all(|tx| tx.outputs.iter().all(|output| output.payment == WATCHED)));
        }
    }
}
