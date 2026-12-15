//! Two sources read as one: an answer where they agree, and
//! `Unavailable` where they do not.

use super::*;
use crate::chain::{MemoryChain, MemoryOutput, MemoryTx};

const WATCHED: Hash28 = [0x50; 28];

fn anchor() -> ClockAnchor {
    ClockAnchor {
        slot: Slot(0),
        unix_ms: 1_700_000_000_000,
        slot_length_ms: 1_000,
    }
}

fn tx(byte: u8) -> MemoryTx {
    MemoryTx {
        tx_hash: [byte; 32],
        inputs: Vec::new(),
        outputs: vec![MemoryOutput {
            payment: WATCHED,
            lovelace: u64::from(byte),
            tokens: Vec::new(),
            inline_datum: None,
        }],
        required_signers: Vec::new(),
    }
}

/// A chain of three blocks, each with one transaction to the watched
/// credential.
fn chain() -> MemoryChain {
    let mut chain = MemoryChain::new(anchor(), NetworkKind::Devnet);
    for (slot, byte) in [(10, 1), (20, 2), (30, 3)] {
        chain.push_block(Slot(slot), vec![tx(byte)]);
    }
    chain
}

fn is_disagreement<T: std::fmt::Debug>(answer: Result<T, ChainError>) -> bool {
    matches!(answer, Err(ChainError::Unavailable(reason)) if reason.starts_with(DISAGREE))
}

// Two sources that hold the same chain answer as one of them would.
#[test]
fn two_sources_that_agree_answer_as_one() {
    let mut one = chain();
    let mut both = CrossChecked::new(chain(), chain());
    one.set_ledger_nonce(4, [0x44; 32]);
    both.first.set_ledger_nonce(4, [0x44; 32]);
    both.second.set_ledger_nonce(4, [0x44; 32]);
    assert_eq!(both.network(), NetworkKind::Devnet);
    assert_eq!(both.clock_anchor().unwrap(), one.clock_anchor().unwrap());
    assert_eq!(both.tip().unwrap(), one.tip().unwrap());
    for height in 0..=3 {
        assert_eq!(
            both.block_at(height).unwrap(),
            one.block_at(height).unwrap()
        );
    }
    assert_eq!(
        both.transactions(&[WATCHED], 0, 3).unwrap(),
        one.transactions(&[WATCHED], 0, 3).unwrap()
    );
    assert_eq!(both.ledger_epoch_nonce(4).unwrap(), Some([0x44; 32]));
    assert_eq!(both.ledger_epoch_nonce(5).unwrap(), None);
}

// A block that differs at a height is not had there; below it the two
// still agree.
#[test]
fn a_differing_block_hash_is_unavailable() {
    let mut other = chain();
    other.rollback_to(2);
    other.push_block(Slot(30), vec![tx(9)]);
    let mut both = CrossChecked::new(chain(), other);
    assert!(both.block_at(2).is_ok());
    assert!(is_disagreement(both.block_at(3)));
    assert!(is_disagreement(both.transactions(&[WATCHED], 2, 3)));
}

/// A source that holds the chain and leaves the last transaction of
/// every range out: one that lies about the content of a block whose
/// hash it gives right.
struct LeavesOneOut(MemoryChain);

impl ChainSource for LeavesOneOut {
    fn network(&self) -> NetworkKind {
        self.0.network()
    }
    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        self.0.clock_anchor()
    }
    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        self.0.tip()
    }
    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        self.0.block_at(height)
    }
    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        let mut txs = self.0.transactions(watched, after, upto)?;
        txs.pop();
        Ok(txs)
    }
}

// A transaction list that differs is not had, though every block agrees;
// either source may be the one that lies.
#[test]
fn a_differing_transaction_list_is_unavailable() {
    let mut first = CrossChecked::new(chain(), LeavesOneOut(chain()));
    let mut second = CrossChecked::new(LeavesOneOut(chain()), chain());
    for both in [
        &mut first as &mut dyn ChainSource,
        &mut second as &mut dyn ChainSource,
    ] {
        assert!(both.block_at(3).is_ok());
        assert!(is_disagreement(both.transactions(&[WATCHED], 0, 3)));
        // A range neither holds a transaction of reads the same.
        assert_eq!(both.transactions(&[[0x99; 28]], 0, 3).unwrap(), Vec::new());
    }
}

// The tip is the lower of the two: the blocks up to it can be asked of
// both.
#[test]
fn the_tip_is_the_lower_of_the_two() {
    let mut longer = chain();
    longer.push_block(Slot(40), Vec::new());
    let expected = chain().tip().unwrap();
    assert_eq!(
        CrossChecked::new(chain(), longer.clone()).tip().unwrap(),
        expected
    );
    assert_eq!(CrossChecked::new(longer, chain()).tip().unwrap(), expected);
}

// Two anchors at different slots agree if they place every slot at the
// same time; a clock a slot apart, another slot length or another network
// does not.
#[test]
fn the_clocks_agree_when_they_place_the_slots_alike() {
    let at = |anchor: ClockAnchor, network| MemoryChain::new(anchor, network);
    let later = ClockAnchor {
        slot: Slot(500),
        unix_ms: anchor().unix_ms + 500_000,
        ..anchor()
    };
    let mut same = CrossChecked::new(
        at(anchor(), NetworkKind::Devnet),
        at(later, NetworkKind::Devnet),
    );
    assert_eq!(same.clock_anchor().unwrap(), anchor());
    let off = ClockAnchor {
        unix_ms: later.unix_ms + 1_000,
        ..later
    };
    let slower = ClockAnchor {
        slot_length_ms: 2_000,
        ..anchor()
    };
    for other in [off, slower] {
        let mut both = CrossChecked::new(
            at(anchor(), NetworkKind::Devnet),
            at(other, NetworkKind::Devnet),
        );
        assert!(is_disagreement(both.clock_anchor()), "{other:?}");
    }
    let mut networks = CrossChecked::new(
        at(anchor(), NetworkKind::Devnet),
        at(anchor(), NetworkKind::Cardano { magic: 2 }),
    );
    assert!(is_disagreement(networks.clock_anchor()));
}

// A nonce one source has and the other not yet is not had; two that
// differ are a disagreement.
#[test]
fn a_nonce_is_had_when_both_have_the_same() {
    let mut both = CrossChecked::new(chain(), chain());
    both.first.set_ledger_nonce(4, [0x44; 32]);
    assert_eq!(both.ledger_epoch_nonce(4).unwrap(), None);
    both.second.set_ledger_nonce(4, [0x45; 32]);
    assert!(is_disagreement(both.ledger_epoch_nonce(4)));
}

// What either source refuses is the answer.
#[test]
fn a_refusal_of_either_source_is_the_answer() {
    let mut both = CrossChecked::new(chain(), chain());
    assert!(both.block_at(9).is_err());
    let mut short = chain();
    short.rollback_to(1);
    let mut both = CrossChecked::new(chain(), short);
    let refused = both.block_at(3);
    assert!(refused.is_err() && !is_disagreement(refused));
}
