//! The devnet chain: a chain kept in a file that any process may extend.
//!
//! A devnet has no ledger node. Its chain is a directory of two files, and
//! three more that are there only for a moment:
//!
//! ```text
//! <dir>/genesis.toml       format = 1, system_start_unix_ms, slot_length_ms; written once
//! <dir>/chain.log          only ever appended to; one record on each line
//! <dir>/chain.lock         there only while a process is appending
//! <dir>/chain.lock.break   there only while a process removes a lock left behind
//! <dir>/genesis.toml.<process>-<count>.new
//!                          there only while a process makes the devnet: the genesis,
//!                          whole, before it is given its name
//! ```
//!
//! A process that is stopped can leave one of the three behind. What
//! follows from that is said under "Appending" for the two of the lock,
//! and at [`DevnetChain::init`] for the third.
//!
//! [`DevnetChain`] reads the directory as a [`ChainSource`] and appends to
//! it. Several processes may hold one each on the same directory, and each
//! reads the file by the same rules, so all of them agree on every block,
//! on its hash and on which transactions took effect.
//!
//! # A line
//!
//! A line of `chain.log` ends with `"\n"` and is the lowercase hexadecimal
//! form of one CBOR value, a record, written with definite lengths and
//! every integer and length in its shortest form:
//!
//! ```text
//! record  = [ 1, 0, slot: uint, tx ]        ; a transaction
//!         / [ 1, 1, slot: uint ]            ; a tick: an empty block
//! tx      = [ tx_hash: bytes .size 32
//!           , inputs:  [* [ bytes .size 32, uint ] ]
//!           , outputs: [* [ index: uint, payment: bytes .size 28, lovelace: uint
//!                         , tokens: [* [ bytes .size 28, bytes, uint ] ], datum: bytes / null ] ]
//!           , signers: [* bytes .size 28 ] ]
//! tx_hash = SHA-256( LP("pubsub/devnet/tx/v1") ‖ CBOR([inputs, outputs, signers]) )
//! ```
//!
//! An output's `index` is its place in the list, from 0. An input's index
//! fits 32 bits. An inline datum is at most [`MAX_DATUM_LEN`] bytes and a
//! line at most [`MAX_LINE_LEN`] characters.
//!
//! # The reading rules
//!
//! 1. Line *n*, counted from 1, is the block at height *n*. What follows
//!    the last `"\n"` is not yet a line. Height 0 is the chain before any
//!    line: slot 0 and a hash of zeroes.
//! 2. The hash of block *n* is SHA-256 over the hash of block *n − 1* and
//!    the characters of line *n* without the `"\n"`.
//! 3. A block's slot is the slot its record states, or the slot of the
//!    block before it if that is greater: slots never decrease.
//! 4. A line that is not a record is a block with no transaction, at the
//!    slot of the block before it. That is a line longer than the limit,
//!    one that is not hexadecimal, one whose bytes are not the items above
//!    each of its type and size, one with a datum above its limit, and one
//!    that is not written the one way its record is written (upper case, an
//!    integer not in its shortest form, a length left indefinite).
//! 5. A transaction takes effect unless the identifier its record states is
//!    not the one its content has, or an earlier transaction that took
//!    effect has the same identifier, or one of its inputs was spent by an
//!    earlier transaction that took effect. One that takes no effect leaves
//!    its line a block, at the slot the record states (rule 3).
//! 6. A transaction's index in its block is 0.
//!
//! The devnet has no signatures on transactions and runs no script. The
//! signers a record lists are taken as the key hashes a ledger verified
//! signatures for, a transaction may spend an output that no transaction
//! created, and what an output at a registry means is for the reader's
//! rules ([`RegistryIndex`]). Whoever can write the file can write the
//! chain: that is a property of the devnet, not of the protocol.
//!
//! # Appending
//!
//! A writer takes the lock by creating `chain.lock`, which fails while the
//! file exists, and writes a token into it that no other writer has. It
//! tries again every 10 ms and gives up once it has waited 5 s. Holding the
//! lock the writer reads the lines it has not read yet, appends its line
//! with its `"\n"` in one write, flushes the file to the disk if the chain
//! was opened with [`Durability::Sync`], and removes the lock file if that
//! still holds its token. If the log ends in an unfinished line, which a
//! writer leaves behind that stopped inside its write, the next writer ends
//! that line in the same write, and the unfinished line is a block by
//! rule 4.
//!
//! A lock file last written 10 s ago or longer was left behind by a writer
//! that is gone. A writer that finds one creates `chain.lock.break`, which
//! fails while that file exists, looks at the lock file's age again,
//! removes the lock file, removes `chain.lock.break`, and then tries for
//! the lock like every other writer. Of several writers that find the same
//! lock left behind, one removes it, and none removes the lock another has
//! taken since. A writer that cannot remove the lock file removes
//! `chain.lock.break` all the same, and the failure is its answer.
//!
//! The lock orders the writers that keep to it. It is a file, and it is
//! as strong as one. It has two limits.
//!
//! - A writer held up for 10 s or longer inside its append is taken for
//!   gone. Its lock is removed, its line can be written beside another
//!   writer's, and the height it is told can be another line's. If it
//!   lets go in the instant in which its lock is being removed, the lock
//!   of the writer that comes next can be removed with it. Each line is
//!   still written whole, by one write to a file opened for appending.
//! - A writer that stops between creating `chain.lock.break` and removing
//!   it leaves that file behind, and no writer removes it. From then on a
//!   lock left behind stays, and writers give up with
//!   [`ChainError::Unavailable`], until `chain.lock.break` is removed by
//!   hand. Nothing is written out of order meanwhile.
//!
//! The age of a lock is read from the file system and the operating
//! system's clock, and the waiting is real time. The clock a chain is
//! opened with says which slot a writer is in and nothing else.
//!
//! # What a reader holds
//!
//! A reader keeps every block's slot and hash, and whole every transaction
//! that took effect, since a later question may be about another set of
//! credentials. That grows with the file and no faster: under a hundred
//! bytes for a line, and for a transaction that took effect its content
//! and the references of what it spent and created, a few times the
//! length of its line at most. A line is never held beyond its limit: a
//! longer one is hashed as it is read and its content dropped. An inline
//! datum is bounded before it reaches a [`TxOutput`], because whatever
//! decodes one holds many times its length while it does
//! ([`MAX_DATUM_LEN`]).
//!
//! The file is read again from where the last reading ended, by its path,
//! on every question. A file that has become shorter is refused. One that
//! was replaced by another of at least the same length is not noticed:
//! the log of a chain is appended to and never rewritten.
//!
//! [`RegistryIndex`]: super::index::RegistryIndex

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::source::{ChainError, ChainSource};
use super::types::{
    BlockRef, ChainTx, ClockAnchor, Hash28, Hash32, NetworkKind, OutputRef, Slot, Token, TxOutput,
    TxPosition,
};
use crate::cip::lp::lp_into;
use crate::cip::tags;
use crate::epoch::{SlotClock, WallClock};

/// The most characters a line of the log has, its `"\n"` not counted:
/// 256 KiB, which is 128 KiB of CBOR.
pub const MAX_LINE_LEN: usize = 256 * 1024;

/// The most bytes an inline datum has in a record: 16 KiB.
///
/// A datum is decoded by whoever reads the registries, and a decoded datum
/// holds up to about 128 bytes for each byte of its encoding. At this
/// limit that is about 2 MiB for the one datum being decoded. A line's own
/// limit would allow 128 KiB in one datum, and with it the most a decoded
/// datum can hold at all, 12.8 MB and its byte strings. A transaction of a
/// Cardano network is itself at most 16 KiB by the protocol parameters in
/// force when this was written, so the limit refuses no datum such a
/// network would carry.
pub const MAX_DATUM_LEN: usize = 16 * 1024;

const GENESIS_FILE: &str = "genesis.toml";
const LOG_FILE: &str = "chain.log";
const LOCK_FILE: &str = "chain.lock";
const BREAK_FILE: &str = "chain.lock.break";

/// The most bytes of a lock file that are read. A writer's token is under
/// eighty.
const MAX_TOKEN_LEN: u64 = 128;

/// The format a `genesis.toml` states, and the only one read.
const GENESIS_FORMAT: u64 = 1;

/// The most bytes of `genesis.toml` that are read. The file this module
/// writes is under a hundred.
const MAX_GENESIS_LEN: u64 = 4096;

/// The first item of every record.
const RECORD_FORMAT: u8 = 1;
/// The second item of a record that carries a transaction.
const KIND_TX: u8 = 0;
/// The second item of a tick.
const KIND_TICK: u8 = 1;

/// How much of the log is read at a time.
const READ_BUFFER: usize = 64 * 1024;

/// Whether an append is flushed to the disk before it is reported done.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Durability {
    /// Every append is flushed. A record reported written survives a crash
    /// of the machine.
    Sync,
    /// Appends are left to the operating system. For tests, and for
    /// devnets that are thrown away.
    NoSync,
}

/// What a devnet's `genesis.toml` states: how slots relate to wall-clock
/// time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevnetGenesis {
    /// When slot 0 begins, in milliseconds since the Unix epoch.
    pub system_start_unix_ms: u64,
    /// The length of a slot in milliseconds, at least 1.
    pub slot_length_ms: u64,
}

/// One output of a [`DevnetTx`]. Its index is its place in the
/// transaction's list of outputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevnetOutput {
    /// The payment credential of the output's address.
    pub payment: Hash28,
    /// The lovelace the output holds.
    pub lovelace: u64,
    /// The native tokens the output holds.
    pub tokens: Vec<Token>,
    /// The inline datum, if the output has one.
    pub inline_datum: Option<Vec<u8>>,
}

/// A transaction of a devnet, as it is submitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevnetTx {
    /// The outputs the transaction spends.
    pub inputs: Vec<OutputRef>,
    /// The outputs the transaction creates, in order.
    pub outputs: Vec<DevnetOutput>,
    /// The key hashes the transaction names as its required signers. A
    /// devnet verifies no signature: they are taken at their word.
    pub signers: Vec<Hash28>,
}

/// The identifier of a devnet transaction: SHA-256 over the length-prefixed
/// tag `pubsub/devnet/tx/v1` and the CBOR of the transaction's inputs,
/// outputs and signers as a record writes them.
#[must_use]
pub fn devnet_tx_hash(tx: &DevnetTx) -> Hash32 {
    let mut encoder = Encoder::new(Vec::new());
    encoder
        .array(3)
        .and_then(|encoder| write_parts(encoder, tx))
        .expect("writing into a Vec does not fail");
    let mut tag = Vec::new();
    lp_into(&mut tag, tags::DEVNET_TX_V1);

    let mut hash = Sha256::new();
    hash.update(tag);
    hash.update(encoder.into_writer());
    hash.finalize().into()
}

type Written = Result<(), minicbor::encode::Error<Infallible>>;

/// A count as CBOR writes it. No list in memory has more elements than 64
/// bits count.
fn count(elements: usize) -> u64 {
    u64::try_from(elements).unwrap_or(u64::MAX)
}

/// Writes the inputs, the outputs and the signers of `tx`: the three items
/// its identifier is over, and the last three of a record's transaction.
fn write_parts(encoder: &mut Encoder<Vec<u8>>, tx: &DevnetTx) -> Written {
    encoder.array(count(tx.inputs.len()))?;
    for input in &tx.inputs {
        encoder.array(2)?.bytes(&input.tx_id)?.u32(input.index)?;
    }
    encoder.array(count(tx.outputs.len()))?;
    for (output, index) in tx.outputs.iter().zip(0_u64..) {
        encoder
            .array(5)?
            .u64(index)?
            .bytes(&output.payment)?
            .u64(output.lovelace)?
            .array(count(output.tokens.len()))?;
        for token in &output.tokens {
            encoder
                .array(3)?
                .bytes(&token.policy)?
                .bytes(&token.name)?
                .u64(token.quantity)?;
        }
        match &output.inline_datum {
            Some(datum) => encoder.bytes(datum)?,
            None => encoder.null()?,
        };
    }
    encoder.array(count(tx.signers.len()))?;
    for signer in &tx.signers {
        encoder.bytes(signer)?;
    }
    Ok(())
}

/// One record of the log.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Record {
    /// A transaction, with the identifier the record states for it. Only a
    /// record whose stated identifier is the one the content has
    /// ([`devnet_tx_hash`]) can take effect.
    Tx {
        slot: Slot,
        tx_hash: Hash32,
        tx: DevnetTx,
    },
    /// An empty block.
    Tick { slot: Slot },
}

/// Why a line is not a record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
enum NotARecord {
    /// The line is longer than [`MAX_LINE_LEN`].
    #[error("a line of {len} characters; a line holds at most {MAX_LINE_LEN}")]
    TooLong { len: usize },
    /// Not hexadecimal digits in pairs.
    #[error("not hexadecimal digits in pairs")]
    NotHex,
    /// Not the items of a record, each of its type and size, with the
    /// outputs numbered from 0, and nothing else.
    #[error("not the items of a record")]
    Malformed,
    /// An inline datum longer than [`MAX_DATUM_LEN`].
    #[error("an inline datum of {len} bytes; a datum holds at most {MAX_DATUM_LEN}")]
    DatumTooLong { len: usize },
    /// The items of a record, but not written the one way that record is.
    #[error("not written the one way a record is written")]
    NotCanonical,
}

impl Record {
    /// The record of `tx` at `slot`, stating the identifier `tx` has.
    fn of(slot: Slot, tx: DevnetTx) -> Self {
        Self::Tx {
            slot,
            tx_hash: devnet_tx_hash(&tx),
            tx,
        }
    }

    /// The slot the record states.
    fn slot(&self) -> Slot {
        match self {
            Self::Tx { slot, .. } | Self::Tick { slot } => *slot,
        }
    }

    /// The record's line, without the `"\n"`.
    fn line(&self) -> String {
        let mut encoder = Encoder::new(Vec::new());
        self.write(&mut encoder)
            .expect("writing into a Vec does not fail");
        hex::encode(encoder.into_writer())
    }

    fn write(&self, encoder: &mut Encoder<Vec<u8>>) -> Written {
        match self {
            Self::Tick { slot } => {
                encoder
                    .array(3)?
                    .u8(RECORD_FORMAT)?
                    .u8(KIND_TICK)?
                    .u64(slot.0)?;
                Ok(())
            }
            Self::Tx { slot, tx_hash, tx } => {
                encoder
                    .array(4)?
                    .u8(RECORD_FORMAT)?
                    .u8(KIND_TX)?
                    .u64(slot.0)?
                    .array(4)?
                    .bytes(tx_hash)?;
                write_parts(encoder, tx)
            }
        }
    }

    /// Reads a line, given without its `"\n"`. Accepted are exactly the
    /// lines [`line`](Self::line) gives for a record whose datums are
    /// within their limit, up to the limit of a line.
    ///
    /// The line comes from a file any process can write. Its length is
    /// checked before anything is allocated, nothing is sized from a count
    /// or a length the bytes state, and a datum is measured where it lies
    /// before it is copied.
    fn read(line: &[u8]) -> Result<Self, NotARecord> {
        if line.len() > MAX_LINE_LEN {
            return Err(NotARecord::TooLong { len: line.len() });
        }
        let bytes = hex::decode(line).map_err(|_| NotARecord::NotHex)?;
        let record = Self::parse(&bytes)?;
        // One record has one line: this refuses upper case, every integer
        // and length not in its shortest form, and whatever else the
        // library reads leniently.
        if record.line().as_bytes() != line {
            return Err(NotARecord::NotCanonical);
        }
        Ok(record)
    }

    fn parse(bytes: &[u8]) -> Result<Self, NotARecord> {
        let mut decoder = Decoder::new(bytes);
        let items = definite(&mut decoder)?;
        if decoder.u8().map_err(malformed)? != RECORD_FORMAT {
            return Err(NotARecord::Malformed);
        }
        let kind = decoder.u8().map_err(malformed)?;
        let slot = Slot(decoder.u64().map_err(malformed)?);
        let record = match (kind, items) {
            (KIND_TICK, 3) => Self::Tick { slot },
            (KIND_TX, 4) => {
                let (tx_hash, tx) = parse_tx(&mut decoder)?;
                Self::Tx { slot, tx_hash, tx }
            }
            _ => return Err(NotARecord::Malformed),
        };
        if decoder.position() != bytes.len() {
            return Err(NotARecord::Malformed);
        }
        Ok(record)
    }
}

/// Every failure of the CBOR library is the same answer.
fn malformed(_: minicbor::decode::Error) -> NotARecord {
    NotARecord::Malformed
}

/// The head of an array of definite length: how many items it states.
///
/// The count is whatever the bytes say. A loop over it ends with the
/// input: every item takes at least one byte, and reading past the end is
/// an error.
fn definite(decoder: &mut Decoder<'_>) -> Result<u64, NotARecord> {
    decoder
        .array()
        .map_err(malformed)?
        .ok_or(NotARecord::Malformed)
}

/// A byte string of definite length and exactly `N` bytes.
fn fixed<const N: usize>(decoder: &mut Decoder<'_>) -> Result<[u8; N], NotARecord> {
    let bytes = decoder.bytes().map_err(malformed)?;
    bytes.try_into().map_err(|_| NotARecord::Malformed)
}

/// The transaction of a record: the identifier it states, and its content.
fn parse_tx(decoder: &mut Decoder<'_>) -> Result<(Hash32, DevnetTx), NotARecord> {
    if definite(decoder)? != 4 {
        return Err(NotARecord::Malformed);
    }
    let tx_hash = fixed::<32>(decoder)?;

    let mut inputs = Vec::new();
    for _ in 0..definite(decoder)? {
        if definite(decoder)? != 2 {
            return Err(NotARecord::Malformed);
        }
        inputs.push(OutputRef {
            tx_id: fixed::<32>(decoder)?,
            index: decoder.u32().map_err(malformed)?,
        });
    }

    let mut outputs = Vec::new();
    for place in 0..definite(decoder)? {
        if definite(decoder)? != 5 || decoder.u64().map_err(malformed)? != place {
            return Err(NotARecord::Malformed);
        }
        let payment = fixed::<28>(decoder)?;
        let lovelace = decoder.u64().map_err(malformed)?;
        let mut tokens = Vec::new();
        for _ in 0..definite(decoder)? {
            if definite(decoder)? != 3 {
                return Err(NotARecord::Malformed);
            }
            tokens.push(Token {
                policy: fixed::<28>(decoder)?,
                name: decoder.bytes().map_err(malformed)?.to_vec(),
                quantity: decoder.u64().map_err(malformed)?,
            });
        }
        let inline_datum = if decoder.datatype().map_err(malformed)? == Type::Null {
            decoder.null().map_err(malformed)?;
            None
        } else {
            let datum = decoder.bytes().map_err(malformed)?;
            if datum.len() > MAX_DATUM_LEN {
                return Err(NotARecord::DatumTooLong { len: datum.len() });
            }
            Some(datum.to_vec())
        };
        outputs.push(DevnetOutput {
            payment,
            lovelace,
            tokens,
            inline_datum,
        });
    }

    let mut signers = Vec::new();
    for _ in 0..definite(decoder)? {
        signers.push(fixed::<28>(decoder)?);
    }
    Ok((
        tx_hash,
        DevnetTx {
            inputs,
            outputs,
            signers,
        },
    ))
}

/// One block of the chain: one line of the log.
#[derive(Debug)]
struct Block {
    /// The block's slot, never below that of the block before it.
    slot: Slot,
    hash: Hash32,
    /// The line's transaction, if it has one that took effect. Boxed: most
    /// of what a block would otherwise take is room for a transaction, and
    /// a line of one byte is a block too.
    tx: Option<Box<Placed>>,
}

/// A transaction that took effect.
#[derive(Debug)]
struct Placed {
    tx_hash: Hash32,
    tx: DevnetTx,
    /// The payment credentials of the outputs the transaction spent, as far
    /// as earlier transactions created them.
    spent_at: BTreeSet<Hash28>,
}

/// What the lines read so far make.
#[derive(Debug, Default)]
struct Ledger {
    /// The blocks, the one at height `n` at index `n − 1`.
    blocks: Vec<Block>,
    /// Every output a transaction that took effect has spent.
    spent: BTreeSet<OutputRef>,
    /// Every output a transaction that took effect has created, with its
    /// payment credential.
    created: BTreeMap<OutputRef, Hash28>,
    /// The identifier of every transaction that took effect.
    applied: BTreeSet<Hash32>,
}

/// The chain before any line.
const START: BlockRef = BlockRef {
    height: 0,
    slot: Slot(0),
    hash: [0; 32],
};

impl Ledger {
    /// The tip: the last block, or the chain before any line.
    fn tip(&self) -> BlockRef {
        self.block_ref(count(self.blocks.len())).unwrap_or(START)
    }

    /// The block at `height`, if the chain has one.
    fn block(&self, height: u64) -> Option<&Block> {
        let index = usize::try_from(height.checked_sub(1)?).ok()?;
        self.blocks.get(index)
    }

    /// The block at `height` as a source names it. Height 0 is the chain
    /// before any line.
    fn block_ref(&self, height: u64) -> Option<BlockRef> {
        if height == 0 {
            return Some(START);
        }
        self.block(height).map(|block| BlockRef {
            height,
            slot: block.slot,
            hash: block.hash,
        })
    }

    /// Adds the block of the next line: `hash` is the block's hash and
    /// `record` what the line reads as, `None` for a line that is not a
    /// record.
    fn push(&mut self, hash: Hash32, record: Option<Record>) {
        let parent = self.tip().slot;
        let slot = record
            .as_ref()
            .map_or(parent, |record| record.slot().max(parent));
        let tx = match record {
            Some(Record::Tx { tx_hash, tx, .. }) if self.takes_effect(&tx_hash, &tx) => {
                Some(Box::new(self.place(tx_hash, tx)))
            }
            _ => None,
        };
        self.blocks.push(Block { slot, hash, tx });
    }

    /// Whether `tx`, stated to have the identifier `tx_hash`, takes effect
    /// on the chain as it stands.
    fn takes_effect(&self, tx_hash: &Hash32, tx: &DevnetTx) -> bool {
        devnet_tx_hash(tx) == *tx_hash
            && !self.applied.contains(tx_hash)
            && tx.inputs.iter().all(|input| !self.spent.contains(input))
    }

    /// Records what `tx`, which takes effect, spends and creates.
    fn place(&mut self, tx_hash: Hash32, tx: DevnetTx) -> Placed {
        self.applied.insert(tx_hash);
        let mut spent_at = BTreeSet::new();
        for input in &tx.inputs {
            self.spent.insert(*input);
            // An output is spent where it was created. One created later
            // under the same reference is not the one this spent.
            if let Some(payment) = self.created.get(input) {
                spent_at.insert(*payment);
            }
        }
        for (output, index) in tx.outputs.iter().zip(0_u32..) {
            let reference = OutputRef {
                tx_id: tx_hash,
                index,
            };
            self.created.insert(reference, output.payment);
        }
        Placed {
            tx_hash,
            tx,
            spent_at,
        }
    }

    /// The transactions that took effect in the blocks above `after` up to
    /// `upto` and touch one of `watched`, each reduced to the outputs that
    /// pay to one of them.
    fn transactions(&self, watched: &BTreeSet<Hash28>, after: u64, upto: u64) -> Vec<ChainTx> {
        let skip = usize::try_from(after).unwrap_or(usize::MAX);
        let take = usize::try_from(upto.saturating_sub(after)).unwrap_or(usize::MAX);
        let blocks = self.blocks.iter().zip(1_u64..).skip(skip).take(take);

        let mut found = Vec::new();
        for (block, height) in blocks {
            let Some(placed) = &block.tx else {
                continue;
            };
            let outputs: Vec<TxOutput> = placed
                .tx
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
            if outputs.is_empty() && placed.spent_at.is_disjoint(watched) {
                continue;
            }
            found.push(ChainTx {
                position: TxPosition {
                    height,
                    tx_index: 0,
                },
                slot: block.slot,
                tx_hash: placed.tx_hash,
                inputs: placed.tx.inputs.clone(),
                outputs,
                required_signers: placed.tx.signers.clone(),
            });
        }
        found
    }
}

/// What the next reading of the log found.
#[derive(Debug, Eq, PartialEq)]
enum Next {
    /// A whole line.
    Line {
        /// The hash of the block the line is.
        hash: Hash32,
        /// The line without its `"\n"`, or `None` if it is longer than
        /// [`MAX_LINE_LEN`].
        content: Option<Vec<u8>>,
        /// How many bytes of the file the line takes, its `"\n"` counted.
        length: u64,
    },
    /// The end of the file. `unfinished` if bytes follow the last `"\n"`.
    End { unfinished: bool },
}

/// Reads the next line of the log, the block before which has the hash
/// `parent`. The line is hashed as it is read and kept only up to its
/// limit, so a line of any length takes the memory of the limit.
fn next_line(reader: &mut impl BufRead, parent: &Hash32) -> io::Result<Next> {
    let mut hash = Sha256::new();
    hash.update(parent);
    let mut content = Some(Vec::new());
    let mut length: u64 = 0;
    loop {
        let buffer = match reader.fill_buf() {
            Ok(buffer) => buffer,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if buffer.is_empty() {
            return Ok(Next::End {
                unfinished: length > 0,
            });
        }
        let end = buffer.iter().position(|byte| *byte == b'\n');
        let part = &buffer[..end.unwrap_or(buffer.len())];
        hash.update(part);
        if let Some(kept) = &mut content {
            if kept.len().saturating_add(part.len()) > MAX_LINE_LEN {
                content = None;
            } else {
                kept.extend_from_slice(part);
            }
        }
        let taken = part.len().saturating_add(usize::from(end.is_some()));
        reader.consume(taken);
        length = length.saturating_add(count(taken));
        if end.is_some() {
            return Ok(Next::Line {
                hash: hash.finalize().into(),
                content,
                length,
            });
        }
    }
}

/// How long a writer waits for the lock.
#[derive(Clone, Copy, Debug)]
struct LockTiming {
    /// How long a writer waits before it tries again.
    retry: Duration,
    /// After how long a writer gives up.
    give_up: Duration,
    /// How old a lock file is when it is taken for left behind.
    stale: Duration,
}

const LOCK_TIMING: LockTiming = LockTiming {
    retry: Duration::from_millis(10),
    give_up: Duration::from_secs(5),
    stale: Duration::from_secs(10),
};

/// The time the lock goes by. A chain is opened with the operating
/// system's ([`OsLockClock`]); a test gives its own, so that no outcome
/// of a test rests on how long anything took.
trait LockClock: Send + Sync + 'static {
    /// The time a lock file's modification time is compared with.
    fn now(&self) -> SystemTime;

    /// A time that never goes back, counted from a moment of the clock's
    /// choosing. How long a writer has waited is the difference of two
    /// readings.
    fn monotonic(&self) -> Duration;

    /// Waits for `time`.
    fn pause(&self, time: Duration);
}

/// The operating system's clock, and waiting in real time.
struct OsLockClock {
    /// When the chain was opened.
    origin: Instant,
}

impl LockClock for OsLockClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn monotonic(&self) -> Duration {
        self.origin.elapsed()
    }

    fn pause(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// Counts what this process has named, so that no two names are the same.
static NAMED: AtomicU64 = AtomicU64::new(0);

/// A name no other writer on this machine has at the same time: the
/// process and a count within it.
fn own_name() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        NAMED.fetch_add(1, Ordering::Relaxed)
    )
}

/// Whether the file at `path` was last written at least `stale` ago. A
/// file that is gone, or whose time cannot be read or lies in the future,
/// is not taken for left behind.
fn left_behind(path: &Path, stale: Duration, clock: &dyn LockClock) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|written| clock.now().duration_since(written).ok())
        .is_some_and(|age| age >= stale)
}

/// Creates the file at `path`, which fails while there is one. `None` if
/// there is one.
fn create_new(path: &Path) -> Result<Option<File>, ChainError> {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(at(path, &error)),
    }
}

/// Removes the file at `path`. That it is gone already is no error.
fn remove(path: &Path) -> Result<(), ChainError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(at(path, &error)),
    }
}

/// The lock, held. Dropping it removes the lock file, if that is still
/// the one this writer made.
struct Lock {
    path: PathBuf,
    /// What this writer wrote into its lock file, and no other writer
    /// into theirs.
    token: String,
}

impl Lock {
    /// Takes the lock of the devnet in `dir`, waiting for a writer that
    /// holds it and removing a lock file that was left behind.
    fn take(dir: &Path, timing: LockTiming, clock: &dyn LockClock) -> Result<Self, ChainError> {
        let path = dir.join(LOCK_FILE);
        let breaking = dir.join(BREAK_FILE);
        let started = clock.monotonic();
        loop {
            if let Some(lock) = Self::create(&path, clock)? {
                return Ok(lock);
            }
            if clock.monotonic().saturating_sub(started) >= timing.give_up {
                return Err(Self::not_taken(&path, &breaking, timing, clock));
            }
            if left_behind(&path, timing.stale, clock)
                && Self::remove_left_behind(&path, &breaking, timing, clock)?
            {
                // The lock is taken like any other, at once: whoever
                // creates the file first has it.
                continue;
            }
            clock.pause(timing.retry);
        }
    }

    /// Creates the lock file with a token of this writer's in it. `None`
    /// while there is a lock file.
    fn create(path: &Path, clock: &dyn LockClock) -> Result<Option<Self>, ChainError> {
        let Some(mut file) = create_new(path)? else {
            return Ok(None);
        };
        let written = clock
            .now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let token = format!("{}-{written}", own_name());
        if let Err(error) = file.write_all(token.as_bytes()) {
            // The file was made here a moment ago: it is this writer's
            // to remove.
            let _ = fs::remove_file(path);
            return Err(at(path, &error));
        }
        Ok(Some(Self {
            path: path.to_path_buf(),
            token,
        }))
    }

    /// Removes the lock file at `path` if it was left behind, holding the
    /// file at `breaking` meanwhile, which only one writer creates at a
    /// time. Returns `false`, with nothing done, if another writer holds
    /// that file.
    ///
    /// The lock's age is looked at again once the file is held: a writer
    /// that saw a lock left behind may come here after another writer
    /// removed that lock and took a new one, which is not to be removed.
    fn remove_left_behind(
        path: &Path,
        breaking: &Path,
        timing: LockTiming,
        clock: &dyn LockClock,
    ) -> Result<bool, ChainError> {
        if create_new(breaking)?.is_none() {
            return Ok(false);
        }
        let removed = if left_behind(path, timing.stale, clock) {
            remove(path)
        } else {
            Ok(())
        };
        // Let go whether or not the lock could be removed.
        let let_go = remove(breaking);
        removed.and(let_go).map(|()| true)
    }

    /// Why a writer that gave up has no lock.
    fn not_taken(
        path: &Path,
        breaking: &Path,
        timing: LockTiming,
        clock: &dyn LockClock,
    ) -> ChainError {
        let left = |file: &Path| left_behind(file, timing.stale, clock);
        ChainError::Unavailable(if left(path) && left(breaking) {
            format!(
                "a writer that is gone left {} behind, and no writer removes it; \
                 once it is removed by hand, the next writer removes {}",
                breaking.display(),
                path.display()
            )
        } else {
            format!("another writer holds {}", path.display())
        })
    }

    /// Whether the lock file is still the one this writer made.
    fn is_own(&self) -> bool {
        let mut found = Vec::new();
        File::open(&self.path)
            .and_then(|file| file.take(MAX_TOKEN_LEN).read_to_end(&mut found))
            .is_ok_and(|_| found == self.token.as_bytes())
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // A writer held up for so long that its lock was taken for left
        // behind finds no file, or another writer's: neither is its to
        // remove.
        if self.is_own() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// An I/O error with the file it is about.
fn at(path: &Path, error: &io::Error) -> ChainError {
    ChainError::Io(io::Error::new(
        error.kind(),
        format!("{}: {error}", path.display()),
    ))
}

/// A refusal to write what the caller gave.
fn refused(why: impl fmt::Display) -> ChainError {
    ChainError::Io(io::Error::new(io::ErrorKind::InvalidInput, why.to_string()))
}

/// `genesis.toml`.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GenesisFile {
    format: u64,
    system_start_unix_ms: u64,
    slot_length_ms: u64,
}

/// Reads `genesis.toml` in `dir` into the anchor it states and the slot
/// clock of that anchor.
fn read_genesis(dir: &Path) -> Result<(ClockAnchor, SlotClock), ChainError> {
    let path = dir.join(GENESIS_FILE);
    let unreadable = |why: String| ChainError::Malformed(format!("{}: {why}", path.display()));

    let file = File::open(&path).map_err(|error| at(&path, &error))?;
    let mut bytes = Vec::new();
    file.take(MAX_GENESIS_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| at(&path, &error))?;
    if count(bytes.len()) > MAX_GENESIS_LEN {
        return Err(unreadable(format!("longer than {MAX_GENESIS_LEN} bytes")));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| unreadable("not text".to_owned()))?;
    let genesis: GenesisFile =
        toml::from_str(text).map_err(|error| unreadable(error.message().to_owned()))?;
    if genesis.format != GENESIS_FORMAT {
        return Err(unreadable(format!(
            "format {} is not format {GENESIS_FORMAT}",
            genesis.format
        )));
    }
    let anchor = ClockAnchor {
        slot: Slot(0),
        unix_ms: genesis.system_start_unix_ms,
        slot_length_ms: genesis.slot_length_ms,
    };
    let slots = SlotClock::new(anchor).map_err(|error| unreadable(error.to_string()))?;
    Ok((anchor, slots))
}

/// A devnet's chain, read from its directory and appended to. See the
/// [module documentation](self).
pub struct DevnetChain {
    dir: PathBuf,
    /// Slot 0 at the genesis's start, with the genesis's slot length.
    anchor: ClockAnchor,
    slots: SlotClock,
    /// Says which slot a writer is in.
    clock: Arc<dyn WallClock>,
    durability: Durability,
    lock_timing: LockTiming,
    lock_clock: Arc<dyn LockClock>,
    /// How many bytes of the log the ledger holds the lines of. The file
    /// has a `"\n"` just before this offset, or the offset is 0.
    offset: u64,
    ledger: Ledger,
}

impl DevnetChain {
    /// Makes `dir` a devnet with no block: creates the directory if it is
    /// not there, writes `genesis.toml` and an empty `chain.log`.
    ///
    /// Refused, with neither file written, if the directory already has a
    /// `genesis.toml` or a `chain.log`, or if the genesis has slots of no
    /// length or a number a TOML file cannot hold. A devnet that is there
    /// is left as it is.
    ///
    /// The genesis is written and flushed under another name, the log is
    /// created, and only then is the genesis given its name: a directory
    /// has a `genesis.toml` only whole and only with its log, and the
    /// devnet is made by whichever call created the log. A call that
    /// fails on the way removes what it created, so that a later one finds
    /// the directory as this one did. A process that is stopped between
    /// creating the log and naming the genesis leaves an empty `chain.log`
    /// and a `genesis.toml.*.new`, which are removed by hand.
    pub fn init(dir: &Path, genesis: &DevnetGenesis) -> Result<(), ChainError> {
        if genesis.slot_length_ms == 0 {
            return Err(refused("a slot lasts at least one millisecond"));
        }
        let file = GenesisFile {
            format: GENESIS_FORMAT,
            system_start_unix_ms: genesis.system_start_unix_ms,
            slot_length_ms: genesis.slot_length_ms,
        };
        let text = toml::to_string(&file)
            .map_err(|error| refused(format!("the genesis cannot be written: {error}")))?;

        fs::create_dir_all(dir).map_err(|error| at(dir, &error))?;
        let log = dir.join(LOG_FILE);
        let path = dir.join(GENESIS_FILE);
        // A log that is there is refused where the log is created.
        if path.try_exists().map_err(|error| at(&path, &error))? {
            return Err(at(&path, &io::Error::from(io::ErrorKind::AlreadyExists)));
        }

        let unnamed = dir.join(format!("{GENESIS_FILE}.{}.new", own_name()));
        let made = Self::write_whole(&unnamed, text.as_bytes()).and_then(|()| {
            // Of several calls at once, one creates the log, and only that
            // one goes on to name its genesis.
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&log)
                .map_err(|error| at(&log, &error))?;
            fs::rename(&unnamed, &path).map_err(|error| {
                // The log was created here and nothing has been written
                // to it: no genesis says there is a devnet to write to.
                let _ = fs::remove_file(&log);
                at(&path, &error)
            })
        });
        if made.is_err() {
            // The name is this call's own: what is there was created
            // here.
            let _ = fs::remove_file(&unnamed);
        }
        made
    }

    /// Creates the file at `path` with `bytes` in it, flushed to the
    /// disk. Fails if there is such a file.
    fn write_whole(path: &Path, bytes: &[u8]) -> Result<(), ChainError> {
        let mut created = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| at(path, &error))?;
        created
            .write_all(bytes)
            .and_then(|()| created.sync_all())
            .map_err(|error| at(path, &error))
    }

    /// Opens the devnet in `dir` and reads its log.
    ///
    /// `clock` says which slot this process is in when it appends: a
    /// submitted transaction and a tick carry that slot. `durability` says
    /// whether an append is flushed to the disk.
    pub fn open(
        dir: &Path,
        clock: Arc<dyn WallClock>,
        durability: Durability,
    ) -> Result<Self, ChainError> {
        let (anchor, slots) = read_genesis(dir)?;
        let mut chain = Self {
            dir: dir.to_path_buf(),
            anchor,
            slots,
            clock,
            durability,
            lock_timing: LOCK_TIMING,
            lock_clock: Arc::new(OsLockClock {
                origin: Instant::now(),
            }),
            offset: 0,
            ledger: Ledger::default(),
        };
        chain.refresh()?;
        Ok(chain)
    }

    /// Appends `tx` as a record at the slot this process's clock reads,
    /// and returns the height of its line.
    ///
    /// The transaction is written whether or not it will take effect:
    /// [`took_effect`](Self::took_effect) says which. A transaction whose
    /// record is no line a reader accepts (it is too long, or one of its
    /// datums is) is refused and nothing is written.
    pub fn submit(&mut self, tx: DevnetTx) -> Result<u64, ChainError> {
        let record = Record::of(self.wall_slot(), tx);
        self.append(&record)
    }

    /// Takes the chain's lock and holds it until the [`Held`] is dropped:
    /// no writer that keeps to the lock appends meanwhile, so what is read
    /// through the [`Held`] stays the tip until it appends. One operator's
    /// read, build and append is so one step among other writers'.
    ///
    /// Appending through this chain itself while it is held waits for the
    /// lock the [`Held`] has, and gives up.
    pub fn hold(&mut self) -> Result<Held<'_>, ChainError> {
        let lock = self.lock()?;
        self.refresh()?;
        Ok(Held {
            chain: self,
            _lock: lock,
        })
    }

    /// Whether the line at `height` is a transaction that took effect. A
    /// tick, a line that is no record and a transaction that was skipped
    /// did not, and neither did the chain before any line. A height above
    /// the tip is refused.
    pub fn took_effect(&mut self, height: u64) -> Result<bool, ChainError> {
        self.refresh()?;
        if height == 0 {
            return Ok(false);
        }
        self.ledger
            .block(height)
            .map(|block| block.tx.is_some())
            .ok_or_else(|| no_block(height))
    }

    /// The slot this process's clock reads.
    fn wall_slot(&self) -> Slot {
        self.slots.slot_at(self.clock.now_unix_ms())
    }

    /// Reads the lines the log has gained since it was last read. Returns
    /// whether the file ends in an unfinished line.
    fn refresh(&mut self) -> Result<bool, ChainError> {
        let path = self.dir.join(LOG_FILE);
        let mut file = File::open(&path).map_err(|error| at(&path, &error))?;
        let length = file.metadata().map_err(|error| at(&path, &error))?.len();
        if length < self.offset {
            return Err(ChainError::Malformed(format!(
                "{} has {length} bytes and had {} when it was last read; \
                 a chain's log only grows",
                path.display(),
                self.offset
            )));
        }
        file.seek(SeekFrom::Start(self.offset))
            .map_err(|error| at(&path, &error))?;
        let mut reader = BufReader::with_capacity(READ_BUFFER, file);
        loop {
            let parent = self.ledger.tip().hash;
            match next_line(&mut reader, &parent).map_err(|error| at(&path, &error))? {
                Next::Line {
                    hash,
                    content,
                    length,
                } => {
                    let record = content.and_then(|line| Record::read(&line).ok());
                    self.ledger.push(hash, record);
                    self.offset = self.offset.saturating_add(length);
                }
                Next::End { unfinished } => return Ok(unfinished),
            }
        }
    }

    /// Appends the line of `record` under the lock and returns its
    /// height.
    fn append(&mut self, record: &Record) -> Result<u64, ChainError> {
        let line = record.line();
        if let Err(why) = Record::read(line.as_bytes()) {
            return Err(refused(format!("the record was not written: {why}")));
        }
        let _lock = self.lock()?;
        let unfinished = self.refresh()?;
        self.write(&line, unfinished)
    }

    fn lock(&self) -> Result<Lock, ChainError> {
        Lock::take(&self.dir, self.lock_timing, self.lock_clock.as_ref())
    }

    /// Writes `line` and its `"\n"` at the end of the log in one write,
    /// after a `"\n"` that ends the file's last line if that is
    /// `unfinished`. The caller holds the lock and has read the log to its
    /// end. Returns the height of the line.
    fn write(&mut self, line: &str, unfinished: bool) -> Result<u64, ChainError> {
        let mut bytes = Vec::with_capacity(line.len().saturating_add(2));
        if unfinished {
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');

        // The log is not created here: a devnet whose log is away is not
        // given a new one.
        let path = self.dir.join(LOG_FILE);
        let mut log = OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|error| at(&path, &error))?;
        log.write_all(&bytes).map_err(|error| at(&path, &error))?;
        if self.durability == Durability::Sync {
            log.sync_data().map_err(|error| at(&path, &error))?;
        }
        let ended = u64::from(unfinished);
        Ok(self
            .ledger
            .tip()
            .height
            .saturating_add(ended)
            .saturating_add(1))
    }

    /// Other waiting times for the lock.
    #[cfg(test)]
    fn with_lock_timing(mut self, timing: LockTiming) -> Self {
        self.lock_timing = timing;
        self
    }

    /// Another clock for the lock: a test's, on which time passes as the
    /// test says.
    #[cfg(test)]
    fn with_lock_clock(mut self, clock: Arc<dyn LockClock>) -> Self {
        self.lock_clock = clock;
        self
    }
}

/// A [`DevnetChain`] whose lock this writer holds ([`DevnetChain::hold`]).
pub struct Held<'a> {
    chain: &'a mut DevnetChain,
    _lock: Lock,
}

impl Held<'_> {
    /// The chain, to read. Appending through it waits for the lock this
    /// holds, and gives up: append with [`submit_at`](Self::submit_at).
    pub fn chain(&mut self) -> &mut DevnetChain {
        self.chain
    }

    /// Appends `tx` as a record at `slot`, or at the slot of the last
    /// block if that is later (rule 3), and returns the height of its
    /// line. As [`DevnetChain::submit`] otherwise.
    pub fn submit_at(&mut self, slot: Slot, tx: DevnetTx) -> Result<u64, ChainError> {
        let line = Record::of(slot, tx).line();
        if let Err(why) = Record::read(line.as_bytes()) {
            return Err(refused(format!("the record was not written: {why}")));
        }
        let unfinished = self.chain.refresh()?;
        self.chain.write(&line, unfinished)
    }
}

fn no_block(height: u64) -> ChainError {
    ChainError::Unavailable(format!("the chain has no block at height {height}"))
}

impl ChainSource for DevnetChain {
    fn network(&self) -> NetworkKind {
        NetworkKind::Devnet
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        Ok(self.anchor)
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        self.refresh()?;
        Ok(self.ledger.tip())
    }

    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError> {
        self.refresh()?;
        self.ledger
            .block_ref(height)
            .ok_or_else(|| no_block(height))
    }

    /// An `upto` above the tip is refused: the answer would otherwise read
    /// as if the chain had those blocks and nothing was in them.
    fn transactions(
        &mut self,
        watched: &[Hash28],
        after: u64,
        upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        self.refresh()?;
        if upto > self.ledger.tip().height {
            return Err(no_block(upto));
        }
        let watched: BTreeSet<Hash28> = watched.iter().copied().collect();
        Ok(self.ledger.transactions(&watched, after, upto))
    }

    /// Appends a tick at the slot this process's clock reads, if that slot
    /// is after `slot` and the chain has no block after `slot` yet.
    /// Whether it has is looked at again under the lock, so of several
    /// processes asked at once one appends.
    fn ensure_block_after(&mut self, slot: Slot) -> Result<(), ChainError> {
        self.refresh()?;
        let now = self.wall_slot();
        if self.ledger.tip().slot > slot || now <= slot {
            return Ok(());
        }
        let _lock = self.lock()?;
        let unfinished = self.refresh()?;
        if self.ledger.tip().slot > slot {
            return Ok(());
        }
        self.write(&Record::Tick { slot: now }.line(), unfinished)?;
        Ok(())
    }
}

impl fmt::Debug for DevnetChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevnetChain")
            .field("dir", &self.dir)
            .field("anchor", &self.anchor)
            .field("durability", &self.durability)
            .field("tip", &self.ledger.tip())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufReader, Write};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Barrier, Mutex};
    use std::time::{Duration, Instant, SystemTime};

    use proptest::prelude::*;
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    use super::{
        count, devnet_tx_hash, left_behind, next_line, DevnetChain, DevnetGenesis, DevnetOutput,
        DevnetTx, Durability, Lock, LockClock, LockTiming, Next, NotARecord, OsLockClock, Record,
        LOCK_TIMING, MAX_DATUM_LEN, MAX_LINE_LEN,
    };
    use crate::chain::{
        encode_node, encode_parameters, encode_topic, Authority, BeaconSource, BlockRef,
        ChainError, ChainSource, ChainTx, ClockAnchor, Credential, DatumPolicy, DeploymentConfig,
        Hash28, Hash32, MemoryChain, MemoryOutput, MemoryTx, NetworkKind, NodeDatum,
        NodeEntryState, OutputRef, ParametersDatum, RegistryIndex, RegistryRules, RegistryView,
        Slot, Token, TopicDatum, TopicEntryState, TxOutput, TxPosition, ViewError,
    };
    use crate::cip::topic_id;
    use crate::epoch::{EpochIndex, ManualClock};

    // ---- the devnet of the tests ----

    const START_MS: u64 = 1_796_342_400_000;
    const SLOT_MS: u64 = 1000;
    const GENESIS: DevnetGenesis = DevnetGenesis {
        system_start_unix_ms: START_MS,
        slot_length_ms: SLOT_MS,
    };

    /// The chain before any line.
    const START: BlockRef = BlockRef {
        height: 0,
        slot: Slot(0),
        hash: [0; 32],
    };

    /// Two credentials the tests watch and one they do not.
    const WATCHED: Hash28 = [0xaa; 28];
    const ALSO_WATCHED: Hash28 = [0xbb; 28];
    const ELSEWHERE: Hash28 = [0xee; 28];
    const ALICE: Hash28 = [0xa1; 28];

    /// A new devnet in a directory of its own.
    fn devnet() -> TempDir {
        let dir = tempfile::tempdir().expect("a temporary directory");
        DevnetChain::init(dir.path(), &GENESIS).expect("a new devnet");
        dir
    }

    /// A clock that reads the beginning of `slot`.
    fn clock_at(slot: u64) -> Arc<ManualClock> {
        Arc::new(ManualClock::new(START_MS + slot * SLOT_MS))
    }

    /// The devnet in `dir`, opened by a process whose clock reads `slot`.
    fn open_at(dir: &Path, slot: u64) -> DevnetChain {
        DevnetChain::open(dir, clock_at(slot), Durability::NoSync).expect("the devnet opens")
    }

    fn open(dir: &Path) -> DevnetChain {
        open_at(dir, 0)
    }

    /// Appends `bytes` to the log as they are, with no lock and no `"\n"`.
    fn write_raw(dir: &Path, bytes: &[u8]) {
        OpenOptions::new()
            .append(true)
            .open(dir.join("chain.log"))
            .and_then(|mut log| log.write_all(bytes))
            .expect("the log is written");
    }

    /// Appends each of `lines` to the log with its `"\n"`.
    fn write_lines(dir: &Path, lines: &[&str]) {
        for line in lines {
            write_raw(dir, format!("{line}\n").as_bytes());
        }
    }

    fn log_of(dir: &Path) -> String {
        fs::read_to_string(dir.join("chain.log")).expect("the log is read")
    }

    fn has_lock(dir: &Path) -> bool {
        dir.join("chain.lock").exists()
    }

    /// The names of what is in `dir`, in order.
    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("the directory is read")
            .map(|entry| {
                let name = entry.expect("an entry").file_name();
                name.to_string_lossy().into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// The rule for a block's hash, written here a second time.
    fn block_hash(parent: &Hash32, line: &[u8]) -> Hash32 {
        let mut hash = Sha256::new();
        hash.update(parent);
        hash.update(line);
        hash.finalize().into()
    }

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().expect("test vector has its length")
    }

    fn out(tx: u8, index: u32) -> OutputRef {
        OutputRef {
            tx_id: [tx; 32],
            index,
        }
    }

    fn pays(payment: Hash28, lovelace: u64) -> DevnetOutput {
        DevnetOutput {
            payment,
            lovelace,
            tokens: Vec::new(),
            inline_datum: None,
        }
    }

    fn tx(inputs: &[OutputRef], outputs: Vec<DevnetOutput>) -> DevnetTx {
        DevnetTx {
            inputs: inputs.to_vec(),
            outputs,
            signers: Vec::new(),
        }
    }

    /// A transaction with no input that pays `lovelace` to the watched
    /// credential. Two of them with different amounts are two transactions.
    fn gift(lovelace: u64) -> DevnetTx {
        tx(&[], vec![pays(WATCHED, lovelace)])
    }

    fn tick(slot: u64) -> Record {
        Record::Tick { slot: Slot(slot) }
    }

    /// Every transaction of the whole chain that touches one of `watched`.
    fn all(chain: &mut DevnetChain, watched: &[Hash28]) -> Vec<ChainTx> {
        let tip = chain.tip().expect("a tip").height;
        chain
            .transactions(watched, 0, tip)
            .expect("the range ends at the tip")
    }

    fn hashes(txs: &[ChainTx]) -> Vec<Hash32> {
        txs.iter().map(|tx| tx.tx_hash).collect()
    }

    /// The slots of the blocks from height 1 to the tip.
    fn slots(chain: &mut DevnetChain) -> Vec<u64> {
        let tip = chain.tip().expect("a tip").height;
        (1..=tip)
            .map(|height| chain.block_at(height).expect("a block").slot.0)
            .collect()
    }

    /// Which of the blocks from height 1 to the tip have a transaction
    /// that took effect.
    fn effects(chain: &mut DevnetChain) -> Vec<bool> {
        let tip = chain.tip().expect("a tip").height;
        (1..=tip)
            .map(|height| chain.took_effect(height).expect("a block"))
            .collect()
    }

    fn is_unavailable<T: std::fmt::Debug>(answer: &Result<T, ChainError>) -> bool {
        matches!(answer, Err(ChainError::Unavailable(_)))
    }

    fn is_malformed<T: std::fmt::Debug>(answer: &Result<T, ChainError>) -> bool {
        matches!(answer, Err(ChainError::Malformed(_)))
    }

    /// Whether `answer` is a storage error of `kind`.
    fn is_io<T: std::fmt::Debug>(answer: &Result<T, ChainError>, kind: io::ErrorKind) -> bool {
        matches!(answer, Err(ChainError::Io(error)) if error.kind() == kind)
    }

    // ---- the pinned vectors ----

    /// The design's vector: a tick at slot 42 as the first line.
    const TICK_LINE: &str = "830101182a";
    const TICK_BLOCK_HASH: &str =
        "5bb97d53bcc1c7f8e43f63919ca1d49a81db5afc6ccb27a65d7413684ea1e02e";

    /// A transaction with every part a record has: two inputs, the second
    /// with an index of two bytes; an output with a token and a datum and
    /// one with neither; one signer.
    fn vector_tx() -> DevnetTx {
        DevnetTx {
            inputs: vec![
                OutputRef {
                    tx_id: [0x11; 32],
                    index: 0,
                },
                OutputRef {
                    tx_id: [0x22; 32],
                    index: 258,
                },
            ],
            outputs: vec![
                DevnetOutput {
                    payment: [0xaa; 28],
                    lovelace: 2_000_000,
                    tokens: vec![Token {
                        policy: [0xcc; 28],
                        name: b"params".to_vec(),
                        quantity: 1,
                    }],
                    inline_datum: Some(vec![0xd8, 0x79, 0x80]),
                },
                DevnetOutput {
                    payment: [0xbb; 28],
                    lovelace: 0,
                    tokens: Vec::new(),
                    inline_datum: None,
                },
            ],
            signers: vec![[0xdd; 28]],
        }
    }

    /// The CBOR of the vector's inputs, outputs and signers, item by item.
    const VECTOR_PARTS: [&str; 11] = [
        // the inputs: an array of two
        "82",
        "8258201111111111111111111111111111111111111111111111111111111111111111\
         00",
        "8258202222222222222222222222222222222222222222222222222222222222222222\
         190102",
        // the outputs: an array of two
        "82",
        // index 0, the credential, 2,000,000 lovelace
        "8500581caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1a001e8480",
        // one token: the policy, the name "params", one of it
        "8183581ccccccccccccccccccccccccccccccccccccccccccccccccccccccccc46706172616d7301",
        // the datum, a byte string of three bytes
        "43d87980",
        // index 1, the credential, no lovelace, no token, no datum
        "8501581cbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb00",
        "80f6",
        // the signers: an array of one
        "81",
        "581cdddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    ];
    /// SHA-256 over `LP("pubsub/devnet/tx/v1")` and an array of three with
    /// those parts, computed outside the crate.
    const VECTOR_TX_HASH: &str = "7c6b5e516b08fc2bdf615d1df6a56a9057fc7aebd275210b6d7bc350ea3fd2a9";
    /// The hash of the block the vector's record at slot 1000 is as the
    /// first line, computed outside the crate.
    const VECTOR_BLOCK_HASH: &str =
        "5a09e3f8abec72c0be87c234c2633c23f822683d4f37f5dfd23060d2e6302bc9";
    /// The identifier of a transaction with no input, output or signer:
    /// SHA-256 over the tag and `83 80 80 80`.
    const EMPTY_TX_HASH: &str = "258de03b78f5921ddab10dbd0a6fb618183244174be4ea80a23c8f197cbaebb6";

    /// The line of the vector's record at slot 1000 with `parts` for its
    /// inputs, outputs and signers, stating the vector's identifier.
    fn vector_line_with(parts: &[&str]) -> String {
        // An array of four: 1, 0, the slot 1000, and the transaction, an
        // array of four that begins with the identifier.
        format!("8401001903e8845820{VECTOR_TX_HASH}{}", parts.concat())
    }

    fn vector_line() -> String {
        vector_line_with(&VECTOR_PARTS)
    }

    #[test]
    fn a_tick_s_line_is_the_design_s_vector() {
        assert_eq!(tick(42).line(), TICK_LINE);
        assert_eq!(Record::read(TICK_LINE.as_bytes()), Ok(tick(42)));
    }

    #[test]
    fn the_first_block_s_hash_is_the_design_s_vector() {
        let dir = devnet();
        write_lines(dir.path(), &[TICK_LINE]);
        let block = BlockRef {
            height: 1,
            slot: Slot(42),
            hash: array(TICK_BLOCK_HASH),
        };
        let mut chain = open(dir.path());
        assert_eq!(chain.tip().expect("a tip"), block);
        assert_eq!(chain.block_at(1).expect("the block"), block);
        // The vector is SHA-256 over 32 zero bytes and the line's ten
        // characters.
        assert_eq!(block_hash(&[0; 32], TICK_LINE.as_bytes()), block.hash);
    }

    #[test]
    fn a_transaction_s_identifier_is_the_pinned_vector() {
        // The preimage written out here: the tag with its four-byte
        // length, then an array of three.
        let mut preimage = vec![0, 0, 0, 19];
        preimage.extend_from_slice(b"pubsub/devnet/tx/v1");
        preimage.push(0x83);
        preimage.extend_from_slice(&unhex(&VECTOR_PARTS.concat()));
        let expected: Hash32 = Sha256::digest(&preimage).into();
        assert_eq!(hex::encode(expected), VECTOR_TX_HASH);

        assert_eq!(devnet_tx_hash(&vector_tx()), expected);
    }

    #[test]
    fn the_identifier_of_a_transaction_with_nothing_in_it_is_the_pinned_vector() {
        assert_eq!(
            hex::encode(devnet_tx_hash(&tx(&[], Vec::new()))),
            EMPTY_TX_HASH
        );
    }

    #[test]
    fn a_transaction_s_line_is_the_pinned_vector() {
        let record = Record::of(Slot(1000), vector_tx());
        assert_eq!(record.line(), vector_line());
        assert_eq!(Record::read(vector_line().as_bytes()), Ok(record));

        let dir = devnet();
        write_lines(dir.path(), &[&vector_line()]);
        let mut chain = open(dir.path());
        let block = BlockRef {
            height: 1,
            slot: Slot(1000),
            hash: array(VECTOR_BLOCK_HASH),
        };
        assert_eq!(chain.tip().expect("a tip"), block);
        assert!(chain.took_effect(1).expect("the block"));
    }

    /// Each change to the vector's transaction gives another identifier,
    /// and no two of them give the same one.
    #[test]
    fn every_part_of_a_transaction_is_in_its_identifier() {
        type Change = fn(&mut DevnetTx);
        let changes: [(&str, Change); 18] = [
            ("an input's transaction", |tx| tx.inputs[0].tx_id[31] ^= 1),
            ("an input's index", |tx| tx.inputs[0].index = 1),
            ("the inputs' order", |tx| tx.inputs.swap(0, 1)),
            ("an input less", |tx| tx.inputs.truncate(1)),
            ("an output's credential", |tx| tx.outputs[0].payment[0] ^= 1),
            ("an output's lovelace", |tx| tx.outputs[0].lovelace += 1),
            ("a token's policy", |tx| {
                tx.outputs[0].tokens[0].policy[27] ^= 1;
            }),
            ("a token's name", |tx| tx.outputs[0].tokens[0].name[0] ^= 1),
            ("a token's quantity", |tx| {
                tx.outputs[0].tokens[0].quantity = 2;
            }),
            ("a token less", |tx| tx.outputs[0].tokens.clear()),
            ("a datum's content", |tx| {
                tx.outputs[0].inline_datum = Some(vec![0xd8, 0x7a, 0x80]);
            }),
            ("no datum", |tx| tx.outputs[0].inline_datum = None),
            ("a datum of no bytes", |tx| {
                tx.outputs[1].inline_datum = Some(Vec::new());
            }),
            ("the outputs' order", |tx| tx.outputs.swap(0, 1)),
            ("an output less", |tx| tx.outputs.truncate(1)),
            ("a signer", |tx| tx.signers[0][0] ^= 1),
            ("a signer more", |tx| tx.signers.push([0xdd; 28])),
            ("no signer", |tx| tx.signers.clear()),
        ];
        let mut seen = BTreeMap::from([(devnet_tx_hash(&vector_tx()), "the vector")]);
        for (what, change) in changes {
            let mut other = vector_tx();
            change(&mut other);
            let earlier = seen.insert(devnet_tx_hash(&other), what);
            assert_eq!(earlier, None, "{what} has the identifier of another");
        }
    }

    // ---- lines that are records, and lines that are not ----

    fn any_bytes<const N: usize>() -> impl Strategy<Value = [u8; N]> {
        proptest::collection::vec(any::<u8>(), N)
            .prop_map(|bytes| bytes.try_into().expect("as many bytes as asked for"))
    }

    fn any_tx() -> impl Strategy<Value = DevnetTx> {
        let input =
            (any_bytes::<32>(), any::<u32>()).prop_map(|(tx_id, index)| OutputRef { tx_id, index });
        let token = (
            any_bytes::<28>(),
            proptest::collection::vec(any::<u8>(), 0..40),
            any::<u64>(),
        )
            .prop_map(|(policy, name, quantity)| Token {
                policy,
                name,
                quantity,
            });
        let output = (
            any_bytes::<28>(),
            any::<u64>(),
            proptest::collection::vec(token, 0..3),
            proptest::option::of(proptest::collection::vec(any::<u8>(), 0..64)),
        )
            .prop_map(|(payment, lovelace, tokens, inline_datum)| DevnetOutput {
                payment,
                lovelace,
                tokens,
                inline_datum,
            });
        (
            proptest::collection::vec(input, 0..4),
            proptest::collection::vec(output, 0..4),
            proptest::collection::vec(any_bytes::<28>(), 0..3),
        )
            .prop_map(|(inputs, outputs, signers)| DevnetTx {
                inputs,
                outputs,
                signers,
            })
    }

    /// Any record: a tick, a transaction stating its identifier, or one
    /// stating another.
    fn any_record() -> impl Strategy<Value = Record> {
        prop_oneof![
            1 => any::<u64>().prop_map(tick),
            3 => (any::<u64>(), any_tx()).prop_map(|(slot, tx)| Record::of(Slot(slot), tx)),
            1 => (any::<u64>(), any_bytes::<32>(), any_tx()).prop_map(|(slot, tx_hash, tx)| {
                Record::Tx { slot: Slot(slot), tx_hash, tx }
            }),
        ]
    }

    proptest! {
        #[test]
        fn a_record_read_from_its_line_is_the_record(record in any_record()) {
            let line = record.line();
            prop_assert!(line.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
            prop_assert_eq!(Record::read(line.as_bytes()), Ok(record));
        }

        /// No bytes make the reader panic, as a line or as the content of
        /// one, and whatever it reads as a record has that line.
        #[test]
        fn what_reads_as_a_record_has_that_line(
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            for line in [hex::encode(&bytes).into_bytes(), bytes] {
                if let Ok(record) = Record::read(&line) {
                    prop_assert_eq!(record.line().into_bytes(), line);
                }
            }
        }

        /// A line cut short is no record, and a line with one character
        /// changed is no record or the line of another record.
        #[test]
        fn a_changed_line_is_not_the_record(
            record in any_record(),
            at in any::<prop::sample::Index>(),
            digit in 0_usize..16,
        ) {
            let line = record.line().into_bytes();
            let at = at.index(line.len());
            prop_assert!(Record::read(&line[..at]).is_err());

            let mut changed = line.clone();
            changed[at] = b"0123456789abcdef"[digit];
            if changed != line {
                if let Ok(other) = Record::read(&changed) {
                    prop_assert_ne!(&other, &record);
                    prop_assert_eq!(other.line().into_bytes(), changed);
                }
            }
        }
    }

    #[test]
    fn a_record_states_its_transaction_s_identifier() {
        let Record::Tx { slot, tx_hash, tx } = Record::of(Slot(9), vector_tx()) else {
            panic!("a transaction's record");
        };
        assert_eq!(slot, Slot(9));
        assert_eq!(tx_hash, devnet_tx_hash(&vector_tx()));
        assert_eq!(tx, vector_tx());
    }

    #[test]
    fn lines_that_are_not_a_tick() {
        for (line, why) in [
            ("", NotARecord::Malformed),
            // upper case
            ("830101182A", NotARecord::NotCanonical),
            // a digit short, and a letter that is no digit
            ("830101182", NotARecord::NotHex),
            ("830101182g", NotARecord::NotHex),
            (" 830101182a", NotARecord::NotHex),
            ("830101182a\r", NotARecord::NotHex),
            // a byte after the record
            ("830101182a00", NotARecord::Malformed),
            // cut short
            ("83010118", NotARecord::Malformed),
            ("830101", NotARecord::Malformed),
            // an array of indefinite length
            ("9f0101182aff", NotARecord::Malformed),
            // the slot 23 in two bytes, and 42 in three
            ("8301011817", NotARecord::NotCanonical),
            ("83010119002a", NotARecord::NotCanonical),
            // format 2, and a format of two bytes
            ("830201182a", NotARecord::Malformed),
            ("83190101 01182a", NotARecord::NotHex),
            ("8319010101182a", NotARecord::Malformed),
            // a kind that is neither
            ("830102182a", NotARecord::Malformed),
            // a tick with an item more, one that states an item more than
            // it has, and one with no slot
            ("840101182a00", NotARecord::Malformed),
            ("840101182a", NotARecord::Malformed),
            ("820101", NotARecord::Malformed),
            // a transaction's record without its transaction
            ("830100182a", NotARecord::Malformed),
            // a negative slot, and a slot that is text
            ("83010120", NotARecord::Malformed),
            ("8301016131", NotARecord::Malformed),
            // not an array
            ("182a", NotARecord::Malformed),
            // two ticks on one line
            ("830101182a830101182a", NotARecord::Malformed),
        ] {
            assert_eq!(Record::read(line.as_bytes()), Err(why), "{line:?}");
        }
    }

    /// The vector's line with the part at `at` replaced.
    fn vector_line_but(at: usize, part: &str) -> String {
        let mut parts = VECTOR_PARTS.to_vec();
        parts[at] = part;
        vector_line_with(&parts)
    }

    /// Asserts that each line is not the vector's and is refused as given.
    fn assert_refused(cases: Vec<(&str, String, NotARecord)>) {
        for (what, line, why) in cases {
            assert_ne!(line, vector_line(), "{what}: the line is the vector's");
            assert_eq!(Record::read(line.as_bytes()), Err(why), "{what}");
        }
    }

    #[test]
    fn lines_whose_transaction_or_inputs_are_not_a_record_s() {
        let ones = "11".repeat(32);
        assert_refused(vec![
            (
                "an identifier of 31 bytes",
                vector_line().replacen(
                    &format!("5820{VECTOR_TX_HASH}"),
                    &format!("581f{}", &VECTOR_TX_HASH[2..]),
                    1,
                ),
                NotARecord::Malformed,
            ),
            (
                "the identifier in upper case",
                vector_line().replacen(VECTOR_TX_HASH, &VECTOR_TX_HASH.to_uppercase(), 1),
                NotARecord::NotCanonical,
            ),
            (
                "a transaction of five items",
                format!("{}00", vector_line().replacen("845820", "855820", 1)),
                NotARecord::Malformed,
            ),
            (
                "a transaction that states five items and has four",
                vector_line().replacen("845820", "855820", 1),
                NotARecord::Malformed,
            ),
            (
                "a transaction of three items",
                vector_line_with(&VECTOR_PARTS[..9]).replacen("845820", "835820", 1),
                NotARecord::Malformed,
            ),
            (
                "a tick's kind before a transaction",
                vector_line().replacen("840100", "840101", 1),
                NotARecord::Malformed,
            ),
            (
                "an input's transaction of 31 bytes",
                vector_line_but(1, &format!("82581f{}00", "11".repeat(31))),
                NotARecord::Malformed,
            ),
            (
                "an input's index beyond 32 bits",
                vector_line_but(1, &format!("825820{ones}1b0000000100000000")),
                NotARecord::Malformed,
            ),
            (
                "an input of three items",
                vector_line_but(1, &format!("835820{ones}0000")),
                NotARecord::Malformed,
            ),
            (
                "an input's index in two bytes",
                vector_line_but(1, &format!("825820{ones}1800")),
                NotARecord::NotCanonical,
            ),
        ]);
    }

    #[test]
    fn lines_whose_outputs_or_signers_are_not_a_record_s() {
        let (aa, bb, cc) = ("aa".repeat(28), "bb".repeat(28), "cc".repeat(28));
        let malformed = |what: &'static str, at: usize, part: &str| {
            (what, vector_line_but(at, part), NotARecord::Malformed)
        };
        assert_refused(vec![
            malformed(
                "the first output numbered 1",
                4,
                &format!("8501581c{aa}1a001e8480"),
            ),
            malformed(
                "the second output numbered 2",
                7,
                &format!("8502581c{bb}00"),
            ),
            malformed(
                "a credential of 27 bytes",
                7,
                &format!("8501581b{}00", "bb".repeat(27)),
            ),
            (
                "lovelace in nine bytes",
                vector_line_but(4, &format!("8500581c{aa}1b00000000001e8480")),
                NotARecord::NotCanonical,
            ),
            malformed("negative lovelace", 7, &format!("8501581c{bb}20")),
            malformed(
                "a token of two items",
                5,
                &format!("8182581c{cc}46706172616d73"),
            ),
            malformed(
                "a token's name as text",
                5,
                &format!("8183581c{cc}66706172616d7301"),
            ),
            malformed("tokens as a map", 5, &format!("a1581c{cc}01")),
            malformed("a datum in chunks", 6, "5f43d87980ff"),
            malformed("a datum that is undefined", 8, "80f7"),
            malformed("a datum that is a number", 8, "8000"),
            malformed("an output of four items", 8, "80"),
            malformed(
                "a signer of 29 bytes",
                10,
                &format!("581d{}", "dd".repeat(29)),
            ),
            (
                "signers of indefinite length",
                format!("{}ff", vector_line_but(9, "9f")),
                NotARecord::Malformed,
            ),
            malformed("two signers stated and one given", 9, "82"),
        ]);
    }

    /// A count that the bytes do not bear out is refused when the bytes
    /// run out, whatever it states.
    #[test]
    fn a_count_of_any_size_is_refused_where_the_bytes_end() {
        // 2^64 − 1 inputs stated, none given; the same of outputs, of
        // tokens and of signers.
        let huge = "9bffffffffffffffff";
        let p = VECTOR_PARTS;
        for line in [
            format!("8401001903e8845820{VECTOR_TX_HASH}{huge}"),
            format!("8401001903e8845820{VECTOR_TX_HASH}80{huge}"),
            format!(
                "8401001903e8845820{VECTOR_TX_HASH}{}{}{huge}",
                p[0..4].concat(),
                p[4]
            ),
            format!("8401001903e8845820{VECTOR_TX_HASH}8080{huge}"),
        ] {
            assert_eq!(
                Record::read(line.as_bytes()),
                Err(NotARecord::Malformed),
                "{line}"
            );
        }
    }

    /// A record whose stated identifier is not its content's is a record
    /// all the same: what becomes of its transaction is the chain's rule.
    #[test]
    fn a_record_that_states_another_identifier_is_read() {
        let line = vector_line().replacen(VECTOR_TX_HASH, EMPTY_TX_HASH, 1);
        let record = Record::Tx {
            slot: Slot(1000),
            tx_hash: array(EMPTY_TX_HASH),
            tx: vector_tx(),
        };
        assert_eq!(Record::read(line.as_bytes()), Ok(record));
    }

    /// A transaction with one output whose datum has `len` bytes.
    fn with_datum(len: usize) -> DevnetTx {
        let mut output = pays(WATCHED, 5);
        output.inline_datum = Some(vec![0x5a; len]);
        tx(&[], vec![output])
    }

    /// A transaction with no input whose record at slot 0 is a line of
    /// exactly `line_len` characters: one output with a token whose name
    /// takes up the room.
    fn with_line_of(line_len: usize) -> DevnetTx {
        let named = |len: usize| {
            let mut output = pays(WATCHED, 5);
            output.tokens.push(Token {
                policy: [0x70; 28],
                name: vec![0x6e; len],
                quantity: 1,
            });
            tx(&[], vec![output])
        };
        // A name of 70,000 bytes has a length of four bytes, as every name
        // up to the size of a line has.
        let base = Record::of(Slot(0), named(70_000)).line().len();
        let tx = named(70_000 + line_len / 2 - base / 2);
        assert_eq!(Record::of(Slot(0), tx.clone()).line().len(), line_len);
        tx
    }

    #[test]
    fn a_datum_at_the_limit_is_read_and_one_byte_more_is_not() {
        let at = Record::of(Slot(3), with_datum(MAX_DATUM_LEN));
        assert_eq!(Record::read(at.line().as_bytes()), Ok(at));

        let over = Record::of(Slot(3), with_datum(MAX_DATUM_LEN + 1));
        assert_eq!(
            Record::read(over.line().as_bytes()),
            Err(NotARecord::DatumTooLong {
                len: MAX_DATUM_LEN + 1
            })
        );
    }

    #[test]
    fn a_line_at_the_limit_is_read_and_a_longer_one_is_not() {
        assert_eq!(MAX_LINE_LEN, 262_144);
        let at = Record::of(Slot(0), with_line_of(MAX_LINE_LEN));
        assert_eq!(Record::read(at.line().as_bytes()), Ok(at));

        let over = Record::of(Slot(0), with_line_of(MAX_LINE_LEN + 2)).line();
        assert_eq!(
            Record::read(over.as_bytes()),
            Err(NotARecord::TooLong {
                len: MAX_LINE_LEN + 2
            })
        );
        // The length is what is refused, whatever the line holds.
        assert_eq!(
            Record::read(&vec![b'z'; MAX_LINE_LEN + 1]),
            Err(NotARecord::TooLong {
                len: MAX_LINE_LEN + 1
            })
        );
    }

    // ---- splitting the log into lines ----

    fn no_end() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(
            any::<u8>().prop_filter("no line's end", |byte| *byte != b'\n'),
            0..40,
        )
    }

    proptest! {
        /// Whatever the lines hold and however much is read at a time, a
        /// line is what stands before its end, its hash is over the
        /// parent's and the line, and what follows the last end is
        /// unfinished.
        #[test]
        fn the_log_is_split_at_the_ends_of_its_lines(
            lines in proptest::collection::vec(no_end(), 0..8),
            rest in no_end(),
            capacity in 1_usize..50,
            parent in any_bytes::<32>(),
        ) {
            let mut log = Vec::new();
            for line in &lines {
                log.extend_from_slice(line);
                log.push(b'\n');
            }
            log.extend_from_slice(&rest);
            let mut reader = BufReader::with_capacity(capacity, log.as_slice());
            for line in &lines {
                let next = next_line(&mut reader, &parent).expect("a slice is read");
                prop_assert_eq!(next, Next::Line {
                    hash: block_hash(&parent, line),
                    content: Some(line.clone()),
                    length: u64::try_from(line.len()).expect("a length") + 1,
                });
            }
            let next = next_line(&mut reader, &parent).expect("a slice is read");
            prop_assert_eq!(next, Next::End { unfinished: !rest.is_empty() });
        }
    }

    /// A line is kept up to the limit. A longer one is hashed and counted
    /// and its content dropped, and the line after it is read as usual.
    #[test]
    fn a_line_is_kept_up_to_the_limit_and_hashed_whatever_its_length() {
        let parent = [7; 32];
        let at = vec![b'a'; MAX_LINE_LEN];
        let over = vec![b'b'; MAX_LINE_LEN + 1];
        let far_over = vec![b'c'; 3 * MAX_LINE_LEN + 5];
        let log = [at.as_slice(), &over, &far_over, b"dd", b""].join(&b'\n');
        let mut reader = BufReader::with_capacity(4096, log.as_slice());
        let mut next = || next_line(&mut reader, &parent).expect("a slice is read");

        let line = |line: &[u8], kept: bool| Next::Line {
            hash: block_hash(&parent, line),
            content: kept.then(|| line.to_vec()),
            length: u64::try_from(line.len()).expect("a length") + 1,
        };
        assert_eq!(next(), line(&at, true));
        assert_eq!(next(), line(&over, false));
        assert_eq!(next(), line(&far_over, false));
        assert_eq!(next(), line(b"dd", true));
        assert_eq!(next(), Next::End { unfinished: false });
        assert_eq!(next(), Next::End { unfinished: false });
    }

    // ---- init ----

    #[test]
    fn init_writes_the_genesis_and_an_empty_log() {
        let parent = tempfile::tempdir().expect("a temporary directory");
        let dir = parent.path().join("devnet").join("chain");
        DevnetChain::init(&dir, &GENESIS).expect("a new devnet");

        assert_eq!(
            fs::read_to_string(dir.join("genesis.toml")).expect("the genesis"),
            "format = 1\nsystem_start_unix_ms = 1796342400000\nslot_length_ms = 1000\n"
        );
        assert_eq!(fs::read(dir.join("chain.log")).expect("the log"), b"");
        // The two files and nothing else: the name the genesis was written
        // under is gone.
        assert_eq!(names_in(&dir), ["chain.log", "genesis.toml"]);
    }

    /// A call that fails after it began to write leaves the directory as
    /// it found it, and a later call makes the devnet.
    #[cfg(unix)]
    #[test]
    fn an_init_that_fails_leaves_nothing_behind() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        // A log that is not there and cannot be created: a link to no
        // file.
        let log = dir.path().join("chain.log");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &log).expect("a link");
        let failed = DevnetChain::init(dir.path(), &GENESIS);
        assert!(is_io(&failed, io::ErrorKind::AlreadyExists), "{failed:?}");
        assert_eq!(names_in(dir.path()), ["chain.log"]);

        fs::remove_file(&log).expect("the link is removed");
        DevnetChain::init(dir.path(), &GENESIS).expect("a new devnet");
        assert_eq!(names_in(dir.path()), ["chain.log", "genesis.toml"]);
        assert_eq!(open(dir.path()).submit(gift(1)).expect("a line"), 1);
    }

    /// Of several calls at once one makes the devnet, with its genesis
    /// whole, and the others are refused and leave nothing.
    #[test]
    fn of_several_inits_at_once_one_makes_the_devnet() {
        for _ in 0..20 {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let together = Arc::new(Barrier::new(4));
            let calls: Vec<_> = (1..=4)
                .map(|start| {
                    let (dir, together) = (dir.path().to_path_buf(), together.clone());
                    let genesis = DevnetGenesis {
                        system_start_unix_ms: start,
                        slot_length_ms: 20,
                    };
                    std::thread::spawn(move || {
                        together.wait();
                        DevnetChain::init(&dir, &genesis).map(|()| start)
                    })
                })
                .collect();
            let answers: Vec<_> = calls
                .into_iter()
                .map(|call| call.join().expect("the call ends"))
                .collect();

            let made: Vec<u64> = answers
                .iter()
                .filter_map(|answer| answer.as_ref().ok().copied())
                .collect();
            assert_eq!(made.len(), 1, "{answers:?}");
            for refused in answers.iter().filter(|answer| answer.is_err()) {
                assert!(is_io(refused, io::ErrorKind::AlreadyExists), "{refused:?}");
            }
            assert_eq!(names_in(dir.path()), ["chain.log", "genesis.toml"]);
            let anchor = open(dir.path()).clock_anchor().expect("an anchor");
            assert_eq!(anchor.unix_ms, made[0]);
        }
    }

    #[test]
    fn init_refuses_an_existing_genesis() {
        let dir = devnet();
        open_at(dir.path(), 7).submit(gift(1)).expect("a line");
        let genesis = fs::read(dir.path().join("genesis.toml")).expect("the genesis");
        let log = log_of(dir.path());

        let other = DevnetGenesis {
            system_start_unix_ms: 5,
            slot_length_ms: 20,
        };
        let refused = DevnetChain::init(dir.path(), &other);
        assert!(is_io(&refused, io::ErrorKind::AlreadyExists), "{refused:?}");
        let same = DevnetChain::init(dir.path(), &GENESIS);
        assert!(is_io(&same, io::ErrorKind::AlreadyExists), "{same:?}");

        assert_eq!(
            fs::read(dir.path().join("genesis.toml")).expect("the genesis"),
            genesis
        );
        assert_eq!(log_of(dir.path()), log);
    }

    /// A devnet whose log was moved away is still a devnet: it is not
    /// given a new log.
    #[test]
    fn init_refuses_a_genesis_without_its_log() {
        let dir = devnet();
        fs::remove_file(dir.path().join("chain.log")).expect("the log is removed");
        let refused = DevnetChain::init(dir.path(), &GENESIS);
        assert!(is_io(&refused, io::ErrorKind::AlreadyExists), "{refused:?}");
        assert!(!dir.path().join("chain.log").exists());
    }

    #[test]
    fn init_refuses_a_log_without_a_genesis() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        fs::write(dir.path().join("chain.log"), "830101182a\n").expect("a log");
        let refused = DevnetChain::init(dir.path(), &GENESIS);
        assert!(is_io(&refused, io::ErrorKind::AlreadyExists), "{refused:?}");
        // No genesis, under its name or any other.
        assert_eq!(names_in(dir.path()), ["chain.log"]);
        assert_eq!(log_of(dir.path()), "830101182a\n");
    }

    #[test]
    fn init_refuses_a_genesis_no_devnet_can_have() {
        let parent = tempfile::tempdir().expect("a temporary directory");
        let dir = parent.path().join("chain");
        for genesis in [
            // slots of no length
            DevnetGenesis {
                system_start_unix_ms: START_MS,
                slot_length_ms: 0,
            },
            // numbers a TOML file does not hold
            DevnetGenesis {
                system_start_unix_ms: u64::MAX,
                slot_length_ms: 1000,
            },
            DevnetGenesis {
                system_start_unix_ms: START_MS,
                slot_length_ms: 1 << 63,
            },
        ] {
            let refused = DevnetChain::init(&dir, &genesis);
            assert!(is_io(&refused, io::ErrorKind::InvalidInput), "{refused:?}");
            assert!(!dir.exists());
        }
        // The largest numbers the file holds are taken.
        let last = DevnetGenesis {
            system_start_unix_ms: (1 << 63) - 1,
            slot_length_ms: (1 << 63) - 1,
        };
        DevnetChain::init(&dir, &last).expect("a devnet");
        let anchor = open(&dir).clock_anchor().expect("an anchor");
        assert_eq!(anchor.unix_ms, (1 << 63) - 1);
        assert_eq!(anchor.slot_length_ms, (1 << 63) - 1);
    }

    // ---- open ----

    #[test]
    fn the_chain_says_what_its_genesis_says() {
        let dir = devnet();
        let mut chain = open(dir.path());
        assert_eq!(chain.network(), NetworkKind::Devnet);
        assert_eq!(
            chain.clock_anchor().expect("an anchor"),
            ClockAnchor {
                slot: Slot(0),
                unix_ms: START_MS,
                slot_length_ms: SLOT_MS,
            }
        );

        let other = tempfile::tempdir().expect("a temporary directory");
        let genesis = DevnetGenesis {
            system_start_unix_ms: 9,
            slot_length_ms: 20,
        };
        DevnetChain::init(other.path(), &genesis).expect("a new devnet");
        assert_eq!(
            open(other.path()).clock_anchor().expect("an anchor"),
            ClockAnchor {
                slot: Slot(0),
                unix_ms: 9,
                slot_length_ms: 20,
            }
        );
    }

    fn opened(dir: &Path) -> Result<DevnetChain, ChainError> {
        DevnetChain::open(dir, clock_at(0), Durability::NoSync)
    }

    #[test]
    fn a_directory_without_a_genesis_is_no_devnet() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        assert!(is_io(&opened(dir.path()), io::ErrorKind::NotFound));
        assert!(is_io(
            &opened(&dir.path().join("nowhere")),
            io::ErrorKind::NotFound
        ));
        // Opening creates nothing.
        assert_eq!(fs::read_dir(dir.path()).expect("the directory").count(), 0);
    }

    #[test]
    fn a_devnet_without_its_log_does_not_open() {
        let dir = devnet();
        fs::remove_file(dir.path().join("chain.log")).expect("the log is removed");
        assert!(is_io(&opened(dir.path()), io::ErrorKind::NotFound));
        assert!(!dir.path().join("chain.log").exists());
    }

    #[test]
    fn a_genesis_that_is_not_one_is_refused() {
        let long = format!(
            "format = 1\nsystem_start_unix_ms = 5\nslot_length_ms = 20\n#{}\n",
            "x".repeat(4096)
        );
        for (what, text) in [
            (
                "format 2",
                "format = 2\nsystem_start_unix_ms = 5\nslot_length_ms = 20\n",
            ),
            (
                "format 0",
                "format = 0\nsystem_start_unix_ms = 5\nslot_length_ms = 20\n",
            ),
            (
                "no format",
                "system_start_unix_ms = 5\nslot_length_ms = 20\n",
            ),
            ("no start", "format = 1\nslot_length_ms = 20\n"),
            ("no slot length", "format = 1\nsystem_start_unix_ms = 5\n"),
            (
                "slots of no length",
                "format = 1\nsystem_start_unix_ms = 5\nslot_length_ms = 0\n",
            ),
            (
                "a negative start",
                "format = 1\nsystem_start_unix_ms = -5\nslot_length_ms = 20\n",
            ),
            (
                "a start that is text",
                "format = 1\nsystem_start_unix_ms = \"5\"\nslot_length_ms = 20\n",
            ),
            (
                "a field more",
                "format = 1\nsystem_start_unix_ms = 5\nslot_length_ms = 20\nextra = 1\n",
            ),
            (
                "not TOML",
                "format = 1\nsystem_start_unix_ms = 5\nslot_length_ms = \n",
            ),
            ("nothing", ""),
            ("longer than is read", long.as_str()),
        ] {
            let dir = devnet();
            fs::write(dir.path().join("genesis.toml"), text).expect("the genesis is written");
            let refused = opened(dir.path());
            assert!(is_malformed(&refused), "{what}: {refused:?}");
        }
        let dir = devnet();
        fs::write(dir.path().join("genesis.toml"), [0xff, 0xfe]).expect("the genesis is written");
        assert!(is_malformed(&opened(dir.path())));

        // The same text within the length that is read is a genesis.
        let dir = devnet();
        let fits = format!(
            "format = 1\nsystem_start_unix_ms = 5\nslot_length_ms = 20\n#{}\n",
            "x".repeat(4000)
        );
        fs::write(dir.path().join("genesis.toml"), fits).expect("the genesis is written");
        assert_eq!(
            opened(dir.path())
                .expect("a devnet")
                .clock_anchor()
                .expect("an anchor")
                .unix_ms,
            5
        );
    }

    // ---- reading ----

    #[test]
    fn a_chain_with_no_line_has_its_start_as_tip() {
        let dir = devnet();
        let mut chain = open(dir.path());
        assert_eq!(chain.tip().expect("a tip"), START);
        assert_eq!(chain.block_at(0).expect("height 0"), START);
        assert!(is_unavailable(&chain.block_at(1)));
        assert_eq!(chain.transactions(&[WATCHED], 0, 0).expect("no block"), []);
        assert!(is_unavailable(&chain.transactions(&[WATCHED], 0, 1)));
        assert!(!chain.took_effect(0).expect("height 0"));
        assert!(is_unavailable(&chain.took_effect(1)));
    }

    /// The source can be held as an object, as the follower holds it.
    #[test]
    fn the_chain_is_usable_as_a_source_object() {
        let dir = devnet();
        write_lines(dir.path(), &[TICK_LINE]);
        let mut source: Box<dyn ChainSource> = Box::new(open(dir.path()));
        assert_eq!(source.network(), NetworkKind::Devnet);
        assert_eq!(source.tip().expect("a tip").height, 1);
    }

    #[test]
    fn line_n_is_block_n_and_its_hash_is_over_the_block_before_and_the_line() {
        let dir = devnet();
        let lines = [TICK_LINE.to_owned(), vector_line(), tick(7).line()];
        let mut chain = open(dir.path());

        let mut expected = vec![START];
        for (line, height) in lines.iter().zip(1_u64..) {
            write_lines(dir.path(), &[line]);
            let parent = expected[expected.len() - 1];
            expected.push(BlockRef {
                height,
                // 42, then 1000, then 1000 again: the last states 7.
                slot: Slot([42, 1000, 1000][expected.len() - 1]),
                hash: block_hash(&parent.hash, line.as_bytes()),
            });
            // The chain that was open reads the line that was added.
            assert_eq!(chain.tip().expect("a tip"), expected[expected.len() - 1]);
        }
        assert_eq!(hex::encode(expected[1].hash), TICK_BLOCK_HASH);

        // A chain opened afterwards reads the same blocks.
        let mut late = open(dir.path());
        for block in &expected {
            assert_eq!(chain.block_at(block.height).expect("a block"), *block);
            assert_eq!(late.block_at(block.height).expect("a block"), *block);
        }
        assert!(is_unavailable(&chain.block_at(4)));
        assert_eq!(effects(&mut chain), [false, true, false]);
        assert_eq!(effects(&mut late), [false, true, false]);
    }

    #[test]
    fn a_last_line_without_its_end_is_not_yet_a_block() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let line = Record::of(Slot(3), gift(1)).line();
        let (head, rest) = line.split_at(line.len() / 2);

        write_raw(dir.path(), head.as_bytes());
        assert_eq!(chain.tip().expect("a tip"), START);
        // The whole line, and still no end.
        write_raw(dir.path(), rest.as_bytes());
        assert_eq!(chain.tip().expect("a tip"), START);
        assert_eq!(open(dir.path()).tip().expect("a tip"), START);
        assert!(is_unavailable(&chain.block_at(1)));
        assert!(is_unavailable(&chain.took_effect(1)));
        assert!(is_unavailable(&chain.transactions(&[WATCHED], 0, 1)));

        write_raw(dir.path(), b"\n");
        let block = BlockRef {
            height: 1,
            slot: Slot(3),
            hash: block_hash(&[0; 32], line.as_bytes()),
        };
        assert_eq!(chain.tip().expect("a tip"), block);
        assert!(chain.took_effect(1).expect("the block"));
        assert_eq!(open(dir.path()).tip().expect("a tip"), block);
    }

    /// Bytes that would be a record if the line ended with them are no
    /// block while the line has not ended. A reader that took them for one
    /// would read slot 4 here.
    #[test]
    fn an_unfinished_line_that_reads_as_a_record_is_not_taken_for_one() {
        let dir = devnet();
        let mut chain = open(dir.path());
        assert_eq!(Record::read(b"83010104"), Ok(tick(4)));
        write_raw(dir.path(), b"83010104");
        assert_eq!(chain.tip().expect("a tip"), START);
        assert_eq!(open(dir.path()).tip().expect("a tip"), START);

        // The line goes on, and what it is in the end is no record.
        write_raw(dir.path(), b"00\n");
        let block = BlockRef {
            height: 1,
            slot: Slot(0),
            hash: block_hash(&[0; 32], b"8301010400"),
        };
        assert_eq!(chain.tip().expect("a tip"), block);
        assert_eq!(open(dir.path()).tip().expect("a tip"), block);
        assert!(!chain.took_effect(1).expect("the block"));
    }

    #[test]
    fn slots_never_decrease() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let spends = tx(&[out(1, 0)], vec![pays(WATCHED, 5)]);
        for record in [
            tick(10),
            Record::of(Slot(5), spends.clone()),
            tick(12),
            tick(0),
            Record::of(Slot(12), gift(2)),
            tick(11),
        ] {
            chain.append(&record).expect("a line");
        }
        assert_eq!(slots(&mut chain), [10, 10, 12, 12, 12, 12]);
        // The transaction that states slot 5 is in a block of slot 10.
        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(found[0].tx_hash, devnet_tx_hash(&spends));
        assert_eq!(found[0].slot, Slot(10));
        assert_eq!(found[1].slot, Slot(12));
        assert_eq!(slots(&mut open(dir.path())), [10, 10, 12, 12, 12, 12]);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Whatever slots the records state, a block's slot is the
        /// greatest stated up to it.
        #[test]
        fn a_block_s_slot_is_the_greatest_stated_so_far(
            stated in proptest::collection::vec(prop_oneof![0_u64..50, any::<u64>()], 0..24),
        ) {
            let dir = devnet();
            for slot in &stated {
                write_lines(dir.path(), &[&tick(*slot).line()]);
            }
            let greatest: Vec<u64> = stated
                .iter()
                .scan(0, |greatest, slot| {
                    *greatest = (*greatest).max(*slot);
                    Some(*greatest)
                })
                .collect();
            prop_assert_eq!(slots(&mut open(dir.path())), greatest);
        }
    }

    #[test]
    fn a_double_spend_is_skipped_and_its_line_is_a_block() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let first = tx(&[out(1, 0)], vec![pays(WATCHED, 5)]);
        // Spends what the first spent, and something else besides.
        let second = tx(&[out(2, 0), out(1, 0)], vec![pays(WATCHED, 6)]);
        // What the second would have spent is still there to spend.
        let third = tx(&[out(2, 0)], vec![pays(WATCHED, 7)]);
        // What the second would have created was never created.
        let fourth = tx(
            &[OutputRef {
                tx_id: devnet_tx_hash(&second),
                index: 0,
            }],
            vec![pays(ELSEWHERE, 8)],
        );
        assert_eq!(
            chain
                .append(&Record::of(Slot(3), first.clone()))
                .expect("a line"),
            1
        );
        assert_eq!(
            chain.append(&Record::of(Slot(9), second)).expect("a line"),
            2
        );
        assert_eq!(
            chain
                .append(&Record::of(Slot(4), third.clone()))
                .expect("a line"),
            3
        );
        assert_eq!(
            chain.append(&Record::of(Slot(4), fourth)).expect("a line"),
            4
        );

        for chain in [&mut chain, &mut open(dir.path())] {
            assert_eq!(chain.tip().expect("a tip").height, 4);
            assert_eq!(effects(chain), [true, false, true, true]);
            // The skipped transaction's line is a block at its record's
            // slot.
            assert_eq!(slots(chain), [3, 9, 9, 9]);
            let found = all(chain, &[WATCHED]);
            assert_eq!(
                hashes(&found),
                [devnet_tx_hash(&first), devnet_tx_hash(&third)]
            );
            assert_eq!(
                found[1].position,
                TxPosition {
                    height: 3,
                    tx_index: 0
                }
            );
        }
    }

    #[test]
    fn a_transaction_whose_identifier_is_not_its_content_s_is_skipped() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let spends = tx(&[out(1, 0)], vec![pays(WATCHED, 5)]);
        let mut stated = devnet_tx_hash(&spends);
        stated[31] ^= 1;
        let misstated = Record::Tx {
            slot: Slot(6),
            tx_hash: stated,
            tx: spends.clone(),
        };
        assert_eq!(chain.append(&misstated).expect("a line"), 1);
        assert_eq!(effects(&mut chain), [false]);
        // The line is a block at its record's slot, and nothing in it.
        assert_eq!(slots(&mut chain), [6]);
        assert_eq!(all(&mut chain, &[WATCHED]), []);

        // Its input was not spent and its identifier is not taken: the
        // same content under its own identifier takes effect.
        chain
            .append(&Record::of(Slot(6), spends.clone()))
            .expect("a line");
        assert_eq!(effects(&mut chain), [false, true]);
        assert_eq!(
            hashes(&all(&mut chain, &[WATCHED])),
            [devnet_tx_hash(&spends)]
        );
        assert_eq!(effects(&mut open(dir.path())), [false, true]);
    }

    #[test]
    fn a_transaction_written_a_second_time_is_skipped() {
        let dir = devnet();
        let mut chain = open(dir.path());
        // With no input, so that no spent input stands in its way.
        let given = gift(5);
        chain
            .append(&Record::of(Slot(1), given.clone()))
            .expect("a line");
        chain.append(&tick(2)).expect("a line");
        chain
            .append(&Record::of(Slot(3), given.clone()))
            .expect("a line");

        for chain in [&mut chain, &mut open(dir.path())] {
            assert_eq!(effects(chain), [true, false, false]);
            assert_eq!(slots(chain), [1, 2, 3]);
            let found = all(chain, &[WATCHED]);
            assert_eq!(hashes(&found), [devnet_tx_hash(&given)]);
            assert_eq!(
                found[0].position,
                TxPosition {
                    height: 1,
                    tx_index: 0
                }
            );
        }

        // Its one output is spent once.
        let reference = OutputRef {
            tx_id: devnet_tx_hash(&given),
            index: 0,
        };
        chain
            .append(&Record::of(Slot(3), tx(&[reference], Vec::new())))
            .expect("a line");
        chain
            .append(&Record::of(
                Slot(3),
                tx(&[reference], vec![pays(ELSEWHERE, 1)]),
            ))
            .expect("a line");
        assert_eq!(effects(&mut chain), [true, false, false, true, false]);
    }

    #[test]
    fn a_line_that_is_not_a_record_is_a_block_with_nothing_in_it() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let over_datum = Record::of(Slot(40), with_datum(MAX_DATUM_LEN + 1)).line();
        let lines = [
            tick(6).line(),
            String::new(),
            "zz".to_owned(),
            // A tick at slot 42 in upper case: no record, so no slot.
            "830101182A".to_owned(),
            "830101182a00".to_owned(),
            "830101182a\r".to_owned(),
            over_datum,
            // A transaction's record whose outputs are not numbered from 0.
            vector_line().replacen("8500581caa", "8501581caa", 1),
            tick(8).line(),
            Record::of(Slot(8), gift(1)).line(),
        ];
        let mut parent = [0; 32];
        for (line, height) in lines.iter().zip(1_u64..) {
            write_lines(dir.path(), &[line]);
            let hash = block_hash(&parent, line.as_bytes());
            let slot = Slot(if height < 9 { 6 } else { 8 });
            assert_eq!(
                chain.tip().expect("a tip"),
                BlockRef { height, slot, hash },
                "{line:?}"
            );
            parent = hash;
        }
        let mut expected = vec![false; 10];
        expected[9] = true;
        assert_eq!(effects(&mut chain), expected);
        assert_eq!(effects(&mut open(dir.path())), expected);
        assert_eq!(all(&mut chain, &[WATCHED]).len(), 1);
    }

    #[test]
    fn a_line_longer_than_the_limit_is_a_block_with_nothing_in_it() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let over = Record::of(Slot(0), with_line_of(MAX_LINE_LEN + 2)).line();
        let fits = Record::of(Slot(0), with_line_of(MAX_LINE_LEN)).line();
        // Longer than the reader's buffer many times over, and no record
        // whatever it holds.
        let filler = "83".repeat(MAX_LINE_LEN * 2);
        let lines = [tick(5).line(), over, filler, fits, tick(7).line()];

        let mut parent = [0; 32];
        let mut expected = Vec::new();
        for (line, height) in lines.iter().zip(1_u64..) {
            write_lines(dir.path(), &[line]);
            let hash = block_hash(&parent, line.as_bytes());
            let slot = Slot(if height < 5 { 5 } else { 7 });
            expected.push(BlockRef { height, slot, hash });
            assert_eq!(chain.tip().expect("a tip"), expected[expected.len() - 1]);
            parent = hash;
        }
        // The line at the limit is a record, and its transaction took
        // effect.
        assert_eq!(effects(&mut chain), [false, false, false, true, false]);

        let mut late = open(dir.path());
        for block in &expected {
            assert_eq!(late.block_at(block.height).expect("a block"), *block);
        }
        assert_eq!(effects(&mut late), [false, false, false, true, false]);
    }

    /// The output of the first transaction below that holds a token and a
    /// datum.
    fn rich() -> DevnetOutput {
        DevnetOutput {
            payment: WATCHED,
            lovelace: 2,
            tokens: vec![Token {
                policy: [0x70; 28],
                name: b"t".to_vec(),
                quantity: 3,
            }],
            inline_datum: Some(vec![0xd8, 0x79, 0x80]),
        }
    }

    /// A devnet of five blocks: four transactions at heights 1, 3, 4 and
    /// 5, and a tick at height 2.
    fn four_transactions() -> (TempDir, [DevnetTx; 4]) {
        let mut first = tx(
            &[out(9, 1), out(9, 0)],
            vec![pays(ELSEWHERE, 1), rich(), pays(ALSO_WATCHED, 3)],
        );
        first.signers = vec![ALICE, [0xb0; 28]];
        let made = |index: u32| OutputRef {
            tx_id: devnet_tx_hash(&first),
            index,
        };
        // Spends the first's output at the watched credential and pays
        // nothing there.
        let second = tx(&[made(1)], vec![pays(ELSEWHERE, 4)]);
        // Touches nothing that is watched.
        let third = tx(&[out(8, 0)], vec![pays(ELSEWHERE, 5)]);
        // Spends the first's output elsewhere, and creates nothing.
        let fourth = tx(&[made(0)], Vec::new());

        let dir = devnet();
        let mut chain = open(dir.path());
        for record in [
            Record::of(Slot(2), first.clone()),
            tick(3),
            Record::of(Slot(4), second.clone()),
            Record::of(Slot(4), third.clone()),
            Record::of(Slot(5), fourth.clone()),
        ] {
            chain.append(&record).expect("a line");
        }
        (dir, [first, second, third, fourth])
    }

    #[test]
    fn transactions_are_those_that_touch_a_watched_credential() {
        let (dir, [first, second, third, fourth]) = four_transactions();
        let reduced = |tx: &DevnetTx, height: u64, slot: u64, outputs: Vec<TxOutput>| ChainTx {
            position: TxPosition {
                height,
                tx_index: 0,
            },
            slot: Slot(slot),
            tx_hash: devnet_tx_hash(tx),
            inputs: tx.inputs.clone(),
            outputs,
            required_signers: tx.signers.clone(),
        };
        let listed = |output: &DevnetOutput, index: u32| TxOutput {
            index,
            payment: output.payment,
            lovelace: output.lovelace,
            tokens: output.tokens.clone(),
            inline_datum: output.inline_datum.clone(),
        };

        let mut chain = open(dir.path());
        // The output is listed with its index in the transaction, its
        // tokens and its datum; the inputs in the order written, and the
        // signers.
        assert_eq!(
            all(&mut chain, &[WATCHED]),
            [
                reduced(&first, 1, 2, vec![listed(&rich(), 1)]),
                reduced(&second, 3, 4, Vec::new()),
            ]
        );
        assert_eq!(
            all(&mut chain, &[ALSO_WATCHED, WATCHED]),
            [
                reduced(
                    &first,
                    1,
                    2,
                    vec![listed(&rich(), 1), listed(&pays(ALSO_WATCHED, 3), 2)]
                ),
                reduced(&second, 3, 4, Vec::new()),
            ]
        );
        assert_eq!(
            all(&mut chain, &[ELSEWHERE]),
            [
                reduced(&first, 1, 2, vec![listed(&pays(ELSEWHERE, 1), 0)]),
                reduced(&second, 3, 4, vec![listed(&pays(ELSEWHERE, 4), 0)]),
                reduced(&third, 4, 4, vec![listed(&pays(ELSEWHERE, 5), 0)]),
                reduced(&fourth, 5, 5, Vec::new()),
            ]
        );
        assert_eq!(all(&mut chain, &[]), []);
        assert_eq!(all(&mut chain, &[[0x01; 28]]), []);
    }

    #[test]
    fn transactions_are_those_of_the_blocks_above_one_height_up_to_another() {
        let (dir, txs) = four_transactions();
        let ids = txs.map(|tx| devnet_tx_hash(&tx));
        let mut chain = open(dir.path());
        let mut range = |after, upto| {
            hashes(
                &chain
                    .transactions(&[ELSEWHERE], after, upto)
                    .expect("a range"),
            )
        };
        assert_eq!(range(0, 5), ids);
        assert_eq!(range(0, 1), [ids[0]]);
        assert!(range(1, 2).is_empty());
        assert_eq!(range(1, 3), [ids[1]]);
        assert_eq!(range(2, 4), [ids[1], ids[2]]);
        assert_eq!(range(3, 5), [ids[2], ids[3]]);
        assert!(range(5, 5).is_empty());
        assert!(range(4, 2).is_empty());
        assert!(range(u64::MAX, 5).is_empty());

        // A range that ends above the tip is refused, whatever is watched.
        assert!(is_unavailable(&chain.transactions(&[ELSEWHERE], 0, 6)));
        assert!(is_unavailable(&chain.transactions(&[ELSEWHERE], 6, 6)));
        assert!(is_unavailable(&chain.transactions(&[], 0, u64::MAX)));
    }

    /// An output is spent at the credential it was created at. One that a
    /// later transaction creates is not the one an earlier input named.
    #[test]
    fn a_transaction_spends_only_what_was_created_before_it() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let given = gift(5);
        let reference = OutputRef {
            tx_id: devnet_tx_hash(&given),
            index: 0,
        };
        let early = tx(&[reference], vec![pays(ELSEWHERE, 1)]);
        chain.append(&Record::of(Slot(1), early)).expect("a line");
        chain
            .append(&Record::of(Slot(1), given.clone()))
            .expect("a line");
        assert_eq!(effects(&mut chain), [true, true]);
        assert_eq!(
            hashes(&all(&mut chain, &[WATCHED])),
            [devnet_tx_hash(&given)]
        );
    }

    // ---- appending ----

    #[test]
    fn a_submitted_transaction_is_stamped_with_the_writer_s_slot() {
        let dir = devnet();
        let clock = clock_at(12);
        let mut chain =
            DevnetChain::open(dir.path(), clock.clone(), Durability::NoSync).expect("a devnet");

        assert_eq!(chain.submit(gift(1)).expect("a line"), 1);
        assert_eq!(
            log_of(dir.path()),
            format!("{}\n", Record::of(Slot(12), gift(1)).line())
        );
        // One millisecond short of slot 16.
        clock.advance(3 * SLOT_MS + 999);
        assert_eq!(chain.submit(gift(2)).expect("a line"), 2);
        clock.advance(1);
        assert_eq!(chain.submit(gift(3)).expect("a line"), 3);
        assert_eq!(
            log_of(dir.path()),
            format!(
                "{}\n{}\n{}\n",
                Record::of(Slot(12), gift(1)).line(),
                Record::of(Slot(15), gift(2)).line(),
                Record::of(Slot(16), gift(3)).line()
            )
        );

        assert_eq!(slots(&mut chain), [12, 15, 16]);
        assert_eq!(effects(&mut chain), [true, true, true]);
        assert!(!chain.took_effect(0).expect("height 0"));
        assert!(is_unavailable(&chain.took_effect(4)));
        assert!(!has_lock(dir.path()));
    }

    /// A clock that reads a time before the genesis's start is in slot 0.
    #[test]
    fn a_writer_before_the_start_writes_at_slot_0() {
        let dir = devnet();
        let early = Arc::new(ManualClock::new(START_MS - 5000));
        let mut chain = DevnetChain::open(dir.path(), early, Durability::NoSync).expect("a devnet");
        chain.submit(gift(1)).expect("a line");
        assert_eq!(slots(&mut chain), [0]);
    }

    #[test]
    fn a_writer_counts_the_lines_other_writers_appended() {
        let dir = devnet();
        let mut one = open_at(dir.path(), 1);
        let mut other = open_at(dir.path(), 2);
        assert_eq!(one.submit(gift(1)).expect("a line"), 1);
        assert_eq!(other.submit(gift(2)).expect("a line"), 2);
        write_lines(dir.path(), &[TICK_LINE, "not a record"]);
        assert_eq!(one.submit(gift(3)).expect("a line"), 5);
        assert_eq!(other.submit(gift(4)).expect("a line"), 6);
        // Told what became of a transaction it did not write, and of its
        // own.
        assert_eq!(effects(&mut one), [true, true, false, false, true, true]);
        assert_eq!(effects(&mut other), [true, true, false, false, true, true]);
        assert_eq!(slots(&mut one), [1, 2, 42, 42, 42, 42]);
    }

    #[test]
    fn a_submitted_double_spend_is_written_and_reported_skipped() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let first = chain
            .submit(tx(&[out(1, 0)], vec![pays(WATCHED, 5)]))
            .expect("a line");
        let second = chain
            .submit(tx(&[out(1, 0)], vec![pays(WATCHED, 6)]))
            .expect("a line");
        assert_eq!((first, second), (1, 2));
        assert!(chain.took_effect(first).expect("a block"));
        assert!(!chain.took_effect(second).expect("a block"));
    }

    #[test]
    fn a_transaction_too_long_for_a_line_is_not_written() {
        let dir = devnet();
        let mut chain = open(dir.path());
        let refused = chain.submit(with_line_of(MAX_LINE_LEN + 2));
        assert!(is_io(&refused, io::ErrorKind::InvalidInput), "{refused:?}");
        assert_eq!(log_of(dir.path()), "");
        assert!(!has_lock(dir.path()));

        // The slot is part of the line: what fits at slot 0 does not fit
        // at a slot of two bytes.
        let fits = with_line_of(MAX_LINE_LEN);
        let refused = open_at(dir.path(), 24).submit(fits.clone());
        assert!(is_io(&refused, io::ErrorKind::InvalidInput), "{refused:?}");
        assert_eq!(log_of(dir.path()), "");

        assert_eq!(chain.submit(fits).expect("a line"), 1);
        assert_eq!(log_of(dir.path()).len(), MAX_LINE_LEN + 1);
        assert!(chain.took_effect(1).expect("the block"));
    }

    #[test]
    fn a_transaction_with_a_datum_above_the_limit_is_not_written() {
        assert_eq!(MAX_DATUM_LEN, 16_384);
        let dir = devnet();
        let mut chain = open(dir.path());
        let refused = chain.submit(with_datum(MAX_DATUM_LEN + 1));
        assert!(is_io(&refused, io::ErrorKind::InvalidInput), "{refused:?}");
        // The second output's datum is measured like the first's.
        let mut second = with_datum(4);
        second
            .outputs
            .push(with_datum(MAX_DATUM_LEN + 1).outputs.remove(0));
        let refused = chain.submit(second);
        assert!(is_io(&refused, io::ErrorKind::InvalidInput), "{refused:?}");
        assert_eq!(log_of(dir.path()), "");
        assert!(!has_lock(dir.path()));

        assert_eq!(chain.submit(with_datum(MAX_DATUM_LEN)).expect("a line"), 1);
        let found = all(&mut chain, &[WATCHED]);
        assert_eq!(
            found[0].outputs[0].inline_datum,
            Some(vec![0x5a; MAX_DATUM_LEN])
        );
    }

    #[test]
    fn a_writer_ends_a_line_another_left_unfinished() {
        let dir = devnet();
        let mut chain = open(dir.path());
        chain.append(&tick(4)).expect("a line");
        write_raw(dir.path(), b"8301");
        assert_eq!(chain.tip().expect("a tip").height, 1);

        assert_eq!(chain.submit(gift(1)).expect("a line"), 3);
        assert_eq!(
            log_of(dir.path()),
            format!(
                "{}\n8301\n{}\n",
                tick(4).line(),
                Record::of(Slot(0), gift(1)).line()
            )
        );
        for chain in [&mut chain, &mut open(dir.path())] {
            assert_eq!(effects(chain), [false, false, true]);
            assert_eq!(slots(chain), [4, 4, 4]);
            assert_eq!(
                chain.block_at(2).expect("a block").hash,
                block_hash(&chain.block_at(1).expect("a block").hash, b"8301")
            );
        }

        // A tick ends an unfinished line as a transaction does.
        write_raw(dir.path(), b"zz");
        let mut later = open_at(dir.path(), 9);
        later.ensure_block_after(Slot(4)).expect("a tick");
        assert!(log_of(dir.path()).ends_with(&format!("\nzz\n{}\n", tick(9).line())));
        assert_eq!(slots(&mut later), [4, 4, 4, 4, 9]);
    }

    #[test]
    fn a_chain_opened_to_sync_writes_the_same_lines() {
        let logs = [Durability::Sync, Durability::NoSync].map(|durability| {
            let dir = devnet();
            let mut chain =
                DevnetChain::open(dir.path(), clock_at(3), durability).expect("a devnet");
            assert_eq!(chain.submit(vector_tx()).expect("a line"), 1);
            chain.ensure_block_after(Slot(2)).expect("no tick");
            chain.ensure_block_after(Slot(3)).expect("no tick");
            let mut later =
                DevnetChain::open(dir.path(), clock_at(5), durability).expect("a devnet");
            later.ensure_block_after(Slot(3)).expect("a tick");
            assert!(!has_lock(dir.path()));
            log_of(dir.path())
        });
        assert_eq!(logs[0], logs[1]);
        assert_eq!(
            logs[0],
            format!(
                "{}\n{}\n",
                Record::of(Slot(3), vector_tx()).line(),
                tick(5).line()
            )
        );
    }

    // ---- a block on request ----

    #[test]
    fn asked_for_a_block_the_chain_appends_one_tick_at_the_writer_s_slot() {
        let dir = devnet();
        open_at(dir.path(), 5).submit(gift(1)).expect("a line");
        let first = log_of(dir.path());

        let clock = clock_at(20);
        let mut chain =
            DevnetChain::open(dir.path(), clock.clone(), Durability::NoSync).expect("a devnet");
        // The tip is at slot 5: nothing after it is final yet.
        chain.ensure_block_after(Slot(5)).expect("a tick");
        let ticked = format!("{first}{}\n", tick(20).line());
        assert_eq!(log_of(dir.path()), ticked);
        assert_eq!(chain.tip().expect("a tip").height, 2);
        assert_eq!(slots(&mut chain), [5, 20]);
        assert!(!has_lock(dir.path()));

        // Asked again, and for every slot the tip is already after, it
        // appends nothing.
        for slot in [5, 0, 7, 19] {
            chain.ensure_block_after(Slot(slot)).expect("no tick");
            assert_eq!(log_of(dir.path()), ticked);
        }
        // Nor for a slot the writer's clock is not after.
        for slot in [20, 21, u64::MAX] {
            chain.ensure_block_after(Slot(slot)).expect("no tick");
            assert_eq!(log_of(dir.path()), ticked);
        }
        assert!(!has_lock(dir.path()));

        // Once the clock is after the slot, one tick.
        clock.advance(SLOT_MS);
        chain.ensure_block_after(Slot(20)).expect("a tick");
        chain.ensure_block_after(Slot(20)).expect("no tick");
        assert_eq!(log_of(dir.path()), format!("{ticked}{}\n", tick(21).line()));
        assert_eq!(effects(&mut chain), [true, false, false]);
    }

    #[test]
    fn a_chain_with_no_line_ticks_when_asked() {
        let dir = devnet();
        open(dir.path())
            .ensure_block_after(Slot(0))
            .expect("no tick");
        assert_eq!(log_of(dir.path()), "");
        open_at(dir.path(), 1)
            .ensure_block_after(Slot(0))
            .expect("a tick");
        assert_eq!(log_of(dir.path()), "83010101\n");
    }

    #[test]
    fn of_two_processes_asked_for_one_block_one_appends() {
        let dir = devnet();
        let mut one = open_at(dir.path(), 9);
        let mut other = open_at(dir.path(), 9);
        one.ensure_block_after(Slot(3)).expect("a tick");
        // The other has not read the first's tick when it is asked.
        other.ensure_block_after(Slot(3)).expect("no tick");
        assert_eq!(log_of(dir.path()), format!("{}\n", tick(9).line()));

        // A process whose clock is behind the tip adds nothing either.
        open_at(dir.path(), 8)
            .ensure_block_after(Slot(3))
            .expect("no tick");
        assert_eq!(log_of(dir.path()), format!("{}\n", tick(9).line()));
    }

    #[test]
    fn of_many_processes_asked_at_once_one_appends() {
        let dir = devnet();
        let asked: Vec<_> = (0..6)
            .map(|_| {
                let mut chain = open_at(dir.path(), 9);
                std::thread::spawn(move || chain.ensure_block_after(Slot(3)))
            })
            .collect();
        for thread in asked {
            thread.join().expect("the thread ends").expect("asked");
        }
        assert_eq!(log_of(dir.path()), format!("{}\n", tick(9).line()));
        assert!(!has_lock(dir.path()));
    }

    // ---- the lock ----

    /// The lock's clock in the hands of a test. Time passes only while a
    /// writer pauses, by the length of the pause, and the test says what
    /// another process does during a pause. Nothing a test with this clock
    /// asserts rests on how long anything took.
    struct ScriptedClock {
        script: Mutex<Script>,
    }

    struct Script {
        now: SystemTime,
        waited: Duration,
        /// Whether time passes in a pause. If not, a pause gives way to
        /// the other threads and is counted, not noted.
        passes: bool,
        /// How often the time waited was read, and how often a writer
        /// gave way: a writer that goes round without end fails its test
        /// and does not hold it up.
        rounds: u64,
        /// The pauses so far.
        pauses: Vec<Duration>,
        /// What another process does during the pause of that number,
        /// counted from 0.
        meanwhile: BTreeMap<usize, Box<dyn FnOnce() + Send>>,
    }

    /// The time the lock files of these tests are written at. It is whole
    /// seconds, which every file system keeps, and long before any time
    /// the operating system gives a file: a lock file a test leaves at its
    /// own time is ahead of every scripted clock.
    fn script_start() -> SystemTime {
        SystemTime::UNIX_EPOCH + secs(1_000_000_000)
    }

    fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn ms(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    impl ScriptedClock {
        fn with(age: Duration, passes: bool) -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::new(Script {
                    now: script_start() + age,
                    waited: Duration::ZERO,
                    passes,
                    rounds: 0,
                    pauses: Vec::new(),
                    meanwhile: BTreeMap::new(),
                }),
            })
        }

        /// A clock that reads `age` after [`script_start`]: to it, a lock
        /// file written then is `age` old.
        fn after(age: Duration) -> Arc<Self> {
            Self::with(age, true)
        }

        /// Such a clock on which no time passes, for writers in threads:
        /// none of them gives up, and no lock becomes older.
        fn standing_after(age: Duration) -> Arc<Self> {
            Self::with(age, false)
        }

        fn script(&self) -> std::sync::MutexGuard<'_, Script> {
            self.script.lock().expect("no test panics with the script")
        }

        /// What another process does during pause `number`, from 0.
        fn during_pause(&self, number: usize, what: impl FnOnce() + Send + 'static) {
            self.script().meanwhile.insert(number, Box::new(what));
        }

        fn pauses(&self) -> Vec<Duration> {
            self.script().pauses.clone()
        }
    }

    impl LockClock for ScriptedClock {
        fn now(&self) -> SystemTime {
            self.script().now
        }

        fn monotonic(&self) -> Duration {
            let mut script = self.script();
            if script.passes {
                // A writer reads the time once when it comes and once
                // each time it goes round, and gives up after 500 pauses.
                script.rounds += 1;
                assert!(
                    script.rounds < 10_000,
                    "a writer that goes round without end"
                );
            }
            script.waited
        }

        fn pause(&self, time: Duration) {
            let meanwhile = {
                let mut script = self.script();
                if !script.passes {
                    // Writers in threads give way a few thousand times
                    // while one of them appends.
                    script.rounds += 1;
                    assert!(script.rounds < 10_000_000, "a lock that is not let go");
                    drop(script);
                    std::thread::yield_now();
                    return;
                }
                let number = script.pauses.len();
                script.pauses.push(time);
                script.now += time;
                script.waited += time;
                script.meanwhile.remove(&number)
            };
            if let Some(what) = meanwhile {
                what();
            }
        }
    }

    /// The devnet in `dir`, opened by a process whose clock reads `slot`
    /// and whose lock goes by `clock`.
    fn open_with(dir: &Path, slot: u64, clock: &Arc<ScriptedClock>) -> DevnetChain {
        open_at(dir, slot).with_lock_clock(clock.clone())
    }

    /// Leaves a lock file in `dir` that was last written at `written`,
    /// with no token in it.
    fn leave_lock_at(dir: &Path, written: SystemTime) {
        let lock = File::create(dir.join("chain.lock")).expect("a lock file");
        lock.set_modified(written)
            .expect("the lock file's time is set");
    }

    /// Leaves a lock file in `dir` that was last written at
    /// [`script_start`].
    fn leave_lock(dir: &Path) {
        leave_lock_at(dir, script_start());
    }

    fn lock_path(dir: &Path) -> PathBuf {
        dir.join("chain.lock")
    }

    fn break_path(dir: &Path) -> PathBuf {
        dir.join("chain.lock.break")
    }

    /// The design's waiting times: a writer tries again every 10 ms and
    /// gives up once it has waited 5 s.
    #[test]
    fn a_writer_tries_every_10_ms_and_gives_up_after_5_s() {
        // Held: written this moment, and five seconds ago, which is ten
        // seconds ago only once the writer has given up.
        for age in [Duration::ZERO, secs(5)] {
            let dir = devnet();
            let clock = ScriptedClock::after(age);
            leave_lock(dir.path());
            let mut chain = open_with(dir.path(), 3, &clock);

            let refused = chain.submit(gift(1));
            assert!(is_unavailable(&refused), "{refused:?}");
            assert_eq!(clock.pauses(), vec![ms(10); 500]);

            // Nothing was written, and the lock is not this writer's to
            // remove.
            assert_eq!(log_of(dir.path()), "");
            assert!(has_lock(dir.path()));
            assert!(!break_path(dir.path()).exists());
            // Reading needs no lock.
            assert_eq!(chain.tip().expect("a tip"), START);
        }

        // A block on request is given up on as a transaction is.
        let dir = devnet();
        let clock = ScriptedClock::after(Duration::ZERO);
        leave_lock(dir.path());
        let mut chain = open_with(dir.path(), 3, &clock);
        let refused = chain.ensure_block_after(Slot(0));
        assert!(is_unavailable(&refused), "{refused:?}");
        assert_eq!(clock.pauses(), vec![ms(10); 500]);
        assert_eq!(log_of(dir.path()), "");

        // Once the lock is let go the writer writes, with no pause.
        fs::remove_file(lock_path(dir.path())).expect("the lock is let go");
        assert_eq!(chain.submit(gift(1)).expect("a line"), 1);
        assert_eq!(clock.pauses().len(), 500);
    }

    /// The design's third time: a lock file last written 10 s ago is
    /// left behind, and one written less than 10 s ago is not.
    #[test]
    fn a_lock_left_behind_is_removed() {
        // Ten seconds old when the writer comes: removed at once. Nobody
        // else removes the file.
        let dir = devnet();
        let clock = ScriptedClock::after(secs(10));
        leave_lock(dir.path());
        let mut chain = open_with(dir.path(), 0, &clock);
        assert_eq!(chain.submit(gift(1)).expect("a line"), 1);
        assert_eq!(clock.pauses(), []);
        assert!(!has_lock(dir.path()));
        assert!(!break_path(dir.path()).exists());
        assert_eq!(effects(&mut chain), [true]);

        // A millisecond less: held. It is ten seconds old after the
        // writer's first pause.
        let dir = devnet();
        let clock = ScriptedClock::after(ms(9_999));
        leave_lock(dir.path());
        let mut chain = open_with(dir.path(), 4, &clock);
        chain.ensure_block_after(Slot(0)).expect("a tick");
        assert_eq!(clock.pauses(), [ms(10)]);
        assert!(!has_lock(dir.path()));
        assert_eq!(slots(&mut chain), [4]);

        // Five seconds and 10 ms old when the writer comes: ten seconds
        // old at its last try before it would give up.
        let dir = devnet();
        let clock = ScriptedClock::after(ms(5_010));
        leave_lock(dir.path());
        let mut chain = open_with(dir.path(), 0, &clock);
        assert_eq!(chain.submit(gift(1)).expect("a line"), 1);
        assert_eq!(clock.pauses(), vec![ms(10); 499]);
        assert!(!has_lock(dir.path()));
    }

    /// A writer that removed a lock left behind holds the lock like any
    /// other: the file is there, with the writer's token, until the writer
    /// lets go.
    #[test]
    fn a_writer_that_removed_a_lock_left_behind_holds_the_lock() {
        let dir = devnet();
        let clock = ScriptedClock::after(secs(10));
        leave_lock(dir.path());
        let lock = Lock::take(dir.path(), LOCK_TIMING, clock.as_ref()).expect("the lock");
        assert!(!lock.token.is_empty());
        assert_eq!(
            fs::read(lock_path(dir.path())).expect("a lock file"),
            lock.token.as_bytes()
        );
        assert!(!break_path(dir.path()).exists());
        drop(lock);
        assert!(!has_lock(dir.path()));
    }

    #[test]
    fn a_lock_dated_ahead_is_not_left_behind() {
        let dir = devnet();
        let clock = ScriptedClock::after(Duration::ZERO);
        leave_lock_at(dir.path(), script_start() + secs(3600));
        let mut chain = open_with(dir.path(), 3, &clock);
        let refused = chain.submit(gift(1));
        assert!(is_unavailable(&refused), "{refused:?}");
        assert_eq!(clock.pauses().len(), 500);
        assert!(has_lock(dir.path()));
        assert_eq!(log_of(dir.path()), "");
    }

    /// Of several writers that find one lock left behind, one removes it.
    /// A writer that finds another at it leaves the lock alone, and waits
    /// for the lock that other writer then takes.
    #[test]
    fn a_lock_another_writer_is_removing_is_left_to_that_writer() {
        let dir = devnet();
        let clock = ScriptedClock::after(secs(11));
        leave_lock(dir.path());
        // Another writer found the lock first and is about to remove it.
        File::create(break_path(dir.path())).expect("the other writer's turn");

        let (lock, breaking) = (lock_path(dir.path()), break_path(dir.path()));
        clock.during_pause(0, move || {
            // This writer has left the lock where it was. The other
            // removes it, takes the lock and ends its turn.
            assert_eq!(fs::read(&lock).expect("the lock left behind"), b"");
            fs::remove_file(&lock).expect("the lock left behind is removed");
            fs::write(&lock, "another writer's").expect("the other writer's lock");
            fs::remove_file(&breaking).expect("the other writer's turn ends");
        });
        let (log, lock) = (dir.path().join("chain.log"), lock_path(dir.path()));
        clock.during_pause(1, move || {
            // This writer has not removed the other's lock in place of
            // the one it saw. The other writes its line and lets go.
            assert_eq!(
                fs::read(&lock).expect("the other writer's lock"),
                b"another writer's"
            );
            fs::write(log, format!("{}\n", tick(7).line())).expect("the other writer's line");
            fs::remove_file(&lock).expect("the lock is let go");
        });

        let mut chain = open_with(dir.path(), 9, &clock);
        assert_eq!(chain.submit(gift(1)).expect("a line"), 2);
        assert_eq!(clock.pauses(), [ms(10); 2]);
        assert!(!has_lock(dir.path()));
        assert!(!break_path(dir.path()).exists());
        assert_eq!(slots(&mut chain), [7, 9]);
        assert_eq!(effects(&mut chain), [false, true]);
    }

    /// A writer that saw a lock left behind may come to remove it after
    /// another writer removed it and took the lock. The lock's age is
    /// looked at again in the writer's turn.
    #[test]
    fn a_lock_is_looked_at_again_before_it_is_removed() {
        let dir = devnet();
        let clock = ScriptedClock::after(secs(11));
        let (lock, breaking) = (lock_path(dir.path()), break_path(dir.path()));
        let remove_left_behind =
            || Lock::remove_left_behind(&lock, &breaking, LOCK_TIMING, clock.as_ref());

        // A lock taken a second ago, and one ten seconds old less a
        // second: the writer had its turn and removed nothing.
        for age in [secs(1), secs(9)] {
            leave_lock_at(dir.path(), script_start() + secs(11) - age);
            assert!(remove_left_behind().expect("a turn"));
            assert!(has_lock(dir.path()));
            assert!(!breaking.exists());
        }

        // A lock left behind while another writer has its turn: no turn,
        // and nothing removed.
        leave_lock(dir.path());
        File::create(&breaking).expect("another writer's turn");
        assert!(!remove_left_behind().expect("no turn"));
        assert!(has_lock(dir.path()));
        assert!(breaking.exists());

        // A lock left behind, in the writer's turn: removed, and the turn
        // ended.
        fs::remove_file(&breaking).expect("the other writer's turn ends");
        assert!(remove_left_behind().expect("a turn"));
        assert!(!has_lock(dir.path()));
        assert!(!breaking.exists());

        // No lock, since another writer removed it: a turn, and the lock
        // is free to take.
        assert!(remove_left_behind().expect("a turn"));
        assert!(!has_lock(dir.path()));
        assert!(!breaking.exists());
    }

    /// A writer held up until its lock was taken for left behind lets go
    /// of nothing: the file at the lock's place is another writer's.
    #[test]
    fn a_writer_removes_no_lock_but_its_own() {
        let dir = devnet();
        let clock = ScriptedClock::after(Duration::ZERO);
        let take = || Lock::take(dir.path(), LOCK_TIMING, clock.as_ref()).expect("the lock");
        let held = || fs::read(lock_path(dir.path())).expect("a lock file");

        let held_up = take();
        assert_eq!(held(), held_up.token.as_bytes());
        // The writer is held up until its lock is ten seconds old, and the
        // next writer takes the lock.
        OpenOptions::new()
            .write(true)
            .open(lock_path(dir.path()))
            .and_then(|lock| lock.set_modified(script_start() - secs(10)))
            .expect("the lock file's time is set");
        let next = take();
        assert_ne!(next.token, held_up.token);
        assert_eq!(held(), next.token.as_bytes());
        assert_eq!(clock.pauses(), []);

        // The first writer comes round and lets go. The lock is still the
        // second writer's.
        drop(held_up);
        assert_eq!(held(), next.token.as_bytes());
        drop(next);
        assert!(!has_lock(dir.path()));

        // A writer whose lock file is gone removes nothing either, and a
        // lock is taken after it as after any other.
        let gone = take();
        fs::remove_file(lock_path(dir.path())).expect("the lock is removed");
        leave_lock_at(dir.path(), script_start());
        drop(gone);
        assert_eq!(held(), b"");
    }

    /// A writer that stopped in its turn to remove a lock leaves the file
    /// of its turn behind. No writer removes that one: writers give up
    /// until it is removed by hand.
    #[test]
    fn a_turn_that_was_not_ended_is_not_ended_by_another_writer() {
        let dir = devnet();
        let clock = ScriptedClock::after(secs(3600));
        leave_lock(dir.path());
        File::create(break_path(dir.path()))
            .and_then(|breaking| breaking.set_modified(script_start()))
            .expect("a turn left behind");

        let mut chain = open_with(dir.path(), 3, &clock);
        let refused = chain.submit(gift(1));
        assert!(is_unavailable(&refused), "{refused:?}");
        assert_eq!(clock.pauses().len(), 500);
        assert!(has_lock(dir.path()));
        assert!(break_path(dir.path()).exists());
        assert_eq!(log_of(dir.path()), "");

        // With that file removed, the lock left behind is removed like
        // any other.
        fs::remove_file(break_path(dir.path())).expect("removed by hand");
        assert_eq!(chain.submit(gift(1)).expect("a line"), 1);
        assert!(!has_lock(dir.path()));
        assert!(!break_path(dir.path()).exists());
    }

    /// A writer that cannot remove a lock left behind ends its turn all
    /// the same. The failure is its answer, and it leaves no file of a
    /// turn, which would stop every writer after it.
    #[cfg(unix)]
    #[test]
    fn a_turn_is_ended_when_the_lock_left_behind_cannot_be_removed() {
        let dir = devnet();
        let clock = ScriptedClock::after(secs(10));
        let (lock, breaking) = (lock_path(dir.path()), break_path(dir.path()));
        // At the lock's place, last written ten seconds ago, and not to
        // be removed as a file is: a directory.
        fs::create_dir(&lock).expect("a directory at the lock's place");
        File::open(&lock)
            .and_then(|lock| lock.set_modified(script_start()))
            .expect("the directory's time is set");

        let failed = Lock::remove_left_behind(&lock, &breaking, LOCK_TIMING, clock.as_ref());
        assert!(matches!(failed, Err(ChainError::Io(_))), "{failed:?}");
        assert!(lock.is_dir());
        assert!(!breaking.exists());

        // A writer that comes for the lock has that answer at once.
        let mut chain = open_with(dir.path(), 3, &clock);
        let failed = chain.submit(gift(1));
        assert!(matches!(failed, Err(ChainError::Io(_))), "{failed:?}");
        assert_eq!(clock.pauses(), []);
        assert!(lock.is_dir());
        assert!(!breaking.exists());
        assert_eq!(log_of(dir.path()), "");

        // Once the directory is out of the way, a lock left behind is
        // removed like any other: no turn stands in the way.
        fs::remove_dir(&lock).expect("removed by hand");
        leave_lock(dir.path());
        assert_eq!(chain.submit(gift(1)).expect("a line"), 1);
        assert_eq!(clock.pauses(), []);
        assert!(!has_lock(dir.path()));
        assert!(!breaking.exists());
    }

    /// Only a lock that is held is waited for. Any other failure to
    /// create the lock file is the answer.
    #[test]
    fn a_lock_that_cannot_be_created_is_an_error_at_once() {
        let parent = tempfile::tempdir().expect("a temporary directory");
        let dir = parent.path().join("chain");
        DevnetChain::init(&dir, &GENESIS).expect("a new devnet");
        let clock = ScriptedClock::after(Duration::ZERO);
        let mut chain = open_with(&dir, 3, &clock);

        fs::rename(&dir, parent.path().join("away")).expect("moved away");
        let failed = chain.submit(gift(1));
        assert!(is_io(&failed, io::ErrorKind::NotFound), "{failed:?}");
        let failed = Lock::take(&dir, LOCK_TIMING, clock.as_ref()).map(|_| ());
        assert!(is_io(&failed, io::ErrorKind::NotFound), "{failed:?}");
        assert_eq!(clock.pauses(), []);
    }

    /// A chain is opened with the operating system's clock for its lock.
    /// The lock files here are dated an hour to either side of it, and no
    /// writer waits.
    #[test]
    fn a_chain_s_lock_goes_by_the_operating_system_s_clock() {
        let dir = devnet();
        let hour = secs(3600);
        leave_lock_at(dir.path(), SystemTime::now() - hour);
        let mut chain = open(dir.path());
        assert_eq!(chain.submit(gift(1)).expect("a line"), 1);
        assert!(!has_lock(dir.path()));

        // A lock dated ahead of that clock is not left behind, whatever
        // age that takes.
        leave_lock_at(dir.path(), SystemTime::now() + hour);
        let clock = OsLockClock {
            origin: Instant::now(),
        };
        for stale in [LOCK_TIMING.stale, Duration::ZERO] {
            assert!(!left_behind(&lock_path(dir.path()), stale, &clock));
        }
    }

    /// Whether the chain has a block after the slot is looked at again
    /// under the lock: a process that waited for the lock while another
    /// appended the block appends none.
    #[test]
    fn a_process_that_waited_for_the_lock_looks_again() {
        let dir = devnet();
        let clock = ScriptedClock::after(Duration::ZERO);
        leave_lock(dir.path());
        // The process sees a chain with no block and waits for the lock.
        // Meanwhile the holder appends a block and lets go.
        let (log, lock) = (dir.path().join("chain.log"), lock_path(dir.path()));
        clock.during_pause(0, move || {
            fs::write(log, format!("{}\n", tick(8).line())).expect("the holder's line");
            fs::remove_file(lock).expect("the lock is let go");
        });

        let mut waiting = open_with(dir.path(), 9, &clock);
        waiting.ensure_block_after(Slot(3)).expect("asked");
        // It waited, so it had seen no block; and it appended none.
        assert_eq!(clock.pauses(), [ms(10)]);
        assert_eq!(log_of(dir.path()), format!("{}\n", tick(8).line()));
        assert!(!has_lock(dir.path()));
    }

    #[test]
    fn a_writer_waits_for_the_lock_and_writes_after_its_holder() {
        let dir = devnet();
        let clock = ScriptedClock::after(Duration::ZERO);
        leave_lock(dir.path());
        // The holder writes its line while the writer waits, and then
        // lets the lock go.
        let (log, lock) = (dir.path().join("chain.log"), lock_path(dir.path()));
        clock.during_pause(2, move || {
            fs::write(log, format!("{}\n", tick(7).line())).expect("the holder's line");
            fs::remove_file(lock).expect("the lock is let go");
        });

        // The writer's line is the second.
        let mut chain = open_with(dir.path(), 9, &clock);
        assert_eq!(chain.submit(gift(1)).expect("a line"), 2);
        assert_eq!(clock.pauses(), [ms(10); 3]);
        assert!(!has_lock(dir.path()));
        assert_eq!(slots(&mut chain), [7, 9]);
        assert_eq!(effects(&mut chain), [false, true]);
    }

    #[test]
    fn asked_for_a_block_it_need_not_append_a_writer_does_not_take_the_lock() {
        let dir = devnet();
        let clock = ScriptedClock::after(Duration::ZERO);
        let mut asked = open_with(dir.path(), 9, &clock);
        // Another process appends a block at slot 5, and the lock is held.
        open_at(dir.path(), 5).submit(gift(1)).expect("a line");
        leave_lock(dir.path());

        // The chain has a block after slot 4, and the writer's slot is not
        // after slot 9: neither waits for the lock.
        asked.ensure_block_after(Slot(4)).expect("nothing to do");
        asked.ensure_block_after(Slot(9)).expect("nothing to do");
        assert_eq!(clock.pauses(), []);
        assert_eq!(slots(&mut asked), [5]);
        assert!(has_lock(dir.path()));

        // A block it has to append does.
        let refused = asked.ensure_block_after(Slot(5));
        assert!(is_unavailable(&refused), "{refused:?}");
        assert_eq!(clock.pauses().len(), 500);
    }

    /// How often the tests with several writers at one lock left behind
    /// are run. Which writer comes first is the scheduler's to say, so one
    /// run shows little.
    const ROUNDS: usize = 100;
    /// How many writers come to the lock together in those tests.
    const TOGETHER: u64 = 8;

    /// The plan's "a stale lock is removed", with several writers that
    /// find the lock together: each still holds the lock alone, so each
    /// is told the height its own line has.
    #[test]
    fn writers_that_find_a_lock_left_behind_together_write_one_after_another() {
        for _ in 0..ROUNDS {
            let dir = devnet();
            leave_lock(dir.path());
            let clock = ScriptedClock::standing_after(secs(11));
            let together = Arc::new(Barrier::new(usize::try_from(TOGETHER).expect("a few")));
            let writers: Vec<_> = (0..TOGETHER)
                .map(|writer| {
                    let mut chain = open_with(dir.path(), writer, &clock);
                    let together = together.clone();
                    std::thread::spawn(move || {
                        let tx = gift(writer);
                        let id = devnet_tx_hash(&tx);
                        together.wait();
                        (chain.submit(tx).expect("a line"), id)
                    })
                })
                .collect();
            let written: Vec<(u64, Hash32)> = writers
                .into_iter()
                .map(|writer| writer.join().expect("the writer ends"))
                .collect();

            let mut chain = open(dir.path());
            let heights: BTreeSet<u64> = written.iter().map(|(height, _)| *height).collect();
            assert_eq!(heights, (1..=TOGETHER).collect());
            for (height, id) in written {
                let found = chain
                    .transactions(&[WATCHED], height - 1, height)
                    .expect("a range");
                assert_eq!(hashes(&found), [id]);
            }
            assert!(!has_lock(dir.path()));
            assert!(!break_path(dir.path()).exists());
        }
    }

    /// And of several processes asked for a block that find the lock left
    /// behind together, one appends.
    #[test]
    fn of_processes_that_find_a_lock_left_behind_together_one_appends_the_block() {
        for _ in 0..ROUNDS {
            let dir = devnet();
            leave_lock(dir.path());
            let clock = ScriptedClock::standing_after(secs(11));
            let together = Arc::new(Barrier::new(usize::try_from(TOGETHER).expect("a few")));
            let asked: Vec<_> = (0..TOGETHER)
                .map(|_| {
                    let mut chain = open_with(dir.path(), 9, &clock);
                    let together = together.clone();
                    std::thread::spawn(move || {
                        together.wait();
                        chain.ensure_block_after(Slot(3))
                    })
                })
                .collect();
            for thread in asked {
                thread.join().expect("the thread ends").expect("asked");
            }
            assert_eq!(log_of(dir.path()), format!("{}\n", tick(9).line()));
            assert!(!has_lock(dir.path()));
            assert!(!break_path(dir.path()).exists());
        }
    }

    #[test]
    fn the_lock_is_let_go_when_the_append_fails() {
        let dir = devnet();
        let mut chain = open(dir.path());
        fs::rename(dir.path().join("chain.log"), dir.path().join("away")).expect("moved away");
        let failed = chain.submit(gift(1));
        assert!(is_io(&failed, io::ErrorKind::NotFound), "{failed:?}");
        assert!(!has_lock(dir.path()));
    }

    #[test]
    fn several_writers_write_whole_lines() {
        const WRITERS: u64 = 4;
        const EACH: u64 = 12;
        let dir = devnet();
        let writers: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let mut chain = open_at(dir.path(), writer);
                std::thread::spawn(move || {
                    (0..EACH)
                        .map(|n| {
                            let tx = gift(writer * 100 + n);
                            let id = devnet_tx_hash(&tx);
                            (chain.submit(tx).expect("a line"), id)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let written: Vec<(u64, Hash32)> = writers
            .into_iter()
            .flat_map(|writer| writer.join().expect("the writer ends"))
            .collect();

        // Every line is a record, and the log ends with a line's end.
        let log = log_of(dir.path());
        assert!(log.ends_with('\n'));
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 48);
        for line in &lines {
            assert!(Record::read(line.as_bytes()).is_ok(), "{line}");
        }
        assert!(!has_lock(dir.path()));

        // Each writer was told the height its line has.
        let mut chain = open(dir.path());
        assert_eq!(chain.tip().expect("a tip").height, WRITERS * EACH);
        let heights: BTreeSet<u64> = written.iter().map(|(height, _)| *height).collect();
        assert_eq!(heights, (1..=WRITERS * EACH).collect());
        for (height, id) in written {
            let found = chain
                .transactions(&[WATCHED], height - 1, height)
                .expect("a range");
            assert_eq!(hashes(&found), [id]);
        }
    }

    /// What the lock does not give, the write does. Here every lock file
    /// is taken for left behind as soon as it is seen, so the lock orders
    /// nobody and the writers append at the same time: each line is still
    /// whole.
    #[test]
    fn writers_the_lock_does_not_order_still_write_whole_lines() {
        const WRITERS: u64 = 6;
        const EACH: u64 = 20;
        let no_order = LockTiming {
            retry: Duration::ZERO,
            give_up: LOCK_TIMING.give_up,
            stale: Duration::ZERO,
        };
        for _ in 0..8 {
            let dir = devnet();
            let together = Arc::new(Barrier::new(usize::try_from(WRITERS).expect("a few")));
            let writers: Vec<_> = (0..WRITERS)
                .map(|writer| {
                    let mut chain = open_at(dir.path(), writer).with_lock_timing(no_order);
                    let together = together.clone();
                    std::thread::spawn(move || {
                        together.wait();
                        for n in 0..EACH {
                            chain.submit(gift(writer * 100 + n)).expect("a line");
                        }
                    })
                })
                .collect();
            for writer in writers {
                writer.join().expect("the writer ends");
            }

            // Every submitted record is a line of its own, and the log
            // ends with a line's end. A writer that read the log while
            // another's line was half written ended that line itself, as
            // it would one left unfinished: that leaves a line with
            // nothing in it, which is no part of a record.
            let log = log_of(dir.path());
            assert!(log.ends_with('\n'));
            let records: Vec<&str> = log.lines().filter(|line| !line.is_empty()).collect();
            for line in &records {
                assert!(Record::read(line.as_bytes()).is_ok(), "{line}");
            }
            assert_eq!(count(records.len()), WRITERS * EACH);
        }
    }

    // ---- the file goes away, or shrinks ----

    #[test]
    fn while_the_log_is_away_the_chain_answers_with_an_error() {
        let dir = devnet();
        let mut chain = open_at(dir.path(), 4);
        chain.submit(gift(1)).expect("a line");
        let log = dir.path().join("chain.log");
        let away = dir.path().join("away");
        fs::rename(&log, &away).expect("moved away");

        let gone = io::ErrorKind::NotFound;
        assert!(is_io(&chain.tip(), gone));
        assert!(is_io(&chain.block_at(1), gone));
        assert!(is_io(&chain.block_at(0), gone));
        assert!(is_io(&chain.transactions(&[WATCHED], 0, 1), gone));
        assert!(is_io(&chain.took_effect(1), gone));
        assert!(is_io(&chain.submit(gift(2)), gone));
        assert!(is_io(&chain.ensure_block_after(Slot(0)), gone));
        // No writer made a log of its own meanwhile.
        assert!(!log.exists());
        assert!(!has_lock(dir.path()));
        // What does not come from the log is still answered.
        assert_eq!(chain.clock_anchor().expect("an anchor").unix_ms, START_MS);

        // Back with a line more, the chain goes on from where it was.
        fs::rename(&away, &log).expect("moved back");
        write_lines(dir.path(), &[TICK_LINE]);
        assert_eq!(chain.tip().expect("a tip").height, 2);
        assert_eq!(slots(&mut chain), [4, 42]);
        assert_eq!(chain.submit(gift(2)).expect("a line"), 3);
    }

    #[test]
    fn a_log_shorter_than_it_was_is_refused() {
        let dir = devnet();
        let mut chain = open(dir.path());
        chain.submit(gift(1)).expect("a line");
        let one = log_of(dir.path());
        chain.submit(gift(2)).expect("a line");
        assert_eq!(chain.tip().expect("a tip").height, 2);

        fs::write(dir.path().join("chain.log"), &one).expect("the log is cut");
        assert!(is_malformed(&chain.tip()));
        assert!(is_malformed(&chain.block_at(1)));
        assert!(is_malformed(&chain.submit(gift(3))));
        assert_eq!(log_of(dir.path()), one);
        assert!(!has_lock(dir.path()));
        // A chain opened now reads what the file is.
        assert_eq!(open(dir.path()).tip().expect("a tip").height, 1);
    }

    // ---- generated histories ----

    const PARAMS: Hash28 = [0x50; 28];
    const NODES: Hash28 = [0x4e; 28];
    const TOPICS: Hash28 = [0x54; 28];
    const DEPOSIT: u64 = 100;

    /// Every credential the generated histories pay to.
    const ALL: [Hash28; 4] = [PARAMS, NODES, TOPICS, ELSEWHERE];

    /// The rules of the generated histories: a proof is valid if it begins
    /// with a 1, and a topic's identifier is the CIP's.
    struct Rules;

    impl RegistryRules for Rules {
        fn proof_valid(
            &self,
            _: Option<&Hash28>,
            _: &[u8; 32],
            _: &Credential,
            _: Option<&[u8; 32]>,
            proof: &[u8; 64],
        ) -> bool {
            proof[0] == 1
        }

        fn topic_id(&self, first_input: &OutputRef, _: &crate::chain::TopicAuthority) -> [u8; 32] {
            topic_id::derive(first_input)
        }
    }

    fn parameters() -> ParametersDatum {
        ParametersDatum {
            node_registry: NODES,
            topic_registry: TOPICS,
            t_epoch: 600,
            anchor_epoch: EpochIndex::new(2),
            anchor_slot: Slot(1000),
            pending: None,
            authority: Authority::Authorised(Credential::Key([0xa7; 28])),
            cutoff_margin: 5,
            min_notice: 20,
            deposit: DEPOSIT,
            withdrawal_delay: 2,
            beacon: BeaconSource::Deterministic {
                seed: b"seed".to_vec(),
                lead: 10,
            },
        }
    }

    /// One output of a generated transaction.
    #[derive(Clone, Debug)]
    enum Out {
        /// A parameter output: the deployment's, or one with another epoch
        /// length.
        Parameters(bool),
        /// A registration of node `key`, with a proof or without, holding
        /// the deposit or less.
        Node { key: u8, proven: bool, held: bool },
        /// A topic, with the identifier its transaction derives or a fixed
        /// one, open or restricted.
        Topic { derived: bool, restricted: bool },
        /// An output at one of the three scripts with a datum that is none.
        Junk(u8),
        /// An output elsewhere, with a token and no datum.
        Elsewhere,
    }

    /// One line of a generated history.
    #[derive(Clone, Debug)]
    enum Step {
        Tick(u64),
        /// A transaction: which earlier outputs it spends, which of four
        /// outputs of nobody's it spends besides, what it creates, whether
        /// Alice signs, and whether its record states its identifier.
        Tx {
            slot: u64,
            spends: Vec<usize>,
            fuel: Vec<u8>,
            outputs: Vec<Out>,
            signed: bool,
            stated: bool,
        },
        /// An earlier transaction written again.
        Again {
            slot: u64,
            which: usize,
        },
        /// A line that is not a record.
        Garbage(u8),
    }

    fn any_out() -> impl Strategy<Value = Out> {
        prop_oneof![
            1 => any::<bool>().prop_map(Out::Parameters),
            16 => (1_u8..4, prop::bool::weighted(0.9), prop::bool::weighted(0.9))
                .prop_map(|(key, proven, held)| Out::Node { key, proven, held }),
            12 => (prop::bool::weighted(0.8), any::<bool>())
                .prop_map(|(derived, restricted)| Out::Topic { derived, restricted }),
            3 => (0_u8..3).prop_map(Out::Junk),
            6 => Just(Out::Elsewhere),
        ]
    }

    fn any_step() -> impl Strategy<Value = Step> {
        let tx = (
            0_u64..40,
            proptest::collection::vec(0_usize..64, 0..3),
            proptest::collection::vec(0_u8..4, 0..2),
            proptest::collection::vec(any_out(), 0..4),
            prop::bool::weighted(0.8),
            prop::bool::weighted(0.92),
        )
            .prop_map(|(slot, spends, fuel, outputs, signed, stated)| Step::Tx {
                slot,
                spends,
                fuel,
                outputs,
                signed,
                stated,
            });
        prop_oneof![
            2 => (0_u64..40).prop_map(Step::Tick),
            12 => tx,
            2 => (0_u64..40, 0_usize..64).prop_map(|(slot, which)| Step::Again { slot, which }),
            1 => (0_u8..4).prop_map(Step::Garbage),
        ]
    }

    /// A history: whether it begins with the deployment's parameter output,
    /// and its lines.
    fn any_history() -> impl Strategy<Value = (bool, Vec<Step>)> {
        (
            prop::bool::weighted(0.9),
            proptest::collection::vec(any_step(), 0..24),
        )
    }

    /// The lines that are not records, by number.
    const GARBAGE: [&str; 4] = ["", "not a record", "830101182A", "830101182a00"];

    /// What a step is on the chain: a record, or a line that is none.
    #[derive(Clone, Debug)]
    enum Written {
        Record(Record),
        Garbage(&'static str),
    }

    /// Writes the lines of a history, keeping the outputs its transactions
    /// make for later ones to spend.
    #[derive(Default)]
    struct Writer {
        made: Vec<OutputRef>,
        txs: Vec<DevnetTx>,
    }

    impl Writer {
        /// The transaction that creates the deployment's parameter output.
        /// No generated transaction spends that output: one that did would
        /// leave most histories without parameters.
        fn deployment(&mut self) -> Written {
            let line = self.step(&Step::Tx {
                slot: 1,
                spends: Vec::new(),
                fuel: Vec::new(),
                outputs: vec![Out::Parameters(false)],
                signed: false,
                stated: true,
            });
            self.made.clear();
            line
        }

        fn step(&mut self, step: &Step) -> Written {
            match step {
                Step::Tick(slot) => Written::Record(tick(*slot)),
                Step::Garbage(which) => Written::Garbage(GARBAGE[usize::from(*which)]),
                Step::Again { slot, which } => match self.txs.len() {
                    0 => Written::Record(tick(*slot)),
                    count => {
                        Written::Record(Record::of(Slot(*slot), self.txs[which % count].clone()))
                    }
                },
                Step::Tx {
                    slot,
                    spends,
                    fuel,
                    outputs,
                    signed,
                    stated,
                } => {
                    let mut inputs = Vec::new();
                    if !self.made.is_empty() {
                        for which in spends {
                            inputs.push(self.made[which % self.made.len()]);
                        }
                    }
                    for n in fuel {
                        inputs.push(out(0xf0 | n, 0));
                    }
                    let first = inputs.iter().min().copied();
                    let tx = DevnetTx {
                        inputs,
                        outputs: outputs.iter().map(|out| Self::output(out, first)).collect(),
                        signers: if *signed { vec![ALICE] } else { Vec::new() },
                    };
                    let mut tx_hash = devnet_tx_hash(&tx);
                    for index in (0_u32..).take(tx.outputs.len()) {
                        self.made.push(OutputRef {
                            tx_id: tx_hash,
                            index,
                        });
                    }
                    self.txs.push(tx.clone());
                    if !stated {
                        tx_hash[0] ^= 0x80;
                    }
                    Written::Record(Record::Tx {
                        slot: Slot(*slot),
                        tx_hash,
                        tx,
                    })
                }
            }
        }

        fn output(out: &Out, first: Option<OutputRef>) -> DevnetOutput {
            let with = |payment: Hash28, lovelace: u64, datum: Vec<u8>| DevnetOutput {
                payment,
                lovelace,
                tokens: Vec::new(),
                inline_datum: Some(datum),
            };
            match *out {
                Out::Parameters(changed) => {
                    let mut datum = parameters();
                    if changed {
                        datum.t_epoch = 700;
                    }
                    with(PARAMS, 2, encode_parameters(&datum))
                }
                Out::Node { key, proven, held } => {
                    let datum = NodeDatum {
                        node_id: [key; 32],
                        pq_root: None,
                        seq: 0,
                        operator: Credential::Key(ALICE),
                        topics: BTreeSet::from([[0x71; 32]]),
                        endpoints: Vec::new(),
                        deposit: DEPOSIT,
                        registered_epoch: EpochIndex::new(3),
                        state: NodeEntryState::Active,
                        proof: [u8::from(proven); 64],
                    };
                    let lovelace = if held { DEPOSIT } else { DEPOSIT - 1 };
                    with(NODES, lovelace, encode_node(&datum))
                }
                Out::Topic {
                    derived,
                    restricted,
                } => {
                    let datum = TopicDatum {
                        topic_id: match first {
                            Some(first) if derived => topic_id::derive(&first),
                            _ => [0x7b; 32],
                        },
                        authority: crate::chain::TopicAuthority::Key([0x0e; 28]),
                        quorum: 1,
                        pending: None,
                        seq: 0,
                        policy: if restricted {
                            DatumPolicy::restricted_ed25519([[7; 32]])
                        } else {
                            DatumPolicy::Open
                        },
                        retention: 3,
                        state: TopicEntryState::Live,
                    };
                    with(TOPICS, 2, encode_topic(&datum))
                }
                Out::Junk(at) => with(
                    [PARAMS, NODES, TOPICS][usize::from(at)],
                    DEPOSIT,
                    vec![0xff],
                ),
                Out::Elsewhere => DevnetOutput {
                    payment: ELSEWHERE,
                    lovelace: 1,
                    tokens: vec![Token {
                        policy: [0x70; 28],
                        name: b"t".to_vec(),
                        quantity: 3,
                    }],
                    inline_datum: None,
                },
            }
        }
    }

    /// What a history writes, line by line.
    fn written(deployed: bool, steps: &[Step]) -> Vec<Written> {
        let mut writer = Writer::default();
        let mut lines = Vec::new();
        if deployed {
            lines.push(writer.deployment());
        }
        lines.extend(steps.iter().map(|step| writer.step(step)));
        lines
    }

    /// Whether each of `lines` has a transaction that takes effect, by the
    /// rules written here a second time: the stated identifier is the
    /// content's, no earlier transaction that took effect has it, and none
    /// spent one of the inputs.
    fn expected_effects(lines: &[Written]) -> Vec<bool> {
        let mut applied = BTreeSet::new();
        let mut spent = BTreeSet::new();
        lines
            .iter()
            .map(|line| {
                let Written::Record(Record::Tx { tx_hash, tx, .. }) = line else {
                    return false;
                };
                let takes = *tx_hash == devnet_tx_hash(tx)
                    && !applied.contains(tx_hash)
                    && tx.inputs.iter().all(|input| !spent.contains(input));
                if takes {
                    applied.insert(*tx_hash);
                    spent.extend(tx.inputs.iter().copied());
                }
                takes
            })
            .collect()
    }

    /// The chain in memory that has `lines`: a record is a block of its
    /// one transaction, and a tick, a line that is no record and a record
    /// that misstates its identifier are blocks of none.
    fn in_memory(lines: &[Written]) -> MemoryChain {
        let anchor = ClockAnchor {
            slot: Slot(0),
            unix_ms: START_MS,
            slot_length_ms: SLOT_MS,
        };
        let mut chain = MemoryChain::new(anchor, NetworkKind::Devnet);
        for line in lines {
            match line {
                Written::Garbage(_) => chain.push_block(Slot(0), Vec::new()),
                Written::Record(Record::Tick { slot }) => chain.push_block(*slot, Vec::new()),
                Written::Record(Record::Tx { slot, tx_hash, tx }) => {
                    let txs = if *tx_hash == devnet_tx_hash(tx) {
                        vec![MemoryTx {
                            tx_hash: *tx_hash,
                            inputs: tx.inputs.clone(),
                            outputs: tx
                                .outputs
                                .iter()
                                .map(|output| MemoryOutput {
                                    payment: output.payment,
                                    lovelace: output.lovelace,
                                    tokens: output.tokens.clone(),
                                    inline_datum: output.inline_datum.clone(),
                                })
                                .collect(),
                            required_signers: tx.signers.clone(),
                        }]
                    } else {
                        Vec::new()
                    };
                    chain.push_block(*slot, txs)
                }
            };
        }
        chain
    }

    /// The registries read from `chain` as a follower reads them: asking
    /// for the credentials the index says to watch, and again when what it
    /// was given names the registries. With the view: how many outputs
    /// were read as nothing, and how many node outputs are held.
    fn registries(chain: &mut dyn ChainSource) -> (Result<RegistryView, ViewError>, u64, usize) {
        let config = DeploymentConfig {
            parameter_script: PARAMS,
            parameter_token: None,
        };
        let index = RegistryIndex::new(config, Arc::new(Rules));
        let tip = chain.tip().expect("a tip").height;
        let mut watched = index.watched();
        loop {
            let mut read = index.clone();
            for tx in chain.transactions(&watched, 0, tip).expect("up to the tip") {
                read.apply(&tx).expect("the chain's order");
            }
            if read.watched() == watched {
                return (read.view(), read.unread(), read.node_outputs());
            }
            watched = read.watched();
        }
    }

    /// Which kind of error an answer is, or the answer.
    fn kind<T>(answer: Result<T, ChainError>) -> Result<T, &'static str> {
        answer.map_err(|error| match error {
            ChainError::Unavailable(_) => "unavailable",
            ChainError::Malformed(_) => "malformed",
            ChainError::DeepRollback { .. } => "deep rollback",
            ChainError::RangeTooLarge { .. } => "range too large",
            ChainError::Io(_) => "storage",
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        /// A history written to the file by two writers in turn and read
        /// back is the history pushed onto a chain in memory: the same
        /// heights and slots, the same transactions for every set of
        /// credentials and every range, and the same registries.
        #[test]
        fn a_history_read_through_the_file_is_the_history_in_memory(
            (deployed, steps) in any_history(),
            turns in proptest::collection::vec(any::<bool>(), 25),
            ranges in proptest::collection::vec((0_u64..28, 0_u64..28), 4),
        ) {
            let lines = written(deployed, &steps);
            let dir = devnet();
            let mut writers = [open(dir.path()), open(dir.path())];
            for ((line, turn), height) in lines.iter().zip(turns.iter().cycle()).zip(1_u64..) {
                match line {
                    Written::Record(record) => {
                        let writer = &mut writers[usize::from(*turn)];
                        prop_assert_eq!(writer.append(record).expect("a line"), height);
                    }
                    Written::Garbage(line) => write_lines(dir.path(), &[line]),
                }
            }
            let mut memory = in_memory(&lines);
            let tip = memory.tip().expect("a tip");
            let effects = expected_effects(&lines);

            let mut reader = open(dir.path());
            let [one, other] = &mut writers;
            for file in [&mut reader, one, other] {
                let file_tip = file.tip().expect("a tip");
                prop_assert_eq!((file_tip.height, file_tip.slot), (tip.height, tip.slot));
                for height in 0..=tip.height {
                    prop_assert_eq!(
                        file.block_at(height).expect("a block").slot,
                        memory.block_at(height).expect("a block").slot
                    );
                }
                prop_assert_eq!(
                    kind(file.block_at(tip.height + 1)),
                    kind(memory.block_at(tip.height + 1))
                );
                for (took, height) in effects.iter().zip(1_u64..) {
                    prop_assert_eq!(file.took_effect(height).expect("a block"), *took);
                }

                let sets: [&[Hash28]; 6] =
                    [&ALL, &[PARAMS], &[NODES], &[TOPICS, PARAMS], &[ELSEWHERE], &[]];
                for watched in sets {
                    prop_assert_eq!(
                        file.transactions(watched, 0, tip.height).expect("up to the tip"),
                        memory.transactions(watched, 0, tip.height).expect("up to the tip")
                    );
                }
                for (after, upto) in &ranges {
                    prop_assert_eq!(
                        kind(file.transactions(&ALL, *after, *upto)),
                        kind(memory.transactions(&ALL, *after, *upto))
                    );
                }
                prop_assert_eq!(registries(file), registries(&mut memory));
            }
        }

        /// Two readers of one file agree block by block, hashes and all,
        /// whether they read the file as it grows or once it is whole, and
        /// however the bytes arrive: a reader never takes a part of a line
        /// for a block.
        #[test]
        fn two_readers_of_one_file_agree_block_by_block(
            (deployed, steps) in any_history(),
            cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..10),
        ) {
            let lines: Vec<(Vec<u8>, Option<Slot>)> = written(deployed, &steps)
                .into_iter()
                .map(|line| match line {
                    Written::Record(record) => (record.line().into_bytes(), Some(record.slot())),
                    Written::Garbage(line) => (line.as_bytes().to_vec(), None),
                })
                .collect();
            let mut content = Vec::new();
            for (line, _) in &lines {
                content.extend_from_slice(line);
                content.push(b'\n');
            }
            let ends: Vec<usize> = content
                .iter()
                .zip(1_usize..)
                .filter(|(byte, _)| **byte == b'\n')
                .map(|(_, end)| end)
                .collect();
            let mut cuts: Vec<usize> = cuts
                .iter()
                .map(|cut| cut.index(content.len() + 1))
                .collect();
            cuts.push(content.len());
            cuts.sort_unstable();

            // One reader reads after every piece that is written, and has
            // as many blocks as lines have ended.
            let dir = devnet();
            let mut follower = open(dir.path());
            let mut done = 0;
            for cut in cuts {
                write_raw(dir.path(), &content[done..cut]);
                done = cut;
                let ended = ends.iter().take_while(|end| **end <= done).count();
                let ended = u64::try_from(ended).expect("a count");
                prop_assert_eq!(follower.tip().expect("a tip").height, ended);
            }
            let mut late = open(dir.path());

            // The blocks, by the rules written here: the hash over the
            // parent's and the line, the slot the greatest stated so far.
            let mut parent = START;
            for ((line, stated), height) in lines.iter().zip(1_u64..) {
                let block = BlockRef {
                    height,
                    slot: stated.map_or(parent.slot, |slot| slot.max(parent.slot)),
                    hash: block_hash(&parent.hash, line),
                };
                prop_assert_eq!(follower.block_at(height).expect("a block"), block);
                prop_assert_eq!(late.block_at(height).expect("a block"), block);
                prop_assert_eq!(
                    follower.took_effect(height).expect("a block"),
                    late.took_effect(height).expect("a block")
                );
                parent = block;
            }
            prop_assert_eq!(follower.tip().expect("a tip"), parent);
            prop_assert_eq!(late.tip().expect("a tip"), parent);
            prop_assert_eq!(
                follower.transactions(&ALL, 0, parent.height).expect("up to the tip"),
                late.transactions(&ALL, 0, parent.height).expect("up to the tip")
            );
        }
    }

    /// What of the cases the properties are about a history reaches.
    fn reached(deployed: bool, steps: &[Step]) -> BTreeSet<&'static str> {
        let lines = written(deployed, steps);
        let effects = expected_effects(&lines);
        let mut reached = BTreeSet::new();

        let mut applied = BTreeSet::new();
        let mut spent = BTreeSet::new();
        let mut greatest = 0;
        for (line, took) in lines.iter().zip(&effects) {
            match line {
                Written::Garbage(_) => {
                    reached.insert("a line that is no record");
                }
                Written::Record(record) => {
                    if record.slot().0 < greatest {
                        reached.insert("a slot below the one before");
                    }
                    greatest = greatest.max(record.slot().0);
                    if let Record::Tx { tx_hash, tx, .. } = record {
                        if *tx_hash != devnet_tx_hash(tx) {
                            reached.insert("a misstated identifier");
                        } else if applied.contains(tx_hash) {
                            reached.insert("a transaction written again");
                        } else if tx.inputs.iter().any(|input| spent.contains(input)) {
                            reached.insert("a double spend");
                        }
                        if *took {
                            applied.insert(*tx_hash);
                            spent.extend(tx.inputs.iter().copied());
                        }
                    }
                }
            }
        }

        let mut memory = in_memory(&lines);
        let tip = memory.tip().expect("a tip").height;
        let spends_only = memory
            .transactions(&[NODES, TOPICS], 0, tip)
            .expect("up to the tip")
            .iter()
            .any(|tx| tx.outputs.is_empty());
        if spends_only {
            reached.insert("a transaction that only spends at a registry");
        }
        match registries(&mut memory).0 {
            Ok(view) => {
                if !view.nodes.is_empty() {
                    reached.insert("a view with a node entry");
                }
                if !view.topics.is_empty() {
                    reached.insert("a view with a topic entry");
                }
            }
            Err(_) => {
                reached.insert("no view");
            }
        }
        reached
    }

    /// The generated histories reach what the properties are about.
    #[test]
    fn the_generated_histories_reach_the_cases() {
        use proptest::strategy::ValueTree;
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

        let rng = TestRng::deterministic_rng(RngAlgorithm::ChaCha);
        let mut runner = TestRunner::new_with_rng(Config::default(), rng);
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for _ in 0..256 {
            let (deployed, steps) = any_history()
                .new_tree(&mut runner)
                .expect("a history")
                .current();
            for case in reached(deployed, &steps) {
                *counts.entry(case).or_default() += 1;
            }
        }
        for (what, least) in [
            ("a line that is no record", 64),
            ("a slot below the one before", 128),
            ("a misstated identifier", 64),
            ("a transaction written again", 80),
            ("a double spend", 96),
            ("a transaction that only spends at a registry", 48),
            ("a view with a node entry", 64),
            ("a view with a topic entry", 56),
            ("no view", 24),
        ] {
            let count = counts.remove(what).unwrap_or(0);
            assert!(
                count >= least,
                "{what}: {count} of 256, at least {least} wanted"
            );
        }
        // Every case `reached` names is asked for above.
        assert_eq!(counts, BTreeMap::new());
    }
}
