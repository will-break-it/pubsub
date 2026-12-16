//! Plutus Data: the value an inline datum holds, decoded from and encoded to
//! its CBOR form.
//!
//! A datum is read from the chain, so its bytes are untrusted. [`decode`]
//! reads them without recursion deeper than [`MAX_DEPTH`], produces at most
//! [`MAX_NODES`] values, allocates nothing whose size the input states
//! without supplying the bytes, and answers every input with a value or an
//! error.
//!
//! What is accepted, item by item:
//!
//! | Value | CBOR |
//! | --- | --- |
//! | constructor `i`, `i ≤ 6` | tag `121 + i` around the array of fields |
//! | constructor `i`, `7 ≤ i ≤ 127` | tag `1280 + (i − 7)` around the array of fields |
//! | constructor `i`, any `i` | tag 102 around an array of two: `i` as an unsigned integer, then the array of fields |
//! | integer | major type 0 or 1, or tag 2 or 3 around a byte string (a big integer) |
//! | byte string | definite, or indefinite as a sequence of definite chunks |
//! | list | array, definite or indefinite |
//! | map | map, definite or indefinite |
//!
//! Arrays, the pair under tag 102 and the byte string of a big integer may
//! each be definite or indefinite, and a head need not be in its shortest
//! form: the ledger keeps a datum's bytes as its author wrote them, and a
//! validator sees the value, not the bytes. Everything else is refused:
//! text, floats, simple values, any other tag, bytes after the value.
//!
//! An integer is held as an `i128`. A big integer beyond that range is
//! well-formed and is held as the end of the range it lies beyond,
//! `i128::MAX` or `i128::MIN`. No datum field is wider than 64 bits, so
//! either end is out of range wherever a datum has an integer, and it is
//! the field's own rule that answers it.
//!
//! [`encode`] writes one form: definite arrays and maps, shortest heads, the
//! compact constructor tags where they exist, and a byte string longer than
//! 64 bytes as an indefinite string of chunks of at most 64 bytes. [`decode`]
//! takes a chunk or a definite string of any length the input holds.

/// The deepest nesting [`decode`] accepts. The value itself is at depth 1;
/// a field, an element, a key or a value is one deeper than the constructor,
/// list or map that holds it.
pub const MAX_DEPTH: usize = 16;

/// The most values [`decode`] accepts in one datum. Every constructor,
/// integer, byte string, list and map counts as one, at any depth.
pub const MAX_NODES: usize = 100_000;

/// The longest chunk [`encode`] writes for a byte string.
const CHUNK_LEN: usize = 64;

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
/// Floats and simple values and, with the indefinite marker, the break.
const MAJOR_SIMPLE: u8 = 7;

/// The low five bits of a head's first byte: the argument itself below 24,
/// or one of these.
const INFO_MASK: u8 = 0x1f;
const INFO_ONE_BYTE: u8 = 24;
const INFO_TWO_BYTES: u8 = 25;
const INFO_FOUR_BYTES: u8 = 26;
const INFO_EIGHT_BYTES: u8 = 27;
const INFO_INDEFINITE: u8 = 31;

/// The byte that ends an indefinite-length item.
const BREAK: u8 = 0xff;

const TAG_POSITIVE_BIG: u64 = 2;
const TAG_NEGATIVE_BIG: u64 = 3;
/// The tag of the general constructor form.
const TAG_CONSTR_GENERAL: u64 = 102;
/// The tag of constructor 0; constructors 1 to 6 follow it.
const TAG_CONSTR_FIRST: u64 = 121;
const TAG_CONSTR_FIRST_LAST: u64 = 127;
/// The tag of constructor 7; constructors 8 to 127 follow it.
const TAG_CONSTR_SEVENTH: u64 = 1280;
const TAG_CONSTR_SEVENTH_LAST: u64 = 1400;

/// A Plutus Data value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlutusData {
    /// A constructor: its index and its fields.
    Constr(u64, Vec<PlutusData>),
    /// An integer. Decoded, `i128::MAX` and `i128::MIN` also stand for
    /// every integer beyond them.
    Int(i128),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A list.
    List(Vec<PlutusData>),
    /// A map, as its pairs in the order they were written.
    Map(Vec<(PlutusData, PlutusData)>),
}

/// Why bytes are not the CBOR form of a Plutus Data value.
#[derive(Clone, Copy, Debug, thiserror::Error, Eq, PartialEq)]
pub enum CborFault {
    /// The input ends inside an item, or an item states a length or a count
    /// the input is too short to hold.
    #[error("the input ends inside an item")]
    Truncated,
    /// Bytes follow the value.
    #[error("bytes follow the value")]
    TrailingBytes,
    /// Nested deeper than [`MAX_DEPTH`].
    #[error("nested deeper than {} levels", MAX_DEPTH)]
    TooDeep,
    /// More than [`MAX_NODES`] values.
    #[error("more than {} values", MAX_NODES)]
    TooManyNodes,
    /// An item Plutus Data does not have: text, a float, a simple value, or
    /// a tag that is neither a constructor nor a big integer.
    #[error("an item that is not Plutus Data")]
    Unsupported,
    /// An item in a place that cannot hold it, or a head that is not valid
    /// CBOR: a constructor's fields that are not an array, a general
    /// constructor that is not a pair of index and fields, a big integer
    /// that is not a byte string, a chunk that is not a definite byte
    /// string, a break with nothing to end.
    #[error("an item in a place that cannot hold it")]
    Malformed,
}

/// Why a datum was refused.
#[derive(Clone, Debug, thiserror::Error, Eq, PartialEq)]
pub enum DatumError {
    /// The bytes are not Plutus Data.
    #[error("not well-formed Plutus Data: {0}")]
    Cbor(#[from] CborFault),
    /// A constructor index the layout does not have at this place.
    #[error("unexpected constructor {found} for {what}")]
    Constructor {
        /// The part of the datum.
        what: &'static str,
        /// The index found.
        found: u64,
    },
    /// A constructor with another number of fields than the layout gives it.
    #[error("{what}: expected {expected} fields, found {found}")]
    Arity {
        /// The part of the datum.
        what: &'static str,
        /// The number of fields the layout has.
        expected: usize,
        /// The number found.
        found: usize,
    },
    /// A byte string of another length than the layout gives it.
    #[error("{what}: expected {expected} bytes, found {found}")]
    Length {
        /// The part of the datum.
        what: &'static str,
        /// The length the layout has.
        expected: usize,
        /// The length found.
        found: usize,
    },
    /// An integer that is negative or too large for its field.
    #[error("{what}: integer out of range")]
    Range {
        /// The part of the datum.
        what: &'static str,
    },
    /// A value of another kind than the layout has at this place.
    #[error("{what}: wrong kind of value")]
    Kind {
        /// The part of the datum.
        what: &'static str,
    },
    /// A value of the right shape that the rules do not permit.
    #[error("{what}: value not permitted")]
    Invalid {
        /// The part of the datum.
        what: &'static str,
    },
}

/// Decodes one Plutus Data value from untrusted bytes.
///
/// The bytes must hold exactly one value in a form the module documentation
/// lists, nested no deeper than [`MAX_DEPTH`] and of at most [`MAX_NODES`]
/// values. Memory use is bounded by the input's length and the node limit:
/// a stated length is checked against the bytes that remain before they are
/// copied, and no vector is sized from a stated count.
pub fn decode(bytes: &[u8]) -> Result<PlutusData, DatumError> {
    let mut reader = Reader {
        input: bytes,
        at: 0,
        nodes: 0,
    };
    let data = reader.value(1)?;
    if reader.at != bytes.len() {
        return Err(CborFault::TrailingBytes.into());
    }
    Ok(data)
}

/// Encodes a value in the one form described in the module documentation.
///
/// [`decode`] reads the result back as `data` unless `data` is nested deeper
/// than [`MAX_DEPTH`] or holds more than [`MAX_NODES`] values.
#[must_use]
pub fn encode(data: &PlutusData) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(&mut out, data, Arrays::Definite);
    out
}

/// The bytes Plutus's `serialiseData` builtin writes for `data`: as
/// [`encode`], except that a non-empty list, and a constructor's non-empty
/// fields, are indefinite arrays (an empty one is `0x80`). Maps stay
/// definite.
///
/// This is the encoding under every hash that a script computes over a
/// datum and a node recomputes: an authority in a version 2 topic
/// identifier, and the previous and next datums in an authority event
/// (feature 019, DESIGN, "Event").
#[must_use]
pub fn serialise_data(data: &PlutusData) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(&mut out, data, Arrays::IndefiniteUnlessEmpty);
    out
}

/// How lists and constructor fields are written.
#[derive(Clone, Copy)]
enum Arrays {
    /// With their length.
    Definite,
    /// Indefinite with a break, an empty one as a definite empty array:
    /// `serialiseData`'s form.
    IndefiniteUnlessEmpty,
}

/// The argument of a CBOR head.
#[derive(Clone, Copy)]
enum Argument {
    /// A number: a value, a length, a count or a tag.
    Value(u64),
    /// The marker of an indefinite length; with major type 7, a break.
    Indefinite,
}

/// A position in the input and the number of values read so far.
struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    nodes: usize,
}

impl<'a> Reader<'a> {
    /// The next `len` bytes, if the input has them.
    fn take(&mut self, len: usize) -> Result<&'a [u8], CborFault> {
        let end = self.at.checked_add(len).ok_or(CborFault::Truncated)?;
        let bytes = self.input.get(self.at..end).ok_or(CborFault::Truncated)?;
        self.at = end;
        Ok(bytes)
    }

    /// The next `len` bytes for a length the input states. A length the rest
    /// of the input cannot hold is refused before anything is read.
    fn take_stated(&mut self, len: u64) -> Result<&'a [u8], CborFault> {
        let len = usize::try_from(len).map_err(|_| CborFault::Truncated)?;
        self.take(len)
    }

    /// The next byte without consuming it.
    fn peek(&self) -> Result<u8, CborFault> {
        self.input.get(self.at).copied().ok_or(CborFault::Truncated)
    }

    /// Reads one head: the major type and the argument.
    fn head(&mut self) -> Result<(u8, Argument), CborFault> {
        let first = self.peek()?;
        self.at += 1;
        let argument = match first & INFO_MASK {
            immediate @ 0..INFO_ONE_BYTE => Argument::Value(u64::from(immediate)),
            INFO_ONE_BYTE => Argument::Value(self.unsigned(1)?),
            INFO_TWO_BYTES => Argument::Value(self.unsigned(2)?),
            INFO_FOUR_BYTES => Argument::Value(self.unsigned(4)?),
            INFO_EIGHT_BYTES => Argument::Value(self.unsigned(8)?),
            INFO_INDEFINITE => Argument::Indefinite,
            // 28 to 30 are not assigned.
            _ => return Err(CborFault::Malformed),
        };
        Ok((first >> 5, argument))
    }

    /// A big-endian unsigned integer of `width` bytes, `width` at most 8.
    fn unsigned(&mut self, width: usize) -> Result<u64, CborFault> {
        let bytes = self.take(width)?;
        Ok(bytes
            .iter()
            .fold(0, |value, byte| value << 8 | u64::from(*byte)))
    }

    /// Consumes a break if one is next.
    fn at_break(&mut self) -> Result<bool, CborFault> {
        if self.peek()? == BREAK {
            self.at += 1;
            return Ok(true);
        }
        Ok(false)
    }

    /// Reads one value at nesting depth `depth`.
    fn value(&mut self, depth: usize) -> Result<PlutusData, DatumError> {
        if depth > MAX_DEPTH {
            return Err(CborFault::TooDeep.into());
        }
        if self.nodes >= MAX_NODES {
            return Err(CborFault::TooManyNodes.into());
        }
        self.nodes += 1;
        match self.head()? {
            (MAJOR_UNSIGNED, Argument::Value(value)) => Ok(PlutusData::Int(i128::from(value))),
            (MAJOR_NEGATIVE, Argument::Value(value)) => Ok(PlutusData::Int(-1 - i128::from(value))),
            (MAJOR_BYTES, argument) => Ok(PlutusData::Bytes(self.byte_string(argument)?)),
            (MAJOR_ARRAY, argument) => Ok(PlutusData::List(self.items(argument, depth)?)),
            (MAJOR_MAP, argument) => Ok(PlutusData::Map(self.pairs(argument, depth)?)),
            (MAJOR_TAG, Argument::Value(tag)) => self.tagged(tag, depth),
            // Text, and with a number in the head a float or a simple value.
            (MAJOR_TEXT, _) | (MAJOR_SIMPLE, Argument::Value(_)) => {
                Err(CborFault::Unsupported.into())
            }
            // An indefinite integer or tag, or a break with nothing to end.
            _ => Err(CborFault::Malformed.into()),
        }
    }

    /// The content of a byte string whose head has been read.
    fn byte_string(&mut self, argument: Argument) -> Result<Vec<u8>, CborFault> {
        match argument {
            Argument::Value(len) => Ok(self.take_stated(len)?.to_vec()),
            Argument::Indefinite => {
                let mut content = Vec::new();
                loop {
                    match self.head()? {
                        (MAJOR_SIMPLE, Argument::Indefinite) => return Ok(content),
                        (MAJOR_BYTES, Argument::Value(len)) => {
                            content.extend_from_slice(self.take_stated(len)?);
                        }
                        _ => return Err(CborFault::Malformed),
                    }
                }
            }
        }
    }

    /// The elements of an array whose head has been read. The array is at
    /// depth `depth`.
    fn items(&mut self, argument: Argument, depth: usize) -> Result<Vec<PlutusData>, DatumError> {
        // The vector grows as elements arrive, so the node limit bounds it.
        // A stated count sizes nothing: one the input cannot hold ends at
        // the first element that is missing.
        let mut items = Vec::new();
        match argument {
            Argument::Value(count) => {
                for _ in 0..count {
                    items.push(self.value(depth + 1)?);
                }
            }
            Argument::Indefinite => {
                while !self.at_break()? {
                    items.push(self.value(depth + 1)?);
                }
            }
        }
        Ok(items)
    }

    /// The pairs of a map whose head has been read. The map is at depth
    /// `depth`.
    fn pairs(
        &mut self,
        argument: Argument,
        depth: usize,
    ) -> Result<Vec<(PlutusData, PlutusData)>, DatumError> {
        let mut pairs = Vec::new();
        match argument {
            Argument::Value(count) => {
                for _ in 0..count {
                    pairs.push((self.value(depth + 1)?, self.value(depth + 1)?));
                }
            }
            Argument::Indefinite => {
                while !self.at_break()? {
                    pairs.push((self.value(depth + 1)?, self.value(depth + 1)?));
                }
            }
        }
        Ok(pairs)
    }

    /// The value under a tag whose head has been read. The value is at depth
    /// `depth`.
    fn tagged(&mut self, tag: u64, depth: usize) -> Result<PlutusData, DatumError> {
        match tag {
            TAG_POSITIVE_BIG => Ok(PlutusData::Int(self.big_magnitude()?)),
            TAG_NEGATIVE_BIG => Ok(PlutusData::Int(-1 - self.big_magnitude()?)),
            TAG_CONSTR_FIRST..=TAG_CONSTR_FIRST_LAST => Ok(PlutusData::Constr(
                tag - TAG_CONSTR_FIRST,
                self.fields(depth)?,
            )),
            TAG_CONSTR_SEVENTH..=TAG_CONSTR_SEVENTH_LAST => Ok(PlutusData::Constr(
                tag - TAG_CONSTR_SEVENTH + 7,
                self.fields(depth)?,
            )),
            TAG_CONSTR_GENERAL => self.general_constr(depth),
            _ => Err(CborFault::Unsupported.into()),
        }
    }

    /// The fields of a constructor at depth `depth`: an array.
    fn fields(&mut self, depth: usize) -> Result<Vec<PlutusData>, DatumError> {
        match self.head()? {
            (MAJOR_ARRAY, argument) => self.items(argument, depth),
            _ => Err(CborFault::Malformed.into()),
        }
    }

    /// The general constructor form: an array of exactly two, the index as
    /// an unsigned integer and the fields.
    fn general_constr(&mut self, depth: usize) -> Result<PlutusData, DatumError> {
        let indefinite = match self.head()? {
            (MAJOR_ARRAY, Argument::Value(2)) => false,
            (MAJOR_ARRAY, Argument::Indefinite) => true,
            _ => return Err(CborFault::Malformed.into()),
        };
        let (MAJOR_UNSIGNED, Argument::Value(index)) = self.head()? else {
            return Err(CborFault::Malformed.into());
        };
        let fields = self.fields(depth)?;
        if indefinite && !self.at_break()? {
            return Err(CborFault::Malformed.into());
        }
        Ok(PlutusData::Constr(index, fields))
    }

    /// The magnitude of a big integer: a byte string read as a big-endian
    /// number, leading zeros allowed. A number over `i128::MAX` is given as
    /// `i128::MAX`, which the negative tag turns into `i128::MIN`.
    fn big_magnitude(&mut self) -> Result<i128, CborFault> {
        let (MAJOR_BYTES, argument) = self.head()? else {
            return Err(CborFault::Malformed);
        };
        let magnitude = self
            .byte_string(argument)?
            .iter()
            .try_fold(0_i128, |value, byte| {
                value.checked_mul(256)?.checked_add(i128::from(*byte))
            });
        Ok(magnitude.unwrap_or(i128::MAX))
    }
}

/// Appends a head with `value` in its shortest form.
fn write_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    if let Ok(value) = u8::try_from(value) {
        if value < INFO_ONE_BYTE {
            out.push(major | value);
        } else {
            out.extend_from_slice(&[major | INFO_ONE_BYTE, value]);
        }
    } else if let Ok(value) = u16::try_from(value) {
        out.push(major | INFO_TWO_BYTES);
        out.extend_from_slice(&value.to_be_bytes());
    } else if let Ok(value) = u32::try_from(value) {
        out.push(major | INFO_FOUR_BYTES);
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.push(major | INFO_EIGHT_BYTES);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Appends a head whose argument is a length or a count.
fn write_len_head(out: &mut Vec<u8>, major: u8, len: usize) {
    // A length is at most 64 bits wide on every platform Rust has.
    write_head(out, major, u64::try_from(len).unwrap_or(u64::MAX));
}

fn write_value(out: &mut Vec<u8>, data: &PlutusData, arrays: Arrays) {
    match data {
        PlutusData::Constr(index, fields) => {
            match *index {
                0..=6 => write_head(out, MAJOR_TAG, TAG_CONSTR_FIRST + *index),
                7..=127 => write_head(out, MAJOR_TAG, TAG_CONSTR_SEVENTH + (*index - 7)),
                _ => {
                    write_head(out, MAJOR_TAG, TAG_CONSTR_GENERAL);
                    write_head(out, MAJOR_ARRAY, 2);
                    write_head(out, MAJOR_UNSIGNED, *index);
                }
            }
            write_array(out, fields, arrays);
        }
        PlutusData::Int(value) => write_integer(out, *value),
        PlutusData::Bytes(content) => write_bytes(out, content),
        PlutusData::List(items) => write_array(out, items, arrays),
        PlutusData::Map(pairs) => {
            write_len_head(out, MAJOR_MAP, pairs.len());
            for (key, value) in pairs {
                write_value(out, key, arrays);
                write_value(out, value, arrays);
            }
        }
    }
}

fn write_array(out: &mut Vec<u8>, items: &[PlutusData], arrays: Arrays) {
    match arrays {
        Arrays::IndefiniteUnlessEmpty if !items.is_empty() => {
            out.push(MAJOR_ARRAY << 5 | INFO_INDEFINITE);
            for item in items {
                write_value(out, item, arrays);
            }
            out.push(BREAK);
        }
        _ => {
            write_len_head(out, MAJOR_ARRAY, items.len());
            for item in items {
                write_value(out, item, arrays);
            }
        }
    }
}

/// An integer in major type 0 or 1 where it fits 64 bits, else as a big
/// integer of as few bytes as hold it.
fn write_integer(out: &mut Vec<u8>, value: i128) {
    let negative = value < 0;
    // For a negative value CBOR holds `-1 - value`, which is never negative
    // and never overflows.
    let magnitude = (if negative { -1 - value } else { value }).unsigned_abs();
    if let Ok(small) = u64::try_from(magnitude) {
        let major = if negative {
            MAJOR_NEGATIVE
        } else {
            MAJOR_UNSIGNED
        };
        write_head(out, major, small);
        return;
    }
    let tag = if negative {
        TAG_NEGATIVE_BIG
    } else {
        TAG_POSITIVE_BIG
    };
    write_head(out, MAJOR_TAG, tag);
    let bytes = magnitude.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    write_bytes(out, &bytes[first..]);
}

/// A byte string: whole if it is within one chunk, else as an indefinite
/// string of full chunks and a last shorter one.
fn write_bytes(out: &mut Vec<u8>, content: &[u8]) {
    if content.len() <= CHUNK_LEN {
        write_len_head(out, MAJOR_BYTES, content.len());
        out.extend_from_slice(content);
        return;
    }
    out.push(MAJOR_BYTES << 5 | INFO_INDEFINITE);
    for chunk in content.chunks(CHUNK_LEN) {
        write_len_head(out, MAJOR_BYTES, chunk.len());
        out.extend_from_slice(chunk);
    }
    out.push(BREAK);
}

/// Shared with the datum tests: generated values, and a second encoder,
/// written apart from [`encode`], that writes a value in any of the forms
/// the decoder has to accept.
#[cfg(test)]
pub(crate) mod test_support {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::PlutusData;

    /// The choices one encoding is written with: these bytes, over and over.
    /// With no bytes every choice is zero, which gives the form [`encode`]
    /// writes.
    ///
    /// [`encode`]: super::encode
    #[derive(Clone, Debug)]
    pub(crate) struct Choices {
        bytes: Vec<u8>,
        at: usize,
    }

    impl Choices {
        pub(crate) fn new(bytes: Vec<u8>) -> Self {
            Self { bytes, at: 0 }
        }

        pub(crate) fn deterministic() -> Self {
            Self::new(Vec::new())
        }

        fn next(&mut self) -> u8 {
            if self.bytes.is_empty() {
                return 0;
            }
            let byte = self.bytes[self.at % self.bytes.len()];
            self.at += 1;
            byte
        }

        fn flag(&mut self) -> bool {
            self.next() % 2 == 1
        }
    }

    pub(crate) fn any_choices() -> impl Strategy<Value = Choices> {
        vec(any::<u8>(), 1..48).prop_map(Choices::new)
    }

    /// A head with its argument in `width` following bytes; with width 0 the
    /// argument, which is then below 24, sits in the first byte.
    pub(crate) fn head_of_width(major: u8, value: u64, width: usize) -> Vec<u8> {
        let bytes = value.to_be_bytes();
        let info = match width {
            0 => bytes[7],
            1 => 24,
            2 => 25,
            4 => 26,
            8 => 27,
            other => panic!("no head has {other} argument bytes"),
        };
        let mut out = vec![major << 5 | info];
        out.extend_from_slice(&bytes[8 - width..]);
        out
    }

    /// A head in its shortest form or, if the choices say so, a wider one.
    fn head(major: u8, value: u64, choices: &mut Choices) -> Vec<u8> {
        const WIDTHS: [usize; 5] = [0, 1, 2, 4, 8];
        let shortest = match value {
            0..=23 => 0,
            24..=0xff => 1,
            0x100..=0xffff => 2,
            0x1_0000..=0xffff_ffff => 3,
            _ => 4,
        };
        let wider = usize::from(choices.next()) % (WIDTHS.len() - shortest);
        head_of_width(major, value, WIDTHS[shortest + wider])
    }

    fn length(len: usize) -> u64 {
        u64::try_from(len).expect("a test length fits 64 bits")
    }

    /// A byte string: as `encode` writes it, definite whatever its length,
    /// or in chunks of chosen lengths with empty chunks among them.
    fn byte_string(content: &[u8], choices: &mut Choices) -> Vec<u8> {
        let form = choices.next() % 3;
        if form == 1 || (form == 0 && content.len() <= 64) {
            let mut out = head(2, length(content.len()), choices);
            out.extend_from_slice(content);
            return out;
        }
        let mut out = vec![0x5f];
        let mut rest = content;
        while !rest.is_empty() {
            let take = if form == 0 {
                rest.len().min(64)
            } else {
                if choices.flag() {
                    out.push(0x40);
                }
                1 + usize::from(choices.next()) % rest.len()
            };
            out.extend(head(2, length(take), choices));
            out.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
        if form != 0 && choices.flag() {
            out.push(0x40);
        }
        out.push(0xff);
        out
    }

    /// An integer: in major type 0 or 1 where it fits, else (or by choice)
    /// as a big integer, by choice with leading zero bytes.
    fn integer(value: i128, choices: &mut Choices) -> Vec<u8> {
        let negative = value < 0;
        let magnitude = (if negative { -1 - value } else { value }).unsigned_abs();
        if let Ok(small) = u64::try_from(magnitude) {
            if !choices.flag() {
                return head(u8::from(negative), small, choices);
            }
        }
        let all = magnitude.to_be_bytes();
        let significant = all.iter().position(|byte| *byte != 0).unwrap_or(all.len());
        let mut content = vec![0; usize::from(choices.next() % 3)];
        content.extend_from_slice(&all[significant..]);
        let mut out = head(6, if negative { 3 } else { 2 }, choices);
        out.extend(byte_string(&content, choices));
        out
    }

    /// An array of items that are already encoded, definite or indefinite.
    fn array(items: &[Vec<u8>], choices: &mut Choices) -> Vec<u8> {
        if choices.flag() {
            let mut out = vec![0x9f];
            out.extend(items.concat());
            out.push(0xff);
            out
        } else {
            let mut out = head(4, length(items.len()), choices);
            out.extend(items.concat());
            out
        }
    }

    /// `data` in one of its accepted encodings, picked by `choices`.
    pub(crate) fn encode_in_some_form(data: &PlutusData, choices: &mut Choices) -> Vec<u8> {
        match data {
            PlutusData::Int(value) => integer(*value, choices),
            PlutusData::Bytes(content) => byte_string(content, choices),
            PlutusData::List(items) => {
                let items: Vec<_> = items
                    .iter()
                    .map(|item| encode_in_some_form(item, choices))
                    .collect();
                array(&items, choices)
            }
            PlutusData::Map(pairs) => {
                let mut body = Vec::new();
                for (key, value) in pairs {
                    body.extend(encode_in_some_form(key, choices));
                    body.extend(encode_in_some_form(value, choices));
                }
                if choices.flag() {
                    let mut out = vec![0xbf];
                    out.extend(body);
                    out.push(0xff);
                    out
                } else {
                    let mut out = head(5, length(pairs.len()), choices);
                    out.extend(body);
                    out
                }
            }
            PlutusData::Constr(index, fields) => {
                let fields: Vec<_> = fields
                    .iter()
                    .map(|field| encode_in_some_form(field, choices))
                    .collect();
                let fields = array(&fields, choices);
                let compact = match *index {
                    0..=6 => Some(121 + *index),
                    7..=127 => Some(1280 + (*index - 7)),
                    _ => None,
                };
                if let Some(tag) = compact {
                    if !choices.flag() {
                        let mut out = head(6, tag, choices);
                        out.extend(fields);
                        return out;
                    }
                }
                let pair = [head(0, *index, choices), fields];
                let mut out = head(6, 102, choices);
                out.extend(array(&pair, choices));
                out
            }
        }
    }

    fn any_integer() -> impl Strategy<Value = i128> {
        prop_oneof![
            any::<i128>(),
            any::<u64>().prop_map(i128::from),
            any::<u64>().prop_map(|n| -1 - i128::from(n)),
            (-30_i128..30),
            Just(i128::MAX),
            Just(i128::MIN),
            Just(1_i128 << 64),
            Just(-1 - (1_i128 << 64)),
        ]
    }

    fn any_index() -> impl Strategy<Value = u64> {
        prop_oneof![0_u64..=6, 7_u64..=127, 128_u64..=300, any::<u64>()]
    }

    /// Byte strings on both sides of the 64-byte chunk.
    fn any_byte_string() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            vec(any::<u8>(), 0..8),
            vec(any::<u8>(), 60..70),
            vec(any::<u8>(), 120..200),
        ]
    }

    /// A value nested at most seven deep.
    pub(crate) fn any_data() -> impl Strategy<Value = PlutusData> {
        let leaf = prop_oneof![
            any_integer().prop_map(PlutusData::Int),
            any_byte_string().prop_map(PlutusData::Bytes),
        ];
        leaf.prop_recursive(6, 48, 5, |inner| {
            prop_oneof![
                (any_index(), vec(inner.clone(), 0..5))
                    .prop_map(|(index, fields)| PlutusData::Constr(index, fields)),
                vec(inner.clone(), 0..5).prop_map(PlutusData::List),
                vec((inner.clone(), inner), 0..3).prop_map(PlutusData::Map),
            ]
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::test_support::{any_choices, any_data, encode_in_some_form, head_of_width, Choices};
    use super::PlutusData::{Bytes, Constr, Int, List, Map};
    use super::{decode, encode, CborFault, DatumError, PlutusData, MAX_DEPTH, MAX_NODES};

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text.replace(' ', "")).expect("test vector is hex")
    }

    fn refused(fault: CborFault) -> Result<PlutusData, DatumError> {
        Err(DatumError::Cbor(fault))
    }

    // ---- vectors ----------------------------------------------------------

    /// Values with the one encoding [`encode`] gives them, written out by
    /// hand.
    fn deterministic_vectors() -> Vec<(&'static str, PlutusData)> {
        vec![
            ("00", Int(0)),
            ("17", Int(23)),
            ("1818", Int(24)),
            ("18ff", Int(255)),
            ("190100", Int(256)),
            ("1903e8", Int(1000)),
            ("19ffff", Int(65_535)),
            ("1a00010000", Int(65_536)),
            ("1affffffff", Int(4_294_967_295)),
            ("1b0000000100000000", Int(4_294_967_296)),
            ("1bffffffffffffffff", Int(18_446_744_073_709_551_615)),
            ("20", Int(-1)),
            ("37", Int(-24)),
            ("3818", Int(-25)),
            ("3903e7", Int(-1000)),
            ("3bffffffffffffffff", Int(-18_446_744_073_709_551_616)),
            ("c249010000000000000000", Int(18_446_744_073_709_551_616)),
            ("c349010000000000000000", Int(-18_446_744_073_709_551_617)),
            ("c2507fffffffffffffffffffffffffffffff", Int(i128::MAX)),
            ("c3507fffffffffffffffffffffffffffffff", Int(i128::MIN)),
            ("40", Bytes(vec![])),
            ("43010203", Bytes(vec![1, 2, 3])),
            ("80", List(vec![])),
            ("83010203", List(vec![Int(1), Int(2), Int(3)])),
            ("a0", Map(vec![])),
            (
                "a2 01 4102 4103 80",
                Map(vec![
                    (Int(1), Bytes(vec![2])),
                    (Bytes(vec![3]), List(vec![])),
                ]),
            ),
            ("d87980", Constr(0, vec![])),
            ("d87a80", Constr(1, vec![])),
            ("d87f8101", Constr(6, vec![Int(1)])),
            ("d9050080", Constr(7, vec![])),
            ("d905788120", Constr(127, vec![Int(-1)])),
            ("d866 82 1880 80", Constr(128, vec![])),
            (
                "d866 82 1bffffffffffffffff 8100",
                Constr(u64::MAX, vec![Int(0)]),
            ),
            (
                "d879 82 43aabbcc d87a 81 82 01 21",
                Constr(
                    0,
                    vec![
                        Bytes(vec![0xaa, 0xbb, 0xcc]),
                        Constr(1, vec![List(vec![Int(1), Int(-2)])]),
                    ],
                ),
            ),
        ]
    }

    /// Other encodings the decoder accepts, with the value each holds.
    fn other_forms() -> Vec<(&'static str, PlutusData)> {
        vec![
            // Heads wider than they need to be.
            ("1800", Int(0)),
            ("190001", Int(1)),
            ("1a00000001", Int(1)),
            ("1b0000000000000001", Int(1)),
            ("3800", Int(-1)),
            ("5803010203", Bytes(vec![1, 2, 3])),
            ("9800", List(vec![])),
            ("b90000", Map(vec![])),
            ("d9007980", Constr(0, vec![])),
            ("da0000007a80", Constr(1, vec![])),
            // Indefinite lengths.
            ("5fff", Bytes(vec![])),
            ("5f 4101 40 420203 ff", Bytes(vec![1, 2, 3])),
            ("9fff", List(vec![])),
            ("9f0102ff", List(vec![Int(1), Int(2)])),
            ("bfff", Map(vec![])),
            ("bf0102ff", Map(vec![(Int(1), Int(2))])),
            ("d8799fff", Constr(0, vec![])),
            ("d8799f01ff", Constr(0, vec![Int(1)])),
            // The general constructor form, also where a compact tag exists.
            ("d866 82 00 80", Constr(0, vec![])),
            ("d866 82 187f 80", Constr(127, vec![])),
            ("d866 9f 00 80 ff", Constr(0, vec![])),
            ("d866 9f 1880 9f01ff ff", Constr(128, vec![Int(1)])),
            // Big integers that need not be big, with leading zeros, in
            // chunks.
            ("c240", Int(0)),
            ("c24101", Int(1)),
            ("c2420001", Int(1)),
            ("c340", Int(-1)),
            ("c34101", Int(-2)),
            ("c2 5f 4101 4100 ff", Int(256)),
            ("c251007fffffffffffffffffffffffffffffff", Int(i128::MAX)),
            ("c351007fffffffffffffffffffffffffffffff", Int(i128::MIN)),
        ]
    }

    #[test]
    fn the_vectors_encode_to_their_bytes() {
        for (bytes, value) in deterministic_vectors() {
            assert_eq!(
                hex::encode(encode(&value)),
                bytes.replace(' ', ""),
                "{value:?}"
            );
        }
    }

    #[test]
    fn the_vectors_decode_to_their_values() {
        for (bytes, value) in deterministic_vectors().into_iter().chain(other_forms()) {
            assert_eq!(decode(&unhex(bytes)), Ok(value), "{bytes}");
        }
    }

    #[test]
    fn a_byte_string_of_64_bytes_is_written_whole() {
        let content = vec![0xab; 64];
        let mut expected = unhex("5840");
        expected.extend_from_slice(&content);
        assert_eq!(encode(&Bytes(content.clone())), expected);
        assert_eq!(decode(&expected), Ok(Bytes(content)));
    }

    #[test]
    fn a_longer_byte_string_is_written_in_chunks_of_64() {
        let content: Vec<u8> = (0..=129).collect();
        let mut expected = vec![0x5f];
        expected.extend(unhex("5840"));
        expected.extend_from_slice(&content[..64]);
        expected.extend(unhex("5840"));
        expected.extend_from_slice(&content[64..128]);
        expected.extend(unhex("42"));
        expected.extend_from_slice(&content[128..]);
        expected.push(0xff);
        assert_eq!(encode(&Bytes(content.clone())), expected);
        assert_eq!(decode(&expected), Ok(Bytes(content)));

        let one_more = vec![0xcd; 65];
        let mut expected = unhex("5f5840");
        expected.extend_from_slice(&one_more[..64]);
        expected.extend(unhex("41cdff"));
        assert_eq!(encode(&Bytes(one_more)), expected);
    }

    /// The decoder does not hold input to the ledger's chunk length.
    #[test]
    fn a_definite_byte_string_longer_than_a_chunk_decodes() {
        let content = vec![0x11; 300];
        let mut bytes = unhex("59012c");
        bytes.extend_from_slice(&content);
        assert_eq!(decode(&bytes), Ok(Bytes(content)));
    }

    // ---- what is refused ---------------------------------------------------

    #[test]
    fn trailing_bytes_are_refused() {
        for bytes in ["0000", "d8798000", "9fff00", "5fffff", "80ff", "4000"] {
            assert_eq!(
                decode(&unhex(bytes)),
                refused(CborFault::TrailingBytes),
                "{bytes}"
            );
        }
    }

    #[test]
    fn text_floats_and_simple_values_are_refused() {
        let items = [
            // Text, definite and indefinite.
            "60",
            "6161",
            "7fff",
            "7f6161ff",
            // Floats of the three widths.
            "f93c00",
            "fa3f800000",
            "fb3ff0000000000000",
            // false, true, null, undefined, and unassigned simple values.
            "f4",
            "f5",
            "f6",
            "f7",
            "e0",
            "f820",
        ];
        for bytes in items {
            assert_eq!(
                decode(&unhex(bytes)),
                refused(CborFault::Unsupported),
                "{bytes}"
            );
            // Also as an element, a field, a key and a value.
            for around in ["81 {}", "d87981 {}", "a1 {} 00", "a1 00 {}"] {
                let bytes = around.replace("{}", bytes);
                assert_eq!(
                    decode(&unhex(&bytes)),
                    refused(CborFault::Unsupported),
                    "{bytes}"
                );
            }
        }
    }

    #[test]
    fn other_tags_are_refused() {
        // Date and time, decimal fraction, embedded CBOR, the neighbours of
        // the three constructor ranges, a set.
        let tags: [u64; 13] = [
            0,
            1,
            4,
            24,
            101,
            103,
            120,
            128,
            1279,
            1401,
            258,
            55_799,
            u64::MAX,
        ];
        for tag in tags {
            // In every head wide enough for the tag.
            for width in [1_usize, 2, 4, 8] {
                if width < 8 && tag >> (8 * width) != 0 {
                    continue;
                }
                let mut bytes = head_of_width(6, tag, width);
                bytes.push(0x80);
                assert_eq!(decode(&bytes), refused(CborFault::Unsupported), "tag {tag}");
            }
        }
        for bytes in ["c080", "c180", "c480"] {
            assert_eq!(
                decode(&unhex(bytes)),
                refused(CborFault::Unsupported),
                "{bytes}"
            );
        }
    }

    /// The tags at the ends of the three constructor ranges, and no others
    /// beside them, are constructors.
    #[test]
    fn the_constructor_tags_are_121_to_127_and_1280_to_1400() {
        let constructors = [(121, 0), (127, 6), (1280, 7), (1400, 127)];
        for (tag, index) in constructors {
            let mut bytes = head_of_width(6, tag, 2);
            bytes.push(0x80);
            assert_eq!(decode(&bytes), Ok(Constr(index, vec![])), "tag {tag}");
        }
    }

    #[test]
    fn malformed_heads_and_misplaced_items_are_refused() {
        let items = [
            // Additional information 28 to 30 in each major type.
            "1c",
            "1d",
            "1e",
            "3c",
            "5d",
            "9e",
            "bc",
            "dc",
            // An indefinite length where there is none.
            "1f",
            "3f",
            "df",
            // A break with nothing to end, also inside definite items.
            "ff",
            "81ff",
            "a1ff",
            "a100ff",
            "bf00ff",
            "d87981ff",
            // A constructor's fields that are not an array.
            "d87900",
            "d87940",
            "d879a0",
            "d879d87980",
            // A general constructor that is not a pair of index and fields.
            "d86600",
            "d86680",
            "d8668100",
            "d86683008000",
            "d866822080",
            "d866824100 80",
            "d866820000",
            "d86682d8798080",
            "d8669f008000ff",
            "d8669f00ff",
            "d8669fff",
            // A big integer that is not a byte string.
            "c200",
            "c280",
            "c26100",
            "c2c240",
            // A chunk that is not a definite byte string.
            "5f00ff",
            "5f6161ff",
            "5f5fffff",
            "5f80ff",
            "5f1cff",
        ];
        for bytes in items {
            assert_eq!(
                decode(&unhex(bytes)),
                refused(CborFault::Malformed),
                "{bytes}"
            );
        }
    }

    #[test]
    fn an_input_that_ends_early_is_refused() {
        let items = [
            "",
            "18",
            "1900",
            "1a000000",
            "1b00000000000000",
            "41",
            "5820",
            "81",
            "8200",
            "9f",
            "9f00",
            "5f",
            "5f4101",
            "5f41",
            "a1",
            "a100",
            "bf",
            "bf00",
            "d8",
            "d879",
            "d87981",
            "d8799f",
            "d866",
            "d86682",
            "d8668200",
            "d8669f0080",
            "c2",
            "c241",
            "c25f",
        ];
        for bytes in items {
            assert_eq!(
                decode(&unhex(bytes)),
                refused(CborFault::Truncated),
                "{bytes}"
            );
        }
    }

    /// A length or a count that the rest of the input cannot hold is refused
    /// on reading it. Reserving what it states would abort the process.
    #[test]
    fn a_stated_size_beyond_the_input_is_refused() {
        let items = [
            "5bffffffffffffffff",
            "5b7fffffffffffffff",
            "5a00010000 00",
            "9bffffffffffffffff",
            "9b0000000100000000 00",
            "9a000186a0",
            "8200",
            "bbffffffffffffffff",
            "ba00010000 0000",
            "d8799bffffffffffffffff",
            "c25bffffffffffffffff",
            "5f5bffffffffffffffff",
        ];
        for bytes in items {
            assert_eq!(
                decode(&unhex(bytes)),
                refused(CborFault::Truncated),
                "{bytes}"
            );
        }
    }

    /// An integer the type cannot hold is held as the end of the range it
    /// lies beyond, and reading goes on after it.
    #[test]
    fn a_big_integer_beyond_128_bits_is_held_as_the_end_of_the_range() {
        let ff_64 = "ff".repeat(64);
        let zeros_25 = "00".repeat(25);
        let items = [
            // 2^127 and -2^127 - 1: one past either end.
            ("c25080000000000000000000000000000000".to_owned(), i128::MAX),
            ("c35080000000000000000000000000000000".to_owned(), i128::MIN),
            // 2^128 - 1 and its negative: sixteen bytes, the top bit set.
            ("c250ffffffffffffffffffffffffffffffff".to_owned(), i128::MAX),
            ("c350ffffffffffffffffffffffffffffffff".to_owned(), i128::MIN),
            // 2^128 and -2^128 - 1: seventeen bytes.
            (
                "c2510100000000000000000000000000000000".to_owned(),
                i128::MAX,
            ),
            (
                "c3510100000000000000000000000000000000".to_owned(),
                i128::MIN,
            ),
            // 2^128 + 5: the low sixteen bytes alone would read as 5.
            (
                "c2510100000000000000000000000000000005".to_owned(),
                i128::MAX,
            ),
            (
                "c3510100000000000000000000000000000005".to_owned(),
                i128::MIN,
            ),
            // 2^200, also after leading zeros and in chunks.
            (format!("c2581a01{zeros_25}"), i128::MAX),
            (format!("c3581a01{zeros_25}"), i128::MIN),
            (format!("c2581c000001{zeros_25}"), i128::MAX),
            (format!("c25f41004101 40 5819{zeros_25}ff"), i128::MAX),
            // The longest big integer the ledger carries in one chunk.
            (format!("c25840{ff_64}"), i128::MAX),
            (format!("c35840{ff_64}"), i128::MIN),
        ];
        for (bytes, expected) in items {
            assert_eq!(decode(&unhex(&bytes)), Ok(Int(expected)), "{bytes}");
            // As an element with a value after it.
            let listed = format!("82 {bytes} 07");
            assert_eq!(
                decode(&unhex(&listed)),
                Ok(List(vec![Int(expected), Int(7)])),
                "{listed}",
            );
        }
    }

    /// What an operator reads says what was wrong and names the limit; it
    /// holds nothing of the datum.
    #[test]
    fn the_messages_name_the_fault_and_the_limits() {
        let message = |fault: CborFault| DatumError::Cbor(fault).to_string();
        assert_eq!(
            message(CborFault::TooDeep),
            "not well-formed Plutus Data: nested deeper than 16 levels",
        );
        assert_eq!(
            message(CborFault::TooManyNodes),
            "not well-formed Plutus Data: more than 100000 values",
        );
        assert_eq!(
            message(CborFault::TrailingBytes),
            "not well-formed Plutus Data: bytes follow the value",
        );
        let arity = DatumError::Arity {
            what: "parameters",
            expected: 11,
            found: 10,
        };
        assert_eq!(
            arity.to_string(),
            "parameters: expected 11 fields, found 10"
        );
        let constructor = DatumError::Constructor {
            what: "beacon",
            found: 2,
        };
        assert_eq!(
            constructor.to_string(),
            "unexpected constructor 2 for beacon"
        );
    }

    // ---- depth -------------------------------------------------------------

    /// `count` lists, each the only element of the one around it.
    fn nested_lists(count: usize) -> Vec<u8> {
        let mut bytes = vec![0x81; count - 1];
        bytes.push(0x80);
        bytes
    }

    #[test]
    fn sixteen_levels_decode_and_seventeen_do_not() {
        assert_eq!(MAX_DEPTH, 16);
        let mut expected = List(vec![]);
        for _ in 1..16 {
            expected = List(vec![expected]);
        }
        assert_eq!(decode(&nested_lists(16)), Ok(expected));
        assert_eq!(decode(&nested_lists(17)), refused(CborFault::TooDeep));

        // The seventeenth level may be a value that holds nothing.
        let mut leaf_at_16 = vec![0x81; 15];
        leaf_at_16.push(0x00);
        assert!(decode(&leaf_at_16).is_ok());
        let mut leaf_at_17 = vec![0x81; 16];
        leaf_at_17.push(0x00);
        assert_eq!(decode(&leaf_at_17), refused(CborFault::TooDeep));
    }

    /// Without the limit each of these would recurse once per byte.
    #[test]
    fn a_million_levels_are_refused_without_recursing_into_them() {
        for opening in [
            "81",
            "9f",
            "d87981",
            "d8799f",
            "a1",
            "bf",
            "d8668200 81",
            "a100",
        ] {
            let bytes = unhex(opening).repeat(1_000_000);
            assert_eq!(decode(&bytes), refused(CborFault::TooDeep), "{opening}");
        }
    }

    /// One level of nesting, in each way a value can hold another.
    #[derive(Clone, Copy, Debug)]
    enum Around {
        List,
        IndefiniteList,
        Constr,
        IndefiniteConstr,
        GeneralConstr,
        IndefiniteGeneralConstr,
        MapKey,
        MapValue,
        IndefiniteMapValue,
    }

    fn any_around() -> impl Strategy<Value = Around> {
        prop::sample::select(vec![
            Around::List,
            Around::IndefiniteList,
            Around::Constr,
            Around::IndefiniteConstr,
            Around::GeneralConstr,
            Around::IndefiniteGeneralConstr,
            Around::MapKey,
            Around::MapValue,
            Around::IndefiniteMapValue,
        ])
    }

    fn wrap(around: Around, inner: &[u8]) -> Vec<u8> {
        let (before, after) = match around {
            Around::List => ("81", ""),
            Around::IndefiniteList => ("9f", "ff"),
            Around::Constr => ("d87a81", ""),
            Around::IndefiniteConstr => ("d87a9f", "ff"),
            Around::GeneralConstr => ("d866821880 81", ""),
            Around::IndefiniteGeneralConstr => ("d8669f1880 9f", "ffff"),
            Around::MapKey => ("a1", "00"),
            Around::MapValue => ("a100", ""),
            Around::IndefiniteMapValue => ("bf00", "ff"),
        };
        [unhex(before), inner.to_vec(), unhex(after)].concat()
    }

    // ---- node count --------------------------------------------------------

    /// A definite list of `count` zeros.
    fn list_of_zeros(count: u32) -> Vec<u8> {
        let mut bytes = head_of_width(4, u64::from(count), 4);
        bytes.resize(bytes.len() + usize::try_from(count).expect("fits"), 0x00);
        bytes
    }

    #[test]
    fn a_hundred_thousand_values_decode_and_one_more_does_not() {
        assert_eq!(MAX_NODES, 100_000);
        // The list is one value and each element another.
        assert_eq!(
            decode(&list_of_zeros(99_999)),
            Ok(List(vec![Int(0); 99_999]))
        );
        assert_eq!(
            decode(&list_of_zeros(100_000)),
            refused(CborFault::TooManyNodes)
        );
    }

    #[test]
    fn the_node_limit_counts_every_kind_of_value_at_every_depth() {
        // 49,999 pairs and the map: 99,999 values. One more pair: 100,001.
        let mut map = head_of_width(5, 49_999, 4);
        map.resize(map.len() + 2 * 49_999, 0x00);
        assert!(decode(&map).is_ok());
        let mut map = head_of_width(5, 50_000, 4);
        map.resize(map.len() + 2 * 50_000, 0x00);
        assert_eq!(decode(&map), refused(CborFault::TooManyNodes));

        // An indefinite list of 100,000 empty byte strings.
        let mut list = vec![0x9f];
        list.resize(100_001, 0x40);
        list.push(0xff);
        assert_eq!(decode(&list), refused(CborFault::TooManyNodes));

        // Two levels: a list of 1,000 lists, 999 of them of 99 empty
        // constructors. With 98 in the last that is 1 + 1,000 + 98,999
        // values; with 99 it is one more.
        let inner = |count: u8| {
            let mut list = vec![0x98, count];
            list.extend(unhex("d87980").repeat(usize::from(count)));
            list
        };
        let outer = |last: u8| {
            let mut list = unhex("9903e8");
            list.extend(inner(99).repeat(999));
            list.extend(inner(last));
            list
        };
        assert!(decode(&outer(98)).is_ok());
        assert_eq!(decode(&outer(99)), refused(CborFault::TooManyNodes));
    }

    /// Chunks, the byte string of a big integer and the pair of the general
    /// constructor form are encoding, not values.
    #[test]
    fn the_node_limit_counts_values_not_cbor_items() {
        let mut chunks = vec![0x5f];
        chunks.resize(200_001, 0x40);
        chunks.push(0xff);
        assert_eq!(decode(&chunks), Ok(Bytes(vec![])));

        let mut big_integers = head_of_width(4, 99_999, 4);
        big_integers.extend(unhex("c24101").repeat(99_999));
        assert_eq!(decode(&big_integers), Ok(List(vec![Int(1); 99_999])));

        let mut constructors = head_of_width(4, 99_999, 4);
        constructors.extend(unhex("d86682188080").repeat(99_999));
        assert_eq!(
            decode(&constructors),
            Ok(List(vec![Constr(128, vec![]); 99_999]))
        );
    }

    // ---- properties --------------------------------------------------------

    /// Bytes as a chain might hold them: noise, noise made of the heads that
    /// build structure, and encodings of values with some bytes changed or
    /// the end cut off.
    fn any_untrusted_bytes() -> impl Strategy<Value = Vec<u8>> {
        let structural = prop::sample::select(vec![
            0x00, 0x18, 0x20, 0x40, 0x41, 0x5f, 0x60, 0x80, 0x81, 0x82, 0x9f, 0xa1, 0xbf, 0xc2,
            0xc3, 0xd8, 0x66, 0x79, 0x7a, 0xd9, 0x05, 0xf6, 0xff,
        ]);
        let damaged = (
            any_data(),
            any_choices(),
            vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
            any::<prop::sample::Index>(),
            any::<bool>(),
        )
            .prop_map(|(data, mut choices, changes, cut, truncate)| {
                let mut bytes = encode_in_some_form(&data, &mut choices);
                for (at, value) in changes {
                    let at = at.index(bytes.len());
                    bytes[at] = value;
                }
                if truncate {
                    bytes.truncate(cut.index(bytes.len()));
                }
                bytes
            });
        prop_oneof![vec(any::<u8>(), 0..200), vec(structural, 0..200), damaged]
    }

    proptest! {
        #[test]
        fn decoding_an_encoding_gives_the_value(data in any_data()) {
            prop_assert_eq!(decode(&encode(&data)), Ok(data));
        }

        /// `encode` against the second encoder at the choices that give the
        /// deterministic form.
        #[test]
        fn the_encoding_is_the_reference_deterministic_form(data in any_data()) {
            let reference = encode_in_some_form(&data, &mut Choices::deterministic());
            prop_assert_eq!(encode(&data), reference);
        }

        /// Indefinite lengths, chunks, wider heads, the general constructor
        /// form and big integers in place of small ones change nothing.
        #[test]
        fn every_accepted_form_decodes_to_the_same_value(
            data in any_data(),
            mut choices in any_choices(),
        ) {
            let bytes = encode_in_some_form(&data, &mut choices);
            prop_assert_eq!(decode(&bytes), Ok(data));
        }

        #[test]
        fn a_strict_prefix_ends_early(
            data in any_data(),
            mut choices in any_choices(),
            cut in any::<prop::sample::Index>(),
        ) {
            let bytes = encode_in_some_form(&data, &mut choices);
            let prefix = &bytes[..cut.index(bytes.len())];
            prop_assert_eq!(decode(prefix), refused(CborFault::Truncated));
        }

        #[test]
        fn bytes_after_a_value_are_refused(
            data in any_data(),
            mut choices in any_choices(),
            extra in vec(any::<u8>(), 1..4),
        ) {
            let mut bytes = encode_in_some_form(&data, &mut choices);
            bytes.extend(extra);
            prop_assert_eq!(decode(&bytes), refused(CborFault::TrailingBytes));
        }

        /// However a value is held, it decodes exactly when it and everything
        /// in it is within sixteen levels.
        #[test]
        fn nesting_is_accepted_up_to_sixteen_levels_in_every_form(
            arounds in vec(any_around(), 0..40),
        ) {
            let mut bytes = vec![0x00];
            for around in &arounds {
                bytes = wrap(*around, &bytes);
            }
            let decoded = decode(&bytes);
            if arounds.len() < MAX_DEPTH {
                prop_assert!(decoded.is_ok(), "{:?}", decoded);
            } else {
                prop_assert_eq!(decoded, refused(CborFault::TooDeep));
            }
        }

    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        /// No input panics, and whatever is accepted is a value `encode`
        /// writes back in a form that decodes to it.
        #[test]
        fn arbitrary_bytes_never_panic(bytes in any_untrusted_bytes()) {
            if let Ok(data) = decode(&bytes) {
                prop_assert_eq!(decode(&encode(&data)), Ok(data));
            }
        }
    }
}
