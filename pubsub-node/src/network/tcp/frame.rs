//! Frames: what a session carries after its handshake.
//!
//! ```text
//! frame   = len (4 bytes, big-endian) ‖ payload (len bytes) ‖ tag (16 bytes)
//!           1 <= len <= the frame cap
//! tag     = BLAKE2b( key = the direction's key, 16-byte digest, no salt, no personalisation,
//!                    input = seq (8 bytes, big-endian) ‖ len (4 bytes, big-endian) ‖ payload )
//!           seq = the number of frames sent before this one in this direction
//! payload = type (1 byte) ‖ data
//!   0x00 Protocol   one protocol message
//!   0x01 Ping       a nonce, 8 bytes
//!   0x02 Pong       the nonce of the Ping it answers, 8 bytes
//!   0x03 Close      a reason, 1 byte
//! ```
//!
//! Each direction of a session has its own key and its own sequence number.
//! The sequence number is never transmitted: both ends count. A frame that
//! is dropped, repeated, reordered or cut short therefore fails its tag, as
//! does a frame written under the other direction's key.
//!
//! The functions here are pure. A reader hands [`Opener::expect`] the four
//! length bytes before it reads or allocates anything else; the answer is
//! how many bytes follow, and it is never more than the cap plus the tag.
//!
//! What a failure means for the connection is decided where the bytes are
//! read, from the error:
//!
//! - [`FrameError::BadLength`] and [`FrameError::BadTag`] close the
//!   connection and are not held against the peer. Anyone on the path can
//!   cause them.
//! - [`FrameError::UnknownType`] and [`FrameError::BadControl`] come from a
//!   payload whose tag verified, so the peer wrote it: they are a violation
//!   by that peer.
//! - [`FrameError::SequenceExhausted`] is the end of what one session can
//!   carry.
//!
//! The frame cap is a parameter. The limit of the wire format belongs to
//! the wire codec, and this file does not repeat it.

use blake2::digest::consts::U16;
use blake2::digest::Mac;
use blake2::Blake2bMac;
use zeroize::Zeroizing;

/// The length of a frame's length field.
pub(crate) const LEN_LEN: usize = 4;
/// The length of a frame's tag.
pub(crate) const TAG_LEN: usize = 16;
/// The length of a direction's key.
pub(crate) const KEY_LEN: usize = 32;
/// The length of the nonce a Ping carries and a Pong returns.
const NONCE_LEN: usize = 8;

const TYPE_PROTOCOL: u8 = 0x00;
const TYPE_PING: u8 = 0x01;
const TYPE_PONG: u8 = 0x02;
const TYPE_CLOSE: u8 = 0x03;

/// Why a frame was not sealed, not opened, or not understood.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FrameError {
    /// The payload length is zero or above the cap. From [`Opener::expect`]
    /// this is the peer's length field, read before anything else; from
    /// [`Sealer::seal`] it is a payload this side must not send.
    #[error("frame length {len} outside 1..={max}")]
    BadLength {
        /// The length that was refused.
        len: usize,
        /// The cap it was compared with.
        max: usize,
    },
    /// The tag does not verify over the sequence number, the length and the
    /// payload, or the bytes are not as many as the length field announces.
    #[error("frame tag does not verify")]
    BadTag,
    /// A payload that passed its tag begins with a type this session version
    /// does not define.
    #[error("unknown frame type {0:#04x}")]
    UnknownType(u8),
    /// A payload that passed its tag is a Ping, Pong or Close of the wrong
    /// length, a Close with an undefined reason, or empty.
    #[error("malformed control frame")]
    BadControl,
    /// The direction has carried as many frames as its sequence number can
    /// count.
    #[error("the session has no sequence numbers left")]
    SequenceExhausted,
}

/// Why a session is being closed, as the Close frame states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum CloseReason {
    /// The node is shutting down.
    Shutdown = 0,
    /// Another session with the same peer is kept.
    Duplicate = 1,
    /// The node has no room for the session.
    Busy = 2,
    /// The peer sent something malformed that passed its tag.
    Violation = 3,
    /// The session carries no link.
    Unlinked = 4,
    /// The peer stopped answering.
    Timeout = 5,
}

impl CloseReason {
    /// The byte a Close frame carries for this reason.
    const fn byte(self) -> u8 {
        match self {
            Self::Shutdown => 0,
            Self::Duplicate => 1,
            Self::Busy => 2,
            Self::Violation => 3,
            Self::Unlinked => 4,
            Self::Timeout => 5,
        }
    }

    /// The reason a byte stands for, if it stands for one.
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Shutdown),
            1 => Some(Self::Duplicate),
            2 => Some(Self::Busy),
            3 => Some(Self::Violation),
            4 => Some(Self::Unlinked),
            5 => Some(Self::Timeout),
            _ => None,
        }
    }
}

/// A frame's payload, read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FramePayload<'a> {
    /// One protocol message, still encoded.
    Protocol(&'a [u8]),
    /// A Ping and its nonce.
    Ping(u64),
    /// A Pong and the nonce of the Ping it answers.
    Pong(u64),
    /// The peer closes the session.
    Close(CloseReason),
}

/// Reads the payload of an opened frame.
///
/// An unknown type is [`FrameError::UnknownType`]. A control payload that is
/// not exactly as long as its type requires, a Close with a reason that is
/// not defined, and the empty payload (which [`Opener::open`] never returns)
/// are [`FrameError::BadControl`]. The data of a Protocol payload is returned
/// as it is; whether it is a protocol message is for the wire codec to say.
pub(crate) fn parse_payload(payload: &[u8]) -> Result<FramePayload<'_>, FrameError> {
    let Some((kind, data)) = payload.split_first() else {
        return Err(FrameError::BadControl);
    };
    match *kind {
        TYPE_PROTOCOL => Ok(FramePayload::Protocol(data)),
        TYPE_PING => nonce(data).map(FramePayload::Ping),
        TYPE_PONG => nonce(data).map(FramePayload::Pong),
        TYPE_CLOSE => match data {
            [reason] => CloseReason::from_byte(*reason)
                .map(FramePayload::Close)
                .ok_or(FrameError::BadControl),
            _ => Err(FrameError::BadControl),
        },
        unknown => Err(FrameError::UnknownType(unknown)),
    }
}

/// The nonce of a Ping or a Pong: exactly eight bytes, big-endian.
fn nonce(data: &[u8]) -> Result<u64, FrameError> {
    let bytes: [u8; NONCE_LEN] = data.try_into().map_err(|_| FrameError::BadControl)?;
    Ok(u64::from_be_bytes(bytes))
}

/// `kind ‖ nonce`, the nonce big-endian.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no session sends a Ping or answers one until the keep-alive exists"
    )
)]
fn nonce_payload(kind: u8, nonce: u64) -> [u8; 1 + NONCE_LEN] {
    let mut payload = [kind; 1 + NONCE_LEN];
    payload[1..].copy_from_slice(&nonce.to_be_bytes());
    payload
}

/// The payload of a Protocol frame: `0x00 ‖ message_bytes`.
pub(crate) fn protocol_payload(message_bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(message_bytes.len().saturating_add(1));
    payload.push(TYPE_PROTOCOL);
    payload.extend_from_slice(message_bytes);
    payload
}

/// The payload of a Ping: `0x01 ‖ nonce`, the nonce big-endian.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no session sends a Ping or answers one until the keep-alive exists"
    )
)]
pub(crate) fn ping_payload(nonce: u64) -> [u8; 1 + NONCE_LEN] {
    nonce_payload(TYPE_PING, nonce)
}

/// The payload of a Pong: `0x02 ‖ nonce`, the nonce big-endian.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no session sends a Ping or answers one until the keep-alive exists"
    )
)]
pub(crate) fn pong_payload(nonce: u64) -> [u8; 1 + NONCE_LEN] {
    nonce_payload(TYPE_PONG, nonce)
}

/// The payload of a Close: `0x03 ‖ reason`.
pub(crate) fn close_payload(reason: CloseReason) -> [u8; 2] {
    [TYPE_CLOSE, reason.byte()]
}

/// Writes one direction of a session.
pub(crate) struct Sealer {
    key: Zeroizing<[u8; KEY_LEN]>,
    seq: u64,
    max_payload: usize,
}

impl Sealer {
    /// A sealer at sequence number zero. `max_payload` is the cap the peer's
    /// opener applies.
    pub(crate) fn new(key: [u8; KEY_LEN], max_payload: usize) -> Self {
        Self {
            key: Zeroizing::new(key),
            seq: 0,
            max_payload,
        }
    }

    /// Appends `len ‖ payload ‖ tag` to `out` and advances the sequence
    /// number.
    ///
    /// A payload that is empty or longer than the cap is refused with
    /// [`FrameError::BadLength`]: the peer would close the connection on its
    /// length field. On any error nothing is appended and the sequence
    /// number stays where it was.
    pub(crate) fn seal(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<(), FrameError> {
        let len = payload.len();
        let refused = FrameError::BadLength {
            len,
            max: self.max_payload,
        };
        if len == 0 || len > self.max_payload {
            return Err(refused);
        }
        // A cap above what four bytes can state does not make such a length
        // statable.
        let header = u32::try_from(len).map_err(|_| refused)?.to_be_bytes();
        let next = self
            .seq
            .checked_add(1)
            .ok_or(FrameError::SequenceExhausted)?;
        let tag = frame_mac(&self.key, self.seq, header, payload)
            .finalize()
            .into_bytes();
        out.reserve(LEN_LEN.saturating_add(len).saturating_add(TAG_LEN));
        out.extend_from_slice(&header);
        out.extend_from_slice(payload);
        out.extend_from_slice(&tag);
        self.seq = next;
        Ok(())
    }

    /// A sealer moved to `seq`, to reach the end of the sequence numbers.
    #[cfg(test)]
    fn at_sequence(mut self, seq: u64) -> Self {
        self.seq = seq;
        self
    }
}

/// Reads one direction of a session.
pub(crate) struct Opener {
    key: Zeroizing<[u8; KEY_LEN]>,
    seq: u64,
    max_payload: usize,
}

impl Opener {
    /// An opener at sequence number zero that refuses payloads longer than
    /// `max_payload`.
    pub(crate) fn new(key: [u8; KEY_LEN], max_payload: usize) -> Self {
        Self {
            key: Zeroizing::new(key),
            seq: 0,
            max_payload,
        }
    }

    /// Checks the four length bytes of a frame and returns how many bytes
    /// follow them: the payload and the tag.
    ///
    /// This is the first thing done with a frame, before its payload is read
    /// or a buffer for it exists. A length of zero or above the cap is
    /// [`FrameError::BadLength`]; the answer is otherwise at most the cap
    /// plus [`TAG_LEN`].
    pub(crate) fn expect(&self, header: [u8; LEN_LEN]) -> Result<usize, FrameError> {
        // On a target whose `usize` cannot hold the field, the length is
        // above any cap that target can state.
        let len = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
        let refused = FrameError::BadLength {
            len,
            max: self.max_payload,
        };
        if len == 0 || len > self.max_payload {
            return Err(refused);
        }
        len.checked_add(TAG_LEN).ok_or(refused)
    }

    /// Verifies the tag of a frame over the sequence number, the length and
    /// the payload, in constant time, advances the sequence number and
    /// returns the payload.
    ///
    /// `rest` is everything after the length bytes. The length is checked
    /// again as in [`expect`](Self::expect), and a `rest` that is not exactly
    /// as long as it announces fails as [`FrameError::BadTag`]. That
    /// comparison is not implied by the tag: the tag is computed over the
    /// header and whatever precedes the last sixteen bytes of `rest`, and
    /// the peer holds the key, so it can tag a payload of another length
    /// than its header states, longer than the cap included. On any error
    /// the sequence number stays where it was; the caller closes the
    /// connection.
    pub(crate) fn open<'a>(
        &mut self,
        header: [u8; LEN_LEN],
        rest: &'a [u8],
    ) -> Result<&'a [u8], FrameError> {
        let expected = self.expect(header)?;
        // What is returned is as long as the header says, and so within the
        // cap, whatever the tag was computed over.
        if rest.len() != expected {
            return Err(FrameError::BadTag);
        }
        let next = self
            .seq
            .checked_add(1)
            .ok_or(FrameError::SequenceExhausted)?;
        let (payload, tag) = rest
            .split_last_chunk::<TAG_LEN>()
            .ok_or(FrameError::BadTag)?;
        frame_mac(&self.key, self.seq, header, payload)
            .verify_slice(tag)
            .map_err(|_| FrameError::BadTag)?;
        self.seq = next;
        Ok(payload)
    }

    /// An opener moved to `seq`, to reach the end of the sequence numbers.
    #[cfg(test)]
    fn at_sequence(mut self, seq: u64) -> Self {
        self.seq = seq;
        self
    }
}

/// The MAC of one direction, keyed and empty.
fn keyed_mac(key: &[u8; KEY_LEN]) -> Blake2bMac<U16> {
    <Blake2bMac<U16> as Mac>::new_from_slice(key)
        .expect("a 32-byte key is within BLAKE2b's 64-byte limit")
}

/// The MAC over `seq ‖ len ‖ payload`, ready to be finished or compared.
fn frame_mac(
    key: &[u8; KEY_LEN],
    seq: u64,
    header: [u8; LEN_LEN],
    payload: &[u8],
) -> Blake2bMac<U16> {
    let mut mac = keyed_mac(key);
    mac.update(&seq.to_be_bytes());
    mac.update(&header);
    mac.update(payload);
    mac
}

#[cfg(test)]
mod tests {
    use blake2::digest::Mac;
    use proptest::prelude::*;
    use proptest::sample::Index;

    use super::{
        close_payload, frame_mac, parse_payload, ping_payload, pong_payload, protocol_payload,
        CloseReason, FrameError, FramePayload, Opener, Sealer, KEY_LEN, LEN_LEN, TAG_LEN,
    };

    /// The cap the transport applies. This file takes it as a parameter.
    const CAP: usize = 1_048_576;
    /// A small cap, so that a changed length field lands on either side of it.
    const SMALL_CAP: usize = 4096;

    const REASONS: [CloseReason; 6] = [
        CloseReason::Shutdown,
        CloseReason::Duplicate,
        CloseReason::Busy,
        CloseReason::Violation,
        CloseReason::Unlinked,
        CloseReason::Timeout,
    ];

    // ---- the design's vectors ----
    //
    // The keys are those of the session vector (`session.rs`). Every value
    // was recomputed outside this crate, with another BLAKE2b, before it was
    // written here.

    const K_I2R: &str = "997a611c352c73914997d7bf521309494746896b07cf7bf447c63e36f92fef01";
    const K_R2I: &str = "0cfea600a0428dbec2173146e5744be633eea27927d52a9bb4cf1dc701bb6b73";

    /// A link `Request` as a protocol message, 139 bytes. The frame layer
    /// carries it as bytes and reads none of them.
    const WIRE_REQUEST: &str = concat!(
        "820185",
        "5820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "00",
        "5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "07",
        "5840a5142dea1dc2f41b3b4d6599e7e5f7aaccc7276c2c0cd26efc1865d8afa33d8a",
        "83ce1f1191aebc7d3f4441754e61751f561cd453e516cc5c440fd3e9742c7504",
    );
    /// The tag of that message as the first frame from the initiator.
    const REQUEST_TAG: &str = "812b4bab030b0ab13c1bd9e47aa6d64c";
    /// A Ping with nonce `0102030405060708` as the second frame from the
    /// initiator.
    const PING_FRAME: &str = "000000090101020304050607088145f29167418ddc99a2ec2a478fce92";
    /// `Close(Duplicate)` as the first frame from the responder.
    const CLOSE_FRAME: &str = "00000002030180fac56d22b9b20e24ebe1824697807e";

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    fn key(text: &str) -> [u8; KEY_LEN] {
        unhex(text).try_into().expect("a key is 32 bytes")
    }

    /// The request frame, 160 bytes: length, type, message, tag.
    fn request_frame() -> Vec<u8> {
        let mut frame = unhex("0000008c00");
        frame.extend(unhex(WIRE_REQUEST));
        frame.extend(unhex(REQUEST_TAG));
        frame
    }

    // ---- helpers ----

    fn header(frame: &[u8]) -> [u8; LEN_LEN] {
        frame[..LEN_LEN].try_into().expect("a frame has a header")
    }

    /// One frame, sealed on its own.
    fn sealed(sealer: &mut Sealer, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        sealer.seal(payload, &mut out).expect("the payload seals");
        out
    }

    /// The frames of `payloads`, sealed in order from sequence number zero.
    fn sealed_sequence(key: [u8; KEY_LEN], cap: usize, payloads: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut sealer = Sealer::new(key, cap);
        payloads
            .iter()
            .map(|payload| sealed(&mut sealer, payload))
            .collect()
    }

    /// Opens one whole frame the way a reader does: the header first, then
    /// what the header announces.
    fn open(opener: &mut Opener, frame: &[u8]) -> Result<Vec<u8>, FrameError> {
        let header = header(frame);
        opener.expect(header)?;
        opener.open(header, &frame[LEN_LEN..]).map(<[u8]>::to_vec)
    }

    fn flip(bytes: &mut [u8], bit: usize) {
        bytes[bit / 8] ^= 1 << (bit % 8);
    }

    fn any_key() -> impl Strategy<Value = [u8; KEY_LEN]> {
        any::<[u8; KEY_LEN]>()
    }

    fn any_payload() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), 1..=300)
    }

    fn any_payloads(min: usize) -> impl Strategy<Value = Vec<Vec<u8>>> {
        prop::collection::vec(any_payload(), min..=6)
    }

    /// A cap and a length field: half of the lengths lie from zero to a
    /// little above the cap, so that most of those are accepted; the other
    /// half are any four bytes, nearly all of them above every cap.
    fn any_cap_and_length() -> impl Strategy<Value = (usize, u32)> {
        (0..=2_000_000_usize).prop_flat_map(|cap| {
            let around = u32::try_from(cap + 64).expect("u32");
            (Just(cap), prop_oneof![0..=around, any::<u32>()])
        })
    }

    // ---- vectors ----

    #[test]
    fn the_design_frames_are_reproduced() {
        let mut sealer = Sealer::new(key(K_I2R), CAP);
        let mut stream = Vec::new();
        sealer
            .seal(&protocol_payload(&unhex(WIRE_REQUEST)), &mut stream)
            .expect("the request seals");
        assert_eq!(stream.len(), 160);
        assert_eq!(stream, request_frame());

        sealer
            .seal(&ping_payload(0x0102_0304_0506_0708), &mut stream)
            .expect("the ping seals");
        assert_eq!(stream.len(), 160 + 29);
        assert_eq!(stream[160..], unhex(PING_FRAME)[..]);

        let mut other_direction = Sealer::new(key(K_R2I), CAP);
        assert_eq!(
            sealed(&mut other_direction, &close_payload(CloseReason::Duplicate)),
            unhex(CLOSE_FRAME),
        );
    }

    #[test]
    fn the_design_frames_open_to_their_payloads() {
        let mut opener = Opener::new(key(K_I2R), CAP);
        let request = open(&mut opener, &request_frame()).expect("the request opens");
        assert_eq!(
            parse_payload(&request),
            Ok(FramePayload::Protocol(&unhex(WIRE_REQUEST))),
        );
        let ping = open(&mut opener, &unhex(PING_FRAME)).expect("the ping opens");
        assert_eq!(
            parse_payload(&ping),
            Ok(FramePayload::Ping(0x0102_0304_0506_0708)),
        );

        let mut other_direction = Opener::new(key(K_R2I), CAP);
        let close = open(&mut other_direction, &unhex(CLOSE_FRAME)).expect("the close opens");
        assert_eq!(
            parse_payload(&close),
            Ok(FramePayload::Close(CloseReason::Duplicate)),
        );
    }

    #[test]
    fn the_tag_is_keyed_blake2b_over_sequence_length_and_payload() {
        // The request frame's tag, from its parts: sequence number zero as
        // eight bytes, the length as four, then the payload.
        let frame = request_frame();
        let payload = &frame[LEN_LEN..frame.len() - TAG_LEN];
        let tag = frame_mac(&key(K_I2R), 0, [0, 0, 0, 0x8c], payload)
            .finalize()
            .into_bytes();
        assert_eq!(tag.as_slice(), unhex(REQUEST_TAG));
        // Each part is in it.
        for (seq, header, payload) in [
            (1, [0, 0, 0, 0x8c], payload),
            (0, [0, 0, 0, 0x8b], payload),
            (0, [0, 0, 0, 0x8c], &payload[1..]),
        ] {
            let other = frame_mac(&key(K_I2R), seq, header, payload)
                .finalize()
                .into_bytes();
            assert_ne!(other.as_slice(), unhex(REQUEST_TAG));
        }
        let other_key = frame_mac(&key(K_R2I), 0, [0, 0, 0, 0x8c], payload)
            .finalize()
            .into_bytes();
        assert_ne!(other_key.as_slice(), unhex(REQUEST_TAG));
    }

    #[test]
    fn every_flipped_bit_of_the_design_frame_fails() {
        let frame = request_frame();
        for bit in 0..frame.len() * 8 {
            let mut changed = frame.clone();
            flip(&mut changed, bit);
            let mut opener = Opener::new(key(K_I2R), CAP);
            let result = open(&mut opener, &changed);
            if bit < LEN_LEN * 8 {
                let len = usize::try_from(u32::from_be_bytes(header(&changed))).expect("usize");
                if len > CAP {
                    assert_eq!(
                        result,
                        Err(FrameError::BadLength { len, max: CAP }),
                        "{bit}"
                    );
                } else {
                    assert_eq!(result, Err(FrameError::BadTag), "bit {bit}");
                }
            } else {
                assert_eq!(result, Err(FrameError::BadTag), "bit {bit}");
            }
            // The failure consumed no sequence number.
            assert_eq!(
                open(&mut opener, &frame).ok(),
                Some(frame[LEN_LEN..frame.len() - TAG_LEN].to_vec()),
                "bit {bit}",
            );
        }
    }

    // ---- sealing ----

    #[test]
    fn a_frame_is_its_length_its_payload_and_sixteen_bytes_of_tag() {
        let mut sealer = Sealer::new([7; KEY_LEN], CAP);
        let payload = [0x00, 0xaa, 0xbb];
        let frame = sealed(&mut sealer, &payload);
        assert_eq!(frame.len(), LEN_LEN + payload.len() + TAG_LEN);
        assert_eq!(frame[..LEN_LEN], [0, 0, 0, 3]);
        assert_eq!(frame[LEN_LEN..LEN_LEN + payload.len()], payload);
        assert_eq!((LEN_LEN, TAG_LEN, KEY_LEN), (4, 16, 32));
    }

    #[test]
    fn the_length_field_is_big_endian() {
        let mut sealer = Sealer::new([7; KEY_LEN], CAP);
        let frame = sealed(&mut sealer, &vec![0x00; 0x0001_0203]);
        assert_eq!(frame[..LEN_LEN], [0x00, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn seal_appends_and_keeps_what_was_there() {
        let mut sealer = Sealer::new([7; KEY_LEN], CAP);
        let mut out = vec![0xee, 0xff];
        sealer.seal(&[0x01], &mut out).expect("seals");
        assert_eq!(out[..2], [0xee, 0xff]);
        assert_eq!(out.len(), 2 + LEN_LEN + 1 + TAG_LEN);
        let mut opener = Opener::new([7; KEY_LEN], CAP);
        assert_eq!(open(&mut opener, &out[2..]), Ok(vec![0x01]));
    }

    #[test]
    fn a_payload_of_exactly_the_cap_round_trips_and_one_more_byte_is_refused() {
        let key = [3; KEY_LEN];
        let mut sealer = Sealer::new(key, CAP);
        let mut opener = Opener::new(key, CAP);

        let largest = vec![0x5a; CAP];
        let frame = sealed(&mut sealer, &largest);
        assert_eq!(frame[..LEN_LEN], [0x00, 0x10, 0x00, 0x00]);
        assert_eq!(opener.expect(header(&frame)), Ok(CAP + TAG_LEN));
        assert_eq!(open(&mut opener, &frame), Ok(largest));

        let too_large = vec![0x5a; CAP + 1];
        let mut out = Vec::new();
        assert_eq!(
            sealer.seal(&too_large, &mut out),
            Err(FrameError::BadLength {
                len: CAP + 1,
                max: CAP
            }),
        );
        assert!(out.is_empty());
    }

    #[test]
    fn an_empty_payload_is_not_sealed() {
        let mut sealer = Sealer::new([3; KEY_LEN], CAP);
        let mut out = vec![0xee];
        assert_eq!(
            sealer.seal(&[], &mut out),
            Err(FrameError::BadLength { len: 0, max: CAP }),
        );
        assert_eq!(out, [0xee]);
    }

    #[test]
    fn a_refused_payload_uses_no_sequence_number() {
        let key = [3; KEY_LEN];
        let mut sealer = Sealer::new(key, 8);
        let mut out = Vec::new();
        assert!(sealer.seal(&[], &mut out).is_err());
        assert!(sealer.seal(&[0; 9], &mut out).is_err());
        assert!(out.is_empty());
        // The next frame is still the first of its direction.
        let frame = sealed(&mut sealer, &[0x01, 0x02]);
        assert_eq!(open(&mut Opener::new(key, 8), &frame), Ok(vec![0x01, 0x02]));
    }

    // ---- the length field, before anything is read ----

    #[test]
    fn expect_refuses_zero_and_everything_above_the_cap() {
        let opener = Opener::new([1; KEY_LEN], CAP);
        assert_eq!(
            opener.expect([0, 0, 0, 0]),
            Err(FrameError::BadLength { len: 0, max: CAP }),
        );
        assert_eq!(opener.expect([0, 0, 0, 1]), Ok(1 + TAG_LEN));
        assert_eq!(opener.expect([0x00, 0x10, 0x00, 0x00]), Ok(CAP + TAG_LEN));
        assert_eq!(
            opener.expect([0x00, 0x10, 0x00, 0x01]),
            Err(FrameError::BadLength {
                len: CAP + 1,
                max: CAP
            }),
        );
        assert_eq!(
            opener.expect([0xff; 4]),
            Err(FrameError::BadLength {
                len: 0xffff_ffff,
                max: CAP
            }),
        );
    }

    #[test]
    fn open_refuses_a_length_that_expect_refuses_whatever_follows() {
        let key = [1; KEY_LEN];
        let mut opener = Opener::new(key, 8);
        // Nine bytes of payload under a cap of eight, sealed by a sender
        // with a larger cap: the tag would verify.
        let frame = sealed(&mut Sealer::new(key, 16), &[0x01; 9]);
        assert_eq!(
            opener.open(header(&frame), &frame[LEN_LEN..]),
            Err(FrameError::BadLength { len: 9, max: 8 }),
        );
        assert_eq!(
            opener.open([0, 0, 0, 0], &[0; TAG_LEN]),
            Err(FrameError::BadLength { len: 0, max: 8 }),
        );
    }

    // ---- sequence, reorder, replay, truncation ----

    #[test]
    fn a_frame_presented_at_another_sequence_number_fails() {
        let key = [9; KEY_LEN];
        let frames = sealed_sequence(key, CAP, &[vec![0x01], vec![0x01], vec![0x01]]);
        // Three frames with one payload differ in their tags alone.
        assert_ne!(frames[0], frames[1]);
        assert_ne!(frames[1], frames[2]);
        for late in &frames[1..] {
            assert_eq!(
                open(&mut Opener::new(key, CAP), late),
                Err(FrameError::BadTag),
            );
        }
        let mut opener = Opener::new(key, CAP);
        assert_eq!(open(&mut opener, &frames[0]), Ok(vec![0x01]));
        assert_eq!(open(&mut opener, &frames[2]), Err(FrameError::BadTag));
        assert_eq!(open(&mut opener, &frames[1]), Ok(vec![0x01]));
        assert_eq!(open(&mut opener, &frames[2]), Ok(vec![0x01]));
    }

    #[test]
    fn a_replayed_frame_fails() {
        let key = [9; KEY_LEN];
        let frames = sealed_sequence(key, CAP, &[vec![0x01, 0x02], vec![0x03]]);
        let mut opener = Opener::new(key, CAP);
        assert_eq!(open(&mut opener, &frames[0]), Ok(vec![0x01, 0x02]));
        assert_eq!(open(&mut opener, &frames[0]), Err(FrameError::BadTag));
        assert_eq!(open(&mut opener, &frames[1]), Ok(vec![0x03]));
        assert_eq!(open(&mut opener, &frames[1]), Err(FrameError::BadTag));
        assert_eq!(open(&mut opener, &frames[0]), Err(FrameError::BadTag));
    }

    #[test]
    fn a_truncated_or_extended_frame_fails() {
        let key = [9; KEY_LEN];
        let frame = sealed(&mut Sealer::new(key, CAP), &[0x00, 0x11, 0x22, 0x33]);
        let (head, rest) = (header(&frame), &frame[LEN_LEN..]);

        // Fewer bytes than the header announces, down to none.
        for kept in 0..rest.len() {
            let mut opener = Opener::new(key, CAP);
            assert_eq!(
                opener.open(head, &rest[..kept]),
                Err(FrameError::BadTag),
                "{kept}"
            );
        }
        // More bytes than the header announces.
        let mut longer = rest.to_vec();
        longer.push(0);
        assert_eq!(
            Opener::new(key, CAP).open(head, &longer),
            Err(FrameError::BadTag),
        );
        // The payload cut short and the header rewritten to agree: the
        // length is under the tag.
        for (kept, length) in [(3_usize, 3_u8), (2, 2), (1, 1)] {
            let mut shorter = rest.to_vec();
            shorter.drain(kept..4);
            assert_eq!(
                Opener::new(key, CAP).open([0, 0, 0, length], &shorter),
                Err(FrameError::BadTag),
                "{kept}",
            );
        }
        // The untouched frame opens.
        assert_eq!(
            Opener::new(key, CAP).open(head, rest),
            Ok(&[0x00, 0x11, 0x22, 0x33][..]),
        );
    }

    #[test]
    fn a_frame_tagged_over_another_length_than_it_announces_fails() {
        // The peer holds the key, so it can make a tag that verifies over
        // the header and any payload it likes. The header announces four
        // bytes; what follows is five bytes, or three, with a tag that is
        // right for exactly what is passed. Only the comparison of the
        // lengths refuses them: without it the opener would return a payload
        // of another length than announced, here one above its cap.
        let key = [9; KEY_LEN];
        let head = [0, 0, 0, 4];
        let honest = sealed(&mut Sealer::new(key, 4), &[0x00, 0x11, 0x22, 0x33]);
        let tagged = |payload: &[u8]| {
            let tag = frame_mac(&key, 0, head, payload).finalize().into_bytes();
            [payload, tag.as_slice()].concat()
        };
        // Built that way, the frame whose lengths agree is the sealer's.
        assert_eq!(tagged(&[0x00, 0x11, 0x22, 0x33]), honest[LEN_LEN..]);

        for payload in [&[0x00, 0x11, 0x22, 0x33, 0x44][..], &[0x00, 0x11, 0x22]] {
            let rest = tagged(payload);
            let mut opener = Opener::new(key, 4);
            assert_eq!(opener.expect(head), Ok(4 + TAG_LEN));
            assert_eq!(
                opener.open(head, &rest),
                Err(FrameError::BadTag),
                "{} bytes",
                payload.len(),
            );
            // No sequence number was consumed: the first frame still opens.
            assert_eq!(
                open(&mut opener, &honest),
                Ok(vec![0x00, 0x11, 0x22, 0x33]),
                "{} bytes",
                payload.len(),
            );
        }
    }

    #[test]
    fn a_sequence_number_is_never_used_twice() {
        let key = [4; KEY_LEN];

        let mut sealer = Sealer::new(key, CAP).at_sequence(u64::MAX - 1);
        let last = sealed(&mut sealer, &[0x01]);
        let mut out = vec![0xee];
        assert_eq!(
            sealer.seal(&[0x01], &mut out),
            Err(FrameError::SequenceExhausted)
        );
        assert_eq!(
            sealer.seal(&[0x02], &mut out),
            Err(FrameError::SequenceExhausted)
        );
        assert_eq!(out, [0xee]);

        // The last frame opens at the last sequence number and nowhere else.
        assert_eq!(
            open(&mut Opener::new(key, CAP), &last),
            Err(FrameError::BadTag)
        );
        let mut opener = Opener::new(key, CAP).at_sequence(u64::MAX - 1);
        assert_eq!(open(&mut opener, &last), Ok(vec![0x01]));
        assert_eq!(open(&mut opener, &last), Err(FrameError::SequenceExhausted));
        // A length that is refused is still refused first.
        assert_eq!(
            opener.open([0, 0, 0, 0], &[]),
            Err(FrameError::BadLength { len: 0, max: CAP }),
        );
    }

    // ---- payloads ----

    #[test]
    fn the_payload_constructors_write_the_type_then_the_data() {
        assert_eq!(protocol_payload(&[0x82, 0x01]), [0x00, 0x82, 0x01]);
        assert_eq!(protocol_payload(&[]), [0x00]);
        assert_eq!(
            ping_payload(0x0102_0304_0506_0708),
            [0x01, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(
            pong_payload(0x0102_0304_0506_0708),
            [0x02, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        for (byte, reason) in (0..).zip(REASONS) {
            assert_eq!(close_payload(reason), [0x03, byte]);
            assert_eq!(reason as u8, byte);
            assert_eq!(reason.byte(), byte);
        }
    }

    #[test]
    fn a_protocol_payload_is_returned_without_its_type() {
        assert_eq!(
            parse_payload(&[0x00, 0x82, 0x01]),
            Ok(FramePayload::Protocol(&[0x82, 0x01])),
        );
        // No data at all is still a Protocol payload; the wire codec refuses
        // the empty message.
        assert_eq!(parse_payload(&[0x00]), Ok(FramePayload::Protocol(&[])));
    }

    #[test]
    fn every_close_reason_is_read_back_and_no_other_byte_is_one() {
        for reason in REASONS {
            assert_eq!(
                parse_payload(&close_payload(reason)),
                Ok(FramePayload::Close(reason)),
            );
        }
        for byte in 6..=u8::MAX {
            assert_eq!(parse_payload(&[0x03, byte]), Err(FrameError::BadControl));
        }
    }

    #[test]
    fn a_control_payload_of_the_wrong_length_is_malformed() {
        for kind in [0x01, 0x02] {
            for len in (0..=16).filter(|len| *len != 8) {
                let mut payload = vec![kind];
                payload.extend(std::iter::repeat_n(0x11, len));
                assert_eq!(
                    parse_payload(&payload),
                    Err(FrameError::BadControl),
                    "{kind} {len}"
                );
            }
        }
        for len in (0..=4).filter(|len| *len != 1) {
            let mut payload = vec![0x03];
            payload.extend(std::iter::repeat_n(0x00, len));
            assert_eq!(
                parse_payload(&payload),
                Err(FrameError::BadControl),
                "{len}"
            );
        }
    }

    #[test]
    fn every_other_type_is_unknown_whatever_follows_it() {
        for kind in 0x04..=u8::MAX {
            assert_eq!(parse_payload(&[kind]), Err(FrameError::UnknownType(kind)));
            assert_eq!(
                parse_payload(&[kind, 0, 0, 0, 0, 0, 0, 0, 0]),
                Err(FrameError::UnknownType(kind)),
            );
        }
    }

    #[test]
    fn the_empty_payload_is_malformed() {
        assert_eq!(parse_payload(&[]), Err(FrameError::BadControl));
    }

    // ---- properties ----

    proptest! {
        #[test]
        fn seal_then_open_round_trips(key in any_key(), payloads in any_payloads(1)) {
            let frames = sealed_sequence(key, CAP, &payloads);
            let mut opener = Opener::new(key, CAP);
            for (frame, payload) in frames.iter().zip(&payloads) {
                prop_assert_eq!(frame.len(), LEN_LEN + payload.len() + TAG_LEN);
                prop_assert_eq!(opener.expect(header(frame)), Ok(payload.len() + TAG_LEN));
                prop_assert_eq!(open(&mut opener, frame), Ok(payload.clone()));
            }
        }

        #[test]
        fn frames_sealed_into_one_buffer_are_the_frames_sealed_apart(
            key in any_key(),
            payloads in any_payloads(1),
        ) {
            let mut sealer = Sealer::new(key, CAP);
            let mut stream = Vec::new();
            for payload in &payloads {
                sealer.seal(payload, &mut stream).expect("seals");
            }
            prop_assert_eq!(stream, sealed_sequence(key, CAP, &payloads).concat());
        }

        #[test]
        fn any_single_flipped_bit_fails(
            key in any_key(),
            payloads in any_payloads(1),
            which in any::<Index>(),
            bit in any::<Index>(),
        ) {
            let frames = sealed_sequence(key, SMALL_CAP, &payloads);
            let target = which.index(frames.len());
            let mut opener = Opener::new(key, SMALL_CAP);
            for (frame, payload) in frames[..target].iter().zip(&payloads) {
                prop_assert_eq!(open(&mut opener, frame), Ok(payload.clone()));
            }

            let mut changed = frames[target].clone();
            let bit = bit.index(changed.len() * 8);
            flip(&mut changed, bit);
            let len = usize::try_from(u32::from_be_bytes(header(&changed))).expect("usize");
            let expected = if len == 0 || len > SMALL_CAP {
                FrameError::BadLength { len, max: SMALL_CAP }
            } else {
                FrameError::BadTag
            };
            prop_assert_eq!(open(&mut opener, &changed), Err(expected));
            // The frame as it was sent still opens: nothing was consumed.
            prop_assert_eq!(open(&mut opener, &frames[target]), Ok(payloads[target].clone()));
        }

        #[test]
        fn a_deleted_duplicated_or_swapped_frame_fails_where_it_first_shows(
            key in any_key(),
            payloads in any_payloads(2),
            change in 0..3_u8,
            first in any::<Index>(),
            second in any::<Index>(),
        ) {
            let frames = sealed_sequence(key, CAP, &payloads);
            let count = frames.len();
            let mut received = frames.clone();
            // The position of the first frame that is not the one sent there.
            let affected = match change {
                0 => {
                    // Deleted, and not the last: the next frame arrives early.
                    let at = first.index(count - 1);
                    received.remove(at);
                    at
                }
                1 => {
                    // Delivered twice.
                    let at = first.index(count);
                    received.insert(at + 1, frames[at].clone());
                    at + 1
                }
                _ => {
                    let a = first.index(count);
                    let b = (a + 1 + second.index(count - 1)) % count;
                    received.swap(a, b);
                    a.min(b)
                }
            };
            let mut opener = Opener::new(key, CAP);
            for (frame, payload) in received[..affected].iter().zip(&payloads) {
                prop_assert_eq!(open(&mut opener, frame), Ok(payload.clone()));
            }
            prop_assert_eq!(open(&mut opener, &received[affected]), Err(FrameError::BadTag));
        }

        #[test]
        fn a_frame_never_opens_under_another_key(
            key in any_key(),
            other in any_key(),
            payload in any_payload(),
        ) {
            prop_assume!(key != other);
            let frame = sealed(&mut Sealer::new(key, CAP), &payload);
            prop_assert_eq!(open(&mut Opener::new(other, CAP), &frame), Err(FrameError::BadTag));
            prop_assert_eq!(open(&mut Opener::new(key, CAP), &frame), Ok(payload));
        }

        #[test]
        fn expect_accepts_exactly_the_lengths_from_one_to_the_cap(
            (cap, len) in any_cap_and_length(),
        ) {
            let opener = Opener::new([1; KEY_LEN], cap);
            let length = usize::try_from(len).expect("usize");
            let expected = if (1..=cap).contains(&length) {
                Ok(length + TAG_LEN)
            } else {
                Err(FrameError::BadLength { len: length, max: cap })
            };
            prop_assert_eq!(opener.expect(len.to_be_bytes()), expected);
        }

        #[test]
        fn lengths_near_the_cap_are_decided_by_the_cap(below in 0..=64_usize, above in 1..=64_usize) {
            let opener = Opener::new([1; KEY_LEN], CAP);
            let inside = u32::try_from(CAP - below).expect("u32");
            let outside = u32::try_from(CAP + above).expect("u32");
            prop_assert_eq!(opener.expect(inside.to_be_bytes()), Ok(CAP - below + TAG_LEN));
            prop_assert_eq!(
                opener.expect(outside.to_be_bytes()),
                Err(FrameError::BadLength { len: CAP + above, max: CAP }),
            );
        }

        #[test]
        fn nonces_round_trip_through_ping_and_pong(nonce in any::<u64>()) {
            let (ping, pong) = (ping_payload(nonce), pong_payload(nonce));
            prop_assert_eq!(parse_payload(&ping), Ok(FramePayload::Ping(nonce)));
            prop_assert_eq!(parse_payload(&pong), Ok(FramePayload::Pong(nonce)));
            prop_assert_eq!(&ping[1..], &nonce.to_be_bytes()[..]);
            prop_assert_eq!(&pong[1..], &nonce.to_be_bytes()[..]);
        }

        #[test]
        fn protocol_bytes_round_trip(bytes in prop::collection::vec(any::<u8>(), 0..=300)) {
            let payload = protocol_payload(&bytes);
            prop_assert_eq!(payload.len(), bytes.len() + 1);
            prop_assert_eq!(parse_payload(&payload), Ok(FramePayload::Protocol(&bytes)));
        }

        #[test]
        fn a_tagged_frame_opens_only_at_the_length_it_announces(
            key in any_key(),
            payload in any_payload(),
            other in prop::option::of(1..=300_u32),
        ) {
            // The tag is right for the header and the payload, as the holder
            // of the key can make it. `None`: the header states the
            // payload's length.
            let actual = u32::try_from(payload.len()).expect("u32");
            let announced = other.unwrap_or(actual);
            let head = announced.to_be_bytes();
            let tag = frame_mac(&key, 0, head, &payload).finalize().into_bytes();
            let rest = [payload.as_slice(), tag.as_slice()].concat();

            let mut opener = Opener::new(key, SMALL_CAP);
            let opened = opener.open(head, &rest);
            if announced == actual {
                prop_assert_eq!(opened, Ok(payload.as_slice()));
            } else {
                prop_assert_eq!(opened, Err(FrameError::BadTag));
                // Nothing was consumed: the frame the sealer makes opens.
                let frame = sealed(&mut Sealer::new(key, SMALL_CAP), &payload);
                prop_assert_eq!(open(&mut opener, &frame), Ok(payload.clone()));
            }
        }

        #[test]
        fn arbitrary_bytes_never_panic_and_never_open(
            key in any_key(),
            raw in any::<[u8; LEN_LEN]>(),
            within in 1..=SMALL_CAP,
            choice in 0..3_u8,
            rest in prop::collection::vec(any::<u8>(), 0..=300),
        ) {
            // The header is any four bytes, or a length the cap admits, or
            // the length that agrees with what follows (zero where less than
            // a tag follows): the last two reach the comparison of the
            // lengths and the tag.
            let header = match choice {
                0 => raw,
                1 => u32::try_from(within).expect("u32").to_be_bytes(),
                _ => u32::try_from(rest.len().saturating_sub(TAG_LEN)).expect("u32").to_be_bytes(),
            };
            let mut opener = Opener::new(key, SMALL_CAP);
            let length = usize::try_from(u32::from_be_bytes(header)).expect("usize");
            let in_range = (1..=SMALL_CAP).contains(&length);
            prop_assert_eq!(opener.expect(header).is_ok(), in_range);
            let expected = if in_range {
                FrameError::BadTag
            } else {
                FrameError::BadLength { len: length, max: SMALL_CAP }
            };
            prop_assert_eq!(opener.open(header, &rest), Err(expected));
            // Whatever the bytes, reading them as a payload returns.
            let parsed = parse_payload(&rest);
            match rest.first() {
                None => prop_assert_eq!(parsed, Err(FrameError::BadControl)),
                Some(0x00) => prop_assert_eq!(parsed, Ok(FramePayload::Protocol(&rest[1..]))),
                Some(kind @ 0x04..) => prop_assert_eq!(parsed, Err(FrameError::UnknownType(*kind))),
                Some(_) => prop_assert!(
                    matches!(
                        parsed,
                        Ok(FramePayload::Ping(_) | FramePayload::Pong(_) | FramePayload::Close(_))
                            | Err(FrameError::BadControl)
                    ),
                ),
            }
        }
    }
}
