//! The link handshake message, kind 1.
//!
//! ```text
//! 82                      array(2)
//! 01                      kind 1
//! 85                      array(5)
//! 58 20 <32 bytes>        emitter
//! 0x                      action, x in 0..=3
//! 58 20 <32 bytes>        topic
//! <1, 2, 3, 5 or 9 bytes> epoch, in its shortest form
//! 58 40 <64 bytes>        signature
//! ```
//!
//! 139 bytes for an epoch below 24, 147 at most. The fields are in the
//! order of the link signature input
//! ([`cip::link::preimage_v3`](crate::cip::link::preimage_v3)), and the
//! action is the byte that input holds for it. The recipient and the
//! deployment the signature binds are not carried: the receiver supplies
//! its own.

use super::{write_array, write_bytes, write_uint, FrameClass, Reader, WireBody, WireError};
use crate::cip::link::Action;

/// The number of fields of the body.
const FIELDS: usize = 5;

/// A link handshake message as the wire holds it.
///
/// The emitter is 32 bytes that were not checked to be a key, and the
/// signature 64 bytes that were not verified: the conversion to a value
/// of the core parses the first, and the core verifies the second.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkControl {
    /// The raw 32-byte identity key of the node that emitted the message.
    pub emitter: [u8; 32],
    /// What the message says.
    pub action: Action,
    /// The raw 32-byte topic identifier.
    pub topic: [u8; 32],
    /// The index of the dissemination epoch the emitter is in.
    pub epoch: u64,
    /// The emitter's signature over the link signature input.
    pub signature: [u8; 64],
}

impl WireBody for LinkControl {
    const KIND: u64 = 1;
    const CLASS: FrameClass = FrameClass::Control;

    fn encode_body(&self, out: &mut Vec<u8>) {
        write_array(out, FIELDS);
        write_bytes(out, &self.emitter);
        write_uint(out, u64::from(self.action.byte()));
        write_bytes(out, &self.topic);
        write_uint(out, self.epoch);
        write_bytes(out, &self.signature);
    }

    fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(body);
        reader.array("link control", FIELDS)?;
        let emitter = reader.bytes("emitter")?;
        let action = u8::try_from(reader.uint("action")?)
            .ok()
            .and_then(Action::from_byte)
            .ok_or(WireError::BadValue { field: "action" })?;
        let topic = reader.bytes("topic")?;
        let epoch = reader.uint("epoch")?;
        let signature = reader.bytes("signature")?;
        reader.end()?;
        Ok(Self {
            emitter,
            action,
            topic,
            epoch,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::LinkControl;
    use crate::cip::link::Action;
    use crate::wire::tests::{
        any_link, bytes_of, bytes_with, counting, head, link_items, link_vector, unhex, Item,
        ARRAY, BODY, BYTES, LINK_ACTION, LINK_EMITTER, LINK_EPOCH, LINK_FIELDS, LINK_SIGNATURE,
        LINK_TOPIC, LINK_VECTOR, NEGATIVE, TAG, TEXT, UNSIGNED,
    };
    use crate::wire::{decode, encode, Decoded, WireBody, WireError, WireMessage};

    fn encoded(link: &LinkControl) -> Vec<u8> {
        encode(&WireMessage::Link(link.clone()))
    }

    fn decoded(link: &LinkControl) -> Decoded {
        Decoded::Message(WireMessage::Link(link.clone()))
    }

    /// The body alone: the bytes behind the envelope head and the kind.
    fn body_of(link: &LinkControl) -> Vec<u8> {
        bytes_of(&link_items(link)[BODY..])
    }

    #[test]
    fn the_length_follows_the_width_of_the_epoch() {
        for (epoch, len) in [
            (0, 139),
            (7, 139),
            (23, 139),
            (24, 140),
            (255, 140),
            (256, 141),
            (65_535, 141),
            (65_536, 143),
            (u64::from(u32::MAX), 143),
            (u64::from(u32::MAX) + 1, 147),
            (u64::MAX, 147),
        ] {
            let link = LinkControl {
                epoch,
                ..link_vector()
            };
            let bytes = encoded(&link);
            assert_eq!(bytes.len(), len, "epoch {epoch}");
            assert_eq!(decode(&bytes), Ok(decoded(&link)), "epoch {epoch}");
        }
    }

    #[test]
    fn fields_sit_at_their_offsets() {
        // Every field distinct from every other, and no two bytes of the
        // epoch equal, so a swapped pair or a reversed integer shows.
        let link = LinkControl {
            emitter: counting(0x40),
            action: Action::Terminated,
            topic: counting(0x80),
            epoch: 0x0102_0304_0506_0708,
            signature: counting(0xa0),
        };
        let bytes = encoded(&link);
        assert_eq!(bytes.len(), 147);
        assert_eq!(bytes[..3], [0x82, 0x01, 0x85]);
        assert_eq!(bytes[3..5], [0x58, 0x20]);
        assert_eq!(bytes[5..37], link.emitter);
        assert_eq!(bytes[37], 0x02);
        assert_eq!(bytes[38..40], [0x58, 0x20]);
        assert_eq!(bytes[40..72], link.topic);
        assert_eq!(bytes[72], 0x1b);
        assert_eq!(bytes[73..81], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(bytes[81..83], [0x58, 0x40]);
        assert_eq!(bytes[83..], link.signature);
    }

    #[test]
    fn each_action_is_written_as_its_number() {
        for (action, number) in [
            (Action::Request, 0x00),
            (Action::Accepted, 0x01),
            (Action::Terminated, 0x02),
            (Action::Rejected, 0x03),
        ] {
            let link = LinkControl {
                action,
                ..link_vector()
            };
            let bytes = encoded(&link);
            assert_eq!(bytes[37], number);
            // Nothing else differs from the vector, a Request.
            let mut as_request = bytes.clone();
            as_request[37] = 0x00;
            assert_eq!(as_request, unhex(LINK_VECTOR));
            assert_eq!(decode(&bytes), Ok(decoded(&link)));
        }
    }

    #[test]
    fn an_action_above_three_is_refused() {
        let items = link_items(&link_vector());
        for action in [
            4,
            5,
            23,
            24,
            255,
            256,
            65_536,
            u64::from(u32::MAX) + 1,
            u64::MAX,
        ] {
            let bytes = bytes_with(&items, LINK_ACTION, &head(UNSIGNED, action));
            assert_eq!(
                decode(&bytes),
                Err(WireError::BadValue { field: "action" }),
                "action {action}",
            );
        }
        // Three is the last.
        let bytes = bytes_with(&items, LINK_ACTION, &head(UNSIGNED, 3));
        assert!(decode(&bytes).is_ok());
    }

    #[test]
    fn a_field_of_another_size_is_refused() {
        let items = link_items(&link_vector());
        for (place, expected) in [(LINK_EMITTER, 32), (LINK_TOPIC, 32), (LINK_SIGNATURE, 64)] {
            for got in [0, 1, 31, 33, 63, 65, 96] {
                if got == expected {
                    continue;
                }
                let other = Item::bytes(&vec![0x5a; got]).encoded();
                // Whatever the string's length, enough bytes follow its
                // head for the length to be what is reported.
                let mut bytes = bytes_with(&items, place, &other);
                bytes.extend_from_slice(&[0; 96]);
                assert_eq!(
                    decode(&bytes),
                    Err(WireError::BadLength {
                        field: LINK_FIELDS[place],
                        expected,
                        got,
                    }),
                );
            }
        }
    }

    #[test]
    fn a_field_of_another_type_is_refused() {
        let items = link_items(&link_vector());
        let tagged = |item: &Item| [head(TAG, 24), item.encoded()].concat();
        let text = |item: &Item| [head(TEXT, item.argument), item.content.clone()].concat();

        for place in [LINK_EMITTER, LINK_TOPIC, LINK_SIGNATURE] {
            let item = &items[place];
            for other in [
                text(item),
                head(UNSIGNED, item.argument),
                head(NEGATIVE, 0),
                head(ARRAY, 0),
                tagged(item),
                // null
                vec![0xf6],
            ] {
                assert_eq!(
                    decode(&bytes_with(&items, place, &other)),
                    Err(WireError::BadType {
                        field: LINK_FIELDS[place]
                    }),
                    "{} as {other:02x?}",
                    LINK_FIELDS[place],
                );
            }
        }
        for place in [LINK_ACTION, LINK_EPOCH] {
            let item = &items[place];
            for other in [
                head(NEGATIVE, item.argument),
                head(BYTES, 0),
                head(TEXT, 0),
                head(ARRAY, 0),
                tagged(item),
                // false, and the float 1.0 in four bytes
                vec![0xf4],
                vec![0xfa, 0x3f, 0x80, 0x00, 0x00],
            ] {
                assert_eq!(
                    decode(&bytes_with(&items, place, &other)),
                    Err(WireError::BadType {
                        field: LINK_FIELDS[place]
                    }),
                    "{} as {other:02x?}",
                    LINK_FIELDS[place],
                );
            }
        }
        for other in [head(UNSIGNED, 5), head(BYTES, 5), head(5, 5), head(TAG, 5)] {
            assert_eq!(
                decode(&bytes_with(&items, BODY, &other)),
                Err(WireError::BadType {
                    field: "link control"
                }),
            );
        }
    }

    #[test]
    fn a_body_of_another_number_of_items_is_refused() {
        let items = link_items(&link_vector());
        let wrong = |got| {
            Err(WireError::BadLength {
                field: "link control",
                expected: 5,
                got,
            })
        };
        // The head says four and the signature is left out; the head says
        // six and a sixth item follows; the head says six, five follow.
        let mut four = bytes_with(&items[..LINK_SIGNATURE], BODY, &head(ARRAY, 4));
        assert_eq!(decode(&four), wrong(4));
        four.extend_from_slice(&items[LINK_SIGNATURE].encoded());
        assert_eq!(decode(&four), wrong(4));
        let mut six = bytes_with(&items, BODY, &head(ARRAY, 6));
        assert_eq!(decode(&six), wrong(6));
        six.push(0x00);
        assert_eq!(decode(&six), wrong(6));
        assert_eq!(
            decode(&[head(ARRAY, 2), head(UNSIGNED, 1), head(ARRAY, 0)].concat()),
            wrong(0),
        );
    }

    #[test]
    fn a_body_is_read_in_any_width_and_only_the_envelope_compares() {
        // What the trait says of `decode_body`: an integer or a length may
        // be in any width, and `decode` refuses every form but the
        // shortest.
        let link = LinkControl {
            epoch: 300,
            ..link_vector()
        };
        let items = link_items(&link);
        let mut cases = 0;
        for (place, item) in items.iter().enumerate().skip(BODY) {
            for width in item.wider_widths() {
                let bytes = bytes_with(&items, place, &item.at_width(width));
                assert_eq!(LinkControl::decode_body(&bytes[2..]), Ok(link.clone()));
                assert_eq!(decode(&bytes), Err(WireError::NonCanonical));
                cases += 1;
            }
        }
        assert_eq!(cases, 2 * 4 + 3 * 3 + 2);

        assert_eq!(LinkControl::decode_body(&body_of(&link)), Ok(link.clone()));
    }

    #[test]
    fn a_body_alone_is_complete_or_refused() {
        let body = body_of(&link_vector());
        assert_eq!(body.len(), 137);
        assert_eq!(LinkControl::decode_body(&[]), Err(WireError::Truncated));
        for len in 0..body.len() {
            assert_eq!(
                LinkControl::decode_body(&body[..len]),
                Err(WireError::Truncated),
                "the first {len} bytes",
            );
        }
        let mut longer = body;
        longer.push(0x00);
        assert_eq!(
            LinkControl::decode_body(&longer),
            Err(WireError::TrailingBytes),
        );
    }

    #[test]
    fn encode_body_appends_to_what_is_there() {
        let mut out = vec![0xaa, 0xbb];
        link_vector().encode_body(&mut out);
        assert_eq!(out[..2], [0xaa, 0xbb]);
        assert_eq!(out[2..], unhex(LINK_VECTOR)[2..]);
    }

    proptest! {
        #[test]
        fn a_body_decodes_to_itself(link in any_link()) {
            let mut body = Vec::new();
            link.encode_body(&mut body);
            prop_assert_eq!(&body, &body_of(&link));
            prop_assert_eq!(LinkControl::decode_body(&body), Ok(link));
        }
    }
}
