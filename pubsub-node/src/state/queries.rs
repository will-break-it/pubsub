//! What a node answers its application about one stream: the ranges it
//! misses, the two messages that show a publisher signed twice for one
//! sequence number, and the messages it holds.
//!
//! Each reads the state and changes nothing. A node of the prototype
//! profile, which has no recovery state, answers each with nothing. The
//! answers are of what the node holds now: a message that has left the
//! store is in none of them, whatever the application was told of it
//! before. A publisher's standing is not looked at: what the store holds
//! was delivered to the application when it was accepted, and nothing
//! delivered is taken back.

use super::NodeState;
use crate::message::SignedMessage;
use crate::recovery::{EquivocationEvidence, GapEntry, SeqRange, StreamKey, StreamTrack};

/// Messages a node holds of one stream, in ascending order of their
/// sequence numbers ([`NodeHandle::retained_messages`](crate::NodeHandle::retained_messages)).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetainedPage {
    /// The messages. The two of one sequence number are in the order the
    /// node accepted them.
    pub messages: Vec<SignedMessage>,
    /// The sequence number at which the page ended before the range did:
    /// the node holds a message there that the page had no room for.
    /// `None` if the page holds everything the node holds in the range.
    pub next: Option<u64>,
}

impl NodeState {
    /// The missing ranges of `stream`, in ascending order; none for a
    /// stream the node does not track.
    #[must_use]
    pub(crate) fn gap_report(&self, stream: &StreamKey) -> Vec<GapEntry> {
        self.recovery
            .as_ref()
            .and_then(|recovery| recovery.tracks.get(stream))
            .map(StreamTrack::report)
            .unwrap_or_default()
    }

    /// The two messages held at `sequence` of `stream`, in the order they
    /// were accepted, if two are held there.
    #[must_use]
    pub(crate) fn equivocation(
        &self,
        stream: &StreamKey,
        sequence: u64,
    ) -> Option<EquivocationEvidence> {
        let store = &self.recovery.as_ref()?.store;
        match store.slot_bodies(stream, sequence).as_slice() {
            [(_, first), (_, second)] => Some(EquivocationEvidence {
                first: (*first).clone(),
                second: (*second).clone(),
            }),
            _ => None,
        }
    }

    /// The messages held of `stream` at the sequence numbers of `range`,
    /// lowest first, as a page of at most `max_messages` messages with at
    /// most `max_payload_bytes` of payload between them.
    ///
    /// The messages of one sequence number are taken together or not at
    /// all. Those of the first sequence number at which the node holds any
    /// are always taken, so a page that is asked for makes progress
    /// whatever its bounds. The work is by the messages taken, not by the
    /// width of the range.
    #[must_use]
    pub(crate) fn retained_messages(
        &self,
        stream: &StreamKey,
        range: SeqRange,
        max_messages: usize,
        max_payload_bytes: usize,
    ) -> RetainedPage {
        let mut page = RetainedPage::default();
        let Some(recovery) = &self.recovery else {
            return page;
        };
        let store = &recovery.store;
        let mut payload_bytes = 0usize;
        let mut from = range.first();
        while let Some(sequence) = store
            .lowest_held(stream, from)
            .filter(|sequence| *sequence <= range.last())
        {
            let held = store.slot_bodies(stream, sequence);
            let bytes = held.iter().fold(0usize, |total, (_, message)| {
                total.saturating_add(message.plain.payload.opaque_bytes().len())
            });
            let fits = page.messages.len().saturating_add(held.len()) <= max_messages
                && payload_bytes.saturating_add(bytes) <= max_payload_bytes;
            if !page.messages.is_empty() && !fits {
                page.next = Some(sequence);
                break;
            }
            payload_bytes = payload_bytes.saturating_add(bytes);
            page.messages
                .extend(held.into_iter().map(|(_, message)| message.clone()));
            // The highest sequence number there is has nothing above it.
            let Some(above) = sequence.checked_add(1) else {
                break;
            };
            from = above;
        }
        page
    }
}
