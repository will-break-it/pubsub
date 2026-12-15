//! What a node answers its application about one stream
//! (`NodeState::gap_report`, `equivocation`, `retained_messages`).
//!
//! The states are those of `cip_recovery`: a node of the CIP profile in
//! an epoch, with links with the nodes 1, 2 and 3, that takes messages of
//! node 4 through the message path.

use super::super::*;
use super::cip_message::{hash_of, message, plain, receive, sign, sized, topic_t};
use super::cip_recovery::{chained, node, tick_to, START};
use super::*;
use crate::recovery::{EquivocationEvidence, GapEntry, SeqRange, StreamKey};

/// The publisher of the tests' stream.
const PUBLISHER: u16 = 4;

fn stream() -> StreamKey {
    StreamKey::of(&message(PUBLISHER, 0, b""))
}

fn range(first: u64, last: u64) -> SeqRange {
    SeqRange::new(first, last).expect("a range")
}

/// Deliver `message` from node 1; it is accepted.
fn take(state: &mut NodeState, message: &SignedMessage) {
    let (outcome, _) = receive(state, 1, message);
    assert_eq!(outcome, Ok(()));
}

/// A second content for the sequence number of `message`.
fn rival(message: &SignedMessage) -> SignedMessage {
    sign(
        PUBLISHER,
        PlainMessage {
            parent_hash: message.plain.parent_hash.clone(),
            ..plain(PUBLISHER, topic_t(), message.plain.sequence, b"the other")
        },
    )
}

// ---- gaps ------------------------------------------------------------------

#[test]
fn the_gap_report_is_what_the_track_of_the_stream_misses() {
    let mut state = node(RecoveryConfig::default());
    // A stream the node has heard nothing of has no report.
    assert_eq!(state.gap_report(&stream()), vec![]);

    let chain = chained(PUBLISHER, 6);
    take(&mut state, &chain[2]);
    take(&mut state, &chain[5]);
    let gap = |first, last, declared| GapEntry {
        range: range(first, last),
        declared,
        unrecoverable: None,
    };
    assert_eq!(
        state.gap_report(&stream()),
        vec![gap(0, 1, false), gap(3, 4, false)]
    );
    // Once the grace period has ended the application was told.
    let _ = tick_to(&mut state, START + 2);
    assert_eq!(
        state.gap_report(&stream()),
        vec![gap(0, 1, true), gap(3, 4, true)]
    );
    // Another stream of the topic is another report.
    let other = StreamKey::of(&message(5, 0, b""));
    assert_eq!(state.gap_report(&other), vec![]);
}

#[test]
fn a_prototype_state_answers_every_query_with_nothing() {
    let state = node_state("a", HashSet::new());
    assert_eq!(state.gap_report(&stream()), vec![]);
    assert_eq!(state.equivocation(&stream(), 0), None);
    assert_eq!(
        state.retained_messages(&stream(), range(0, u64::MAX), 64, 1 << 20),
        RetainedPage::default()
    );
}

// ---- equivocation ----------------------------------------------------------

#[test]
fn the_evidence_is_the_two_messages_of_one_sequence_number_in_the_order_accepted() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(PUBLISHER, 2);
    take(&mut state, &chain[0]);
    take(&mut state, &chain[1]);
    // One content is no evidence, and neither is a sequence number
    // without one.
    assert_eq!(state.equivocation(&stream(), 1), None);
    assert_eq!(state.equivocation(&stream(), 2), None);

    let second = rival(&chain[1]);
    assert_ne!(hash_of(&second), hash_of(&chain[1]));
    take(&mut state, &second);
    assert_eq!(
        state.equivocation(&stream(), 1),
        Some(EquivocationEvidence {
            first: chain[1].clone(),
            second: second.clone(),
        })
    );
    // The other sequence number of the stream holds one content still.
    assert_eq!(state.equivocation(&stream(), 0), None);

    // Accepted the other way round, the evidence is the other way round.
    let mut state = node(RecoveryConfig::default());
    take(&mut state, &second);
    take(&mut state, &chain[1]);
    assert_eq!(
        state.equivocation(&stream(), 1),
        Some(EquivocationEvidence {
            first: second,
            second: chain[1].clone(),
        })
    );
}

// ---- retained messages -----------------------------------------------------

#[test]
fn the_retained_messages_of_a_range_are_given_lowest_first() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(PUBLISHER, 5);
    for message in chain.iter().rev() {
        take(&mut state, message);
    }
    let page = |first, last| state.retained_messages(&stream(), range(first, last), 64, 1 << 20);
    assert_eq!(
        page(1, 3),
        RetainedPage {
            messages: chain[1..=3].to_vec(),
            next: None,
        }
    );
    assert_eq!(page(0, u64::MAX).messages, chain);
    assert_eq!(page(4, 4).messages, chain[4..].to_vec());
    assert_eq!(page(5, u64::MAX), RetainedPage::default());
    // Another stream holds nothing.
    let other = StreamKey::of(&message(5, 0, b""));
    assert_eq!(
        state.retained_messages(&other, range(0, u64::MAX), 64, 1 << 20),
        RetainedPage::default()
    );
}

#[test]
fn a_page_ends_at_its_count_and_says_where_to_go_on() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(PUBLISHER, 5);
    for message in &chain {
        take(&mut state, message);
    }
    let page = state.retained_messages(&stream(), range(0, 4), 2, 1 << 20);
    assert_eq!(
        page,
        RetainedPage {
            messages: chain[0..2].to_vec(),
            next: Some(2),
        }
    );
    // Asked from there, the rest: exactly as many as a page takes is a
    // whole answer.
    let rest = state.retained_messages(&stream(), range(2, 4), 3, 1 << 20);
    assert_eq!(
        rest,
        RetainedPage {
            messages: chain[2..].to_vec(),
            next: None,
        }
    );
    // A page of no room still takes the first sequence number's.
    let least = state.retained_messages(&stream(), range(1, 4), 0, 0);
    assert_eq!(
        least,
        RetainedPage {
            messages: chain[1..2].to_vec(),
            next: Some(2),
        }
    );
}

#[test]
fn a_page_ends_at_its_payload_bytes() {
    let mut state = node(RecoveryConfig::default());
    let messages: Vec<SignedMessage> = (0..4).map(|n| sized(PUBLISHER, n, 1_000)).collect();
    for message in &messages {
        take(&mut state, message);
    }
    // Two payloads of 1,000 bytes fit 2,000 bytes and a third does not.
    let page = state.retained_messages(&stream(), range(0, 3), 64, 2_000);
    assert_eq!(
        page,
        RetainedPage {
            messages: messages[0..2].to_vec(),
            next: Some(2),
        }
    );
    let page = state.retained_messages(&stream(), range(0, 3), 64, 1_999);
    assert_eq!(page.messages, messages[0..1].to_vec());
    assert_eq!(page.next, Some(1));
}

#[test]
fn the_two_messages_of_one_sequence_number_are_taken_together_or_not_at_all() {
    let mut state = node(RecoveryConfig::default());
    let chain = chained(PUBLISHER, 3);
    let second = rival(&chain[1]);
    take(&mut state, &chain[0]);
    take(&mut state, &chain[1]);
    take(&mut state, &second);
    take(&mut state, &chain[2]);

    let all = state.retained_messages(&stream(), range(0, 2), 64, 1 << 20);
    assert_eq!(
        all.messages,
        vec![
            chain[0].clone(),
            chain[1].clone(),
            second.clone(),
            chain[2].clone()
        ]
    );
    assert_eq!(all.next, None);
    // Room for two: the first, and not one of the pair.
    let page = state.retained_messages(&stream(), range(0, 2), 2, 1 << 20);
    assert_eq!(page.messages, vec![chain[0].clone()]);
    assert_eq!(page.next, Some(1));
    // Asked from the pair with room for one, the pair all the same.
    let page = state.retained_messages(&stream(), range(1, 2), 1, 1 << 20);
    assert_eq!(page.messages, vec![chain[1].clone(), second]);
    assert_eq!(page.next, Some(2));
}

#[test]
fn a_wide_range_over_a_sparse_stream_is_answered_by_what_is_held() {
    let mut state = node(RecoveryConfig::default());
    let low = message(PUBLISHER, 0, b"low");
    let high = message(PUBLISHER, 9, b"high");
    take(&mut state, &low);
    take(&mut state, &high);
    // Every sequence number there is, of which the node holds two: the
    // answer is those two, found without a walk of the range.
    let page = state.retained_messages(&stream(), range(0, u64::MAX), 64, 1 << 20);
    assert_eq!(page.messages, vec![low, high.clone()]);
    assert_eq!(page.next, None);
    // A range that begins between them finds the upper one.
    let page = state.retained_messages(&stream(), range(1, u64::MAX), 64, 1 << 20);
    assert_eq!(page.messages, vec![high]);
    assert_eq!(page.next, None);
    // And one that ends between them the lower one alone, with nothing
    // to go on to: the node holds nothing more in it.
    let page = state.retained_messages(&stream(), range(0, 8), 1, 1 << 20);
    assert_eq!(page.messages.len(), 1);
    assert_eq!(page.next, None);
}
