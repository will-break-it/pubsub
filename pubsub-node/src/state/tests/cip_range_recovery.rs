//! Range recovery of a node in the CIP profile: for which of its missing
//! ranges it asks, whom, and for how much at once; what it does with an
//! answer; and what it does about a peer that does not answer, is busy,
//! or sends what no response may be.
//!
//! The states enter their epoch as those of `cip_recovery` do, from a
//! snapshot that registers the nodes 0 to 7 on the topic, with links the
//! fixture wrote and with the catch-up round of the install taken to be
//! over ([`seeker`]). A gap is declared at once under the settings of
//! these tests ([`prompt`]), so a test says when a range is missing by
//! the message that reveals it: one the node is handed to publish, which
//! nobody brought ([`reveal`]), or one a peer delivers ([`bring`]), and
//! that peer is then the one whose delivery revealed the gap.
//!
//! A peer is one of three things, as in `cip_catch_up`. A *silent* peer
//! is a link and nothing behind it. A *scripted* peer is the test: it
//! reads the request the node sent and hands the node the response it
//! means it to see. A peer *in the mesh* is a state of its own, whose
//! answers are what a node answers.

use proptest::prelude::*;

use super::super::recovery::receive_recovery;
use super::super::*;
use super::cip_catch_up::Mesh;
use super::cip_message::{
    bulk, delivery, hash_of, id, link, message, notifications, plain, sign, store, strategies_of,
    topic_t, CAST, EPOCH, NODE,
};
use super::cip_recovery::{chained, install_as, snapshot_leaving_out, snapshot_with, START};
use super::*;
use crate::recovery::{
    CatchUpRequest, CatchUpResponse, ChainCheck, Delivery, GapEntry, RangeRequest, RangeResponse,
    RecoveryMessage, RecoveryStatus, ResponseStatus, SeqRange, StreamKey, StreamTrack,
    UnrecoverableReason, MAX_RANGE_LEN,
};
use crate::PublisherId;

// ---- fixtures --------------------------------------------------------------

/// Settings under which a gap is declared when it is revealed, and
/// everything else is as the node has it by default.
fn prompt() -> RecoveryConfig {
    RecoveryConfig {
        gap_grace_ticks: 0,
        ..RecoveryConfig::default()
    }
}

/// [`prompt`] settings with short times: a request has `timeout` ticks, a
/// range rests `retry` ticks after a pass and `reask` ticks once every
/// peer was asked.
fn paced(timeout: u64, retry: u64, reask: u64) -> RecoveryConfig {
    RecoveryConfig {
        request_timeout_ticks: timeout,
        retry_ticks: retry,
        reask_ticks: reask,
        ..prompt()
    }
}

/// Node `n` in epoch [`EPOCH`] under the recovery settings given, with
/// active links with the nodes numbered `linked`. Its catch-up round is
/// taken to be over: it asks nobody for heads.
fn seeker_as(n: u16, settings: RecoveryConfig, linked: &[u16]) -> NodeState {
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(n)),
        strategies_of(n),
        settings,
    );
    install_as(&mut state, EPOCH, snapshot_with([]), linked);
    state
}

/// [`seeker_as`] the node under test.
fn seeker(settings: RecoveryConfig, linked: &[u16]) -> NodeState {
    seeker_as(NODE, settings, linked)
}

/// Node `n` as a peer that holds `held`: in epoch [`EPOCH`] under the
/// default settings, with links with the nodes numbered `linked`, the
/// first of which delivered it the messages in their order.
fn holder(n: u16, linked: &[u16], held: &[SignedMessage]) -> NodeState {
    let mut state = seeker_as(n, RecoveryConfig::default(), linked);
    for message in held {
        apply(&mut state, delivery(linked[0], message));
        assert!(store(&state).contains(&hash_of(message)), "not accepted");
    }
    state
}

/// The node is handed `message` to publish: nobody brought it, so the
/// gap it reveals has no peer that is asked first.
fn reveal(state: &mut NodeState, message: &SignedMessage) -> Vec<Effect> {
    apply(state, Event::Publish(message.clone()))
}

/// Node `from` delivers `message` on its link.
fn bring(state: &mut NodeState, from: u16, message: &SignedMessage) -> Vec<Effect> {
    apply(state, delivery(from, message))
}

/// The slot clock tells `state` the slot `after` slots into its epoch.
fn at(state: &mut NodeState, after: u64) -> Vec<Effect> {
    apply(state, tick(START + after))
}

/// The number of the node `peer` is.
fn number(peer: &PeerId) -> u16 {
    (0..CAST)
        .find(|n| id(*n) == *peer)
        .expect("one of the numbered nodes")
}

/// The numbered nodes `nodes` in the order of their keys: the order in
/// which a node asks its peers for a range in turn.
fn ring(nodes: &[u16]) -> Vec<u16> {
    let mut nodes = nodes.to_vec();
    nodes.sort_by_key(|n| id(*n));
    nodes
}

/// The range requests among `effects`, each with the number of the peer
/// it is sent to, in the order they are sent.
fn range_asks(effects: &[Effect]) -> Vec<(u16, RangeRequest)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send {
                to,
                message: Message::Recovery(RecoveryMessage::RangeRequest(request)),
            } => Some((number(to), request.clone())),
            _ => None,
        })
        .collect()
}

/// The catch-up requests among `effects`, in the order they are sent.
fn head_asks(effects: &[Effect]) -> Vec<CatchUpRequest> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send {
                message: Message::Recovery(RecoveryMessage::CatchUpRequest(request)),
                ..
            } => Some(request.clone()),
            _ => None,
        })
        .collect()
}

/// The peers `effects` ask for a range, in the order they are asked.
fn asked(effects: &[Effect]) -> Vec<u16> {
    range_asks(effects).into_iter().map(|(to, _)| to).collect()
}

/// The one range request among `effects`, with its peer.
pub(super) fn the_ask(effects: &[Effect]) -> (u16, RangeRequest) {
    let mut asks = range_asks(effects);
    assert_eq!(asks.len(), 1, "one request: {:?}", asked(effects));
    asks.remove(0)
}

/// The sequence numbers `request` asks for.
pub(super) fn span(request: &RangeRequest) -> (u64, u64) {
    (request.first, request.last)
}

fn range(first: u64, last: u64) -> SeqRange {
    SeqRange::new(first, last).expect("a range")
}

/// The stream of node `publisher` on the topic.
fn stream_of(publisher: u16) -> StreamKey {
    StreamKey::of(&message(publisher, 0, b""))
}

/// A response to `request` as a scripted peer writes it.
pub(super) fn run_of(
    request: &RangeRequest,
    status: ResponseStatus,
    run: &[SignedMessage],
) -> RangeResponse {
    RangeResponse {
        request_id: request.request_id,
        status,
        run: run.to_vec(),
        conflicts: Vec::new(),
    }
}

/// The response that says that the peer holds nothing of the range.
pub(super) fn empty(request: &RangeRequest) -> RangeResponse {
    run_of(request, ResponseStatus::Empty, &[])
}

/// The response that says that the peer cannot answer now.
pub(super) fn busy(request: &RangeRequest) -> RangeResponse {
    run_of(request, ResponseStatus::Busy, &[])
}

/// What a peer that holds `chain`, a stream from sequence number 0 on
/// without a gap, answers `request` with.
fn honest(request: &RangeRequest, chain: &[SignedMessage]) -> RangeResponse {
    let run: Vec<SignedMessage> = chain
        .iter()
        .filter(|held| (request.first..=request.last).contains(&held.plain.sequence))
        .cloned()
        .collect();
    let asked_for = usize::try_from(request.last - request.first + 1).expect("a short range");
    let status = if run.is_empty() {
        ResponseStatus::Empty
    } else if run.len() == asked_for {
        ResponseStatus::Complete
    } else {
        ResponseStatus::Partial
    };
    run_of(request, status, &run)
}

/// Node `from` delivers `response` to `state`, through `apply`.
pub(super) fn respond(state: &mut NodeState, from: u16, response: RangeResponse) -> Vec<Effect> {
    apply(
        state,
        Event::MessageReceived {
            from: id(from),
            message: Message::Recovery(RecoveryMessage::RangeResponse(response)),
        },
    )
}

/// What `apply` runs for [`respond`], with what became of the response.
fn outcome_of(
    state: &mut NodeState,
    from: u16,
    response: RangeResponse,
) -> (MessageOutcome, Vec<Effect>) {
    receive_recovery(state, &id(from), RecoveryMessage::RangeResponse(response))
}

/// The ranges `effects` tell the application were not recovered, each
/// with the publisher of its stream, the reason, and whether the node
/// gave it up.
fn reports(effects: &[Effect]) -> Vec<(u16, SeqRange, UnrecoverableReason, bool)> {
    notifications(effects)
        .into_iter()
        .filter_map(|notification| match notification {
            AppNotification::GapUnrecoverable {
                stream,
                range,
                reason,
                given_up,
            } => Some((
                number(&PeerId::new(stream.publisher.as_public_key().clone())),
                range,
                reason,
                given_up,
            )),
            _ => None,
        })
        .collect()
}

/// The deliveries `effects` tell the application of.
fn deliveries(effects: &[Effect]) -> Vec<Delivery> {
    notifications(effects)
        .into_iter()
        .filter_map(|notification| match notification {
            AppNotification::Delivered(delivery) => Some(*delivery),
            _ => None,
        })
        .collect()
}

/// The sequence numbers of the messages `effects` deliver, in the order
/// they are delivered.
fn delivered(effects: &[Effect]) -> Vec<u64> {
    deliveries(effects)
        .iter()
        .map(|delivery| delivery.message.plain.sequence)
        .collect()
}

/// What `effects` tell the application of the gaps of a stream that
/// were filled: `(before, after, chain)`.
fn updates(effects: &[Effect]) -> Vec<(SeqRange, Vec<SeqRange>, ChainCheck)> {
    notifications(effects)
        .into_iter()
        .filter_map(|notification| match notification {
            AppNotification::GapUpdated {
                before,
                after,
                chain,
                ..
            } => Some((before, after, chain)),
            _ => None,
        })
        .collect()
}

/// The reports of misbehaviour among `effects`: the peer, and whether the
/// report is of a response no response may be.
fn reported(effects: &[Effect]) -> Vec<(u16, bool)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Misbehaved { peer, topic, .. } => {
                assert_eq!(*topic, topic_t());
                Some((number(peer), effect.is_response_violation()))
            }
            _ => None,
        })
        .collect()
}

/// The missing ranges the node reports for the stream of `publisher`.
fn gaps(state: &NodeState, publisher: u16) -> Vec<GapEntry> {
    state
        .recovery
        .as_ref()
        .expect("a CIP-profile state has its recovery state")
        .tracks
        .get(&stream_of(publisher))
        .map(StreamTrack::report)
        .unwrap_or_default()
}

/// A declared missing range as the gap report has it, with how its last
/// pass of requests ended.
fn gap(first: u64, last: u64, unrecoverable: Option<UnrecoverableReason>) -> GapEntry {
    GapEntry {
        range: range(first, last),
        declared: true,
        unrecoverable,
    }
}

fn status(state: &NodeState) -> RecoveryStatus {
    state.status().recovery.expect("a CIP-profile state")
}

/// How many requests the node has pending, and how many peers it asks
/// nothing more in this epoch, as it reports them.
fn pending_and_struck(state: &NodeState) -> (usize, usize) {
    let status = status(state);
    (status.outstanding_requests, status.struck_peers)
}

/// The node under test with links with the nodes numbered `linked`, and
/// with the positions 0 to `missing - 1` of the stream of node 4 missing
/// and declared, revealed by a message nobody brought.
fn missing_below(settings: RecoveryConfig, linked: &[u16], missing: u64) -> NodeState {
    let mut state = seeker(settings, linked);
    let effects = reveal(&mut state, &message(4, missing, b"the head"));
    assert!(range_asks(&effects).is_empty(), "the tick asks");
    assert_eq!(gaps(&state, 4), vec![gap(0, missing - 1, None)]);
    state
}

// ---- a gap is filled -------------------------------------------------------

// The whole of it between two states: a peer delivers a message above the
// head of a stream, the node declares the gap, asks that peer at the next
// tick, and the peer's answer fills the gap. Each message is delivered
// late, as one a range request brought, and the application is told once
// what became of the gap.
#[test]
fn a_gap_is_filled_from_one_peer() {
    let chain = chained(4, 10);
    let mut mesh = Mesh::of([
        (NODE, seeker(prompt(), &[1])),
        (1, holder(1, &[5, NODE], &chain)),
    ]);
    let effects = bring(mesh.node(NODE), 1, &chain[9]);
    assert!(range_asks(&effects).is_empty(), "the tick asks");
    mesh.carry(NODE, effects);
    assert_eq!(gaps(mesh.node(NODE), 4), vec![gap(0, 8, None)]);

    mesh.tick(START + 1);

    assert_eq!(gaps(mesh.node(NODE), 4), vec![]);
    let exchanged: Vec<(u16, u16)> = mesh
        .exchanged
        .iter()
        .map(|(from, to, _)| (*from, *to))
        .collect();
    assert_eq!(exchanged, [(NODE, 1), (1, NODE)], "one request, one answer");
    let recovered: Vec<Delivery> = mesh
        .deliveries(NODE)
        .into_iter()
        .filter(|delivery| delivery.source == DeliverySource::Recovery)
        .collect();
    // The highest positions of a range are asked for, and a run is taken
    // from its highest message down.
    let sequences: Vec<u64> = recovered
        .iter()
        .map(|delivery| delivery.message.plain.sequence)
        .collect();
    assert_eq!(sequences, [8, 7, 6, 5, 4, 3, 2, 1, 0]);
    for delivery in &recovered {
        assert_eq!(delivery.origin, Origin::Peer(id(1)));
        assert!(delivery.late, "the application was told of the gap");
        assert_eq!(delivery.message, chain[sequences_index(delivery)]);
    }
    let told: Vec<&AppNotification> = mesh
        .told_to(NODE)
        .iter()
        .filter(|notification| matches!(notification, AppNotification::GapUpdated { .. }))
        .collect();
    assert_eq!(
        told,
        [&AppNotification::GapUpdated {
            stream: stream_of(4),
            before: range(0, 8),
            after: vec![],
            chain: ChainCheck::Verified,
        }]
    );
    assert_eq!(pending_and_struck(mesh.node(NODE)), (0, 0));
}

fn sequences_index(delivery: &Delivery) -> usize {
    usize::try_from(delivery.message.plain.sequence).expect("a short chain")
}

// A range is asked for 64 sequence numbers at a time, the highest first.
// An answer that brought something is followed by the request for the
// next chunk at once, to the peer that answered.
#[test]
fn a_range_is_asked_for_in_chunks_of_64_from_its_highest_positions() {
    let chain = chained(4, 151);
    let mut state = seeker(prompt(), &[1, 2, 3]);
    bring(&mut state, 2, &chain[150]);
    assert_eq!(gaps(&state, 4), vec![gap(0, 149, None)]);

    let (peer, first) = the_ask(&at(&mut state, 1));
    assert_eq!(peer, 2, "the peer whose delivery revealed the gap");
    assert_eq!(span(&first), (86, 149));
    assert_eq!(first.last - first.first + 1, MAX_RANGE_LEN);
    assert_eq!(
        (first.epoch.get(), &first.topic, &first.publisher),
        (EPOCH, &topic_t(), &stream_of(4).publisher)
    );

    let effects = respond(&mut state, 2, honest(&first, &chain));
    assert_eq!(delivered(&effects).len(), 64);
    assert_eq!(
        updates(&effects),
        [(range(0, 149), vec![range(0, 85)], ChainCheck::Incomplete)],
        "one update for the response, and what lies below is not held"
    );
    let (peer, second) = the_ask(&effects);
    assert_eq!((peer, span(&second)), (2, (22, 85)));
    assert_ne!(second.request_id, first.request_id);

    let effects = respond(&mut state, 2, honest(&second, &chain));
    let (peer, third) = the_ask(&effects);
    assert_eq!((peer, span(&third)), (2, (0, 21)));

    let effects = respond(&mut state, 2, honest(&third, &chain));
    assert!(range_asks(&effects).is_empty());
    assert_eq!(
        updates(&effects),
        [(range(0, 21), vec![], ChainCheck::Verified)]
    );
    assert_eq!(gaps(&state, 4), vec![]);
    assert_eq!(store(&state).len(), 151);
}

// A peer that holds a part of a chunk answers with the highest run it
// holds. What it brought is taken, and the node asks it for what is left
// below; an empty answer to that sends the node to the next peer.
#[test]
fn a_partial_answer_is_taken_and_the_rest_is_asked_for() {
    let chain = chained(4, 10);
    let mut state = seeker(prompt(), &[1, 2]);
    bring(&mut state, 1, &chain[9]);

    let (peer, request) = the_ask(&at(&mut state, 1));
    assert_eq!((peer, span(&request)), (1, (0, 8)));
    let effects = respond(&mut state, 1, honest(&request, &chain[5..]));
    assert_eq!(delivered(&effects), [8, 7, 6, 5]);
    assert_eq!(
        updates(&effects),
        [(range(0, 8), vec![range(0, 4)], ChainCheck::Incomplete)]
    );
    let (peer, rest) = the_ask(&effects);
    assert_eq!((peer, span(&rest)), (1, (0, 4)));

    let effects = respond(&mut state, 1, empty(&rest));
    let (peer, again) = the_ask(&effects);
    assert_eq!((peer, span(&again)), (2, (0, 4)));
    assert_eq!(gaps(&state, 4), vec![gap(0, 4, None)]);
}

// ---- how many requests at once ---------------------------------------------

/// The node under test with links with the nodes numbered `linked`, and
/// five declared gaps of one position on each of the streams of the
/// nodes 6 and 7.
fn with_ten_gaps(linked: &[u16]) -> NodeState {
    let mut state = seeker(prompt(), linked);
    for publisher in [6, 7] {
        for sequence in [1, 3, 5, 7, 9] {
            reveal(&mut state, &message(publisher, sequence, b"every other"));
        }
        assert_eq!(gaps(&state, publisher).len(), 5);
    }
    state
}

fn per_peer(asks: &[(u16, RangeRequest)]) -> BTreeMap<u16, usize> {
    let mut count = BTreeMap::new();
    for (peer, _) in asks {
        *count.entry(*peer).or_insert(0) += 1;
    }
    count
}

// Ten ranges are missing and five peers are there to ask: eight requests
// go out, two to a peer at most, and no two for one range.
#[test]
fn at_most_eight_requests_are_in_flight() {
    let mut state = with_ten_gaps(&[1, 2, 3, 4, 5]);
    let asks = range_asks(&at(&mut state, 1));

    assert_eq!(asks.len(), 8);
    assert!(per_peer(&asks).values().all(|count| *count <= 2));
    let ranges: BTreeSet<(PublisherId, u64, u64)> = asks
        .iter()
        .map(|(_, request)| (request.publisher.clone(), request.first, request.last))
        .collect();
    assert_eq!(ranges.len(), 8, "one request for a range at a time");
    assert_eq!(status(&state).outstanding_requests, 8);

    // Nothing more goes out while the eight are pending.
    assert!(range_asks(&at(&mut state, 2)).is_empty());
    // An answer makes room for one.
    let (peer, request) = asks[0].clone();
    let effects = respond(&mut state, peer, empty(&request));
    assert_eq!(range_asks(&effects).len(), 1);
    assert_eq!(status(&state).outstanding_requests, 8);
}

// With three peers the bound on one peer is the one that holds: six
// requests, two to each.
#[test]
fn at_most_two_requests_are_in_flight_at_one_peer() {
    let mut state = with_ten_gaps(&[1, 2, 3]);
    let asks = range_asks(&at(&mut state, 1));

    assert_eq!(
        per_peer(&asks),
        BTreeMap::from([(1, 2), (2, 2), (3, 2)]),
        "two to each of three peers"
    );
    // The four ranges that are left wait for room. They are not rested,
    // and nobody is told that no peer had them: none was asked.
    let effects = at(&mut state, 2);
    assert!(range_asks(&effects).is_empty());
    assert!(reports(&effects).is_empty());
    assert_eq!(status(&state).outstanding_requests, 6);
    for publisher in [6, 7] {
        assert!(gaps(&state, publisher)
            .iter()
            .all(|gap| gap.unrecoverable.is_none()));
    }
    // An answer makes room, and the next of them is asked for at once.
    let (peer, request) = asks[0].clone();
    assert_eq!(asked(&respond(&mut state, peer, empty(&request))).len(), 1);
}

// The settings say how many: one request at a time under a limit of one,
// and then the range the node has known longest is the one asked for.
#[test]
fn the_oldest_range_is_asked_for_first() {
    let settings = RecoveryConfig {
        max_inflight_total: 1,
        ..prompt()
    };
    let mut state = seeker(settings, &[1, 2]);
    reveal(&mut state, &message(7, 3, b"first known"));
    at(&mut state, 1);
    // The request for the first range is pending when the second is
    // revealed, on a stream that comes before it in the order of the
    // keys or after.
    for publisher in [5, 6] {
        reveal(&mut state, &message(publisher, 2, b"known later"));
    }
    assert!(range_asks(&at(&mut state, 2)).is_empty(), "one at a time");

    // The first request runs out; its range is the oldest still.
    let (_, request) = the_ask(&at(&mut state, 11));
    assert_eq!(request.publisher, stream_of(7).publisher);
}

// ---- a pass ----------------------------------------------------------------

// Three peers are asked for a range, one after the other, and none has
// it: the application is told once, the range rests, and the pass that
// follows asks the peers that were not asked yet. When every peer was
// asked, the range rests for longer and is then asked for among all of
// them again. The application is not told a second time.
#[test]
fn three_peers_without_the_range_give_one_report_and_a_fresh_pass_follows() {
    let linked = [1, 2, 3, 5, 6];
    let order = ring(&linked);
    let mut state = missing_below(paced(10, 5, 20), &linked, 9);

    // The first pass: the peers in the order of their keys.
    let (peer, request) = the_ask(&at(&mut state, 1));
    assert_eq!((peer, span(&request)), (order[0], (0, 8)));
    let effects = respond(&mut state, peer, empty(&request));
    assert!(reports(&effects).is_empty());
    let (peer, request) = the_ask(&effects);
    assert_eq!(peer, order[1]);
    let effects = respond(&mut state, peer, empty(&request));
    let (peer, request) = the_ask(&effects);
    assert_eq!(peer, order[2]);
    let effects = respond(&mut state, peer, empty(&request));
    assert!(range_asks(&effects).is_empty(), "three peers make a pass");
    assert_eq!(
        reports(&effects),
        [(4, range(0, 8), UnrecoverableReason::NoPeerHadIt, false)]
    );
    assert_eq!(
        gaps(&state, 4),
        vec![gap(0, 8, Some(UnrecoverableReason::NoPeerHadIt))],
        "the gap report has how the pass ended"
    );

    // The range rests for `retry_ticks`.
    for slot in 2..=5 {
        let effects = at(&mut state, slot);
        assert!(range_asks(&effects).is_empty(), "slot {slot}");
        assert!(reports(&effects).is_empty(), "slot {slot}");
    }
    // The fresh pass: the two peers that were not asked.
    let (peer, request) = the_ask(&at(&mut state, 6));
    assert_eq!(peer, order[3]);
    let effects = respond(&mut state, peer, empty(&request));
    let (peer, request) = the_ask(&effects);
    assert_eq!(peer, order[4]);
    let effects = respond(&mut state, peer, empty(&request));
    assert!(range_asks(&effects).is_empty());
    assert!(reports(&effects).is_empty(), "told once");

    // Every peer was asked, at a slot at which the links of the epoch
    // still have their time to form: the pass ends when that is over, at
    // the fifteenth slot. The range rests for `reask_ticks` from there,
    // and is then asked for among all of them, in their turn.
    for slot in 7..=34 {
        let effects = at(&mut state, slot);
        assert!(range_asks(&effects).is_empty(), "slot {slot}");
        assert!(reports(&effects).is_empty(), "slot {slot}");
    }
    let (peer, request) = the_ask(&at(&mut state, 35));
    assert_eq!((peer, span(&request)), (order[0], (0, 8)));
}

// A range that made progress is a range that was never reported: the
// pass begins anew with every peer, and the gap report no longer shows
// the pass that failed.
#[test]
fn a_range_that_made_progress_is_asked_for_among_all_peers_again() {
    let chain = chained(4, 10);
    let linked = [1, 2, 3, 5];
    let order = ring(&linked);
    let mut state = seeker(paced(10, 5, 20), &linked);
    reveal(&mut state, &chain[9]);

    let (mut peer, mut request) = the_ask(&at(&mut state, 1));
    for _ in 0..2 {
        (peer, request) = the_ask(&respond(&mut state, peer, empty(&request)));
    }
    let effects = respond(&mut state, peer, empty(&request));
    assert_eq!(reports(&effects).len(), 1);
    // The fourth peer has the upper half.
    let (peer, request) = the_ask(&at(&mut state, 6));
    assert_eq!(peer, order[3]);
    let effects = respond(&mut state, peer, honest(&request, &chain[5..]));

    assert_eq!(gaps(&state, 4), vec![gap(0, 4, None)]);
    // The peer that brought something is asked for the next chunk; then
    // the others in their turn, those of the first pass among them.
    let (again, request) = the_ask(&effects);
    assert_eq!((again, span(&request)), (peer, (0, 4)));
    let mut turned_to = Vec::new();
    let (mut peer, mut request) = the_ask(&respond(&mut state, again, empty(&request)));
    turned_to.push(peer);
    let effects = respond(&mut state, peer, empty(&request));
    (peer, request) = the_ask(&effects);
    turned_to.push(peer);
    // Three peers without the lower half: reported, as a range of its
    // own.
    let effects = respond(&mut state, peer, empty(&request));
    assert_eq!(turned_to, [order[0], order[1]]);
    assert_eq!(
        reports(&effects),
        [(4, range(0, 4), UnrecoverableReason::NoPeerHadIt, false)]
    );
}

// A node that holds no link on the topic has nobody to ask. The
// application is told once, when the links of the epoch have had the time
// a catch-up round gives them: five ticks in which a round asks the
// node's own selections only, and the ten a request has. The range is
// not left alone for it: it is asked for at the first tick with a link.
#[test]
fn a_node_without_a_link_reports_that_it_has_nobody_to_ask() {
    let mut state = missing_below(paced(10, 3, 20), &[], 4);

    for slot in 1..=14 {
        let effects = at(&mut state, slot);
        assert!(range_asks(&effects).is_empty(), "slot {slot}");
        assert!(reports(&effects).is_empty(), "slot {slot}: not yet");
        assert_eq!(gaps(&state, 4), vec![gap(0, 3, None)], "slot {slot}");
    }
    let effects = at(&mut state, 15);
    assert!(range_asks(&effects).is_empty());
    assert_eq!(
        reports(&effects),
        [(4, range(0, 3), UnrecoverableReason::NoPeers, false)]
    );
    assert_eq!(
        gaps(&state, 4),
        vec![gap(0, 3, Some(UnrecoverableReason::NoPeers))]
    );
    for slot in 16..=30 {
        let effects = at(&mut state, slot);
        assert!(range_asks(&effects).is_empty(), "slot {slot}");
        assert!(reports(&effects).is_empty(), "told once");
    }
    link(&mut state, &topic_t(), 2);
    let (peer, request) = the_ask(&at(&mut state, 31));
    assert_eq!(peer, 2);

    // The peer has nothing. The application was told that the range is
    // not recovered and is not told again; the gap report has how the
    // last pass ended.
    let effects = respond(&mut state, peer, empty(&request));
    assert!(reports(&effects).is_empty(), "told once");
    assert_eq!(
        gaps(&state, 4),
        vec![gap(0, 3, Some(UnrecoverableReason::NoPeerHadIt))]
    );
}

// An epoch install, as a running node makes it: the inputs of the epoch
// are prepared before its first slot, and the tick of that slot installs
// it. No link of the new epoch has formed at that tick. Nobody is told
// that the node has nobody to ask, and the range is not left alone: it is
// asked for at the first tick with a link, though a range rests for
// longer than an epoch lasts under these settings.
#[test]
fn a_range_is_asked_for_at_the_first_tick_with_a_link_after_an_install() {
    let rest = CIP_EPOCH_SLOTS + 50;
    let mut state = missing_below(paced(10, rest, 3 * rest), &[1], 4);
    let (peer, request) = the_ask(&at(&mut state, 1));
    respond(&mut state, peer, empty(&request));
    // The pass ends when the links of the epoch have had their time, and
    // the range rests from there.
    let effects = at(&mut state, 15);
    assert_eq!(reports(&effects).len(), 1, "the one peer had nothing");

    let next_epoch = (EPOCH + 1) * CIP_EPOCH_SLOTS;
    apply(
        &mut state,
        prepared(cip_inputs(EPOCH + 1, snapshot_with([]))),
    );
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(EPOCH)));
    let effects = apply(&mut state, tick(next_epoch));
    assert_eq!(
        state.epoch_status().index,
        Some(EpochIndex::new(EPOCH + 1)),
        "the tick installed the epoch"
    );
    assert!(range_asks(&effects).is_empty(), "no link yet");
    assert!(reports(&effects).is_empty(), "and nobody is told so");
    assert_eq!(gaps(&state, 4), vec![gap(0, 3, None)]);

    // The link forms a slot later.
    link(&mut state, &topic_t(), 1);
    let effects = apply(&mut state, tick(next_epoch + 1));
    assert!(reports(&effects).is_empty());
    let (peer, again) = the_ask(&effects);
    assert_eq!(
        (peer, again.epoch.get(), span(&again)),
        (1, EPOCH + 1, (0, 3))
    );
}

/// The slot clock tells `state` the slot `slot`, and each peer the node
/// asks for heads there answers at once that it holds none. Returns the
/// effects of the tick.
fn tick_among_peers_without_heads(state: &mut NodeState, slot: u64) -> Vec<Effect> {
    let effects = apply(state, tick(slot));
    for effect in &effects {
        if let Effect::Send {
            to,
            message: Message::Recovery(RecoveryMessage::CatchUpRequest(request)),
        } = effect
        {
            let nothing =
                CatchUpResponse::without_messages(request.request_id, ResponseStatus::Empty);
            apply(
                state,
                Event::MessageReceived {
                    from: to.clone(),
                    message: Message::Recovery(RecoveryMessage::CatchUpResponse(nothing)),
                },
            );
        }
    }
    effects
}

// The links of an epoch form one after the other. A peer whose link forms
// after the peers linked before it had nothing is asked at the next tick,
// and not when the rest of a range that every peer was asked for is
// over: that rest is longer than the epoch. While the links of the epoch
// have the time a catch-up round gives them, fifteen slots under the
// default settings, a pass does not end because every peer linked so far
// was asked, and nobody is told that no peer had the range. The epoch is
// installed as a running node installs it, the inputs prepared before
// the tick of its first slot, and its catch-up round runs beside the
// requests for the range.
#[test]
fn a_link_that_forms_after_the_first_peer_had_nothing_is_asked_at_the_next_tick() {
    let mut state = missing_below(prompt(), &[], 4);
    let next_epoch = (EPOCH + 1) * CIP_EPOCH_SLOTS;
    apply(
        &mut state,
        prepared(cip_inputs(EPOCH + 1, snapshot_with([]))),
    );
    let effects = apply(&mut state, tick(next_epoch));
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(EPOCH + 1)));
    assert!(range_asks(&effects).is_empty(), "no link yet");

    // The first link forms a slot after the install. Its peer is asked,
    // and has nothing.
    link(&mut state, &topic_t(), 1);
    let effects = tick_among_peers_without_heads(&mut state, next_epoch + 1);
    let (peer, request) = the_ask(&effects);
    assert_eq!(peer, 1);
    let effects = respond(&mut state, peer, empty(&request));
    assert!(range_asks(&effects).is_empty());
    assert!(reports(&effects).is_empty(), "the links are still forming");
    assert_eq!(gaps(&state, 4), vec![gap(0, 3, None)]);

    // The second forms a slot later, and its peer is asked at the tick
    // after.
    link(&mut state, &topic_t(), 2);
    let effects = tick_among_peers_without_heads(&mut state, next_epoch + 2);
    assert!(reports(&effects).is_empty());
    let (peer, request) = the_ask(&effects);
    assert_eq!(
        (peer, request.epoch.get(), span(&request)),
        (2, EPOCH + 1, (0, 3)),
        "the peer that was not linked when the first was asked"
    );

    // It has nothing either. Nobody is told before the links of the
    // epoch have had their time.
    let effects = respond(&mut state, peer, empty(&request));
    assert!(range_asks(&effects).is_empty());
    assert!(reports(&effects).is_empty());
    for slot in 3..15 {
        let effects = tick_among_peers_without_heads(&mut state, next_epoch + slot);
        assert!(range_asks(&effects).is_empty(), "slot {slot}");
        assert!(reports(&effects).is_empty(), "slot {slot}: not yet");
    }
    let effects = tick_among_peers_without_heads(&mut state, next_epoch + 15);
    assert!(range_asks(&effects).is_empty());
    assert_eq!(
        reports(&effects),
        [(4, range(0, 3), UnrecoverableReason::NoPeerHadIt, false)]
    );
    assert_eq!(
        gaps(&state, 4),
        vec![gap(0, 3, Some(UnrecoverableReason::NoPeerHadIt))]
    );

    // Every peer was asked and the links have had their time: the range
    // rests for `reask_ticks`, beyond the epoch, whoever links meanwhile.
    link(&mut state, &topic_t(), 3);
    for slot in 16..CIP_EPOCH_SLOTS {
        let effects = tick_among_peers_without_heads(&mut state, next_epoch + slot);
        assert!(range_asks(&effects).is_empty(), "slot {slot}");
        assert!(reports(&effects).is_empty(), "slot {slot}: told once");
    }
}

// What the gap report says of a range nobody could be asked for was said
// of the epoch before: an install takes it back, and the node waits again
// before it tells anybody.
#[test]
fn an_epoch_install_takes_back_that_nobody_could_be_asked() {
    let mut state = missing_below(paced(2, 3, 20), &[], 4);
    // A request has two ticks: seven with the five of a round.
    assert!(reports(&at(&mut state, 6)).is_empty());
    assert_eq!(reports(&at(&mut state, 7)).len(), 1);
    assert_eq!(
        gaps(&state, 4),
        vec![gap(0, 3, Some(UnrecoverableReason::NoPeers))]
    );

    install_as(&mut state, EPOCH + 1, snapshot_with([]), &[]);
    assert_eq!(gaps(&state, 4), vec![gap(0, 3, None)]);
    let next_epoch = (EPOCH + 1) * CIP_EPOCH_SLOTS;
    assert!(reports(&apply(&mut state, tick(next_epoch + 6))).is_empty());
    assert_eq!(
        reports(&apply(&mut state, tick(next_epoch + 7))),
        [(4, range(0, 3), UnrecoverableReason::NoPeers, false)],
        "told anew, as of a range of the new epoch"
    );
}

// ---- the order of the ranges -----------------------------------------------

// Of two ranges the node meets at one look the higher is the older, and
// is asked for first.
#[test]
fn of_two_ranges_met_at_one_look_the_higher_is_asked_for_first() {
    let settings = RecoveryConfig {
        max_inflight_total: 1,
        ..prompt()
    };
    let mut state = seeker(settings, &[1]);
    reveal(&mut state, &message(4, 3, b"above the lower"));
    reveal(&mut state, &message(4, 8, b"above the higher"));
    assert_eq!(gaps(&state, 4), vec![gap(0, 2, None), gap(4, 7, None)]);

    let (_, request) = the_ask(&at(&mut state, 1));
    assert_eq!(span(&request), (4, 7));
}

// A range that is revealed on a stream while another range of the stream
// is being asked for is a range of its own: it is asked for beside the
// other, and takes nothing of what is known of that one.
#[test]
fn a_range_revealed_beside_one_that_is_being_asked_for_is_a_range_of_its_own() {
    let mut state = seeker(prompt(), &[1, 2]);
    reveal(&mut state, &message(4, 3, b"above the lower"));
    let (_, first) = the_ask(&at(&mut state, 1));
    assert_eq!(span(&first), (0, 2));

    reveal(&mut state, &message(4, 8, b"above the higher"));
    let (_, second) = the_ask(&at(&mut state, 2));
    assert_eq!(span(&second), (4, 7));
    assert_eq!(status(&state).outstanding_requests, 2);
}

// The streams take turns. A gap on a stream of its own is asked for when
// each stream that waited before it had one turn: the older gaps of those
// streams, which nobody can fill, do not all come first.
#[test]
fn a_gap_on_a_stream_of_its_own_is_not_kept_waiting_by_the_older_gaps_of_other_streams() {
    let mut state = seeker(prompt(), &[1]);
    let stock = [2_u16, 3, 5, 6, 7];
    for publisher in stock {
        for sequence in [1, 3, 5, 7, 9] {
            reveal(&mut state, &message(publisher, sequence, b"every other"));
        }
    }
    // Two requests at the one peer, and twenty-three ranges that wait.
    let mut pending = range_asks(&at(&mut state, 1));
    assert_eq!(pending.len(), 2);
    another_gap(&mut state, 4);
    let wanted = stream_of(4).publisher;

    // The peer has nothing of any of them. Each answer makes room for
    // one request more.
    let mut before = 0;
    let mut place = None;
    for _ in 0..26 {
        let mut next = Vec::new();
        for (peer, request) in pending {
            next.extend(range_asks(&respond(&mut state, peer, empty(&request))));
        }
        let at = next
            .iter()
            .position(|(_, request)| request.publisher == wanted);
        if let Some(at) = at {
            place = Some(before + at);
            break;
        }
        before += next.len();
        pending = next;
    }
    let place = place.expect("asked for, and not behind every older range");
    assert!(
        place <= stock.len(),
        "at most a turn of each stream before it: {place}"
    );
}

// ---- the hint --------------------------------------------------------------

// The peer whose delivery revealed a gap is asked first, whatever its
// place among the peers. Its empty answer ends that: from then on it is
// a peer like any other, asked in its turn.
#[test]
fn the_peer_that_revealed_a_gap_is_asked_first_and_once() {
    let linked = [1, 2, 3, 5];
    let order = ring(&linked);
    // Not the first of the peers by their keys, and not the one that
    // follows the last when the turns come round.
    let hinted = order[1];
    let mut state = seeker(paced(10, 5, 20), &linked);
    bring(&mut state, hinted, &message(4, 9, b"the head"));

    let (peer, request) = the_ask(&at(&mut state, 1));
    assert_eq!(peer, hinted);
    // It has nothing: the others in their turn.
    let (peer, request) = the_ask(&respond(&mut state, peer, empty(&request)));
    assert_eq!(peer, order[0]);
    let (peer, request) = the_ask(&respond(&mut state, peer, empty(&request)));
    assert_eq!(peer, order[2]);
    respond(&mut state, peer, empty(&request));
    let (peer, request) = the_ask(&at(&mut state, 6));
    assert_eq!(peer, order[3]);
    respond(&mut state, peer, empty(&request));

    // Every peer was asked. The pass ends when the links of the epoch
    // have had their time, at the fifteenth slot, and the range rests
    // for `reask_ticks` from there. After that the turns go on from the
    // last peer asked: the first by its key, and not the peer of the
    // hint.
    assert!(range_asks(&at(&mut state, 15)).is_empty());
    assert!(range_asks(&at(&mut state, 34)).is_empty());
    let (peer, _) = the_ask(&at(&mut state, 35));
    assert_eq!(peer, order[0]);
}

// The same for a message above the head of a stream the node tracks
// already, which is the ordinary way a gap is revealed.
#[test]
fn the_peer_that_brought_a_message_above_the_head_is_asked_first() {
    let chain = chained(4, 10);
    let linked = [1, 2, 3, 5];
    let order = ring(&linked);
    let mut state = seeker(prompt(), &linked);
    bring(&mut state, order[0], &chain[0]);
    bring(&mut state, order[2], &chain[9]);
    assert_eq!(gaps(&state, 4), vec![gap(1, 8, None)]);

    let (peer, request) = the_ask(&at(&mut state, 1));
    assert_eq!((peer, span(&request)), (order[2], (1, 8)));
}

// A range of `missing` positions among three peers. One of them reveals
// it and answers each request `delay` ticks later, with the run `brings`
// names of the sequence numbers asked for, its first and its last. The
// others answer at once with all that is asked. Returns the slot at
// which the range was filled, within sixty, and how often the slow peer
// answered until then.
fn beside_a_slow_peer(
    missing: u64,
    delay: u64,
    brings: fn(&RangeRequest) -> (u64, u64),
) -> (Option<u64>, u32) {
    let linked = [1, 2, 3];
    let holders = &ring(&linked)[..2];
    beside_a_dripper(&linked, holders, missing, delay, brings)
}

// [`beside_a_slow_peer`] among the peers `linked`. The slow peer is the
// last of them by its key. Of the others those in `holders` answer at
// once with all that is asked, and the rest at once that they hold
// nothing.
fn beside_a_dripper(
    linked: &[u16],
    holders: &[u16],
    missing: u64,
    delay: u64,
    brings: fn(&RangeRequest) -> (u64, u64),
) -> (Option<u64>, u32) {
    let chain = chained(4, missing + 1);
    let dripper = *ring(linked).last().expect("a peer");
    let mut state = seeker(prompt(), linked);
    bring(&mut state, dripper, chain.last().expect("a chain"));

    // The requests the dripper holds back, each with the slot at which
    // it answers.
    let mut held: Vec<(u64, RangeRequest)> = Vec::new();
    let mut drops = 0;
    for slot in 1..=60 {
        let mut queue = range_asks(&at(&mut state, slot));
        let (due, later): (Vec<_>, Vec<_>) = held.into_iter().partition(|(at, _)| *at == slot);
        held = later;
        for (_, request) in due {
            drops += 1;
            let (first, last) = brings(&request);
            let status = if (first, last) == (request.first, request.last) {
                ResponseStatus::Complete
            } else {
                ResponseStatus::Partial
            };
            let first = usize::try_from(first).expect("a short chain");
            let last = usize::try_from(last).expect("a short chain");
            let drop = run_of(&request, status, &chain[first..=last]);
            queue.extend(range_asks(&respond(&mut state, dripper, drop)));
        }
        while let Some((peer, request)) = queue.pop() {
            if peer == dripper {
                held.push((slot + delay, request));
            } else {
                let answer = if holders.contains(&peer) {
                    honest(&request, &chain)
                } else {
                    empty(&request)
                };
                queue.extend(range_asks(&respond(&mut state, peer, answer)));
            }
        }
        if gaps(&state, 4).is_empty() {
            return (Some(slot), drops);
        }
    }
    (None, drops)
}

// A peer that answers each request nine ticks later, a tick before the
// request's time, with the highest message asked for and no more, has
// brought something every time. It is not asked for the rest ahead of
// the others for that: the turn passes, and a peer that holds the range
// fills it.
#[test]
fn a_peer_that_drips_a_range_out_does_not_keep_it_from_the_others() {
    assert_eq!(
        beside_a_slow_peer(150, 9, |request| (request.last, request.last)),
        (Some(10), 1),
        "filled when its first answer had come, by the others"
    );
}

// Nor is a peer that answers so with the lowest message asked for. Its
// run reaches the first sequence number of the request, and is not all
// that was asked for.
#[test]
fn a_peer_that_drips_a_range_out_from_below_does_not_keep_it_either() {
    assert_eq!(
        beside_a_slow_peer(30, 9, |request| (request.first, request.first)),
        (Some(10), 1),
        "filled when its first answer had come, by the others"
    );
}

// A peer that answers each request a tick later has answered at once, as
// the node counts it, and one that brings the highest message asked for
// and no more has brought something every time. It is asked for the rest
// twice in a row and no more often: the request after its second answer
// goes to the peer whose turn it is, which holds the range and fills it.
// The range is filled at the third slot, where the one peer alone would
// have had it for a slot more for every position.
#[test]
fn a_peer_that_drips_a_range_out_a_tick_at_a_time_is_asked_twice_and_then_another() {
    assert_eq!(
        beside_a_slow_peer(150, 1, |request| (request.last, request.last)),
        (Some(3), 2),
        "filled when its second answer had come, by the others"
    );
}

// The same for a peer that brings the lowest message asked for, a tick
// after each request.
#[test]
fn a_peer_that_drips_a_range_out_from_below_a_tick_at_a_time_is_asked_twice_too() {
    assert_eq!(
        beside_a_slow_peer(30, 1, |request| (request.first, request.first)),
        (Some(3), 2),
        "filled when its second answer had come, by the others"
    );
}

// The bound, with one peer that holds the range and is the last the
// turns come to, behind four that hold nothing of it. Every third
// request for the range goes by the turns and to another peer than the
// one that brings a message for each tick, so that peer has the range
// for two slots for each of the others: five of them, and the range of
// 150 positions is filled at the eleventh slot, when ten answers of the
// one peer have filled ten.
#[test]
fn a_peer_that_drips_a_range_out_has_it_for_two_slots_for_each_other_peer() {
    let linked = [1, 2, 3, 5, 6, 7];
    let others = &ring(&linked)[..5];
    let filled = beside_a_dripper(&linked, &others[4..], 150, 1, |request| {
        (request.last, request.last)
    });
    assert_eq!(filled, (Some(11), 10), "by the one peer that holds it");
}

/// What a scripted peer does with a request.
enum Reply {
    /// It answers at once.
    AtOnce(RangeResponse),
    /// Its answer comes at the end of the slot, when every answer that
    /// comes at once has come, and what the node asked on those.
    AtTheEndOfTheSlot(RangeResponse),
    /// It answers a slot later: its answer comes after the tick of the
    /// next slot, before any other.
    ASlotLater(RangeResponse),
    /// It does not answer.
    Never,
}

/// Run `state` from the first slot of its epoch among scripted peers,
/// for `slots` slots at the most. Every range request it sends is handed
/// to `script` with the number of the peer it goes to, and what that
/// says is done. Returns the slot at the end of which `done` held, if
/// one did, and every request the node sent, in the order it sent them.
fn among_scripted(
    state: &mut NodeState,
    slots: u64,
    script: &mut dyn FnMut(u16, &RangeRequest) -> Reply,
    done: &dyn Fn(&NodeState) -> bool,
) -> (Option<u64>, Vec<(u16, RangeRequest)>) {
    among_scripted_after(state, slots, &mut |_, _| {}, script, done)
}

/// [`among_scripted`], with `before` run before the tick of each slot:
/// it is handed the state and the slot, and has the peers deliver what
/// the test means them to.
fn among_scripted_after(
    state: &mut NodeState,
    slots: u64,
    before: &mut dyn FnMut(&mut NodeState, u64),
    script: &mut dyn FnMut(u16, &RangeRequest) -> Reply,
    done: &dyn Fn(&NodeState) -> bool,
) -> (Option<u64>, Vec<(u16, RangeRequest)>) {
    let mut sent = Vec::new();
    // The answers that are under way.
    let mut held: Vec<(u16, RangeResponse)> = Vec::new();
    for slot in 1..=slots {
        before(state, slot);
        let mut queue = range_asks(&at(state, slot));
        for (peer, response) in std::mem::take(&mut held) {
            queue.extend(range_asks(&respond(state, peer, response)));
        }
        // The answers that come at the end of the slot.
        let mut late: std::collections::VecDeque<(u16, RangeResponse)> =
            std::collections::VecDeque::new();
        loop {
            while let Some((peer, request)) = queue.pop() {
                let reply = script(peer, &request);
                sent.push((peer, request));
                match reply {
                    Reply::AtOnce(response) => {
                        queue.extend(range_asks(&respond(state, peer, response)));
                    }
                    Reply::AtTheEndOfTheSlot(response) => late.push_back((peer, response)),
                    Reply::ASlotLater(response) => held.push((peer, response)),
                    Reply::Never => {}
                }
            }
            let Some((peer, response)) = late.pop_front() else {
                break;
            };
            queue.extend(range_asks(&respond(state, peer, response)));
        }
        if done(state) {
            return (Some(slot), sent);
        }
    }
    (None, sent)
}

/// What a peer that holds `chain` answers `request` with if it hands
/// over one message for each request: the highest asked for, or the
/// lowest.
fn drop_of(request: &RangeRequest, chain: &[SignedMessage], highest: bool) -> RangeResponse {
    let sequence = if highest { request.last } else { request.first };
    let status = if request.first == request.last {
        ResponseStatus::Complete
    } else {
        ResponseStatus::Partial
    };
    let at = usize::try_from(sequence).expect("a short chain");
    run_of(request, status, &chain[at..=at])
}

/// What a peer that holds `chain` answers `request` with if `most`
/// messages are all its response has room for: the highest asked for.
fn share_of(request: &RangeRequest, chain: &[SignedMessage], most: u64) -> RangeResponse {
    let first = request.first.max((request.last + 1).saturating_sub(most));
    let status = if first == request.first {
        ResponseStatus::Complete
    } else {
        ResponseStatus::Partial
    };
    let first = usize::try_from(first).expect("a short chain");
    let last = usize::try_from(request.last).expect("a short chain");
    run_of(request, status, &chain[first..=last])
}

/// Whether `request` asks about the stream of node `publisher`.
fn is_about(request: &RangeRequest, publisher: u16) -> bool {
    request.publisher == stream_of(publisher).publisher
}

// One peer hands two ranges of the topic over a message at a time, a
// tick for each: sixty positions of the stream of node 4, which the
// first peer in turn holds, and sixty of the stream of node 5, which
// nobody else holds. The requests after the rows of the one range move
// the turns of the topic, and those of the other range would follow
// them to the same peer every time, the one that holds nothing. Each
// range keeps its own record of the peers its turns came to, so the
// range of node 4 comes to the peer that holds it at its second such
// request at the latest: two slots for each of the two other peers, and
// one.
#[test]
fn a_peer_that_drips_two_ranges_of_a_topic_out_keeps_neither_from_the_peer_that_holds_it() {
    let linked = [1, 2, 3];
    let order = ring(&linked);
    let (holder, dripper) = (order[0], order[2]);
    let (held, kept) = (chained(4, 61), chained(5, 61));
    let mut state = seeker(prompt(), &linked);
    bring(&mut state, dripper, &held[60]);
    bring(&mut state, dripper, &kept[60]);

    let mut script = |peer: u16, request: &RangeRequest| {
        let chain = if is_about(request, 4) { &held } else { &kept };
        if peer == dripper {
            Reply::ASlotLater(drop_of(request, chain, true))
        } else if peer == holder && is_about(request, 4) {
            Reply::AtOnce(honest(request, &held))
        } else {
            Reply::AtOnce(empty(request))
        }
    };
    let filled = |state: &NodeState| gaps(state, 4).is_empty();
    let (slot, sent) = among_scripted(&mut state, 60, &mut script, &filled);

    let slot = slot.expect("filled within sixty slots");
    assert!(slot <= 5, "slot {slot}");
    let of_the_holder = sent
        .iter()
        .filter(|(peer, request)| *peer == holder && is_about(request, 4))
        .count();
    assert_eq!(of_the_holder, 1, "what was left fits one request");
    // The other range is the one peer's to hand over, and it does.
    assert!(!gaps(&state, 5).is_empty());
}

// A range of sixty positions of the stream of node 4 among four peers
// under `settings`. The first in turn holds all of it and answers at
// once with all that is asked. The last revealed it and hands it over a
// message for each request, a slot later. The two between hold nothing
// of it and say so at once. The peer that hands the range over may
// publish, or knows a key that may: before the tick of each slot for
// which `crowds` holds, a message of each of the streams of the nodes 5
// and 6 comes through the holder and reveals a gap of one position that
// nobody can fill. The holder is the first asked for each, and its
// answer that it holds nothing comes at the end of the slot; so two
// requests are pending at it, as many as one peer may have, when the
// answer of the other peer comes. Returns the slot at which the range
// was filled, within sixty, and how many requests for the range went
// until then to the peer that hands it over and to the holder.
fn beside_a_holder_whose_room_is_taken(
    settings: RecoveryConfig,
    crowds: fn(u64) -> bool,
) -> (Option<u64>, usize, usize) {
    let linked = [1, 2, 3, 7];
    let order = ring(&linked);
    let (holder, dripper) = (order[0], order[3]);
    let held = chained(4, 61);
    let crowd = [chained(5, 122), chained(6, 122)];
    let mut state = seeker(settings, &linked);
    bring(&mut state, dripper, &held[60]);

    let mut before = |state: &mut NodeState, slot: u64| {
        if crowds(slot) {
            let above = usize::try_from(2 * slot - 1).expect("a short chain");
            for chain in &crowd {
                bring(state, holder, &chain[above]);
            }
        }
    };
    let mut script = |peer: u16, request: &RangeRequest| match (peer, is_about(request, 4)) {
        (peer, true) if peer == dripper => Reply::ASlotLater(drop_of(request, &held, true)),
        (peer, true) if peer == holder => Reply::AtOnce(honest(request, &held)),
        (peer, false) if peer == holder => Reply::AtTheEndOfTheSlot(empty(request)),
        _ => Reply::AtOnce(empty(request)),
    };
    let filled = |state: &NodeState| gaps(state, 4).is_empty();
    let (slot, sent) = among_scripted_after(&mut state, 60, &mut before, &mut script, &filled);
    let asked_of = |whom: u16| {
        sent.iter()
            .filter(|(peer, request)| *peer == whom && is_about(request, 4))
            .count()
    };
    (slot, asked_of(dripper), asked_of(holder))
}

// A peer that hands a range over a message at a time and may publish
// does not keep the range from the peer that holds it by keeping that
// peer at its limit of requests. The requests after the rows of the
// range go to the two peers with room, one each; the third goes to the
// holder, over its limit, before either of the two is asked again, and
// the holder fills the range. Under the defaults, with two gaps a slot
// through the holder, and where a gap is declared at once, with two at
// the odd slots, which are the slots at which a row ends.
#[test]
fn a_peer_that_keeps_the_holder_at_its_limit_does_not_keep_a_range_from_it() {
    let every = |_: u64| true;
    let odd = |slot: u64| slot % 2 == 1;
    assert_eq!(
        beside_a_holder_whose_room_is_taken(RecoveryConfig::default(), every),
        (Some(8), 6, 1),
        "three rows of two answers, and the slot a gap waits to be declared"
    );
    assert_eq!(
        beside_a_holder_whose_room_is_taken(prompt(), odd),
        (Some(7), 6, 1),
        "three rows of two answers"
    );
}

// What the test above rests on: without the other gaps the holder has
// room when the first row ends, and is the first in turn.
#[test]
fn a_holder_with_room_is_asked_after_the_first_row() {
    let never = |_: u64| false;
    assert_eq!(
        beside_a_holder_whose_room_is_taken(RecoveryConfig::default(), never),
        (Some(4), 2, 1)
    );
    assert_eq!(
        beside_a_holder_whose_room_is_taken(prompt(), never),
        (Some(3), 2, 1)
    );
}

// A range of `missing` positions among six peers under `settings`. One
// of them reveals it, holds all of it, and answers each request at once
// with the highest messages asked for, as many as its response has room
// for: `shares` has that number for its answers in turn, the pattern
// repeated, and a share of sixty-four is all that a request may name.
// The others do not answer. Returns the slot at which the range was
// filled, within `slots`, and how many requests ran out at the others
// until then.
fn beside_silent_peers(
    settings: RecoveryConfig,
    missing: u64,
    shares: &[u64],
    slots: u64,
) -> (Option<u64>, usize) {
    let linked = [1, 2, 3, 5, 6, 7];
    let honest_peer = ring(&linked)[0];
    let chain = chained(4, missing + 1);
    let mut state = seeker(settings, &linked);
    bring(&mut state, honest_peer, chain.last().expect("a chain"));
    let mut answers = 0;
    let mut script = |peer: u16, request: &RangeRequest| {
        if peer == honest_peer {
            let most = shares[answers % shares.len()];
            answers += 1;
            Reply::AtOnce(share_of(request, &chain, most))
        } else {
            Reply::Never
        }
    };
    let filled = |state: &NodeState| gaps(state, 4).is_empty();
    let (slot, sent) = among_scripted(&mut state, slots, &mut script, &filled);
    let ran_out = sent.iter().filter(|(peer, _)| *peer != honest_peer).count();
    (slot, ran_out)
}

// An honest peer whose messages are large answers every request with a
// part: as many messages as a response has room for. Beside peers that
// do not answer, the request after each of its rows runs out, and the
// range has lost the time of a request. Each row after such a request
// is two parts longer, so a range pays that time once for two answers,
// then for four, for six: for a range of 150 positions that come eight
// at a time, three times in nineteen answers, and not nine times.
#[test]
fn an_honest_peer_that_answers_in_parts_loses_few_requests_to_peers_that_do_not_answer() {
    assert_eq!(
        beside_silent_peers(prompt(), 150, &[8], 100),
        (Some(31), 3),
        "nineteen answers: three requests of ten ticks ran out between them"
    );
    assert_eq!(
        beside_silent_peers(prompt(), 150, &[32], 100),
        (Some(11), 1),
        "five answers: one request ran out"
    );
    // One position for each answer under short times: seven requests of
    // two ticks ran out between sixty-five answers.
    assert_eq!(
        beside_silent_peers(paced(2, 3, 8), 65, &[1], 100),
        (Some(15), 7)
    );
}

// The answers of an honest peer are not all parts or all whole: a chunk
// of small messages fits a response and one of large messages does not.
// A whole answer of the peer asked first leaves its rows as long as
// they had become, so the requests such a peer loses to peers that do
// not answer are as few as its longest run of parts makes them, and not
// one for every two parts: of 1,000 positions that come one, one and
// sixty-four at a time one request runs out, and of those that come
// one, one, one, one and sixty-four at a time two, whatever the length
// of the range.
#[test]
fn an_honest_peer_whose_answers_are_parts_and_whole_ones_loses_few_requests_too() {
    assert_eq!(
        beside_silent_peers(prompt(), 1_000, &[1, 1, 64], 400),
        (Some(11), 1),
        "its rows are four parts long after the one request that ran out"
    );
    assert_eq!(
        beside_silent_peers(prompt(), 1_000, &[1, 1, 1, 1, 64], 400),
        (Some(21), 2),
        "and six after the second"
    );
}

// A peer that answers as late with all that was asked for is asked for
// what is left: it held one request whole, and is the likeliest to hold
// the next. Three requests fill a range of 150 positions.
#[test]
fn a_slow_peer_that_brings_all_that_was_asked_is_asked_for_the_rest() {
    assert_eq!(
        beside_a_slow_peer(150, 9, |request| (request.first, request.last)),
        (Some(28), 3),
        "by the slow peer alone"
    );
}

// An epoch install lets go of the hint that waits for a gap which is not
// declared yet, with the links of the epoch before: the gap is asked for
// in the order of the keys.
#[test]
fn an_epoch_install_lets_go_of_the_hint_for_a_gap_that_is_not_declared() {
    let linked = [1, 2, 3, 5];
    let order = ring(&linked);
    let settings = RecoveryConfig {
        gap_grace_ticks: 3,
        ..RecoveryConfig::default()
    };
    let mut state = seeker(settings, &linked);
    // Revealed at the last slot of the epoch, and declared at the third
    // of the next.
    at(&mut state, 99);
    bring(&mut state, order[2], &message(4, 9, b"the head"));

    install_as(&mut state, EPOCH + 1, snapshot_with([]), &linked);
    let next_epoch = (EPOCH + 1) * CIP_EPOCH_SLOTS;
    assert!(range_asks(&apply(&mut state, tick(next_epoch + 1))).is_empty());
    assert_eq!(asked(&apply(&mut state, tick(next_epoch + 2))), [order[0]]);
}

// Without a hint the first peer asked is the first by its key.
#[test]
fn a_gap_nobody_revealed_is_asked_for_in_the_order_of_the_keys() {
    let linked = [1, 2, 3, 5];
    let mut state = missing_below(prompt(), &linked, 9);
    assert_eq!(asked(&at(&mut state, 1)), [ring(&linked)[0]]);
}

// A hint is kept for a gap that is not declared yet, and used when it
// is.
#[test]
fn a_hint_waits_for_its_gap_to_be_declared() {
    let linked = [1, 2, 3, 5];
    let hinted = ring(&linked)[2];
    let settings = RecoveryConfig {
        gap_grace_ticks: 3,
        ..RecoveryConfig::default()
    };
    let mut state = seeker(settings, &linked);
    bring(&mut state, hinted, &message(4, 9, b"the head"));

    for slot in 1..=2 {
        assert!(range_asks(&at(&mut state, slot)).is_empty(), "slot {slot}");
    }
    assert_eq!(asked(&at(&mut state, 3)), [hinted]);
}

// ---- timeouts --------------------------------------------------------------

/// The node under test with a link with node 1 alone, under settings
/// that give a request two ticks and leave a range that every peer was
/// asked for alone for sixteen.
fn with_one_peer() -> NodeState {
    seeker(paced(2, 1, 16), &[1])
}

/// A gap is revealed on the stream of node `publisher`, which had none.
fn another_gap(state: &mut NodeState, publisher: u16) {
    reveal(state, &message(publisher, 1, b"above a gap"));
    assert_eq!(gaps(state, publisher), vec![gap(0, 0, None)]);
}

// A peer that does not answer a request in time is asked for no range
// for as long as a request has; if it does not answer the next either,
// for twice as long. An answer of it that is what a response may be ends
// that: the next request goes to it at once, and a later timeout
// excludes it for the first period again.
#[test]
fn a_timeout_excludes_the_peer_for_a_doubling_period_and_a_valid_answer_clears_it() {
    let mut state = with_one_peer();
    another_gap(&mut state, 2);
    assert_eq!(asked(&at(&mut state, 1)), [1]);
    assert!(range_asks(&at(&mut state, 2)).is_empty());

    // The request runs out at slot 3: node 1 is not asked until slot 5.
    let effects = at(&mut state, 3);
    assert!(reports(&effects).is_empty(), "the links are still forming");
    assert_eq!(pending_and_struck(&state), (0, 0), "no strike for it");
    another_gap(&mut state, 3);
    assert!(range_asks(&at(&mut state, 4)).is_empty(), "excluded");
    let (_, request) = the_ask(&at(&mut state, 5));
    assert_eq!(request.publisher, stream_of(3).publisher);

    // That one runs out at slot 7: four slots this time. The links of
    // the epoch have had their seven slots there, and the one peer there
    // is was asked for both ranges: the pass of each ends, in the order
    // of the streams' turns.
    at(&mut state, 6);
    let effects = at(&mut state, 7);
    assert_eq!(
        reports(&effects),
        [
            (3, range(0, 0), UnrecoverableReason::NoPeerHadIt, false),
            (2, range(0, 0), UnrecoverableReason::NoPeerHadIt, false)
        ],
        "the one peer there is was asked"
    );
    another_gap(&mut state, 5);
    for slot in 8..=10 {
        assert!(range_asks(&at(&mut state, slot)).is_empty(), "slot {slot}");
    }
    let (_, request) = the_ask(&at(&mut state, 11));
    assert_eq!(request.publisher, stream_of(5).publisher);

    // The peer answers: it is asked for the next range at once.
    respond(&mut state, 1, empty(&request));
    another_gap(&mut state, 6);
    let (_, request) = the_ask(&at(&mut state, 12));
    assert_eq!(request.publisher, stream_of(6).publisher);

    // And a timeout after that excludes it for two slots, not for eight.
    at(&mut state, 13);
    at(&mut state, 14);
    another_gap(&mut state, 7);
    assert!(range_asks(&at(&mut state, 15)).is_empty(), "excluded");
    let (_, request) = the_ask(&at(&mut state, 16));
    assert_eq!(request.publisher, stream_of(7).publisher);
}

// A range moves on from a peer that did not answer: the next peer is
// asked at the tick the request runs out.
#[test]
fn a_request_that_runs_out_sends_the_node_to_the_next_peer() {
    let linked = [1, 2];
    let order = ring(&linked);
    let mut state = missing_below(paced(3, 5, 20), &linked, 4);

    assert_eq!(asked(&at(&mut state, 1)), [order[0]]);
    for slot in 2..=3 {
        assert!(range_asks(&at(&mut state, slot)).is_empty(), "slot {slot}");
    }
    assert_eq!(asked(&at(&mut state, 4)), [order[1]]);
    assert_eq!(status(&state).outstanding_requests, 1);
}

// An answer that comes after its request's time answers nothing: it is
// dropped, the messages it carries are not looked at, and its peer is
// not struck for it. An honest peer under load sends one.
#[test]
fn an_answer_that_comes_too_late_is_dropped_and_strikes_nobody() {
    let chain = chained(4, 5);
    let mut state = seeker(paced(2, 5, 20), &[1]);
    reveal(&mut state, &chain[4]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    at(&mut state, 3);

    let (outcome, effects) = outcome_of(&mut state, peer, honest(&request, &chain));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));
    assert!(effects.is_empty());
    assert_eq!(pending_and_struck(&state), (0, 0));
    assert_eq!(store(&state).len(), 1);
}

// The same for an id the node never gave, for the id of a request to
// another peer, and for a second answer to one request.
#[test]
fn a_response_that_answers_no_request_of_its_peer_changes_nothing() {
    let chain = chained(4, 5);
    let linked = [1, 2];
    let order = ring(&linked);
    let mut state = seeker(prompt(), &linked);
    reveal(&mut state, &chain[4]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    assert_eq!(peer, order[0]);

    let unknown = RangeRequest {
        request_id: request.request_id + 1000,
        ..request.clone()
    };
    for (from, response) in [
        (order[0], honest(&unknown, &chain)),
        (order[1], honest(&request, &chain)),
    ] {
        let (outcome, effects) = outcome_of(&mut state, from, response);
        assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));
        assert!(effects.is_empty());
        assert_eq!(pending_and_struck(&state), (1, 0));
    }
    let (outcome, _) = outcome_of(&mut state, peer, honest(&request, &chain));
    assert_eq!(outcome, Ok(()));
    assert_eq!(gaps(&state, 4), vec![]);
    let (outcome, effects) = outcome_of(&mut state, peer, honest(&request, &chain));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));
    assert!(effects.is_empty());
    assert_eq!(pending_and_struck(&state), (0, 0));
}

// The exclusion is about ranges. A catch-up round turns to a peer that
// did not answer a range request all the same: the round has its own
// rule for a peer that fails it, and the node's numbering of its own
// publications waits for the word of the peers it selected.
#[test]
fn a_peer_excluded_from_range_requests_is_still_asked_for_heads() {
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        paced(2, 1, 16),
    );
    // The round of the install ends, nobody being there, and the next
    // begins when a link is.
    cip_install(&mut state, EPOCH, snapshot_with([]));
    link(&mut state, &topic_t(), 1);
    state.selected.insert((topic_t(), id(1)));
    let heads = |effects: &[Effect]| {
        effects
            .iter()
            .filter(|effect| {
                matches!(
                    effect,
                    Effect::Send {
                        message: Message::Recovery(RecoveryMessage::CatchUpRequest(_)),
                        ..
                    }
                )
            })
            .count()
    };
    another_gap(&mut state, 2);
    // Both requests go to node 1, and both run out at slot 3: the peer
    // is asked for no range until slot 5.
    let effects = at(&mut state, 1);
    assert_eq!((heads(&effects), asked(&effects)), (1, vec![1]));
    at(&mut state, 3);
    another_gap(&mut state, 3);
    let effects = at(&mut state, 4);
    assert_eq!((heads(&effects), asked(&effects)), (0, vec![]));
    // The second range request runs out at slot 7, and the peer is asked
    // for no range until slot 11. The round the peer failed has ended by
    // then, and the round that follows it begins at slot 8: it asks the
    // peer, where the range that is waiting does not.
    assert_eq!(asked(&at(&mut state, 5)), [1]);
    at(&mut state, 6);
    at(&mut state, 7);
    another_gap(&mut state, 5);
    let effects = at(&mut state, 8);
    assert_eq!((heads(&effects), asked(&effects)), (1, vec![]));

    // The peer answers the round's request. A response of either kind
    // that is what a response may be ends the exclusion: the range is
    // asked of the peer at the next tick, and not at slot 11.
    let request = head_asks(&effects).remove(0);
    apply(
        &mut state,
        Event::MessageReceived {
            from: id(1),
            message: Message::Recovery(RecoveryMessage::CatchUpResponse(
                CatchUpResponse::without_messages(request.request_id, ResponseStatus::Empty),
            )),
        },
    );
    assert_eq!(asked(&at(&mut state, 9)), [1]);
}

// And the other way round: a peer that lets a request of a catch-up round
// run out has shown that it does not answer, and is asked for no range
// for as long as one that let a range request run out.
#[test]
fn a_peer_that_lets_a_catch_up_request_run_out_is_asked_for_no_range_for_a_while() {
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        paced(2, 1, 16),
    );
    cip_install(&mut state, EPOCH, snapshot_with([]));
    link(&mut state, &topic_t(), 1);
    state.selected.insert((topic_t(), id(1)));
    // The round asks node 1 at slot 1, and nothing is missing.
    assert_eq!(status(&state).outstanding_requests, 0);
    assert!(range_asks(&at(&mut state, 1)).is_empty());
    assert_eq!(status(&state).outstanding_requests, 1);
    // Its request runs out at slot 3. A gap is revealed after that.
    at(&mut state, 3);
    assert_eq!(status(&state).outstanding_requests, 0);
    another_gap(&mut state, 2);

    assert!(range_asks(&at(&mut state, 4)).is_empty(), "excluded");
    assert_eq!(asked(&at(&mut state, 5)), [1]);
}

// ---- a session that ends ---------------------------------------------------

// The end of a peer's session fails what the node had pending at it. The
// peer is not held to it: when its link is back it is asked at once,
// where a peer that let a request run out is left alone for as long as a
// request has, which is four ticks here.
#[test]
fn a_disconnect_fails_pending_requests_without_exclusion() {
    let mut state = seeker(paced(4, 1, 16), &[1]);
    another_gap(&mut state, 2);
    another_gap(&mut state, 3);
    assert_eq!(asked(&at(&mut state, 1)), [1, 1]);
    assert_eq!(status(&state).outstanding_requests, 2);

    let effects = apply(&mut state, Event::PeerDisconnected { peer: id(1) });
    assert!(effects.is_empty());
    assert_eq!(pending_and_struck(&state), (0, 0));

    // Nobody is linked: nothing is asked. The peer was not counted as
    // asked, so no pass has ended, and the ranges are not left alone.
    let effects = at(&mut state, 2);
    assert!(range_asks(&effects).is_empty());
    assert!(reports(&effects).is_empty());

    // The link is back: both ranges are asked of the peer at once.
    link(&mut state, &topic_t(), 1);
    assert_eq!(asked(&at(&mut state, 3)), [1, 1]);
}

// A response to a request that a disconnect failed answers nothing.
#[test]
fn the_answer_to_a_request_a_disconnect_failed_is_dropped() {
    let chain = chained(4, 5);
    let mut state = seeker(prompt(), &[1]);
    reveal(&mut state, &chain[4]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    apply(&mut state, Event::PeerDisconnected { peer: id(1) });
    link(&mut state, &topic_t(), 1);

    let (outcome, effects) = outcome_of(&mut state, peer, honest(&request, &chain));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));
    assert!(effects.is_empty());
}

// A response is taken only from a peer the node still holds a link with
// on the topic. The peer is not struck, and the range goes to another.
#[test]
fn a_range_response_of_a_peer_whose_link_is_gone_is_not_taken() {
    let chain = chained(4, 5);
    let linked = [1, 2];
    let order = ring(&linked);
    let mut state = seeker(prompt(), &linked);
    reveal(&mut state, &chain[4]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    let key = LinkKey::new(topic_t(), id(peer), LinkKind::Relay);
    state.upstream.remove(&key);
    state.downstream.remove(&key);

    let (outcome, effects) = outcome_of(&mut state, peer, honest(&request, &chain));
    assert_eq!(outcome, Err(DropCause::NotLinked));
    assert!(deliveries(&effects).is_empty());
    assert!(reported(&effects).is_empty());
    assert_eq!(asked(&effects), [order[1]], "the next peer");
    assert_eq!(pending_and_struck(&state), (1, 0));
    assert_eq!(store(&state).len(), 1);
}

// Such a peer said nothing of the range, and was not asked as a pass
// counts it: when its link is back it is asked again, where a peer that
// had nothing is not.
#[test]
fn a_peer_whose_link_was_gone_when_it_answered_is_asked_again() {
    let chain = chained(4, 5);
    let linked = [1, 2];
    let mut state = seeker(prompt(), &linked);
    reveal(&mut state, &chain[4]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    let key = LinkKey::new(topic_t(), id(peer), LinkKind::Relay);
    state.upstream.remove(&key);
    state.downstream.remove(&key);
    let (outcome, effects) = outcome_of(&mut state, peer, honest(&request, &chain));
    assert_eq!(outcome, Err(DropCause::NotLinked));
    let (other, again) = the_ask(&effects);
    assert_ne!(other, peer);

    link(&mut state, &topic_t(), peer);
    let effects = respond(&mut state, other, empty(&again));
    assert!(reports(&effects).is_empty(), "somebody is left to ask");
    assert_eq!(asked(&effects), [peer]);
}

// ---- a response no response may be -----------------------------------------

/// Another content of node 4 at `sequence` than the chain's.
fn other_content(sequence: u64) -> SignedMessage {
    message(4, sequence, b"another content")
}

/// A chain of node 4 from sequence number 0 whose messages are
/// [`BULK`](super::cip_message::BULK) bytes each.
fn bulky_chain(count: u64) -> Vec<SignedMessage> {
    let mut chain: Vec<SignedMessage> = Vec::new();
    for sequence in 0..count {
        let next = PlainMessage {
            parent_hash: chain.last().map(hash_of),
            ..bulk(4, sequence, 0x42).plain
        };
        chain.push(sign(4, next));
    }
    chain
}

/// The responses to `request`, which asks for the positions 0 to 8 of
/// the stream of node 4, that are not what a response to it may be: each
/// with what is wrong with it.
fn invalid_responses(request: &RangeRequest) -> Vec<(&'static str, RangeResponse)> {
    use ResponseStatus::{Busy, Complete, Empty, Partial};
    let chain = chained(4, 10);
    let bulky = bulky_chain(9);
    let with_conflicts = |run: &[SignedMessage], conflicts: &[SignedMessage]| RangeResponse {
        conflicts: conflicts.to_vec(),
        ..run_of(request, Partial, run)
    };
    let elsewhere = sign(4, plain(4, cip_topic(0x78), 8, b"link 8"));
    vec![
        (
            "an empty response with a message",
            run_of(request, Empty, &chain[8..9]),
        ),
        (
            "a busy response with a conflicting message",
            RangeResponse {
                conflicts: vec![other_content(8)],
                ..run_of(request, Busy, &[])
            },
        ),
        (
            "a partial response without a run",
            run_of(request, Partial, &[]),
        ),
        (
            "a complete response without a run",
            run_of(request, Complete, &[]),
        ),
        (
            "a run of more messages than were asked for",
            run_of(request, Partial, &chain[0..10]),
        ),
        (
            "more conflicting messages than the run has messages",
            with_conflicts(&chain[8..9], &[other_content(7), other_content(8)]),
        ),
        (
            "more bytes than a response may carry",
            run_of(request, Partial, &bulky[4..9]),
        ),
        (
            "a message of another publisher",
            run_of(request, Partial, &[message(5, 8, b"not of the stream")]),
        ),
        (
            "a message of another topic",
            run_of(request, Partial, &[elsewhere]),
        ),
        (
            "a message outside the range asked for",
            run_of(request, Partial, &chain[9..10]),
        ),
        (
            "a run with a hole",
            run_of(request, Partial, &[chain[5].clone(), chain[7].clone()]),
        ),
        (
            "a run in descending order",
            run_of(request, Partial, &[chain[7].clone(), chain[6].clone()]),
        ),
        (
            "a complete response that does not cover the range",
            run_of(request, Complete, &chain[5..9]),
        ),
        (
            "a partial response that covers the range",
            run_of(request, Partial, &chain[0..9]),
        ),
        (
            "a run whose messages do not name one another",
            run_of(request, Partial, &[other_content(7), chain[8].clone()]),
        ),
        (
            "a conflicting message beside no message of the run",
            with_conflicts(&chain[8..9], &[other_content(7)]),
        ),
        (
            "conflicting messages in descending order",
            with_conflicts(&chain[7..9], &[other_content(8), other_content(7)]),
        ),
        (
            "two conflicting messages at one sequence number",
            with_conflicts(
                &chain[7..9],
                &[other_content(8), message(4, 8, b"a third content")],
            ),
        ),
        (
            "a conflicting message that is the message of the run",
            with_conflicts(&chain[8..9], &chain[8..9]),
        ),
    ]
}

// Each kind of response that is not what a response to its request may
// be is dropped whole, strikes its peer, which is asked nothing more in
// the epoch, and is reported. No message of it is looked at, and no link
// is severed. The range goes to the next peer.
#[test]
fn each_kind_of_structurally_invalid_response_strikes_and_is_reported() {
    let linked = [1, 2];
    let order = ring(&linked);
    let probe = {
        let mut state = missing_below(prompt(), &linked, 9);
        the_ask(&at(&mut state, 1)).1
    };
    let cases = invalid_responses(&probe);
    assert_eq!(cases.len(), 19);
    for (what, response) in cases {
        let mut state = missing_below(prompt(), &linked, 9);
        let (peer, request) = the_ask(&at(&mut state, 1));
        assert_eq!((peer, &request), (order[0], &probe), "{what}");

        let (outcome, effects) = outcome_of(&mut state, peer, response);

        assert_eq!(outcome, Err(DropCause::MalformedResponse), "{what}");
        assert_eq!(reported(&effects), [(peer, true)], "{what}");
        assert!(notifications(&effects).is_empty(), "{what}");
        assert_eq!(store(&state).len(), 1, "{what}");
        assert_eq!(asked(&effects), [order[1]], "{what}: the next peer");
        assert_eq!(pending_and_struck(&state), (1, 1), "{what}");
        let key = LinkKey::new(topic_t(), id(peer), LinkKind::Relay);
        assert!(state.upstream.contains_key(&key), "{what}: the link stays");

        // The struck peer is asked nothing more: when the other has
        // answered that it has nothing, every peer that may be asked
        // was. The pass ends when the links of the epoch have had their
        // time, at the fifteenth slot, and the range rests.
        let (other, again) = the_ask(&effects);
        let effects = respond(&mut state, other, empty(&again));
        assert!(range_asks(&effects).is_empty(), "{what}");
        assert!(reports(&effects).is_empty(), "{what}");
        for slot in 2..=40 {
            let effects = at(&mut state, slot);
            assert!(range_asks(&effects).is_empty(), "{what}: slot {slot}");
            assert_eq!(reports(&effects).len(), usize::from(slot == 15), "{what}");
        }
    }
}

// A struck peer is asked for no range, also not for one it was never
// asked for: a range that is revealed after the strike goes to the other
// peer, and one more waits for room there.
#[test]
fn a_struck_peer_is_asked_for_no_other_range() {
    let linked = [1, 2];
    let order = ring(&linked);
    let mut state = missing_below(prompt(), &linked, 9);
    let (peer, request) = the_ask(&at(&mut state, 1));
    assert_eq!(peer, order[0]);
    let other = message(5, 8, b"not of the stream");
    let effects = respond(
        &mut state,
        peer,
        run_of(&request, ResponseStatus::Partial, &[other]),
    );
    assert_eq!(asked(&effects), [order[1]]);
    assert_eq!(pending_and_struck(&state), (1, 1));

    // The turn would come to the struck peer.
    another_gap(&mut state, 2);
    another_gap(&mut state, 3);
    let effects = at(&mut state, 2);
    assert_eq!(
        asked(&effects),
        [order[1]],
        "two requests at the one peer left"
    );
    assert!(reports(&effects).is_empty());
    assert!(range_asks(&at(&mut state, 3)).is_empty());
}

// An epoch install lets go of the exclusions with the links: the peer of
// the new epoch's link is asked at once, though it let three requests
// run out a moment before the epoch ended.
#[test]
fn an_epoch_install_lets_go_of_the_exclusions() {
    let mut state = seeker(paced(2, 1, 40), &[1]);
    // Three requests run out, at the slots 85, 89 and 95: the peer is
    // excluded for two slots, for four, and then for eight, until slot
    // 103, which is the third slot of the next epoch.
    for (publisher, asked_at, runs_out_at) in [(2, 83, 85), (3, 87, 89), (5, 93, 95)] {
        another_gap(&mut state, publisher);
        assert_eq!(asked(&at(&mut state, asked_at)), [1], "slot {asked_at}");
        at(&mut state, runs_out_at);
    }
    another_gap(&mut state, 6);
    for slot in 96..=99 {
        assert!(range_asks(&at(&mut state, slot)).is_empty(), "slot {slot}");
    }

    install_as(&mut state, EPOCH + 1, snapshot_with([]), &[1]);
    let next_epoch = (EPOCH + 1) * CIP_EPOCH_SLOTS;
    let effects = apply(&mut state, tick(next_epoch + 1));
    assert_eq!(asked(&effects), [1, 1], "asked, and for two ranges at once");
}

// The same through `apply`, where the effects are what the shell is
// handed: the report, and the request to the next peer.
#[test]
fn a_response_that_is_refused_is_reported_through_apply() {
    let mut state = missing_below(prompt(), &[1, 2], 9);
    let (peer, request) = the_ask(&at(&mut state, 1));
    let other = message(5, 8, b"not of the stream");

    let effects = respond(
        &mut state,
        peer,
        run_of(&request, ResponseStatus::Partial, &[other]),
    );

    let [report @ Effect::Misbehaved { peer: named, .. }, Effect::Send { .. }] = effects.as_slice()
    else {
        panic!("a report and a request");
    };
    assert_eq!(*named, id(peer));
    assert!(report.is_response_violation());
    assert!(!report.is_handshake_violation());
}

/// What a scripted peer answers a request with.
type Answer<'a> = Box<dyn Fn(&RangeRequest) -> RangeResponse + 'a>;

// A response that is what a response may be strikes nobody, whatever it
// holds: the cases a checker could take for the ones above.
#[test]
fn a_response_a_peer_may_send_is_taken() {
    let chain = chained(4, 10);
    let cases: Vec<(&str, Answer<'_>, Vec<u64>)> = vec![
        ("nothing", Box::new(empty), vec![]),
        ("busy", Box::new(busy), vec![]),
        (
            "the whole range",
            Box::new(|request| honest(request, &chain)),
            vec![8, 7, 6, 5, 4, 3, 2, 1, 0],
        ),
        (
            "one message from the middle",
            Box::new(|request| run_of(request, ResponseStatus::Partial, &chain[4..5])),
            vec![4],
        ),
        (
            "a run with a second content beside its last message",
            Box::new(|request| RangeResponse {
                conflicts: vec![other_content(8)],
                ..run_of(request, ResponseStatus::Partial, &chain[7..9])
            }),
            vec![8, 8, 7],
        ),
    ];
    for (what, response, expected) in cases {
        let mut state = seeker(prompt(), &[1, 2]);
        reveal(&mut state, &chain[9]);
        let (peer, request) = the_ask(&at(&mut state, 1));

        let (outcome, effects) = outcome_of(&mut state, peer, response(&request));

        assert_eq!(outcome, Ok(()), "{what}");
        assert_eq!(delivered(&effects), expected, "{what}");
        assert!(reported(&effects).is_empty(), "{what}");
        assert_eq!(status(&state).struck_peers, 0, "{what}");
    }
}

// A second content beside a message of the run is delivered after it, as
// the conflict it is.
#[test]
fn a_conflicting_message_of_a_run_is_delivered_as_the_second_content() {
    let chain = chained(4, 10);
    let mut state = seeker(prompt(), &[1]);
    reveal(&mut state, &chain[9]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    let response = RangeResponse {
        conflicts: vec![other_content(7)],
        ..run_of(&request, ResponseStatus::Partial, &chain[7..9])
    };

    let effects = respond(&mut state, peer, response);

    let told = deliveries(&effects);
    let seen: Vec<(u64, Option<MessageHash>)> = told
        .iter()
        .map(|delivery| {
            (
                delivery.message.plain.sequence,
                delivery.conflicts_with.clone(),
            )
        })
        .collect();
    assert_eq!(seen, [(8, None), (7, None), (7, Some(hash_of(&chain[7])))]);
    assert!(notifications(&effects).iter().any(|notification| matches!(
        notification,
        AppNotification::Equivocation { sequence: 7, .. }
    )));
    assert_eq!(
        updates(&effects),
        [(range(0, 8), vec![range(0, 6)], ChainCheck::Incomplete)]
    );
}

// A run whose highest message does not name what the node holds above
// it fails a parent-hash check. The one update of the response says so,
// whatever the checks of the messages below it found.
#[test]
fn a_run_that_does_not_lead_to_what_the_node_holds_is_told_as_a_conflict() {
    let chain = chained(4, 10);
    let mut state = seeker(prompt(), &[1]);
    reveal(&mut state, &chain[9]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    // Another content at 7, and one at 8 that names it: a run a peer may
    // send, and not the chain the message at 9 stands on.
    let seventh = other_content(7);
    let eighth = sign(
        4,
        PlainMessage {
            parent_hash: Some(hash_of(&seventh)),
            ..other_content(8).plain
        },
    );

    let effects = respond(
        &mut state,
        peer,
        run_of(&request, ResponseStatus::Partial, &[seventh, eighth]),
    );

    assert_eq!(delivered(&effects), [8, 7]);
    assert_eq!(
        updates(&effects),
        [(range(0, 8), vec![range(0, 6)], ChainCheck::Conflict)]
    );
}

// What a response filled is verified only if the position above each
// message is held with its body, so that the edge above was checked. A
// run that ends below a position that is still missing is not.
#[test]
fn what_a_response_filled_below_a_missing_position_is_not_verified() {
    let chain = chained(4, 9);
    let mut state = seeker(prompt(), &[1]);
    for held in &chain[..4] {
        reveal(&mut state, held);
    }
    reveal(&mut state, &chain[8]);
    assert_eq!(gaps(&state, 4), vec![gap(4, 7, None)]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    assert_eq!(span(&request), (4, 7));

    let effects = respond(
        &mut state,
        peer,
        run_of(&request, ResponseStatus::Partial, &chain[4..7]),
    );

    assert_eq!(delivered(&effects), [6, 5, 4]);
    assert_eq!(
        updates(&effects),
        [(range(4, 7), vec![range(7, 7)], ChainCheck::Incomplete)],
        "the position below is held, and the one above is not"
    );
}

// ---- the messages of a run -------------------------------------------------

/// `message` with a signature that does not verify.
fn forged(message: &SignedMessage) -> SignedMessage {
    let mut bytes = message.signature.as_bytes().to_vec();
    bytes[0] ^= 0x01;
    SignedMessage {
        plain: message.plain.clone(),
        signature: crate::crypto::Signature::new(bytes),
    }
}

// A message of a run whose signature does not verify ends the response:
// the link with the peer is severed and the peer reported, as on a link,
// and the peer is struck. What was taken before it stays taken.
#[test]
fn a_forged_message_in_a_run_severs_the_link_and_strikes_the_peer() {
    let chain = chained(4, 10);
    let linked = [1, 2];
    let mut state = seeker(prompt(), &linked);
    reveal(&mut state, &chain[9]);
    let (peer, request) = the_ask(&at(&mut state, 1));
    let run = [chain[6].clone(), forged(&chain[7]), chain[8].clone()];

    let (outcome, effects) = outcome_of(
        &mut state,
        peer,
        run_of(&request, ResponseStatus::Partial, &run),
    );

    assert_eq!(outcome, Err(DropCause::InvalidSignature));
    assert_eq!(delivered(&effects), [8], "what came before the forged one");
    assert_eq!(reported(&effects), [(peer, false)], "a severed link");
    let key = LinkKey::new(topic_t(), id(peer), LinkKind::Relay);
    assert!(!state.upstream.contains_key(&key));
    assert!(!state.downstream.contains_key(&key));
    assert_eq!(status(&state).struck_peers, 1);
    assert_eq!(gaps(&state, 4), vec![gap(0, 7, None)]);
    // The range goes on with the other peer.
    let other = ring(&linked)[1];
    let (next, request) = the_ask(&effects);
    assert_eq!((next, span(&request)), (other, (0, 7)));
}

// A range whose publisher may not publish any more is not asked for, and
// the answer to a request that was pending for it answers nothing.
#[test]
fn a_range_of_a_publisher_that_lost_its_standing_is_not_asked_for() {
    let chain = chained(4, 5);
    let mut state = seeker(prompt(), &[1]);
    reveal(&mut state, &chain[4]);
    let (peer, request) = the_ask(&at(&mut state, 1));

    // The next epoch's snapshot leaves the publisher out.
    install_as(&mut state, EPOCH + 1, snapshot_leaving_out(4), &[1]);
    let next_epoch = (EPOCH + 1) * CIP_EPOCH_SLOTS;
    assert_eq!(
        gaps(&state, 4),
        vec![gap(0, 3, Some(UnrecoverableReason::PublisherNotAcceptable))]
    );
    assert_eq!(status(&state).outstanding_requests, 0);
    let (outcome, _) = outcome_of(&mut state, peer, honest(&request, &chain));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));
    for slot in 1..=12 {
        let effects = apply(&mut state, tick(next_epoch + slot));
        assert!(range_asks(&effects).is_empty(), "slot {slot}");
    }
}

// An epoch install lets go of what was pending and of how the passes of
// the epoch before ended: every range is asked for anew among the new
// epoch's links, and reported anew if nobody has it. In either epoch the
// pass of the one peer ends when the links of the epoch have had their
// time, at its fifteenth slot.
#[test]
fn an_epoch_install_begins_every_range_anew() {
    let mut state = missing_below(paced(10, 50, 90), &[1], 4);
    let (peer, request) = the_ask(&at(&mut state, 1));
    respond(&mut state, peer, empty(&request));
    let effects = at(&mut state, 15);
    assert_eq!(reports(&effects).len(), 1);
    assert_eq!(
        gaps(&state, 4),
        vec![gap(0, 3, Some(UnrecoverableReason::NoPeerHadIt))]
    );

    install_as(&mut state, EPOCH + 1, snapshot_with([]), &[1]);
    assert_eq!(gaps(&state, 4), vec![gap(0, 3, None)]);
    let next_epoch = (EPOCH + 1) * CIP_EPOCH_SLOTS;
    let (peer, again) = the_ask(&apply(&mut state, tick(next_epoch + 1)));
    assert_eq!(
        (peer, again.epoch.get(), span(&again)),
        (1, EPOCH + 1, (0, 3))
    );
    let effects = respond(&mut state, peer, empty(&again));
    assert!(reports(&effects).is_empty(), "the links are still forming");
    let effects = apply(&mut state, tick(next_epoch + 15));
    assert_eq!(
        reports(&effects),
        [(4, range(0, 3), UnrecoverableReason::NoPeerHadIt, false)]
    );
}

// And of the waits for busy peers and of the turns: the peer that said
// `Busy` a moment before the install is the first by its key, and is the
// one asked in the new epoch, at once.
#[test]
fn an_epoch_install_lets_go_of_the_waits_for_busy_peers_and_of_the_turns() {
    let linked = [1, 2, 3];
    let order = ring(&linked);
    let mut state = missing_below(paced(10, 5, 20), &linked, 4);
    // At the last slot of the epoch the first peer says `Busy`, which
    // holds for two ticks, and the range goes to the second.
    let (peer, request) = the_ask(&at(&mut state, 99));
    assert_eq!(peer, order[0]);
    let (peer, _) = the_ask(&respond(&mut state, peer, busy(&request)));
    assert_eq!(peer, order[1]);

    install_as(&mut state, EPOCH + 1, snapshot_with([]), &linked);
    // The first slot of the next epoch, at which it was installed.
    let next_epoch = (EPOCH + 1) * CIP_EPOCH_SLOTS;
    let (peer, _) = the_ask(&apply(&mut state, tick(next_epoch)));
    assert_eq!(peer, order[0]);
}

// ---- busy ------------------------------------------------------------------

// A peer that says `Busy` has not said that it lacks the range: it is
// not counted in the pass, the range goes to another peer meanwhile, and
// the busy peer is asked again when the wait of two ticks is over.
#[test]
fn a_busy_peer_is_passed_over_for_the_wait_and_is_not_counted() {
    let linked = [1, 2];
    let order = ring(&linked);
    let mut state = missing_below(paced(10, 5, 20), &linked, 4);

    let (peer, request) = the_ask(&at(&mut state, 1));
    assert_eq!(peer, order[0]);
    let effects = respond(&mut state, peer, busy(&request));
    assert!(reports(&effects).is_empty());
    let (peer, request) = the_ask(&effects);
    assert_eq!(peer, order[1], "another peer meanwhile");
    // That one has nothing. The busy peer was not asked as the pass
    // counts it, so somebody is left, and the range waits for it.
    let effects = respond(&mut state, peer, empty(&request));
    assert!(range_asks(&effects).is_empty());
    assert!(reports(&effects).is_empty());
    assert!(range_asks(&at(&mut state, 2)).is_empty(), "the wait");
    assert_eq!(asked(&at(&mut state, 3)), [order[0]]);
}

// A `Busy` is said of every request the node has pending at the peer: a
// peer says it once in a tick and nothing more in it. The other requests
// are not waited for until they run out, and the peer is not excluded as
// one that did not answer.
#[test]
fn a_busy_is_read_as_said_of_every_range_request_pending_at_the_peer() {
    let mut state = with_one_peer();
    another_gap(&mut state, 2);
    another_gap(&mut state, 3);
    let asks = range_asks(&at(&mut state, 1));
    assert_eq!(asks.len(), 2);

    let effects = respond(&mut state, 1, busy(&asks[0].1));
    assert!(range_asks(&effects).is_empty());
    assert_eq!(status(&state).outstanding_requests, 0);
    // The answer to the other can no longer come.
    let (outcome, _) = outcome_of(&mut state, 1, empty(&asks[1].1));
    assert_eq!(outcome, Err(DropCause::UnsolicitedResponse));

    assert!(range_asks(&at(&mut state, 2)).is_empty(), "the wait");
    assert_eq!(asked(&at(&mut state, 3)), [1, 1], "both, and not excluded");
}

// A peer that only ever says `Busy` does not hold a range for ever: more
// than eight in a row, and the ninth counts like an empty answer.
#[test]
fn a_peer_that_stays_busy_is_counted_in_the_end() {
    let mut state = missing_below(paced(10, 60, 90), &[1], 4);
    let mut slot = 1;
    for round in 1..=9 {
        let (peer, request) = the_ask(&at(&mut state, slot));
        let effects = respond(&mut state, peer, busy(&request));
        let told = reports(&effects);
        if round < 9 {
            assert!(told.is_empty(), "round {round}");
        } else {
            assert_eq!(
                told,
                [(4, range(0, 3), UnrecoverableReason::NoPeerHadIt, false)]
            );
        }
        // The wait for a busy peer is two ticks.
        assert!(range_asks(&at(&mut state, slot + 1)).is_empty());
        slot += 2;
    }
    assert!(
        range_asks(&at(&mut state, slot)).is_empty(),
        "the range rests"
    );
}

// ---- the limits of the acceptance point ------------------------------------

// A stream that tracks as many ranges as it may takes a message only at
// an end of a range. A run that reaches the top of its range is taken
// from its highest message down, and one that begins at the bottom of
// its range from its lowest message up: either way every message is at
// an end when it is taken, and none is refused.
#[test]
fn a_run_into_a_stream_at_its_gap_limit_is_applied_from_an_end_of_its_range() {
    let chain = chained(4, 10);
    let settings = RecoveryConfig {
        max_gaps_per_stream: 1,
        ..prompt()
    };
    for (what, held, expected, left) in [
        ("the top of the range", 5..9, vec![8, 7, 6, 5], range(0, 4)),
        (
            "the bottom of the range",
            0..4,
            vec![0, 1, 2, 3],
            range(4, 8),
        ),
    ] {
        let mut state = seeker(settings.clone(), &[1]);
        reveal(&mut state, &chain[9]);
        let (peer, request) = the_ask(&at(&mut state, 1));
        assert_eq!(span(&request), (0, 8));

        let effects = respond(&mut state, peer, honest(&request, &chain[held]));

        assert_eq!(delivered(&effects), expected, "{what}");
        assert_eq!(
            gaps(&state, 4),
            vec![gap(left.first(), left.last(), None)],
            "{what}"
        );
    }
}

// A run that lies strictly inside the one range such a stream may track
// cannot be taken: its messages are refused, the positions stay missing,
// and the peer, which answered as a peer may, is not struck.
#[test]
fn a_run_inside_the_one_range_of_a_stream_at_its_limit_is_refused_without_a_strike() {
    let chain = chained(4, 10);
    let settings = RecoveryConfig {
        max_gaps_per_stream: 1,
        ..prompt()
    };
    let mut state = seeker(settings, &[1, 2]);
    reveal(&mut state, &chain[9]);
    let (peer, request) = the_ask(&at(&mut state, 1));

    let (outcome, effects) = outcome_of(&mut state, peer, honest(&request, &chain[3..6]));

    assert_eq!(outcome, Ok(()));
    assert!(deliveries(&effects).is_empty());
    assert_eq!(gaps(&state, 4), vec![gap(0, 8, None)]);
    assert_eq!(status(&state).struck_peers, 0);
    assert_eq!(asked(&effects).len(), 1, "the next peer");
}

/// The node under test with a link with node 1 alone, the positions 0 to
/// 3 of the bulky stream of node 4 missing, and the request for them
/// pending at node 1.
fn asked_for_four_bulky() -> (NodeState, Vec<SignedMessage>, RangeRequest) {
    let chain = bulky_chain(40);
    let mut state = seeker(with_wide_budget(paced(10, 1, 4)), &[1]);
    reveal(&mut state, &chain[4]);
    let (_, request) = the_ask(&at(&mut state, 1));
    assert_eq!(span(&request), (0, 3));
    (state, chain, request)
}

// A stream's acceptance allowance keeps half of itself from what a peer
// brings of the stream's past. A run that finds the allowance used up by
// the stream's new messages is refused for now. That is no strike and no
// answer that the peer lacks the range: the node asks the same peer
// again when the allowance covers a message.
#[test]
fn a_run_the_allowance_does_not_cover_is_asked_for_again_later() {
    let (mut state, chain, request) = asked_for_four_bulky();
    // Nine new messages of the stream arrive while the request is
    // pending: they are above the head and use the allowance down to
    // less than its half.
    for new in &chain[5..14] {
        bring(&mut state, 1, new);
    }
    assert_eq!(store(&state).len(), 10);

    let (outcome, effects) = outcome_of(&mut state, 1, honest(&request, &chain));

    assert_eq!(outcome, Ok(()));
    assert!(deliveries(&effects).is_empty(), "refused for now");
    assert!(reported(&effects).is_empty());
    assert!(reports(&effects).is_empty());
    assert!(range_asks(&effects).is_empty(), "not while it is used up");
    assert_eq!(pending_and_struck(&state), (0, 0));
    assert_eq!(gaps(&state, 4), vec![gap(0, 3, None)]);

    // The allowance regains one message of the largest payload per tick.
    // The one peer there is was not counted as asked: it is asked again,
    // and no pass has ended.
    let mut slot = 2;
    let again = loop {
        let effects = at(&mut state, slot);
        assert!(reports(&effects).is_empty(), "slot {slot}");
        if let Some((peer, again)) = range_asks(&effects).pop() {
            assert_eq!(peer, 1);
            break again;
        }
        slot += 1;
        assert!(slot < 12, "the allowance is regained within a few ticks");
    };
    assert!(slot > 2, "not at the first tick");
    let effects = respond(&mut state, 1, honest(&again, &chain));
    assert_eq!(delivered(&effects).first(), Some(&3));
}

// What a response brings beyond what the allowance covers is refused,
// and what it covers is taken: the range has made progress, and the rest
// is asked for when the allowance has regained it.
#[test]
fn a_run_is_taken_as_far_as_the_allowance_covers_it() {
    let (mut state, chain, request) = asked_for_four_bulky();
    // Seven new messages leave the allowance above its half by less than
    // two messages.
    for new in &chain[5..12] {
        bring(&mut state, 1, new);
    }

    let effects = respond(&mut state, 1, honest(&request, &chain));

    assert_eq!(delivered(&effects), [3], "the highest, and no more");
    assert_eq!(gaps(&state, 4), vec![gap(0, 2, None)]);
    assert!(range_asks(&effects).is_empty(), "not while it is used up");
    assert_eq!(status(&state).struck_peers, 0);
}

// ---- busy, between the two exchanges ---------------------------------------

// A `Busy` to a catch-up request is said of the range requests pending
// at the peer too.
#[test]
fn a_busy_to_a_catch_up_request_ends_the_range_requests_at_the_peer() {
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        prompt(),
    );
    cip_install(&mut state, EPOCH, snapshot_with([]));
    link(&mut state, &topic_t(), 1);
    state.selected.insert((topic_t(), id(1)));
    another_gap(&mut state, 2);
    let effects = at(&mut state, 1);
    assert_eq!(asked(&effects), [1]);
    let heads: Vec<u64> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send {
                message: Message::Recovery(RecoveryMessage::CatchUpRequest(request)),
                ..
            } => Some(request.request_id),
            _ => None,
        })
        .collect();
    let [request_id] = heads.as_slice() else {
        panic!("one catch-up request");
    };
    assert_eq!(status(&state).outstanding_requests, 2);

    apply(
        &mut state,
        Event::MessageReceived {
            from: id(1),
            message: Message::Recovery(RecoveryMessage::CatchUpResponse(
                CatchUpResponse::without_messages(*request_id, ResponseStatus::Busy),
            )),
        },
    );

    assert_eq!(status(&state).outstanding_requests, 0);
    assert!(range_asks(&at(&mut state, 2)).is_empty(), "the wait");
    assert_eq!(asked(&at(&mut state, 3)), [1]);
}

// And a `Busy` to a range request is said of the catch-up requests
// pending at the peer: they are not waited for until they run out, and
// are sent again when the wait is over.
#[test]
fn a_busy_to_a_range_request_ends_the_catch_up_requests_at_the_peer() {
    let mut state = cip_state_recovering(
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies_of(NODE),
        prompt(),
    );
    cip_install(&mut state, EPOCH, snapshot_with([]));
    link(&mut state, &topic_t(), 1);
    state.selected.insert((topic_t(), id(1)));
    another_gap(&mut state, 2);
    let effects = at(&mut state, 1);
    assert_eq!(head_asks(&effects).len(), 1);
    let (peer, request) = the_ask(&effects);
    assert_eq!(status(&state).outstanding_requests, 2);

    let effects = respond(&mut state, peer, busy(&request));

    assert!(effects.is_empty());
    assert_eq!(status(&state).outstanding_requests, 0);
    let effects = at(&mut state, 2);
    assert_eq!((head_asks(&effects).len(), asked(&effects)), (0, vec![]));
    let effects = at(&mut state, 3);
    assert_eq!((head_asks(&effects).len(), asked(&effects)), (1, vec![1]));
}

// ---- any pattern of peers --------------------------------------------------

/// What a peer that does not hold the range does with a request.
#[derive(Clone, Copy, Debug)]
enum Manner {
    Silent,
    Empty,
    Busy,
}

fn manner() -> impl Strategy<Value = Manner> {
    prop_oneof![
        Just(Manner::Silent),
        Just(Manner::Empty),
        Just(Manner::Busy)
    ]
}

/// What a peer does with a request beside a peer that holds the range:
/// one of the three things above, or it hands over one message of those
/// asked for, the highest or the lowest.
#[derive(Clone, Copy, Debug)]
enum Dripping {
    Drop { highest: bool },
    Other(Manner),
}

/// The streams of the nodes 4 and 5 from sequence number 0, 151
/// messages each: the last of each reveals a range of 150 positions.
/// Signed once for all the cases of a property.
fn two_streams() -> &'static (Vec<SignedMessage>, Vec<SignedMessage>) {
    static STREAMS: std::sync::OnceLock<(Vec<SignedMessage>, Vec<SignedMessage>)> =
        std::sync::OnceLock::new();
    STREAMS.get_or_init(|| (chained(4, 151), chained(5, 151)))
}

/// The streams of the nodes 6 and 7 from sequence number 0, 160
/// messages each: every other one reveals a gap of one position below
/// it. Signed once for all the cases of a property.
fn crowd_streams() -> &'static [Vec<SignedMessage>; 2] {
    static STREAMS: std::sync::OnceLock<[Vec<SignedMessage>; 2]> = std::sync::OnceLock::new();
    STREAMS.get_or_init(|| [chained(6, 160), chained(7, 160)])
}

fn dripping() -> impl Strategy<Value = Dripping> {
    prop_oneof![
        2 => any::<bool>().prop_map(|highest| Dripping::Drop { highest }),
        3 => manner().prop_map(Dripping::Other),
    ]
}

/// The node asks for the positions below `missing` of the stream of node
/// 4, which node `honest_peer` holds. It answers for them as a node
/// does; or, with `shares`, at once with the highest of the messages
/// asked for, as many as its response has room for: `shares` has that
/// number for its answers in turn, the pattern repeated.
/// The other peers answer as `manners` say, each its requests in turn,
/// the pattern repeated. Returns the first slot of the epoch by which
/// the range is filled, if it is within `slots`.
fn filled_within(
    linked: &[u16],
    honest_peer: u16,
    revealed_by: Option<u16>,
    missing: u64,
    shares: &[u64],
    manners: &BTreeMap<u16, Vec<Manner>>,
    slots: u64,
) -> Option<u64> {
    let chain = chained(4, missing + 1);
    let mut state = seeker(paced(2, 3, 8), linked);
    // Another node than itself delivered the honest peer what it holds.
    let source = if honest_peer == 5 { 6 } else { 5 };
    let mut serving = holder(honest_peer, &[source, NODE], &chain);
    match revealed_by {
        Some(peer) => bring(&mut state, peer, &chain[chain.len() - 1]),
        None => reveal(&mut state, &chain[chain.len() - 1]),
    };
    let mut turns: BTreeMap<u16, usize> = BTreeMap::new();
    let mut answers = 0;
    for slot in 1..=slots {
        apply(&mut serving, tick(START + slot));
        let mut queue = range_asks(&at(&mut state, slot));
        while let Some((peer, request)) = queue.pop() {
            let response = if peer == honest_peer && !shares.is_empty() {
                let most = shares[answers % shares.len()];
                answers += 1;
                Some(share_of(&request, &chain, most))
            } else if peer == honest_peer {
                let answers = apply(
                    &mut serving,
                    Event::MessageReceived {
                        from: id(NODE),
                        message: Message::Recovery(RecoveryMessage::RangeRequest(request)),
                    },
                );
                answers.into_iter().find_map(|effect| match effect {
                    Effect::Send {
                        message: Message::Recovery(RecoveryMessage::RangeResponse(response)),
                        ..
                    } => Some(response),
                    _ => None,
                })
            } else {
                let pattern = &manners[&peer];
                let turn = turns.entry(peer).or_insert(0);
                let manner = pattern[*turn % pattern.len()];
                *turn += 1;
                match manner {
                    Manner::Silent => None,
                    Manner::Empty => Some(empty(&request)),
                    Manner::Busy => Some(busy(&request)),
                }
            };
            if let Some(response) = response {
                queue.extend(range_asks(&respond(&mut state, peer, response)));
            }
        }
        if gaps(&state, 4).is_empty() {
            return Some(slot);
        }
    }
    None
}

/// How many answers fill `missing` positions that are asked for from the
/// highest down, sixty-four at the most at once, if the answers bring
/// as many messages as `shares` says in turn, the pattern repeated. One
/// if `shares` is empty, which stands for a peer that answers as a node
/// does: the bound of the property then allows for no request that ran
/// out between its answers.
fn answers_for(missing: u64, shares: &[u64]) -> u64 {
    if shares.is_empty() {
        return 1;
    }
    let (mut left, mut answers) = (missing, 0);
    for most in shares.iter().cycle() {
        if left == 0 {
            break;
        }
        left -= left.min(MAX_RANGE_LEN).min(*most);
        answers += 1;
    }
    answers
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // With one honest linked peer that holds the range, and the others
    // silent, empty or busy in any pattern, the range is filled within a
    // number of ticks that the settings bound: every other peer is asked
    // once at the most before the turn comes to the honest one, a silent
    // one costs the time of a request, and a pass of three that brought
    // nothing costs its rest. Whichever of the peers is the honest one,
    // and so wherever its turn comes in the order of the keys; whoever
    // revealed the gap; and whatever the length of the range.
    //
    // And whether the honest peer answers with all that is asked or
    // with a part, the few messages a response of it has room for, or
    // with the one for some requests and the other for others. Then
    // the request after a row of its parts goes to another peer, and
    // one that is silent costs the time of a request once more. The
    // rows are two parts long, then four, then six, each two longer
    // after a request that ran out, and an answer of the peer that
    // brings all that was asked leaves them so: `n` such requests come
    // before the answer numbered `(n + 1) * (n + 2)` and not before an
    // earlier.
    #[test]
    fn with_one_honest_peer_the_range_is_filled_within_a_bounded_number_of_ticks(
        // Node 4 is the publisher and is not linked.
        linked in proptest::sample::subsequence(vec![1_u16, 2, 3, 5, 6, 7], 1..=6),
        honest_at in 0_usize..6,
        revealed_at in proptest::option::of(0_usize..6),
        // Short for the most part, and now and then longer than one
        // request may name.
        missing in prop_oneof![3 => 1_u64..12, 1 => 60_u64..70],
        // As a node answers; or so many messages for each answer in
        // turn, where sixty-four are all that a request may name.
        shares in prop_oneof![
            Just(Vec::new()),
            proptest::collection::vec(prop_oneof![3 => 1_u64..=8, 1 => Just(MAX_RANGE_LEN)], 1..4),
        ],
        patterns in proptest::collection::vec(proptest::collection::vec(manner(), 1..4), 5),
    ) {
        let honest_peer = linked[honest_at % linked.len()];
        let revealed_by = revealed_at.map(|at| linked[at % linked.len()]);
        let manners: BTreeMap<u16, Vec<Manner>> = linked
            .iter()
            .copied()
            .filter(|peer| *peer != honest_peer)
            .zip(patterns)
            .collect();
        // Five other peers at two ticks each, two passes that rest three
        // ticks each, the tick of the first request and one to spare.
        let reached = 5 * 2 + 2 * 3 + 2;
        // The requests that run out between the answers of a peer that
        // answers in parts, at two ticks each.
        let answers = answers_for(missing, &shares);
        let ran_out = (0..answers)
            .find(|n| (n + 1) * (n + 2) >= answers)
            .expect("fewer than there are answers");
        let bound = reached + 2 * ran_out;

        let filled = filled_within(
            &linked,
            honest_peer,
            revealed_by,
            missing,
            &shares,
            &manners,
            bound,
        );

        prop_assert!(filled.is_some(), "not filled within {bound} ticks");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // One linked peer holds a range of 150 positions. Each of the others
    // does one of five things with a request, in any pattern: it does
    // not answer, holds nothing, is busy, or hands over one message a
    // slot later, the highest asked for or the lowest. A peer that
    // hands a range over so brings a message with every answer, and
    // would have the range to itself for 150 slots. The peer that holds
    // the range is asked for it within a number of slots that the count
    // of the other peers bounds; that its answers fill the range in the
    // slot they come in is held by the tests with one such peer.
    // Whichever peer holds it; whoever revealed it; and whether or not
    // a second range is missing on the topic, of the stream of node 5,
    // which only those hold that hand it over, and whose requests move
    // the turns of the topic. And whether or not the peer that holds
    // the range is kept at its limit of requests: before every tick a
    // message of each of the streams of the nodes 6 and 7 comes through
    // it and reveals a gap of one position, which it is asked for at
    // the tick and fills at the end of the slot, so it has no room for
    // a request while the answers of the other peers come.
    //
    // The bound, for `m` other peers. The range goes by the turns to
    // each of them once at the most before it goes to the peer that
    // holds it. Before each such request, and before the last, the
    // peer asked first has a row of answers at a slot each: two, and
    // two more for each request before it that came back late, so
    // `(m + 1) * (m + 2)` in all at the most. A row can end with a
    // request that runs out, and a request by the turns can run out:
    // two slots each. Two passes of three rest three slots each, and
    // the first slot and one to spare.
    #[test]
    fn beside_peers_that_hand_a_range_over_a_message_at_a_time_its_holder_is_asked_within_a_bound(
        // Node 4 is the publisher and is not linked.
        linked in proptest::sample::subsequence(vec![1_u16, 2, 3, 5, 6, 7], 1..=6),
        holder_at in 0_usize..6,
        revealed_at in proptest::option::of(0_usize..6),
        // Whether a range of node 5's stream is missing too, and who
        // revealed it.
        second in proptest::option::of(proptest::option::of(0_usize..6)),
        crowded in any::<bool>(),
        patterns in proptest::collection::vec(proptest::collection::vec(dripping(), 1..4), 5),
    ) {
        let (held, kept) = two_streams();
        let crowd = crowd_streams();
        let missing = u64::try_from(held.len() - 1).expect("a short chain");
        let pick = |at: usize| linked[at % linked.len()];
        let holder = pick(holder_at);
        let manners: BTreeMap<u16, Vec<Dripping>> = linked
            .iter()
            .copied()
            .filter(|peer| *peer != holder)
            .zip(patterns)
            .collect();
        let others = u64::try_from(manners.len()).expect("five at the most");
        let bound = (others + 1) * (others + 2) + 2 * (others + 1) + 2 * others + 2 * 3 + 2;
        prop_assert!(bound < missing);

        let mut state = seeker(paced(2, 3, 8), &linked);
        match revealed_at {
            Some(at) => bring(&mut state, pick(at), &held[held.len() - 1]),
            None => reveal(&mut state, &held[held.len() - 1]),
        };
        match second {
            Some(Some(at)) => bring(&mut state, pick(at), &kept[kept.len() - 1]),
            Some(None) => reveal(&mut state, &kept[kept.len() - 1]),
            None => Vec::new(),
        };
        let mut turns: BTreeMap<u16, usize> = BTreeMap::new();
        let reached = std::cell::Cell::new(false);
        let mut before = |state: &mut NodeState, slot: u64| {
            if crowded {
                let above = usize::try_from(2 * slot - 1).expect("a short chain");
                for chain in crowd {
                    bring(state, holder, &chain[above]);
                }
            }
        };
        let mut script = |peer: u16, request: &RangeRequest| {
            // A gap the holder revealed: it fills it, at the end of the
            // slot, and nobody else holds it.
            let revealed = [6, 7].iter().position(|node| is_about(request, *node));
            if let Some(chain) = revealed.map(|at| &crowd[at]) {
                return if peer == holder {
                    Reply::AtTheEndOfTheSlot(honest(request, chain))
                } else {
                    Reply::AtOnce(empty(request))
                };
            }
            let chain = if is_about(request, 4) { held } else { kept };
            if peer == holder && is_about(request, 4) {
                reached.set(true);
                return Reply::Never;
            }
            if peer == holder {
                return Reply::AtOnce(empty(request));
            }
            let pattern = &manners[&peer];
            let turn = turns.entry(peer).or_insert(0);
            let manner = pattern[*turn % pattern.len()];
            *turn += 1;
            match manner {
                Dripping::Drop { highest } => Reply::ASlotLater(drop_of(request, chain, highest)),
                Dripping::Other(Manner::Silent) => Reply::Never,
                Dripping::Other(Manner::Empty) => Reply::AtOnce(empty(request)),
                Dripping::Other(Manner::Busy) => Reply::AtOnce(busy(request)),
            }
        };
        let asked = |_: &NodeState| reached.get();

        let (slot, _) =
            among_scripted_after(&mut state, bound, &mut before, &mut script, &asked);

        prop_assert!(slot.is_some(), "not asked within {bound} slots");
    }
}

// The bound of the property is not slack that hides a node which never
// comes back to a peer: with the honest peer last in turn behind five
// silent ones, the range is filled, and not before the silent ones had
// their time.
#[test]
fn the_honest_peer_is_reached_behind_five_silent_ones() {
    let others = [1_u16, 2, 3, 5, 6];
    let mut all = others.to_vec();
    all.push(7);
    let order = ring(&all);
    // The honest peer is the last in the order of the keys.
    let honest_peer = *order.last().expect("six peers");
    let silent: Vec<u16> = order[..5].to_vec();
    let manners: BTreeMap<u16, Vec<Manner>> = silent
        .iter()
        .map(|peer| (*peer, vec![Manner::Silent]))
        .collect();
    // The fixture's honest peer is node 7 or another: the stream is node
    // 4's either way, and node 4 is not linked.
    let filled = filled_within(&all, honest_peer, None, 100, &[], &manners, 18)
        .expect("filled within the bound");
    assert!(filled > 10, "five requests ran out first: slot {filled}");

    // And with an honest peer that answers with one message at a time:
    // sixty-five answers, between which seven requests may run out at
    // two ticks each.
    let bound = 18 + 2 * 7;
    let filled = filled_within(&all, honest_peer, None, 65, &[1], &manners, bound)
        .expect("filled within the bound");
    assert!(
        filled > 18,
        "requests ran out between its answers: slot {filled}"
    );
}
