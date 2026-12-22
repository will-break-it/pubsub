//! What bounds what a peer, or a stranger, may make a node do: who is
//! answered at all, how many handshakes are under way and which gives
//! way when there are too many, how often a source and an identity come,
//! who is left alone after a violation, what a peer may send in a given
//! time, how a silent peer is noticed, and the pace of the recovery
//! exchange. How many sessions a node holds is in `room.rs`.
//!
//! Each bound is tried at its value and one past it. As everywhere in
//! these tests the clock is the runtime's and stands still unless a test
//! waits on it.

use super::*;

// --- Who is answered ---------------------------------------------------

// A registered peer with which a session has no use to the node is not
// answered: not a byte, no session, and the handshake is counted as one
// that failed. The node's answer is asked each time: once a session with
// the same peer has a use, its next Hello is answered.
#[tokio::test(start_paused = true)]
async fn a_registered_but_inadmissible_peer_is_refused() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let answers = Answers::admitting([2]);
    a.answers(&answers);

    let (_, stranger) = hello(3, 1);
    assert_eq!(answer_to(&world, &stranger).await, Vec::<u8>::new());
    assert_eq!(a.stats().handshakes_failed_inbound, 1);
    assert_eq!(a.stats().sessions_established, 0);
    assert!(a.connected().is_empty());

    // The peer a session has a use with is answered.
    let _session = world.session_as(2, 1).await;
    assert_eq!(a.connected(), [identity(2)]);

    answers.admit(3);
    let _session = world.session_as(3, 1).await;
    assert_eq!(a.connected().len(), 2);
    assert_eq!(a.stats().handshakes_failed_inbound, 1);
}

// Before the node has given its answers, as while it starts, registration
// is all that is asked of a peer.
#[tokio::test(start_paused = true)]
async fn before_the_node_gives_its_answers_a_registered_peer_is_answered() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let _session = world.session_as(2, 1).await;
    assert_eq!(a.connected(), [identity(2)]);
}

// --- The handshakes under way ------------------------------------------

/// Whether the node closed its side of `stream` and wrote nothing more on
/// it. Asked when the node has had its turn: a stream it left open has
/// nothing to read and is not closed.
pub(super) async fn is_closed(stream: &mut DuplexStream) -> bool {
    settle().await;
    let mut byte = [0; 1];
    matches!(
        timeout(Duration::ZERO, stream.read(&mut byte)).await,
        Ok(Ok(0))
    )
}

// With as many handshakes under way as there may be, the next connection
// is not refused: the one that has been in its handshake longest is
// closed for it, and it proceeds to a session. One short of that many,
// nobody is closed. A session holds no place, and a handshake that ended
// has given its place back.
#[tokio::test(start_paused = true)]
async fn a_full_table_of_handshakes_evicts_the_oldest_and_the_newest_proceeds() {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.limits.max_pending_inbound = 3);
    world.registry.set(2, Vec::new());
    let mut first = world.open_to(1).await;
    let mut second = world.open_to(1).await;
    let mut third = world.open_to(1).await;
    for stream in [&mut first, &mut second, &mut third] {
        assert!(!is_closed(stream).await, "room for three");
    }
    assert_eq!(a.stats().handshakes_evicted_inbound, 0);

    let fourth = world.open_to(1).await;
    assert!(is_closed(&mut first).await, "the oldest");
    assert!(!is_closed(&mut second).await);
    assert!(!is_closed(&mut third).await);
    let stats = a.stats();
    assert_eq!(stats.handshakes_evicted_inbound, 1);
    assert_eq!(stats.handshakes_refused_inbound, 0, "nobody was refused");
    assert_eq!(stats.handshakes_failed_inbound, 1, "the one evicted");

    // The newest proceeds: its handshake completes, and the session it
    // gives holds no place.
    let _session = world.handshake_over(fourth, 2, 1).await;
    until("the node holds the session", || {
        a.connected() == [identity(2)]
    })
    .await;
    let _fifth = world.open_to(1).await;
    assert!(
        !is_closed(&mut second).await,
        "the session's place was free"
    );
    let _sixth = world.open_to(1).await;
    assert!(is_closed(&mut second).await, "the oldest again");
    assert!(!is_closed(&mut third).await);
    assert_eq!(a.stats().handshakes_evicted_inbound, 2);

    // The places come back as the handshakes run out of time.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let mut late = world.open_to(1).await;
    assert!(!is_closed(&mut late).await);
    assert_eq!(a.stats().handshakes_evicted_inbound, 2);
}

/// Opens a connection to node 1 from `from`, writes the Hello of node `n`
/// on it and reads the node's Reply: a handshake under way that claims
/// the identity of node `n`, and has proven nothing.
async fn claiming(world: &World, from: SocketAddr, n: u8) -> DuplexStream {
    let mut stream = world.open_from(from, 1).await;
    stream.write_all(&hello(n, 1).1).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(stream.read_exact(&mut reply))
        .await
        .expect("answered");
    stream
}

// Of the connections of one source that claim one identity, two are
// answered at once. The Hello of a third closes the oldest of the three,
// and the third is answered and can complete its handshake. A connection
// that claims another identity is left alone.
#[tokio::test(start_paused = true)]
async fn a_third_hello_for_one_identity_evicts_the_oldest_of_the_three() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let source = world.stranger();

    let mut other = claiming(&world, source, 3).await;
    let mut claims = Vec::new();
    for _ in 0..2 {
        claims.push(claiming(&world, source, 2).await);
    }
    for stream in &mut claims {
        assert!(!is_closed(stream).await, "two at once");
    }
    assert_eq!(a.stats().handshakes_evicted_inbound, 0);

    let third = world.open_from(source, 1).await;
    let _session = world.handshake_over(third, 2, 1).await;
    until("the node holds the session", || {
        a.connected() == [identity(2)]
    })
    .await;
    assert!(is_closed(&mut claims[0]).await, "the oldest of the three");
    assert!(!is_closed(&mut claims[1]).await);
    assert!(!is_closed(&mut other).await, "it claims another identity");
    assert_eq!(a.stats().handshakes_evicted_inbound, 1);
}

// A Hello proves nothing, and anyone who saw one can send it again: the
// Hellos that name a peer, from wherever else they come and however
// many, do not close the handshake that peer has under way. Its Finish
// arrives after them and gives the session.
#[tokio::test(start_paused = true)]
async fn hellos_that_name_a_peer_from_elsewhere_do_not_close_its_handshake() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());

    // The peer has written its Hello and read the Reply.
    let (initiator, hello) = hello(2, 1);
    let mut honest = world.open_to(1).await;
    honest.write_all(&hello).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(honest.read_exact(&mut reply))
        .await
        .expect("answered");

    // The same 129 bytes again, from six other addresses.
    let mut replayed = Vec::new();
    for _ in 0..6 {
        let mut stream = world.open_to(1).await;
        stream.write_all(&hello).await.expect("written");
        let mut answer = [0; REPLY_LEN];
        within(stream.read_exact(&mut answer))
            .await
            .expect("answered");
        replayed.push(stream);
    }
    assert!(!is_closed(&mut honest).await, "left alone");
    assert_eq!(a.stats().handshakes_evicted_inbound, 0);

    let (finish, _keys) = initiator
        .on_reply(&reply, signer(2).as_ref(), &Ed25519Verifier)
        .expect("the node's reply verifies");
    honest.write_all(&finish).await.expect("written");
    until("the node holds the session", || {
        a.connected() == [identity(2)]
    })
    .await;
    assert_eq!(a.stats().sessions_established, 1);
    for stream in &mut replayed {
        assert!(!is_closed(stream).await, "each waits out its own time");
    }
}

// One source has four connections in their handshake at once. A fifth is
// closed at once and evicts nobody; a connection from another source has
// its place.
#[tokio::test(start_paused = true)]
async fn a_source_has_four_handshakes_at_once_and_a_fifth_is_closed() {
    let world = World::new();
    let a = world.start(1);
    let source = world.stranger();
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(world.open_from(source, 1).await);
    }
    for stream in &mut held {
        assert!(!is_closed(stream).await, "four at once");
    }
    assert_eq!(a.stats().handshakes_refused_inbound, 0);

    // The same address at another port is the same source.
    let mut again = source;
    again.set_port(source.port() + 1);
    let mut fifth = world.open_from(again, 1).await;
    assert!(is_closed(&mut fifth).await);
    assert_eq!(a.stats().handshakes_refused_inbound, 1);
    assert_eq!(a.stats().handshakes_evicted_inbound, 0);
    for stream in &mut held {
        assert!(!is_closed(stream).await, "nobody made room for it");
    }
    let mut elsewhere = world.open_to(1).await;
    assert!(!is_closed(&mut elsewhere).await);
}

// One source opens sixteen connections in a burst and two more a second:
// the seventeenth at once is closed where it is accepted, and half a
// second later the next is taken.
#[tokio::test(start_paused = true)]
async fn a_source_opens_sixteen_connections_at_once_and_two_more_a_second() {
    let world = World::new();
    let a = world.start(1);
    let source = world.stranger();
    for n in 1..=16 {
        // Closed by the test at once: its place is free for the next.
        drop(world.open_from(source, 1).await);
        until("the handshake is given up", || {
            a.stats().handshakes_failed_inbound == n
        })
        .await;
    }
    assert_eq!(a.stats().handshakes_refused_inbound, 0);
    let mut one_more = world.open_from(source, 1).await;
    assert!(is_closed(&mut one_more).await);
    assert_eq!(a.stats().handshakes_refused_inbound, 1);
    assert_eq!(a.stats().handshakes_failed_inbound, 16);

    tokio::time::sleep(ms(499)).await;
    let mut too_soon = world.open_from(source, 1).await;
    assert!(is_closed(&mut too_soon).await);
    tokio::time::sleep(ms(1)).await;
    let mut in_time = world.open_from(source, 1).await;
    assert!(!is_closed(&mut in_time).await);
    assert_eq!(a.stats().handshakes_refused_inbound, 2);
    // Another source is not held to what this one did.
    let mut elsewhere = world.open_to(1).await;
    assert!(!is_closed(&mut elsewhere).await);
}

// An identity opens so many sessions in a time: here two at once and one
// more a second. A handshake it completes beyond that gives no session
// and is closed without a word; another identity is not held to it.
#[tokio::test(start_paused = true)]
async fn an_identity_opens_so_many_sessions_in_a_time() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        settings.limits.session_rate_per_identity = Rate::per_second(2, 1);
    });
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let _first = world.session_as(2, 1).await;
    let _second = world.session_as(2, 1).await;
    assert_eq!(a.stats().sessions_established, 2);

    let stream = world.open_to(1).await;
    let mut third = world.handshake_over(stream, 2, 1).await;
    assert_eq!(third.rest().await, Vec::<u8>::new(), "not a word");
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_established, stats.sessions_refused_rate),
        (2, 1)
    );
    assert_eq!(a.connected(), [identity(2)], "the session held is left");
    assert_eq!(a.seen(), [Seen::Ended(identity(2))], "the first, replaced");

    let _other = world.session_as(3, 1).await;
    tokio::time::sleep(ms(999)).await;
    let stream = world.open_to(1).await;
    let mut too_soon = world.handshake_over(stream, 2, 1).await;
    assert_eq!(too_soon.rest().await, Vec::<u8>::new());
    tokio::time::sleep(ms(1)).await;
    let _fourth = world.session_as(2, 1).await;
    assert_eq!(a.stats().sessions_refused_rate, 2);
}

/// Opens a connection to node 1 that claims to be node `claimed` and
/// finishes the handshake with the signature of node `by`: a claim that
/// is not proven. Returns when the node has given the handshake up.
async fn claim_unproven(world: &World, a: &Node, claimed: u8, by: u8) {
    use crate::network::tcp::session::{signature_preimage, transcript, Role};

    let before = a.stats().handshakes_failed_inbound;
    let mut stream = world.open_to(1).await;
    let (_, claim) = hello(claimed, 1);
    stream.write_all(&claim).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(stream.read_exact(&mut reply))
        .await
        .expect("a Reply");
    let own = Hello::decode(&claim).expect("a Hello");
    let transcript = transcript(&own, reply[..32].try_into().expect("32"));
    let preimage = signature_preimage(&transcript, Role::Initiator);
    let forged = signer(by).sign(&preimage);
    stream.write_all(forged.as_bytes()).await.expect("written");
    assert_eq!(rest_of(&mut stream).await, Vec::<u8>::new());
    until("the handshake is given up", || {
        a.stats().handshakes_failed_inbound == before + 1
    })
    .await;
}

// What an identity may open in a time is counted when the identity has
// proven itself, and not before. Connections that claim it and cannot
// prove it, however many, use up nothing of it: the peer whose identity
// it is opens its sessions as if they had not been.
#[tokio::test(start_paused = true)]
async fn a_claim_that_is_not_proven_uses_up_nothing_of_what_the_identity_may_open() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.session_rate_per_identity = Rate::per_second(2, 1);
    });
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    for _ in 0..3 {
        claim_unproven(&world, &a, 2, 3).await;
    }
    assert_eq!(a.stats().sessions_refused_rate, 0);

    let _first = world.session_as(2, 1).await;
    let mut second = world.session_as(2, 1).await;
    let said = published(2, 0, b"held");
    second.send_message(&said).await;
    let mut a = a;
    assert_eq!(a.seen(), [Seen::Ended(identity(2))], "the first, replaced");
    assert_eq!(a.next().await, (identity(2), said));
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_established, stats.sessions_refused_rate),
        (2, 0)
    );
}

// --- After a violation -------------------------------------------------

// A peer that wrote something malformed under its own key is left alone
// for a minute: its Hello is not answered, from wherever it comes;
// nothing is sent to it and no dial to it is started; and no connection
// from where its connection came is taken, whoever it claims to be. A
// millisecond before the minute is over that still holds, and at the
// minute the peer is answered again.
#[tokio::test(start_paused = true)]
async fn a_peer_is_left_alone_for_a_minute_after_a_violation() {
    let world = World::new();
    let mut a = world.start(1);
    // The peer says it is where nobody listens: a dial to it would fail,
    // and be counted.
    world.registry.set(2, vec![endpoint(addr(2))]);
    world.registry.set(3, Vec::new());
    let source = world.stranger();
    let mut raw = world.session_from(source, 2, 1).await;
    raw.send(&[0xff]).await;
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Violation).to_vec())
    );
    assert_eq!(a.next_ended().await, identity(2));
    let violated = Instant::now();
    assert_eq!(a.stats().cooloffs_started, 1);

    let unanswered = |a: &Node| a.stats().handshakes_failed_inbound;
    assert_eq!(answer_to(&world, &hello(2, 1).1).await, Vec::<u8>::new());
    assert_eq!(unanswered(&a), 1, "from another address");
    let mut same_source = world.open_from(source, 1).await;
    assert!(is_closed(&mut same_source).await, "whoever it would claim");
    assert_eq!(a.stats().handshakes_refused_inbound, 1);
    let _other = world.session_as(3, 1).await;

    a.send(&identity(2), &link_message(1, 2)).await;
    settle().await;
    let stats = a.stats();
    assert_eq!((stats.dropped_outbound_cooloff, stats.dials_failed), (1, 0));
    assert_eq!(world.held_by(1), 1, "no dial was started");

    tokio::time::sleep_until(violated + ms(59_999)).await;
    assert_eq!(answer_to(&world, &hello(2, 1).1).await, Vec::<u8>::new());
    let mut same_source = world.open_from(source, 1).await;
    assert!(is_closed(&mut same_source).await);
    tokio::time::sleep_until(violated + Duration::from_secs(60)).await;
    let _again = world.session_from(source, 2, 1).await;
    assert!(a.connected().contains(&identity(2)));
    assert_eq!(a.stats().cooloffs_started, 1);
}

// A peer the node's state reports is left alone as well; one whose frame
// failed its tag is not, since anyone on the path can cause that.
#[tokio::test(start_paused = true)]
async fn a_reported_peer_is_left_alone_and_a_bad_tag_is_held_against_nobody() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut raw = world.session_as(3, 1).await;
    let mut frame = raw.sealed(&ping_payload(1));
    *frame.last_mut().expect("a tag") ^= 1;
    raw.write(&frame).await;
    assert_eq!(a.next_ended().await, identity(3));
    assert_eq!((a.stats().tag_failures, a.stats().cooloffs_started), (1, 0));
    let _again = world.session_as(3, 1).await;

    let source = world.stranger();
    let mut raw = world.session_from(source, 2, 1).await;
    a.sender().report_violation(&identity(2));
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Violation).to_vec())
    );
    assert_eq!(a.stats().cooloffs_started, 1);
    assert_eq!(answer_to(&world, &hello(2, 1).1).await, Vec::<u8>::new());
    // Where its session came from is left alone with it, whoever the
    // next connection from there would claim to be.
    let mut same_source = world.open_from(source, 1).await;
    assert!(is_closed(&mut same_source).await);
    assert_eq!(a.stats().handshakes_refused_inbound, 1);
    // A report of a peer the node holds no session with counts the same.
    world.registry.set(4, Vec::new());
    a.sender().report_violation(&identity(4));
    assert_eq!(answer_to(&world, &hello(4, 1).1).await, Vec::<u8>::new());
    assert_eq!(a.stats().cooloffs_started, 2);
}

// --- What a peer may send in a given time ------------------------------

/// A message of a kind nobody defined, as the payload of a frame:
/// `[99, h'00']`.
fn of_no_known_kind() -> Vec<u8> {
    protocol_payload(&[0x82, 0x18, 0x63, 0x41, 0x00])
}

/// Has node 2 send `messages` at once, on a session with a node whose
/// settings are `tweak`ed, and says how long after that the node had each
/// of them: all of them, in the order sent.
async fn arrivals(
    tweak: impl FnOnce(&mut Settings),
    messages: &[Message],
) -> (Vec<Duration>, TransportStats) {
    let world = World::new();
    let mut a = world.start_with(1, tweak);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let started = Instant::now();
    for message in messages {
        raw.send_message(message).await;
    }
    let mut at = Vec::new();
    for message in messages {
        assert_eq!(a.next().await, (identity(2), message.clone()));
        at.push(started.elapsed());
    }
    assert_eq!(a.stats().sessions_closed, 0, "nothing ends the session");
    (at, a.stats())
}

pub(super) fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

// The link messages of a peer pass at once up to their burst, and one
// beyond it waits for as long as the rate says: it is delayed and not
// dropped, and what the peer sent after it waits behind it, in order. A
// published message is not counted among them.
#[tokio::test(start_paused = true)]
async fn link_messages_beyond_their_burst_wait_and_arrive_in_order() {
    let (request, over) = (link_message(2, 1), terminated(2, 1));
    let sent = [
        request.clone(),
        over.clone(),
        published(2, 0, b"among them"),
        request.clone(),
        over,
        request,
        published(2, 1, b"behind them"),
    ];
    let (at, stats) = arrivals(
        |settings| settings.limits.control_in = Rate::per_second(3, 2),
        &sent,
    )
    .await;
    assert_eq!(
        at,
        [ms(0), ms(0), ms(0), ms(0), ms(500), ms(1_000), ms(1_000)]
    );
    assert_eq!(stats.frames_delayed_inbound, 2);
    assert_eq!(stats.frames_in, 7);
}

// The published messages of a peer are bounded in number.
#[tokio::test(start_paused = true)]
async fn published_messages_beyond_their_burst_wait() {
    let sent: Vec<Message> = (0..4).map(|n| published(2, n, b"a payload")).collect();
    let (at, stats) = arrivals(
        |settings| settings.limits.data_in_frames = Rate::per_second(2, 4),
        &sent,
    )
    .await;
    assert_eq!(at, [ms(0), ms(0), ms(250), ms(500)]);
    assert_eq!(stats.frames_delayed_inbound, 2);
}

// And in bytes: with room for exactly two at once, two pass and the third
// waits for its bytes; with room for a byte less, the second waits.
#[tokio::test(start_paused = true)]
async fn the_bytes_of_published_messages_are_bounded_too() {
    let sent: Vec<Message> = (0..3).map(|n| published(2, n, &[0x44; 300])).collect();
    let len = u64::try_from(payload_of(&sent[0]).len()).expect("small");
    let (at, _) = arrivals(
        |settings| settings.limits.data_in_bytes = Rate::per_second(2 * len, len),
        &sent,
    )
    .await;
    assert_eq!(at, [ms(0), ms(0), ms(1_000)]);

    let (at, stats) = arrivals(
        |settings| settings.limits.data_in_bytes = Rate::per_second(2 * len - 1, len),
        &sent[..2],
    )
    .await;
    assert_eq!(at[0], ms(0));
    assert!(at[1] > ms(0) && at[1] <= ms(1_000), "{:?}", at[1]);
    assert_eq!(stats.frames_delayed_inbound, 1);
}

// The node says what topics the session carries, and the bounds follow:
// what is held up without topics passes at once with them.
#[tokio::test(start_paused = true)]
async fn a_session_that_carries_more_topics_may_bring_more() {
    let sent: Vec<Message> = (0..4).map(|n| published(2, n, &[0x44; 300])).collect();
    for (flow, delayed) in [
        (None, true),
        (
            Some(SessionFlow {
                rate: 262_144,
                burst: 1_048_576,
            }),
            false,
        ),
    ] {
        let world = World::new();
        let mut a = world.start_with(1, |settings| {
            settings.limits.data_in_frames = Rate::per_second(2, 1);
            settings.limits.data_in_bytes = Rate::per_second(1_000, 500);
        });
        let answers = Answers::admitting([2]);
        *answers.flow.lock().expect("not poisoned") = flow;
        a.answers(&answers);
        world.registry.set(2, Vec::new());
        let mut raw = world.session_as(2, 1).await;
        for message in &sent {
            raw.send_message(message).await;
        }
        for _ in &sent {
            a.next().await;
        }
        assert_eq!(a.stats().frames_delayed_inbound > 0, delayed, "{flow:?}");
    }
}

// A message larger than the whole burst of bytes is not held for ever:
// it passes when the count is full, and empties it.
#[tokio::test(start_paused = true)]
async fn a_message_larger_than_the_burst_of_bytes_passes_when_the_count_is_full() {
    let sent: Vec<Message> = (0..2).map(|n| published(2, n, &[0x44; 300])).collect();
    let (at, _) = arrivals(
        |settings| settings.limits.data_in_bytes = Rate::per_second(100, 50),
        &sent,
    )
    .await;
    assert_eq!(at, [ms(0), ms(2_000)]);
}

// With the limits the transport has by default, a peer has two requests
// of the recovery exchange answered at once and the third a quarter of a
// second later: two outstanding with one peer is what a requester keeps.
#[tokio::test(start_paused = true)]
async fn two_requests_of_the_recovery_exchange_pass_at_once_and_the_third_waits() {
    let sent: Vec<Message> = (0..4).map(catch_up).collect();
    let (at, stats) = arrivals(|_| {}, &sent).await;
    assert_eq!(at, [ms(0), ms(0), ms(250), ms(500)]);
    assert_eq!(stats.frames_delayed_inbound, 2);
}

// A node asks no faster than that: what it still has to ask waits at the
// node and not in the peer's reader, which would read nothing else of the
// session meanwhile. A published message sent after the requests is there
// before the third.
#[tokio::test(start_paused = true)]
async fn what_a_node_asks_a_peer_for_holds_up_nothing_else_it_sends_it() {
    let world = World::new();
    let a = world.start(1);
    let mut b = world.start(2);
    let hello = published(1, 0, b"on a session");
    a.send(&identity(2), &hello).await;
    assert_eq!(b.next().await, (identity(1), hello));

    let started = Instant::now();
    let requests: Vec<Message> = (1..=4).map(catch_up).collect();
    for request in &requests {
        a.send(&identity(2), request).await;
    }
    settle().await;
    let alert = published(1, 1, b"behind the requests");
    a.send(&identity(2), &alert).await;
    let [first, second, third, fourth] = &requests[..] else {
        panic!("four requests");
    };
    for (expected, at) in [
        (first, 0),
        (second, 0),
        (&alert, 0),
        (third, 250),
        (fourth, 500),
    ] {
        assert_eq!(b.next().await, (identity(1), expected.clone()));
        assert_eq!(started.elapsed(), ms(at));
    }
    assert_eq!(b.stats().frames_delayed_inbound, 0);
}

// So with the answers, two at once, and with their bytes.
#[tokio::test(start_paused = true)]
async fn the_answers_of_the_recovery_exchange_are_bounded_in_number_and_in_bytes() {
    let sent: Vec<Message> = (0..3).map(caught_up).collect();
    let (at, _) = arrivals(|_| {}, &sent).await;
    // Sixteen a second: one more after a sixteenth of a second.
    assert_eq!(at, [ms(0), ms(0), ms(63)]);

    let len = u64::try_from(payload_of(&sent[0]).len()).expect("small");
    let (at, _) = arrivals(
        |settings| {
            settings.limits.recovery_response_in_frames = no_limit();
            settings.limits.recovery_response_in_bytes = Rate::per_second(2 * len, len);
        },
        &sent,
    )
    .await;
    assert_eq!(at, [ms(0), ms(0), ms(1_000)]);
}

// A request does not count as an answer, nor either as a published
// message or a link message: each class has its own count.
#[tokio::test(start_paused = true)]
async fn each_class_is_counted_apart() {
    let one = Rate::per_second(1, 1);
    let sent = [
        link_message(2, 1),
        published(2, 0, b"one"),
        catch_up(1),
        caught_up(1),
    ];
    let (at, stats) = arrivals(
        |settings| {
            settings.limits.control_in = one;
            settings.limits.data_in_frames = one;
            settings.limits.recovery_request_in = one;
            settings.limits.recovery_response_in_frames = one;
        },
        &sent,
    )
    .await;
    assert_eq!(at, [ms(0); 4]);
    assert_eq!(stats.frames_delayed_inbound, 0);
}

// A Ping and a Pong count as link messages do: a peer cannot send them
// without end either.
#[tokio::test(start_paused = true)]
async fn pings_and_pongs_count_as_link_messages() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        settings.limits.control_in = Rate::per_second(2, 2);
    });
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let started = Instant::now();
    raw.send(&pong_payload(1)).await;
    raw.send(&ping_payload(2)).await;
    let link = link_message(2, 1);
    raw.send_message(&link).await;
    assert_eq!(a.next().await, (identity(2), link));
    assert_eq!(started.elapsed(), ms(500));
    assert_eq!(a.stats().frames_delayed_inbound, 1);
}

// A message of a kind this code does not know is skipped, up to a count;
// one beyond it is a violation and ends the session as one. The count
// fills again with time.
#[tokio::test(start_paused = true)]
async fn messages_of_an_unknown_kind_are_skipped_up_to_a_count_and_then_a_violation() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        settings.limits.unknown_kind_in = Rate {
            burst: 3,
            refill: 3,
            per: Duration::from_secs(60),
        };
    });
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    for _ in 0..3 {
        raw.send(&of_no_known_kind()).await;
    }
    let after = published(2, 0, b"after them");
    raw.send_message(&after).await;
    assert_eq!(a.next().await, (identity(2), after));
    assert_eq!(
        (a.stats().unknown_kind_frames, a.stats().violations),
        (3, 0)
    );

    // A third of a minute brings one more, and no more than one.
    tokio::time::sleep(Duration::from_secs(20)).await;
    raw.send(&of_no_known_kind()).await;
    settle().await;
    assert_eq!(
        (a.stats().unknown_kind_frames, a.stats().violations),
        (4, 0)
    );
    assert_eq!(a.connected(), [identity(2)]);

    raw.send(&of_no_known_kind()).await;
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(
        (a.stats().unknown_kind_frames, a.stats().violations),
        (5, 1)
    );
    // The Ping the node wrote while the test waited, and then the reason.
    let mut written = Vec::new();
    while let Some(payload) = raw.next().await {
        written.push(payload);
    }
    assert_eq!(
        written.last(),
        Some(&close_payload(CloseReason::Violation).to_vec())
    );
}

// By default the count is 1,024 in a minute: so many are skipped, and the
// next ends the session.
#[tokio::test(start_paused = true)]
async fn by_default_a_thousand_and_twenty_four_unknown_kinds_are_skipped() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    for _ in 0..1_024 {
        raw.send(&of_no_known_kind()).await;
    }
    let after = published(2, 0, b"after them");
    raw.send_message(&after).await;
    assert_eq!(a.next().await, (identity(2), after));
    assert_eq!(a.stats().violations, 0);

    raw.send(&of_no_known_kind()).await;
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(a.stats().violations, 1);
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Violation).to_vec())
    );
}

// The bytes of a message of an unknown kind count as those of a published
// message, and it waits as one would.
#[tokio::test(start_paused = true)]
async fn the_bytes_of_an_unknown_kind_count_as_published_bytes() {
    let len = u64::try_from(of_no_known_kind().len()).expect("small");
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        settings.limits.data_in_bytes = Rate::per_second(2 * len, len);
    });
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let started = Instant::now();
    for _ in 0..3 {
        raw.send(&of_no_known_kind()).await;
    }
    // Larger than the burst: it passes when the count is full again, two
    // seconds after the third of the others took what the first second
    // brought.
    let after = published(2, 0, b"after them");
    raw.send_message(&after).await;
    assert_eq!(a.next().await, (identity(2), after));
    assert_eq!(started.elapsed(), ms(3_000));
    assert_eq!(a.stats().frames_delayed_inbound, 2);
    assert_eq!(a.stats().unknown_kind_frames, 3);
}

// --- A peer that says nothing ------------------------------------------

/// What the node wrote to `raw` until it closed its side, each payload.
async fn written_to(raw: &mut Raw) -> Vec<Vec<u8>> {
    let mut written = Vec::new();
    while let Some(payload) = raw.next().await {
        written.push(payload);
    }
    written
}

// A session on which the node has written nothing for twenty seconds
// writes a Ping, and not before. A frame the node writes meanwhile starts
// the time again.
#[tokio::test(start_paused = true)]
async fn a_session_that_wrote_nothing_for_twenty_seconds_writes_a_ping() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let started = Instant::now();
    assert_eq!(raw.next().await, Some(ping_payload(1).to_vec()));
    assert_eq!(started.elapsed(), Duration::from_secs(20));
    assert_eq!(a.stats().pings_sent, 1);

    // A millisecond before the next is due the node writes a message.
    tokio::time::sleep(ms(19_999)).await;
    assert_eq!(a.stats().pings_sent, 1);
    let out = published(1, 0, b"something to write");
    a.send(&identity(2), &out).await;
    assert_eq!(raw.next_message().await, out);
    let written = Instant::now();
    assert_eq!(raw.next().await, Some(ping_payload(2).to_vec()));
    assert_eq!(written.elapsed(), Duration::from_secs(20));
}

// A Ping is answered with a Pong that repeats its nonce: four at once,
// and then one in five seconds. A Ping beyond that is read and not
// answered, and nothing else comes of it.
#[tokio::test(start_paused = true)]
async fn a_ping_is_answered_and_pings_beyond_the_count_are_not() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    for nonce in 1..=5 {
        raw.send(&ping_payload(nonce)).await;
    }
    for nonce in 1..=4 {
        assert_eq!(raw.next().await, Some(pong_payload(nonce).to_vec()));
    }
    settle().await;
    assert_eq!(a.stats().pongs_sent, 4);

    // A millisecond short of five seconds: still none.
    tokio::time::sleep(ms(4_999)).await;
    raw.send(&ping_payload(6)).await;
    settle().await;
    assert_eq!(a.stats().pongs_sent, 4);
    tokio::time::sleep(ms(1)).await;
    raw.send(&ping_payload(7)).await;
    assert_eq!(raw.next().await, Some(pong_payload(7).to_vec()));
    assert_eq!(a.stats().pongs_sent, 5);
    assert_eq!((a.stats().violations, a.stats().sessions_closed), (0, 0));
}

// A peer of which no frame comes for a minute loses its session: the node
// says `Close(Timeout)`, and is told that the session ended. A
// millisecond before the minute the session is there.
#[tokio::test(start_paused = true)]
async fn a_peer_that_sends_nothing_for_a_minute_is_closed_with_close_timeout() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let started = Instant::now();

    tokio::time::sleep(ms(59_999)).await;
    settle().await;
    assert_eq!(a.stats().sessions_timed_out, 0);
    assert_eq!(a.connected(), [identity(2)]);

    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(started.elapsed(), Duration::from_secs(60));
    assert_eq!(a.stats().sessions_timed_out, 1);
    assert!(a.connected().is_empty());
    // The Pings that were not answered, and then the reason.
    let written = written_to(&mut raw).await;
    let (last, pings) = written.split_last().expect("something was written");
    assert_eq!(last, &close_payload(CloseReason::Timeout).to_vec());
    assert_eq!(pings, [ping_payload(1).to_vec(), ping_payload(2).to_vec()]);
    assert_eq!(a.stats().violations, 0, "silence is held against nobody");
}

// Any frame of the peer starts the minute again: a Pong, a Ping, a
// message of an unknown kind, a message for the node.
#[tokio::test(start_paused = true)]
async fn any_frame_of_the_peer_starts_the_minute_again() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let message = payload_of(&published(2, 0, b"something"));
    let frames = [
        pong_payload(1).to_vec(),
        ping_payload(1).to_vec(),
        of_no_known_kind(),
        message,
    ];
    for payload in frames {
        tokio::time::sleep(ms(59_999)).await;
        raw.send(&payload).await;
        settle().await;
    }
    assert_eq!(a.stats().sessions_closed, 0);
    let last = Instant::now();
    a.next().await;
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(last.elapsed(), Duration::from_secs(60));
    assert_eq!(a.stats().sessions_timed_out, 1);
}

// The time a frame waits for the node to have room for it is not the
// peer's silence: the minute counts only while the session waits for the
// peer.
#[tokio::test(start_paused = true)]
async fn the_time_a_frame_waits_for_the_node_is_not_the_peers_silence() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| settings.limits.inbound_window = 1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let (first, second) = (published(2, 0, b"first"), published(2, 1, b"second"));
    raw.send_message(&first).await;
    raw.send_message(&second).await;
    // The node has the first and does not apply it for five minutes: the
    // second waits for its place.
    assert_eq!(a.next_unapplied().await, (identity(2), first));
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(a.stats().sessions_closed, 0);
    assert_eq!(a.connected(), [identity(2)]);

    a.window().release_one();
    assert_eq!(a.next().await, (identity(2), second));
    let delivered = Instant::now();
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(delivered.elapsed(), Duration::from_secs(60));
}

// Two nodes with nothing to say to each other keep their session: one
// writes a Ping when it has written nothing for a while, the other
// answers, and neither hears nothing for a minute.
#[tokio::test(start_paused = true)]
async fn two_nodes_with_nothing_to_say_keep_their_session() {
    let world = World::new();
    let mut a = world.start(1);
    let mut b = world.start(2);
    let hello = link_message(1, 2);
    a.send(&b.id, &hello).await;
    assert_eq!(b.next().await, (identity(1), hello));

    tokio::time::sleep(Duration::from_secs(600)).await;
    let (mut asked, mut answered) = (0, 0);
    for node in [&a, &b] {
        let stats = node.stats();
        assert_eq!((stats.sessions_established, stats.sessions_closed), (1, 0));
        assert_eq!(stats.sessions_timed_out, 0);
        asked += stats.pings_sent;
        answered += stats.pongs_sent;
    }
    // Whichever of the two is first to have written nothing for a while
    // asks, and the other, in answering, has written something.
    assert!(
        asked >= 29 && answered == asked,
        "{asked} Pings, {answered} Pongs"
    );
    let back = link_message(2, 1);
    b.send(&a.id, &back).await;
    assert_eq!(a.next().await, (identity(2), back));
    assert_eq!(a.stats().sessions_established, 1);
}

// --- The pace of the recovery exchange ---------------------------------

// What the node writes of the recovery exchange is paced for the node as
// a whole: with room for two answers at once and one more a second, two
// of three answers for one peer are written at once and the third and
// the answer for another peer a second apart, whichever of the two
// sessions comes first. No other frame waits for that: a published
// message on the other session and a link message on the same one are
// written at once.
#[tokio::test(start_paused = true)]
async fn recovery_frames_are_paced_for_the_whole_node_and_delay_no_other_frame() {
    let len = u64::try_from(payload_of(&caught_up(1)).len()).expect("small");
    let world = World::new();
    let a = world.start_with(1, |settings| {
        settings.limits.recovery_out_rate = Rate::per_second(2 * len, len);
    });
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut two = world.session_as(2, 1).await;
    let mut three = world.session_as(3, 1).await;
    let started = Instant::now();
    for request_id in 1..=3 {
        a.send(&identity(2), &caught_up(request_id)).await;
    }
    a.send(&identity(3), &caught_up(4)).await;
    assert_eq!(two.next_message().await, caught_up(1));
    assert_eq!(two.next_message().await, caught_up(2));

    let published = published(1, 0, b"not held up");
    a.send(&identity(3), &published).await;
    assert_eq!(three.next_message().await, published);
    let link = link_message(1, 2);
    a.send(&identity(2), &link).await;
    assert_eq!(two.next_message().await, link);
    assert_eq!(started.elapsed(), ms(0), "nothing waited so far");

    let (third, fourth) = tokio::join!(
        async { (two.next_message().await, started.elapsed()) },
        async { (three.next_message().await, started.elapsed()) },
    );
    assert_eq!((third.0, fourth.0), (caught_up(3), caught_up(4)));
    let mut at = [third.1, fourth.1];
    at.sort();
    assert_eq!(at, [ms(1_000), ms(2_000)]);
    assert_eq!(a.stats().dropped_outbound_queue_full, 0);
}

// With the pace the transport has by default, the answers a node writes
// in one burst pass at once: eight mebibytes of them.
#[tokio::test(start_paused = true)]
async fn by_default_a_burst_of_answers_is_not_held() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let mut raw = world.session_as(2, 1).await;
    let started = Instant::now();
    for request_id in 0..32 {
        a.send(&identity(2), &caught_up(request_id)).await;
    }
    for request_id in 0..32 {
        assert_eq!(raw.next_message().await, caught_up(request_id));
    }
    assert_eq!(started.elapsed(), ms(0));
}

// A dial that completes its handshake with a peer the node's state
// reported meanwhile gives no session: the connection is closed without a
// word, what waited for the dial is dropped, and nothing of the dial is
// left behind.
#[tokio::test(start_paused = true)]
async fn a_dial_that_reaches_a_peer_left_alone_meanwhile_gives_no_session() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, vec![endpoint(addr(2))]);
    let listener = world.net.listen(addr(2));
    a.send(&identity(2), &link_message(1, 2)).await;
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;

    a.sender().report_violation(&identity(2));
    let mut raw = answer(stream, hello, 2).await;
    assert_eq!(raw.rest().await, Vec::<u8>::new(), "not a word");
    until("the dial is over", || a.stats().dials_failed == 1).await;
    let stats = a.stats();
    assert_eq!(stats.dropped_outbound_dial_failed, 1);
    assert!(a.connected().is_empty());
    assert!(a.nothing_delivered(), "no session was held, and none ended");
    assert_eq!(world.held_by(1), 0);
}

// Nor does a handshake the peer had under way when the node's state
// reported it: the Finish proves the peer, and the session is closed
// without a word and never held.
#[tokio::test(start_paused = true)]
async fn a_handshake_of_a_peer_left_alone_meanwhile_gives_no_session() {
    let world = World::new();
    let mut a = world.start(1);
    world.registry.set(2, Vec::new());
    let (initiator, hello) = hello(2, 1);
    let mut stream = world.open_to(1).await;
    stream.write_all(&hello).await.expect("written");
    let mut reply = [0; REPLY_LEN];
    within(stream.read_exact(&mut reply))
        .await
        .expect("the node replies");

    a.sender().report_violation(&identity(2));
    let (finish, _keys) = initiator
        .on_reply(&reply, signer(2).as_ref(), &Ed25519Verifier)
        .expect("the node's reply verifies");
    stream.write_all(&finish).await.expect("written");
    assert_eq!(rest_of(&mut stream).await, Vec::<u8>::new(), "not a word");
    until("the session is over", || a.stats().sessions_closed == 1).await;
    assert!(a.connected().is_empty());
    assert!(a.nothing_delivered(), "no session was held, and none ended");
    assert_eq!(world.held_by(1), 0);
}
