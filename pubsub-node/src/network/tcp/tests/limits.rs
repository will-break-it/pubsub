//! What bounds the sessions a node holds and what a peer may make it do:
//! who is answered at all, how many handshakes and sessions there are and
//! which give way when there are too many, what a peer may send in a given
//! time, how a silent peer is noticed, and how long the node waits before
//! it dials again a peer it did not reach.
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

fn ms(millis: u64) -> Duration {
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
