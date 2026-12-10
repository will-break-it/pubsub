//! How many sessions a node holds, and which gives way when one more
//! comes: never the session of a peer the node holds a link with, never a
//! young one, and of the rest the one longest idle; what a newcomer is
//! told when none gives way; the sessions that wait for a link that does
//! not come; and the sessions that take the time to say why they close.
//!
//! Each bound is tried at its value and one past it.

use super::limits::{is_closed, ms};
use super::*;

/// A long time: longer than any test here lasts.
const DAY: Duration = Duration::from_secs(86_400);

/// For a node whose peers are the test's own hands: it writes no Ping,
/// and a peer that says nothing keeps its session.
fn quiet(settings: &mut Settings) {
    settings.limits.ping_after = DAY;
    settings.limits.dead_after = DAY;
}

/// What a peer reads when the node tells it that it is busy.
fn busy() -> Vec<u8> {
    close_payload(CloseReason::Busy).to_vec()
}

/// What `a` holds sessions with, as the numbers of the nodes.
fn held(a: &Node) -> Vec<u8> {
    let connected = a.connected();
    (0..=u8::MAX)
        .filter(|n| connected.contains(&identity(*n)))
        .collect()
}

/// Has node `a` dial node `n`, which the test answers as: the session
/// the dial gives, as the test holds it, when the node wrote the link
/// message that started the dial on it or closed it.
async fn dialled(world: &World, a: &Node, n: u8) -> (Raw, Option<Vec<u8>>) {
    world.registry.set(n, vec![endpoint(addr(n))]);
    let listener = world.net.listen(addr(n));
    a.send(&identity(n), &link_message(1, n)).await;
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;
    let mut raw = answer(stream, hello, n).await;
    let first = raw.next().await;
    (raw, first)
}

// --- So many sessions and no more --------------------------------------

// A node that holds as many sessions as it may takes one more by closing
// another: the one on which no message went either way for the longest,
// which is told `Close(Busy)`; the node is told that its session ended,
// and the newcomer is held and delivers. One short of that many, nobody
// gives way. A message the node writes on a session counts as one it
// reads from it does.
#[tokio::test(start_paused = true)]
async fn a_full_table_of_sessions_evicts_the_longest_idle_and_the_newcomer_proceeds() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 3;
    });
    for n in 2..=6 {
        world.registry.set(n, Vec::new());
    }
    let mut two = world.session_as(2, 1).await;
    let mut three = world.session_as(3, 1).await;
    assert_eq!(held(&a), [2, 3]);
    let mut four = world.session_as(4, 1).await;
    assert_eq!(held(&a), [2, 3, 4], "three is what it may hold");
    assert_eq!(a.stats().sessions_evicted, 0);

    // Old enough to give way, all three. Node 2 is heard from, and a
    // millisecond later the node writes to node 4; of node 3 nothing.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let heard = published(2, 0, b"heard from");
    two.send_message(&heard).await;
    assert_eq!(a.next().await, (identity(2), heard));
    tokio::time::sleep(ms(1)).await;
    let written = published(1, 0, b"written to");
    a.send(&identity(4), &written).await;
    assert_eq!(four.next_message().await, written);

    let mut five = world.session_as(5, 1).await;
    assert_eq!(three.next().await, Some(busy()), "the longest idle");
    assert_eq!(a.next_ended().await, identity(3));
    assert_eq!(held(&a), [2, 4, 5]);
    assert_eq!(world.held_by(1), 3, "nothing is kept for the one that went");
    let said = published(5, 0, b"the newcomer is held");
    five.send_message(&said).await;
    assert_eq!(a.next().await, (identity(5), said));

    // The next takes the place of node 2, heard from a millisecond before
    // node 4 was written to. Node 5 is young.
    let _six = world.session_as(6, 1).await;
    assert_eq!(two.next().await, Some(busy()));
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(held(&a), [4, 5, 6]);
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (2, 0)
    );
    assert_eq!(stats.sessions_replaced, 0, "nobody was replaced");
}

// A session younger than the least age never gives way, since it may be
// about to carry a link the node's state has not recorded: a millisecond
// short of that age the newcomer is told `Close(Busy)` and the session
// stays; at that age it gives way.
#[tokio::test(start_paused = true)]
async fn a_young_session_is_never_evicted() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 1;
    });
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut two = world.session_as(2, 1).await;
    let since = Instant::now();

    tokio::time::sleep_until(since + ms(4_999)).await;
    let mut three = world.session_as(3, 1).await;
    assert_eq!(three.next().await, Some(busy()));
    settle().await;
    assert_eq!(held(&a), [2]);
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (0, 1)
    );
    assert!(a.nothing_delivered(), "no session the node held ended");

    tokio::time::sleep_until(since + Duration::from_secs(5)).await;
    let _three = world.session_as(3, 1).await;
    assert_eq!(two.next().await, Some(busy()));
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(held(&a), [3]);
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (1, 1)
    );
}

// The age that keeps a session from giving way is that of its peer's
// stay, and not its own: a session that takes the place of another with
// the same peer is as old as the first. A peer that opens its session
// again every second is never five seconds old itself, and gives way
// five seconds after it first came all the same; a millisecond before,
// the newcomer is told `Close(Busy)`.
#[tokio::test(start_paused = true)]
async fn a_session_opened_again_is_as_old_as_the_first() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 1;
    });
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut two = world.session_as(2, 1).await;
    let since = Instant::now();
    for second in 1..=4 {
        tokio::time::sleep_until(since + Duration::from_secs(second)).await;
        two = world.session_as(2, 1).await;
    }
    assert_eq!(a.stats().sessions_replaced, 4);
    assert_eq!(a.seen(), [1, 2, 3, 4].map(|_| Seen::Ended(identity(2))));

    tokio::time::sleep_until(since + ms(4_999)).await;
    let mut three = world.session_as(3, 1).await;
    assert_eq!(three.next().await, Some(busy()));
    settle().await;
    assert_eq!(held(&a), [2]);
    assert!(a.nothing_delivered(), "no session the node held ended");

    tokio::time::sleep_until(since + Duration::from_secs(5)).await;
    let _three = world.session_as(3, 1).await;
    assert_eq!(two.next().await, Some(busy()), "a second old, and old");
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(held(&a), [3]);
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (1, 1)
    );
}

// Nor does a peer start its time again by ending its session and opening
// another: a session the node comes to hold within a minute of the end
// of the last one with that peer goes on with the same stay, and is as
// old as that. A millisecond short of the minute it gives way at once;
// at the minute it is a new stay, and young.
#[tokio::test(start_paused = true)]
async fn a_peer_that_comes_back_within_a_minute_goes_on_with_its_stay() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 1;
    });
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    // Five seconds with the node, and gone.
    let two = world.session_as(2, 1).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    drop(two);
    assert_eq!(a.next_ended().await, identity(2));
    let left = Instant::now();

    tokio::time::sleep_until(left + ms(59_999)).await;
    let mut two = world.session_as(2, 1).await;
    let three = world.session_as(3, 1).await;
    assert_eq!(two.next().await, Some(busy()), "as old as it was");
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(held(&a), [3]);
    let left = Instant::now();

    // A minute after that end node 2 is back, and node 3, a minute old,
    // gives way to it. Node 3 comes back at once, which goes on with its
    // stay, and finds node 2 young: a new stay.
    tokio::time::sleep_until(left + Duration::from_secs(60)).await;
    let _two = world.session_as(2, 1).await;
    assert_eq!(a.next_ended().await, identity(3));
    drop(three);
    let mut three = world.session_as(3, 1).await;
    assert_eq!(three.next().await, Some(busy()));
    settle().await;
    assert_eq!(held(&a), [2]);
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (2, 1)
    );
    assert!(a.nothing_delivered(), "no session the node held ended");

    // A session that was made to give way ended like any other: when
    // node 2 is five seconds old it gives way to node 3, comes back at
    // once and is as old as it was, so that node 3, which makes way for
    // it in turn, has its place back the moment it asks.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut kept_open = Vec::new();
    for newcomer in [3, 2, 3] {
        kept_open.push(world.session_as(newcomer, 1).await);
        assert_eq!(a.next_ended().await, identity(5 - newcomer));
        assert_eq!(held(&a), [newcomer]);
    }
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (5, 1)
    );

    // A stay is remembered for as long as a session could go on with it,
    // and forgotten at the transport's next look after that.
    drop(kept_open);
    until("the last session is over", || a.connected().is_empty()).await;
    let remembered = || a.transport.shared.book().stays.len();
    assert_eq!(remembered(), 2);
    tokio::time::sleep(Duration::from_secs(65)).await;
    settle().await;
    assert_eq!(remembered(), 0);
}

// The session of a peer the node holds a link with never gives way,
// however old and however idle: a stranger that comes to a node whose
// sessions are all of such peers is told `Close(Busy)`, and nothing the
// node holds changes. When the node holds the link no more, the session
// gives way like any other.
#[tokio::test(start_paused = true)]
async fn a_linked_peer_is_never_evicted_in_favour_of_a_stranger() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 2;
        // Not what is tried here.
        settings.limits.unlinked_grace = DAY;
    });
    for n in 2..=4 {
        world.registry.set(n, Vec::new());
    }
    let answers = Answers::admitting([4]);
    answers.link(2);
    answers.link(3);
    a.answers(&answers);
    let mut two = world.session_as(2, 1).await;
    let mut three = world.session_as(3, 1).await;
    // An hour on which nothing went either way, and node 2 the idler of
    // the two by a millisecond.
    tokio::time::sleep(ms(1)).await;
    let heard = published(3, 0, b"heard from");
    three.send_message(&heard).await;
    assert_eq!(a.next().await, (identity(3), heard));
    tokio::time::sleep(Duration::from_secs(3_600)).await;

    let mut stranger = world.session_as(4, 1).await;
    assert_eq!(stranger.next().await, Some(busy()));
    settle().await;
    assert_eq!(held(&a), [2, 3]);
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (0, 1)
    );
    assert!(a.nothing_delivered(), "no session the node held ended");
    // Both sessions are as they were.
    let still = published(2, 0, b"still held");
    two.send_message(&still).await;
    assert_eq!(a.next().await, (identity(2), still));

    // The link with node 3 is gone: its session gives way, though node 2
    // was idle for longer until a moment ago and still holds its link.
    answers.unlink(3);
    let _stranger = world.session_as(4, 1).await;
    assert_eq!(three.next().await, Some(busy()));
    assert_eq!(a.next_ended().await, identity(3));
    assert_eq!(held(&a), [2, 4]);
    assert_eq!(a.stats().sessions_evicted, 1);
}

// A peer the node holds a link with is never told that the node is busy.
// Its session is taken over the bound when none gives way, up to so many
// more; one beyond that is closed without a word.
#[tokio::test(start_paused = true)]
async fn a_linked_peer_is_taken_over_the_bound_and_never_told_busy() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 1;
        settings.limits.session_headroom = 2;
    });
    let answers = Answers::admitting([]);
    for n in 2..=6 {
        world.registry.set(n, Vec::new());
        answers.link(n);
    }
    a.answers(&answers);
    let _two = world.session_as(2, 1).await;
    let mut three = world.session_as(3, 1).await;
    let mut four = world.session_as(4, 1).await;
    assert_eq!(held(&a), [2, 3, 4], "one, and two over the bound");
    for (n, raw) in [(3, &mut three), (4, &mut four)] {
        let said = published(n, 0, b"held");
        raw.send_message(&said).await;
        assert_eq!(a.next().await, (identity(n), said));
    }
    assert_eq!(a.stats().sessions_refused_capacity, 0);

    // One beyond: not taken, and not a word.
    let mut five = world.session_as(5, 1).await;
    assert_eq!(five.rest().await, Vec::<u8>::new());
    assert_eq!(held(&a), [2, 3, 4]);
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (0, 1)
    );

    // A stranger at the same node is told.
    answers.unlink(6);
    let mut stranger = world.session_as(6, 1).await;
    assert_eq!(stranger.next().await, Some(busy()));
    assert_eq!(a.stats().sessions_refused_capacity, 2);
    assert!(a.nothing_delivered(), "no session the node held ended");
}

// A second session with a peer the node holds one with is not one more:
// one of the two goes, as at any other time, and at a node that holds as
// many sessions as it may nobody else gives way for it and nobody is
// told that the node is busy.
#[tokio::test(start_paused = true)]
async fn a_second_session_with_a_peer_held_makes_nobody_else_give_way() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 2;
    });
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut old = world.session_as(2, 1).await;
    let mut three = world.session_as(3, 1).await;
    // Both old enough to give way, and node 3 the idler of the two.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let heard = published(2, 0, b"heard from");
    old.send_message(&heard).await;
    assert_eq!(a.next().await, (identity(2), heard));

    let mut new = world.session_as(2, 1).await;
    assert_eq!(
        old.next().await,
        Some(close_payload(CloseReason::Duplicate).to_vec())
    );
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(held(&a), [2, 3]);
    let stats = a.stats();
    assert_eq!(
        (
            stats.sessions_replaced,
            stats.sessions_evicted,
            stats.sessions_refused_capacity
        ),
        (1, 0, 0)
    );
    for (n, raw) in [(2, &mut new), (3, &mut three)] {
        let said = published(n, 1, b"held");
        raw.send_message(&said).await;
        assert_eq!(a.next().await, (identity(n), said));
    }
    assert!(!is_closed(&mut three.stream).await, "not a word to node 3");
}

// The dial to a peer goes on when the session that peer opened gives
// way: what the node sends the peer after that waits for the dial that
// is under way, no second dial is started, and the session the dial
// gives writes what waited.
#[tokio::test(start_paused = true)]
async fn the_dial_to_a_peer_whose_session_gave_way_goes_on() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 1;
        // A dial has five seconds for its handshake: less than that.
        settings.limits.eviction_min_age = Duration::from_secs(1);
    });
    world.registry.set(2, vec![endpoint(addr(2))]);
    world.registry.set(3, Vec::new());
    let listener = world.net.listen(addr(2));
    let dials = || {
        let all = world.net.connects();
        all.iter().filter(|to| **to == addr(2)).count()
    };

    // The node dials node 2, which is slow to answer and opens a session
    // of its own meanwhile.
    let first = link_message(1, 2);
    a.send(&identity(2), &first).await;
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;
    let mut opened = world.session_as(2, 1).await;
    assert_eq!(opened.next_message().await, first);

    tokio::time::sleep(Duration::from_secs(1)).await;
    let _three = world.session_as(3, 1).await;
    assert_eq!(opened.next().await, Some(busy()));
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(held(&a), [3]);
    assert_eq!(world.held_by(1), 2, "a session, and the dial to node 2");

    let second = published(1, 0, b"waits for the dial under way");
    a.send(&identity(2), &second).await;
    settle().await;
    assert_eq!(dials(), 1, "no second dial");
    let mut raw = answer(stream, hello, 2).await;
    assert_eq!(raw.next_message().await, second);
    assert_eq!(held(&a), [2, 3], "the node's own dial, over the bound");
    let stats = a.stats();
    assert_eq!(
        (stats.dials_failed, stats.dropped_outbound_dial_failed),
        (0, 0)
    );
    assert_eq!(stats.dropped_outbound_backoff, 0);
}

// A node that shuts down makes no room: a session a dial under way
// gives it then is taken to write what waited for it, and the session
// the node holds, old and idle as it is, is not made to give way. It
// writes what waits on it and is told that the node shuts down.
#[tokio::test(start_paused = true)]
async fn a_node_that_shuts_down_makes_no_room() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 1;
    });
    world.registry.set(2, Vec::new());
    world.registry.set(9, vec![endpoint(addr(9))]);
    let listener = world.net.listen(addr(9));
    let mut slow = world.session_as(2, 1).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    // More than the peer, which reads nothing yet, takes at once: the
    // session is still writing when the dial gives its own.
    let data: Vec<Message> = (0..3)
        .map(|n| published(1, n, &vec![0x55; 40_000]))
        .collect();
    for message in &data {
        a.send(&identity(2), message).await;
        settle().await;
    }
    let waited = link_message(1, 9);
    a.send(&identity(9), &waited).await;
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;

    let flushing = flush(&a);
    settle().await;
    let shutdown = Some(close_payload(CloseReason::Shutdown).to_vec());
    let mut raw = answer(stream, hello, 9).await;
    assert_eq!(raw.next_message().await, waited);
    assert_eq!(raw.next().await, shutdown);
    assert_eq!(a.stats().sessions_evicted, 0);

    for expected in &data {
        assert_eq!(&slow.next_message().await, expected);
    }
    assert_eq!(slow.next().await, shutdown);
    drop((slow, raw));
    within(flushing).await.expect("ran to its end");
    let stats = a.stats();
    assert_eq!(
        (stats.sessions_evicted, stats.sessions_refused_capacity),
        (0, 0)
    );
    assert_eq!(stats.dropped_outbound_session_ended, 0);
}

// A session the node dialled is one its state asked for: it is taken
// over the bound like that of a linked peer, and beyond the headroom it
// is closed without a word, the dial is one that failed, what waited for
// it is dropped, and the peer waits like one that was not reached.
#[tokio::test(start_paused = true)]
async fn a_session_the_node_dialled_is_taken_over_the_bound() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 1;
        settings.limits.session_headroom = 1;
    });
    world.registry.set(2, Vec::new());
    let answers = Answers::admitting([]);
    answers.link(2);
    a.answers(&answers);
    let _two = world.session_as(2, 1).await;

    let (_three, first) = dialled(&world, &a, 3).await;
    assert_eq!(first, Some(payload_of(&link_message(1, 3))));
    assert_eq!(held(&a), [2, 3]);
    assert_eq!(a.stats().sessions_refused_capacity, 0);

    let (_four, first) = dialled(&world, &a, 4).await;
    assert_eq!(first, None, "closed, and not a word");
    until("the session is over", || a.stats().sessions_closed == 1).await;
    assert_eq!(held(&a), [2, 3]);
    let stats = a.stats();
    assert_eq!(stats.sessions_refused_capacity, 1);
    assert_eq!(
        (stats.dials_failed, stats.dropped_outbound_dial_failed),
        (1, 1),
        "a dial that ended without a session, and the frame that waited"
    );
    assert_eq!(world.held_by(1), 2, "nothing of the dial is left");

    // And the node does not dial that peer again at once: it has no
    // more room for it now than it had.
    let connects = world.net.connects().len();
    a.send(&identity(4), &link_message(1, 4)).await;
    settle().await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
    assert_eq!(world.net.connects().len(), connects);
}

// Of the sessions a node holds, so many may be ones a peer opened. One
// more of those takes the place of one of those, and not of a session
// the node dialled, however idle that is. A session the node dials is
// not held to that bound.
#[tokio::test(start_paused = true)]
async fn the_sessions_peers_opened_have_a_bound_of_their_own() {
    let world = World::new();
    let mut a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 3;
        settings.limits.max_inbound_sessions = 1;
    });
    for n in 3..=4 {
        world.registry.set(n, Vec::new());
    }
    let (mut two, _) = dialled(&world, &a, 2).await;
    let mut three = world.session_as(3, 1).await;
    assert_eq!(held(&a), [2, 3], "one a peer opened, of one");

    // Both old enough, and the session the node dialled the idler.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let heard = published(3, 0, b"heard from");
    three.send_message(&heard).await;
    assert_eq!(a.next().await, (identity(3), heard));

    let _four = world.session_as(4, 1).await;
    assert_eq!(three.next().await, Some(busy()));
    assert_eq!(a.next_ended().await, identity(3));
    assert_eq!(held(&a), [2, 4]);
    assert_eq!(a.stats().sessions_evicted, 1);
    assert!(!is_closed(&mut two.stream).await);

    // The node dials a third peer: two sessions it dialled and one a
    // peer opened are three, and nobody gives way.
    let (_five, first) = dialled(&world, &a, 5).await;
    assert_eq!(first, Some(payload_of(&link_message(1, 5))));
    assert_eq!(held(&a), [2, 4, 5]);
    assert_eq!(a.stats().sessions_evicted, 1);
}

// --- A session that waits for a link ------------------------------------

// A session with a peer the node holds no link with is closed with
// `Close(Unlinked)` when the transport has found none for a minute,
// looking every five seconds from the first look that found none; the
// node is told that the session ended. A millisecond before, the session
// is there. Nothing of the kind before the node gave its answers, and
// never for a peer the node holds a link with. A link that comes and
// goes starts the minute again.
#[tokio::test(start_paused = true)]
async fn a_session_with_no_link_for_a_minute_is_closed_with_close_unlinked() {
    let world = World::new();
    let mut a = world.start_with(1, quiet);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let mut two = world.session_as(2, 1).await;
    let mut three = world.session_as(3, 1).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    settle().await;
    assert_eq!(held(&a), [2, 3], "the node has given no answers yet");

    let answers = Answers::admitting([2]);
    answers.link(3);
    a.answers(&answers);
    let given = Instant::now();
    // The first look is five seconds on, and the minute counts from it.
    tokio::time::sleep_until(given + ms(64_999)).await;
    settle().await;
    assert_eq!(held(&a), [2, 3]);
    assert_eq!(a.stats().sessions_unlinked, 0);

    assert_eq!(
        two.next().await,
        Some(close_payload(CloseReason::Unlinked).to_vec())
    );
    assert_eq!(given.elapsed(), Duration::from_secs(65));
    assert_eq!(a.next_ended().await, identity(2));
    assert_eq!(held(&a), [3]);
    assert_eq!(a.stats().sessions_unlinked, 1);

    // The link with node 3 goes, comes back within the minute, and goes
    // again: the minute starts at the first look after that.
    answers.unlink(3);
    tokio::time::sleep_until(given + Duration::from_secs(124)).await;
    answers.link(3);
    tokio::time::sleep_until(given + Duration::from_secs(126)).await;
    answers.unlink(3);
    tokio::time::sleep_until(given + ms(189_999)).await;
    settle().await;
    assert_eq!(held(&a), [3], "found linked at 125 s, and not at 130 s");
    assert_eq!(
        three.next().await,
        Some(close_payload(CloseReason::Unlinked).to_vec())
    );
    assert_eq!(given.elapsed(), Duration::from_secs(190));
    assert_eq!(a.next_ended().await, identity(3));
    let stats = a.stats();
    assert_eq!((stats.sessions_unlinked, stats.sessions_evicted), (2, 0));
    assert_eq!(stats.violations, 0, "held against nobody");
}

// The minute a session has to come to carry a link is the session's own.
// One that takes the place of another, with a peer the transport had
// found without a link for almost that long, is not closed a second
// after it was opened: its minute starts at the first look that finds it
// without a link.
#[tokio::test(start_paused = true)]
async fn a_session_that_takes_the_place_of_another_has_a_minute_of_its_own_for_a_link() {
    let world = World::new();
    let a = world.start_with(1, quiet);
    world.registry.set(2, Vec::new());
    a.answers(&Answers::admitting([2]));
    let given = Instant::now();
    let _first = world.session_as(2, 1).await;
    // Found without a link at five seconds; opened again at sixty-four.
    tokio::time::sleep_until(given + Duration::from_secs(64)).await;
    let mut second = world.session_as(2, 1).await;
    tokio::time::sleep_until(given + ms(124_999)).await;
    settle().await;
    assert_eq!(held(&a), [2]);
    assert_eq!(a.stats().sessions_unlinked, 0);

    assert_eq!(
        second.next().await,
        Some(close_payload(CloseReason::Unlinked).to_vec())
    );
    assert_eq!(given.elapsed(), Duration::from_secs(125));
    assert_eq!(a.stats().sessions_unlinked, 1);
}

// --- Sessions that are closing -------------------------------------------

// A session the node does not hold, or holds no more, says why it closes
// and waits to see the peer close in turn; so many do that at once, and
// one beyond is closed without a word. A place comes back when the
// session that had it is over.
#[tokio::test(start_paused = true)]
async fn so_many_sessions_take_the_time_to_say_why_they_close() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_closing_sessions = 1;
    });
    world.registry.set(2, Vec::new());
    let duplicate = Some(close_payload(CloseReason::Duplicate).to_vec());
    let mut first = world.session_as(2, 1).await;
    let mut second = world.session_as(2, 1).await;
    assert_eq!(first.next().await, duplicate, "one says why");

    // The first has said why and waits for its peer, which does not
    // close: the second, replaced in turn, has no place.
    let mut third = world.session_as(2, 1).await;
    assert_eq!(second.rest().await, Vec::<u8>::new(), "not a word");
    assert_eq!(a.stats().sessions_replaced, 2);

    // The peer of the first closes: the place is free for the third.
    drop(first);
    until("the first is over", || a.stats().sessions_closed == 2).await;
    let mut fourth = world.session_as(2, 1).await;
    assert_eq!(third.next().await, duplicate);

    // A place also comes back when the time to see the peer close is
    // over: two seconds.
    tokio::time::sleep(ms(1_999)).await;
    let mut fifth = world.session_as(2, 1).await;
    assert_eq!(fourth.rest().await, Vec::<u8>::new(), "a millisecond short");
    tokio::time::sleep(ms(1)).await;
    until("the third is over", || a.stats().sessions_closed == 4).await;
    let _sixth = world.session_as(2, 1).await;
    assert_eq!(fifth.next().await, duplicate);
    assert_eq!(held(&a), [2]);
}

// The same places are for the sessions told that the node is busy, which
// anyone a session has a use with can cause in number at a node that is
// full: with one place, one newcomer is told `Close(Busy)` and the next
// is closed without a word, until the first is over.
#[tokio::test(start_paused = true)]
async fn so_many_sessions_take_the_time_to_hear_that_the_node_is_busy() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        quiet(settings);
        settings.limits.max_sessions = 1;
        settings.limits.max_closing_sessions = 1;
    });
    for n in 2..=4 {
        world.registry.set(n, Vec::new());
    }
    let answers = Answers::admitting([3, 4]);
    answers.link(2);
    a.answers(&answers);
    let _linked = world.session_as(2, 1).await;

    let mut first = world.session_as(3, 1).await;
    assert_eq!(first.next().await, Some(busy()), "one is told");
    // It waits for its peer to close, which does not.
    let mut second = world.session_as(4, 1).await;
    assert_eq!(second.rest().await, Vec::<u8>::new(), "not a word");
    assert_eq!(a.stats().sessions_refused_capacity, 2);

    drop(first);
    until("the first is over", || a.stats().sessions_closed == 2).await;
    let mut third = world.session_as(4, 1).await;
    assert_eq!(third.next().await, Some(busy()));
    assert_eq!(held(&a), [2]);
}
