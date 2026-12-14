//! How long a node waits before it dials again what it did not reach: a
//! peer, one address of it, one name of it. Longer after each failure in
//! a row, with a part drawn at random that a seed makes repeatable, and
//! each wait tried a millisecond before its end and at its end.

use super::limits::ms;
use super::*;
use crate::network::tcp::admission::Backoff;
use crate::network::tcp::limits::backoff_delay;

/// The seed of the tests' nodes.
const SEED: u64 = 7;

fn seeded(settings: &mut Settings) {
    settings.jitter_seed = Some(SEED);
}

/// For a node whose sessions are not held against the peer however
/// short: only what a dial did not reach makes it wait.
fn no_session_is_too_short(settings: &mut Settings) {
    seeded(settings);
    settings.limits.stable_after = Duration::ZERO;
}

/// What a node seeded with `seed` draws, one random part after the
/// other, as the wait after so many failures before.
fn waits_under(seed: u64) -> impl FnMut(u32) -> Duration {
    let mut model = Backoff::new(Some(seed));
    let limits = TransportLimits::default();
    move |failures| {
        backoff_delay(
            failures,
            model.jitter(),
            limits.backoff_base,
            limits.backoff_max,
        )
    }
}

/// How many connections were asked to `to` so far.
fn connects_to(world: &World, to: SocketAddr) -> usize {
    let all = world.net.connects();
    all.iter().filter(|addr| **addr == to).count()
}

/// Has the node ask for `message` to go to node `n`, and lets what
/// follows of that run.
async fn send_and_settle(a: &Node, n: u8) {
    a.send(&identity(n), &link_message(1, n)).await;
    settle().await;
}

/// Accepts the connection the node opens to `listener` and closes it:
/// somebody is there, and it is not the peer.
async fn accept_and_close(listener: &DuplexFabric) {
    let (stream, _) = within(listener.accept()).await.expect("dialled");
    drop(stream);
}

/// Accepts the connection the node opens to `listener` and answers as
/// node `n`: the session, as the test holds it, when the node has
/// written the link message that waited for it.
async fn accept_as(listener: &DuplexFabric, n: u8) -> Raw {
    let (mut stream, _) = within(listener.accept()).await.expect("dialled");
    let hello = read_hello(&mut stream).await;
    let mut raw = answer(stream, hello, n).await;
    assert_eq!(raw.next_message().await, link_message(1, n));
    raw
}

/// Ends the session the test holds with the node, and waits until the
/// node has seen it end.
async fn end(a: &Node, raw: Raw, n: u8) {
    drop(raw);
    until("the node saw the session end", || {
        !a.connected().contains(&identity(n))
    })
    .await;
}

// A peer that was not reached is left alone for its wait: what the node
// sends it meanwhile is dropped and counted, and no connection is
// opened. A millisecond before the wait is over that holds, and at its
// end the next message starts a dial. The wait after the second failure
// in a row is of twice the first, by the same rule.
#[tokio::test(start_paused = true)]
async fn a_peer_that_was_not_reached_is_left_alone_for_its_wait() {
    let world = World::new();
    let a = world.start_with(1, seeded);
    // Where the peer says it is, nobody listens.
    world.registry.set(2, vec![endpoint(addr(2))]);
    let mut wait_after = waits_under(SEED);

    send_and_settle(&a, 2).await;
    let mut failed = Instant::now();
    assert_eq!(a.stats().dials_failed, 1);
    for failures in 0..3 {
        let wait = wait_after(failures);
        let whole = ms(1_000 << failures);
        assert!(wait >= whole / 2 && wait <= whole, "{wait:?} of {whole:?}");
        let before = a.stats();
        let dialled = connects_to(&world, addr(2));

        tokio::time::sleep_until(failed + wait - ms(1)).await;
        send_and_settle(&a, 2).await;
        let stats = a.stats();
        assert_eq!(stats.dials_failed, before.dials_failed, "too soon");
        assert_eq!(
            stats.dropped_outbound_backoff,
            before.dropped_outbound_backoff + 1
        );
        assert_eq!(connects_to(&world, addr(2)), dialled);
        assert_eq!(world.held_by(1), 0, "nothing waits for a dial");

        tokio::time::sleep_until(failed + wait).await;
        send_and_settle(&a, 2).await;
        failed = Instant::now();
        let stats = a.stats();
        assert_eq!(stats.dials_failed, before.dials_failed + 1);
        assert_eq!(
            stats.dropped_outbound_backoff,
            before.dropped_outbound_backoff + 1
        );
        assert_eq!(connects_to(&world, addr(2)), dialled + 1);
    }
    // Another peer is not held to it.
    world.registry.set(3, vec![endpoint(addr(3))]);
    send_and_settle(&a, 3).await;
    assert_eq!(connects_to(&world, addr(3)), 1);
}

/// When each of the first `dials` dials of a node seeded with `seed`
/// to a peer that is never reached is made, the node sending to it every
/// millisecond.
async fn dials_at(seed: u64, dials: usize) -> Vec<Duration> {
    let world = World::new();
    let a = world.start_with(1, |settings| settings.jitter_seed = Some(seed));
    world.registry.set(2, vec![endpoint(addr(2))]);
    let started = Instant::now();
    let mut at = Vec::new();
    while at.len() < dials {
        a.send(&identity(2), &link_message(1, 2)).await;
        until("the send was dropped or dialled", || {
            let stats = a.stats();
            let counted = stats.dials_failed + stats.dropped_outbound_backoff;
            counted == u64::try_from(started.elapsed().as_millis()).expect("small") + 1
        })
        .await;
        if connects_to(&world, addr(2)) > at.len() {
            at.push(started.elapsed());
        }
        tokio::time::sleep(ms(1)).await;
    }
    at
}

// The dials to a peer that is never reached come at the same moments
// for the same seed, and at others for another: after the first at
// once, between a half and the whole of one, two and four seconds.
#[tokio::test(start_paused = true)]
async fn the_sequence_of_waits_is_repeatable_under_the_seed() {
    let first = dials_at(SEED, 4).await;
    assert_eq!(first, dials_at(SEED, 4).await);
    assert_ne!(first, dials_at(SEED + 1, 4).await);
    assert_eq!(first[0], ms(0));
    let mut wait_after = waits_under(SEED);
    for (failures, pair) in first.windows(2).enumerate() {
        let failures = u32::try_from(failures).expect("small");
        let waited = pair[1].saturating_sub(pair[0]);
        assert_eq!(waited, wait_after(failures));
        let whole = ms(1_000 << failures);
        assert!(waited >= whole / 2 && waited <= whole, "{waited:?}");
    }
}

// A wait is kept for each address of each peer. An address of a peer
// where somebody else answered is passed over by the next dial to that
// peer, which reaches the peer at its other address; the same address
// is dialled for another peer that names it meanwhile; and when the
// wait is over it is dialled for the first again.
#[tokio::test(start_paused = true)]
async fn a_wait_is_kept_for_each_address_of_each_peer() {
    let world = World::new();
    let a = world.start_with(1, no_session_is_too_short);
    let (shared, of_two, of_three) = (addr(20), addr(21), addr(31));
    world
        .registry
        .set(2, vec![endpoint(shared), endpoint(of_two)]);
    world
        .registry
        .set(3, vec![endpoint(shared), endpoint(of_three)]);
    let somebody_else = world.net.listen(shared);
    let two = world.net.listen(of_two);
    let three = world.net.listen(of_three);
    let mut wait_after = waits_under(SEED);

    a.send(&identity(2), &link_message(1, 2)).await;
    accept_and_close(&somebody_else).await;
    let raw = accept_as(&two, 2).await;
    let failed = Instant::now();
    let wait = wait_after(0);
    assert_eq!(connects_to(&world, shared), 1);
    end(&a, raw, 2).await;

    // The peer is not left alone, and is reached again: not by the
    // address that failed.
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    assert_eq!(connects_to(&world, shared), 1, "passed over");
    assert_eq!(connects_to(&world, of_two), 2);

    // The same address under another peer is another matter.
    a.send(&identity(3), &link_message(1, 3)).await;
    accept_and_close(&somebody_else).await;
    let _three = accept_as(&three, 3).await;
    assert_eq!(connects_to(&world, shared), 2);

    // A millisecond before the wait of the first is over, and at it.
    tokio::time::sleep_until(failed + wait - ms(1)).await;
    end(&a, raw, 2).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    assert_eq!(connects_to(&world, shared), 2, "still passed over");
    tokio::time::sleep_until(failed + wait).await;
    end(&a, raw, 2).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    accept_and_close(&somebody_else).await;
    let _two = accept_as(&two, 2).await;
    assert_eq!(connects_to(&world, shared), 3);
    let stats = a.stats();
    assert_eq!((stats.dials_failed, stats.dropped_outbound_backoff), (0, 0));
}

// An address the registry lists twice for a peer is tried once in a
// dial: the second listing is passed over, and the peer is reached at
// its next endpoint.
#[tokio::test(start_paused = true)]
async fn an_address_listed_twice_is_tried_once_in_a_dial() {
    let world = World::new();
    let a = world.start_with(1, no_session_is_too_short);
    let (twice, other) = (addr(20), addr(21));
    world
        .registry
        .set(2, vec![endpoint(twice), endpoint(twice), endpoint(other)]);
    let somebody_else = world.net.listen(twice);
    let two = world.net.listen(other);
    a.send(&identity(2), &link_message(1, 2)).await;
    accept_and_close(&somebody_else).await;
    let _raw = accept_as(&two, 2).await;
    assert_eq!(connects_to(&world, twice), 1);
}

// A name that did not resolve is not asked for again while it waits,
// and the peer is reached at its other endpoint meanwhile; when the
// wait is over the name is asked for again.
#[tokio::test(start_paused = true)]
async fn a_name_that_did_not_resolve_is_not_asked_for_again_while_it_waits() {
    let world = World::new();
    let a = world.start_with(1, no_session_is_too_short);
    world
        .registry
        .set(2, vec![named("nowhere.example", 4000), endpoint(addr(2))]);
    let two = world.net.listen(addr(2));
    let mut wait_after = waits_under(SEED);

    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    let failed = Instant::now();
    let wait = wait_after(0);
    assert_eq!(world.names.asked_for(), ["nowhere.example"]);

    tokio::time::sleep_until(failed + wait - ms(1)).await;
    end(&a, raw, 2).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    assert_eq!(world.names.asked_for().len(), 1, "not asked again");

    tokio::time::sleep_until(failed + wait).await;
    end(&a, raw, 2).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    assert_eq!(world.names.asked_for().len(), 2);
    assert_eq!(a.stats().dials_failed, 0);
}

// A session that the peer ended, or the loss of its connection, before
// it had lasted thirty seconds is a failure of the peer: the node waits
// before it dials the peer again, longer after the second in a row. A
// session that lasted thirty seconds is none, and the failures before
// it are forgotten.
#[tokio::test(start_paused = true)]
async fn a_session_that_did_not_last_is_a_failure_of_the_peer() {
    let world = World::new();
    let a = world.start_with(1, seeded);
    world.registry.set(2, vec![endpoint(addr(2))]);
    let two = world.net.listen(addr(2));
    let mut wait_after = waits_under(SEED);

    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    tokio::time::sleep(ms(29_999)).await;
    end(&a, raw, 2).await;
    let ended = Instant::now();
    let wait = wait_after(0);
    tokio::time::sleep_until(ended + wait - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
    assert_eq!(connects_to(&world, addr(2)), 1);

    // The second in a row: the session is ended as soon as it is there.
    tokio::time::sleep_until(ended + wait).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    end(&a, raw, 2).await;
    let ended = Instant::now();
    let wait = wait_after(1);
    assert!(wait >= ms(1_000), "of two seconds");
    tokio::time::sleep_until(ended + wait - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 2);

    // One that lasts: the peer is dialled again at once when it ends,
    // and a short one after it is a first failure.
    tokio::time::sleep_until(ended + wait).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    end(&a, raw, 2).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    end(&a, raw, 2).await;
    let ended = Instant::now();
    let wait = wait_after(0);
    assert!(wait <= ms(1_000), "of one second again");
    tokio::time::sleep_until(ended + wait - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 3);
    tokio::time::sleep_until(ended + wait).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    let stats = a.stats();
    assert_eq!((stats.dials_failed, stats.dropped_outbound_backoff), (0, 3));
}

// A session that ended because a frame failed its tag is held against
// nobody, however short it was: anyone on the path can cause that. The
// peer is dialled again at once.
#[tokio::test(start_paused = true)]
async fn a_session_that_ended_for_a_bad_tag_is_no_failure_of_the_peer() {
    let world = World::new();
    let a = world.start_with(1, seeded);
    world.registry.set(2, vec![endpoint(addr(2))]);
    let two = world.net.listen(addr(2));

    a.send(&identity(2), &link_message(1, 2)).await;
    let mut raw = accept_as(&two, 2).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let mut frame = raw.sealed(&ping_payload(1));
    *frame.last_mut().expect("a tag") ^= 1;
    raw.write(&frame).await;
    until("the session is over", || a.stats().tag_failures == 1).await;
    assert!(a.connected().is_empty());

    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    let stats = a.stats();
    assert_eq!((stats.dials_failed, stats.dropped_outbound_backoff), (0, 0));
    assert_eq!(a.transport.shared.book().backoff.len(), 0);
}

// Nor is a session the node closed for a reason of its own, here one
// that carried no link for as long as a session may: the node ended it,
// fifteen seconds old, and dials the peer again at once.
#[tokio::test(start_paused = true)]
async fn a_session_the_node_closed_itself_is_no_failure_of_the_peer() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        seeded(settings);
        settings.limits.unlinked_grace = Duration::from_secs(10);
    });
    world.registry.set(2, vec![endpoint(addr(2))]);
    let two = world.net.listen(addr(2));
    a.answers(&Answers::admitting([2]));
    let given = Instant::now();

    a.send(&identity(2), &link_message(1, 2)).await;
    let mut raw = accept_as(&two, 2).await;
    assert_eq!(
        raw.next().await,
        Some(close_payload(CloseReason::Unlinked).to_vec())
    );
    assert_eq!(given.elapsed(), Duration::from_secs(15));
    end(&a, raw, 2).await;

    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    let stats = a.stats();
    assert_eq!((stats.dials_failed, stats.dropped_outbound_backoff), (0, 0));
    assert_eq!(a.transport.shared.book().backoff.len(), 0);
}

// While the node waits to dial a peer, a session that peer opens is
// taken, and what the node sends goes on it.
#[tokio::test(start_paused = true)]
async fn a_session_the_peer_opens_is_taken_while_the_node_waits_to_dial_it() {
    let world = World::new();
    let a = world.start_with(1, seeded);
    world.registry.set(2, vec![endpoint(addr(2))]);
    send_and_settle(&a, 2).await;
    send_and_settle(&a, 2).await;
    let stats = a.stats();
    assert_eq!((stats.dials_failed, stats.dropped_outbound_backoff), (1, 1));

    let mut raw = world.session_as(2, 1).await;
    let out = link_message(1, 2);
    a.send(&identity(2), &out).await;
    assert_eq!(raw.next_message().await, out);
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
}

// When every address a dial could try is one that waits, the dial tries
// nothing, and that is no failure of the peer: the peer is left alone
// until the first of them may be tried again. And an address the dial
// was at when its time ran out waits like one that failed.
#[tokio::test(start_paused = true)]
async fn a_dial_that_could_try_nothing_is_no_failure_of_the_peer() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        no_session_is_too_short(settings);
        settings.limits.connect_timeout = Duration::from_secs(4);
        settings.limits.dial_budget = Duration::from_secs(6);
    });
    let (first, second) = (addr(20), addr(21));
    world
        .registry
        .set(2, vec![endpoint(first), endpoint(second)]);
    world.net.make_silent(first);
    world.net.make_silent(second);
    let mut wait_after = waits_under(SEED);
    // The connections the node opened to the peer's addresses.
    let tried = || connects_to(&world, first) + connects_to(&world, second);

    // The first address fails after four seconds, and the dial is given
    // up two seconds into the second.
    a.send(&identity(2), &link_message(1, 2)).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    settle().await;
    let failed = Instant::now();
    let wait = wait_after(0);
    assert_eq!(a.stats().dials_failed, 1);
    assert_eq!(world.net.connects(), [first, second]);

    // The peer opens a session and ends it: it was reached, and its own
    // failure is forgotten. Its two addresses wait.
    let raw = world.session_as(2, 1).await;
    end(&a, raw, 2).await;
    send_and_settle(&a, 2).await;
    assert_eq!(tried(), 2, "both passed over");
    assert_eq!(a.stats().dials_failed, 2, "a dial that gave no session");
    // Left alone until they may be tried, and no longer.
    tokio::time::sleep_until(failed + wait - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
    assert_eq!(tried(), 2);
    tokio::time::sleep_until(failed + wait).await;
    send_and_settle(&a, 2).await;
    assert_eq!(tried(), 3, "tried again");
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
}

// A dial whose time ran out before it had come to every endpoint of the
// peer comes to the others the next time: the addresses it tried wait
// twice as long as the peer, so the dial that follows the peer's wait
// passes them over. A millisecond before twice the wait they are still
// passed over, and at it the first of them is tried again.
#[tokio::test(start_paused = true)]
async fn a_dial_whose_time_ran_out_comes_to_the_other_endpoints_next_time() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        no_session_is_too_short(settings);
        settings.limits.dial_budget = Duration::from_secs(12);
    });
    let silent = [addr(20), addr(21), addr(22)];
    let mut endpoints: Vec<_> = silent.iter().copied().map(endpoint).collect();
    endpoints.push(endpoint(addr(2)));
    world.registry.set(2, endpoints);
    for address in silent {
        world.net.make_silent(address);
    }
    let two = world.net.listen(addr(2));
    let mut wait_after = waits_under(SEED);
    let tried = || silent.map(|address| connects_to(&world, address));

    // Five seconds for each of the first two, and two into the third.
    a.send(&identity(2), &link_message(1, 2)).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    settle().await;
    let failed = Instant::now();
    let wait = wait_after(0);
    assert_eq!(a.stats().dials_failed, 1);
    assert_eq!(tried(), [1, 1, 1]);
    assert_eq!(connects_to(&world, addr(2)), 0, "not come to");

    // The peer's wait is over, and the dial goes to where it had not been.
    tokio::time::sleep_until(failed + wait - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
    tokio::time::sleep_until(failed + wait).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    assert_eq!(tried(), [1, 1, 1], "passed over");

    tokio::time::sleep_until(failed + 2 * wait - ms(1)).await;
    end(&a, raw, 2).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    assert_eq!(tried(), [1, 1, 1], "still passed over");
    tokio::time::sleep_until(failed + 2 * wait).await;
    end(&a, raw, 2).await;
    send_and_settle(&a, 2).await;
    assert_eq!(tried(), [2, 1, 1], "tried again");
}

// The addresses wait twice as long as the peer waits now, however often
// each of them failed before. A peer whose session did not last has
// failed once more than its addresses: when the dial after that runs out
// of time among the same three, the one that follows the peer's wait
// still passes them over and comes to the fourth.
#[tokio::test(start_paused = true)]
async fn a_dial_whose_time_ran_out_comes_to_the_others_though_the_peer_failed_more_often() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        seeded(settings);
        settings.limits.dial_budget = Duration::from_secs(12);
    });
    let silent = [addr(20), addr(21), addr(22)];
    let mut endpoints: Vec<_> = silent.iter().copied().map(endpoint).collect();
    endpoints.push(endpoint(addr(2)));
    world.registry.set(2, endpoints);
    for address in silent {
        world.net.make_silent(address);
    }
    let two = world.net.listen(addr(2));
    let mut wait_after = waits_under(SEED);
    let tried = || silent.map(|address| connects_to(&world, address));

    // Out of time among the three; then to the fourth, and the session
    // is ended at once: the second failure of the peer in a row.
    a.send(&identity(2), &link_message(1, 2)).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    settle().await;
    let failed = Instant::now();
    tokio::time::sleep_until(failed + wait_after(0)).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    end(&a, raw, 2).await;
    let ended = Instant::now();
    assert_eq!(tried(), [1, 1, 1]);

    // The three wait no more by now, and use up the next dial's time:
    // their second failure, and the third of the peer.
    tokio::time::sleep_until(ended + wait_after(1)).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    settle().await;
    let failed = Instant::now();
    let wait = wait_after(2);
    assert_eq!(tried(), [2, 2, 2]);
    assert_eq!(a.stats().dials_failed, 2);

    tokio::time::sleep_until(failed + wait).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    assert_eq!(tried(), [2, 2, 2], "passed over");
    assert_eq!(connects_to(&world, addr(2)), 2);
}

// The rule holds among the addresses of one name as among endpoints: a
// dial whose time ran out before it had come to every address a name
// gave comes to the others the next time.
#[tokio::test(start_paused = true)]
async fn a_dial_whose_time_ran_out_comes_to_the_other_addresses_of_a_name_next_time() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        no_session_is_too_short(settings);
        settings.limits.dial_budget = Duration::from_secs(12);
    });
    let silent = [addr(20), addr(21), addr(22)];
    world.registry.set(2, vec![named("two.example", 4000)]);
    world
        .names
        .know("two.example", &[silent[0], silent[1], silent[2], addr(2)]);
    for address in silent {
        world.net.make_silent(address);
    }
    let two = world.net.listen(addr(2));
    let mut wait_after = waits_under(SEED);
    let tried = || silent.map(|address| connects_to(&world, address));

    a.send(&identity(2), &link_message(1, 2)).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    settle().await;
    let failed = Instant::now();
    let wait = wait_after(0);
    assert_eq!(a.stats().dials_failed, 1);
    assert_eq!(tried(), [1, 1, 1]);
    assert_eq!(connects_to(&world, addr(2)), 0, "not come to");

    tokio::time::sleep_until(failed + wait).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    assert_eq!(tried(), [1, 1, 1], "passed over");
}

// A dial that came to every endpoint of the peer and reached it at none
// has them wait as long as the peer and no longer: when the peer may be
// dialled again, so may each of them, in the registry's order.
#[tokio::test(start_paused = true)]
async fn the_addresses_of_a_dial_that_tried_them_all_wait_as_long_as_the_peer() {
    let world = World::new();
    let a = world.start_with(1, seeded);
    let (first, second) = (addr(20), addr(21));
    world
        .registry
        .set(2, vec![endpoint(first), endpoint(second)]);
    let mut wait_after = waits_under(SEED);

    // Nobody listens at either.
    send_and_settle(&a, 2).await;
    let failed = Instant::now();
    let wait = wait_after(0);
    assert_eq!(world.net.connects(), [first, second]);
    tokio::time::sleep_until(failed + wait).await;
    send_and_settle(&a, 2).await;
    assert_eq!(world.net.connects(), [first, second, first, second]);
    assert_eq!(a.stats().dials_failed, 2);
}

// What was not reached is forgotten two minutes after its wait was over:
// the next failure is a first one again. Until then it is the next in a
// row, however long ago the one before was.
#[tokio::test(start_paused = true)]
async fn a_failure_is_forgotten_two_minutes_after_its_wait() {
    let world = World::new();
    let a = world.start_with(1, seeded);
    world.registry.set(2, vec![endpoint(addr(2))]);
    let mut wait_after = waits_under(SEED);
    let minute = Duration::from_secs(60);

    send_and_settle(&a, 2).await;
    let _first = wait_after(0);
    // A minute and a half on it is remembered: a wait of two seconds.
    tokio::time::sleep(minute * 3 / 2).await;
    send_and_settle(&a, 2).await;
    let failed = Instant::now();
    let wait = wait_after(1);
    assert!(wait >= ms(1_000), "of two seconds");
    tokio::time::sleep_until(failed + wait - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);

    // Two minutes after that wait, and the time until the transport next
    // looks: a wait of one second.
    tokio::time::sleep_until(failed + wait + 2 * minute + ms(5_000)).await;
    send_and_settle(&a, 2).await;
    let failed = Instant::now();
    let wait = wait_after(0);
    assert!(wait <= ms(1_000), "of one second");
    assert_eq!(a.stats().dials_failed, 3);
    tokio::time::sleep_until(failed + wait).await;
    send_and_settle(&a, 2).await;
    let stats = a.stats();
    assert_eq!((stats.dials_failed, stats.dropped_outbound_backoff), (4, 1));
}

// A node that shuts down ends its sessions itself and gives up its
// dials: neither is held against a peer.
#[tokio::test(start_paused = true)]
async fn a_node_that_shuts_down_holds_nothing_against_its_peers() {
    let world = World::new();
    let a = world.start_with(1, seeded);
    world.registry.set(2, vec![endpoint(addr(2))]);
    world.registry.set(3, vec![endpoint(addr(3))]);
    let two = world.net.listen(addr(2));
    world.net.make_silent(addr(3));

    // A session that has not lasted, and a dial that is under way.
    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    a.send(&identity(3), &link_message(1, 3)).await;
    until("the dial is under way", || {
        connects_to(&world, addr(3)) == 1
    })
    .await;

    a.sender().flush_and_close().await;
    until("the dial was given up", || a.stats().dials_failed == 1).await;
    assert!(a.connected().is_empty());
    assert_eq!(a.transport.shared.book().backoff.len(), 0);
}

// A name that resolves to no address did not resolve: it waits like one
// the resolver had no answer for, and is not asked for again meanwhile.
#[tokio::test(start_paused = true)]
async fn a_name_that_gives_no_address_did_not_resolve() {
    let world = World::new();
    let a = world.start_with(1, no_session_is_too_short);
    world
        .registry
        .set(2, vec![named("empty.example", 4000), endpoint(addr(2))]);
    world.names.know("empty.example", &[]);
    let two = world.net.listen(addr(2));

    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    end(&a, raw, 2).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    assert_eq!(world.names.asked_for(), ["empty.example"], "asked once");
}

// An address the node may not dial is not remembered: whether it may is
// asked again by every dial. A dial that found nothing else is a dial
// that did not reach the peer, and the peer waits.
#[tokio::test(start_paused = true)]
async fn a_dial_to_nothing_it_may_dial_is_a_failure_of_the_peer() {
    let world = World::new();
    let a = world.start_with(1, |settings| {
        seeded(settings);
        settings.allow_private = false;
    });
    world.registry.set(2, vec![endpoint(addr(2))]);

    send_and_settle(&a, 2).await;
    send_and_settle(&a, 2).await;
    let stats = a.stats();
    assert_eq!((stats.dials_failed, stats.dropped_outbound_backoff), (1, 1));
    assert!(world.net.connects().is_empty());
    let remembered = a.transport.shared.book().backoff.len();
    assert_eq!(remembered, 1, "the peer, and not the address");
}

/// The peer opens a session with the node and ends it: the node has
/// reached the peer, whatever it held against it.
async fn reached_by_its_peer(world: &World, a: &Node, n: u8) {
    let raw = world.session_as(n, 1).await;
    end(a, raw, n).await;
}

// When the addresses of a peer wait until different moments, a dial that
// passed them all over leaves the peer alone until the first of those
// moments, and not the last: a millisecond before it nothing is dialled,
// and at it the address that is free again is.
#[tokio::test(start_paused = true)]
async fn a_peer_whose_addresses_all_wait_is_left_alone_until_the_first_may_be_tried() {
    let world = World::new();
    let a = world.start_with(1, no_session_is_too_short);
    let (first, second) = (addr(20), addr(21));
    let one = world.net.listen(first);
    let other = world.net.listen(second);
    let mut wait_after = waits_under(SEED);
    let tried = || connects_to(&world, first) + connects_to(&world, second);

    // The first address fails now, the second a tenth of a second on.
    world.registry.set(2, vec![endpoint(first)]);
    a.send(&identity(2), &link_message(1, 2)).await;
    accept_and_close(&one).await;
    settle().await;
    let first_free = Instant::now() + wait_after(0);
    reached_by_its_peer(&world, &a, 2).await;

    tokio::time::sleep(ms(100)).await;
    world
        .registry
        .set(2, vec![endpoint(first), endpoint(second)]);
    a.send(&identity(2), &link_message(1, 2)).await;
    accept_and_close(&other).await;
    settle().await;
    let second_free = Instant::now() + wait_after(0);
    assert_eq!(tried(), 2, "the first was passed over");
    reached_by_its_peer(&world, &a, 2).await;
    assert_ne!(first_free, second_free, "or the test shows nothing");
    let soonest = first_free.min(second_free);

    // Both wait: the dial tries nothing, and the peer is left alone.
    send_and_settle(&a, 2).await;
    assert_eq!(tried(), 2);
    assert_eq!(a.stats().dials_failed, 3);
    tokio::time::sleep_until(soonest - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
    assert_eq!(tried(), 2);
    tokio::time::sleep_until(soonest).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
    assert_eq!(tried(), 3, "the one that is free again");
}

// An address that was reached has its failures forgotten: when it fails
// again that is a first failure, and it waits as long as the peer and no
// longer.
#[tokio::test(start_paused = true)]
async fn an_address_that_was_reached_starts_again_from_the_first_wait() {
    let world = World::new();
    let a = world.start_with(1, no_session_is_too_short);
    world.registry.set(2, vec![endpoint(addr(2))]);
    let two = world.net.listen(addr(2));
    let mut wait_after = waits_under(SEED);

    // Not the peer, once.
    a.send(&identity(2), &link_message(1, 2)).await;
    accept_and_close(&two).await;
    settle().await;
    let failed = Instant::now();
    tokio::time::sleep_until(failed + wait_after(0)).await;

    // Reached, and the session ended.
    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    end(&a, raw, 2).await;

    // Not the peer again: the first failure of the address and of the
    // peer, so both are free again together.
    a.send(&identity(2), &link_message(1, 2)).await;
    accept_and_close(&two).await;
    settle().await;
    let failed = Instant::now();
    let dialled = connects_to(&world, addr(2));
    let wait = wait_after(0);
    tokio::time::sleep_until(failed + wait - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(connects_to(&world, addr(2)), dialled);
    tokio::time::sleep_until(failed + wait).await;
    send_and_settle(&a, 2).await;
    assert_eq!(connects_to(&world, addr(2)), dialled + 1);
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
}

// A dial that reached the peer is no failure of the peer, whatever else
// it tried on the way: the address where nobody listened waits, and the
// peer does not. When the session then ends too soon, that is the first
// failure of the peer and not the second.
#[tokio::test(start_paused = true)]
async fn a_dial_that_reached_the_peer_is_no_failure_of_it() {
    let world = World::new();
    let a = world.start_with(1, seeded);
    let (nobody, there) = (addr(20), addr(21));
    world
        .registry
        .set(2, vec![endpoint(nobody), endpoint(there)]);
    let two = world.net.listen(there);
    let mut wait_after = waits_under(SEED);

    a.send(&identity(2), &link_message(1, 2)).await;
    let raw = accept_as(&two, 2).await;
    let _of_the_address = wait_after(0);
    assert_eq!(a.stats().dials_failed, 0);
    end(&a, raw, 2).await;
    let ended = Instant::now();
    let wait = wait_after(0);
    assert!(wait <= ms(1_000), "of one second");

    tokio::time::sleep_until(ended + wait - ms(1)).await;
    send_and_settle(&a, 2).await;
    assert_eq!(a.stats().dropped_outbound_backoff, 1);
    assert_eq!(connects_to(&world, there), 1);
    tokio::time::sleep_until(ended + wait).await;
    a.send(&identity(2), &link_message(1, 2)).await;
    let _raw = accept_as(&two, 2).await;
    assert_eq!(connects_to(&world, there), 2);
}
