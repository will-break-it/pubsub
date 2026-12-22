//! The budget of a topic over all its publishers, on the message path
//! (ADR 0074). What the budget is and how it is divided is tested where it
//! is kept (`recovery::budget`); here is what the node does by it. Most of
//! it is under the default settings, the ones a node runs with.

use super::super::*;
use super::cip_catch_up::{asker_as, hold, responder, Mesh};
use super::cip_message::{
    forwarded, forwards, hash_of, id, key, message, notifications, plain, profile, publish,
    ready_with, receive, restricted, sign, store, topic_t, CountingVerifier, CAST, NODE,
};
use super::cip_range_recovery::{busy, empty, respond, run_of, span, the_ask};
use super::cip_recovery::{chained, install, largest, tick_to, START};
use super::*;
use crate::cip::message::MAX_PAYLOAD_LEN;
use crate::recovery::ResponseStatus;

/// A budget of 512 KiB at once and 128 KiB a tick.
fn budgeted() -> RecoveryConfig {
    RecoveryConfig {
        topic_rate_bytes: 131_072,
        topic_burst_bytes: 524_288,
        ..RecoveryConfig::default()
    }
}

/// The default settings, but for a gap that is declared when it is
/// revealed.
fn prompt() -> RecoveryConfig {
    RecoveryConfig {
        gap_grace_ticks: 0,
        ..RecoveryConfig::default()
    }
}

/// A node under these settings, subscribed to an open topic with the nodes
/// 0 to 7 registered.
fn node_with(settings: RecoveryConfig) -> (NodeState, Arc<CountingVerifier>) {
    let (mut state, verifier) = ready_with(settings);
    state.registered_nodes = Arc::new((0..CAST).map(key).collect());
    (state, verifier)
}

/// [`node_with`] under [`budgeted`] settings.
fn flooded() -> (NodeState, Arc<CountingVerifier>) {
    node_with(budgeted())
}

/// Have `state` see the topic as one that lists these publishers, which
/// need not be nodes of the cast.
fn listing(state: &mut NodeState, publishers: impl IntoIterator<Item = u16>) {
    let listed = publishers.into_iter().map(|n| cip_signer(n).public_key());
    let policy = PublicationPolicy::Restricted(listed.collect());
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(policy));
}

/// The payload of a message that is accounted at 32 KiB: a sixteenth of
/// the burst of [`budgeted`].
const PAYLOAD: usize = 32_768 - 256;

fn heavy(publisher: u16, sequence: u64) -> SignedMessage {
    message(publisher, sequence, &vec![0x68; PAYLOAD])
}

/// A message of publisher `n`, which need not be a node of the cast.
fn of_publisher(n: u16, sequence: u64, payload: &[u8]) -> SignedMessage {
    let signer = cip_signer(n);
    let plain = PlainMessage {
        publisher_id: signer.public_key().into(),
        ..plain(NODE, topic_t(), sequence, payload)
    };
    profile()
        .sign_message(&signer, plain)
        .expect("the message has a CIP form")
}

/// `count` messages of `publisher` that count for 32 KiB each, from
/// sequence number 0, each naming the one before as its parent.
fn heavy_chain(publisher: u16, count: u64) -> Vec<SignedMessage> {
    let mut chain: Vec<SignedMessage> = Vec::new();
    for sequence in 0..count {
        let next = PlainMessage {
            parent_hash: chain.last().map(hash_of),
            ..heavy(publisher, sequence).plain
        };
        chain.push(sign(publisher, next));
    }
    chain
}

fn refused(state: &NodeState) -> (u64, u64) {
    let status = state.status();
    let topic = status.topics.first().expect("one topic");
    (topic.refused_messages, topic.refused_bytes)
}

/// How often `effects` tell the application of two contents at one
/// position.
fn convicted(told: &[AppNotification]) -> usize {
    let two = |n: &&AppNotification| matches!(n, AppNotification::Equivocation { .. });
    told.iter().filter(two).count()
}

/// Node 1 sends `each` messages of every one of `publishers`, one of each
/// in turn. Returns how many the node took.
fn flood(state: &mut NodeState, publishers: &[u16], each: u64) -> usize {
    let mut taken = 0;
    for sequence in 0..each {
        for publisher in publishers {
            let (outcome, effects) = receive(state, 1, &heavy(*publisher, sequence));
            match outcome {
                Ok(()) => taken += 1,
                Err(cause) => {
                    assert_eq!(cause, DropCause::TopicRateLimited);
                    assert!(effects.is_empty(), "a refused message is not forwarded");
                }
            }
        }
    }
    taken
}

// ---- new messages ----------------------------------------------------------

// The sum over an open topic's publishers is bounded. Half of the budget is
// for whoever comes first: here one message of each and one more. After it
// each has its own part, which the largest message fits: one more of the
// six that sent only one. What is over the budget is counted, and costs no
// signature check.
#[test]
fn an_open_topic_over_its_budget_is_refused_before_a_signature_is_checked() {
    let (mut state, verifier) = flooded();
    let publishers = [1, 2, 3, 4, 5, 6, 7];
    let asked = verifier.asked();
    assert_eq!(flood(&mut state, &publishers, 6), 14);
    assert_eq!(verifier.asked() - asked, 14, "one for each that was taken");
    assert_eq!(refused(&state), (28, 28 * 32_768));

    // The budget comes back with the ticks.
    let late = heavy(7, 6);
    assert_eq!(
        receive(&mut state, 2, &late).0,
        Err(DropCause::TopicRateLimited)
    );
    tick_to(&mut state, START + 4);
    assert_eq!(receive(&mut state, 2, &late).0, Ok(()));
}

// A listed publisher that stays within its share is accepted whatever the
// others send.
#[test]
fn a_flood_on_a_restricted_topic_leaves_every_other_publisher_its_share() {
    let (mut state, _) = flooded();
    let policy = restricted(&[4, 5, 6, 7]);
    state
        .registered_topics
        .insert(topic_t(), TopicEntry::from_policy(policy));
    // Three publishers have a share of 73,584 bytes each, two messages,
    // and share 262,144 bytes, eight.
    assert_eq!(flood(&mut state, &[4, 5, 6], 20), 3 * 2 + 8);
    for sequence in 0..2 {
        assert_eq!(receive(&mut state, 1, &heavy(7, sequence)).0, Ok(()));
    }
    assert_eq!(
        receive(&mut state, 1, &heavy(7, 2)).0,
        Err(DropCause::TopicRateLimited)
    );
}

// The status counts new messages the budget did not cover. What the node
// takes in no case says nothing of what the topic's subscribers miss, and
// is not counted: a copy of a message it has, and a third content where it
// has two. Neither costs a signature check while the topic is flooded.
#[test]
fn what_the_node_would_not_take_anyway_is_not_counted_as_refused() {
    let (mut state, verifier) = flooded();
    let content = |fill| message(7, 0, &vec![fill; PAYLOAD]);
    for fill in [0x61, 0x62] {
        assert_eq!(receive(&mut state, 1, &content(fill)).0, Ok(()));
    }
    flood(&mut state, &[1, 2, 3, 4, 5, 6], 6);
    let (before, asked) = (refused(&state), verifier.asked());
    assert!(before.0 > 0);
    let copy = receive(&mut state, 2, &content(0x61));
    assert_eq!(copy.0, Err(DropCause::Duplicate));
    let third = receive(&mut state, 2, &content(0x63));
    assert_eq!(third.0, Err(DropCause::TopicRateLimited));
    assert_eq!((refused(&state), verifier.asked()), (before, asked));

    // With room in the budget it is what it is.
    tick_to(&mut state, START + 10);
    let third = receive(&mut state, 2, &content(0x63));
    assert_eq!(third.0, Err(DropCause::SequenceConflict));
    assert_eq!(refused(&state), before);
}

// A forged message is charged to nobody: the publisher it names has all
// of its part after it.
#[test]
fn a_message_its_publisher_did_not_sign_uses_up_nothing() {
    let taken = |forge: bool| {
        let (mut state, _) = flooded();
        for _ in 0..if forge { 3 } else { 0 } {
            let mut forged = heavy(4, 0);
            forged.signature = heavy(5, 0).signature;
            assert_eq!(
                receive(&mut state, 1, &forged).0,
                Err(DropCause::InvalidSignature)
            );
            // The forger lost its link by that; the next has one.
            super::cip_message::link(&mut state, &topic_t(), 1);
        }
        assert_eq!(refused(&state), (0, 0));
        let own = |sequence: &u64| receive(&mut state, 2, &heavy(4, *sequence)).0.is_ok();
        (0..40).take_while(own).count()
    };
    assert_eq!(taken(false), 8, "half of the budget");
    assert_eq!(taken(true), taken(false));
}

// A publication made at the node is taken when the topic's budget is
// spent, and spends nothing of it.
#[test]
fn a_publication_of_the_node_is_exempt_from_the_budget() {
    let (mut state, _) = flooded();
    flood(&mut state, &[1, 2, 3, 4, 5, 6, 7], 6);
    let own = heavy(0, 0);
    assert_eq!(id(0), state.self_id);
    assert_eq!(own.plain.publisher_id.as_public_key(), &key(0));
    let spent = refused(&state);
    let (outcome, _) = publish(&mut state, &own);
    assert_eq!(outcome, Ok(()));
    let store = &state.recovery.as_ref().expect("a store").store;
    assert!(store.contains(&hash_of(&own)));
    assert_eq!(refused(&state), spent);
}

// What a node takes of its own application it also gets to its peers: on a
// quiet open topic they take of one publisher what it sends at once.
#[test]
fn what_one_publisher_sends_at_once_on_a_quiet_open_topic_reaches_its_peers() {
    for (count, len) in [(7, MAX_PAYLOAD_LEN), (400, 1_000)] {
        let mut mesh = Mesh::of([(4, [0, 1]), (0, [1, 4]), (1, [0, 4])].map(|(n, linked)| {
            let state = responder(n, RecoveryConfig::default(), &linked);
            (n, state)
        }));
        for n in 0..count {
            let body = vec![u8::try_from(n % 251).expect("small"); len];
            let (outcome, _) = mesh.publish(4, &body);
            assert!(matches!(outcome, PublishOutcome::Accepted { .. }));
        }
        for peer in [0, 1] {
            assert_eq!(mesh.deliveries(peer).len(), count, "node {peer}, {len}");
        }
    }
}

// ---- old messages ----------------------------------------------------------

// A peer hands the old messages of two listed publishers over again, as many
// as the node takes. It does not use up what is kept for the new ones: an
// alert of one of them in every tick is taken.
#[test]
fn old_messages_that_a_peer_sends_again_leave_their_publisher_its_share() {
    let (mut state, _) = node_with(prompt());
    listing(&mut state, 4..8);
    for publisher in [4, 5] {
        let met = message(publisher, 1_000, b"the first of it the node sees");
        assert_eq!(receive(&mut state, 1, &met).0, Ok(()));
    }
    let mut old = [0, 0];
    for slot in 1..=30 {
        tick_to(&mut state, START + slot);
        for (publisher, next) in [4, 5].into_iter().zip(&mut old) {
            while receive(&mut state, 1, &heavy(publisher, *next)).0.is_ok() {
                *next += 1;
            }
        }
        let alert = message(4, 1_000 + slot, &[0x61; 1_024]);
        assert_eq!(receive(&mut state, 2, &alert).0, Ok(()), "slot {slot}");
    }
    assert!(old.iter().all(|taken| *taken > 40), "{old:?}");
}

// An old message has to leave the reserve of its stream's allowance. One
// that does not is refused before its signature is checked, too.
#[test]
fn an_old_message_there_is_no_room_for_costs_no_signature_check() {
    let (mut state, verifier) = node_with(with_wide_budget(prompt()));
    let met = message(4, 1_000, b"the first of it the node sees");
    assert_eq!(receive(&mut state, 1, &met).0, Ok(()));
    let asked = verifier.asked();
    let mut taken = 0;
    for sequence in 0..100 {
        match receive(&mut state, 1, &heavy(4, sequence)).0 {
            Ok(()) => taken += 1,
            Err(cause) => assert_eq!(cause, DropCause::RateLimited),
        }
    }
    assert_eq!(taken, 15, "half of the allowance, less the first message");
    assert_eq!(verifier.asked() - asked, taken);
}

// ---- two contents at one position ------------------------------------------

// A publisher sends much, as much as the node takes or less, and then signs
// two contents for one position. If the first is taken so is the second, of
// the largest size, whatever is left of the topic's budget and of the
// stream's own allowance: nobody hides a double publication behind a flood.
// Its position is filled, so the node would never ask for it again.
#[test]
fn a_publisher_cannot_hide_two_contents_behind_its_own_flood() {
    let wide = with_wide_budget(RecoveryConfig::default());
    for (settings, listed) in [
        (RecoveryConfig::default(), false),
        (RecoveryConfig::default(), true),
        (wide, false),
    ] {
        let mut found = 0;
        for before in 0..=16 {
            let (mut state, _) = node_with(settings.clone());
            if listed {
                listing(&mut state, 4..8);
            }
            for sequence in 0..before {
                let _ = receive(&mut state, 1, &largest(4, sequence));
            }
            let first = message(4, before, b"one");
            let second = message(4, before, &vec![0x62; MAX_PAYLOAD_LEN]);
            if receive(&mut state, 1, &first).0.is_err() {
                continue;
            }
            let (outcome, effects) = receive(&mut state, 2, &second);
            assert_eq!(outcome, Ok(()), "after {before}, listed: {listed}");
            assert_eq!(convicted(&notifications(&effects)), 1);
            assert_eq!(forwards(&effects), forwarded(&second, &[1, 3]));
            found += 1;
        }
        assert!(found >= 15, "{found} of 17, listed: {listed}");
    }
}

// That is so for the first double publication of a stream in an epoch. A
// publisher that makes many is known for what it is, and has no more of the
// topic by it: the next is one more message, until the epoch after.
#[test]
fn a_second_double_publication_in_an_epoch_is_held_to_the_budget() {
    let (mut state, _) = node_with(RecoveryConfig::default());
    // What anyone may use is used up but for a part of a message; what is
    // publisher 4's own covers one of the largest.
    for sequence in 0..7 {
        assert_eq!(receive(&mut state, 1, &largest(5, sequence)).0, Ok(()));
    }
    let other = |sequence| message(4, sequence, &vec![0x62; MAX_PAYLOAD_LEN]);
    for sequence in [0, 1] {
        let small = message(4, sequence, b"one");
        assert_eq!(receive(&mut state, 1, &small).0, Ok(()));
    }
    assert_eq!(receive(&mut state, 2, &other(0)).0, Ok(()));
    assert_eq!(
        receive(&mut state, 2, &other(1)).0,
        Err(DropCause::TopicRateLimited)
    );

    install(&mut state, super::cip_message::EPOCH + 1);
    for peer in [1, 2, 3] {
        super::cip_message::link(&mut state, &topic_t(), peer);
    }
    let (outcome, effects) = receive(&mut state, 2, &other(1));
    assert_eq!(outcome, Ok(()));
    assert_eq!(convicted(&notifications(&effects)), 1);
}

// A publisher hands one content of a position to two nodes and another one
// to the other two. All four are told, whatever size the contents are of.
#[test]
fn every_node_is_told_of_two_contents_that_different_nodes_were_handed() {
    let members = [0, 1, 2, 3];
    for len in [300, 32_000, MAX_PAYLOAD_LEN] {
        let mut mesh = Mesh::of(members.map(|n| {
            let others = members.into_iter().filter(|other| *other != n);
            let linked: Vec<u16> = others.chain([7]).collect();
            (n, responder(n, RecoveryConfig::default(), &linked))
        }));
        let handed: Vec<_> = members
            .iter()
            .map(|n| {
                let content = message(4, 0, &vec![if *n < 2 { 0x61 } else { 0x62 }; len]);
                (*n, receive(mesh.node(*n), 7, &content).1)
            })
            .collect();
        for (n, effects) in handed {
            mesh.carry(n, effects);
        }
        for n in members {
            assert_eq!(convicted(mesh.told_to(n)), 1, "node {n}, {len} bytes");
            assert_eq!(mesh.deliveries(n).len(), 2, "node {n}, {len} bytes");
        }
    }
}

// ---- what the node asks for ------------------------------------------------

// The newest messages of 64 publishers count for twice what the topic's
// budget holds. The node asked for them and takes them all: nothing would
// show it that one is missing. They take nothing from what is kept for the
// new messages of each publisher.
#[test]
fn a_node_takes_every_head_its_peers_hold() {
    let publishers = 100..164;
    let payload = vec![0x68; PAYLOAD];
    let peers = [1, 2, 3];
    let holders = peers.map(|n| {
        let mut state = responder(n, with_wide_budget(RecoveryConfig::default()), &[NODE]);
        listing(&mut state, publishers.clone());
        for publisher in publishers.clone() {
            let head = of_publisher(publisher, 0, &payload);
            assert_eq!(receive(&mut state, NODE, &head).0, Ok(()));
        }
        (n, state)
    });
    let mut state = asker_as(NODE, RecoveryConfig::default(), &peers);
    listing(&mut state, publishers.clone());
    let mut mesh = Mesh::of(holders.into_iter().chain([(NODE, state)]));

    mesh.tick(START + 1);
    assert_eq!(mesh.rounds(NODE), [(3, 3)]);
    assert_eq!(mesh.deliveries(NODE).len(), 64);
    assert_eq!(refused(mesh.node(NODE)), (0, 0));

    for publisher in publishers {
        let next = of_publisher(publisher, 1, &payload);
        assert_eq!(receive(mesh.node(NODE), 1, &next).0, Ok(()));
    }
}

// A node that was away asks for what six publishers sent meanwhile, more
// than twice the topic's budget. It takes the new message of another
// publisher in every tick meanwhile; and of what its peers send it in
// answers it takes everything, and asks for nothing twice.
#[test]
fn a_node_that_catches_up_takes_what_is_new_and_all_it_asked_for() {
    let missed: Vec<Vec<SignedMessage>> = (2..CAST).map(|n| heavy_chain(n, 15)).collect();
    let mut nodes = BTreeMap::new();
    for n in [2, 3, 5] {
        let mut holder = responder(n, with_wide_budget(RecoveryConfig::default()), &[NODE]);
        for chain in &missed {
            hold(&mut holder, NODE, chain);
        }
        nodes.insert(n, holder);
    }
    let mut state = responder(NODE, prompt(), &[2, 3, 5]);
    for chain in &missed {
        hold(&mut state, 2, &chain[14..]);
    }
    nodes.insert(NODE, state);
    let mut mesh = Mesh::of(nodes);

    let mut whole = 0;
    for slot in 1..=20 {
        mesh.tick(START + slot);
        let new = message(1, slot - 1, b"a small one");
        assert_eq!(
            receive(mesh.node(NODE), 2, &new).0,
            Ok(()),
            "slot {slot}, beside what the node recovers"
        );
        if mesh.deliveries(NODE).len() == 6 * 14 {
            whole = slot;
            break;
        }
    }
    // 2.6 MiB, of which a tick brings 320 KiB: the budget and a quarter.
    assert!((5..=9).contains(&whole), "all there after {whole} ticks");
    let sent: usize = mesh
        .exchanged
        .iter()
        .map(|(_, _, exchanged)| match exchanged {
            crate::recovery::RecoveryMessage::RangeResponse(answer) => answer.run.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(sent, 6 * 14, "nothing was fetched to be thrown away");
}

// Publishers send more than the node takes of the topic, between each of
// its requests and the answer. An alert of another publisher that was lost
// on its way to the node is there three ticks later all the same, on a
// topic that lists its publishers and on one that is open.
#[test]
fn a_flood_does_not_keep_the_node_from_what_it_missed_of_another() {
    for (listed, hostile) in [(true, vec![5, 6, 7]), (false, vec![1, 2, 3, 5, 6, 7])] {
        let alerts = chained(4, 31);
        let mut state = responder(NODE, prompt(), &[1, 2]);
        let mut holder = responder(1, with_wide_budget(RecoveryConfig::default()), &[NODE]);
        if listed {
            listing(&mut state, 4..8);
            listing(&mut holder, 4..8);
        }
        let mut mesh = Mesh::of([(NODE, state), (1, holder)]);
        let mut sent: BTreeMap<u16, u64> = hostile.iter().map(|n| (*n, 0)).collect();
        let mut late = BTreeMap::new();
        for (slot, alert) in (1..).zip(&alerts) {
            // What the node missed before this tick it asks for now.
            let asks = apply(mesh.node(NODE), tick(START + slot));
            hold(mesh.node(1), NODE, std::slice::from_ref(alert));
            let lost = slot % 4 == 2;
            if !lost {
                let (outcome, _) = receive(mesh.node(NODE), 1, alert);
                assert!(outcome.is_ok() || !listed, "slot {slot}: {outcome:?}");
            }
            for _ in 0..80 {
                for (publisher, next) in &mut sent {
                    let _ = receive(mesh.node(NODE), 2, &heavy(*publisher, *next));
                    *next += 1;
                }
            }
            mesh.carry(NODE, asks);
            let holds = store(mesh.node(NODE)).contains(&hash_of(alert));
            assert!(!(lost && holds));
            for (earlier, sent_at) in alerts.iter().zip(1..slot) {
                if store(mesh.node(NODE)).contains(&hash_of(earlier)) {
                    late.entry(sent_at).or_insert(slot - sent_at);
                }
            }
        }
        let (refused, _) = refused(mesh.node(NODE));
        assert!(refused > 1_000, "the topic is flooded: {refused}");
        for sent_at in 1..=27 {
            let after = late.get(&sent_at);
            assert!(
                after.is_some_and(|after| *after <= 3),
                "listed: {listed}, the alert of slot {sent_at} after {after:?}"
            );
        }
    }
}

// On a flooded topic one request for sixty-four messages takes all that the
// node may ask for at once. It costs what its answer brings: a peer that is
// busy or has none of them costs nothing, and the next is asked at once for
// as many. After three of the largest messages there is room for one more.
#[test]
fn a_request_costs_what_its_answer_brings() {
    let mut state = responder(NODE, prompt(), &[1, 2, 3]);
    let met = message(4, 100, b"shows the others to be missing");
    assert_eq!(receive(&mut state, 1, &met).0, Ok(()));
    use_up(&mut state);

    let effects = apply(&mut state, tick(START + 1));
    let (first, request) = the_ask(&effects);
    assert_eq!((first, span(&request)), (1, (36, 99)));
    let effects = respond(&mut state, first, busy(&request));
    let (second, request) = the_ask(&effects);
    assert_eq!(span(&request), (36, 99));
    let effects = respond(&mut state, second, empty(&request));
    let (third, request) = the_ask(&effects);
    assert_eq!(span(&request), (36, 99));
    assert_eq!(BTreeSet::from([first, second, third]).len(), 3);

    let mut run: Vec<SignedMessage> = Vec::new();
    for sequence in 97..100 {
        let next = PlainMessage {
            parent_hash: run.last().map(hash_of),
            ..largest(4, sequence).plain
        };
        run.push(sign(4, next));
    }
    let answer = run_of(&request, ResponseStatus::Partial, &run);
    let effects = respond(&mut state, third, answer);
    let (_, request) = the_ask(&effects);
    assert_eq!(span(&request), (96, 96));
}

// A flood keeps an alert out that no later message of its publisher follows,
// so nothing shows the node that it is missing. Once the flood is over the
// node asks its peers for the newest messages again, long before a round is
// due otherwise, and has it.
#[test]
fn the_last_message_a_flood_kept_out_is_found_when_it_is_over() {
    let alert = message(4, 0, b"evacuate");
    let mut mesh = Mesh::of([
        (NODE, responder(NODE, RecoveryConfig::default(), &[1, 2])),
        (1, responder(1, RecoveryConfig::default(), &[NODE])),
    ]);
    hold(mesh.node(1), NODE, std::slice::from_ref(&alert));
    for slot in 1..=70 {
        mesh.tick(START + slot);
    }
    use_up(mesh.node(NODE));
    assert_eq!(
        receive(mesh.node(NODE), 1, &alert).0,
        Err(DropCause::TopicRateLimited)
    );

    let has_it = |mesh: &mut Mesh| store(mesh.node(NODE)).contains(&hash_of(&alert));
    for slot in 71..80 {
        mesh.tick(START + slot);
        assert!(!has_it(&mut mesh), "slot {slot}: the flood may go on");
    }
    mesh.tick(START + 80);
    assert!(has_it(&mut mesh), "ten ticks after the last was refused");
}

/// Nine publishers that are registered beside the nodes of the cast send
/// all that the node takes of them, large messages and then small ones: the
/// first has what anyone may use of an open topic, each of the others what
/// is its own, and nothing is left.
fn use_up(state: &mut NodeState) {
    let strangers = 100..109;
    let keys = (0..CAST).map(key);
    let theirs = strangers.clone().map(|n| cip_signer(n).public_key());
    state.registered_nodes = Arc::new(keys.chain(theirs).collect());
    for publisher in strangers {
        let mut next = 0;
        for len in [PAYLOAD, 4] {
            let payload = vec![0x68; len];
            while receive(state, 1, &of_publisher(publisher, next, &payload))
                .0
                .is_ok()
            {
                next += 1;
            }
        }
    }
}

// ---- the transport ---------------------------------------------------------

// The transport is told what the node may take of a topic, its budget with
// what is kept beside it, and what a session carries: each topic once,
// whatever links the node holds on it with the peer.
#[test]
fn the_transport_is_told_what_the_node_may_take_of_a_sessions_topics() {
    let (mut state, _) = flooded();
    let flow = state.topic_flow(&topic_t()).expect("a budget");
    assert_eq!(
        (flow.rate, flow.burst),
        (131_072 + 32_768, 524_288 + 294_912)
    );
    assert!(!flow.restricted);
    let listed = TopicEntry::from_policy(restricted(&[4]));
    state.registered_topics.insert(topic_t(), listed);
    assert!(state.topic_flow(&topic_t()).is_some_and(|f| f.restricted));

    let one = state.session_flow(&id(1)).expect("a link");
    assert_eq!((one.rate, one.burst), (163_840, 819_200));
    assert_eq!(state.session_flow(&id(5)), None, "no link");
    let other = LinkKey::new(cip_topic(0x78), id(1), LinkKind::Relay);
    state.downstream.insert(other, LinkState::Active);
    let two = state.session_flow(&id(1)).expect("links");
    assert_eq!((two.rate, two.burst), (327_680, 1_638_400));

    let prototype = node_state("self", HashSet::new());
    assert_eq!(prototype.topic_flow(&topic_t()), None);
}

// What the node takes of a topic at once it forwards at once: the writer's
// burst holds all of it, however many publishers the topic lists. So the
// alert that comes last does not wait for what was taken before it.
#[test]
fn the_writer_may_send_at_once_what_the_node_takes_at_once() {
    let payload = vec![0x68; MAX_PAYLOAD_LEN];
    for count in [1, 8, 64] {
        let (mut state, _) = node_with(RecoveryConfig::default());
        listing(&mut state, 100..=100 + count);
        let mut forwarded = 0;
        for sequence in 0..16 {
            for publisher in 100..100 + count {
                let large = of_publisher(publisher, sequence, &payload);
                if receive(&mut state, 1, &large).0.is_ok() {
                    forwarded += u64::try_from(MAX_PAYLOAD_LEN).expect("small") + 256;
                }
            }
        }
        let alert = of_publisher(100 + count, 0, b"evacuate");
        assert_eq!(receive(&mut state, 1, &alert).0, Ok(()));
        let flow = state.topic_flow(&topic_t()).expect("a budget");
        assert!(
            forwarded + 1_024 <= flow.burst,
            "{count} publishers: {forwarded} of {}",
            flow.burst
        );
        assert!(forwarded >= 524_288, "{count} publishers: {forwarded}");
    }
}
