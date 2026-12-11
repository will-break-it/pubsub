//! Devnets of separate node processes (ADR 0061): what the nodes do, as
//! they report it on their local interfaces.
//!
//! Every scenario has a devnet of its own, on the chain-log clock unless
//! it says otherwise, so the scenarios run in parallel and time passes only
//! when the scenario, or a wait of the harness, says so.

mod common;

use std::collections::BTreeSet;

use common::procnet::{active_links, ProcNet};
use pubsub_node::chain::DatumPolicy;
use pubsub_node::config::DevnetClockKind;
use pubsub_node::control::{ChainView, OriginView, PhaseView, SourceView, StatusView, StreamEvent};
use pubsub_node::devnet::{tx, DevnetSpec};
use pubsub_node::epoch::EpochIndex;

/// The devnet of a scenario: `nodes` processes, epochs of 200 slots.
fn spec(nodes: u16, seed: u64) -> DevnetSpec {
    DevnetSpec {
        epoch_slots: 200,
        seed: Some(seed),
        ..DevnetSpec::new(nodes)
    }
}

fn message(event: &StreamEvent) -> &pubsub_node::control::MessageEvent {
    match event {
        StreamEvent::Message(message) => message,
        other => panic!("not a message: {other:?}"),
    }
}

// Five nodes run the first epoch in a full mesh; what node 0 publishes
// reaches every other node in order, each the parent of the next; node 1
// can publish too; all hold one snapshot. A node hands its application
// only a message whose signature it verified, so each delivery is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publish_and_receive() {
    let mut net = ProcNet::create(spec(5, 30));
    let topic = net.topic("t0");
    net.start_all().await;
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2, 3, 4]).await;

    let mut streams = Vec::new();
    for i in 1..5 {
        streams.push(net.stream(i, &[topic]).await);
    }
    let first = net.publish(0, topic, b"m0", None).await;
    let second = net.publish(0, topic, b"m1", None).await;
    assert_eq!((first.sequence, second.sequence), (0, 1));
    for stream in &mut streams {
        let m0 = stream.message(&mut net, first.hash.0).await;
        let m1 = stream.message(&mut net, second.hash.0).await;
        let (m0, m1) = (message(&m0), message(&m1));
        assert_eq!(m0.publisher.0, net.id(0));
        assert_eq!((m0.sequence, m1.sequence), (0, 1));
        assert_eq!(m1.parent.0, first.hash.0);
        assert_eq!(m0.payload_hex.0, b"m0");
        assert!(matches!(m0.origin, OriginView::Peer));
    }
    let from_one = net.publish(1, topic, b"n0", None).await;
    assert_eq!(from_one.sequence, 0);
    let mut zero = net.stream(0, &[topic]).await;
    zero.message(&mut net, from_one.hash.0).await;

    let digests: Vec<_> = net
        .statuses()
        .into_iter()
        .map(|status| {
            status
                .and_then(|status| status.epoch)
                .map(|epoch| epoch.snapshot_digest.0)
        })
        .collect();
    assert!(
        digests
            .iter()
            .all(|digest| digest.is_some() && *digest == digests[0]),
        "{digests:?}"
    );
}

/// Registers the identity `signer` on `topic`, with no endpoint.
fn register(net: &mut ProcNet, signer: &pubsub_node::Ed25519Signer, topic: [u8; 32]) {
    net.transact(|turn| {
        let registries = turn.manifest().registries()?;
        let epoch = tx::epoch_now(&turn.ledger, turn.now)?;
        let built = tx::register_node(
            &registries,
            &turn.ledger,
            signer,
            BTreeSet::from([topic]),
            Vec::new(),
            epoch,
            turn.fuel,
        )?;
        Ok((built, ()))
    });
}

/// The epoch node `status` runs and its randomness.
fn epoch_of(status: &StatusView) -> (u64, Vec<u8>) {
    let epoch = status.epoch.as_ref().expect("an epoch");
    (epoch.index, epoch.eta.0.clone())
}

// Every epoch derives its links afresh: after a rotation the five nodes run
// the next epoch under another randomness, in a full mesh again, and a
// stream goes on with its next sequence number; twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation() {
    let mut net = ProcNet::create(spec(5, 31));
    let topic = net.topic("t0");
    let all = [0, 1, 2, 3, 4];
    net.start_all().await;
    let first = net.rotate().await;
    net.await_full_mesh(topic, &all).await;
    let mut four = net.stream(4, &[topic]).await;
    let m0 = net.publish(0, topic, b"before", None).await;
    four.message(&mut net, m0.hash.0).await;
    let mut eta = epoch_of(net.statuses()[0].as_ref().expect("a status")).1;
    for round in 1..=2_u64 {
        let epoch = net.rotate().await;
        assert_eq!(epoch, first + round);
        for status in net.statuses().iter().flatten() {
            let (index, now) = epoch_of(status);
            assert_eq!(index, epoch);
            assert_ne!(now, eta, "a new epoch, a new randomness");
        }
        eta = epoch_of(net.statuses()[0].as_ref().expect("a status")).1;
        net.await_full_mesh(topic, &all).await;
        let after = net
            .publish(0, topic, format!("after {round}").as_bytes(), None)
            .await;
        assert_eq!(after.sequence, round);
        let got = four.message(&mut net, after.hash.0).await;
        assert_eq!(message(&got).sequence, round);
    }
}

// A node registered after an epoch's cutoff takes no part in that epoch,
// and joins at the next: the others count it, link with it, and it catches
// up on what was published before it joined.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_joiner() {
    let mut net = ProcNet::create(spec(3, 32));
    let topic = net.topic("t0");
    net.start_all().await;
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;

    // One slot after the cutoff of epoch 1.
    let schedule = net.schedule();
    let (ledger, tip) = net.ledger();
    let parameters = &ledger.parameters().expect("parameters").1;
    let cutoff = pubsub_node::epoch::schedule::cutoff_slot(
        &schedule,
        &parameters.beacon,
        parameters.cutoff_margin,
        EpochIndex::new(1),
    )
    .expect("a cutoff")
    .0;
    net.advance(cutoff + 1 - tip);
    let late = net.add_node([0x44; 32]);
    let signer = pubsub_node::Ed25519Signer::from_seed(&[0x44; 32]);
    register(&mut net, &signer, topic);
    net.start(late).await;
    let epoch = net.rotate().await;
    assert_eq!(epoch, 1);
    net.await_status("the late node is not in epoch 1", false, |all| {
        all[late].is_some_and(|status| {
            !status.registered && status.epoch.as_ref().is_some_and(|line| line.index == 1)
        })
    })
    .await;
    let statuses = net.statuses();
    let alone = statuses[late].as_ref().expect("a status");
    assert!(
        alone.topics.is_empty(),
        "the late node has no topic in epoch 1"
    );
    let newcomer = net.id(late);
    for status in statuses.iter().take(3).flatten() {
        assert_eq!(status.topics[0].members, 3);
        assert!(status.topics[0]
            .links
            .iter()
            .all(|link| link.peer.0 != newcomer));
        assert!(status.connected_peers.iter().all(|peer| peer.0 != newcomer));
    }
    let before = net.publish(0, topic, b"before the join", None).await;

    net.rotate().await;
    net.await_status("four members everywhere", true, |all| {
        all.iter()
            .flatten()
            .all(|status| status.registered && status.topics[0].members == 4)
    })
    .await;
    net.await_full_mesh(topic, &[0, 1, 2, late]).await;
    let mut stream = net.stream(late, &[topic]).await;
    let got = stream.message(&mut net, before.hash.0).await;
    assert_eq!(message(&got).source, SourceView::CatchUp);
}

// A retired node leaves the topic at the first epoch whose snapshot is
// fixed after its retirement: the others no longer count it nor link with
// it, and it is no longer registered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retirement() {
    let mut net = ProcNet::create(spec(3, 33));
    let topic = net.topic("t0");
    net.start_all().await;
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let leaving = net.id(2);
    net.transact(|turn| {
        let registries = turn.manifest().registries()?;
        Ok((
            tx::retire_node(&registries, &turn.ledger, &leaving, turn.now)?,
            (),
        ))
    });
    // Within the epoch the retirement changes nothing, once every node has
    // read the slot after it.
    let read = net.advance(1);
    net.await_status("every node reads the retirement's slot", false, |all| {
        all.iter().flatten().all(|status| status.now_slot >= read)
    })
    .await;
    for status in net.statuses().iter().take(2).flatten() {
        assert_eq!(status.topics[0].members, 3);
        assert!(active_links(status, topic).contains(&leaving));
    }
    net.rotate().await;
    net.await_status("node 2 has left", true, |all| {
        let (Some(zero), Some(one), Some(two)) = (all[0], all[1], all[2]) else {
            return false;
        };
        [zero, one].iter().all(|status| {
            status.topics[0].members == 2 && !active_links(status, topic).contains(&leaving)
        }) && !two.registered
    })
    .await;
    net.await_full_mesh(topic, &[0, 1]).await;
}

// A restricted topic takes the keys it lists: a key held by node 0, and
// not node 1's identity, until a grant of it reaches the next epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restricted_topic() {
    let mut net = ProcNet::create(DevnetSpec {
        topics: vec!["news:restricted".parse().expect("a topic")],
        publishers: vec!["news=0".parse().expect("a publisher")],
        ..spec(3, 34)
    });
    let topic = net.topic("news");
    let key = publisher_key(&net, 0);
    net.start_all().await;
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let mut two = net.stream(2, &[topic]).await;
    let m0 = net.publish(0, topic, b"by the key", Some(key)).await;
    assert_eq!(
        message(&two.message(&mut net, m0.hash.0).await).publisher.0,
        key
    );
    assert_eq!(
        net.refusal(1, topic, b"by node 1", None).await,
        "publisher_not_authorized"
    );

    // Node 1's identity granted mid-epoch: refused until the next epoch.
    let one = net.id(1);
    net.transact(|turn| {
        let registries = turn.manifest().registries()?;
        let policy = DatumPolicy::Restricted([key, one].into());
        Ok((
            tx::set_policy(&registries, &turn.ledger, &topic, policy)?,
            (),
        ))
    });
    net.advance(1);
    assert_eq!(
        net.refusal(1, topic, b"by node 1, early", None).await,
        "publisher_not_authorized"
    );
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let granted = net.publish(1, topic, b"by node 1, granted", None).await;
    two.message(&mut net, granted.hash.0).await;
}

/// The public key of the publisher key held by node `holder`.
fn publisher_key(net: &ProcNet, holder: u16) -> [u8; 32] {
    let publisher = net
        .manifest
        .publishers
        .iter()
        .find(|publisher| publisher.held_by == holder)
        .expect("a publisher key");
    let mut key = [0; 32];
    hex::decode_to_slice(&publisher.public, &mut key).expect("a key");
    key
}

// A key the owner removes is revoked at the tip, within the epoch: every
// node lists it as revoked, and the node that holds it refuses to publish
// with it; listed again within the epoch, it stays revoked everywhere.
// (Whether a node killed and restarted meanwhile recovers m0 is a
// recovery scenario, WP36's.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_at_tip() {
    let mut net = ProcNet::create(DevnetSpec {
        topics: vec!["news:restricted".parse().expect("a topic")],
        publishers: vec!["news=0".parse().expect("a publisher")],
        ..spec(3, 35)
    });
    let topic = net.topic("news");
    let key = publisher_key(&net, 0);
    let other = net.id(1);
    net.start_all().await;
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let mut two = net.stream(2, &[topic]).await;
    let m0 = net.publish(0, topic, b"m0", Some(key)).await;
    two.message(&mut net, m0.hash.0).await;

    let set = |net: &mut ProcNet, keys: BTreeSet<[u8; 32]>| {
        net.transact(|turn| {
            let registries = turn.manifest().registries()?;
            let policy = DatumPolicy::Restricted(keys);
            Ok((
                tx::set_policy(&registries, &turn.ledger, &topic, policy)?,
                (),
            ))
        });
    };
    set(&mut net, [other].into());
    net.await_status("every node lists the key as revoked", true, |all| {
        all.iter().flatten().all(|status| {
            status.topics[0]
                .revoked
                .iter()
                .any(|revoked| revoked.0 == key)
        })
    })
    .await;
    assert_eq!(
        net.refusal(0, topic, b"m1", Some(key)).await,
        "publisher_revoked"
    );
    // Listed again in the same epoch, it stays revoked; the next epoch's
    // snapshot lists it, and it publishes again.
    set(&mut net, [key, other].into());
    let listed = net.advance(1);
    net.await_status("every node has read the policy", false, |all| {
        all.iter().flatten().all(|status| status.now_slot >= listed)
    })
    .await;
    for status in net.statuses().iter().flatten() {
        assert!(status.topics[0]
            .revoked
            .iter()
            .any(|revoked| revoked.0 == key));
    }
    assert_eq!(
        net.refusal(0, topic, b"m1 again", Some(key)).await,
        "publisher_revoked"
    );
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let m1 = net
        .publish(0, topic, b"m1 in the next epoch", Some(key))
        .await;
    two.message(&mut net, m1.hash.0).await;
}

// A topic whose end is announced is no longer a topic of the nodes from
// the epoch it ends at.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topic_end() {
    let mut net = ProcNet::create(DevnetSpec {
        topics: vec![
            "t0".parse().expect("a topic"),
            "t1".parse().expect("a topic"),
        ],
        ..spec(3, 36)
    });
    let (kept, ending) = (net.topic("t0"), net.topic("t1"));
    net.start_all().await;
    net.rotate().await;
    net.await_full_mesh(ending, &[0, 1, 2]).await;
    let mut two = net.stream(2, &[ending]).await;
    let last = net.publish(0, ending, b"last words", None).await;
    two.message(&mut net, last.hash.0).await;
    net.transact(|turn| {
        let registries = turn.manifest().registries()?;
        Ok((
            tx::announce_end(
                &registries,
                &turn.ledger,
                &ending,
                EpochIndex::new(1),
                turn.now,
            )?,
            (),
        ))
    });
    net.rotate().await;
    net.await_status("t1 is gone", true, |all| {
        all.iter().flatten().all(|status| {
            status.topics.iter().all(|view| view.topic.0 != ending)
                && status.topics.iter().any(|view| view.topic.0 == kept)
        })
    })
    .await;
    let code = net.refusal(0, ending, b"after the end", None).await;
    assert!(
        ["topic_not_subscribed", "topic_not_registered"].contains(&code.as_str()),
        "{code}"
    );
    net.await_full_mesh(kept, &[0, 1, 2]).await;
}

// A killed node, started again on its data directory and a new port,
// links again and receives what is published after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kill_and_restart() {
    let mut net = ProcNet::create(spec(3, 37));
    let topic = net.topic("t0");
    net.start_all().await;
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let gone = net.id(2);
    net.kill(2).await;
    net.await_status("nodes 0 and 1 lose node 2", true, |all| {
        all[..2]
            .iter()
            .all(|status| status.is_some_and(|status| !active_links(status, topic).contains(&gone)))
    })
    .await;
    net.start(2).await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let mut two = net.stream(2, &[topic]).await;
    let after = net.publish(0, topic, b"after the restart", None).await;
    two.message(&mut net, after.hash.0).await;
}

// Nodes of two devnets on one machine form no session with each other,
// even when one devnet's node is reached at the address of the other
// devnet's node of the same identity: the session binds its deployment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devnets_do_not_mix() {
    let mut first = ProcNet::create(spec(3, 38));
    let mut second = ProcNet::create(spec(2, 39));
    let (a, b) = (first.topic("t0"), second.topic("t0"));
    // The second devnet registers and runs a node with the identity of the
    // first devnet's node 2.
    let seed = pubsub_node::devnet::key_seed(38, "node", 2);
    let twin = second.add_node(seed);
    let signer = pubsub_node::Ed25519Signer::from_seed(&seed);
    register(&mut second, &signer, b);
    // The first devnet's nodes 0 and 1 are registered in the second too,
    // with no process: only the deployment tells their sessions apart.
    for i in 0..2 {
        let stranger =
            pubsub_node::Ed25519Signer::from_seed(&pubsub_node::devnet::key_seed(38, "node", i));
        register(&mut second, &stranger, b);
    }
    second.start_all().await;
    let impostor = first.id(2);
    assert_eq!(second.id(twin), impostor);
    // The first devnet's node 2 does not run; its endpoint is the twin's
    // address.
    first.start(0).await;
    first.start(1).await;
    let stranger = second.statuses()[twin]
        .as_ref()
        .expect("a status")
        .listen
        .clone()
        .expect("an address");
    let address: std::net::SocketAddr = stranger.parse().expect("an address");
    first.transact(|turn| {
        let registries = turn.manifest().registries()?;
        let epoch = tx::epoch_now(&turn.ledger, turn.now)?;
        let std::net::IpAddr::V4(ip) = address.ip() else {
            unreachable!()
        };
        let endpoint = pubsub_node::chain::Endpoint {
            host: pubsub_node::chain::HostAddr::V4(ip.octets()),
            port: address.port(),
        };
        Ok((
            tx::update_node(
                &registries,
                &turn.ledger,
                &impostor,
                None,
                Some(vec![endpoint]),
                epoch,
            )?,
            (),
        ))
    });
    first.rotate().await;
    second.rotate().await;
    first.await_full_mesh(a, &[0, 1]).await;
    second.await_full_mesh(b, &[0, 1, twin]).await;
    // Twenty slots of dialling, each seen by every node of the first; its
    // nodes asked node 2 for a link, and none was made.
    let target = first.advance(20);
    first
        .await_status(
            "the first devnet's nodes see twenty more slots",
            false,
            |all| all.iter().flatten().all(|status| status.now_slot >= target),
        )
        .await;
    let theirs: BTreeSet<[u8; 32]> = (0..2).map(|i| second.id(i)).collect();
    for status in first.statuses().iter().flatten() {
        let asked = status.topics[0]
            .links
            .iter()
            .find(|link| link.peer.0 == impostor)
            .expect("a link asked of node 2");
        assert_eq!(
            asked.state,
            pubsub_node::control::LinkStateView::AwaitingAccept
        );
        assert!(status
            .connected_peers
            .iter()
            .all(|peer| peer.0 != impostor && !theirs.contains(&peer.0)));
    }
    let ours: BTreeSet<[u8; 32]> = (0..2).map(|i| first.id(i)).collect();
    for status in second.statuses().iter().flatten() {
        assert!(status
            .connected_peers
            .iter()
            .all(|peer| !ours.contains(&peer.0)));
    }
}

// A node that shuts down tells its peers, which drop their links to it
// with no slot passing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_stop() {
    let mut net = ProcNet::create(spec(3, 40));
    let topic = net.topic("t0");
    net.start_all().await;
    net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let slot = net.ledger().1;
    let leaving = net.id(2);
    net.stop(2).await;
    net.await_status("nodes 0 and 1 drop their links to node 2", false, |all| {
        all[..2].iter().all(|status| {
            status.is_some_and(|status| !active_links(status, topic).contains(&leaving))
        })
    })
    .await;
    // The harness moved no slot: the links dropped when node 2 left.
    assert_eq!(net.ledger().1, slot);
}

// Of 41 registered identities 7 run: links form only between pairs the
// gate lets through under the epoch's randomness, both ends report them,
// and a message reaches every node of its publisher's component.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate_with_ghost_registrations() {
    let mut net = ProcNet::create(DevnetSpec {
        ghosts: 34,
        ..spec(7, 41)
    });
    let topic = net.topic("t0");
    net.start_all().await;
    net.rotate().await;
    let ids: Vec<[u8; 32]> = (0..7).map(|i| net.id(i)).collect();
    let gate = |status: &StatusView, a: &[u8; 32], b: &[u8; 32]| {
        let eta = &status.epoch.as_ref().expect("an epoch").eta.0;
        let view = status
            .topics
            .iter()
            .find(|view| view.topic.0 == topic)
            .expect("the topic");
        pubsub_node::cip::gate::holds(eta, &topic, a, b, view.bucket_count)
    };
    // A node picks among the pairs the gate passes, ghosts among them:
    // links are asserted sound, not complete. A link to a ghost waits for
    // an answer that does not come; a dial to a running node that failed
    // is tried again a slot later, once its back-off is over, so slots
    // pass until no link between running nodes is half made.
    let running = ids.clone();
    net.await_status(
        "the links between running nodes have settled",
        true,
        |all| {
            all.iter().flatten().all(|status| {
                status.topics.iter().all(|view| {
                    view.links.iter().all(|link| {
                        link.state == pubsub_node::control::LinkStateView::Active
                            || !running.contains(&link.peer.0)
                    })
                })
            })
        },
    )
    .await;
    let statuses: Vec<StatusView> = net.statuses().into_iter().flatten().collect();
    assert_eq!(statuses[0].topics[0].members, 41);
    assert_eq!(statuses[0].topics[0].bucket_count, 2);
    let linked: Vec<BTreeSet<[u8; 32]>> = statuses
        .iter()
        .map(|status| active_links(status, topic))
        .collect();
    for (i, links) in linked.iter().enumerate() {
        for peer in links {
            assert!(
                gate(&statuses[i], &ids[i], peer),
                "a link the gate does not pass"
            );
            let j = ids
                .iter()
                .position(|id| id == peer)
                .expect("a running peer");
            assert!(linked[j].contains(&ids[i]), "a link seen from one end only");
        }
    }
    // The message of a node that can number its stream reaches every node
    // of its component. A node whose own picks are all ghosts heard none
    // of them, and does not.
    let (from, sent) = net
        .publish_through(&[0, 1, 2, 3, 4, 5, 6], topic, b"through the gate", None)
        .await;
    let mut component = BTreeSet::from([from]);
    let mut frontier = vec![from];
    while let Some(i) = frontier.pop() {
        for peer in &linked[i] {
            let j = ids
                .iter()
                .position(|id| id == peer)
                .expect("a running peer");
            if component.insert(j) {
                frontier.push(j);
            }
        }
    }
    // Its own picks that answered are linked to it.
    assert!(component.len() > 1, "the publisher's component has a peer");
    for &i in component.iter().filter(|&&i| i != from) {
        net.stream(i, &[topic])
            .await
            .message(&mut net, sent.hash.0)
            .await;
    }
}

// While the chain cannot be read, the nodes say so, stay in their epoch
// and go on delivering; once it is back and time passes, they rotate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn degraded_hold() {
    let mut net = ProcNet::create(spec(3, 42));
    let topic = net.topic("t0");
    net.start_all().await;
    let epoch = net.rotate().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    // A first publication, while time can pass, opens the stream.
    let mut two = net.stream(2, &[topic]).await;
    let opened = net.publish(0, topic, b"before", None).await;
    two.message(&mut net, opened.hash.0).await;
    let log = net.dir().join("chain/chain.log");
    let away = net.dir().join("chain/chain.log.away");
    std::fs::rename(&log, &away).expect("the log is taken away");
    net.await_status("every node finds the chain unavailable", false, |all| {
        all.iter().flatten().all(|status| {
            status.chain == Some(ChainView::Unavailable) && status.phase == PhaseView::Running
        })
    })
    .await;
    let mut two = net.stream(2, &[topic]).await;
    // The stream is open: the publication is taken at once, with no slot
    // passing.
    let sent = net
        .client(0)
        .await
        .publish(topic, b"while the chain is away", None)
        .await
        .expect("the publication is taken");
    two.message_in_place(&net, sent.hash.0).await;
    std::fs::rename(&away, &log).expect("the log is put back");
    let rotated = net.rotate().await;
    assert_eq!(rotated, epoch + 1);
}

// On the system clock, time passes by itself: three nodes form their mesh,
// deliver a message and rotate with no slot moved by the scenario.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wall_clock_smoke() {
    let mut net = ProcNet::create_on(DevnetSpec {
        clock: DevnetClockKind::System,
        slot_ms: 100,
        epoch_slots: 40,
        ..spec(3, 43)
    });
    let topic = net.topic("t0");
    net.start_all().await;
    net.await_full_mesh(topic, &[0, 1, 2]).await;
    let epoch = epoch_of(net.statuses()[0].as_ref().expect("a status")).0;
    let mut stream = net.stream(1, &[topic]).await;
    let sent = net.publish(0, topic, b"on the wall clock", None).await;
    stream.message(&mut net, sent.hash.0).await;
    net.await_status("the nodes rotate", false, |all| {
        all.iter()
            .flatten()
            .all(|status| status.epoch.as_ref().is_some_and(|line| line.index > epoch))
    })
    .await;
}
