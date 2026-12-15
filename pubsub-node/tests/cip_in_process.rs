//! The first end-to-end slice of the reference implementation: nodes of
//! the CIP profile in one process, over the in-memory network, each
//! reading one shared chain through a follower of its own, with Ed25519
//! keys and the CIP's bytes.
//!
//! A node here is given no topic, no peer and no epoch: it is built from
//! its key and its deployment ([`Node::from_parts`](pubsub_node::Node)),
//! and a slot ticker and a follower loop are attached. Everything else it
//! reads from the chain. The tests put a deployment on that chain, move
//! the wall clock, and read the nodes' getters.
//!
//! The runtime's clock is paused and the wall clock is set by hand
//! (`common::cip`), so no test waits in real time.

mod common;

use std::collections::BTreeSet;

use common::cip::{
    cutoff_of, eta_of, hash_of, identity, key, start_of, ChainKind, NodeOptions, World, EPOCH_SLOTS,
};
use pubsub_node::chain::{DatumPolicy, Slot};
use pubsub_node::cip::message::{preimage, MessageFields, ZERO_PARENT};
use pubsub_node::epoch::{ChainStatus, DegradedPolicy};
use pubsub_node::{
    AppNotification, Ed25519Verifier, EpochConfig, EpochIndex, EpochPhase, LinkState, Message,
    Origin, PeerDirectory, SignedMessage, Verifier,
};
use sha2::{Digest, Sha256};

/// The five nodes most tests register and run.
const FIVE: [u8; 5] = [0, 1, 2, 3, 4];

/// How many slots a wait for a topology or a message is given. An epoch's
/// links are asked for at its first slot and again 1, 2 and 4 slots
/// later, for the nodes that had not reached the epoch when they were
/// first asked.
const SOON: u64 = 8;

/// A world whose chain holds, from slot 1, a deployment with the topic
/// under `policy` and the nodes numbered `registered`, and in which the
/// nodes numbered `running` run.
async fn world(kind: ChainKind, policy: DatumPolicy, registered: &[u8], running: &[u8]) -> World {
    let mut world = World::new(kind);
    world.advance_to(1).await;
    world.deploy(policy, registered);
    for n in running {
        world.start_node(*n).await;
    }
    world
}

/// [`world`] with the five nodes registered and running, moved on until
/// they form the full mesh of epoch 0.
async fn meshed(kind: ChainKind, policy: DatumPolicy) -> World {
    let mut world = world(kind, policy, &FIVE, &FIVE).await;
    world.advance_to(start_of(0) - 1).await;
    world
        .until("the full mesh of epoch 0", SOON, |world| {
            world.full_mesh(0, &FIVE)
        })
        .await;
    world
}

/// A restricted policy that lists the keys of the nodes numbered `nodes`.
fn listing(nodes: &[u8]) -> DatumPolicy {
    DatumPolicy::restricted_ed25519(
        nodes
            .iter()
            .map(|n| common::cip::signer(*n).public_key_bytes()),
    )
}

/// Publishes `message` at every node of the world: each takes it as a
/// local publication and decides for itself.
fn publish_everywhere(world: &World, message: &SignedMessage) {
    for member in &world.members {
        member.node.publish(message.clone());
    }
}

/// Sends `message` from the numbered node straight to every other node
/// of the world, as a message of the topic that a peer hands over: each
/// takes it on the receive path, from that sender, and decides for itself.
/// The sender does not take it itself.
async fn send_to_the_others(world: &World, from: u8, message: &SignedMessage) {
    let sender = world.member(from);
    for member in &world.members {
        if member.n != from {
            sender
                .node
                .send(&member.id, Message::Dissemination(message.clone()))
                .await
                .expect("the network takes the message");
        }
    }
}

// ---- epoch 0 --------------------------------------------------------------------------

async fn five_nodes_reach_the_full_mesh_in_epoch_0(kind: ChainKind) {
    let mut world = world(kind, DatumPolicy::Open, &FIVE, &FIVE).await;

    // Up to the last slot before epoch 0 no node is in an epoch: it
    // subscribes to nothing and holds no link, whatever it has read.
    world.advance_to(start_of(0) - 1).await;
    for member in &world.members {
        assert_eq!(member.node.epoch_status().phase, EpochPhase::Idle);
        assert_eq!(member.epoch(), None);
        assert!(member.node.subscriptions().is_empty());
        assert!(member.has_no_link());
        assert!(!member.node.is_synced());
    }

    world
        .until("the full mesh of epoch 0", SOON, |world| {
            world.full_mesh(0, &FIVE)
        })
        .await;
    assert!(world.slot() >= start_of(0));
    assert!(world.slot() < start_of(1));

    // Every node derived the same epoch from the chain: its slots, its
    // randomness and the snapshot of the registries at its cutoff.
    let digest = world.members[0].node.epoch_status().snapshot_digest;
    assert!(digest.is_some());
    for member in &world.members {
        let status = member.node.epoch_status();
        assert_eq!(status.phase, EpochPhase::Running);
        assert_eq!(status.index, Some(EpochIndex::new(0)));
        assert_eq!(status.start_slot, Some(Slot(start_of(0))));
        assert_eq!(status.end_slot, Some(Slot(start_of(1))));
        assert_eq!(status.snapshot_digest, digest);
        assert_eq!(status.now, Slot(world.slot()));
        // Its follower reads the chain, and has read it past the cutoff
        // of the epoch: the snapshot is of a confirmed position.
        let Some(ChainStatus::Healthy { horizon }) = status.chain else {
            panic!("node {} does not follow the chain: {status:?}", member.n);
        };
        assert!(horizon.slot.0 > cutoff_of(0), "{horizon:?}");
        assert!(horizon.slot.0 <= world.slot(), "{horizon:?}");
        let epoch = member.node.epoch_context().expect("in epoch 0");
        assert_eq!(epoch.randomness, eta_of(0));
        assert_eq!(member.node.subscriptions(), vec![world.topic()]);
        assert!(member.node.is_synced());
        // Four links, each in both directions, and nothing else.
        assert_eq!(member.node.upstream_relays().len(), 4);
        assert_eq!(member.node.downstream_relays().len(), 4);
        assert!(member.node.upstream_publishers().is_empty());
        assert!(member.node.downstream_publishers().is_empty());
        // What its follower wrote for a transport: who is registered.
        for n in FIVE {
            assert!(member.book.is_registered(&identity(n)));
        }
        assert!(!member.book.is_registered(&identity(9)));
    }
}

#[tokio::test(start_paused = true)]
async fn five_nodes_reach_the_full_mesh_in_epoch_0_from_a_devnet_chain() {
    five_nodes_reach_the_full_mesh_in_epoch_0(ChainKind::Devnet).await;
}

#[tokio::test(start_paused = true)]
async fn five_nodes_reach_the_full_mesh_in_epoch_0_from_a_chain_in_memory() {
    five_nodes_reach_the_full_mesh_in_epoch_0(ChainKind::Memory).await;
}

// ---- a message ------------------------------------------------------------------------

async fn a_message_published_at_one_node_reaches_all_with_the_same_hash(kind: ChainKind) {
    let mut world = meshed(kind, DatumPolicy::Open).await;

    // Signed by node 3's key under the CIP's encodings, published at
    // node 3.
    let message = world.message(3, 1, None, b"the first message");
    let hash = hash_of(&message);
    world.member(3).node.publish(message.clone());
    world
        .until("the message reaches every node", SOON, |world| {
            world.all_told(&FIVE, &hash)
        })
        .await;

    for member in &world.members {
        // Told once, with the message as it was signed and its hash.
        let deliveries = member.told.deliveries();
        assert_eq!(deliveries.len(), 1, "node {}", member.n);
        assert_eq!(deliveries[0].hash, hash);
        assert_eq!(deliveries[0].message, message);
        assert_eq!(deliveries[0].first_epoch.get(), 0);
        if member.n == 3 {
            assert_eq!(deliveries[0].origin, Origin::Local);
        } else {
            // From a peer it holds a link with.
            let Origin::Peer(from) = &deliveries[0].origin else {
                panic!("node {} took the message as its own", member.n);
            };
            assert!(member.linked(&world.topic()).contains(from));
        }
        // And kept in the list of what it received.
        let received = member.node.received_messages();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].message, Message::Dissemination(message.clone()));
    }

    // The hash and the signature are the CIP's, computed here from the
    // message's fields and the publisher's key alone.
    let topic = world.topic();
    let publisher = common::cip::signer(3).public_key_bytes();
    let signed = preimage(&MessageFields {
        topic: topic.id().expect("a 32-byte identifier"),
        publisher: &publisher,
        parent: &ZERO_PARENT,
        sequence: 1,
        timestamp_ms: message.plain.timestamp.as_millis(),
        payload: b"the first message",
    });
    assert_eq!(
        hash.as_bytes().as_slice(),
        Sha256::digest(&signed).as_slice()
    );
    assert!(Ed25519Verifier
        .verify(&key(3), &signed, &message.signature)
        .is_ok());
    assert_eq!(message.signature.as_bytes().len(), 64);
}

#[tokio::test(start_paused = true)]
async fn a_message_published_at_one_node_reaches_all_with_the_same_hash_over_a_devnet_chain() {
    a_message_published_at_one_node_reaches_all_with_the_same_hash(ChainKind::Devnet).await;
}

#[tokio::test(start_paused = true)]
async fn a_message_published_at_one_node_reaches_all_with_the_same_hash_over_a_chain_in_memory() {
    a_message_published_at_one_node_reaches_all_with_the_same_hash(ChainKind::Memory).await;
}

// A message whose signature is not its publisher's goes nowhere, and one
// signed under the prototype's encodings is no message of this profile.
#[tokio::test(start_paused = true)]
async fn a_message_that_is_not_signed_as_the_cip_says_reaches_nobody() {
    let mut world = meshed(ChainKind::Devnet, DatumPolicy::Open).await;

    // Node 3's message with the signature of another message of node 3.
    let mut forged = world.message(3, 1, None, b"signed");
    forged.signature = world.message(3, 1, None, b"another").signature;
    let forged_hash = hash_of(&forged);
    publish_everywhere(&world, &forged);

    // Node 3's message, signed by node 3's own key over the bytes the
    // prototype profile signs.
    let prototype = world.message_signed_as_the_prototype(3, 3, b"the prototype's bytes");
    let prototype_hash = hash_of(&prototype);
    assert_ne!(
        prototype.signature,
        world
            .message(3, 3, None, b"the prototype's bytes")
            .signature
    );
    publish_everywhere(&world, &prototype);

    // A message that is signed as the CIP says, after them.
    let honest = world.message(3, 2, None, b"honest");
    let honest_hash = hash_of(&honest);
    world.member(0).node.publish(honest);
    world
        .until("the honest message reaches every node", SOON, |world| {
            world.all_told(&FIVE, &honest_hash)
        })
        .await;
    for member in &world.members {
        assert_eq!(member.told.delivered_hashes(), vec![honest_hash.clone()]);
        assert!(!member.told.delivered_hashes().contains(&forged_hash));
        assert!(!member.told.delivered_hashes().contains(&prototype_hash));
    }
}

// The same two messages handed over a link, by a node that holds one with
// every other: none takes either, and each gives up its link with the
// node that handed it one.
#[tokio::test(start_paused = true)]
async fn a_message_a_linked_node_hands_over_that_is_not_signed_as_the_cip_says_is_taken_by_nobody()
{
    let mut world = meshed(ChainKind::Devnet, DatumPolicy::Open).await;
    let topic = world.topic();
    // Past the slots at which the links of the epoch are asked for again:
    // a link given up from here on stays given up for the epoch.
    world.advance_to(start_of(0) + 5).await;
    assert!(world.full_mesh(0, &FIVE));

    // Node 4 hands every other node a message of node 2 with the
    // signature of another message.
    let mut forged = world.message(2, 1, None, b"signed");
    forged.signature = world.message(2, 1, None, b"another").signature;
    send_to_the_others(&world, 4, &forged).await;
    // Node 3 hands every other node a message of its own, signed by its
    // own key over the bytes the prototype profile signs.
    let prototype = world.message_signed_as_the_prototype(3, 1, b"the prototype's bytes");
    send_to_the_others(&world, 3, &prototype).await;
    world.settle().await;

    for member in &world.members {
        assert!(member.told.deliveries().is_empty(), "node {}", member.n);
        assert!(member.node.received_messages().is_empty());
        // No link is held any more with a node that handed over one of
        // the two; the links with the others stand.
        let kept: BTreeSet<_> = [0, 1, 2]
            .into_iter()
            .filter(|n| *n != member.n)
            .map(identity)
            .collect();
        match member.n {
            0..=2 => assert_eq!(member.linked(&topic), kept, "node {}", member.n),
            // Nodes 3 and 4 were told nothing by the nodes that gave
            // them up, and gave each other up.
            3 => assert!(!member.linked(&topic).contains(&identity(4))),
            _ => assert!(!member.linked(&topic).contains(&identity(3))),
        }
    }

    // A message signed as the CIP says goes on among the three that hold
    // their links, and is not sent to the two.
    let honest = world.message(2, 2, None, b"honest");
    let honest_hash = hash_of(&honest);
    world.member(0).node.publish(honest);
    world
        .until("the honest message reaches the three", SOON, |world| {
            world.all_told(&[0, 1, 2], &honest_hash)
        })
        .await;
    for member in &world.members {
        let expected = if member.n <= 2 {
            vec![honest_hash.clone()]
        } else {
            Vec::new()
        };
        assert_eq!(
            member.told.delivered_hashes(),
            expected,
            "node {}",
            member.n
        );
    }
}

// ---- the next epoch -------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_next_epoch_has_other_randomness_and_forms_the_links_again() {
    let mut world = meshed(ChainKind::Devnet, DatumPolicy::Open).await;
    let topic = world.topic();
    let digest_0 = world.members[0].node.epoch_status().snapshot_digest;

    // A message of epoch 0, which every node takes.
    let early = world.message(1, 1, None, b"in epoch 0");
    let early_hash = hash_of(&early);
    world.member(1).node.publish(early.clone());
    world
        .until("a message of epoch 0 reaches every node", SOON, |world| {
            world.all_told(&FIVE, &early_hash)
        })
        .await;

    // Node 4 goes without a word, in epoch 0. The others keep the links
    // they hold with it: nothing tells them, and a link is not given up
    // within its epoch.
    let gone = world
        .members
        .iter()
        .position(|member| member.n == 4)
        .expect("node 4");
    drop(world.members.remove(gone));
    let four = [0, 1, 2, 3];

    // Up to the last slot of epoch 0 every node is in epoch 0, with its
    // links of epoch 0.
    world.advance_to(start_of(1) - 1).await;
    for member in &world.members {
        assert_eq!(member.epoch(), Some(0));
        assert_eq!(member.node.epoch_status().phase, EpochPhase::Running);
        assert_eq!(member.linked(&topic).len(), 4);
        assert!(member.linked(&topic).contains(&identity(4)));
    }

    // Epoch 1: the four that run form their mesh again.
    world
        .until("the mesh of epoch 1", SOON, |world| {
            world.full_mesh(1, &four)
        })
        .await;
    assert!(world.slot() >= start_of(1));
    assert!(world.slot() < start_of(2));

    assert_ne!(eta_of(0), eta_of(1));
    for member in &world.members {
        let status = member.node.epoch_status();
        assert_eq!(status.phase, EpochPhase::Running);
        assert_eq!(status.index, Some(EpochIndex::new(1)));
        assert_eq!(status.start_slot, Some(Slot(start_of(1))));
        assert_eq!(status.end_slot, Some(Slot(start_of(1) + EPOCH_SLOTS)));
        // The registries did not change between the two cutoffs, the
        // cutoff did: the snapshot is another.
        assert_ne!(status.snapshot_digest, digest_0);
        assert_eq!(
            status.snapshot_digest,
            world.members[0].node.epoch_status().snapshot_digest
        );
        // The randomness is epoch 1's, and not epoch 0's.
        let epoch = member.node.epoch_context().expect("in epoch 1");
        assert_eq!(epoch.randomness, eta_of(1));
        assert_ne!(epoch.randomness, eta_of(0));

        // No link of epoch 0 was carried over. Node 4 is in the snapshot
        // of epoch 1 as well, so each node asked it for a link again, and
        // no answer came: the link it held with node 4 is gone, and what
        // it holds instead is a request that is not answered.
        assert!(!member.linked(&topic).contains(&identity(4)));
        let asked: Vec<LinkState> = member
            .node
            .upstream_relays()
            .into_iter()
            .filter(|(peer, _, _)| *peer == identity(4))
            .map(|(_, _, state)| state)
            .collect();
        assert_eq!(asked, vec![LinkState::AwaitingAccept]);
        assert!(!member
            .node
            .downstream_relays()
            .iter()
            .any(|(peer, _)| *peer == identity(4)));
    }

    // The message of epoch 0, handed over the links of epoch 1 again by
    // a node that holds them, is one every node has: none takes it a
    // second time, and none gives up a link for it.
    send_to_the_others(&world, 1, &early).await;
    world.settle().await;
    assert!(world.full_mesh(1, &four));

    // The links of epoch 1 carry a message.
    let message = world.message(0, 1, None, b"in epoch 1");
    let hash = hash_of(&message);
    world.member(0).node.publish(message);
    world
        .until("a message of epoch 1 reaches every node", SOON, |world| {
            world.all_told(&four, &hash)
        })
        .await;
    for member in &world.members {
        let deliveries = member.told.deliveries();
        assert_eq!(
            member.told.delivered_hashes(),
            vec![early_hash.clone(), hash.clone()]
        );
        assert_eq!(deliveries[0].first_epoch.get(), 0);
        assert_eq!(deliveries[1].first_epoch.get(), 1);
    }
}

// ---- a revocation at the tip ----------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_policy_change_at_the_tip_revokes_a_publisher() {
    // The topic lists the keys of nodes 0 and 1 as its publishers.
    let mut world = meshed(ChainKind::Devnet, listing(&[0, 1])).await;

    // A message of node 0 is accepted by every node, wherever it is
    // published.
    let before = world.message(0, 1, None, b"while listed");
    let before_hash = hash_of(&before);
    publish_everywhere(&world, &before);
    world
        .until("the listed publisher's message", SOON, |world| {
            world.all_told(&FIVE, &before_hash)
        })
        .await;
    // A key the topic does not list is refused by every node.
    let unlisted = world.message(2, 1, None, b"never listed");
    let unlisted_hash = hash_of(&unlisted);
    publish_everywhere(&world, &unlisted);

    // The owner takes node 0 off the list. The change is confirmed in
    // epoch 0, after the cutoff of epoch 0 and before the cutoff of epoch
    // 1: the snapshot the nodes are in still lists node 0.
    assert!(world.slot() > cutoff_of(0));
    assert!(world.slot() < cutoff_of(1));
    world.set_policy(listing(&[1]));
    world.advance_to(world.slot() + 2).await;
    assert!(world.slot() < cutoff_of(1));
    for member in &world.members {
        assert_eq!(member.epoch(), Some(0));
    }

    // Node 0's next message is refused by every node, its own among them.
    let after = world.message(0, 2, Some(before_hash.clone()), b"after the change");
    let after_hash = hash_of(&after);
    publish_everywhere(&world, &after);
    // So is one that node 0 hands the others over the links it holds with
    // them. It costs node 0 no link: its signature is its own.
    let handed = world.message(0, 3, Some(before_hash.clone()), b"over a link");
    let handed_hash = hash_of(&handed);
    send_to_the_others(&world, 0, &handed).await;
    world.settle().await;
    assert!(world.full_mesh(0, &FIVE));
    // Node 1 is still listed, and its message goes through after it.
    let kept = world.message(1, 1, None, b"still listed");
    let kept_hash = hash_of(&kept);
    world.member(4).node.publish(kept);
    world
        .until("the message of the publisher still listed", SOON, |world| {
            world.all_told(&FIVE, &kept_hash)
        })
        .await;
    for member in &world.members {
        assert_eq!(
            member.told.delivered_hashes(),
            vec![before_hash.clone(), kept_hash.clone()],
            "node {}",
            member.n,
        );
        assert!(!member.told.delivered_hashes().contains(&after_hash));
        assert!(!member.told.delivered_hashes().contains(&handed_hash));
        assert!(!member.told.delivered_hashes().contains(&unlisted_hash));
    }

    // The revocation holds in the next epoch too, whose snapshot has the
    // policy as it was changed.
    world
        .until("the mesh of epoch 1", 2 * EPOCH_SLOTS, |world| {
            world.full_mesh(1, &FIVE)
        })
        .await;
    publish_everywhere(&world, &after);
    let later = world.message(1, 2, Some(kept_hash.clone()), b"in epoch 1");
    let later_hash = hash_of(&later);
    world.member(4).node.publish(later);
    world
        .until("a message in epoch 1", SOON, |world| {
            world.all_told(&FIVE, &later_hash)
        })
        .await;
    for member in &world.members {
        assert_eq!(
            member.told.delivered_hashes(),
            vec![before_hash.clone(), kept_hash.clone(), later_hash.clone()],
        );
    }
}

// ---- a registration after the cutoff --------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_node_registered_after_the_cutoff_takes_part_from_the_next_epoch() {
    // Six nodes run; five are registered when the deployment is made.
    let six = [0, 1, 2, 3, 4, 5];
    let mut world = world(ChainKind::Devnet, DatumPolicy::Open, &FIVE, &six).await;

    // Node 5 registers one slot after the cutoff of epoch 0.
    world.advance_to(cutoff_of(0) + 1).await;
    world.register(5);
    world.advance_to(start_of(0) - 1).await;
    world
        .until("the full mesh of epoch 0", SOON, |world| {
            world.full_mesh(0, &FIVE)
        })
        .await;

    // Node 5 reads the same chain and is in epoch 0 with the others, on
    // the same snapshot. It is not in that snapshot: it subscribes to
    // nothing, holds no link, and no node holds one with it.
    world.advance_to(world.slot() + SOON).await;
    assert!(world.slot() < start_of(1));
    assert!(world.full_mesh(0, &FIVE));
    let newcomer = world.member(5);
    assert_eq!(newcomer.epoch(), Some(0));
    assert_eq!(
        newcomer.node.epoch_status().snapshot_digest,
        world.member(0).node.epoch_status().snapshot_digest,
    );
    assert!(newcomer.node.subscriptions().is_empty());
    assert!(newcomer.has_no_link());
    // Its registration is on the chain all the same, and a transport is
    // told so: it may open a session before a snapshot holds it.
    assert!(world.member(0).book.is_registered(&identity(5)));

    // A message of epoch 0 reaches the five and not node 5, and node 5
    // may not publish: an open topic takes the nodes of the snapshot.
    let message = world.message(0, 1, None, b"in epoch 0");
    let hash = hash_of(&message);
    world.member(0).node.publish(message);
    let early = world.message(5, 1, None, b"too early");
    publish_everywhere(&world, &early);
    // Nor is a message taken from node 5: one of node 0, signed as the
    // CIP says, that node 5 hands each of the five. It holds no link with
    // them, and a message is taken from a peer over a link only.
    let stray = world.message(0, 2, Some(hash.clone()), b"from a node with no link");
    let stray_hash = hash_of(&stray);
    send_to_the_others(&world, 5, &stray).await;
    world
        .until("a message of epoch 0", SOON, |world| {
            world.all_told(&FIVE, &hash)
        })
        .await;
    assert!(world.member(5).told.deliveries().is_empty());
    for n in FIVE {
        assert_eq!(world.member(n).told.delivered_hashes(), vec![hash.clone()]);
        assert!(!world
            .member(n)
            .told
            .delivered_hashes()
            .contains(&stray_hash));
    }
    // The same message published at node 0 is taken by the five: it was
    // refused for where it came from, not for what it is.
    world.member(0).node.publish(stray);
    world
        .until(
            "the message, from a node that may publish it",
            SOON,
            |world| world.all_told(&FIVE, &stray_hash),
        )
        .await;
    assert!(world.member(5).told.deliveries().is_empty());

    // Up to the last slot of epoch 0 nothing changes for node 5.
    world.advance_to(start_of(1) - 1).await;
    assert_eq!(world.member(5).epoch(), Some(0));
    assert!(world.member(5).has_no_link());
    assert!(world.full_mesh(0, &FIVE));

    // In epoch 1, whose cutoff is after its registration, it is one of
    // six: it subscribes to the topic and the six form the full mesh.
    world
        .until("the full mesh of the six in epoch 1", SOON, |world| {
            world.full_mesh(1, &six)
        })
        .await;
    assert_eq!(world.member(5).node.subscriptions(), vec![world.topic()]);
    let peers: BTreeSet<_> = FIVE.iter().map(|n| identity(*n)).collect();
    assert_eq!(world.member(5).linked(&world.topic()), peers);

    // And it publishes: its message reaches all six.
    let message = world.message(5, 2, None, b"from the newcomer");
    let hash = hash_of(&message);
    world.member(5).node.publish(message);
    world
        .until("the newcomer's message", SOON, |world| {
            world.all_told(&six, &hash)
        })
        .await;
}

// ---- the ledger's beacon ---------------------------------------------------------------

/// The randomness of epoch `epoch` under the ledger's beacon, whose ledger
/// epoch has the nonce `nonce`, computed apart from any node.
fn ledger_eta(nonce: [u8; 32], epoch: u64) -> pubsub_node::epoch::EpochRandomness {
    pubsub_node::epoch::derive_eta_ledger(&common::cip::PARAMS, &nonce, EpochIndex::new(epoch))
}

// Five nodes on a chain of a Cardano network, whose deployment takes its
// randomness from the ledger's epoch nonces, with the least notice equal
// to the longest lead of a cutoff. Epochs 0 and 1 start in ledger epoch
// 0, whose nonce is had: the nodes run them with randomness of that
// nonce. Epoch 2 starts in ledger epoch 1, whose nonce the source does
// not report yet: the beacon says not yet, and the nodes keep epoch 1 a
// while past its end. Once the nonce is there they install epoch 2, with
// randomness of it.
#[tokio::test(start_paused = true)]
async fn with_the_ledger_beacon_the_nodes_wait_at_a_ledger_epoch_boundary_for_its_nonce() {
    const FIRST: [u8; 32] = [0x10; 32];
    const SECOND: [u8; 32] = [0x11; 32];
    let mut world = World::with_ledger_beacon();
    world.set_ledger_nonce(0, FIRST);
    world.advance_to(1).await;
    world.deploy(DatumPolicy::Open, &FIVE);
    for n in FIVE {
        world.start_node(n).await;
    }
    world.advance_to(start_of(0) - 1).await;
    for epoch in [0, 1] {
        world
            .until(
                "the full mesh of an epoch of ledger epoch 0",
                SOON + EPOCH_SLOTS,
                |world| world.full_mesh(epoch, &FIVE),
            )
            .await;
        for member in &world.members {
            let context = member.node.epoch_context().expect("in an epoch");
            assert_eq!(context.randomness, ledger_eta(FIRST, epoch));
        }
    }

    // Ledger epoch 1 begins at slot 50, epoch 2 at slot 60.
    world.advance_to(start_of(2) + 2).await;
    for member in &world.members {
        assert_eq!(member.epoch(), Some(1));
        assert!(
            matches!(member.node.epoch_status().phase, EpochPhase::Overrun { .. }),
            "{:?}",
            member.node.epoch_status().phase
        );
    }

    world.set_ledger_nonce(1, SECOND);
    world
        .until("the full mesh of epoch 2", SOON, |world| {
            world.full_mesh(2, &FIVE)
        })
        .await;
    assert!(world.slot() < start_of(3));
    for member in &world.members {
        let context = member.node.epoch_context().expect("in epoch 2");
        assert_eq!(context.randomness, ledger_eta(SECOND, 2));
    }
}

// ---- a rollback deeper than the confirmation depth ----------------------------------------

// The chain loses its last blocks, all of them empty and after the
// cutoff of the running epoch: the history read again holds the same
// snapshot, and the nodes go on in their epoch and into the next.
#[tokio::test(start_paused = true)]
async fn a_deep_rollback_that_changes_no_snapshot_changes_nothing() {
    let mut world = meshed(ChainKind::Memory, DatumPolicy::Open).await;
    world.advance_to(start_of(0) + 4).await;
    let height = world.chain_height();
    let reads = world.reads_from_the_first_block();
    world.roll_back_to(height - 4);
    world.advance_to(start_of(0) + 8).await;
    // Every reader noticed, and read the chain again from the start.
    assert_eq!(reads.len(), world.members.len());
    let again = world.reads_from_the_first_block();
    assert!(
        reads
            .iter()
            .zip(&again)
            .all(|(before, after)| after > before),
        "every reader reads the chain again: {reads:?} then {again:?}"
    );
    for member in &world.members {
        assert_eq!(member.epoch(), Some(0));
        assert_eq!(member.node.epoch_status().phase, EpochPhase::Running);
    }
    world
        .until("the full mesh of epoch 1", SOON + EPOCH_SLOTS, |world| {
            world.full_mesh(1, &FIVE)
        })
        .await;
}

// The chain loses the block that registered node 5 before the cutoff of
// epoch 0, in which the nodes run: the snapshot of epoch 0 read again is
// another, and every node stops. The next epoch is read from the chain
// as it is, and the nodes take part in it.
#[tokio::test(start_paused = true)]
async fn a_deep_rollback_that_changes_the_running_snapshot_stops_the_node_until_the_next_epoch() {
    let mut world = world(ChainKind::Memory, DatumPolicy::Open, &FIVE, &FIVE).await;
    world.advance_to(2).await;
    let before = world.chain_height();
    world.register(5);
    world.advance_to(start_of(0) + 1).await;
    world
        .until("every node in epoch 0", SOON, |world| {
            world.members.iter().all(|member| {
                member.epoch() == Some(0) && member.node.epoch_status().phase == EpochPhase::Running
            })
        })
        .await;
    world.roll_back_to(before);
    world
        .until("every node stopped", SOON, |world| {
            world.members.iter().all(|member| {
                matches!(member.node.epoch_status().phase, EpochPhase::Stopped { .. })
            })
        })
        .await;
    assert!(world.slot() < start_of(1));

    world
        .until("the full mesh of epoch 1", SOON + EPOCH_SLOTS, |world| {
            world.full_mesh(1, &FIVE)
        })
        .await;
}

// ---- frozen-snapshot mode -------------------------------------------------------------

// Five nodes under the policy that freezes, whose chain goes away in
// epoch 0 before epoch 1 is prepared: at the end of epoch 0 each freezes
// on it, at the same time and into the same frozen epoch, and a message
// published in each of three frozen epochs after it reaches all five.
// Every frozen epoch has the snapshot of epoch 0 and randomness that is
// not the chain's. When the chain comes back the nodes install the
// epochs it gives, are told so, and deliver again.
#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)] // Three frozen epochs, then the chain's, in order.
async fn five_nodes_whose_chain_goes_away_deliver_in_frozen_epochs_and_return_to_the_chain() {
    let mut world = World::new(ChainKind::Memory);
    world.advance_to(1).await;
    world.deploy(DatumPolicy::Open, &FIVE);
    for n in FIVE {
        world
            .start_node_with(
                n,
                NodeOptions {
                    epoch: EpochConfig {
                        degraded_policy: DegradedPolicy::Freeze,
                        max_hold_epochs: 0,
                        ..EpochConfig::default()
                    },
                    ..NodeOptions::default()
                },
            )
            .await;
    }
    world.advance_to(start_of(0) - 1).await;
    world
        .until("the full mesh of epoch 0", SOON, |world| {
            world.full_mesh(0, &FIVE)
        })
        .await;
    let chain_snapshot = world.member(0).node.epoch_status().snapshot_digest;
    world.advance_to(start_of(0) + 2).await;
    world.set_chain_away(true);

    for (epoch, publisher) in [(1, 0), (2, 1), (3, 2)] {
        world.advance_to(start_of(epoch) - 1).await;
        world
            .until("a frozen epoch, meshed", SOON, |world| {
                world.full_mesh(epoch, &FIVE)
            })
            .await;
        let contexts: BTreeSet<_> = world
            .members
            .iter()
            .map(|member| {
                let status = member.node.epoch_status();
                assert_eq!(
                    status.frozen.map(|frozen| frozen.since_epoch),
                    Some(EpochIndex::new(1)),
                    "node {}",
                    member.n
                );
                assert_eq!(status.snapshot_digest, chain_snapshot);
                let context = member.node.epoch_context().expect("an epoch");
                assert_ne!(context.randomness, eta_of(epoch));
                (context.index, context.randomness.as_bytes().to_vec())
            })
            .collect();
        assert_eq!(contexts.len(), 1, "one frozen context: {contexts:?}");

        let message = world.message(publisher, 1, None, b"while the chain is away");
        let hash = hash_of(&message);
        world.member(publisher).node.publish(message);
        world
            .until("the message reaches every node", SOON, |world| {
                world.all_told(&FIVE, &hash)
            })
            .await;
    }

    world.set_chain_away(false);
    world
        .until("back on the chain", 2 * EPOCH_SLOTS, |world| {
            world.members.iter().all(|member| {
                member.node.epoch_status().frozen.is_none()
                    && member
                        .node
                        .epoch_context()
                        .is_some_and(|context| context.randomness == eta_of(context.index.get()))
            })
        })
        .await;
    let back = world.member(0).epoch().expect("an epoch");
    world
        .until(
            "the full mesh on the chain's epoch",
            2 * EPOCH_SLOTS,
            |world| world.full_mesh(back, &FIVE) || world.full_mesh(back + 1, &FIVE),
        )
        .await;
    let message = world.message(3, 1, None, b"the chain is back");
    let hash = hash_of(&message);
    world.member(3).node.publish(message);
    world
        .until("the message reaches every node", SOON, |world| {
            world.all_told(&FIVE, &hash)
        })
        .await;
    for member in &world.members {
        let told = member.told.frozen();
        assert_eq!(told.len(), 2, "node {}: {told:?}", member.n);
        assert_eq!(
            told[0],
            AppNotification::FrozenEntered {
                epoch: EpochIndex::new(1),
                snapshot_digest: chain_snapshot.expect("a snapshot"),
                pinned: false,
            }
        );
        assert!(
            matches!(told[1], AppNotification::FrozenLeft { epoch } if epoch.get() >= 3),
            "node {}: {told:?}",
            member.n
        );
    }
}
