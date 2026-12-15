//! Publishers of both schemes on one restricted topic, in one process
//! (Appendix F, F.4): nodes of the CIP profile over the in-memory network,
//! reading one chain, as in `cip_in_process.rs`.
//!
//! The topic lists node 1's identity key under Ed25519 and an SLH-DSA key
//! that node 2 holds. Every node verifies SLH-DSA but node 3, which is a
//! node built without the scheme: it drops those messages and keeps its
//! links.

#![cfg(feature = "pq-signatures")]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use common::cip::{signer, start_of, ChainKind, NodeOptions, World};
use pubsub_node::chain::DatumPolicy;
use pubsub_node::crypto::built_scheme_verifiers;
use pubsub_node::crypto::slh_dsa::{SlhDsaSigner, SlhDsaVerifier};
use pubsub_node::{
    MessageHash, PublicKey, PublishOutcome, PublishRejection, Signature, SignatureScheme, Signer,
    Verifier,
};

const NODES: [u8; 4] = [0, 1, 2, 3];

/// The nodes that verify SLH-DSA.
const BUILT: [u8; 3] = [0, 1, 2];

const SOON: u64 = 8;

const SLH: SignatureScheme = SignatureScheme::SlhDsaSha2_128s;

/// The SLH-DSA publisher key node 2 holds.
fn slh_key() -> SlhDsaSigner {
    SlhDsaSigner::from_seeds(&[0x51; 16], &[0x52; 16], &[0x53; 16])
}

/// The topic's list: node 1's key under Ed25519, the SLH-DSA key under its
/// scheme.
fn both_schemes() -> DatumPolicy {
    DatumPolicy::restricted([
        (SignatureScheme::Ed25519, signer(1).public_key_bytes()),
        (SLH, slh_key().public_key_bytes()),
    ])
}

/// The options of a node that verifies SLH-DSA and holds `signers`.
fn built(signers: Vec<Arc<dyn Signer>>) -> NodeOptions {
    NodeOptions {
        local_signers: signers,
        scheme_verifiers: built_scheme_verifiers(),
        ..NodeOptions::default()
    }
}

/// The four nodes, node 2 holding `node_2_signer`, meshed in epoch 0, and
/// the two publishers caught up.
async fn meshed(node_2_signer: Arc<dyn Signer>) -> World {
    let mut world = World::new(ChainKind::Memory);
    world.advance_to(1).await;
    world.deploy(both_schemes(), &NODES);
    world.start_node_with(0, built(Vec::new())).await;
    world.start_node_with(1, built(Vec::new())).await;
    world.start_node_with(2, built(vec![node_2_signer])).await;
    world.start_node(3).await;
    world.advance_to(start_of(0) - 1).await;
    world
        .until("the full mesh of epoch 0", SOON, |world| {
            world.full_mesh(0, &NODES)
        })
        .await;
    let topic = world.topic();
    world
        .until(
            "the publishers know where their streams stand",
            SOON,
            |world| {
                [1, 2]
                    .iter()
                    .all(|n| world.member(*n).told.caught_up(&topic))
            },
        )
        .await;
    world
}

fn accepted(outcome: PublishOutcome) -> (u64, MessageHash) {
    let PublishOutcome::Accepted { sequence, hash, .. } = outcome else {
        panic!("not accepted: {outcome:?}");
    };
    (sequence, hash)
}

// A restricted topic with a publisher of each scheme delivers both streams
// to every node that verifies both. Two publications on the SLH-DSA stream
// asked for together are signed one after the other: consecutive sequence
// numbers, the second naming the first. A node without the scheme takes
// the Ed25519 stream, drops the other, and keeps every link.
#[tokio::test(start_paused = true)]
async fn both_streams_reach_every_node_that_verifies_both() {
    let mut world = meshed(Arc::new(slh_key())).await;
    let topic = world.topic();
    let pq: PublicKey = slh_key().public_key();

    let node_2 = &world.member(2).node;
    let first = node_2.publish_local(topic.clone(), Some(pq.clone()), Arc::from(&b"pq one"[..]));
    let second = node_2.publish_local(topic.clone(), Some(pq.clone()), Arc::from(&b"pq two"[..]));
    let classic =
        world
            .member(1)
            .node
            .publish_local(topic.clone(), None, Arc::from(&b"classic"[..]));
    let (first, second, classic) = tokio::join!(first, second, classic);
    let (first_sequence, first_hash) = accepted(first);
    let (second_sequence, second_hash) = accepted(second);
    let (_, classic_hash) = accepted(classic);
    assert_eq!((first_sequence, second_sequence), (0, 1));

    world
        .until(
            "both streams reach the nodes that verify both",
            SOON,
            |world| {
                [&first_hash, &second_hash, &classic_hash]
                    .iter()
                    .all(|hash| world.all_told(&BUILT, hash))
            },
        )
        .await;
    world
        .until("the Ed25519 stream reaches node 3", SOON, |world| {
            world.all_told(&[3], &classic_hash)
        })
        .await;
    world.advance_to(world.slot() + 2).await;

    for member in &world.members {
        let deliveries = member.told.deliveries();
        let pq_deliveries: Vec<_> = deliveries
            .iter()
            .filter(|delivery| delivery.message.plain.publisher_id.as_public_key() == &pq)
            .collect();
        if member.n == 3 {
            assert!(
                pq_deliveries.is_empty(),
                "node 3 verifies no SLH-DSA signature"
            );
            continue;
        }
        assert_eq!(pq_deliveries.len(), 2, "node {}", member.n);
        for delivery in &pq_deliveries {
            let plain = &delivery.message.plain;
            assert_eq!(plain.scheme, SLH);
            assert_eq!(
                delivery.message.signature.as_bytes().len(),
                SLH.signature_len()
            );
        }
        let second = pq_deliveries
            .iter()
            .find(|delivery| delivery.hash == second_hash)
            .expect("the second");
        assert_eq!(second.message.plain.parent_hash, Some(first_hash.clone()));
    }
    // Node 3 dropped what it cannot verify and kept its links: the mesh
    // stands.
    assert!(world.full_mesh(0, &NODES), "{:#?}", world.standing());
}

/// A signer of the SLH-DSA key that, once armed, says that it began to
/// sign and waits to be let go.
struct Held {
    inner: SlhDsaSigner,
    armed: AtomicBool,
    began: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Signer for Held {
    fn public_key(&self) -> PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Signature {
        if self.armed.load(Ordering::SeqCst) {
            let _ = self.began.lock().expect("not poisoned").send(());
            let _ = self.release.lock().expect("not poisoned").recv();
        }
        self.inner.sign(msg)
    }

    fn scheme(&self) -> SignatureScheme {
        SLH
    }
}

// A publication still being signed when the node shuts down is answered
// that the node stopped, and nothing of it is published.
#[tokio::test(start_paused = true)]
async fn a_publication_still_signing_at_shutdown_is_told_that_the_node_stopped() {
    let (began_tx, began) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let held = Arc::new(Held {
        inner: slh_key(),
        armed: AtomicBool::new(false),
        began: Mutex::new(began_tx),
        release: Mutex::new(release_rx),
    });
    let mut world = meshed(Arc::clone(&held) as Arc<dyn Signer>).await;
    let topic = world.topic();
    held.armed.store(true, Ordering::SeqCst);

    let answer = tokio::spawn(world.member(2).node.publish_local(
        topic,
        Some(slh_key().public_key()),
        Arc::from(&b"never sent"[..]),
    ));
    // The signature is being made on a thread of its own.
    tokio::task::spawn_blocking(move || began.recv().expect("signing began"))
        .await
        .expect("the wait");
    // A second publication on the stream: it waits behind the first, or
    // comes after the node stopped. Either way it is answered.
    let behind = tokio::spawn(world.member(2).node.publish_local(
        world.topic(),
        Some(slh_key().public_key()),
        Arc::from(&b"never sent either"[..]),
    ));
    world.stop_node(2).await;
    assert_eq!(
        answer.await.expect("the request's task"),
        PublishOutcome::Rejected(PublishRejection::NodeStopped)
    );
    assert_eq!(
        behind.await.expect("the request's task"),
        PublishOutcome::Rejected(PublishRejection::NodeStopped)
    );
    release.send(()).expect("the signer waits");
    world.advance_to(world.slot() + 2).await;
    for member in &world.members {
        assert!(
            member.told.deliveries().is_empty(),
            "node {} was told of a publication of a stopped node",
            member.n
        );
    }
}

// The node checks, as it starts, that a signer of another scheme signs as
// its key does: one that signs with another key is refused.
#[tokio::test(start_paused = true)]
async fn a_signer_that_does_not_sign_as_its_key_is_refused() {
    struct Impostor;
    impl Signer for Impostor {
        fn public_key(&self) -> PublicKey {
            slh_key().public_key()
        }
        fn sign(&self, msg: &[u8]) -> Signature {
            SlhDsaSigner::from_seeds(&[9; 16], &[9; 16], &[9; 16]).sign(msg)
        }
        fn scheme(&self) -> SignatureScheme {
            SLH
        }
    }
    struct Panicking;
    impl Signer for Panicking {
        fn public_key(&self) -> PublicKey {
            slh_key().public_key()
        }
        fn sign(&self, _: &[u8]) -> Signature {
            panic!("this signer signs nothing")
        }
        fn scheme(&self) -> SignatureScheme {
            SLH
        }
    }
    let good = slh_key();
    let probe = b"anything";
    assert!(SlhDsaVerifier
        .verify(&good.public_key(), probe, &good.sign(probe))
        .is_ok());
    let mut world = World::new(ChainKind::Memory);
    let refused = world
        .try_start_node_with(2, built(vec![Arc::new(Impostor)]))
        .await
        .expect_err("refused");
    assert!(
        refused.contains("does not produce slh-dsa-sha2-128s signatures"),
        "{refused}"
    );
    let unverified = world
        .try_start_node_with(
            2,
            NodeOptions {
                local_signers: vec![Arc::new(slh_key())],
                ..NodeOptions::default()
            },
        )
        .await
        .expect_err("refused");
    assert!(
        unverified.contains("verifies no slh-dsa-sha2-128s signature"),
        "{unverified}"
    );
    // A signer that panics signs nothing, and the node does not start.
    let panicked = world
        .try_start_node_with(2, built(vec![Arc::new(Panicking)]))
        .await
        .expect_err("refused");
    assert!(
        panicked.contains("does not produce slh-dsa-sha2-128s signatures"),
        "{panicked}"
    );
}
