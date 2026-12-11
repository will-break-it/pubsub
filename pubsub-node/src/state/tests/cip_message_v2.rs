//! Version 2 messages on the message path of the CIP profile: a publisher
//! of another scheme than Ed25519 (Appendix F, F.3).
//!
//! The states install their epoch from a snapshot whose topic is
//! restricted to two publishers: node 4 under Ed25519, and node 6's key
//! under SLH-DSA-SHA2-128s ([`snapshot_v2`]). The SLH-DSA verifier is a
//! stand-in the tests install ([`Stub`]): it takes a signature to be valid
//! when it begins with the SHA-256 of the signed bytes and is zero after
//! that, so that a test can make a valid signature and spoil one without
//! the scheme, which the node is not built with here. Both verifiers
//! count what they are asked.
//!
//! A check that comes before the signature is asserted to ask neither
//! verifier; one that fails after it, to have asked once.

use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use super::super::*;
use super::cip_catch_up::{strategies_with, Mesh, SECRET};
use super::cip_message::{
    delivery, forwarded, forwards, hash_of, id, key, link, notifications, plain, profile, sign,
    store, topic_t, CAST, EPOCH, NODE,
};
use super::cip_recovery::{snapshot_with, RETENTION, START};
use super::*;
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::{Signature, VerifyError};
use crate::recovery::{ChainCheck, Delivery, StreamKey};
use crate::PublisherId;

const SLH: SignatureScheme = SignatureScheme::SlhDsaSha2_128s;

/// The publisher whose key the topic lists under Ed25519.
const ED: u16 = 4;

/// The publisher whose key the topic lists under SLH-DSA.
const PQ: u16 = 6;

// ---- fixtures --------------------------------------------------------------

/// A verifier that counts what it is asked and hands the question on.
struct Counting {
    asked: AtomicUsize,
    inner: Box<dyn Verifier>,
}

impl Counting {
    fn of(inner: impl Verifier + 'static) -> Arc<Self> {
        Arc::new(Self {
            asked: AtomicUsize::new(0),
            inner: Box::new(inner),
        })
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl Verifier for Counting {
    fn verify(&self, key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), VerifyError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.inner.verify(key, msg, sig)
    }
}

/// The stand-in for SLH-DSA: valid is the SHA-256 of the signed bytes
/// followed by zeros, to the scheme's length.
struct Stub;

fn stub_signature(signed: &[u8]) -> Vec<u8> {
    let mut signature = Sha256::digest(signed).to_vec();
    signature.resize(SLH.signature_len(), 0);
    signature
}

impl Verifier for Stub {
    fn verify(&self, _key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), VerifyError> {
        if sig.as_bytes() == stub_signature(msg).as_slice() {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}

/// The snapshot of these tests: the nodes 0 to 7 registered on the topic,
/// which is restricted to node [`ED`] under Ed25519 and node [`PQ`]'s key
/// under SLH-DSA.
fn snapshot_v2() -> RegistrySnapshot {
    cip_snapshot(
        (0..CAST).map(|n| (id(n), cip_active([topic_t()]))),
        [(
            topic_t(),
            TopicRecord {
                policy: PublicationPolicy::Restricted([key(ED), key(PQ)].into()),
                retention: RETENTION,
                ends_at: None,
                schemes: [(key(PQ), SLH)].into(),
            },
        )],
    )
}

/// What a node of these tests verifies with.
struct Verifiers {
    ed25519: Arc<Counting>,
    slh: Arc<Counting>,
}

/// Node `n` in epoch [`EPOCH`] of `snapshot`, under the recovery settings
/// given, with active links on the topic with the nodes numbered
/// `linked`, all of which it selected. With `slh`, it has the SLH-DSA
/// stand-in; without, it was built without a verifier for the scheme.
/// Unless `asking`, its catch-up round is taken to be over.
fn node_of(
    n: u16,
    snapshot: RegistrySnapshot,
    settings: RecoveryConfig,
    linked: &[u16],
    slh: bool,
    asking: bool,
) -> (NodeState, Verifiers) {
    let verifiers = Verifiers {
        ed25519: Counting::of(Ed25519Verifier),
        slh: Counting::of(Stub),
    };
    let mut state = cip_state_recovering(
        Arc::clone(&verifiers.ed25519) as Arc<dyn Verifier>,
        Arc::new(cip_signer(n)),
        strategies_with(n, SECRET, linked),
        settings,
    );
    if slh {
        state.install_verifier(SLH, Arc::clone(&verifiers.slh) as Arc<dyn Verifier>);
    }
    let _ = cip_install(&mut state, EPOCH, snapshot);
    for peer in linked {
        link(&mut state, &topic_t(), *peer);
    }
    if !asking {
        super::cip_message::caught_up(&mut state, &topic_t());
    }
    (state, verifiers)
}

/// The node under test on the restricted topic, with links with the
/// nodes 1, 2 and 3 and the SLH-DSA stand-in.
fn node() -> (NodeState, Verifiers) {
    node_of(
        NODE,
        snapshot_v2(),
        RecoveryConfig::default(),
        &[1, 2, 3],
        true,
        false,
    )
}

/// `plain` as a message of node `publisher`'s key under SLH-DSA, signed by
/// the stand-in.
fn slh_signed(plain: PlainMessage) -> SignedMessage {
    let plain = PlainMessage {
        scheme: SLH,
        ..plain
    };
    let signed = profile()
        .message_preimage(&plain)
        .expect("a message of 32-byte keys has a CIP form");
    let signature = Signature::new(stub_signature(&signed));
    SignedMessage { plain, signature }
}

/// A version 2 message of node `publisher` on the topic, at `sequence`.
fn slh_message(publisher: u16, sequence: u64, payload: &[u8]) -> SignedMessage {
    slh_signed(plain(publisher, topic_t(), sequence, payload))
}

/// A chain of `count` version 2 messages of node [`PQ`], each naming the
/// hash of the one before as its parent.
fn slh_chain(count: u64) -> Vec<SignedMessage> {
    let mut chain: Vec<SignedMessage> = Vec::new();
    for sequence in 0..count {
        let payload = format!("link {sequence}");
        let next = PlainMessage {
            parent_hash: chain.last().map(hash_of),
            ..plain(PQ, topic_t(), sequence, payload.as_bytes())
        };
        chain.push(slh_signed(next));
    }
    chain
}

/// Assert that `message`, as node `from` delivers it, is dropped for
/// `cause` with no effect: the link stays and nobody is told.
fn assert_dropped(state: &mut NodeState, from: u16, message: &SignedMessage, cause: DropCause) {
    let links = (state.upstream.clone(), state.downstream.clone());
    let held = store(state).len();
    let (outcome, effects) = receive_message(state, id(from), message.clone());
    assert_eq!(outcome, Err(cause));
    assert!(effects.is_empty(), "a drop for {cause:?} has no effect");
    assert_eq!((state.upstream.clone(), state.downstream.clone()), links);
    assert_eq!(store(state).len(), held, "nothing is stored");
}

// ---- the message path ------------------------------------------------------

// A message of the SLH-DSA publisher is verified by the SLH-DSA verifier,
// under the version 2 signature input, then stored, delivered and relayed
// as any other: the relays forward the very bytes they were given.
#[test]
fn a_version_2_message_of_a_listed_key_is_verified_under_its_scheme_and_relayed() {
    let (mut state, verifiers) = node();
    let m = slh_message(PQ, 0, b"post-quantum");
    assert_eq!(m.signature.as_bytes().len(), 7_856);

    let (outcome, effects) = receive_message(&mut state, id(1), m.clone());

    assert_eq!(outcome, Ok(()));
    assert_eq!(forwards(&effects), forwarded(&m, &[2, 3]));
    let delivered: Vec<Delivery> = notifications(&effects)
        .into_iter()
        .filter_map(|notification| match notification {
            AppNotification::Delivered(delivery) => Some(*delivery),
            _ => None,
        })
        .collect();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].message, m);
    // The hash is version 2's, which signs the scheme.
    let publisher = key(PQ);
    let fields = crate::cip::message::MessageFields {
        topic: m.plain.topic.as_bytes().try_into().expect("32 bytes"),
        publisher: publisher.as_bytes().try_into().expect("32 bytes"),
        parent: &crate::cip::message::ZERO_PARENT,
        sequence: 0,
        timestamp_ms: m.plain.timestamp.as_millis(),
        payload: b"post-quantum",
    };
    assert_eq!(
        delivered[0].hash.as_bytes(),
        &crate::cip::message_v2::hash(&fields, SLH)
    );
    assert!(store(&state).contains(&hash_of(&m)));
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (1, 0));

    // A copy is a duplicate, and nobody is asked again.
    assert_dropped(&mut state, 2, &m, DropCause::Duplicate);
    assert_eq!(verifiers.slh.asked(), 1);
}

// The Ed25519 publisher of the same topic is unchanged: version 1,
// verified by the Ed25519 verifier.
#[test]
fn a_version_1_message_of_the_same_topic_is_verified_as_before() {
    let (mut state, verifiers) = node();
    let m = sign(ED, plain(ED, topic_t(), 0, b"classic"));
    let (outcome, effects) = receive_message(&mut state, id(1), m.clone());
    assert_eq!(outcome, Ok(()));
    assert_eq!(forwards(&effects), forwarded(&m, &[2, 3]));
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (0, 1));
}

// A key the topic does not list is refused before its signature is read,
// whatever scheme it states.
#[test]
fn a_version_2_message_of_an_unlisted_key_is_not_verified() {
    let (mut state, verifiers) = node();
    let m = slh_message(5, 0, b"unlisted");
    assert_dropped(&mut state, 1, &m, DropCause::PublisherNotAuthorized);
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (0, 0));
}

// Only a restricted topic says which scheme a key is of: an open topic
// takes version 1 alone, even from a registered node.
#[test]
fn a_version_2_message_on_an_open_topic_is_not_allowed() {
    let (mut state, verifiers) = node_of(
        NODE,
        snapshot_with([]),
        RecoveryConfig::default(),
        &[1, 2, 3],
        true,
        false,
    );
    let m = slh_message(PQ, 0, b"open");
    assert_dropped(&mut state, 1, &m, DropCause::VersionNotAllowed);
    // A node that is not registered is told the same: the version is
    // asked first.
    let mut outsider = slh_message(5, 0, b"open");
    outsider.plain.publisher_id = PublisherId::new(PublicKey::new(vec![0x99; 32]));
    assert_dropped(&mut state, 1, &outsider, DropCause::VersionNotAllowed);
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (0, 0));

    // Version 1 of the same node is taken there.
    let v1 = sign(PQ, plain(PQ, topic_t(), 0, b"open"));
    assert_eq!(
        receive_message(&mut state, id(1), v1).0,
        Ok(()),
        "an open topic takes version 1 of a registered node"
    );
}

// A message that states another scheme than the list gives its key is
// dropped before either verifier is asked, and says nothing of the peer:
// the link stays.
#[test]
fn a_message_under_another_scheme_than_the_list_states_is_not_verified() {
    let (mut state, verifiers) = node();
    // The SLH-DSA key, under Ed25519 and validly signed by the node that
    // holds it as an Ed25519 key.
    let as_ed25519 = sign(PQ, plain(PQ, topic_t(), 0, b"mismatch"));
    assert_dropped(&mut state, 1, &as_ed25519, DropCause::SchemeMismatch);
    // The Ed25519 key, under SLH-DSA.
    let as_slh = slh_message(ED, 0, b"mismatch");
    assert_dropped(&mut state, 1, &as_slh, DropCause::SchemeMismatch);
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (0, 0));
}

// A node built without a verifier for the scheme cannot tell a good
// signature from a bad one: it drops the message, and reports nobody.
#[test]
fn a_node_without_the_schemes_verifier_drops_the_message_and_keeps_the_link() {
    let (mut state, verifiers) = node_of(
        NODE,
        snapshot_v2(),
        RecoveryConfig::default(),
        &[1, 2, 3],
        false,
        false,
    );
    let valid = slh_message(PQ, 0, b"unbuilt");
    assert_dropped(&mut state, 1, &valid, DropCause::SchemeNotBuilt);
    let mut spoiled = valid;
    spoiled.signature = Signature::new(vec![0x5a; 7_856]);
    assert_dropped(&mut state, 1, &spoiled, DropCause::SchemeNotBuilt);
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (0, 0));

    // On the topic, version 1 is verified as before.
    let classic = sign(ED, plain(ED, topic_t(), 0, b"classic"));
    assert_eq!(receive_message(&mut state, id(1), classic).0, Ok(()));
}

// A version 2 signature that does not verify severs the link it came on,
// as a version 1 one does.
#[test]
fn a_version_2_message_with_an_invalid_signature_severs_the_link() {
    let (mut state, verifiers) = node();
    let mut m = slh_message(PQ, 0, b"forged");
    let mut bytes = m.signature.as_bytes().to_vec();
    bytes[7_000] ^= 1;
    m.signature = Signature::new(bytes);

    let effects = apply(&mut state, delivery(1, &m));
    match effects.as_slice() {
        [Effect::Misbehaved {
            peer,
            topic,
            kind: LinkKind::Relay,
            cause: "invalid_signature",
        }] => assert_eq!((peer, topic), (&id(1), &topic_t())),
        _ => panic!("one report of the severed link, and nothing sent"),
    }
    let key_of_1 = LinkKey::new(topic_t(), id(1), LinkKind::Relay);
    assert!(!state.upstream.contains_key(&key_of_1));
    assert!(!state.downstream.contains_key(&key_of_1));
    assert_eq!(verifiers.slh.asked(), 1);
    assert!(!store(&state).contains(&hash_of(&m)));
}

// A signature made under version 2 is no signature of the same fields
// under version 1, and the other way round: the scheme is signed.
#[test]
fn a_signature_does_not_carry_over_between_the_versions() {
    let (mut state, _) = node();
    let m = slh_message(PQ, 0, b"carried");
    let v1_preimage = profile()
        .message_preimage(&PlainMessage {
            scheme: SignatureScheme::Ed25519,
            ..m.plain.clone()
        })
        .expect("a CIP form");
    // Signed by the stand-in over the version 1 bytes.
    let mut over_v1 = m.clone();
    over_v1.signature = Signature::new(stub_signature(&v1_preimage));
    let (outcome, _) = receive_message(&mut state, id(1), over_v1);
    assert_eq!(outcome, Err(DropCause::InvalidSignature));
    assert_ne!(
        hash_of(&m).as_bytes(),
        Sha256::digest(&v1_preimage).as_slice()
    );
}

// ---- recovery of a version 2 stream ----------------------------------------

/// The settings under which a gap is declared when it is revealed.
fn prompt() -> RecoveryConfig {
    RecoveryConfig {
        gap_grace_ticks: 0,
        ..RecoveryConfig::default()
    }
}

/// Node `n` holding `held`, as node `from` delivered them.
fn holding(n: u16, linked: &[u16], held: &[SignedMessage]) -> NodeState {
    let (mut state, _) = node_of(
        n,
        snapshot_v2(),
        RecoveryConfig::default(),
        linked,
        true,
        false,
    );
    for message in held {
        let (outcome, _) = receive_message(&mut state, id(linked[0]), message.clone());
        assert_eq!(outcome, Ok(()), "a held message is accepted");
    }
    state
}

fn stream() -> StreamKey {
    StreamKey::of(&slh_message(PQ, 0, b""))
}

// A chain of version 2 messages: each names the version 2 hash of the one
// before. The head reveals a gap below it; the node asks the peer that
// brought it for the range and takes the run, whose chain checks.
#[test]
fn a_version_2_stream_chains_reports_its_gap_and_is_recovered_by_range() {
    let chain = slh_chain(6);
    let (seeker, verifiers) = node_of(NODE, snapshot_v2(), prompt(), &[1], true, false);
    let mut mesh = Mesh::of([(NODE, seeker), (1, holding(1, &[5, NODE], &chain))]);

    let (outcome, effects) = receive_message(mesh.node(NODE), id(1), chain[5].clone());
    assert_eq!(outcome, Ok(()));
    mesh.carry(NODE, effects);
    let missing: Vec<_> = mesh
        .node(NODE)
        .recovery
        .as_ref()
        .expect("a CIP-profile state")
        .tracks
        .get(&stream())
        .map(crate::recovery::StreamTrack::report)
        .unwrap_or_default();
    assert_eq!(missing.len(), 1);
    assert_eq!((missing[0].range.first(), missing[0].range.last()), (0, 4));

    mesh.tick(START + 1);

    let recovered: Vec<u64> = mesh
        .deliveries(NODE)
        .into_iter()
        .filter(|delivery| delivery.source == DeliverySource::Recovery)
        .map(|delivery| delivery.message.plain.sequence)
        .collect();
    assert_eq!(recovered, [4, 3, 2, 1, 0]);
    let checks: Vec<ChainCheck> = mesh
        .told_to(NODE)
        .iter()
        .filter_map(|notification| match notification {
            AppNotification::GapUpdated { chain, .. } => Some(*chain),
            _ => None,
        })
        .collect();
    assert!(checks.contains(&ChainCheck::Verified), "{checks:?}");
    for message in &chain {
        assert!(store(mesh.node(NODE)).contains(&hash_of(message)));
    }
    // Each of the six verified once, by the SLH-DSA verifier.
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (6, 0));
}

// A node that has just entered its epoch asks a peer for the heads of the
// topic and takes the version 2 head it is given; the head reveals the
// stream below it, which a range request then brings.
#[test]
fn a_version_2_head_is_recovered_by_catch_up() {
    let chain = slh_chain(3);
    let (asker, verifiers) = node_of(NODE, snapshot_v2(), prompt(), &[1], true, true);
    let mut mesh = Mesh::of([(NODE, asker), (1, holding(1, &[5, NODE], &chain))]);

    for slot in START + 1..=START + 20 {
        mesh.tick(slot);
    }

    let by_source = |source: DeliverySource| -> Vec<SignedMessage> {
        mesh.deliveries(NODE)
            .into_iter()
            .filter(|delivery| delivery.source == source)
            .map(|delivery| delivery.message)
            .collect()
    };
    assert_eq!(by_source(DeliverySource::CatchUp), [chain[2].clone()]);
    assert_eq!(
        by_source(DeliverySource::Recovery),
        [chain[1].clone(), chain[0].clone()]
    );
    for message in &chain {
        assert!(store(mesh.node(NODE)).contains(&hash_of(message)));
    }
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (3, 0));
}
