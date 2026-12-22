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
    delivery, forwarded, forwards, hash_of, id, key, kinds, link, notifications, plain, profile,
    sign, store, topic_t, CAST, EPOCH, NODE,
};
use super::cip_recovery::{snapshot_with, RETENTION, START};
use super::*;
use crate::crypto::scheme::SignatureScheme;
use crate::crypto::{Signature, VerifyError};
use crate::recovery::{ChainCheck, Delivery, PublishBlocked, RecoveryMessage, StreamKey};
use crate::PublisherId;

const SLH: SignatureScheme = SignatureScheme::SlhDsaSha2_128s;

/// The publisher whose key the topic lists under Ed25519.
const ED: u16 = 4;

/// The publisher whose key the topic lists under SLH-DSA.
const PQ: u16 = 6;

/// Node [`PQ`]'s post-quantum key: 32 bytes that are not an Ed25519
/// point, as an SLH-DSA key need not be.
fn pq_key() -> PublicKey {
    PublicKey::new(vec![0x0d; 32])
}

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
                policy: PublicationPolicy::Restricted([key(ED), pq_key()].into()),
                retention: RETENTION,
                ends_at: None,
                schemes: [(pq_key(), SLH)].into(),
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
    // Node PQ publishes under its post-quantum key.
    let publisher_id = if plain.publisher_id.as_public_key() == &key(PQ) {
        pq_key().into()
    } else {
        plain.publisher_id
    };
    let plain = PlainMessage {
        scheme: SLH,
        publisher_id,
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
// as any other: the relays forward the message as they were given it.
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
    let publisher = pq_key();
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
    // The SLH-DSA key, under Ed25519. It is no Ed25519 key, and the
    // signature is filler: neither is looked at.
    let as_ed25519 = SignedMessage {
        plain: PlainMessage {
            publisher_id: pq_key().into(),
            ..plain(PQ, topic_t(), 0, b"mismatch")
        },
        signature: Signature::new(vec![0; 64]),
    };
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
// under version 1, and the other way round: the scheme is signed. The
// stand-in verifies both versions here, so that only the signed bytes
// differ.
#[test]
fn a_signature_does_not_carry_over_between_the_versions() {
    let (mut state, _) = node();
    state.install_verifier(SignatureScheme::Ed25519, Arc::new(Stub));
    let preimage = |plain: &PlainMessage, scheme: SignatureScheme| {
        profile()
            .message_preimage(&PlainMessage {
                scheme,
                ..plain.clone()
            })
            .expect("a CIP form")
    };
    let v2 = slh_message(PQ, 0, b"carried");
    let v1_plain = plain(ED, topic_t(), 0, b"carried");

    // The version 2 message under a signature of its version 1 bytes.
    let over_v1 = SignedMessage {
        signature: Signature::new(stub_signature(&preimage(
            &v2.plain,
            SignatureScheme::Ed25519,
        ))),
        plain: v2.plain.clone(),
    };
    assert_eq!(
        receive_message(&mut state, id(1), over_v1).0,
        Err(DropCause::InvalidSignature)
    );
    // The version 1 message under a signature of its version 2 bytes.
    let over_v2 = SignedMessage {
        signature: Signature::new(stub_signature(&preimage(&v1_plain, SLH))),
        plain: v1_plain.clone(),
    };
    assert_eq!(
        receive_message(&mut state, id(2), over_v2).0,
        Err(DropCause::InvalidSignature)
    );
    // Each under a signature of its own bytes is taken.
    let own = SignedMessage {
        signature: Signature::new(stub_signature(&preimage(
            &v1_plain,
            SignatureScheme::Ed25519,
        ))),
        plain: v1_plain,
    };
    assert_eq!(receive_message(&mut state, id(3), own).0, Ok(()));
    assert_eq!(receive_message(&mut state, id(3), v2).0, Ok(()));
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
    assert_the_exchange_crosses_the_wire(&mesh);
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
    assert_the_exchange_crosses_the_wire(&mesh);
}

/// Every message of the recovery exchange of `mesh`, requests and
/// responses, is encoded for the wire and read back as itself: the
/// exchange about a stream whose key is no Ed25519 point goes through the
/// codec as it went between the states.
fn assert_the_exchange_crosses_the_wire(mesh: &Mesh) {
    use crate::wire::convert::{from_wire, to_wire};
    use crate::wire::{decode, encode, Decoded};
    assert!(!mesh.exchanged.is_empty());
    for (_, _, recovery) in &mesh.exchanged {
        let message = Message::Recovery(recovery.clone());
        let wire = to_wire(&message).expect("the exchange has an encoding");
        let Ok(Decoded::Message(read)) = decode(&encode(&wire)) else {
            panic!("the exchange reads back");
        };
        assert_eq!(from_wire(read), Ok(message));
    }
}

#[test]
fn the_post_quantum_key_of_these_tests_is_no_ed25519_point() {
    assert!(crate::crypto::ed25519::parse_public_key_bytes(pq_key().as_bytes()).is_err());
}

// ---- when a range of a version 2 stream is asked for ------------------------

/// The range requests among `effects`, by the stream they ask about.
fn range_asks(effects: &[Effect]) -> Vec<PublisherId> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send {
                message: Message::Recovery(RecoveryMessage::RangeRequest(request)),
                ..
            } => Some(request.publisher.clone()),
            _ => None,
        })
        .collect()
}

// A stream is asked about once its allowance covers the reserve and the
// largest message its publisher's scheme can send. Two streams of eight
// messages that leave the same allowance after one tick, between the two
// thresholds: the Ed25519 stream is asked about at that tick, as before
// version 2 existed, and the SLH-DSA stream, whose largest message counts
// 7,792 bytes more, only once a second tick has covered it.
#[test]
fn a_range_is_asked_for_once_the_allowance_covers_the_largest_message_of_the_scheme() {
    use crate::recovery::{
        largest_accounted, ACCEPT_BUCKET_CAPACITY, ACCEPT_BUCKET_REFILL, ACCEPT_HEAD_RESERVE,
    };
    // Charged: 8 × 65,100 bytes. Left after one tick's refill: between
    // the two thresholds.
    let charged = 8 * 65_100;
    let left = ACCEPT_BUCKET_CAPACITY - charged + ACCEPT_BUCKET_REFILL;
    assert!(left >= ACCEPT_HEAD_RESERVE + largest_accounted(SignatureScheme::Ed25519));
    assert!(left < ACCEPT_HEAD_RESERVE + largest_accounted(SLH));

    let (mut state, _) = node_of(
        NODE,
        snapshot_v2(),
        with_wide_budget(prompt()),
        &[1],
        true,
        false,
    );
    for sequence in 20..28 {
        let ed = sign(
            ED,
            plain(ED, topic_t(), sequence, &vec![0xed; 65_100 - 256]),
        );
        let pq = slh_message(PQ, sequence, &vec![0x9c; 65_100 - 256 - 7_792]);
        for m in [ed, pq] {
            assert_eq!(receive_message(&mut state, id(1), m).0, Ok(()));
        }
    }

    let first = range_asks(&apply(&mut state, tick(START + 1)));
    assert_eq!(first, [PublisherId::new(key(ED))]);
    let second = range_asks(&apply(&mut state, tick(START + 2)));
    assert_eq!(second, [PublisherId::new(pq_key())]);
}

// A node built without the SLH-DSA verifier asks a peer for the heads of
// the topic: it takes the Ed25519 head and drops the SLH-DSA one, which
// says nothing of the peer. The link stays and the peer answered.
#[test]
fn a_node_without_the_schemes_verifier_drops_a_recovered_version_2_head_and_keeps_the_peer() {
    let classic = sign(ED, plain(ED, topic_t(), 0, b"classic"));
    let held = [slh_chain(1), vec![classic.clone()]].concat();
    let (asker, verifiers) = node_of(NODE, snapshot_v2(), prompt(), &[1], false, true);
    let mut mesh = Mesh::of([(NODE, asker), (1, holding(1, &[5, NODE], &held))]);

    for slot in START + 1..=START + 20 {
        mesh.tick(slot);
    }

    let taken: Vec<SignedMessage> = mesh
        .deliveries(NODE)
        .into_iter()
        .map(|delivery| delivery.message)
        .collect();
    assert_eq!(taken, [classic]);
    assert!(!store(mesh.node(NODE)).contains(&hash_of(&held[0])));
    assert_eq!(mesh.rounds(NODE), [(1, 1)]);
    let key_of_1 = LinkKey::new(topic_t(), id(1), LinkKind::Relay);
    assert!(mesh.node(NODE).upstream.contains_key(&key_of_1));
    assert!(mesh.node(NODE).downstream.contains_key(&key_of_1));
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (0, 1));
}

// ---- a key restated under another scheme at the chain tip -------------------

/// The chain reader's tip view that gives the epoch of these tests the
/// narrowing of the topic after it confirmed the topic restricted to
/// nodes [`ED`] and [`PQ`], with `schemes` for their keys.
fn restated(schemes: &BTreeMap<PublicKey, SignatureScheme>) -> Event {
    let mut narrowing = TipNarrowing::default();
    narrowing.observe_stated(
        &PublicationPolicy::Restricted([key(ED), pq_key()].into()),
        schemes,
    );
    Event::TipView(Box::new(TipView {
        horizon: crate::chain::BlockRef {
            height: 1,
            slot: Slot(7),
            hash: [0xb1; 32],
        },
        narrowings: [(
            EpochIndex::new(EPOCH),
            Arc::new(Narrowings::from([(topic_t(), narrowing)])),
        )]
        .into(),
    }))
}

// The chain tip lists the SLH-DSA key under Ed25519: a message under the
// scheme of the epoch's snapshot is no longer taken, and nobody is asked
// to verify it. A tip that lists it as the snapshot does changes nothing.
#[test]
fn a_key_restated_under_another_scheme_at_the_tip_is_revoked() {
    let (mut state, verifiers) = node();
    assert!(apply(&mut state, restated(&[(pq_key(), SLH)].into())).is_empty());
    let m = slh_message(PQ, 0, b"kept");
    assert_eq!(receive_message(&mut state, id(1), m).0, Ok(()));
    assert_eq!(verifiers.slh.asked(), 1);

    assert!(apply(&mut state, restated(&BTreeMap::new())).is_empty());
    let after = slh_message(PQ, 1, b"restated");
    assert_dropped(&mut state, 1, &after, DropCause::PublisherRevoked);
    assert_eq!(verifiers.slh.asked(), 1);
    // The Ed25519 key, stated under its own scheme throughout, keeps its
    // standing.
    let classic = sign(ED, plain(ED, topic_t(), 0, b"classic"));
    assert_eq!(receive_message(&mut state, id(1), classic).0, Ok(()));
}

// ---- a version 2 message handed in signed ------------------------------------

/// What the node answers a request to publish `message`, which is signed,
/// with what else the request did.
fn publish_signed(state: &mut NodeState, message: &SignedMessage) -> (PublishOutcome, Vec<Effect>) {
    let mut effects = apply(
        state,
        Event::PublishSigned {
            request_id: 41,
            message: message.clone(),
        },
    );
    let Some(Effect::PublishOutcome {
        request_id: 41,
        outcome,
    }) = effects.pop()
    else {
        panic!("the answer is the last effect");
    };
    (outcome, effects)
}

// A version 2 message handed in signed is verified under its scheme and
// sent on every link.
#[test]
fn a_signed_version_2_message_is_published() {
    let (mut state, verifiers) = node();
    let m = slh_message(PQ, 0, b"handed in");
    let (outcome, effects) = publish_signed(&mut state, &m);
    assert_eq!(
        outcome,
        PublishOutcome::Accepted {
            sequence: 0,
            hash: hash_of(&m),
            forwarded_to: 3,
        }
    );
    assert_eq!(forwards(&effects), forwarded(&m, &[1, 2, 3]));
    assert_eq!(verifiers.slh.asked(), 1);
}

// What the message path drops is answered with its cause, and no verifier
// is asked for what comes before the signature: a payload over the limit,
// a version 2 message on an open topic, a scheme the list does not give
// the key, a scheme the node has no verifier for. A signature that does
// not verify is answered as such, and nothing is severed: there is no
// link.
#[test]
fn a_signed_version_2_message_the_path_drops_is_answered_with_its_cause() {
    let refused = |state: &mut NodeState, m: &SignedMessage, rejection: PublishRejection| {
        let (outcome, effects) = publish_signed(state, m);
        assert_eq!(
            outcome,
            PublishOutcome::Rejected(rejection.clone()),
            "{rejection:?}"
        );
        assert!(effects.is_empty(), "{rejection:?}");
    };

    let (mut state, verifiers) = node();
    // Over the limit there are no signed bytes: the signature is filler.
    let too_large = SignedMessage {
        plain: PlainMessage {
            scheme: SLH,
            ..plain(
                PQ,
                topic_t(),
                0,
                &vec![0; crate::cip::message::MAX_PAYLOAD_LEN + 1],
            )
        },
        signature: Signature::new(vec![0; 7_856]),
    };
    refused(
        &mut state,
        &too_large,
        PublishRejection::PayloadTooLarge {
            len: crate::cip::message::MAX_PAYLOAD_LEN + 1,
            max: crate::cip::message::MAX_PAYLOAD_LEN,
        },
    );
    refused(
        &mut state,
        &slh_message(ED, 0, b"mismatch"),
        PublishRejection::Check(DropCause::SchemeMismatch),
    );
    let mut forged = slh_message(PQ, 0, b"forged");
    forged.signature = Signature::new(vec![0x5a; 7_856]);
    refused(&mut state, &forged, PublishRejection::InvalidSignature);
    assert_eq!(
        (verifiers.slh.asked(), verifiers.ed25519.asked()),
        (1, 0),
        "the forged message alone"
    );
    assert_eq!(state.upstream.len(), 3);

    let (mut open, verifiers) = node_of(
        NODE,
        snapshot_with([]),
        RecoveryConfig::default(),
        &[1, 2, 3],
        true,
        false,
    );
    refused(
        &mut open,
        &slh_message(PQ, 0, b"open"),
        PublishRejection::Check(DropCause::VersionNotAllowed),
    );
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (0, 0));

    let (mut unbuilt, verifiers) = node_of(
        NODE,
        snapshot_v2(),
        RecoveryConfig::default(),
        &[1, 2, 3],
        false,
        false,
    );
    refused(
        &mut unbuilt,
        &slh_message(PQ, 0, b"unbuilt"),
        PublishRejection::Check(DropCause::SchemeNotBuilt),
    );
    assert_eq!((verifiers.slh.asked(), verifiers.ed25519.asked()), (0, 0));
    assert_eq!(
        [
            DropCause::VersionNotAllowed,
            DropCause::SchemeMismatch,
            DropCause::SchemeNotBuilt
        ]
        .map(|cause| PublishRejection::from(cause).code()),
        ["version_not_allowed", "scheme_mismatch", "scheme_not_built"]
    );
}

// ---- a local publication under an SLH-DSA key ----------------------------------

/// The stand-in signer of node [`PQ`]'s post-quantum key: it signs as the
/// stand-in verifier verifies.
struct StubSigner;

impl Signer for StubSigner {
    fn public_key(&self) -> PublicKey {
        pq_key()
    }

    fn sign(&self, msg: &[u8]) -> Signature {
        Signature::new(stub_signature(msg))
    }

    fn scheme(&self) -> SignatureScheme {
        SLH
    }
}

/// The node under test, holding the post-quantum key's signer.
fn signing_node() -> (NodeState, Verifiers) {
    let (mut state, verifiers) = node();
    state
        .local_signers
        .insert(pq_key(), Arc::new(StubSigner) as Arc<dyn Signer>);
    (state, verifiers)
}

/// A request to publish `payload` on the topic under the post-quantum
/// key, with the id `request`.
fn publish_pq(state: &mut NodeState, request: u64, payload: &[u8]) -> Vec<Effect> {
    apply(
        state,
        Event::PublishLocal {
            request_id: request,
            topic: topic_t(),
            publisher: Some(pq_key()),
            payload: Arc::from(payload),
            timestamp: Timestamp::from_millis(1_700_000_000_000),
        },
    )
}

/// The one effect of a publication handed out to be signed: its request,
/// the message the core numbered and keeps for it, and what is signed.
fn to_sign(state: &NodeState, effects: Vec<Effect>) -> (u64, PlainMessage, Vec<u8>) {
    let [Effect::Sign {
        request_id,
        signer,
        preimage,
    }] = <[Effect; 1]>::try_from(effects)
        .unwrap_or_else(|effects| panic!("not one effect to sign: {:?}", kinds(&effects)))
    else {
        panic!("not an effect to sign");
    };
    assert_eq!(signer.public_key(), pq_key());
    let plain = state
        .signing
        .message_of(request_id)
        .expect("the core keeps the message being signed")
        .clone();
    assert_eq!(Some(preimage.clone()), profile().message_preimage(&plain));
    (request_id, plain, preimage)
}

/// The last of `effects`, which hands out the publication `request` to be
/// signed, as [`to_sign`] reads it.
fn handed_out_last(
    state: &NodeState,
    effects: &mut Vec<Effect>,
    request: u64,
) -> (PlainMessage, Vec<u8>) {
    let last = effects.pop().expect("an effect");
    let (id, plain, preimage) = to_sign(state, vec![last]);
    assert_eq!(id, request);
    (plain, preimage)
}

/// What the shell hands back once it signed `preimage`.
fn signed_back(state: &mut NodeState, request: u64, preimage: &[u8]) -> Vec<Effect> {
    apply(
        state,
        Event::PublicationSigned(crate::event::SignedBack {
            request_id: request,
            signature: Some(StubSigner.sign(preimage)),
        }),
    )
}

/// What the shell hands back when signing failed.
fn not_signed(state: &mut NodeState, request: u64) -> Vec<Effect> {
    apply(
        state,
        Event::PublicationSigned(crate::event::SignedBack {
            request_id: request,
            signature: None,
        }),
    )
}

/// The answer to `request` among `effects`.
fn answer_to(effects: &[Effect], request: u64) -> PublishOutcome {
    let answers: Vec<&PublishOutcome> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::PublishOutcome {
                request_id,
                outcome,
            } if *request_id == request => Some(outcome),
            _ => None,
        })
        .collect();
    assert_eq!(answers.len(), 1, "one answer to request {request}");
    answers[0].clone()
}

/// The message `plain` signed as the shell signs it.
fn signed_as_handed_out(plain: PlainMessage, preimage: &[u8]) -> SignedMessage {
    SignedMessage {
        plain,
        signature: StubSigner.sign(preimage),
    }
}

// The core does not sign under SLH-DSA: it numbers the message, hands it
// out to be signed, and publishes it when the signature comes back. The
// message is version 2, under the key's scheme, and verified as every
// message is.
#[test]
fn a_local_publication_under_slh_dsa_is_signed_off_the_core_and_then_published() {
    let (mut state, verifiers) = signing_node();
    let effects = publish_pq(&mut state, 5, b"post-quantum");
    let (request, plain, preimage) = to_sign(&state, effects);
    assert_eq!(request, 5);
    assert_eq!(
        (plain.scheme, plain.sequence, plain.parent_hash.clone()),
        (SLH, 0, None)
    );
    assert_eq!(plain.publisher_id, PublisherId::from(pq_key()));
    assert_eq!(
        verifiers.slh.asked(),
        0,
        "nothing is verified before it is signed"
    );

    let effects = signed_back(&mut state, 5, &preimage);
    let message = signed_as_handed_out(plain, &preimage);
    assert_eq!(
        answer_to(&effects, 5),
        PublishOutcome::Accepted {
            sequence: 0,
            hash: hash_of(&message),
            forwarded_to: 3,
        }
    );
    assert!(matches!(
        effects.last(),
        Some(Effect::PublishOutcome { .. })
    ));
    assert_eq!(forwards(&effects), forwarded(&message, &[1, 2, 3]));
    assert_eq!(verifiers.slh.asked(), 1);
    assert_eq!(state.signing.message_of(5), None, "let go once answered");
}

// Two publications on one stream asked for together: the second waits
// while the first is signed, and is numbered once the first is accepted,
// naming it as its parent. Each is answered once.
#[test]
fn a_second_publication_on_the_stream_waits_for_the_first_and_names_it() {
    let (mut state, _) = signing_node();
    let effects = publish_pq(&mut state, 1, b"one");
    let (first, first_plain, first_preimage) = to_sign(&state, effects);
    assert!(
        publish_pq(&mut state, 2, b"two").is_empty(),
        "the second waits, unanswered"
    );
    let mut effects = signed_back(&mut state, first, &first_preimage);
    let first_hash = hash_of(&signed_as_handed_out(first_plain, &first_preimage));
    assert!(matches!(
        answer_to(&effects, 1),
        PublishOutcome::Accepted { sequence: 0, .. }
    ));
    // The second is handed out, last, after the first's answer.
    let (second_plain, second_preimage) = handed_out_last(&state, &mut effects, 2);
    assert_eq!(second_plain.sequence, 1);
    assert_eq!(second_plain.parent_hash, Some(first_hash));
    let effects = signed_back(&mut state, 2, &second_preimage);
    assert!(matches!(
        answer_to(&effects, 2),
        PublishOutcome::Accepted { sequence: 1, .. }
    ));
}

// A signature that did not come is answered as such and changes nothing:
// the publication that waited is given the same number. Failures in a
// row are each answered, and the stream goes on with the first that is
// signed.
#[test]
fn a_failed_signature_is_answered_and_the_next_takes_its_number() {
    let (mut state, verifiers) = signing_node();
    let effects = publish_pq(&mut state, 1, b"one");
    let (first, _, _) = to_sign(&state, effects);
    assert!(publish_pq(&mut state, 2, b"two").is_empty());
    assert!(publish_pq(&mut state, 3, b"three").is_empty());
    let mut effects = not_signed(&mut state, first);
    assert_eq!(
        answer_to(&effects, 1),
        PublishOutcome::Rejected(PublishRejection::SigningFailed)
    );
    assert_eq!(PublishRejection::SigningFailed.code(), "signing_failed");
    let (plain, _) = handed_out_last(&state, &mut effects, 2);
    assert_eq!((plain.sequence, plain.parent_hash), (0, None));

    let mut effects = not_signed(&mut state, 2);
    assert_eq!(
        answer_to(&effects, 2),
        PublishOutcome::Rejected(PublishRejection::SigningFailed)
    );
    let (plain, preimage) = handed_out_last(&state, &mut effects, 3);
    assert_eq!((plain.sequence, plain.parent_hash), (0, None));
    assert_eq!(&*plain.payload.opaque_bytes(), b"three");
    let effects = signed_back(&mut state, 3, &preimage);
    assert!(matches!(
        answer_to(&effects, 3),
        PublishOutcome::Accepted { sequence: 0, .. }
    ));
    assert_eq!(verifiers.slh.asked(), 1);
}

// The core publishes the message it numbered, with whatever signature
// comes back, and verifies it as every message: one that is not of the
// message is refused, and the next publication takes the number.
#[test]
fn a_signature_that_is_not_of_the_message_is_refused() {
    let (mut state, verifiers) = signing_node();
    let effects = publish_pq(&mut state, 1, b"one");
    let (request, _, _) = to_sign(&state, effects);
    assert!(publish_pq(&mut state, 2, b"two").is_empty());
    let mut effects = signed_back(&mut state, request, b"another message");
    assert_eq!(
        answer_to(&effects, 1),
        PublishOutcome::Rejected(PublishRejection::InvalidSignature)
    );
    assert_eq!(verifiers.slh.asked(), 1);
    let (plain, _) = handed_out_last(&state, &mut effects, 2);
    assert_eq!((plain.sequence, plain.parent_hash), (0, None));
}

// The number a message was given is read again when its signature comes
// back. A message the application handed in signed took it meanwhile:
// the publication is numbered after that message and signed again, under
// the same request, and published there. The node never holds two
// messages of its own at one position.
#[test]
fn a_number_taken_while_the_message_was_signed_is_given_up_and_the_message_signed_again() {
    let (mut state, verifiers) = signing_node();
    let effects = publish_pq(&mut state, 1, b"signed slowly");
    let (request, plain, preimage) = to_sign(&state, effects);
    assert_eq!(plain.sequence, 0);
    let handed_in = slh_message(PQ, 0, b"handed in");
    let (outcome, _) = publish_signed(&mut state, &handed_in);
    assert!(matches!(
        outcome,
        PublishOutcome::Accepted { sequence: 0, .. }
    ));

    let effects = signed_back(&mut state, request, &preimage);
    let (again, renumbered, preimage) = to_sign(&state, effects);
    assert_eq!(again, 1, "the same request, not yet answered");
    assert_eq!(renumbered.sequence, 1);
    assert_eq!(renumbered.parent_hash, Some(hash_of(&handed_in)));
    assert_eq!(renumbered.payload, plain.payload);
    assert_eq!(renumbered.timestamp, plain.timestamp);
    let asked = verifiers.slh.asked();

    let effects = signed_back(&mut state, 1, &preimage);
    let message = signed_as_handed_out(renumbered, &preimage);
    assert_eq!(
        answer_to(&effects, 1),
        PublishOutcome::Accepted {
            sequence: 1,
            hash: hash_of(&message),
            forwarded_to: 3,
        }
    );
    assert_eq!(verifiers.slh.asked(), asked + 1);
    let stream = StreamKey {
        topic: topic_t(),
        publisher: pq_key().into(),
    };
    assert_eq!(
        store(&state).slot_hashes(&stream, 0),
        vec![hash_of(&handed_in)]
    );
}

// A message under the node's key from elsewhere, above the node's last
// publication, comes while the next is signed: the stream can no longer
// be continued, and the publication is refused when its signature comes
// back, as it would have been had it been asked for then.
#[test]
fn a_stream_another_signer_moved_on_while_the_message_was_signed_is_not_continued() {
    let (mut state, _) = signing_node();
    let effects = publish_pq(&mut state, 1, b"zero");
    let (_, zero, preimage) = to_sign(&state, effects);
    let effects = signed_back(&mut state, 1, &preimage);
    assert!(matches!(
        answer_to(&effects, 1),
        PublishOutcome::Accepted { sequence: 0, .. }
    ));
    let zero = signed_as_handed_out(zero, &preimage);

    let effects = publish_pq(&mut state, 2, b"one, here");
    let (_, _, preimage) = to_sign(&state, effects);
    let elsewhere = slh_signed(PlainMessage {
        parent_hash: Some(hash_of(&zero)),
        ..plain(PQ, topic_t(), 1, b"one, elsewhere")
    });
    assert_eq!(receive_message(&mut state, id(1), elsewhere).0, Ok(()));

    let effects = signed_back(&mut state, 2, &preimage);
    assert_eq!(
        answer_to(&effects, 2),
        PublishOutcome::Rejected(PublishRejection::Blocked(PublishBlocked::OwnEquivocation))
    );
    assert_eq!(kinds(&effects), ["outcome"]);
}

// What is refused before it is numbered is refused at once, and nothing is
// handed out: a payload over the limit, a topic the node is not on.
#[test]
fn a_publication_refused_before_it_is_numbered_is_answered_at_once() {
    let (mut state, _) = signing_node();
    let too_large = vec![0_u8; crate::cip::message::MAX_PAYLOAD_LEN + 1];
    let effects = publish_pq(&mut state, 1, &too_large);
    assert!(matches!(
        answer_to(&effects, 1),
        PublishOutcome::Rejected(PublishRejection::PayloadTooLarge { .. })
    ));
    assert_eq!(kinds(&effects), ["outcome"]);
    let effects = apply(
        &mut state,
        Event::PublishLocal {
            request_id: 2,
            topic: TopicId::from_id([0xee; TopicId::ID_LEN]),
            publisher: Some(pq_key()),
            payload: Arc::from(&b"x"[..]),
            timestamp: Timestamp::from_millis(1_700_000_000_000),
        },
    );
    assert_eq!(kinds(&effects), ["outcome"]);
    assert!(matches!(
        answer_to(&effects, 2),
        PublishOutcome::Rejected(PublishRejection::Check(_))
    ));
}

// The node stops with a publication being signed and one waiting: both
// are let go, and a signature that comes after is not published.
#[test]
fn a_node_that_stops_lets_go_of_what_it_signs() {
    let (mut state, verifiers) = signing_node();
    let effects = publish_pq(&mut state, 1, b"one");
    let (request, _, preimage) = to_sign(&state, effects);
    assert!(publish_pq(&mut state, 2, b"two").is_empty());
    let _ = apply(&mut state, Event::Shutdown);
    assert_eq!(state.signing.message_of(request), None);
    assert!(signed_back(&mut state, request, &preimage).is_empty());
    assert_eq!(verifiers.slh.asked(), 0);
    assert!(not_signed(&mut state, 99).is_empty());
}

// The chain revokes the key while a message under it is signed: the
// signature that comes back takes the whole message path again, and the
// publication is refused as one asked for then would be. Nothing is
// verified.
#[test]
fn a_key_revoked_while_its_message_was_signed_is_refused_when_the_signature_comes() {
    let (mut state, verifiers) = signing_node();
    let effects = publish_pq(&mut state, 1, b"revoked meanwhile");
    let (request, _, preimage) = to_sign(&state, effects);
    assert!(apply(&mut state, restated(&BTreeMap::new())).is_empty());
    let effects = signed_back(&mut state, request, &preimage);
    assert_eq!(
        answer_to(&effects, 1),
        PublishOutcome::Rejected(PublishRejection::Check(DropCause::PublisherRevoked))
    );
    assert_eq!(kinds(&effects), ["outcome"]);
    assert_eq!(verifiers.slh.asked(), 0);
}

// A publication renumbered while another waits behind it: the one behind
// stays waiting, unanswered, until the first is published at its new
// number, and then follows it.
#[test]
fn a_publication_waiting_behind_one_renumbered_follows_it_at_its_new_number() {
    let (mut state, _) = signing_node();
    let effects = publish_pq(&mut state, 1, b"first");
    let (_, _, preimage) = to_sign(&state, effects);
    assert!(publish_pq(&mut state, 2, b"second").is_empty());
    let handed_in = slh_message(PQ, 0, b"handed in");
    let (outcome, _) = publish_signed(&mut state, &handed_in);
    assert!(matches!(
        outcome,
        PublishOutcome::Accepted { sequence: 0, .. }
    ));

    let effects = signed_back(&mut state, 1, &preimage);
    let (again, renumbered, preimage) = to_sign(&state, effects);
    assert_eq!((again, renumbered.sequence), (1, 1));

    let mut effects = signed_back(&mut state, 1, &preimage);
    assert!(matches!(
        answer_to(&effects, 1),
        PublishOutcome::Accepted { sequence: 1, .. }
    ));
    let (second, _) = handed_out_last(&state, &mut effects, 2);
    assert_eq!(second.sequence, 2);
    assert_eq!(
        second.parent_hash,
        Some(hash_of(&signed_as_handed_out(renumbered, &preimage)))
    );
}

// A node that has not published on the stream in this process follows
// the stream's head, as it would for a publication asked for then: a
// message under its key from elsewhere took the number, and the
// publication is numbered after it.
#[test]
fn a_stream_the_node_had_not_published_on_is_followed_past_a_message_from_elsewhere() {
    let (mut state, _) = signing_node();
    let effects = publish_pq(&mut state, 1, b"here");
    let (_, plain, preimage) = to_sign(&state, effects);
    assert_eq!(plain.sequence, 0);
    let elsewhere = slh_message(PQ, 0, b"elsewhere");
    assert_eq!(
        receive_message(&mut state, id(1), elsewhere.clone()).0,
        Ok(())
    );

    let effects = signed_back(&mut state, 1, &preimage);
    let (_, renumbered, _) = to_sign(&state, effects);
    assert_eq!(renumbered.sequence, 1);
    assert_eq!(renumbered.parent_hash, Some(hash_of(&elsewhere)));
}

// A stream that can no longer be continued refuses the publication whose
// signature came back and each that waited behind it, in turn.
#[test]
fn the_publications_waiting_on_a_stream_that_cannot_be_continued_are_each_refused() {
    let (mut state, _) = signing_node();
    let effects = publish_pq(&mut state, 1, b"zero");
    let (_, zero, preimage) = to_sign(&state, effects);
    let _ = signed_back(&mut state, 1, &preimage);
    let zero = signed_as_handed_out(zero, &preimage);

    let effects = publish_pq(&mut state, 2, b"one, here");
    let (_, _, preimage) = to_sign(&state, effects);
    assert!(publish_pq(&mut state, 3, b"two, here").is_empty());
    assert!(publish_pq(&mut state, 4, b"three, here").is_empty());
    let elsewhere = slh_signed(PlainMessage {
        parent_hash: Some(hash_of(&zero)),
        ..plain(PQ, topic_t(), 1, b"one, elsewhere")
    });
    assert_eq!(receive_message(&mut state, id(1), elsewhere).0, Ok(()));

    let effects = signed_back(&mut state, 2, &preimage);
    let blocked =
        PublishOutcome::Rejected(PublishRejection::Blocked(PublishBlocked::OwnEquivocation));
    for request in [2, 3, 4] {
        assert_eq!(answer_to(&effects, request), blocked, "request {request}");
    }
    assert_eq!(kinds(&effects), ["outcome", "outcome", "outcome"]);
    assert!(
        publish_pq(&mut state, 5, b"later").len() == 1,
        "nothing waits"
    );
}

// A publication whose stream moved on and whose key was revoked
// meanwhile is refused, not signed again.
#[test]
fn a_publication_to_be_renumbered_is_checked_again_before_it_is_signed_again() {
    let (mut state, _) = signing_node();
    let effects = publish_pq(&mut state, 1, b"signed slowly");
    let (_, _, preimage) = to_sign(&state, effects);
    let (outcome, _) = publish_signed(&mut state, &slh_message(PQ, 0, b"handed in"));
    assert!(matches!(
        outcome,
        PublishOutcome::Accepted { sequence: 0, .. }
    ));
    assert!(apply(&mut state, restated(&BTreeMap::new())).is_empty());
    let effects = signed_back(&mut state, 1, &preimage);
    assert_eq!(
        answer_to(&effects, 1),
        PublishOutcome::Rejected(PublishRejection::Check(DropCause::PublisherRevoked))
    );
    assert_eq!(kinds(&effects), ["outcome"]);
}
