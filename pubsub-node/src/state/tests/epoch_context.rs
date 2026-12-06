//! The epoch the state holds, seen through `apply`: what a node dials and
//! what it admits, at its genesis nonce and after an `Epoch` event, against
//! the reference copies of the prototype gate and pick draw
//! (`strategies::prototype_reference`). The experiments never leave nonce
//! zero and never fire `Epoch`, so the experiments pin sees none of this.

use proptest::prelude::*;

use super::super::*;
use super::*;
use crate::cip;
use crate::epoch::{EpochContext, EpochIndex};
use crate::strategies::prototype_reference::{alias_peers, reference_selection, Gate, NONCES};

const TOPIC: &str = "t";

/// The node's strategies when its `gate` seam dials with `dial` and admits
/// with `accept`. A publisher gate sits on the publisher pair, beside a relay
/// pair that dials nobody.
fn strategies(
    gate: Gate,
    dial: Selection,
    accept: Arc<dyn ConnectionAcceptanceStrategy>,
) -> NodeStrategies {
    match gate {
        Gate::Relay => NodeStrategies::relay_only(Arc::new(dial), accept),
        Gate::SymmetricPair | Gate::SymmetricOrdered => {
            NodeStrategies::relay_only(Arc::new(dial), accept).with_symmetric_edges(true)
        }
        Gate::Publisher => NodeStrategies {
            relay_connection: Arc::new(
                Selection::new(peer("self"), [0u8; 32]).with_pick_count(Some(0)),
            ),
            relay_acceptance: accept_all("self"),
            publisher_connection: Some(Arc::new(dial)),
            publisher_acceptance: Some(accept),
            symmetric_edges: false,
        },
    }
}

// A state built by `NodeState::new` is in the prototype profile, whatever
// its strategies and its genesis, and that is the profile its strategies
// are shown; an `Epoch` event does not change it.
#[test]
fn a_new_state_is_in_the_prototype_profile_and_its_view_says_so() {
    use crate::profile::Profile;

    for gate in Gate::ALL {
        let dial = gate.selection(peer("self"), [0u8; 32]);
        let accept: Arc<dyn ConnectionAcceptanceStrategy> =
            Arc::new(gate.acceptance(peer("self"), 2));
        let mut state = state_at(7, strategies(gate, dial, accept), &[]);
        assert_eq!(state.profile, Profile::Prototype, "{gate:?}");
        assert_eq!(state.view().profile, Profile::Prototype, "{gate:?}");
        apply(&mut state, Event::Epoch { nonce: 9 });
        assert_eq!(state.profile, Profile::Prototype, "{gate:?}");
        assert_eq!(state.view().profile, Profile::Prototype, "{gate:?}");
    }
}

// The profile the strategies are shown is the one the state holds, whichever
// it is, and not the prototype's by default. A state is put in the CIP
// profile by `into_cip`, which the fixture `cip_state` goes through.
// Neither an `Epoch` event, which such a state ignores, nor the install of
// an epoch changes the profile.
#[test]
fn the_view_carries_the_profile_the_state_holds() {
    let me = cip_node(0);
    let held = Profile::Cip(CipProfile {
        deployment: cip_deployment(),
    });
    let mut state = cip_state(
        0,
        on_keys(
            Selection::new(me.clone(), [0; 32]),
            UnifiedAcceptance::new(me),
        ),
    );
    assert_ne!(state.profile, Profile::Prototype);
    assert_eq!(state.profile, held);
    assert_eq!(state.view().profile, held);

    apply(&mut state, Event::Epoch { nonce: 9 });
    assert_eq!(state.profile, held);
    assert_eq!(state.view().profile, held);

    cip_install(&mut state, 3, cip_snapshot([], []));
    assert_eq!(state.profile, held);
    assert_eq!(state.view().profile, held);
}

/// The identifier of the one topic of a state on Ed25519 keys.
const ID_TOPIC: [u8; 32] = [0x70; 32];

/// The index of the epoch such a state is in. Its randomness is the
/// fixtures' for that index ([`cip_eta`]).
const EPOCH: u64 = 3;

/// How many nodes are on that topic, the node under test among them.
const MEMBERS: u16 = 64;

/// The bucket count of the gate in the two tests on that topic.
const BUCKETS: usize = 4;

/// One numbered node of a state on Ed25519 keys.
struct Member {
    id: PeerId,
    signer: Ed25519Signer,
}

/// The nodes `0..MEMBERS`, made once: node 0 is the node under test.
fn cast() -> &'static [Member] {
    static CAST: std::sync::OnceLock<Vec<Member>> = std::sync::OnceLock::new();
    CAST.get_or_init(|| {
        (0..MEMBERS)
            .map(|n| {
                let signer = cip_signer(n);
                let id = PeerId::from_ed25519(&signer.public_key_bytes())
                    .expect("a signer's key is valid");
                Member { id, signer }
            })
            .collect()
    })
}

/// The symmetric relay strategies of a node that dials with `dial` and
/// admits with `accept`: a set both profiles take.
fn on_keys(dial: Selection, accept: UnifiedAcceptance) -> NodeStrategies {
    NodeStrategies::relay_only(
        Arc::new(dial.with_symmetric(true)),
        Arc::new(accept.with_symmetric(true)),
    )
    .with_symmetric_edges(true)
}

/// Node 0 of the [`cast`] on the one identifier topic with every other
/// member, in epoch [`EPOCH`] with the fixtures' randomness for it, and
/// the effects of its first dial pass.
///
/// In the CIP profile it is the fixture's state (`cip_state`, through
/// `into_cip`), which installs the epoch from a snapshot of the topic and
/// its members; the effects are the install's. In the prototype profile it
/// is the same construction without that step, fed the same topic and
/// members by the registry streams, with the same epoch written into the
/// state: no event gives a prototype state an index other than zero or 32
/// bytes of randomness. The effects are those of the readiness signal.
fn state_on_keys(cip: bool, strategies: NodeStrategies) -> (NodeState, Vec<Effect>) {
    let id_topic = TopicId::from_id(ID_TOPIC);
    if cip {
        let mut state = cip_state(0, strategies);
        assert_eq!(state.self_id, cast()[0].id);
        assert_ne!(state.profile, Profile::Prototype);
        let registries = cip_snapshot(
            cast()
                .iter()
                .map(|member| (member.id.clone(), cip_active([id_topic.clone()]))),
            [(id_topic.clone(), cip_open_topic())],
        );
        let effects = cip_install(&mut state, EPOCH, registries);
        return (state, effects);
    }
    let mut state = NodeState::new(
        cast()[0].id.clone(),
        BTreeSet::new(),
        0,
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(0)),
        strategies,
        Arc::new(ForwardToAll),
    );
    assert_eq!(state.profile, Profile::Prototype);
    state.epoch = EpochContext {
        index: EpochIndex::new(EPOCH),
        randomness: cip_eta(EPOCH),
    };
    apply(
        &mut state,
        Event::TopicRegistryUpdate(TopicRegistryEvent::Registered {
            topic: id_topic.clone(),
            publishers: BTreeSet::new(),
        }),
    );
    for member in cast() {
        apply(
            &mut state,
            Event::MembershipUpdate(MembershipEvent::Joined {
                node: member.id.clone(),
                topics: BTreeSet::from([id_topic.clone()]),
            }),
        );
    }
    let effects = apply(&mut state, Event::Synced);
    (state, effects)
}

/// The other members whose pair with node 0 passes the CIP's gate at
/// [`BUCKETS`], computed from the gate itself over the keys.
fn cip_gate_survivors() -> BTreeSet<PeerId> {
    let key = |member: &Member| *member.id.ed25519_bytes().expect("a 32-byte key");
    let me = key(&cast()[0]);
    cast()[1..]
        .iter()
        .filter(|member| {
            cip::gate::holds(
                cip_eta(EPOCH).as_bytes(),
                &ID_TOPIC,
                &me,
                &key(member),
                BUCKETS as u64,
            )
        })
        .map(|member| member.id.clone())
        .collect()
}

/// The peers `effects` send a `Request` to, in the handshake vocabulary of
/// either profile, and whether every effect is a link message.
fn requested_in_either_vocabulary(effects: &[Effect]) -> (BTreeSet<PeerId>, bool) {
    let mut requested = BTreeSet::new();
    let mut all_links = true;
    for effect in effects {
        let Effect::Send { to, message } = effect else {
            panic!("a dial pass only sends");
        };
        let action = match message {
            Message::Link(link) => &link.plain.action,
            other => {
                all_links = false;
                &other
                    .connection_parts()
                    .expect("a dial pass only sends control messages")
                    .1
                    .plain
                    .action
            }
        };
        assert!(matches!(action, ConnectionAction::Request { .. }));
        requested.insert(to.clone());
    }
    (requested, all_links)
}

// Through `apply`: the first dial pass of a state in the CIP profile goes
// to the survivors of the CIP's gate, in the link vocabulary. The same node
// left in the prototype profile, in the same epoch, dials by the
// prototype's pair gate instead and in the prototype's vocabulary, so it is
// the state's profile that the selection was shown.
#[test]
fn a_state_in_the_cip_profile_dials_the_survivors_of_the_cip_gate() {
    let me = cast()[0].id.clone();
    let strategies = || {
        on_keys(
            Selection::new(me.clone(), [9; 32]).with_bucket_count(Some(BUCKETS)),
            UnifiedAcceptance::new(me.clone()),
        )
    };
    let dialled = |cip: bool| -> BTreeSet<PeerId> {
        let (_, effects) = state_on_keys(cip, strategies());
        let (requested, all_links) = requested_in_either_vocabulary(&effects);
        assert_eq!(all_links, cip);
        requested
    };

    let survivors = cip_gate_survivors();
    assert!(
        !survivors.is_empty() && survivors.len() < usize::from(MEMBERS) - 1,
        "fixture"
    );
    assert_eq!(dialled(true), survivors);
    assert_ne!(dialled(false), survivors);
}

// Through `apply`: a state in the CIP profile admits a request exactly
// when the pair passes the CIP's gate, and refuses the others in silence.
// In the prototype profile the requests of the same peers meet another
// gate. Each state is asked in the handshake vocabulary of its profile,
// by messages signed with the peers' Ed25519 keys.
#[test]
fn a_state_in_the_cip_profile_admits_by_the_cip_gate() {
    let me = cast()[0].id.clone();
    let id_topic = TopicId::from_id(ID_TOPIC);
    // The node dials nobody, so no request crosses a dial of its own.
    let strategies = || {
        on_keys(
            Selection::new(me.clone(), [0; 32]).with_pick_count(Some(0)),
            UnifiedAcceptance::new(me.clone()).with_gate(Some(BUCKETS)),
        )
    };
    let request_from = |cip: bool, member: &Member| {
        let action = ConnectionAction::Request {
            topic: id_topic.clone(),
        };
        let message = if cip {
            // The link message of the state's epoch, signed for the node
            // in the fixture's deployment.
            let plain = PlainLink {
                emitter: member.id.clone(),
                action,
                epoch: EpochIndex::new(EPOCH),
            };
            let preimage = plain
                .signed_bytes(&cip_deployment(), &me)
                .expect("32-byte keys and an identifier topic");
            let signature = member.signer.sign(&preimage);
            Message::Link(LinkMessage { plain, signature })
        } else {
            let plain = PlainConnection {
                emitter: member.id.clone(),
                action,
            };
            let signature = member
                .signer
                .sign(&plain.signed_bytes(HandshakeKind::Symmetric));
            Message::connection(
                HandshakeKind::Symmetric,
                ConnectionMessage { plain, signature },
            )
        };
        Event::MessageReceived {
            from: member.id.clone(),
            message,
        }
    };
    let admitted = |cip: bool| -> BTreeSet<PeerId> {
        let (mut state, dial) = state_on_keys(cip, strategies());
        assert!(dial.is_empty());
        let mut admitted = BTreeSet::new();
        for member in &cast()[1..] {
            let effects = apply(&mut state, request_from(cip, member));
            if is_accepted(&effects, &member.id) {
                admitted.insert(member.id.clone());
            } else {
                assert!(effects.is_empty(), "{}", member.id);
            }
        }
        admitted
    };

    let survivors = cip_gate_survivors();
    assert!(
        !survivors.is_empty() && survivors.len() < usize::from(MEMBERS) - 1,
        "fixture"
    );
    assert_eq!(admitted(true), survivors);
    assert_ne!(admitted(false), survivors);
}

/// A node `self` at `genesis`, subscribed to the one topic with `members`
/// other members, not yet synced.
fn state_at(genesis: u64, strategies: NodeStrategies, members: &[PeerId]) -> NodeState {
    let mut state = NodeState::new(
        peer("self"),
        BTreeSet::from([topic(TOPIC)]),
        genesis,
        Arc::new(TestVerifier),
        alias_signer("self"),
        strategies,
        Arc::new(ForwardToRelays),
    );
    apply(&mut state, reg_open(TOPIC));
    apply(&mut state, membership_joined("self", [TOPIC]));
    for member in members {
        apply(
            &mut state,
            membership_joined(member.to_string().as_str(), [TOPIC]),
        );
    }
    state
}

/// The peers `effects` send a `Request` to.
fn requested(effects: &[Effect]) -> BTreeSet<PeerId> {
    request_sends(effects, "self")
        .into_iter()
        .map(|(to, _)| to)
        .collect()
}

/// A `Request` on the topic from `emitter`, in the handshake of `gate`.
fn request_in(gate: Gate, emitter: &PeerId) -> Event {
    let emitter = emitter.to_string();
    match gate {
        Gate::Relay => request_from(&emitter, TOPIC),
        Gate::Publisher => publisher_request_from(&emitter, TOPIC),
        Gate::SymmetricPair | Gate::SymmetricOrdered => symmetric_request_from(&emitter, TOPIC),
    }
}

/// Whether `effects` is exactly one `Accepted` sent to `emitter`, in the
/// handshake vocabulary of either profile.
fn is_accepted(effects: &[Effect], emitter: &PeerId) -> bool {
    match effects {
        [Effect::Send { to, message }] => {
            let action = match message {
                Message::Link(link) => Some(&link.plain.action),
                other => other.connection_parts().map(|(_, cm)| &cm.plain.action),
            };
            to == emitter && matches!(action, Some(ConnectionAction::Accepted { .. }))
        }
        _ => false,
    }
}

// A new state is in the prototype epoch of its genesis nonce, and the view
// the strategies read carries that context.
#[test]
fn a_new_state_is_in_the_prototype_epoch_of_its_genesis() {
    let genesis = 0x0102_0304_0506_0708;
    let state = state_at(
        genesis,
        NodeStrategies::relay_only(dial_all("self"), accept_all("self")),
        &[],
    );
    assert_eq!(state.epoch, EpochContext::prototype(genesis));
    assert_eq!(state.view().epoch, EpochContext::prototype(genesis));
    assert_eq!(state.epoch.index, EpochIndex::ZERO);
    assert_eq!(
        state.epoch.randomness.as_bytes(),
        &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01],
    );
}

// An `Epoch` event puts the state in the prototype epoch of the carried
// nonce, whatever it held before, and emits nothing.
#[test]
fn an_epoch_event_installs_the_prototype_epoch_of_its_nonce() {
    let mut state = state_at(
        7,
        NodeStrategies::relay_only(dial_all("self"), accept_all("self")),
        &[],
    );
    for nonce in NONCES {
        let effects = apply(&mut state, Event::Epoch { nonce });
        assert!(effects.is_empty());
        assert_eq!(state.epoch, EpochContext::prototype(nonce));
        assert_eq!(state.view().epoch, state.epoch);
        assert_eq!(state.epoch.randomness.as_nonce(), Some(nonce));
    }
}

// The accessor the experiments read reports the nonce of the epoch the
// state is in: the genesis nonce, then the nonce of each `Epoch` event.
#[cfg(feature = "experiments")]
#[test]
fn the_epoch_nonce_accessor_follows_the_state() {
    let genesis = 0x0102_0304_0506_0708;
    let mut state = state_at(
        genesis,
        NodeStrategies::relay_only(dial_all("self"), accept_all("self")),
        &[],
    );
    assert_eq!(state.epoch_nonce(), Some(genesis));
    for nonce in NONCES {
        apply(&mut state, Event::Epoch { nonce });
        assert_eq!(state.epoch_nonce(), Some(nonce));
    }
}

fn nonce() -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => any::<u64>(),
        1 => proptest::sample::select(NONCES.to_vec()),
    ]
}

fn gate() -> impl Strategy<Value = Gate> {
    proptest::sample::select(Gate::ALL.to_vec())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    // The readiness dial goes to the reference selection at the genesis
    // nonce; after an `Epoch` event the next heartbeat dials the reference
    // selection at the new nonce.
    #[test]
    fn dials_follow_the_reference_at_genesis_and_after_an_epoch(
        gate in gate(),
        genesis in nonce(),
        next in nonce(),
        seed in any::<[u8; 32]>(),
        buckets in proptest::option::of(2usize..=5),
        pick_count in proptest::option::of(1usize..=6),
    ) {
        let self_id = peer("self");
        let members = alias_peers(30);
        let member_set: BTreeSet<PeerId> = members.iter().cloned().collect();
        let dial = gate
            .selection(self_id.clone(), seed)
            .with_bucket_count(buckets)
            .with_pick_count(pick_count);
        let mut state = state_at(genesis, strategies(gate, dial, accept_all("self")), &members);
        let expected_at = |nonce: u64| {
            reference_selection(
                gate, nonce, &seed, &self_id, TOPIC, &member_set, buckets, pick_count,
            )
        };

        let effects = apply(&mut state, Event::Synced);
        prop_assert_eq!(requested(&effects), expected_at(genesis));

        let effects = apply(&mut state, Event::Epoch { nonce: next });
        prop_assert!(effects.is_empty());
        let effects = apply(&mut state, Event::Heartbeat);
        prop_assert_eq!(requested(&effects), expected_at(next));
    }

    // A request is admitted exactly when the reference gate holds for
    // emitter → this node: at the genesis nonce before an `Epoch` event, at
    // the new nonce after it.
    #[test]
    fn admissions_follow_the_reference_at_genesis_and_after_an_epoch(
        gate in gate(),
        genesis in nonce(),
        next in nonce(),
        buckets in 2usize..=5,
    ) {
        let self_id = peer("self");
        let members = alias_peers(24);
        // The node dials nobody, so no request crosses a dial of its own.
        let dial = gate.selection(self_id.clone(), [0u8; 32]).with_pick_count(Some(0));
        let accept = Arc::new(gate.acceptance(self_id.clone(), buckets));
        let mut state = state_at(genesis, strategies(gate, dial, accept), &members);
        apply(&mut state, Event::Synced);

        let (before, after) = members.split_at(12);
        for emitter in before {
            let effects = apply(&mut state, request_in(gate, emitter));
            if gate.reference_for(genesis, TOPIC, emitter, &self_id, buckets) {
                prop_assert!(is_accepted(&effects, emitter), "{} at genesis", emitter);
            } else {
                prop_assert!(effects.is_empty(), "{} at genesis", emitter);
            }
        }
        apply(&mut state, Event::Epoch { nonce: next });
        for emitter in after {
            let effects = apply(&mut state, request_in(gate, emitter));
            if gate.reference_for(next, TOPIC, emitter, &self_id, buckets) {
                prop_assert!(is_accepted(&effects, emitter), "{} after the epoch", emitter);
            } else {
                prop_assert!(effects.is_empty(), "{} after the epoch", emitter);
            }
        }
    }
}
