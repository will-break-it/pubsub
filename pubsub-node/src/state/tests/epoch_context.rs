//! The epoch the state holds, seen through `apply`: what a node dials and
//! what it admits, at its genesis nonce and after an `Epoch` event, against
//! the reference copies of the prototype gate and pick draw
//! (`strategies::prototype_reference`). The experiments never leave nonce
//! zero and never fire `Epoch`, so the experiments pin sees none of this.

use proptest::prelude::*;

use super::super::*;
use super::*;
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

/// Whether `effects` is exactly one `Accepted` sent to `emitter`.
fn is_accepted(effects: &[Effect], emitter: &PeerId) -> bool {
    match effects {
        [Effect::Send { to, message }] => {
            to == emitter
                && message.connection_parts().is_some_and(|(_, cm)| {
                    matches!(cm.plain.action, ConnectionAction::Accepted { .. })
                })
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
