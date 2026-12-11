//! Frozen-snapshot mode through `apply`: a node under the policy that
//! freezes goes on, where `Hold` would stop, in frozen epochs derived from
//! the last epoch the chain gave, and returns to the chain when it gives an
//! epoch again (ADR 0066).

use proptest::prelude::*;

use super::super::*;
use super::cip_link::{id, snapshot_of, strategies, topic_t};
use super::*;
use crate::epoch::frozen::derive_frozen_eta;
use crate::epoch::{DegradedPolicy, TipNarrowing, TipView};
use crate::state::epoch::{EpochPin, FrozenStatus};

const NODE: u16 = 0;

/// The engine settings that hold an ended epoch for `max_hold_epochs`
/// epoch lengths and then freeze.
fn freezing(max_hold_epochs: u64) -> EpochConfig {
    EpochConfig {
        degraded_policy: DegradedPolicy::Freeze,
        redial_interval_slots: 30,
        max_hold_epochs,
        pin: None,
    }
}

/// A CIP-profile state for the node under test under `config`, in no
/// epoch, dialling every member.
fn state_under(config: EpochConfig) -> NodeState {
    NodeState::new(
        id(NODE),
        BTreeSet::new(),
        0,
        Arc::new(Ed25519Verifier),
        Arc::new(cip_signer(NODE)),
        strategies(None, None, None),
        Arc::new(ForwardToAll),
    )
    .into_cip(CipParts {
        profile: CipProfile {
            deployment: cip_deployment(),
        },
        epoch: config,
        recovery: RecoveryConfig::default(),
        population: PopulationRange::ANY,
        local_signers: Vec::new(),
        verifiers: Vec::new(),
        restored: crate::recovery::RestoredRecovery::default(),
    })
    .expect("the fixture's identity, strategies and settings fit the CIP profile")
}

/// The fixtures' snapshot: the topic, open, with the nodes 0 to 3.
fn snapshot() -> RegistrySnapshot {
    snapshot_of(0..=3)
}

/// A state under `config` that installed the fixtures' epoch `index` from
/// the chain.
fn in_chain_epoch(config: EpochConfig, index: u64) -> NodeState {
    let mut state = state_under(config);
    let _ = cip_install(&mut state, index, snapshot());
    state
}

/// The randomness of frozen epoch `index` that follows chain epoch
/// `base`, derived step by step.
fn frozen_eta(base: u64, index: u64) -> EpochRandomness {
    let mut eta = cip_eta(base);
    for at in base + 1..=index {
        eta = derive_frozen_eta(&cip_deployment(), &eta, EpochIndex::new(at));
    }
    eta
}

/// The notifications of frozen-snapshot mode among `effects`.
fn told(effects: &[Effect]) -> Vec<AppNotification> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Notify(
                notification @ (AppNotification::FrozenEntered { .. }
                | AppNotification::FrozenLeft { .. }),
            ) => Some(notification.clone()),
            _ => None,
        })
        .collect()
}

/// The epochs `effects` keep as a base.
fn kept(effects: &[Effect]) -> Vec<u64> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::KeepEpoch(inputs) => Some(inputs.index.get()),
            _ => None,
        })
        .collect()
}

/// Whether `effects` ask any peer for a link.
fn dials(effects: &[Effect]) -> bool {
    effects
        .iter()
        .any(|effect| matches!(effect, Effect::Send { .. }))
}

/// Tell the clock every slot from the one after its own to `to`, and
/// collect the effects.
fn run_to(state: &mut NodeState, to: u64) -> Vec<Effect> {
    let from = state.epoch_status().now.0 + 1;
    (from..=to)
        .flat_map(|slot| apply(state, tick(slot)))
        .collect()
}

/// What the node reports of a frozen epoch: frozen since `since`, on the
/// fixtures' snapshot.
fn frozen_since(since: u64, pinned: bool) -> FrozenStatus {
    FrozenStatus {
        since_epoch: EpochIndex::new(since),
        snapshot_digest: snapshot().digest,
        pinned,
    }
}

// A node whose hold of epoch 2 ran out at the end of epoch 3 installs
// frozen epoch 4, the index its slot is in: the chain epoch's snapshot,
// the slots the schedule gives index 4, randomness derived twice, and the
// first dial pass. The application is told once.
#[test]
fn a_node_whose_hold_ran_out_installs_the_frozen_epoch_its_slot_is_in() {
    let mut state = in_chain_epoch(freezing(1), 2);
    let held = run_to(&mut state, 399);
    assert!(told(&held).is_empty());
    assert!(matches!(
        state.epoch_status().phase,
        EpochPhase::Overrun { .. }
    ));

    let effects = apply(&mut state, tick(400));
    let status = state.epoch_status();
    assert_eq!(status.phase, EpochPhase::Running);
    assert_eq!(status.index, Some(EpochIndex::new(4)));
    assert_eq!(
        (status.start_slot, status.end_slot),
        (Some(Slot(400)), Some(Slot(500)))
    );
    assert_eq!(status.snapshot_digest, Some(snapshot().digest));
    assert_eq!(status.frozen, Some(frozen_since(4, false)));
    assert_eq!(state.epoch.randomness, frozen_eta(2, 4));
    assert_ne!(state.epoch.randomness, cip_eta(4));
    assert!(dials(&effects), "the frozen epoch's first dial pass");
    assert_eq!(
        told(&effects),
        [AppNotification::FrozenEntered {
            epoch: EpochIndex::new(4),
            snapshot_digest: snapshot().digest,
            pinned: false,
        }]
    );
    assert!(kept(&effects).is_empty(), "a frozen epoch is no base");
}

// At the end of a frozen epoch the next is installed at once, with no
// hold, and nobody is told again: the node is still frozen since the
// first.
#[test]
fn a_frozen_epoch_that_ends_is_followed_by_the_next_with_no_hold() {
    let mut state = in_chain_epoch(freezing(0), 2);
    let entered = run_to(&mut state, 300);
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(3)));
    assert_eq!(told(&entered).len(), 1);

    let effects = run_to(&mut state, 500);
    let status = state.epoch_status();
    assert_eq!(status.index, Some(EpochIndex::new(5)));
    assert_eq!(status.phase, EpochPhase::Running);
    assert_eq!(status.frozen, Some(frozen_since(3, false)));
    assert_eq!(state.epoch.randomness, frozen_eta(2, 5));
    assert!(told(&effects).is_empty());
}

// Two nodes with the same last chain epoch that begin to freeze at
// different times (one holds for one epoch, the other for three, and a
// third was started during the outage with the epoch kept) are in the
// same frozen epoch with the same randomness once all are frozen.
#[test]
fn nodes_that_begin_to_freeze_at_different_times_hold_the_same_context() {
    let mut early = in_chain_epoch(freezing(1), 2);
    let mut late = in_chain_epoch(freezing(3), 2);
    let mut restarted = state_under(freezing(1));
    let _ = apply(
        &mut restarted,
        Event::LastChainEpoch(Box::new(cip_inputs(2, snapshot()))),
    );
    assert_eq!(
        restarted.epoch_status().index,
        None,
        "nothing is installed from it"
    );

    for state in [&mut early, &mut late, &mut restarted] {
        let _ = run_to(state, 650);
    }
    for (what, state) in [
        ("early", &early),
        ("late", &late),
        ("restarted", &restarted),
    ] {
        let status = state.epoch_status();
        assert_eq!(status.index, Some(EpochIndex::new(6)), "{what}");
        assert_eq!(status.snapshot_digest, Some(snapshot().digest), "{what}");
        assert_eq!(state.epoch.randomness, frozen_eta(2, 6), "{what}");
    }
    assert_eq!(early.epoch_status().frozen, Some(frozen_since(4, false)));
    assert_eq!(late.epoch_status().frozen, Some(frozen_since(6, false)));
    assert_eq!(
        restarted.epoch_status().frozen,
        Some(frozen_since(4, false))
    );
}

// A node started with a kept epoch waits for the chain as long as the
// hold of that epoch would have lasted, and only then freezes.
#[test]
fn a_node_started_with_a_kept_epoch_freezes_only_once_its_hold_has_run_out() {
    let mut state = state_under(freezing(1));
    let _ = apply(&mut state, tick(250));
    let _ = apply(
        &mut state,
        Event::LastChainEpoch(Box::new(cip_inputs(1, snapshot()))),
    );
    assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
    let _ = run_to(&mut state, 299);
    assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
    let _ = apply(&mut state, tick(300));
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(3)));
    assert_eq!(state.epoch_status().frozen, Some(frozen_since(3, false)));
}

// Chain inputs for a later index replace a frozen epoch, and so do inputs
// for the very index the node is frozen in: the node leaves frozen mode,
// keeps the epoch as its base and tells the application. Once it is back
// on the chain, the same inputs again are dropped as before.
#[test]
fn chain_inputs_for_the_frozen_index_or_a_later_one_replace_the_frozen_epoch() {
    for index in [5, 6] {
        let mut state = in_chain_epoch(freezing(0), 2);
        let _ = run_to(&mut state, 520);
        assert_eq!(state.epoch_status().index, Some(EpochIndex::new(5)));
        let effects = run_and_prepare(&mut state, index);
        let status = state.epoch_status();
        assert_eq!(
            status.index,
            Some(EpochIndex::new(index)),
            "inputs of {index}"
        );
        assert_eq!(status.frozen, None);
        assert_eq!(state.epoch.randomness, cip_eta(index));
        assert_eq!(
            told(&effects),
            [AppNotification::FrozenLeft {
                epoch: EpochIndex::new(index)
            }]
        );
        assert_eq!(kept(&effects), [index]);

        let again = apply(&mut state, prepared(cip_inputs(index, snapshot())));
        assert!(again.is_empty(), "inputs of an index not ahead are dropped");
    }
}

/// Bring the clock to the first slot of `index` if it is not there, and
/// hand the state the chain's inputs of `index`.
fn run_and_prepare(state: &mut NodeState, index: u64) -> Vec<Effect> {
    let start = cip_epoch_start(index).0;
    let mut effects = if state.epoch_status().now.0 < start {
        run_to(state, start)
    } else {
        Vec::new()
    };
    effects.extend(apply(state, prepared(cip_inputs(index, snapshot()))));
    effects
}

// Inputs for an index before the frozen one are dropped, as they are for
// any installed epoch.
#[test]
fn chain_inputs_for_an_index_before_the_frozen_one_are_dropped() {
    let mut state = in_chain_epoch(freezing(0), 2);
    let _ = run_to(&mut state, 520);
    assert!(apply(&mut state, prepared(cip_inputs(4, snapshot()))).is_empty());
    assert_eq!(state.epoch_status().frozen, Some(frozen_since(3, false)));
}

// A publisher the chain revoked after the cutoff of the last chain epoch
// stays revoked in every frozen epoch: the narrowings are carried, and
// only ever narrow.
#[test]
fn the_narrowings_of_the_last_chain_epoch_are_carried_into_frozen_epochs() {
    let mut state = in_chain_epoch(freezing(0), 2);
    let revoked = |state: &NodeState| state.publisher_standing(&topic_t(), &key_of(2));
    let before = revoked(&state);
    let narrowing = {
        let mut narrowing = TipNarrowing::default();
        narrowing.observe(&PublicationPolicy::Restricted([key_of(1)].into()));
        narrowing
    };
    let effects = apply(
        &mut state,
        Event::TipView(Box::new(TipView {
            horizon: crate::chain::BlockRef {
                height: 1,
                slot: Slot(210),
                hash: [0xb1; 32],
            },
            narrowings: vec![(
                EpochIndex::new(2),
                Arc::new(Narrowings::from([(topic_t(), narrowing)])),
            )],
        })),
    );
    assert_eq!(
        kept(&effects),
        [2],
        "the base is kept again with its narrowings"
    );
    let after = revoked(&state);
    assert_ne!(before, after, "the fixture revokes node 2");

    let _ = run_to(&mut state, 520);
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(5)));
    assert_eq!(revoked(&state), after);
}

fn key_of(n: u16) -> PublicKey {
    id(n).as_public_key().clone()
}

// The policies that do not freeze keep no base: an install from the chain
// keeps nothing, and a kept epoch changes nothing.
#[test]
fn only_a_node_that_freezes_keeps_its_base() {
    let mut frozen = state_under(freezing(1));
    let _ = apply(&mut frozen, tick(200));
    assert_eq!(
        kept(&apply(&mut frozen, prepared(cip_inputs(2, snapshot())))),
        [2]
    );

    let mut holding = state_under(EpochConfig::default());
    let _ = apply(&mut holding, tick(200));
    assert!(kept(&apply(&mut holding, prepared(cip_inputs(2, snapshot())))).is_empty());
    let mut restarted = state_under(EpochConfig::default());
    let _ = apply(
        &mut restarted,
        Event::LastChainEpoch(Box::new(cip_inputs(2, snapshot()))),
    );
    let _ = run_to(&mut restarted, 900);
    assert_eq!(restarted.epoch_status().phase, EpochPhase::Idle);
}

// The chain says the next epoch cannot be prepared: a node that freezes
// does so at the end of its epoch, where one that holds would stop.
#[test]
fn an_unreadable_next_epoch_freezes_the_node_at_the_end_of_its_own() {
    let mut state = in_chain_epoch(freezing(5), 2);
    let _ = apply(
        &mut state,
        Event::ChainStatus(ChainStatus::ParameterUnreadable {
            epoch: EpochIndex::new(3),
        }),
    );
    let _ = run_to(&mut state, 300);
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(3)));
    assert_eq!(state.epoch_status().frozen, Some(frozen_since(3, false)));
}

// A snapshot that turns out to have changed is no base to go on from: the
// node stops, and does not freeze on it.
#[test]
fn a_diverged_snapshot_stops_a_node_that_freezes() {
    let mut state = in_chain_epoch(freezing(0), 2);
    let _ = apply(
        &mut state,
        Event::ChainStatus(ChainStatus::SnapshotDiverged {
            epoch: EpochIndex::new(2),
        }),
    );
    let _ = run_to(&mut state, 600);
    assert!(matches!(
        state.epoch_status().phase,
        EpochPhase::Stopped { .. }
    ));
    assert_eq!(state.epoch_status().frozen, None);
}

// With a pinned checkpoint the node installs nothing from the chain: it
// freezes on the pinned epoch from its first slot, and drops the chain's
// inputs for any index, the pinned one among them.
#[test]
fn a_pinned_node_runs_frozen_from_its_start_and_installs_nothing_from_the_chain() {
    let pin = EpochPin {
        epoch: EpochIndex::new(2),
        snapshot: snapshot().digest,
    };
    let mut state = state_under(EpochConfig {
        pin: Some(pin),
        ..freezing(1)
    });
    let _ = apply(
        &mut state,
        Event::LastChainEpoch(Box::new(cip_inputs(2, snapshot()))),
    );
    let effects = apply(&mut state, tick(730));
    let status = state.epoch_status();
    assert_eq!(status.index, Some(EpochIndex::new(7)));
    assert_eq!(status.frozen, Some(frozen_since(7, true)));
    assert_eq!(state.epoch.randomness, frozen_eta(2, 7));
    assert_eq!(
        told(&effects),
        [AppNotification::FrozenEntered {
            epoch: EpochIndex::new(7),
            snapshot_digest: snapshot().digest,
            pinned: true,
        }]
    );
    for index in [2, 7, 8] {
        let _ = run_to(&mut state, cip_epoch_start(index).0.max(731));
        assert!(apply(&mut state, prepared(cip_inputs(index, snapshot()))).is_empty());
        assert!(state.epoch_status().frozen.is_some(), "inputs of {index}");
    }
}

// ---- the interleaving property ---------------------------------------------------

/// One step of a frozen node's world.
#[derive(Clone, Debug)]
enum Step {
    /// The clock moves on by this many slots.
    Ticks(u64),
    /// The chain reader hands over the inputs of the epoch this many
    /// indexes past the clock's.
    Inputs(u64),
    /// The chain reader says this of itself.
    Status(u8),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (1_u64..=150).prop_map(Step::Ticks),
        1 => (0_u64..=2).prop_map(Step::Inputs),
        1 => (0_u8..4).prop_map(Step::Status),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // Whatever the order of ticks, chain statuses and inputs, a node that
    // freezes is in one of two worlds: frozen on the last chain epoch's
    // snapshot with the randomness derived from it, or on inputs the chain
    // gave, as given. Never a frozen status over chain randomness, or the
    // other way round.
    #[test]
    fn a_frozen_node_is_on_the_last_chain_snapshot_or_on_chain_inputs_never_a_mix(
        steps in proptest::collection::vec(step(), 1..40),
    ) {
        let mut state = in_chain_epoch(freezing(1), 2);
        let mut last_chain = 2_u64;
        for step in steps {
            match step {
                Step::Ticks(slots) => {
                    let to = state.epoch_status().now.0 + slots;
                    let _ = run_to(&mut state, to);
                }
                Step::Inputs(ahead) => {
                    let now = state.epoch_status().now.0;
                    let _ = apply(
                        &mut state,
                        prepared(cip_inputs(now / CIP_EPOCH_SLOTS + ahead, snapshot())),
                    );
                }
                Step::Status(which) => {
                    let epoch = EpochIndex::new(state.epoch_status().now.0 / CIP_EPOCH_SLOTS + 1);
                    let status = match which {
                        0 => ChainStatus::Unavailable { reason: String::new() },
                        1 => ChainStatus::ParameterUnreadable { epoch },
                        2 => ChainStatus::ScheduleInconsistent { epoch },
                        _ => ChainStatus::Healthy { horizon: crate::chain::BlockRef {
                            height: 1,
                            slot: Slot(0),
                            hash: [0; 32],
                        } },
                    };
                    let _ = apply(&mut state, Event::ChainStatus(status));
                }
            }
            let status = state.epoch_status();
            let index = status.index.expect("an epoch was installed").get();
            if let Some(frozen) = status.frozen {
                prop_assert_eq!(frozen.snapshot_digest, snapshot().digest);
                prop_assert_eq!(&state.epoch.randomness, &frozen_eta(last_chain, index));
                prop_assert!(frozen.since_epoch.get() <= index);
            } else {
                prop_assert_eq!(&state.epoch.randomness, &cip_eta(index));
                last_chain = index;
            }
        }
    }
}
