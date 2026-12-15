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

/// The chain reader saying it cannot reach the chain.
fn chain_away() -> Event {
    Event::ChainStatus(ChainStatus::Unavailable {
        reason: String::new(),
    })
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
    let _ = apply(&mut restarted, chain_away());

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

// A node started with a kept epoch, the chain away, waits for the chain
// as long as the hold of that epoch would have lasted, and only then
// freezes.
#[test]
fn a_node_started_with_a_kept_epoch_freezes_only_once_its_hold_has_run_out() {
    let mut state = state_under(freezing(1));
    let _ = apply(&mut state, tick(250));
    let _ = apply(
        &mut state,
        Event::LastChainEpoch(Box::new(cip_inputs(1, snapshot()))),
    );
    let _ = apply(&mut state, chain_away());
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

/// A state under `config` in chain epoch 2, whose tip view revoked node
/// 2 on the topic, frozen at slot 520 in epoch 5 with that narrowing
/// carried.
fn frozen_with_node_two_revoked() -> NodeState {
    let mut state = in_chain_epoch(freezing(0), 2);
    let mut narrowing = TipNarrowing::default();
    narrowing.observe(&PublicationPolicy::Restricted([key_of(1)].into()));
    let _ = apply(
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
    let _ = run_to(&mut state, 520);
    assert_eq!(state.epoch_status().frozen, Some(frozen_since(3, false)));
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(5)));
    assert_eq!(
        state.publisher_standing(&topic_t(), &key_of(2)),
        crate::state::Standing::RevokedAtTip
    );
    state
}

/// The chain's inputs of epoch `index`, placed by a schedule that lets it
/// start at slot `start`, for 100 slots.
fn placed_at(index: u64, start: u64) -> EpochInputs {
    EpochInputs {
        start_slot: Slot(start),
        end_slot: Slot(start + 100),
        ..cip_inputs(index, snapshot())
    }
}

// What the chain says of an epoch it has prepared and the node has not
// reached never changes the narrowings of the frozen epoch the node is
// in, though the two have one index: inputs for it, a tip view of it,
// and a status that lets it go.
#[test]
fn what_the_chain_prepares_for_the_frozen_index_leaves_the_frozen_narrowings_in_force() {
    let standing = |state: &NodeState| state.publisher_standing(&topic_t(), &key_of(2));
    let open_view = || {
        Event::TipView(Box::new(TipView {
            horizon: crate::chain::BlockRef {
                height: 2,
                slot: Slot(521),
                hash: [0xb2; 32],
            },
            narrowings: vec![(EpochIndex::new(5), Arc::new(Narrowings::new()))],
        }))
    };
    let lets_go = [
        Event::ChainStatus(ChainStatus::SnapshotDiverged {
            epoch: EpochIndex::new(5),
        }),
        Event::ChainStatus(ChainStatus::ParameterUnreadable {
            epoch: EpochIndex::new(5),
        }),
    ];
    for then in lets_go {
        let mut state = frozen_with_node_two_revoked();
        let _ = apply(&mut state, prepared(placed_at(5, 600)));
        assert_eq!(state.epoch_status().frozen, Some(frozen_since(3, false)));
        assert_eq!(standing(&state), crate::state::Standing::RevokedAtTip);
        let _ = apply(&mut state, open_view());
        assert_eq!(standing(&state), crate::state::Standing::RevokedAtTip);
        let _ = apply(&mut state, then);
        assert_eq!(standing(&state), crate::state::Standing::RevokedAtTip);
    }
}

// Inputs prepared while the node was in a chain epoch, for an index the
// frozen epoch it entered since has passed, are never installed: the node
// does not go back to an index.
#[test]
fn inputs_prepared_for_an_index_the_frozen_epoch_has_passed_are_not_installed() {
    let mut state = in_chain_epoch(freezing(0), 2);
    let _ = apply(&mut state, prepared(placed_at(3, 900)));
    let _ = run_to(&mut state, 520);
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(5)));
    let _ = run_to(&mut state, 950);
    let status = state.epoch_status();
    assert_eq!(status.index, Some(EpochIndex::new(9)));
    assert_eq!(status.frozen, Some(frozen_since(3, false)));
}

// A node frozen in epoch 5 that the chain gives epoch 5 again goes over to
// the chain's epoch, under the same index. The links it held were of the
// frozen epoch: it drops them and tells each peer, which would otherwise
// hold on to them as links of the epoch it is in.
#[test]
fn a_chain_install_of_the_frozen_index_tells_the_peers_of_the_links_it_drops() {
    let mut state = in_chain_epoch(freezing(0), 2);
    let _ = run_to(&mut state, 520);
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(5)));
    let _ = apply(
        &mut state,
        super::cip_link::valid_at(5, 1, super::cip_link::Act::Accepted),
    );
    assert!(
        state.upstream.keys().any(|key| key.peer == id(1)),
        "the fixture links node 1"
    );
    // Node 1's link, and the dials of the frozen epoch still pending.
    let held: BTreeSet<PeerId> = state
        .upstream
        .keys()
        .chain(state.downstream.keys())
        .map(|key| key.peer.clone())
        .collect();
    let effects = apply(&mut state, prepared(cip_inputs(5, snapshot())));
    assert_eq!(state.epoch_status().frozen, None);
    let sent: Vec<Effect> = effects
        .into_iter()
        .filter(|effect| matches!(effect, Effect::Send { .. }))
        .collect();
    let terminated: BTreeSet<PeerId> = super::cip_link::link_sends(&state, &sent)
        .into_iter()
        .filter(|(_, action)| matches!(action, ConnectionAction::Terminated { .. }))
        .map(|(to, _)| to)
        .collect();
    assert!(terminated.contains(&id(1)));
    assert_eq!(terminated, held);
}

// A chain status before the clock told the node any slot does not make a
// restarted node freeze: the frozen epoch is the one the clock is in, and
// the node waits for the clock to say which.
#[test]
fn a_restarted_node_freezes_on_no_slot_before_the_clock_tells_one() {
    let mut state = state_under(freezing(5));
    let _ = apply(
        &mut state,
        Event::LastChainEpoch(Box::new(cip_inputs(1, snapshot()))),
    );
    let effects = apply(
        &mut state,
        Event::ChainStatus(ChainStatus::ParameterUnreadable {
            epoch: EpochIndex::new(2),
        }),
    );
    assert!(effects.is_empty());
    assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
    let _ = apply(&mut state, tick(350));
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(3)));
    assert_eq!(state.epoch_status().frozen, Some(frozen_since(3, false)));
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

// A node started with a kept epoch long after it does not freeze while
// its chain reader has not yet said how it is, or says it is healthy with
// a recent tip: the chain is about to give the epochs. Once the reader
// says the chain is away, or its tip is an epoch's length behind the
// clock, the node freezes at once, its hold long run out.
#[test]
fn a_kept_epoch_freezes_a_restarted_node_only_once_the_chain_is_away() {
    let healthy = |tip| {
        Event::ChainStatus(ChainStatus::Healthy {
            horizon: crate::chain::BlockRef {
                height: 1,
                slot: Slot(tip),
                hash: [0; 32],
            },
        })
    };
    for away in [chain_away(), healthy(800)] {
        let mut state = state_under(freezing(1));
        let _ = apply(
            &mut state,
            Event::LastChainEpoch(Box::new(cip_inputs(1, snapshot()))),
        );
        let _ = run_to(&mut state, 900);
        assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
        let _ = apply(&mut state, healthy(801));
        let _ = apply(&mut state, tick(900));
        assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
        let _ = apply(&mut state, away);
        let _ = apply(&mut state, tick(901));
        assert_eq!(state.epoch_status().frozen, Some(frozen_since(9, false)));
    }
}

// A restarted node whose chain says the epoch after its kept one cannot be
// prepared freezes without waiting for the hold, as a running node does.
#[test]
fn an_unreadable_next_epoch_freezes_a_restarted_node_before_its_hold_runs_out() {
    let mut state = state_under(freezing(5));
    let _ = apply(&mut state, tick(250));
    let _ = apply(
        &mut state,
        Event::LastChainEpoch(Box::new(cip_inputs(1, snapshot()))),
    );
    let unreadable = |epoch| {
        Event::ChainStatus(ChainStatus::ParameterUnreadable {
            epoch: EpochIndex::new(epoch),
        })
    };
    // The kept epoch itself unreadable says nothing of the next.
    let _ = apply(&mut state, unreadable(1));
    let _ = apply(&mut state, tick(251));
    assert_eq!(state.epoch_status().phase, EpochPhase::Idle);
    // The status alone is enough: the node freezes on it, not at a later
    // slot.
    let _ = apply(&mut state, unreadable(2));
    assert_eq!(state.epoch_status().frozen, Some(frozen_since(2, false)));
}

// A kept epoch never takes the place of a later one the chain gave: the
// base stays the later epoch, and the node freezes from it.
#[test]
fn a_kept_epoch_older_than_the_chain_install_does_not_lower_the_base() {
    let mut state = in_chain_epoch(freezing(0), 4);
    let effects = apply(
        &mut state,
        Event::LastChainEpoch(Box::new(cip_inputs(2, snapshot()))),
    );
    assert!(kept(&effects).is_empty());
    let _ = run_to(&mut state, 520);
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(5)));
    assert_eq!(state.epoch.randomness, frozen_eta(4, 5));
}

// A kept epoch of another deployment, or with slots other than its
// snapshot's schedule gives it, is no base: a pinned node given one does
// not freeze on it.
#[test]
fn a_kept_epoch_that_does_not_fit_is_no_base() {
    let pin = EpochPin {
        epoch: EpochIndex::new(2),
        snapshot: snapshot().digest,
    };
    let started_late = EpochInputs {
        start_slot: Slot(cip_epoch_start(2).0 + 1),
        ..cip_inputs(2, snapshot())
    };
    let ended_late = EpochInputs {
        end_slot: Slot(cip_epoch_start(3).0 + 1),
        ..cip_inputs(2, snapshot())
    };
    let mut other = snapshot();
    other.deployment = DeploymentId::from_script_hash([0x77; DeploymentId::LEN]);
    for kept_inputs in [started_late, ended_late, cip_inputs(2, other)] {
        let mut state = state_under(EpochConfig {
            pin: Some(pin),
            ..freezing(0)
        });
        let _ = apply(&mut state, Event::LastChainEpoch(Box::new(kept_inputs)));
        let _ = run_to(&mut state, 730);
        assert_eq!(state.epoch_status().frozen, None);
        assert_eq!(state.epoch_status().index, None);
    }
}

// A restarted node whose reader, behind, gives an epoch before the kept
// one installs it as any node would, but keeps the later epoch as its
// base: it is the last the chain gave, as the node's peers have it.
#[test]
fn a_chain_install_before_the_kept_epoch_does_not_lower_the_base() {
    let mut state = state_under(freezing(0));
    let _ = apply(
        &mut state,
        Event::LastChainEpoch(Box::new(cip_inputs(4, snapshot()))),
    );
    let _ = apply(&mut state, tick(450));
    // Epoch 3 comes with a revocation, which is not carried into epochs
    // frozen from 4: their narrowings are 4's, as the node's peers have
    // them.
    let mut narrowing = TipNarrowing::default();
    narrowing.observe(&PublicationPolicy::Restricted([key_of(1)].into()));
    let three = EpochInputs {
        narrowings: Arc::new(Narrowings::from([(topic_t(), narrowing)])),
        ..cip_inputs(3, snapshot())
    };
    let effects = apply(&mut state, prepared(three));
    assert!(kept(&effects).is_empty(), "{:?}", state.epoch_status());
    let _ = apply(&mut state, chain_away());
    let _ = run_to(&mut state, 520);
    assert_eq!(state.epoch_status().index, Some(EpochIndex::new(5)));
    assert_eq!(state.epoch.randomness, frozen_eta(4, 5));
    assert_eq!(
        state.publisher_standing(&topic_t(), &key_of(2)),
        crate::state::Standing::Authorised
    );
}

// The chain giving the kept epoch's own index again replaces the kept
// base with what the chain gives now, and keeps it.
#[test]
fn a_chain_install_of_the_kept_epoch_replaces_the_base() {
    let mut state = state_under(freezing(0));
    let _ = apply(
        &mut state,
        Event::LastChainEpoch(Box::new(cip_inputs(4, snapshot_of(0..=2)))),
    );
    let _ = apply(&mut state, tick(450));
    let effects = apply(&mut state, prepared(cip_inputs(4, snapshot())));
    assert_eq!(kept(&effects), [4]);
    let _ = apply(&mut state, chain_away());
    let _ = run_to(&mut state, 520);
    assert_eq!(
        state.epoch_status().snapshot_digest,
        Some(snapshot().digest)
    );
}

// The chain saying a snapshot diverged stops a frozen node only if it
// names the frozen node's base; a pinned node, on a checkpoint the
// operator chose, does not stop at all.
#[test]
fn a_diverged_snapshot_stops_a_frozen_node_only_for_its_base() {
    let mut state = in_chain_epoch(freezing(0), 2);
    let _ = run_to(&mut state, 520);
    let diverged = |epoch| {
        Event::ChainStatus(ChainStatus::SnapshotDiverged {
            epoch: EpochIndex::new(epoch),
        })
    };
    let _ = apply(&mut state, diverged(5));
    let _ = apply(&mut state, tick(521));
    assert_eq!(state.epoch_status().phase, EpochPhase::Running);
    let _ = apply(&mut state, diverged(2));
    assert!(matches!(
        state.epoch_status().phase,
        EpochPhase::Stopped { .. }
    ));

    let mut pinned = state_under(EpochConfig {
        pin: Some(EpochPin {
            epoch: EpochIndex::new(2),
            snapshot: snapshot().digest,
        }),
        ..freezing(0)
    });
    let _ = apply(
        &mut pinned,
        Event::LastChainEpoch(Box::new(cip_inputs(2, snapshot()))),
    );
    let _ = apply(&mut pinned, tick(520));
    let _ = apply(&mut pinned, diverged(2));
    let _ = apply(&mut pinned, tick(521));
    assert_eq!(pinned.epoch_status().phase, EpochPhase::Running);
}

// A pinned node takes no tip view: what its checkpoint allows is what it
// keeps. A node frozen without a pin keeps its frozen epoch's narrowings
// too, rather than folding in a view of an epoch it is not in.
#[test]
fn a_frozen_node_takes_no_tip_view() {
    let revoked = |state: &NodeState| state.publisher_standing(&topic_t(), &key_of(2));
    let narrowing = {
        let mut narrowing = TipNarrowing::default();
        narrowing.observe(&PublicationPolicy::Restricted([key_of(1)].into()));
        narrowing
    };
    let view = |epoch| {
        Event::TipView(Box::new(TipView {
            horizon: crate::chain::BlockRef {
                height: 1,
                slot: Slot(530),
                hash: [0xb1; 32],
            },
            narrowings: vec![(
                EpochIndex::new(epoch),
                Arc::new(Narrowings::from([(topic_t(), narrowing.clone())])),
            )],
        }))
    };
    let mut frozen = in_chain_epoch(freezing(0), 2);
    let _ = run_to(&mut frozen, 520);
    let before = revoked(&frozen);
    assert!(apply(&mut frozen, view(5)).is_empty());
    assert_eq!(revoked(&frozen), before);

    let mut pinned = state_under(EpochConfig {
        pin: Some(EpochPin {
            epoch: EpochIndex::new(2),
            snapshot: snapshot().digest,
        }),
        ..freezing(0)
    });
    let _ = apply(
        &mut pinned,
        Event::LastChainEpoch(Box::new(cip_inputs(2, snapshot()))),
    );
    let _ = apply(&mut pinned, tick(250));
    let before = revoked(&pinned);
    assert!(apply(&mut pinned, view(2)).is_empty());
    assert_eq!(revoked(&pinned), before);
}

// ---- the interleaving property ---------------------------------------------------

/// One step of a frozen node's world.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// The clock moves on by this many slots.
    Ticks(u64),
    /// The chain reader hands over the inputs of the epoch this many
    /// indexes past the clock's.
    Inputs(u64),
    /// The chain reader says this of itself.
    Status(u8),
    /// The chain reader's tip view revokes a publisher in the epoch this
    /// many indexes past the clock's.
    Tip(u64),
    /// An epoch kept from before, this many indexes before the last the
    /// chain gave, is handed over again.
    Kept(u64),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (1_u64..=150).prop_map(Step::Ticks),
        1 => (0_u64..=2).prop_map(Step::Inputs),
        2 => (0_u8..6).prop_map(Step::Status),
        1 => (0_u64..=1).prop_map(Step::Tip),
        1 => (0_u64..=2).prop_map(Step::Kept),
    ]
}

/// The snapshot the chain gives for epoch `index`: two that differ, one
/// for even indexes and one for odd, so that a frozen epoch shows which
/// chain epoch it was derived from.
fn snapshot_at(index: u64) -> RegistrySnapshot {
    if index % 2 == 0 {
        snapshot()
    } else {
        snapshot_of(0..=4)
    }
}

/// The chain's inputs of epoch `index`.
fn chain_inputs(index: u64) -> EpochInputs {
    cip_inputs(index, snapshot_at(index))
}

/// One step of the interleaving property: what the world does to `state`.
fn take_step(state: &mut NodeState, step: Step, last_chain: u64) {
    let now = state.epoch_status().now.0;
    let at_clock = now / CIP_EPOCH_SLOTS;
    let event = match step {
        Step::Ticks(slots) => {
            let _ = run_to(state, now + slots);
            return;
        }
        Step::Inputs(ahead) => prepared(chain_inputs(at_clock + ahead)),
        Step::Status(which) => {
            let epoch = EpochIndex::new(at_clock + 1);
            Event::ChainStatus(match which {
                0 => ChainStatus::Unavailable {
                    reason: String::new(),
                },
                1 => ChainStatus::ParameterUnreadable { epoch },
                2 => ChainStatus::ScheduleInconsistent { epoch },
                3 => ChainStatus::SnapshotDiverged {
                    epoch: EpochIndex::new(at_clock),
                },
                4 => ChainStatus::SnapshotDiverged {
                    epoch: EpochIndex::new(last_chain),
                },
                _ => ChainStatus::Healthy {
                    horizon: crate::chain::BlockRef {
                        height: 1,
                        slot: Slot(now),
                        hash: [0; 32],
                    },
                },
            })
        }
        Step::Tip(ahead) => {
            let mut narrowing = TipNarrowing::default();
            narrowing.observe(&PublicationPolicy::Restricted([key_of(1)].into()));
            Event::TipView(Box::new(TipView {
                horizon: crate::chain::BlockRef {
                    height: 1,
                    slot: Slot(now),
                    hash: [0xb1; 32],
                },
                narrowings: vec![(
                    EpochIndex::new(at_clock + ahead),
                    Arc::new(Narrowings::from([(topic_t(), narrowing)])),
                )],
            }))
        }
        Step::Kept(back) => {
            Event::LastChainEpoch(Box::new(chain_inputs(last_chain.saturating_sub(back))))
        }
    };
    let _ = apply(state, event);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // Whatever the order of ticks, chain statuses, inputs, tip views and
    // kept epochs, a node that freezes is in one of two worlds: frozen on
    // the last chain epoch's snapshot with the randomness derived from it,
    // or on inputs the chain gave, as given. Never a frozen status over
    // chain randomness, or the other way round, and never a frozen epoch
    // on a snapshot of an earlier chain epoch.
    #[test]
    fn a_frozen_node_is_on_the_last_chain_snapshot_or_on_chain_inputs_never_a_mix(
        steps in proptest::collection::vec(step(), 1..40),
    ) {
        let mut state = state_under(freezing(1));
        let _ = cip_install(&mut state, 2, snapshot_at(2));
        let mut last_chain = 2_u64;
        for step in steps {
            take_step(&mut state, step, last_chain);
            let status = state.epoch_status();
            let index = status.index.expect("an epoch was installed").get();
            if let Some(frozen) = status.frozen {
                prop_assert_eq!(frozen.snapshot_digest, snapshot_at(last_chain).digest);
                prop_assert_eq!(status.snapshot_digest, Some(snapshot_at(last_chain).digest));
                prop_assert_eq!(&state.epoch.randomness, &frozen_eta(last_chain, index));
                prop_assert!(frozen.since_epoch.get() <= index);
                prop_assert!(last_chain <= index);
            } else {
                prop_assert_eq!(&state.epoch.randomness, &cip_eta(index));
                prop_assert_eq!(status.snapshot_digest, Some(snapshot_at(index).digest));
                prop_assert!(last_chain <= index);
                last_chain = index;
            }
        }
    }
}
