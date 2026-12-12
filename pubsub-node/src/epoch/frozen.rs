//! Frozen epochs: what a node configured to freeze installs when the chain
//! cannot give it the next epoch (frozen-snapshot mode, ADR 0066).
//!
//! A frozen epoch is derived from the last epoch the chain gave, its
//! *base*, and from nothing else, so that every node with the same base is
//! in the same frozen epoch at the same slot whenever it began to freeze:
//!
//! - **Its snapshot** is the base's: the same nodes, topics, policies,
//!   publisher keys, schedule and digest.
//! - **Its slots** are those the base snapshot's schedule gives its index:
//!   the schedule is carried on past the base.
//! - **Its randomness** is derived from the base's, one step for each
//!   index past it, the way the deterministic beacon derives an epoch's,
//!   under its own tag:
//!
//! ```text
//! η(i) = SHA-256( LP("pubsub/frozen-eta/v1") ‖ LP(deployment) ‖ LP(η(i − 1)) ‖ i as 8 big-endian bytes )
//! ```
//!
//!   from `η(base)`, the randomness the chain gave the base.
//!
//! Carrying a parameter value forward past the epoch it was read for is
//! what CIP-0201 forbids: a frozen epoch is outside the CIP.

use std::sync::Arc;

use super::beacon::{eta_preimage, hash_to_randomness};
use super::context::{EpochIndex, EpochRandomness};
use super::inputs::{EpochInputs, Narrowings};
use crate::cip::tags::FROZEN_ETA_V1;
use crate::profile::DeploymentId;

/// The randomness of frozen epoch `index`, which follows an epoch whose
/// randomness is `previous`, in the deployment `deployment`.
#[must_use]
pub fn derive_frozen_eta(
    deployment: &DeploymentId,
    previous: &EpochRandomness,
    index: EpochIndex,
) -> EpochRandomness {
    hash_to_randomness(&eta_preimage(
        FROZEN_ETA_V1,
        deployment.as_bytes(),
        previous.as_bytes(),
        index,
    ))
}

/// The inputs of frozen epoch `index` derived from `base`, the last epoch
/// the chain gave, with `narrowings` in force: those the base epoch had
/// come to, which only ever narrow.
///
/// `from` is a frozen epoch already derived, its index and randomness:
/// the ratchet goes on from there rather than from the base, which gives
/// the same randomness in fewer steps. It is ignored unless its index lies
/// between the base's and `index`.
///
/// `None` if `index` is before the base, or if the base snapshot's
/// schedule cannot place the epoch.
#[must_use]
pub fn frozen_inputs(
    base: &EpochInputs,
    from: Option<(EpochIndex, EpochRandomness)>,
    index: EpochIndex,
    narrowings: Arc<Narrowings>,
) -> Option<EpochInputs> {
    let (from_index, mut eta) = from
        .filter(|(from_index, _)| *from_index >= base.index && *from_index <= index)
        .unwrap_or((base.index, base.eta));
    let steps = index.get().checked_sub(from_index.get())?;
    let schedule = &base.snapshot.schedule;
    let start_slot = schedule.start_slot(index).ok()?;
    let end_slot = schedule.end_slot(index).ok()?;
    let deployment = &base.snapshot.deployment;
    for step in 1..=steps {
        let at = EpochIndex::new(from_index.get().checked_add(step)?);
        eta = derive_frozen_eta(deployment, &eta, at);
    }
    Some(EpochInputs {
        index,
        start_slot,
        end_slot,
        eta,
        snapshot: Arc::clone(&base.snapshot),
        narrowings,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use sha2::{Digest, Sha256};

    use super::{derive_frozen_eta, frozen_inputs};
    use crate::chain::Slot;
    use crate::epoch::{EpochIndex, EpochInputs, EpochRandomness, EpochSchedule, RegistrySnapshot};
    use crate::profile::DeploymentId;

    fn deployment() -> DeploymentId {
        DeploymentId::from_script_hash([0x5a; DeploymentId::LEN])
    }

    fn base(index: u64) -> EpochInputs {
        let schedule =
            EpochSchedule::new(EpochIndex::new(0), Slot(1_000), 100, None).expect("a schedule");
        EpochInputs {
            index: EpochIndex::new(index),
            start_slot: schedule.start_slot(EpochIndex::new(index)).expect("start"),
            end_slot: schedule.end_slot(EpochIndex::new(index)).expect("end"),
            eta: EpochRandomness::from_bytes(&[0x11; 32]).expect("32 bytes"),
            snapshot: Arc::new(RegistrySnapshot {
                deployment: deployment(),
                cutoff: Slot(900),
                schedule,
                nodes: BTreeMap::new(),
                topics: BTreeMap::new(),
                digest: [0xd1; 32],
            }),
            narrowings: Arc::default(),
        }
    }

    // The derivation as ADR 0066 states it, byte for byte, and its value
    // pinned: a change to either is a change to every frozen epoch.
    #[test]
    fn the_frozen_randomness_is_the_stated_hash_and_its_value_is_pinned() {
        let previous = EpochRandomness::from_bytes(&[0x11; 32]).expect("32 bytes");
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&20_u32.to_be_bytes());
        preimage.extend_from_slice(b"pubsub/frozen-eta/v1");
        preimage.extend_from_slice(&28_u32.to_be_bytes());
        preimage.extend_from_slice(&[0x5a; 28]);
        preimage.extend_from_slice(&32_u32.to_be_bytes());
        preimage.extend_from_slice(&[0x11; 32]);
        preimage.extend_from_slice(&413_u64.to_be_bytes());
        let expected = Sha256::digest(&preimage);
        let derived = derive_frozen_eta(&deployment(), &previous, EpochIndex::new(413));
        assert_eq!(derived.as_bytes(), expected.as_slice());
        assert_eq!(
            hex::encode(derived.as_bytes()),
            "73803890bda275d686c6f62bafa92a05633d1ff0f32a3b9fd2881544d8f6678b",
            "the pinned value of the derivation"
        );
    }

    // A frozen epoch has the base's snapshot, the slots the base's
    // schedule gives its index, and randomness derived once per index
    // past the base; at the base itself, the base's own randomness.
    #[test]
    fn a_frozen_epoch_carries_the_schedule_and_ratchets_the_randomness() {
        let base = base(412);
        let at_base =
            frozen_inputs(&base, None, EpochIndex::new(412), Arc::default()).expect("inputs");
        assert_eq!(at_base.eta, base.eta);
        assert_eq!(
            (at_base.start_slot, at_base.end_slot),
            (base.start_slot, base.end_slot)
        );

        let third =
            frozen_inputs(&base, None, EpochIndex::new(415), Arc::default()).expect("inputs");
        assert_eq!(third.start_slot, Slot(1_000 + 415 * 100));
        assert_eq!(third.end_slot, Slot(1_000 + 416 * 100));
        assert!(Arc::ptr_eq(&third.snapshot, &base.snapshot));
        let mut eta = base.eta;
        for index in 413..=415 {
            eta = derive_frozen_eta(&deployment(), &eta, EpochIndex::new(index));
        }
        assert_eq!(third.eta, eta);
        assert_ne!(third.eta, base.eta);

        assert!(frozen_inputs(&base, None, EpochIndex::new(411), Arc::default()).is_none());
    }

    // Going on from a frozen epoch already derived gives what the whole
    // ratchet from the base gives; a starting point outside the base and
    // the target is not taken.
    #[test]
    fn the_ratchet_goes_on_from_a_frozen_epoch_to_the_same_randomness() {
        let base = base(412);
        let whole =
            frozen_inputs(&base, None, EpochIndex::new(416), Arc::default()).expect("inputs");
        let second =
            frozen_inputs(&base, None, EpochIndex::new(414), Arc::default()).expect("inputs");
        let on = frozen_inputs(
            &base,
            Some((second.index, second.eta)),
            EpochIndex::new(416),
            Arc::default(),
        )
        .expect("inputs");
        assert_eq!(on.eta, whole.eta);

        let wrong = EpochRandomness::from_bytes(&[0xee; 32]).expect("randomness");
        for outside in [411, 417] {
            let ignored = frozen_inputs(
                &base,
                Some((EpochIndex::new(outside), wrong)),
                EpochIndex::new(416),
                Arc::default(),
            )
            .expect("inputs");
            assert_eq!(ignored.eta, whole.eta);
        }
    }
}
