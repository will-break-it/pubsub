//! Epoch randomness: where an epoch's randomness comes from, and the slot at
//! which it is fixed.
//!
//! The CIP specifies the beacon as an interface ("The randomness beacon"):
//! one byte string per epoch, the same for every node, fixed after the
//! epoch's registration cutoff. A deployment's parameter output names its
//! source ([`BeaconSource`]), and [`beacon_for`] builds the [`Beacon`] for
//! it. There are two:
//!
//! | | Deterministic | Ledger epoch nonce |
//! | --- | --- | --- |
//! | for | a devnet only | a Cardano network |
//! | fixing slot of an epoch starting at `start` | `start − lead` | `S − stabilisation_window`, with `S` the first slot of the ledger epoch that contains `start` |
//! | source value | the descriptor's seed | the nonce of that ledger epoch |
//! | available | always | once that ledger epoch has begun and the nonce source reports its nonce |
//!
//! Both derive the randomness the same way, under their own domain tags:
//!
//! ```text
//! η = SHA-256( LP(tag) ‖ LP(deployment) ‖ LP(source value) ‖ epoch index as 8 big-endian bytes )
//! ```
//!
//! The deployment keeps deployments apart, and the epoch index gives every
//! epoch that starts inside one ledger epoch its own randomness.
//!
//! The deterministic source can be computed by anyone who reads the seed,
//! long before any cutoff. It exists so that the processes of a devnet agree
//! with no service to ask, and [`beacon_for`] refuses it on any other
//! network.
//!
//! The nonce of a ledger epoch is determined one stabilisation window before
//! that ledger epoch begins, when the last block that contributes to it is
//! on the chain, although a chain source reports it only once the ledger
//! epoch has begun. The fixing slot is therefore the earlier point, and the
//! registration cutoff lies a margin before it. [`check_cutoff_margin`]
//! holds that margin to a floor.
//!
//! The descriptor and every slot here are read from the chain: the
//! arithmetic is checked throughout.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use sha2::{Digest, Sha256};

use super::context::{EpochIndex, EpochRandomness};
use super::schedule::ScheduleError;
use crate::chain::{BeaconSource, ChainError, Hash28, NetworkKind, Slot};
use crate::cip::lp::lp_into;
use crate::cip::tags::{BEACON_DETERMINISTIC_V1, BEACON_LEDGER_V1};

/// How many ledger epoch nonces a [`LedgerNonceBeacon`] remembers. When it
/// learns one more, it forgets the nonce of the earliest ledger epoch.
const MAX_CACHED_NONCES: usize = 8;

impl BeaconSource {
    /// The slot at which the randomness of an epoch that starts at `start`
    /// is fixed: the first slot from which it is a function of what is
    /// already public.
    ///
    /// Epochs that start in the same ledger epoch share one fixing slot
    /// under the ledger epoch nonce.
    pub fn fixing_slot(&self, start: Slot) -> Result<Slot, ScheduleError> {
        match *self {
            Self::Deterministic { lead, .. } => deterministic_fixing_slot(lead, start),
            Self::LedgerEpochNonce {
                zero_epoch,
                zero_slot,
                epoch_length,
                stabilisation_window,
            } => LedgerEpochs::new(zero_epoch, zero_slot, epoch_length, stabilisation_window)?
                .fixing_slot(start),
        }
    }

    /// The number of the ledger epoch that contains `slot`.
    ///
    /// `None` for the deterministic source, for a slot before the first
    /// ledger epoch the descriptor describes, and where the number is
    /// beyond 64 bits or the descriptor's ledger epochs have no length.
    #[must_use]
    pub fn ledger_epoch_of(&self, slot: Slot) -> Option<u64> {
        match *self {
            Self::Deterministic { .. } => None,
            Self::LedgerEpochNonce {
                zero_epoch,
                zero_slot,
                epoch_length,
                stabilisation_window,
            } => LedgerEpochs::new(zero_epoch, zero_slot, epoch_length, stabilisation_window)
                .and_then(|ledger| ledger.epoch_of(slot))
                .ok(),
        }
    }
}

/// The fixing slot of the deterministic source: `lead` slots before the
/// epoch starts.
fn deterministic_fixing_slot(lead: u64, start: Slot) -> Result<Slot, ScheduleError> {
    start
        .0
        .checked_sub(lead)
        .map(Slot)
        .ok_or(ScheduleError::CutoffUnderflow)
}

/// What a beacon answers when asked for an epoch's randomness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BeaconValue {
    /// The randomness.
    Ready(EpochRandomness),
    /// The source does not have it yet. Asking again later may give it.
    NotYet,
}

/// Why a beacon cannot be built, or cannot answer.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BeaconError {
    /// The source of the randomness could not be asked. Asking again later
    /// may succeed.
    #[error("beacon source unavailable: {0}")]
    Unavailable(String),
    /// The deterministic source, on a network that is not a devnet.
    #[error("deterministic beacon is accepted on the devnet only")]
    TestBeaconOffDevnet,
    /// The descriptor does not describe the network the node reads.
    #[error("beacon descriptor inconsistent with the network: {0}")]
    DescriptorMismatch(String),
    /// The ledger epoch nonce source was named and no nonce source given.
    #[error("the ledger epoch nonce beacon needs a source of ledger epoch nonces")]
    NonceSourceMissing,
    /// The descriptor and the epoch asked about do not fit: an epoch that
    /// starts before the descriptor's first ledger epoch, or ledger epochs
    /// of no length.
    #[error("beacon descriptor and schedule do not fit: {0}")]
    Schedule(#[from] ScheduleError),
    /// A cutoff margin below the floor the source requires.
    #[error("cutoff margin of {margin} slots is below the least this beacon allows, {floor}")]
    MarginBelowFloor {
        /// The margin the parameters state.
        margin: u64,
        /// The least margin the source allows.
        floor: u64,
    },
}

/// A source of epoch randomness.
pub trait Beacon: Send + 'static {
    /// The slot at which the randomness of an epoch that starts at `start`
    /// is fixed. See [`BeaconSource::fixing_slot`].
    fn fixing_slot(&self, start: Slot) -> Result<Slot, ScheduleError>;

    /// The randomness of epoch `epoch`, which starts at slot `start`.
    fn eta(&mut self, epoch: EpochIndex, start: Slot) -> Result<BeaconValue, BeaconError>;
}

/// Where a [`LedgerNonceBeacon`] reads ledger epoch nonces.
pub trait LedgerNonceSource: Send + 'static {
    /// The nonce of ledger epoch `ledger_epoch`, or `None` while that
    /// ledger epoch has not begun.
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError>;
}

/// The deterministic test beacon of a devnet. Built by [`beacon_for`].
pub struct DeterministicBeacon {
    deployment: Hash28,
    seed: Vec<u8>,
    lead: u64,
}

impl Beacon for DeterministicBeacon {
    fn fixing_slot(&self, start: Slot) -> Result<Slot, ScheduleError> {
        deterministic_fixing_slot(self.lead, start)
    }

    fn eta(&mut self, epoch: EpochIndex, _start: Slot) -> Result<BeaconValue, BeaconError> {
        Ok(BeaconValue::Ready(derive_eta_deterministic(
            &self.deployment,
            &self.seed,
            epoch,
        )))
    }
}

/// A ledger's epochs, as a beacon descriptor states them: ledger epoch
/// `zero_epoch` starts at slot `zero_slot`, every ledger epoch lasts
/// `epoch_length` slots, and a ledger epoch's nonce is determined
/// `stabilisation_window` slots before it starts.
#[derive(Clone, Copy)]
struct LedgerEpochs {
    zero_epoch: u64,
    zero_slot: u64,
    epoch_length: NonZeroU64,
    stabilisation_window: u64,
}

impl LedgerEpochs {
    /// The ledger epochs a descriptor states. Ledger epochs of no length
    /// are refused.
    fn new(
        zero_epoch: u64,
        zero_slot: u64,
        epoch_length: u64,
        stabilisation_window: u64,
    ) -> Result<Self, ScheduleError> {
        Ok(Self {
            zero_epoch,
            zero_slot,
            epoch_length: NonZeroU64::new(epoch_length).ok_or(ScheduleError::ZeroLength)?,
            stabilisation_window,
        })
    }

    /// How many slots after the descriptor's first ledger epoch starts
    /// `slot` lies.
    fn since_zero(&self, slot: Slot) -> Result<u64, ScheduleError> {
        slot.0
            .checked_sub(self.zero_slot)
            .ok_or(ScheduleError::BeforeLedgerZero)
    }

    /// The number of the ledger epoch that contains `slot`.
    fn epoch_of(&self, slot: Slot) -> Result<u64, ScheduleError> {
        let ledger_epochs = self.since_zero(slot)? / self.epoch_length;
        self.zero_epoch
            .checked_add(ledger_epochs)
            .ok_or(ScheduleError::Overflow)
    }

    /// One stabilisation window before the first slot of the ledger epoch
    /// that contains `start`.
    fn fixing_slot(&self, start: Slot) -> Result<Slot, ScheduleError> {
        let into_ledger_epoch = self.since_zero(start)? % self.epoch_length;
        start
            .0
            .checked_sub(into_ledger_epoch)
            .and_then(|ledger_epoch_start| {
                ledger_epoch_start.checked_sub(self.stabilisation_window)
            })
            .map(Slot)
            .ok_or(ScheduleError::CutoffUnderflow)
    }
}

/// The beacon that derives epoch randomness from the ledger epoch nonce.
/// Built by [`beacon_for`].
///
/// It remembers the nonces it has read, so that an epoch whose ledger epoch
/// nonce is known is answered without asking the source again. A ledger
/// epoch's nonce does not change once that ledger epoch has begun: it was
/// determined a stabilisation window earlier.
pub struct LedgerNonceBeacon {
    deployment: Hash28,
    ledger: LedgerEpochs,
    source: Box<dyn LedgerNonceSource>,
    /// At most [`MAX_CACHED_NONCES`] nonces, by ledger epoch.
    cache: BTreeMap<u64, [u8; 32]>,
}

impl Beacon for LedgerNonceBeacon {
    fn fixing_slot(&self, start: Slot) -> Result<Slot, ScheduleError> {
        self.ledger.fixing_slot(start)
    }

    fn eta(&mut self, epoch: EpochIndex, start: Slot) -> Result<BeaconValue, BeaconError> {
        let ledger_epoch = self.ledger.epoch_of(start)?;
        let nonce = match self.cache.get(&ledger_epoch) {
            Some(nonce) => *nonce,
            None => match self.source.ledger_epoch_nonce(ledger_epoch) {
                Ok(Some(nonce)) => {
                    self.remember(ledger_epoch, nonce);
                    nonce
                }
                Ok(None) => return Ok(BeaconValue::NotYet),
                Err(error) => return Err(BeaconError::Unavailable(error.to_string())),
            },
        };
        Ok(BeaconValue::Ready(derive_eta_ledger(
            &self.deployment,
            &nonce,
            epoch,
        )))
    }
}

impl LedgerNonceBeacon {
    /// Keeps a nonce the source reported, and no more than
    /// [`MAX_CACHED_NONCES`] of them: the earliest ledger epochs go first.
    fn remember(&mut self, ledger_epoch: u64, nonce: [u8; 32]) {
        self.cache.insert(ledger_epoch, nonce);
        while self.cache.len() > MAX_CACHED_NONCES {
            self.cache.pop_first();
        }
    }
}

/// Builds the beacon a parameter output names, for the deployment whose
/// parameter script hash is `deployment`, on a chain of kind `network`.
///
/// The deterministic source is refused unless the network is a devnet. The
/// ledger epoch nonce source needs `nonces`; the deterministic source does
/// not read it.
pub fn beacon_for(
    source: &BeaconSource,
    deployment: Hash28,
    network: NetworkKind,
    nonces: Option<Box<dyn LedgerNonceSource>>,
) -> Result<Box<dyn Beacon>, BeaconError> {
    match *source {
        BeaconSource::Deterministic { ref seed, lead } => {
            if network != NetworkKind::Devnet {
                return Err(BeaconError::TestBeaconOffDevnet);
            }
            Ok(Box::new(DeterministicBeacon {
                deployment,
                seed: seed.clone(),
                lead,
            }))
        }
        BeaconSource::LedgerEpochNonce {
            zero_epoch,
            zero_slot,
            epoch_length,
            stabilisation_window,
        } => {
            let ledger =
                LedgerEpochs::new(zero_epoch, zero_slot, epoch_length, stabilisation_window)?;
            let source = nonces.ok_or(BeaconError::NonceSourceMissing)?;
            Ok(Box::new(LedgerNonceBeacon {
                deployment,
                ledger,
                source,
                cache: BTreeMap::new(),
            }))
        }
    }
}

/// The randomness of epoch `e` under the deterministic source with seed
/// `seed`, for the deployment `deployment`.
///
/// Panics only if the seed is longer than `u32::MAX` bytes, which the
/// length prefix cannot state. A seed is one byte string of a parameters
/// datum, and whatever reads datums from a chain bounds their size far
/// below that.
#[must_use]
pub fn derive_eta_deterministic(
    deployment: &Hash28,
    seed: &[u8],
    e: EpochIndex,
) -> EpochRandomness {
    hash_to_randomness(&eta_preimage(BEACON_DETERMINISTIC_V1, deployment, seed, e))
}

/// The randomness of epoch `e` for the deployment `deployment`, where
/// `ledger_nonce` is the nonce of the ledger epoch in which epoch `e`
/// starts.
#[must_use]
pub fn derive_eta_ledger(
    deployment: &Hash28,
    ledger_nonce: &[u8; 32],
    e: EpochIndex,
) -> EpochRandomness {
    hash_to_randomness(&eta_preimage(BEACON_LEDGER_V1, deployment, ledger_nonce, e))
}

/// The bytes that are hashed into an epoch's randomness.
pub(super) fn eta_preimage(
    tag: &[u8],
    deployment: &Hash28,
    source_value: &[u8],
    e: EpochIndex,
) -> Vec<u8> {
    let mut preimage = Vec::new();
    lp_into(&mut preimage, tag);
    lp_into(&mut preimage, deployment);
    lp_into(&mut preimage, source_value);
    preimage.extend_from_slice(&e.to_be_bytes());
    preimage
}

/// The SHA-256 of `preimage`, as an epoch's randomness.
pub(super) fn hash_to_randomness(preimage: &[u8]) -> EpochRandomness {
    let digest: [u8; 32] = Sha256::digest(preimage).into();
    EpochRandomness::from_bytes(&digest).expect("32 bytes are within a randomness's length")
}

/// The least cutoff margin `source` allows, in slots.
///
/// The margin is the number of slots between the last registration that
/// counts for an epoch and the slot at which the epoch's randomness is
/// fixed. Under the ledger epoch nonce the floor is three quarters of the
/// stabilisation window, rounded up. Where the window is the ledger's own,
/// that is the depth at which the ledger takes a block as settled: the
/// registrations that count are then beyond a rollback by the time the last
/// block that contributes to the nonce is made, so whoever makes that block
/// can no longer change which registrations count. Every source needs at
/// least one slot.
#[must_use]
pub fn cutoff_margin_floor(source: &BeaconSource) -> u64 {
    match source {
        BeaconSource::Deterministic { .. } => 1,
        BeaconSource::LedgerEpochNonce {
            stabilisation_window: window,
            ..
        } => {
            // Three quarters rounded up is the whole less a quarter rounded
            // down, which cannot overflow.
            let three_quarters = window.saturating_sub(window / 4);
            three_quarters.max(1)
        }
    }
}

/// Refuses a cutoff margin below [`cutoff_margin_floor`].
pub fn check_cutoff_margin(source: &BeaconSource, margin: u64) -> Result<(), BeaconError> {
    let floor = cutoff_margin_floor(source);
    if margin < floor {
        return Err(BeaconError::MarginBelowFloor { margin, floor });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::{
        beacon_for, check_cutoff_margin, cutoff_margin_floor, derive_eta_deterministic,
        derive_eta_ledger, eta_preimage, Beacon, BeaconError, BeaconValue, LedgerNonceSource,
    };
    use crate::chain::{BeaconSource, ChainError, Hash28, NetworkKind, Slot};
    use crate::cip::tags::{BEACON_DETERMINISTIC_V1, BEACON_LEDGER_V1};
    use crate::epoch::schedule::ScheduleError;
    use crate::epoch::{EpochIndex, EpochRandomness};

    // ---- builders -----------------------------------------------------------

    const DEPLOYMENT: Hash28 = [0x22; 28];

    fn deterministic(seed: &[u8], lead: u64) -> BeaconSource {
        BeaconSource::Deterministic {
            seed: seed.to_vec(),
            lead,
        }
    }

    fn ledger(
        zero_epoch: u64,
        zero_slot: u64,
        epoch_length: u64,
        stabilisation_window: u64,
    ) -> BeaconSource {
        BeaconSource::LedgerEpochNonce {
            zero_epoch,
            zero_slot,
            epoch_length,
            stabilisation_window,
        }
    }

    /// A ledger like the preview network's: one-day epochs from slot 0.
    fn preview() -> BeaconSource {
        ledger(0, 0, 86_400, 34_560)
    }

    fn fixing(source: &BeaconSource, start: u64) -> Result<u64, ScheduleError> {
        source.fixing_slot(Slot(start)).map(|slot| slot.0)
    }

    fn randomness(hex_digits: &str) -> EpochRandomness {
        let bytes = hex::decode(hex_digits).expect("hex");
        EpochRandomness::from_bytes(&bytes).expect("in range")
    }

    fn sha256(bytes: &[u8]) -> EpochRandomness {
        EpochRandomness::from_bytes(&Sha256::digest(bytes)).expect("in range")
    }

    /// The error of a refused beacon. `Box<dyn Beacon>` has no `Debug`, so
    /// the result cannot be compared whole.
    fn refusal(result: Result<Box<dyn Beacon>, BeaconError>) -> Option<BeaconError> {
        result.err()
    }

    /// What a scripted nonce source knows and what it was asked.
    #[derive(Default)]
    struct Script {
        nonces: BTreeMap<u64, [u8; 32]>,
        failing: Option<ChainFailure>,
        asked: Vec<u64>,
    }

    #[derive(Clone, Copy)]
    enum ChainFailure {
        Unavailable,
        Malformed,
        DeepRollback,
    }

    /// A nonce source whose answers the test sets while the beacon owns it.
    #[derive(Clone, Default)]
    struct Scripted(Arc<Mutex<Script>>);

    impl Scripted {
        fn set(&self, ledger_epoch: u64, nonce: [u8; 32]) {
            self.0
                .lock()
                .expect("not poisoned")
                .nonces
                .insert(ledger_epoch, nonce);
        }

        fn fail(&self, failure: Option<ChainFailure>) {
            self.0.lock().expect("not poisoned").failing = failure;
        }

        fn asked(&self) -> Vec<u64> {
            self.0.lock().expect("not poisoned").asked.clone()
        }
    }

    impl LedgerNonceSource for Scripted {
        fn ledger_epoch_nonce(
            &mut self,
            ledger_epoch: u64,
        ) -> Result<Option<[u8; 32]>, ChainError> {
            let mut script = self.0.lock().expect("not poisoned");
            script.asked.push(ledger_epoch);
            match script.failing {
                Some(ChainFailure::Unavailable) => {
                    Err(ChainError::Unavailable("connection refused".to_owned()))
                }
                Some(ChainFailure::Malformed) => {
                    Err(ChainError::Malformed("no nonce field".to_owned()))
                }
                Some(ChainFailure::DeepRollback) => Err(ChainError::DeepRollback { height: 9 }),
                None => Ok(script.nonces.get(&ledger_epoch).copied()),
            }
        }
    }

    /// The preview-like ledger beacon over a scripted source, on a Cardano
    /// network.
    fn ledger_beacon(source: &Scripted) -> Box<dyn Beacon> {
        beacon_for(
            &preview(),
            DEPLOYMENT,
            NetworkKind::Cardano { magic: 2 },
            Some(Box::new(source.clone())),
        )
        .expect("a ledger beacon with a source")
    }

    fn eta(beacon: &mut dyn Beacon, epoch: u64, start: u64) -> Result<BeaconValue, BeaconError> {
        beacon.eta(EpochIndex::new(epoch), Slot(start))
    }

    // ---- fixing slots ---------------------------------------------------------

    #[test]
    fn the_deterministic_fixing_slot_is_the_lead_before_the_start() {
        let source = deterministic(b"seed", 2);
        assert_eq!(fixing(&source, 1_000), Ok(998));
        assert_eq!(fixing(&source, 2), Ok(0));
        assert_eq!(fixing(&source, 1), Err(ScheduleError::CutoffUnderflow));
        assert_eq!(fixing(&deterministic(b"seed", 0), 0), Ok(0));
        assert_eq!(fixing(&deterministic(b"seed", u64::MAX), u64::MAX), Ok(0));
    }

    // One stabilisation window before the ledger epoch the start is in:
    // the same slot from the first slot of a ledger epoch to its last, and
    // one ledger epoch later from the next slot on.
    #[test]
    fn the_ledger_fixing_slot_steps_at_ledger_epoch_boundaries() {
        let source = preview();
        assert_eq!(fixing(&source, 86_400), Ok(51_840));
        assert_eq!(fixing(&source, 89_999), Ok(51_840));
        assert_eq!(fixing(&source, 172_799), Ok(51_840));
        assert_eq!(fixing(&source, 172_800), Ok(138_240));
        assert_eq!(fixing(&source, 172_810), Ok(138_240));
        assert_eq!(fixing(&source, 259_199), Ok(138_240));
        assert_eq!(fixing(&source, 259_200), Ok(224_640));
    }

    // The first ledger epoch need not be number 0 nor start at slot 0.
    #[test]
    fn the_ledger_fixing_slot_counts_from_the_descriptor_s_first_ledger_epoch() {
        let source = ledger(4, 345_600, 86_400, 34_560);
        assert_eq!(fixing(&source, 345_600), Ok(311_040));
        assert_eq!(fixing(&source, 431_999), Ok(311_040));
        assert_eq!(fixing(&source, 432_000), Ok(397_440));
        assert_eq!(
            fixing(&source, 345_599),
            Err(ScheduleError::BeforeLedgerZero)
        );
        assert_eq!(fixing(&source, 0), Err(ScheduleError::BeforeLedgerZero));
    }

    #[test]
    fn a_ledger_fixing_slot_before_slot_zero_is_refused() {
        // The first ledger epoch starts at slot 100 and its nonce would have
        // been determined at slot −1.
        let source = ledger(0, 100, 50, 101);
        assert_eq!(fixing(&source, 100), Err(ScheduleError::CutoffUnderflow));
        assert_eq!(fixing(&source, 149), Err(ScheduleError::CutoffUnderflow));
        assert_eq!(fixing(&source, 150), Ok(49));
        assert_eq!(fixing(&ledger(0, 100, 50, 100), 100), Ok(0));
    }

    #[test]
    fn ledger_epochs_of_no_length_have_no_fixing_slot() {
        let source = ledger(0, 0, 0, 10);
        assert_eq!(fixing(&source, 500), Err(ScheduleError::ZeroLength));
        assert_eq!(source.ledger_epoch_of(Slot(500)), None);
    }

    #[test]
    fn the_ledger_epoch_of_a_slot() {
        let source = ledger(4, 345_600, 86_400, 34_560);
        assert_eq!(source.ledger_epoch_of(Slot(345_599)), None);
        assert_eq!(source.ledger_epoch_of(Slot(345_600)), Some(4));
        assert_eq!(source.ledger_epoch_of(Slot(431_999)), Some(4));
        assert_eq!(source.ledger_epoch_of(Slot(432_000)), Some(5));
        assert_eq!(preview().ledger_epoch_of(Slot(172_810)), Some(2));
        assert_eq!(preview().ledger_epoch_of(Slot(0)), Some(0));
    }

    #[test]
    fn the_deterministic_source_has_no_ledger_epochs() {
        let source = deterministic(b"seed", 2);
        assert_eq!(source.ledger_epoch_of(Slot(0)), None);
        assert_eq!(source.ledger_epoch_of(Slot(432_000)), None);
    }

    #[test]
    fn a_ledger_epoch_number_beyond_sixty_four_bits_is_none() {
        let source = ledger(u64::MAX, 10, 5, 0);
        assert_eq!(source.ledger_epoch_of(Slot(14)), Some(u64::MAX));
        assert_eq!(source.ledger_epoch_of(Slot(15)), None);
        // The fixing slot needs no epoch number.
        assert_eq!(fixing(&source, 15), Ok(15));
    }

    proptest! {
        // Every slot of ledger epoch `zero_epoch + k` has that number and
        // the fixing slot one window before the ledger epoch's first slot.
        #[test]
        fn every_slot_of_a_ledger_epoch_shares_its_number_and_fixing_slot(
            zero_epoch in 0_u64..1_000,
            zero_slot in 0_u64..1_000_000,
            epoch_length in 1_u64..200_000,
            window in 0_u64..1_000_000,
            k in 0_u64..1_000,
            into in any::<prop::sample::Index>(),
        ) {
            let source = ledger(zero_epoch, zero_slot, epoch_length, window);
            let first = zero_slot + k * epoch_length;
            let length = usize::try_from(epoch_length).expect("a small ledger epoch");
            let slot = first + u64::try_from(into.index(length)).expect("below the length");
            prop_assert_eq!(source.ledger_epoch_of(Slot(slot)), Some(zero_epoch + k));
            let expected = first.checked_sub(window).ok_or(ScheduleError::CutoffUnderflow);
            prop_assert_eq!(fixing(&source, slot), expected);
        }

        // Any descriptor a chain could hold and any slot: an answer or an
        // error, never a panic; a fixing slot is not after the start, and
        // a later start has no earlier fixing slot.
        #[test]
        fn a_fixing_slot_from_any_numbers_is_an_answer_or_an_error(
            source in prop_oneof![
                any::<u64>().prop_map(|lead| deterministic(b"seed", lead)),
                any::<[u64; 4]>().prop_map(|n| ledger(n[0], n[1], n[2], n[3])),
                (any::<u64>(), 0_u64..1_000, 1_u64..1_000, 0_u64..1_000)
                    .prop_map(|(a, b, c, d)| ledger(a, b, c, d)),
            ],
            start in prop_oneof![any::<u64>(), 0_u64..5_000],
            later in 0_u64..5_000,
        ) {
            let _ = source.ledger_epoch_of(Slot(start));
            if let Ok(fixed) = fixing(&source, start) {
                prop_assert!(fixed <= start);
                if let Some(later_start) = start.checked_add(later) {
                    let later_fixed = fixing(&source, later_start);
                    prop_assert!(
                        matches!(later_fixed, Ok(later_fixed) if later_fixed >= fixed),
                        "fixed at {fixed}, a later start at {later_fixed:?}",
                    );
                }
            }
        }
    }

    // ---- the derivations ------------------------------------------------------

    const DETERMINISTIC_PREIMAGE_7: &str = concat!(
        "0000001e7075627375622f626561636f6e2f64657465726d696e69737469632f7631",
        "0000001c22222222222222222222222222222222222222222222222222222222",
        "000000200000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000007",
    );

    const LEDGER_PREIMAGE_7: &str = concat!(
        "0000001d7075627375622f626561636f6e2f6c65646765722d6e6f6e63652f7631",
        "0000001c22222222222222222222222222222222222222222222222222222222",
        "000000201111111111111111111111111111111111111111111111111111111111111111",
        "0000000000000007",
    );

    #[test]
    fn the_deterministic_derivation_matches_its_vectors() {
        let seed = [0_u8; 32];
        for (e, expected) in [
            (
                0,
                "89208a4991d72fb34103360a79014f5714cb1282a2282dedad7ed46f4c44d688",
            ),
            (
                1,
                "4a99366b26ad3583139a991710ab921a0cffd2e396b84b022cf03b0c86858c36",
            ),
            (
                7,
                "c484e8c9768b1b7febc3fcbb0da61286c17aa6b7fc1e492c2a090f77e8c0d071",
            ),
        ] {
            assert_eq!(
                derive_eta_deterministic(&DEPLOYMENT, &seed, EpochIndex::new(e)),
                randomness(expected),
                "epoch {e}",
            );
        }
    }

    #[test]
    fn the_deterministic_preimage_is_the_stated_bytes() {
        let preimage = hex::decode(DETERMINISTIC_PREIMAGE_7).expect("hex");
        assert_eq!(
            eta_preimage(
                BEACON_DETERMINISTIC_V1,
                &DEPLOYMENT,
                &[0; 32],
                EpochIndex::new(7)
            ),
            preimage,
        );
        // The vector is the hash of exactly these bytes.
        assert_eq!(
            sha256(&preimage),
            randomness("c484e8c9768b1b7febc3fcbb0da61286c17aa6b7fc1e492c2a090f77e8c0d071"),
        );
    }

    #[test]
    fn the_ledger_derivation_matches_its_vector() {
        let preimage = hex::decode(LEDGER_PREIMAGE_7).expect("hex");
        assert_eq!(
            eta_preimage(
                BEACON_LEDGER_V1,
                &DEPLOYMENT,
                &[0x11; 32],
                EpochIndex::new(7)
            ),
            preimage,
        );
        let expected =
            randomness("0fe503a644fab78389cd3282a913bda951fa595b9a29ca7d13c5a8b3c91d01b8");
        assert_eq!(sha256(&preimage), expected);
        assert_eq!(
            derive_eta_ledger(&DEPLOYMENT, &[0x11; 32], EpochIndex::new(7)),
            expected,
        );
    }

    // Vectors whose bytes all differ, computed outside the crate: a field
    // written backwards, or the epoch index in the other byte order, would
    // pass the vectors above, whose fields repeat one byte.
    #[test]
    fn the_derivations_match_vectors_of_distinct_bytes() {
        let deployment: Hash28 = std::array::from_fn(|i| u8::try_from(i).expect("below 28"));
        let seed: Vec<u8> = (0xa0..0xb0).collect();
        assert_eq!(
            derive_eta_deterministic(&deployment, &seed, EpochIndex::new(u64::MAX)),
            randomness("e8b91071a274eb1a14152b19b869afd2e48c043b9cae8711db0c362797a2a285"),
        );
        let nonce: [u8; 32] = std::array::from_fn(|i| 0x40 + u8::try_from(i).expect("below 32"));
        assert_eq!(
            derive_eta_ledger(&deployment, &nonce, EpochIndex::new(0x0102_0304_0506_0708)),
            randomness("674680860bffa393f75b2fe5fd57aa3af252d1271c927551bac71d3e1d1d65c4"),
        );
        assert_eq!(
            derive_eta_deterministic(&DEPLOYMENT, &[], EpochIndex::new(7)),
            randomness("2b2057b229b7adad3531f909a24b50cbe407f435f762d6596ca7f99e80366b76"),
        );
    }

    #[test]
    fn the_randomness_is_thirty_two_bytes() {
        assert_eq!(
            derive_eta_deterministic(&DEPLOYMENT, b"seed", EpochIndex::ZERO)
                .as_bytes()
                .len(),
            32,
        );
        assert_eq!(
            derive_eta_ledger(&DEPLOYMENT, &[7; 32], EpochIndex::ZERO)
                .as_bytes()
                .len(),
            32,
        );
    }

    // The two sources never give the same randomness for the same inputs:
    // each hashes under its own tag.
    #[test]
    fn the_two_derivations_are_apart() {
        let value = [0x33; 32];
        assert_ne!(
            derive_eta_deterministic(&DEPLOYMENT, &value, EpochIndex::new(7)),
            derive_eta_ledger(&DEPLOYMENT, &value, EpochIndex::new(7)),
        );
    }

    proptest! {
        // Each of the three inputs is part of the randomness: another
        // deployment, another source value or another epoch gives another
        // value.
        #[test]
        fn the_randomness_depends_on_the_deployment_the_source_value_and_the_epoch(
            a in (any::<[u8; 28]>(), any::<[u8; 32]>(), any::<u64>()),
            b in (any::<[u8; 28]>(), any::<[u8; 32]>(), any::<u64>()),
            same in (any::<bool>(), any::<bool>(), any::<bool>()),
        ) {
            let b = (
                if same.0 { a.0 } else { b.0 },
                if same.1 { a.1 } else { b.1 },
                if same.2 { a.2 } else { b.2 },
            );
            prop_assert_eq!(
                derive_eta_deterministic(&a.0, &a.1, EpochIndex::new(a.2))
                    == derive_eta_deterministic(&b.0, &b.1, EpochIndex::new(b.2)),
                a == b,
            );
            prop_assert_eq!(
                derive_eta_ledger(&a.0, &a.1, EpochIndex::new(a.2))
                    == derive_eta_ledger(&b.0, &b.1, EpochIndex::new(b.2)),
                a == b,
            );
        }

        // A seed of any length is hashed behind its length: moving a byte
        // between the seed and what follows changes the value.
        #[test]
        fn the_seed_is_hashed_with_its_length(
            seed in proptest::collection::vec(any::<u8>(), 0..80),
            e in any::<u64>(),
        ) {
            let derived = derive_eta_deterministic(&DEPLOYMENT, &seed, EpochIndex::new(e));
            let mut preimage = Vec::new();
            preimage.extend_from_slice(&30_u32.to_be_bytes());
            preimage.extend_from_slice(b"pubsub/beacon/deterministic/v1");
            preimage.extend_from_slice(&28_u32.to_be_bytes());
            preimage.extend_from_slice(&DEPLOYMENT);
            preimage.extend_from_slice(&u32::try_from(seed.len()).expect("short").to_be_bytes());
            preimage.extend_from_slice(&seed);
            preimage.extend_from_slice(&e.to_be_bytes());
            prop_assert_eq!(derived, sha256(&preimage));
        }
    }

    // ---- building a beacon ----------------------------------------------------

    #[test]
    fn the_deterministic_beacon_is_built_on_a_devnet() {
        let source = deterministic(&[0; 32], 2);
        let mut beacon = beacon_for(&source, DEPLOYMENT, NetworkKind::Devnet, None)
            .expect("the deterministic source on a devnet");
        assert_eq!(
            eta(beacon.as_mut(), 7, 1_000),
            Ok(BeaconValue::Ready(randomness(
                "c484e8c9768b1b7febc3fcbb0da61286c17aa6b7fc1e492c2a090f77e8c0d071"
            ))),
        );
        assert_eq!(
            eta(beacon.as_mut(), 0, 5),
            Ok(BeaconValue::Ready(randomness(
                "89208a4991d72fb34103360a79014f5714cb1282a2282dedad7ed46f4c44d688"
            ))),
        );
        assert_eq!(beacon.fixing_slot(Slot(1_000)), Ok(Slot(998)));
        assert_eq!(
            beacon.fixing_slot(Slot(1)),
            Err(ScheduleError::CutoffUnderflow),
        );
    }

    #[test]
    fn the_deterministic_beacon_answers_for_its_own_deployment_and_seed() {
        let deployment: Hash28 = [0x44; 28];
        let mut beacon = beacon_for(
            &deterministic(b"another seed", 9),
            deployment,
            NetworkKind::Devnet,
            None,
        )
        .expect("the deterministic source on a devnet");
        assert_eq!(
            eta(beacon.as_mut(), 3, 0),
            Ok(BeaconValue::Ready(derive_eta_deterministic(
                &deployment,
                b"another seed",
                EpochIndex::new(3),
            ))),
        );
        assert_eq!(beacon.fixing_slot(Slot(1_000)), Ok(Slot(991)));
    }

    #[test]
    fn the_deterministic_beacon_does_not_read_a_nonce_source() {
        let nonces = Scripted::default();
        let mut beacon = beacon_for(
            &deterministic(&[0; 32], 2),
            DEPLOYMENT,
            NetworkKind::Devnet,
            Some(Box::new(nonces.clone())),
        )
        .expect("the deterministic source on a devnet");
        assert!(matches!(
            eta(beacon.as_mut(), 7, 1_000),
            Ok(BeaconValue::Ready(_))
        ));
        assert_eq!(nonces.asked(), Vec::<u64>::new());
    }

    #[test]
    fn the_deterministic_source_is_refused_on_a_cardano_network() {
        let source = deterministic(&[0; 32], 2);
        for magic in [0, 1, 2, 764_824_073] {
            assert_eq!(
                refusal(beacon_for(
                    &source,
                    DEPLOYMENT,
                    NetworkKind::Cardano { magic },
                    None,
                )),
                Some(BeaconError::TestBeaconOffDevnet),
                "network magic {magic}",
            );
        }
        // A nonce source does not make it acceptable.
        assert_eq!(
            refusal(beacon_for(
                &source,
                DEPLOYMENT,
                NetworkKind::Cardano { magic: 2 },
                Some(Box::new(Scripted::default())),
            )),
            Some(BeaconError::TestBeaconOffDevnet),
        );
    }

    proptest! {
        #[test]
        fn the_deterministic_source_is_refused_whatever_the_network_magic(
            magic in any::<u32>(),
            seed in proptest::collection::vec(any::<u8>(), 0..40),
            lead in any::<u64>(),
        ) {
            prop_assert_eq!(
                refusal(beacon_for(
                    &deterministic(&seed, lead),
                    DEPLOYMENT,
                    NetworkKind::Cardano { magic },
                    None,
                )),
                Some(BeaconError::TestBeaconOffDevnet),
            );
        }
    }

    #[test]
    fn the_ledger_source_needs_a_nonce_source() {
        for network in [NetworkKind::Devnet, NetworkKind::Cardano { magic: 2 }] {
            assert_eq!(
                refusal(beacon_for(&preview(), DEPLOYMENT, network, None)),
                Some(BeaconError::NonceSourceMissing),
            );
        }
    }

    #[test]
    fn the_ledger_source_is_built_on_either_kind_of_network() {
        for network in [NetworkKind::Devnet, NetworkKind::Cardano { magic: 2 }] {
            let built = beacon_for(
                &preview(),
                DEPLOYMENT,
                network,
                Some(Box::new(Scripted::default())),
            );
            assert_eq!(refusal(built), None);
        }
    }

    #[test]
    fn a_ledger_source_with_epochs_of_no_length_is_refused() {
        assert_eq!(
            refusal(beacon_for(
                &ledger(0, 0, 0, 10),
                DEPLOYMENT,
                NetworkKind::Cardano { magic: 2 },
                Some(Box::new(Scripted::default())),
            )),
            Some(BeaconError::Schedule(ScheduleError::ZeroLength)),
        );
    }

    // ---- the ledger epoch nonce beacon ----------------------------------------

    #[test]
    fn the_ledger_beacon_fixes_as_its_descriptor_says() {
        let beacon = ledger_beacon(&Scripted::default());
        assert_eq!(beacon.fixing_slot(Slot(89_999)), Ok(Slot(51_840)));
        assert_eq!(beacon.fixing_slot(Slot(172_800)), Ok(Slot(138_240)));
        let late = beacon_for(
            &ledger(4, 345_600, 86_400, 34_560),
            DEPLOYMENT,
            NetworkKind::Cardano { magic: 2 },
            Some(Box::new(Scripted::default())),
        )
        .expect("a ledger beacon with a source");
        assert_eq!(late.fixing_slot(Slot(345_600)), Ok(Slot(311_040)));
        assert_eq!(
            late.fixing_slot(Slot(345_599)),
            Err(ScheduleError::BeforeLedgerZero),
        );
    }

    #[test]
    fn the_ledger_beacon_answers_not_yet_until_its_source_has_the_nonce() {
        let nonces = Scripted::default();
        let mut beacon = ledger_beacon(&nonces);
        // Epoch 7 starts at slot 172,810, in ledger epoch 2.
        assert_eq!(eta(beacon.as_mut(), 7, 172_810), Ok(BeaconValue::NotYet));
        assert_eq!(eta(beacon.as_mut(), 7, 172_810), Ok(BeaconValue::NotYet));
        assert_eq!(nonces.asked(), [2, 2]);

        // The nonce of another ledger epoch is of no use.
        nonces.set(1, [0x99; 32]);
        nonces.set(3, [0x77; 32]);
        assert_eq!(eta(beacon.as_mut(), 7, 172_810), Ok(BeaconValue::NotYet));

        nonces.set(2, [0x11; 32]);
        assert_eq!(
            eta(beacon.as_mut(), 7, 172_810),
            Ok(BeaconValue::Ready(randomness(
                "0fe503a644fab78389cd3282a913bda951fa595b9a29ca7d13c5a8b3c91d01b8"
            ))),
        );
        assert_eq!(nonces.asked(), [2, 2, 2, 2]);
    }

    #[test]
    fn the_ledger_beacon_keeps_a_nonce_it_has_read() {
        let nonces = Scripted::default();
        let mut beacon = ledger_beacon(&nonces);
        nonces.set(2, [0x11; 32]);
        let ready = eta(beacon.as_mut(), 7, 172_810);
        assert!(matches!(ready, Ok(BeaconValue::Ready(_))));
        assert_eq!(nonces.asked(), [2]);

        // Asked again, the beacon answers alike without its source, also
        // when the source would now fail or say something else.
        assert_eq!(eta(beacon.as_mut(), 7, 172_810), ready);
        nonces.fail(Some(ChainFailure::Unavailable));
        assert_eq!(eta(beacon.as_mut(), 7, 172_810), ready);
        nonces.fail(None);
        nonces.set(2, [0xee; 32]);
        assert_eq!(eta(beacon.as_mut(), 7, 172_810), ready);
        assert_eq!(nonces.asked(), [2]);
    }

    // Epochs that start in one ledger epoch share its nonce and differ by
    // their index.
    #[test]
    fn epochs_of_one_ledger_epoch_share_a_nonce_and_differ() {
        let nonces = Scripted::default();
        let mut beacon = ledger_beacon(&nonces);
        nonces.set(2, [0x11; 32]);
        let seventh = eta(beacon.as_mut(), 7, 172_810);
        let eighth = eta(beacon.as_mut(), 8, 176_410);
        assert_eq!(
            seventh,
            Ok(BeaconValue::Ready(derive_eta_ledger(
                &DEPLOYMENT,
                &[0x11; 32],
                EpochIndex::new(7),
            ))),
        );
        assert_eq!(
            eighth,
            Ok(BeaconValue::Ready(derive_eta_ledger(
                &DEPLOYMENT,
                &[0x11; 32],
                EpochIndex::new(8),
            ))),
        );
        assert_ne!(seventh, eighth);
        assert_eq!(nonces.asked(), [2]);
    }

    // The nonce is that of the ledger epoch the epoch starts in, also at
    // the first and the last slot of a ledger epoch.
    #[test]
    fn the_ledger_beacon_asks_for_the_ledger_epoch_of_the_start() {
        let nonces = Scripted::default();
        let mut beacon = ledger_beacon(&nonces);
        nonces.set(1, [0x01; 32]);
        nonces.set(2, [0x02; 32]);
        let ready = |nonce: u8, e: u64| {
            Ok(BeaconValue::Ready(derive_eta_ledger(
                &DEPLOYMENT,
                &[nonce; 32],
                EpochIndex::new(e),
            )))
        };
        assert_eq!(eta(beacon.as_mut(), 5, 172_799), ready(0x01, 5));
        assert_eq!(eta(beacon.as_mut(), 6, 172_800), ready(0x02, 6));
        assert_eq!(eta(beacon.as_mut(), 4, 86_400), ready(0x01, 4));
        assert_eq!(eta(beacon.as_mut(), 3, 86_399), Ok(BeaconValue::NotYet));
        assert_eq!(nonces.asked(), [1, 2, 0]);
    }

    #[test]
    fn the_ledger_beacon_answers_for_its_own_deployment() {
        let nonces = Scripted::default();
        nonces.set(0, [0x11; 32]);
        let deployment: Hash28 = [0x44; 28];
        let mut beacon = beacon_for(
            &preview(),
            deployment,
            NetworkKind::Cardano { magic: 2 },
            Some(Box::new(nonces.clone())),
        )
        .expect("a ledger beacon with a source");
        assert_eq!(
            eta(beacon.as_mut(), 7, 10),
            Ok(BeaconValue::Ready(derive_eta_ledger(
                &deployment,
                &[0x11; 32],
                EpochIndex::new(7),
            ))),
        );
    }

    #[test]
    fn a_failing_nonce_source_makes_the_beacon_unavailable() {
        let nonces = Scripted::default();
        let mut beacon = ledger_beacon(&nonces);
        nonces.set(2, [0x11; 32]);
        // What the source said is all the beacon passes on, so it is held
        // whole.
        for (failure, said) in [
            (
                ChainFailure::Unavailable,
                "chain source unavailable: connection refused",
            ),
            (
                ChainFailure::Malformed,
                "chain source returned malformed data: no nonce field",
            ),
            (
                ChainFailure::DeepRollback,
                "confirmed history changed at height 9",
            ),
        ] {
            nonces.fail(Some(failure));
            assert_eq!(
                eta(beacon.as_mut(), 7, 172_810),
                Err(BeaconError::Unavailable(said.to_owned())),
            );
        }
        // Nothing was kept from a failure: the next answer is the source's.
        nonces.fail(None);
        assert!(matches!(
            eta(beacon.as_mut(), 7, 172_810),
            Ok(BeaconValue::Ready(_))
        ));
        assert_eq!(nonces.asked(), [2, 2, 2, 2]);
    }

    #[test]
    fn an_epoch_that_starts_before_the_first_ledger_epoch_has_no_randomness() {
        let nonces = Scripted::default();
        let mut beacon = beacon_for(
            &ledger(4, 345_600, 86_400, 34_560),
            DEPLOYMENT,
            NetworkKind::Cardano { magic: 2 },
            Some(Box::new(nonces.clone())),
        )
        .expect("a ledger beacon with a source");
        assert_eq!(
            eta(beacon.as_mut(), 0, 345_599),
            Err(BeaconError::Schedule(ScheduleError::BeforeLedgerZero)),
        );
        assert_eq!(nonces.asked(), Vec::<u64>::new());
        assert_eq!(eta(beacon.as_mut(), 0, 345_600), Ok(BeaconValue::NotYet));
        assert_eq!(nonces.asked(), [4]);
    }

    #[test]
    fn a_ledger_epoch_number_beyond_sixty_four_bits_has_no_randomness() {
        let nonces = Scripted::default();
        let mut beacon = beacon_for(
            &ledger(u64::MAX, 10, 5, 0),
            DEPLOYMENT,
            NetworkKind::Cardano { magic: 2 },
            Some(Box::new(nonces.clone())),
        )
        .expect("a ledger beacon with a source");
        assert_eq!(
            eta(beacon.as_mut(), 0, 15),
            Err(BeaconError::Schedule(ScheduleError::Overflow)),
        );
        assert_eq!(eta(beacon.as_mut(), 0, 14), Ok(BeaconValue::NotYet));
        assert_eq!(nonces.asked(), [u64::MAX]);
    }

    // The beacon remembers eight nonces: the latest ledger epochs are
    // answered from memory, the earliest is asked for again. The number is
    // written here and not read from the beacon, so that the test holds it.
    #[test]
    fn the_ledger_beacon_remembers_eight_nonces() {
        let nonces = Scripted::default();
        let mut beacon = ledger_beacon(&nonces);
        let kept = 8_u64;
        let start_of = |ledger_epoch: u64| ledger_epoch * 86_400;
        for ledger_epoch in 0..=kept {
            nonces.set(ledger_epoch, [0x11; 32]);
            assert!(matches!(
                eta(beacon.as_mut(), 1, start_of(ledger_epoch)),
                Ok(BeaconValue::Ready(_))
            ));
        }
        let asked_so_far: Vec<u64> = (0..=kept).collect();
        assert_eq!(nonces.asked(), asked_so_far);

        // Ledger epochs 1 to `kept` are remembered.
        for ledger_epoch in 1..=kept {
            assert!(matches!(
                eta(beacon.as_mut(), 1, start_of(ledger_epoch)),
                Ok(BeaconValue::Ready(_))
            ));
        }
        assert_eq!(nonces.asked(), asked_so_far);

        // Ledger epoch 0 was forgotten when the last one was learnt.
        assert!(matches!(
            eta(beacon.as_mut(), 1, start_of(0)),
            Ok(BeaconValue::Ready(_))
        ));
        let mut asked_again = asked_so_far.clone();
        asked_again.push(0);
        assert_eq!(nonces.asked(), asked_again);
        // It is the earliest again and takes no place from a later one.
        assert!(matches!(
            eta(beacon.as_mut(), 1, start_of(1)),
            Ok(BeaconValue::Ready(_))
        ));
        assert_eq!(nonces.asked(), asked_again);
    }

    // ---- the margin floor -----------------------------------------------------

    #[test]
    fn the_margin_floor_is_three_quarters_of_the_stabilisation_window() {
        // 4k/f = 172,800 slots: the floor is 3k/f.
        assert_eq!(
            cutoff_margin_floor(&ledger(0, 0, 432_000, 172_800)),
            129_600
        );
        assert_eq!(cutoff_margin_floor(&preview()), 25_920);
    }

    #[test]
    fn the_margin_floor_rounds_up() {
        for (window, floor) in [
            (1, 1),
            (2, 2),
            (3, 3),
            (4, 3),
            (5, 4),
            (6, 5),
            (7, 6),
            (8, 6),
        ] {
            assert_eq!(
                cutoff_margin_floor(&ledger(0, 0, 100, window)),
                floor,
                "a window of {window} slots",
            );
        }
        assert_eq!(
            cutoff_margin_floor(&ledger(0, 0, 100, u64::MAX)),
            13_835_058_055_282_163_712,
        );
    }

    #[test]
    fn every_source_needs_a_margin_of_one_slot() {
        assert_eq!(cutoff_margin_floor(&ledger(0, 0, 100, 0)), 1);
        assert_eq!(cutoff_margin_floor(&deterministic(b"seed", 0)), 1);
        assert_eq!(cutoff_margin_floor(&deterministic(b"seed", 1_000_000)), 1);
    }

    #[test]
    fn a_margin_below_the_floor_is_refused() {
        let source = ledger(0, 0, 432_000, 172_800);
        assert_eq!(
            check_cutoff_margin(&source, 129_599),
            Err(BeaconError::MarginBelowFloor {
                margin: 129_599,
                floor: 129_600,
            }),
        );
        assert_eq!(check_cutoff_margin(&source, 129_600), Ok(()));
        assert_eq!(check_cutoff_margin(&source, 172_800), Ok(()));
        assert_eq!(
            check_cutoff_margin(&source, 1),
            Err(BeaconError::MarginBelowFloor {
                margin: 1,
                floor: 129_600,
            }),
        );

        // The margin of 600 slots in the design's example of the cutoff
        // arithmetic, with the window of that example, is below the floor.
        assert_eq!(
            check_cutoff_margin(&preview(), 600),
            Err(BeaconError::MarginBelowFloor {
                margin: 600,
                floor: 25_920,
            }),
        );
        assert_eq!(
            check_cutoff_margin(&preview(), 25_919),
            Err(BeaconError::MarginBelowFloor {
                margin: 25_919,
                floor: 25_920,
            }),
        );
        assert_eq!(check_cutoff_margin(&preview(), 25_920), Ok(()));

        let devnet = deterministic(b"seed", 2);
        assert_eq!(
            check_cutoff_margin(&devnet, 0),
            Err(BeaconError::MarginBelowFloor {
                margin: 0,
                floor: 1
            }),
        );
        assert_eq!(check_cutoff_margin(&devnet, 1), Ok(()));
    }

    proptest! {
        // The floor is the least whole number of slots that is at least
        // three quarters of the window, and at least one; a margin passes
        // exactly from the floor up.
        #[test]
        fn a_margin_passes_exactly_from_three_quarters_of_the_window_up(
            window in prop_oneof![0_u64..1_000, any::<u64>()],
            margin in prop_oneof![0_u64..1_000, any::<u64>()],
        ) {
            let source = ledger(0, 0, 100, window);
            let enough = margin >= 1 && u128::from(margin) * 4 >= u128::from(window) * 3;
            prop_assert_eq!(check_cutoff_margin(&source, margin).is_ok(), enough);
            let floor = cutoff_margin_floor(&source);
            prop_assert!(check_cutoff_margin(&source, floor).is_ok());
            if floor > 1 {
                prop_assert_eq!(
                    check_cutoff_margin(&source, floor - 1),
                    Err(BeaconError::MarginBelowFloor { margin: floor - 1, floor }),
                );
            }
        }
    }
}
