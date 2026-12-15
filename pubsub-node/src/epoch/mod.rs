//! Dissemination epochs: which epoch a node is in, when epochs begin and
//! end, and where an epoch's randomness comes from.
//!
//! "Epoch" in this crate always means a dissemination epoch, the period over
//! which one randomness value and one set of links hold. A Cardano epoch is
//! called a ledger epoch.
//!
//! - [`EpochIndex`], [`EpochRandomness`], [`EpochContext`]: the value types
//!   that say which epoch a node is in and what randomness that epoch has.
//! - [`schedule`]: the slots each epoch covers, as a deployment's parameter
//!   output states them, and the registration cutoff of an epoch.
//! - [`beacon`]: the two sources of epoch randomness, the slot at which
//!   each fixes an epoch's randomness, and the derivation of the randomness.
//! - [`clock`]: the wall clock, the slot a time falls in, and the ticker
//!   that tells a node the slot.
//! - [`frozen`]: the inputs of a frozen epoch, derived from the last
//!   epoch the chain gave when the chain cannot give the next.
//! - [`inputs`]: the values the chain reader hands to the node's state: the
//!   registry snapshot an epoch is derived from, the inputs of one epoch,
//!   the narrowing of a topic's publication policy by what the chain has
//!   confirmed since, and the reader's health.
//!
//! The schedule and the beacons are pure functions over numbers read from
//! the chain, apart from the ledger epoch nonce, which a beacon asks its
//! source for. Nothing here knows the node's state.

pub mod beacon;
pub mod clock;
mod context;
pub mod frozen;
pub mod inputs;
pub mod schedule;

pub use beacon::{
    beacon_for, check_cutoff_margin, cutoff_margin_floor, derive_eta_deterministic,
    derive_eta_ledger, Beacon, BeaconError, BeaconValue, DeterministicBeacon, LedgerNonceBeacon,
    LedgerNonceSource,
};
pub use clock::{
    slot_ticker, ClockError, ManualClock, SlotClock, SystemClock, WallClock, DEFAULT_TICK_PERIOD,
    SHORTEST_TICK_PERIOD,
};
pub use context::{EpochContext, EpochIndex, EpochRandomness};
pub use inputs::{
    ChainStatus, DegradedPolicy, EpochInputs, Narrowings, NodeRecord, RegistrySnapshot,
    TipNarrowing, TipView, TopicRecord,
};
pub use schedule::{cutoff_slot, max_cutoff_lead, EpochSchedule, ScheduleError};
