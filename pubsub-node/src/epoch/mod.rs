//! Dissemination epochs: the value types that say which epoch a node is in
//! and what randomness that epoch has.
//!
//! "Epoch" in this crate always means a dissemination epoch, the period over
//! which one randomness value and one set of links hold. A Cardano epoch is
//! called a ledger epoch.

mod context;

pub use context::{EpochContext, EpochIndex, EpochRandomness};
