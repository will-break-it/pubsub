//! Reading the registries from the chain.
//!
//! The node's registries and its parameters are outputs on a Cardano chain,
//! each with its content in an inline datum. This module holds what is
//! needed to read them, from the bytes up:
//!
//! - [`types`]: positions on the chain and the parts of a transaction the
//!   reader looks at.
//! - [`plutus_data`]: Plutus Data, the value an inline datum holds, with a
//!   bounded decoder for untrusted bytes and an encoder.
//!
//! Nothing here performs I/O or knows the node's state.

pub mod plutus_data;
pub mod types;
