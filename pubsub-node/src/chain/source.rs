//! What can go wrong when the chain is read.
//!
//! A chain source is whatever answers the reader's questions about the
//! chain: a devnet's file, or an indexer of a Cardano network. This file
//! holds the error such a source returns. It is defined ahead of the
//! source itself because the ledger epoch nonce, which a beacon reads, comes
//! from the same place and fails in the same ways.

/// Why a chain source could not answer.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// The source could not be reached or did not answer. Asking again
    /// later may succeed.
    #[error("chain source unavailable: {0}")]
    Unavailable(String),
    /// The source answered with something that is not what was asked for.
    #[error("chain source returned malformed data: {0}")]
    Malformed(String),
    /// History the reader had taken as confirmed is no longer on the
    /// source's chain.
    #[error("confirmed history changed at height {height}")]
    DeepRollback {
        /// The height at which the source's chain differs from what the
        /// reader holds.
        height: u64,
    },
    /// Reading or writing the chain's storage failed.
    #[error("chain storage: {0}")]
    Io(#[from] std::io::Error),
}
