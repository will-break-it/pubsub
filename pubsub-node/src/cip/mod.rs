//! The CIP's exact bytes: preimages, hashes and encodings as pure functions.
//!
//! Everything in this module maps fixed-size arrays and byte slices to bytes
//! (and, for [`table2`], populations to parameters). It knows nothing of the
//! node's state, its message types, peers or topics, so each function is a
//! conformance target on its own: it can be checked against a vector with no
//! node running, and a second implementation can be compared with it function
//! by function. The node's core reaches these functions through its protocol
//! profile; the prototype profile never does.
//!
//! Conventions, from the CIP's "Canonical encoding and domain separation":
//! `LP(x)` is the length of `x` as four big-endian bytes followed by `x`
//! ([`lp`]); `‖` is concatenation with no separator; integers are big-endian
//! and of fixed width; every preimage begins with `LP(tag)`, the tag naming
//! what is hashed or signed ([`tags`]). Keys and identifiers enter a preimage
//! as their raw bytes, never in a display form.
//!
//! What is here, each with its byte layout in its own module documentation:
//!
//! - [`message`]: the signature input of a published message, the message
//!   hash, and the message's deterministic CBOR form with a strict decoder.
//! - [`gate`]: the relay gate of the evaluated hash baseline: the sorted-pair
//!   preimage, the draw and the predicate.
//! - [`table2`]: the bucket table (Table 2) and the small-topic rule, as
//!   functions of a topic's population.
//! - [`topic_id`]: the derivation of a topic identifier from the creating
//!   transaction's smallest spending input.
//! - [`link`]: the signature input of a link handshake message, version 3,
//!   which binds the recipient and the deployment.
//! - [`registration`]: the registration proof, a node key's signature over
//!   its own identity and the operator credential.
//! - [`bech32`]: the text form of a key, Bech32 over its 32 bytes: `pubsub`
//!   for a node identity or publisher key, for display and interchange only.

pub mod bech32;
pub mod gate;
pub mod link;
pub mod lp;
pub mod message;
pub mod message_v2;
pub mod registration;
pub mod table2;
pub mod tags;
pub mod topic_id;
