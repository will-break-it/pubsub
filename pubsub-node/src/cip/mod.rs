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

pub mod lp;
pub mod tags;
