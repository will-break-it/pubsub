//! What runs a node of the reference implementation as a process, beside
//! the node itself.
//!
//! One part is here: [`NotificationHub`], where the node's notifications
//! wait for the applications that read them through the local interface
//! ([`crate::control`]).

pub mod hub;

pub use hub::{NotificationHub, DEFAULT_RING_PAYLOAD_BYTES};
