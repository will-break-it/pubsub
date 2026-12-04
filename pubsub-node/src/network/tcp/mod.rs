//! The TCP transport of the CIP profile: authenticated sessions between two
//! node identities, and the frames a session carries.
//!
//! One TCP connection between two peers carries every link they share. A
//! session is authenticated when it is set up and every frame on it is
//! authenticated; payloads are not encrypted in session version 1.
//!
//! What is here so far is a part that does no I/O:
//!
//! - [`frame`] — sealing and opening frames under the two keys of a session,
//!   and the frame payload types.
//!
//! It reads no socket and no clock: bytes are passed in, so every rule is a
//! function that the tests call directly. The listener, the dialler and the
//! tasks that move bytes between a socket and these functions come with the
//! network itself.

pub(crate) mod frame;
