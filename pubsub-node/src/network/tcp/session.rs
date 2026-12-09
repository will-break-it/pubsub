//! The session handshake: three fixed-size messages that authenticate two
//! node identities to each other and give each direction a frame key.
//!
//! ```text
//! Hello   I -> R   129 bytes:  "PSUB" (4) ‖ session_version 01 (1) ‖ deployment (28)
//!                              ‖ initiator_id (32) ‖ responder_id (32) ‖ eph_i (32)
//! Reply   R -> I    96 bytes:  eph_r (32) ‖ sig_r (64)
//! Finish  I -> R    64 bytes:  sig_i (64)
//!
//! T        = LP(deployment) ‖ LP(initiator_id) ‖ LP(responder_id) ‖ LP(eph_i) ‖ LP(eph_r)
//! S(role)  = LP("pubsub/session/v1") ‖ T ‖ role          role: 0x00 initiator, 0x01 responder
//! sig_r    = the responder identity's signature over S(0x01)
//! sig_i    = the initiator identity's signature over S(0x00)
//! dh       = X25519(own ephemeral secret, the peer's ephemeral key); all-zero is refused
//! k_i2r    = SHA-256( LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ 0x00 )
//! k_r2i    = SHA-256( LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ 0x01 )
//! session_id = the first 16 bytes of SHA-256( LP("pubsub/session/v1/id") ‖ T )
//! ```
//!
//! I is the side that opened the connection, R the side that accepted it.
//! `eph_i` and `eph_r` are X25519 public keys made for this one handshake.
//! Each signature covers the deployment, both identities, both ephemeral keys
//! and the signer's role, so a signature made for one session is of no use
//! in another, towards another peer, under another deployment, or in the
//! other role. The frame keys depend on `dh` and on `T`: whoever replaces an
//! ephemeral key cannot write a frame that opens.
//!
//! Nothing here reads a socket, a clock or a random number generator. The
//! caller reads exactly [`HELLO_LEN`], [`REPLY_LEN`] or [`FINISH_LEN`] bytes
//! into an array and passes the ephemeral secret in. No length comes from
//! the peer, nothing is allocated whose size the peer chooses, and where a
//! field lies in a message is checked when this file is compiled.
//!
//! The order of the work, for the side that accepts a connection:
//!
//! 1. [`Hello::decode`] compares the magic and the version.
//! 2. [`Hello::check_addressed_to`] compares the deployment and the two
//!    identities. Up to here nothing but bytes was compared.
//! 3. The caller's own policy (who may hold a session) comes next.
//! 4. [`Responder::reply`] makes the comparisons of step 2 itself, so that
//!    the node's key signs no Hello they refuse whatever the caller did, and
//!    then makes one ephemeral key and one signature.
//! 5. [`Responder::on_finish`] verifies the initiator's signature, and only
//!    then computes the Diffie–Hellman value and the keys.
//!
//! The dialling side makes its signature only after the responder's has
//! verified and the Diffie–Hellman value is known to depend on both keys.
//!
//! Signing and verification go through the [`Signer`] and [`Verifier`]
//! traits; with the Ed25519 pair of [`crate::crypto::ed25519`] an identity
//! is a raw 32-byte key and verification is strict. The mock pair of the
//! prototype profile cannot complete a handshake: its keys are not 32 bytes.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::frame::KEY_LEN;
use crate::cip::lp::lp_into;
use crate::cip::tags;
use crate::crypto::ed25519::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use crate::crypto::{PublicKey, Signature, Signer, Verifier};

/// The first four bytes of a connection.
pub(crate) const MAGIC: [u8; 4] = *b"PSUB";
/// The session version this file implements. It changes together with the
/// suffix of the tag the signatures are made under.
pub(crate) const SESSION_VERSION: u8 = 1;
/// The length of a deployment identifier.
pub(crate) const DEPLOYMENT_LEN: usize = 28;
/// The length of an ephemeral X25519 public key, and of its secret.
pub(crate) const EPHEMERAL_LEN: usize = 32;
/// The length of the Hello.
pub(crate) const HELLO_LEN: usize = 129;
/// The length of the Reply.
pub(crate) const REPLY_LEN: usize = EPHEMERAL_LEN + SIGNATURE_LEN;
/// The length of the Finish.
pub(crate) const FINISH_LEN: usize = SIGNATURE_LEN;
/// The length of a session identifier.
pub(crate) const SESSION_ID_LEN: usize = 16;

// Where the fields of the Hello begin.
const VERSION_AT: usize = MAGIC.len();
const DEPLOYMENT_AT: usize = VERSION_AT + 1;
const INITIATOR_AT: usize = DEPLOYMENT_AT + DEPLOYMENT_LEN;
const RESPONDER_AT: usize = INITIATOR_AT + PUBLIC_KEY_LEN;
const EPH_I_AT: usize = RESPONDER_AT + PUBLIC_KEY_LEN;

/// The length of the transcript: five length-prefixed fields.
const TRANSCRIPT_LEN: usize = 5 * 4 + DEPLOYMENT_LEN + 2 * PUBLIC_KEY_LEN + 2 * EPHEMERAL_LEN;

/// Which side of a handshake a party is. The role's byte ends the signature
/// input, and names the direction a frame key is for by the side that writes
/// with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// The side that opened the connection.
    Initiator = 0,
    /// The side that accepted it.
    Responder = 1,
}

impl Role {
    const fn byte(self) -> u8 {
        match self {
            Self::Initiator => 0x00,
            Self::Responder => 0x01,
        }
    }
}

/// Why a handshake did not complete.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SessionError {
    /// The connection does not begin with the magic.
    #[error("bad magic")]
    BadMagic,
    /// The Hello states a session version this node does not speak.
    #[error("unsupported session version {0}")]
    UnsupportedVersion(u8),
    /// The Hello names another deployment.
    #[error("different deployment")]
    WrongDeployment,
    /// The Hello is addressed to an identity that is not this node's.
    #[error("hello addressed to another identity")]
    WrongResponder,
    /// The Hello claims this node's own identity as the initiator.
    #[error("initiator claims this node's identity")]
    SelfInitiator,
    /// The peer's signature does not verify under the identity expected of
    /// it, over this handshake's transcript, in its role.
    #[error("handshake signature does not verify")]
    BadSignature,
    /// The peer's ephemeral key has small order: the Diffie–Hellman value
    /// would not depend on this side's secret.
    #[error("non-contributory key exchange")]
    NonContributory,
    /// This side's signer produced something that is not a signature.
    #[error("signer returned a signature that is not 64 bytes")]
    BadSignerOutput,
    /// This side's signer holds another key than the identity this side has
    /// in the handshake. Nothing was signed.
    #[error("signing key is not the identity this side has in the handshake")]
    SignerMismatch,
}

/// The first message of a handshake, decoded.
///
/// A value of this type has passed the checks of [`decode`](Self::decode) or
/// was built by this side. Whether it is addressed to this node is a
/// separate question, answered by
/// [`check_addressed_to`](Self::check_addressed_to).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hello {
    /// The deployment the initiator is part of.
    pub deployment: [u8; DEPLOYMENT_LEN],
    /// The identity the initiator claims. Proven only by the Finish.
    pub initiator: [u8; PUBLIC_KEY_LEN],
    /// The identity the initiator means to reach.
    pub responder: [u8; PUBLIC_KEY_LEN],
    /// The initiator's ephemeral X25519 public key.
    pub eph_i: [u8; EPHEMERAL_LEN],
}

impl Hello {
    /// The 129 bytes of the message.
    pub(crate) fn encode(&self) -> [u8; HELLO_LEN] {
        let mut bytes = [0; HELLO_LEN];
        bytes[..VERSION_AT].copy_from_slice(&MAGIC);
        bytes[VERSION_AT] = SESSION_VERSION;
        bytes[DEPLOYMENT_AT..INITIATOR_AT].copy_from_slice(&self.deployment);
        bytes[INITIATOR_AT..RESPONDER_AT].copy_from_slice(&self.initiator);
        bytes[RESPONDER_AT..EPH_I_AT].copy_from_slice(&self.responder);
        bytes[EPH_I_AT..].copy_from_slice(&self.eph_i);
        bytes
    }

    /// Reads a Hello: the magic, then the version, then the fields.
    ///
    /// The two comparisons are all that happens before the fields are
    /// copied out; a connection that is not speaking this protocol costs
    /// nothing more.
    pub(crate) fn decode(bytes: &[u8; HELLO_LEN]) -> Result<Self, SessionError> {
        if field::<_, 0, { MAGIC.len() }>(bytes) != MAGIC {
            return Err(SessionError::BadMagic);
        }
        let [version] = field::<_, VERSION_AT, 1>(bytes);
        if version != SESSION_VERSION {
            return Err(SessionError::UnsupportedVersion(version));
        }
        Ok(Self {
            deployment: field::<_, DEPLOYMENT_AT, _>(bytes),
            initiator: field::<_, INITIATOR_AT, _>(bytes),
            responder: field::<_, RESPONDER_AT, _>(bytes),
            eph_i: field::<_, EPH_I_AT, _>(bytes),
        })
    }

    /// Checks that the Hello is meant for this node: the deployment is this
    /// node's, the responder named is this node, and the initiator is not.
    ///
    /// Byte comparisons only, in that order; no key is parsed and nothing is
    /// signed.
    pub(crate) fn check_addressed_to(
        &self,
        deployment: &[u8; DEPLOYMENT_LEN],
        self_id: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<(), SessionError> {
        if self.deployment != *deployment {
            return Err(SessionError::WrongDeployment);
        }
        if self.responder != *self_id {
            return Err(SessionError::WrongResponder);
        }
        if self.initiator == *self_id {
            return Err(SessionError::SelfInitiator);
        }
        Ok(())
    }
}

/// The `N` bytes of a message of `M` bytes that begin at `AT`.
///
/// That the field lies inside the message is checked when the function is
/// compiled for a message, an offset and a length: one that does not is a
/// build error. Nothing is indexed and nothing is added when it runs, so
/// what the bytes are cannot matter, and the zeros that stand in for a
/// field outside the message are never returned.
fn field<const M: usize, const AT: usize, const N: usize>(message: &[u8; M]) -> [u8; N] {
    const { assert!(AT <= M && N <= M - AT, "the field lies inside the message") };
    message
        .get(AT..)
        .and_then(<[u8]>::first_chunk::<N>)
        .copied()
        .unwrap_or([0; N])
}

/// The transcript `T` of a handshake: what both signatures and both keys
/// are bound to.
pub(crate) fn transcript(hello: &Hello, eph_r: &[u8; EPHEMERAL_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TRANSCRIPT_LEN);
    lp_into(&mut out, &hello.deployment);
    lp_into(&mut out, &hello.initiator);
    lp_into(&mut out, &hello.responder);
    lp_into(&mut out, &hello.eph_i);
    lp_into(&mut out, eph_r);
    out
}

/// The signature input `S(role)` over a transcript.
pub(crate) fn signature_preimage(transcript: &[u8], role: Role) -> Vec<u8> {
    let tag = tags::SESSION_V1;
    let capacity = tag.len().saturating_add(transcript.len()).saturating_add(5);
    let mut out = Vec::with_capacity(capacity);
    lp_into(&mut out, tag);
    out.extend_from_slice(transcript);
    out.push(role.byte());
    out
}

/// What a completed handshake gives one side.
///
/// `send` is the key of the direction this side writes, `recv` of the
/// direction it reads; the peer holds the same two the other way round. The
/// keys are overwritten when the value is dropped (the derived `Drop`
/// overwrites every field that is not marked as skipped), and `Debug` prints
/// the session identifier alone.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct SessionKeys {
    /// The key this side seals frames with.
    pub send: [u8; KEY_LEN],
    /// The key this side opens frames with.
    pub recv: [u8; KEY_LEN],
    /// A public name for the session, the same on both sides. For logs and
    /// statistics; nothing is decided by it.
    #[zeroize(skip)]
    pub session_id: [u8; SESSION_ID_LEN],
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionKeys({})", hex::encode(self.session_id))
    }
}

/// The key of the direction that `writer` writes.
fn frame_key(
    dh: &[u8; EPHEMERAL_LEN],
    transcript: &[u8],
    writer: Role,
) -> Zeroizing<[u8; KEY_LEN]> {
    let tag = tags::SESSION_KEY_V1;
    // Sized exactly, so the buffer never moves and leaves no copy of the
    // Diffie–Hellman value behind.
    let capacity = tag
        .len()
        .saturating_add(dh.len())
        .saturating_add(transcript.len())
        .saturating_add(9);
    let mut preimage = Zeroizing::new(Vec::with_capacity(capacity));
    lp_into(&mut preimage, tag);
    lp_into(&mut preimage, dh);
    preimage.extend_from_slice(transcript);
    preimage.push(writer.byte());
    Zeroizing::new(Sha256::digest(preimage.as_slice()).into())
}

/// The session identifier of a transcript.
fn session_id(transcript: &[u8]) -> [u8; SESSION_ID_LEN] {
    let tag = tags::SESSION_ID_V1;
    let mut preimage =
        Vec::with_capacity(tag.len().saturating_add(transcript.len()).saturating_add(4));
    lp_into(&mut preimage, tag);
    preimage.extend_from_slice(transcript);
    let digest: [u8; 32] = Sha256::digest(&preimage).into();
    field::<_, 0, _>(&digest)
}

/// The keys of the side in `role`.
fn session_keys(dh: &x25519_dalek::SharedSecret, transcript: &[u8], role: Role) -> SessionKeys {
    let i2r = frame_key(dh.as_bytes(), transcript, Role::Initiator);
    let r2i = frame_key(dh.as_bytes(), transcript, Role::Responder);
    let (send, recv) = match role {
        Role::Initiator => (*i2r, *r2i),
        Role::Responder => (*r2i, *i2r),
    };
    SessionKeys {
        send,
        recv,
        session_id: session_id(transcript),
    }
}

/// The secret of an ephemeral key, in a module of its own so that the
/// handshake reaches the library's Diffie–Hellman function by one way only.
mod ephemeral {
    use zeroize::Zeroizing;

    use super::{SessionError, EPHEMERAL_LEN};

    #[cfg(test)]
    thread_local! {
        /// How many Diffie–Hellman values this thread has computed. The
        /// tests read it to hold the handshake to what it says it spends,
        /// and when.
        pub(super) static DH_COMPUTED: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    /// The secret of an ephemeral key.
    ///
    /// It is good for one Diffie–Hellman computation:
    /// [`shared_secret`](Self::shared_secret) takes the value, and there is
    /// no other way to the library's function from outside this module. A
    /// step that keeps the secret for a later one has therefore computed
    /// nothing with it. The secret overwrites itself when it is dropped.
    pub(super) struct EphemeralSecret(x25519_dalek::StaticSecret);

    impl EphemeralSecret {
        /// The secret made from 32 random bytes, and its public key.
        ///
        /// The bytes arrive in a [`Zeroizing`] and are overwritten as soon
        /// as the secret is made from them. The caller draws the bytes into
        /// the `Zeroizing` it passes, so that no copy of them is left in a
        /// buffer of its own. What the compiler copies on the way into the
        /// library's type is not within reach of this file.
        pub(super) fn new(bytes: Zeroizing<[u8; EPHEMERAL_LEN]>) -> (Self, [u8; EPHEMERAL_LEN]) {
            let held = x25519_dalek::StaticSecret::from(*bytes);
            // Overwritten here, before anything else is done with the
            // handshake.
            drop(bytes);
            let public = x25519_dalek::PublicKey::from(&held).to_bytes();
            (Self(held), public)
        }

        /// The Diffie–Hellman value of this secret and the peer's ephemeral
        /// key, refused when it is all-zero: that is what a key of small
        /// order gives, whatever the secret.
        pub(super) fn shared_secret(
            self,
            peer: &[u8; EPHEMERAL_LEN],
        ) -> Result<x25519_dalek::SharedSecret, SessionError> {
            #[cfg(test)]
            DH_COMPUTED.with(|count| count.set(count.get().saturating_add(1)));
            let dh = self.0.diffie_hellman(&x25519_dalek::PublicKey::from(*peer));
            if dh.was_contributory() {
                Ok(dh)
            } else {
                Err(SessionError::NonContributory)
            }
        }
    }
}

use ephemeral::EphemeralSecret;

/// `Ok` iff the signer's key is `id`.
fn signer_is(signer: &dyn Signer, id: &[u8; PUBLIC_KEY_LEN]) -> Result<(), SessionError> {
    if signer.public_key().as_bytes() == id {
        Ok(())
    } else {
        Err(SessionError::SignerMismatch)
    }
}

/// The signer's signature over `preimage`, as 64 bytes.
fn sign(signer: &dyn Signer, preimage: &[u8]) -> Result<[u8; SIGNATURE_LEN], SessionError> {
    signer
        .sign(preimage)
        .as_bytes()
        .try_into()
        .map_err(|_| SessionError::BadSignerOutput)
}

/// `Ok` iff `signature` verifies under `identity` over `preimage`.
fn verify(
    verifier: &dyn Verifier,
    identity: &[u8; PUBLIC_KEY_LEN],
    preimage: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<(), SessionError> {
    verifier
        .verify(
            &PublicKey::new(identity.to_vec()),
            preimage,
            &Signature::new(signature.to_vec()),
        )
        .map_err(|_| SessionError::BadSignature)
}

/// The dialling side of a handshake, after its Hello.
pub(crate) struct Initiator {
    hello: Hello,
    secret: EphemeralSecret,
}

impl Initiator {
    /// Begins a handshake from `self_id` to `peer_id` and returns the Hello
    /// to write. `eph_secret` is 32 fresh random bytes, used for this
    /// handshake and no other; it is taken in a [`Zeroizing`], which the
    /// caller fills in place, and is overwritten before this returns.
    pub(crate) fn start(
        deployment: [u8; DEPLOYMENT_LEN],
        self_id: [u8; PUBLIC_KEY_LEN],
        peer_id: [u8; PUBLIC_KEY_LEN],
        eph_secret: Zeroizing<[u8; EPHEMERAL_LEN]>,
    ) -> (Self, [u8; HELLO_LEN]) {
        let (secret, eph_i) = EphemeralSecret::new(eph_secret);
        let hello = Hello {
            deployment,
            initiator: self_id,
            responder: peer_id,
            eph_i,
        };
        let bytes = hello.encode();
        (Self { hello, secret }, bytes)
    }

    /// Takes the Reply and returns the Finish to write, with the keys.
    ///
    /// In this order: the responder's signature is verified under the
    /// identity the Hello named; the Diffie–Hellman value is computed and
    /// refused if it is all-zero; only then does this side sign. A Reply
    /// that fails gets no signature.
    ///
    /// `signer` must hold the key the Hello gave as the initiator;
    /// otherwise the answer is [`SessionError::SignerMismatch`], whatever
    /// the Reply is: nothing is verified, computed or signed.
    pub(crate) fn on_reply(
        self,
        reply: &[u8; REPLY_LEN],
        signer: &dyn Signer,
        verifier: &dyn Verifier,
    ) -> Result<([u8; FINISH_LEN], SessionKeys), SessionError> {
        signer_is(signer, &self.hello.initiator)?;
        let eph_r: [u8; EPHEMERAL_LEN] = field::<_, 0, _>(reply);
        let sig_r: [u8; SIGNATURE_LEN] = field::<_, EPHEMERAL_LEN, _>(reply);
        let transcript = transcript(&self.hello, &eph_r);
        verify(
            verifier,
            &self.hello.responder,
            &signature_preimage(&transcript, Role::Responder),
            &sig_r,
        )?;
        let dh = self.secret.shared_secret(&eph_r)?;
        let finish = sign(signer, &signature_preimage(&transcript, Role::Initiator))?;
        Ok((finish, session_keys(&dh, &transcript, Role::Initiator)))
    }
}

/// The accepting side of a handshake, after its Reply.
pub(crate) struct Responder {
    hello: Hello,
    transcript: Vec<u8>,
    secret: EphemeralSecret,
}

impl Responder {
    /// Answers a Hello and returns the Reply to write. `deployment` is this
    /// node's; `eph_secret` is 32 fresh random bytes, used for this
    /// handshake and no other, taken in a [`Zeroizing`] as
    /// [`Initiator::start`] takes its own.
    ///
    /// The caller has decoded the Hello, has run
    /// [`Hello::check_addressed_to`] and its own policy. This is the only
    /// place where a node's key signs as a responder, so it does not rely on
    /// that: before anything is made or signed,
    ///
    /// - `signer` must hold the key the Hello names as the responder,
    ///   otherwise the answer is [`SessionError::SignerMismatch`];
    /// - the Hello must name `deployment`, otherwise it is
    ///   [`SessionError::WrongDeployment`];
    /// - the Hello must not claim that same key as its initiator, otherwise
    ///   it is [`SessionError::SelfInitiator`].
    ///
    /// A node's key therefore never signs, as a responder, a transcript
    /// that names another responder, another deployment or itself as the
    /// peer. The three are comparisons of bytes, made a second time for a
    /// caller that made them already.
    ///
    /// Then comes the first step that costs more than a comparison: one
    /// ephemeral key and one signature. No Diffie–Hellman value is computed
    /// here: computing one uses the secret up, and the secret is kept for
    /// [`on_finish`](Self::on_finish).
    pub(crate) fn reply(
        hello: Hello,
        deployment: &[u8; DEPLOYMENT_LEN],
        eph_secret: Zeroizing<[u8; EPHEMERAL_LEN]>,
        signer: &dyn Signer,
    ) -> Result<(Self, [u8; REPLY_LEN]), SessionError> {
        signer_is(signer, &hello.responder)?;
        hello.check_addressed_to(deployment, &hello.responder)?;
        let (secret, eph_r) = EphemeralSecret::new(eph_secret);
        let transcript = transcript(&hello, &eph_r);
        let sig_r = sign(signer, &signature_preimage(&transcript, Role::Responder))?;
        let mut reply = [0; REPLY_LEN];
        reply[..EPHEMERAL_LEN].copy_from_slice(&eph_r);
        reply[EPHEMERAL_LEN..].copy_from_slice(&sig_r);
        Ok((
            Self {
                hello,
                transcript,
                secret,
            },
            reply,
        ))
    }

    /// Takes the Finish and returns the keys.
    ///
    /// The initiator's signature is verified first, under the identity the
    /// Hello claimed. Only when it holds is the Diffie–Hellman value
    /// computed, and refused if it is all-zero.
    pub(crate) fn on_finish(
        self,
        finish: &[u8; FINISH_LEN],
        verifier: &dyn Verifier,
    ) -> Result<SessionKeys, SessionError> {
        verify(
            verifier,
            &self.hello.initiator,
            &signature_preimage(&self.transcript, Role::Initiator),
            finish,
        )?;
        let dh = self.secret.shared_secret(&self.hello.eph_i)?;
        Ok(session_keys(&dh, &self.transcript, Role::Responder))
    }
}

/// Which of two authenticated sessions with one peer is kept.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "applied by the table of sessions once it keeps two sessions with a peer apart by who opened each"
    )
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Collision {
    /// The session this node initiated.
    KeepOutbound,
    /// The session the peer initiated.
    KeepInbound,
}

/// Decides between two authenticated sessions with the same peer, one
/// initiated by each side: the session initiated by the smaller raw key
/// survives.
///
/// Both ends reach the same answer from the two keys alone: the key that
/// is the smaller, byte by byte from the first, keeps the session it
/// opened. The two keys are never equal: a Hello that claims the node's own
/// identity is refused before a session exists.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "applied by the table of sessions once it keeps two sessions with a peer apart by who opened each"
    )
)]
pub(crate) fn resolve_collision(
    self_id: &[u8; PUBLIC_KEY_LEN],
    peer_id: &[u8; PUBLIC_KEY_LEN],
) -> Collision {
    if self_id < peer_id {
        Collision::KeepOutbound
    } else {
        Collision::KeepInbound
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use proptest::prelude::*;
    use proptest::sample::Index;
    use sha2::{Digest, Sha256};
    use zeroize::{Zeroize, Zeroizing};

    use super::super::frame::{Opener, Sealer};
    use super::{
        ephemeral::DH_COMPUTED, resolve_collision, signature_preimage, transcript, Collision,
        EphemeralSecret, Hello, Initiator, Responder, Role, SessionError, SessionKeys,
        DEPLOYMENT_LEN, EPHEMERAL_LEN, FINISH_LEN, HELLO_LEN, MAGIC, REPLY_LEN, SESSION_ID_LEN,
        SESSION_VERSION,
    };
    use crate::crypto::ed25519::{Ed25519Signer, Ed25519Verifier};
    use crate::crypto::mock::MockCryptoScheme;
    use crate::crypto::{PublicKey, Signature, Signer, Verifier};

    // ---- the design's vector ----
    //
    // Identities: the keys of RFC 8032, tests 1 and 2. Ephemeral keys: those
    // of RFC 7748, section 6.1. Every value below was recomputed outside
    // this crate, with other implementations of Ed25519, X25519 and SHA-256,
    // before it was written here.

    const INITIATOR_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const INITIATOR_ID: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const RESPONDER_SEED: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    const RESPONDER_ID: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const EPH_I_SECRET: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const EPH_I: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const EPH_R_SECRET: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    const EPH_R: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const DEPLOYMENT: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b";

    const HELLO: &str = concat!(
        "50535542",
        "01",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    );
    const TRANSCRIPT: &str = concat!(
        "0000001c000102030405060708090a0b0c0d0e0f101112131415161718191a1b",
        "00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "000000203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "000000208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        "00000020de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    );
    /// `LP("pubsub/session/v1")`: what a signature input begins with.
    const SIGNATURE_INPUT_HEAD: &str = "000000117075627375622f73657373696f6e2f7631";
    const SIG_R: &str = concat!(
        "2833955fd3e9bf2e7f5f97c03ea54c2fcfdcda9d2409f5bad55b7869502e8497",
        "a8cfc557f223d1c115d2d676201000e44c2b32b047f93ce881133118d6001a01",
    );
    const SIG_I: &str = concat!(
        "e78c8b9216f013e0101f39ad557da80ff79a2ca05489e2baf714cfd48183854e",
        "daf8e7cb121e6697765e6b6f762606cba4e9944f374fedf43d8adfed789b3b04",
    );
    const DH: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    const K_I2R: &str = "997a611c352c73914997d7bf521309494746896b07cf7bf447c63e36f92fef01";
    const K_R2I: &str = "0cfea600a0428dbec2173146e5744be633eea27927d52a9bb4cf1dc701bb6b73";
    const SESSION_ID: &str = "df4550e6694a882ae5f289c5698eaec9";

    /// The points of small order on Curve25519, as X25519 reads them: the
    /// seven encodings below, and each again with the top bit set, which
    /// X25519 ignores.
    const SMALL_ORDER: [&str; 7] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    const VERIFIER: Ed25519Verifier = Ed25519Verifier;
    /// The frame cap the round-trip tests use; the handshake has none.
    const CAP: usize = 1024;

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text).expect("test vector is hex")
    }

    fn array<const N: usize>(text: &str) -> [u8; N] {
        unhex(text).try_into().expect("test vector has its length")
    }

    fn small_order_keys() -> Vec<[u8; EPHEMERAL_LEN]> {
        SMALL_ORDER
            .iter()
            .flat_map(|text| {
                let low: [u8; EPHEMERAL_LEN] = array(text);
                let mut high = low;
                high[31] |= 0x80;
                [low, high]
            })
            .collect()
    }

    fn flip(bytes: &mut [u8], bit: usize) {
        bytes[bit / 8] ^= 1 << (bit % 8);
    }

    /// The ephemeral secret made from `bytes`.
    fn secret(bytes: [u8; EPHEMERAL_LEN]) -> EphemeralSecret {
        EphemeralSecret::new(Zeroizing::new(bytes)).0
    }

    /// How many Diffie–Hellman values the handshake has computed on this
    /// thread. The tests compare two readings.
    fn dh_computed() -> usize {
        DH_COMPUTED.with(std::cell::Cell::get)
    }

    // ---- the design's formulas, written a second time ----
    //
    // Nothing below calls the code under test or reads its constants.

    fn lp(field: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(field.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(field);
        out
    }

    fn reference_transcript(hello: &Hello, eph_r: &[u8; 32]) -> Vec<u8> {
        [
            lp(&hello.deployment),
            lp(&hello.initiator),
            lp(&hello.responder),
            lp(&hello.eph_i),
            lp(eph_r),
        ]
        .concat()
    }

    fn reference_signature_input(transcript: &[u8], role: u8) -> Vec<u8> {
        [lp(b"pubsub/session/v1"), transcript.to_vec(), vec![role]].concat()
    }

    fn reference_key(dh: &[u8], transcript: &[u8], direction: u8) -> [u8; 32] {
        let preimage = [
            lp(b"pubsub/session/v1/key"),
            lp(dh),
            transcript.to_vec(),
            vec![direction],
        ]
        .concat();
        Sha256::digest(preimage).into()
    }

    fn reference_session_id(transcript: &[u8]) -> [u8; 16] {
        let digest = Sha256::digest([lp(b"pubsub/session/v1/id"), transcript.to_vec()].concat());
        digest[..16].try_into().expect("16 bytes")
    }

    fn sign64(signer: &dyn Signer, message: &[u8]) -> [u8; 64] {
        signer
            .sign(message)
            .as_bytes()
            .try_into()
            .expect("an Ed25519 signature is 64 bytes")
    }

    // ---- two parties ----

    struct Parties {
        deployment: [u8; DEPLOYMENT_LEN],
        initiator: Ed25519Signer,
        responder: Ed25519Signer,
        eph_i: [u8; EPHEMERAL_LEN],
        eph_r: [u8; EPHEMERAL_LEN],
    }

    /// The three messages of a completed handshake and what each side holds.
    struct Run {
        hello: [u8; HELLO_LEN],
        reply: [u8; REPLY_LEN],
        finish: [u8; FINISH_LEN],
        initiator: SessionKeys,
        responder: SessionKeys,
    }

    impl Parties {
        fn vector() -> Self {
            Self {
                deployment: array(DEPLOYMENT),
                initiator: Ed25519Signer::from_seed(&array(INITIATOR_SEED)),
                responder: Ed25519Signer::from_seed(&array(RESPONDER_SEED)),
                eph_i: array(EPH_I_SECRET),
                eph_r: array(EPH_R_SECRET),
            }
        }

        fn initiator_id(&self) -> [u8; 32] {
            self.initiator.public_key_bytes()
        }

        fn responder_id(&self) -> [u8; 32] {
            self.responder.public_key_bytes()
        }

        fn start(&self) -> (Initiator, [u8; HELLO_LEN]) {
            Initiator::start(
                self.deployment,
                self.initiator_id(),
                self.responder_id(),
                Zeroizing::new(self.eph_i),
            )
        }

        /// The responder's side of a Hello, as a node runs it: decoded,
        /// checked, answered.
        fn answer(
            &self,
            hello: &[u8; HELLO_LEN],
        ) -> Result<(Responder, [u8; REPLY_LEN]), SessionError> {
            let hello = Hello::decode(hello)?;
            hello.check_addressed_to(&self.deployment, &self.responder_id())?;
            self.reply(hello, &self.responder)
        }

        /// The responder's answer to a decoded Hello, signed by `signer`,
        /// without the caller's own check: what `Responder::reply` does when
        /// it is all there is.
        fn reply(
            &self,
            hello: Hello,
            signer: &dyn Signer,
        ) -> Result<(Responder, [u8; REPLY_LEN]), SessionError> {
            Responder::reply(hello, &self.deployment, Zeroizing::new(self.eph_r), signer)
        }

        fn run(&self) -> Run {
            let (initiator, hello) = self.start();
            let (responder, reply) = self.answer(&hello).expect("the hello is answered");
            let (finish, initiator) = initiator
                .on_reply(&reply, &self.initiator, &VERIFIER)
                .expect("the reply is accepted");
            let responder = responder
                .on_finish(&finish, &VERIFIER)
                .expect("the finish is accepted");
            Run {
                hello,
                reply,
                finish,
                initiator,
                responder,
            }
        }

        /// A Reply that carries `eph_r` and the responder's own signature
        /// over the transcript with it.
        fn reply_with(&self, hello: &[u8; HELLO_LEN], eph_r: &[u8; 32]) -> [u8; REPLY_LEN] {
            let hello = Hello::decode(hello).expect("a hello");
            let input = reference_signature_input(&reference_transcript(&hello, eph_r), 0x01);
            let mut reply = [0; REPLY_LEN];
            reply[..32].copy_from_slice(eph_r);
            reply[32..].copy_from_slice(&sign64(&self.responder, &input));
            reply
        }
    }

    /// What two parties are made from; printed when a property fails.
    #[derive(Clone, Debug)]
    struct Seeds {
        deployment: [u8; DEPLOYMENT_LEN],
        initiator: [u8; 32],
        responder: [u8; 32],
        eph_i: [u8; EPHEMERAL_LEN],
        eph_r: [u8; EPHEMERAL_LEN],
    }

    impl Seeds {
        fn parties(&self) -> Parties {
            Parties {
                deployment: self.deployment,
                initiator: Ed25519Signer::from_seed(&self.initiator),
                responder: Ed25519Signer::from_seed(&self.responder),
                eph_i: self.eph_i,
                eph_r: self.eph_r,
            }
        }
    }

    /// Two parties with different identities.
    fn any_seeds() -> impl Strategy<Value = Seeds> {
        (
            any::<[u8; DEPLOYMENT_LEN]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; EPHEMERAL_LEN]>(),
            any::<[u8; EPHEMERAL_LEN]>(),
        )
            .prop_filter("two identities", |(_, initiator, responder, _, _)| {
                initiator != responder
            })
            .prop_map(|(deployment, initiator, responder, eph_i, eph_r)| Seeds {
                deployment,
                initiator,
                responder,
                eph_i,
                eph_r,
            })
    }

    fn any_hello() -> impl Strategy<Value = Hello> {
        (
            any::<[u8; DEPLOYMENT_LEN]>(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<[u8; EPHEMERAL_LEN]>(),
        )
            .prop_map(|(deployment, initiator, responder, eph_i)| Hello {
                deployment,
                initiator,
                responder,
                eph_i,
            })
    }

    // ---- signers that are not what a node holds ----

    /// Counts what it is asked to sign.
    struct CountingSigner {
        inner: Ed25519Signer,
        signed: AtomicUsize,
    }

    impl CountingSigner {
        fn new(seed: &str) -> Self {
            Self {
                inner: Ed25519Signer::from_seed(&array(seed)),
                signed: AtomicUsize::new(0),
            }
        }

        fn signed(&self) -> usize {
            self.signed.load(Ordering::SeqCst)
        }
    }

    impl Signer for CountingSigner {
        fn public_key(&self) -> PublicKey {
            self.inner.public_key()
        }

        fn sign(&self, msg: &[u8]) -> Signature {
            self.signed.fetch_add(1, Ordering::SeqCst);
            self.inner.sign(msg)
        }
    }

    /// Holds the right key and returns a signature of `len` bytes.
    struct OddSigner {
        inner: Ed25519Signer,
        len: usize,
    }

    impl Signer for OddSigner {
        fn public_key(&self) -> PublicKey {
            self.inner.public_key()
        }

        fn sign(&self, msg: &[u8]) -> Signature {
            let mut bytes = self.inner.sign(msg).as_bytes().to_vec();
            bytes.resize(self.len, 0);
            Signature::new(bytes)
        }
    }

    // ---- vectors ----

    #[test]
    fn the_vector_identities_are_the_keys_of_rfc_8032() {
        let parties = Parties::vector();
        assert_eq!(parties.initiator_id(), array::<32>(INITIATOR_ID));
        assert_eq!(parties.responder_id(), array::<32>(RESPONDER_ID));
    }

    #[test]
    fn the_message_lengths_and_the_magic_are_the_designs() {
        assert_eq!((HELLO_LEN, REPLY_LEN, FINISH_LEN), (129, 96, 64));
        assert_eq!(
            (DEPLOYMENT_LEN, EPHEMERAL_LEN, SESSION_ID_LEN),
            (28, 32, 16)
        );
        assert_eq!(MAGIC, [0x50, 0x53, 0x55, 0x42]);
        assert_eq!(SESSION_VERSION, 1);
        assert_eq!((Role::Initiator as u8, Role::Responder as u8), (0, 1));
    }

    #[test]
    fn the_hello_of_the_vector() {
        let (_, hello) = Parties::vector().start();
        assert_eq!(hello.to_vec(), unhex(HELLO));

        let decoded = Hello::decode(&hello).expect("the hello decodes");
        assert_eq!(
            decoded,
            Hello {
                deployment: array(DEPLOYMENT),
                initiator: array(INITIATOR_ID),
                responder: array(RESPONDER_ID),
                eph_i: array(EPH_I),
            },
        );
        assert_eq!(decoded.encode(), hello);
    }

    #[test]
    fn the_transcript_and_the_signature_inputs_of_the_vector() {
        let hello = Hello::decode(&array(HELLO)).expect("the hello decodes");
        let t = transcript(&hello, &array(EPH_R));
        assert_eq!(t.len(), 176);
        assert_eq!(t, unhex(TRANSCRIPT));

        for (role, byte) in [(Role::Initiator, "00"), (Role::Responder, "01")] {
            let input = signature_preimage(&t, role);
            assert_eq!(input.len(), 198);
            assert_eq!(
                input,
                unhex(&[SIGNATURE_INPUT_HEAD, TRANSCRIPT, byte].concat())
            );
        }
    }

    #[test]
    fn the_reply_and_the_finish_of_the_vector() {
        let run = Parties::vector().run();
        assert_eq!(run.hello.to_vec(), unhex(HELLO));
        assert_eq!(run.reply.to_vec(), unhex(&[EPH_R, SIG_R].concat()));
        assert_eq!(run.finish.to_vec(), unhex(SIG_I));
    }

    #[test]
    fn the_keys_of_the_vector() {
        let run = Parties::vector().run();
        assert_eq!(run.initiator.send, array::<32>(K_I2R));
        assert_eq!(run.initiator.recv, array::<32>(K_R2I));
        assert_eq!(run.responder.send, array::<32>(K_R2I));
        assert_eq!(run.responder.recv, array::<32>(K_I2R));
        assert_eq!(run.initiator.session_id, array::<16>(SESSION_ID));
        assert_eq!(run.responder.session_id, array::<16>(SESSION_ID));
    }

    #[test]
    fn the_shared_secret_of_the_vector_is_that_of_rfc_7748() {
        let (i, eph_i) = EphemeralSecret::new(Zeroizing::new(array(EPH_I_SECRET)));
        let (r, eph_r) = EphemeralSecret::new(Zeroizing::new(array(EPH_R_SECRET)));
        assert_eq!(eph_i, array::<32>(EPH_I));
        assert_eq!(eph_r, array::<32>(EPH_R));
        let from_i = i.shared_secret(&eph_r).expect("contributory");
        let from_r = r.shared_secret(&eph_i).expect("contributory");
        assert_eq!(from_i.as_bytes(), &array::<32>(DH));
        assert_eq!(from_r.as_bytes(), &array::<32>(DH));
    }

    #[test]
    fn the_vector_follows_from_the_formulas() {
        // The pinned values, from the pinned inputs, by the formulas written
        // out in this test module.
        let t = unhex(TRANSCRIPT);
        assert_eq!(reference_key(&unhex(DH), &t, 0x00), array::<32>(K_I2R));
        assert_eq!(reference_key(&unhex(DH), &t, 0x01), array::<32>(K_R2I));
        assert_eq!(reference_session_id(&t), array::<16>(SESSION_ID));

        let parties = Parties::vector();
        let for_responder = reference_signature_input(&t, 0x01);
        let for_initiator = reference_signature_input(&t, 0x00);
        assert_eq!(
            sign64(&parties.responder, &for_responder).to_vec(),
            unhex(SIG_R)
        );
        assert_eq!(
            sign64(&parties.initiator, &for_initiator).to_vec(),
            unhex(SIG_I)
        );

        // Each signature verifies under its identity in its role, and in no
        // other combination.
        let verifies = |id: &str, input: &[u8], signature: &str| {
            VERIFIER
                .verify(
                    &PublicKey::new(unhex(id)),
                    input,
                    &Signature::new(unhex(signature)),
                )
                .is_ok()
        };
        assert!(verifies(RESPONDER_ID, &for_responder, SIG_R));
        assert!(verifies(INITIATOR_ID, &for_initiator, SIG_I));
        assert!(!verifies(RESPONDER_ID, &for_initiator, SIG_R));
        assert!(!verifies(INITIATOR_ID, &for_responder, SIG_I));
        assert!(!verifies(INITIATOR_ID, &for_responder, SIG_R));
        assert!(!verifies(RESPONDER_ID, &for_initiator, SIG_I));
    }

    // ---- the Hello ----

    #[test]
    fn every_other_version_is_refused() {
        let hello: [u8; HELLO_LEN] = array(HELLO);
        for version in (0..=u8::MAX).filter(|version| *version != 1) {
            let mut changed = hello;
            changed[4] = version;
            assert_eq!(
                Hello::decode(&changed),
                Err(SessionError::UnsupportedVersion(version)),
            );
        }
    }

    #[test]
    fn a_hello_for_another_deployment_is_refused() {
        let parties = Parties::vector();
        let hello = Hello::decode(&array(HELLO)).expect("decodes");
        let mut other = parties.deployment;
        other[27] ^= 1;
        assert_eq!(
            hello.check_addressed_to(&other, &parties.responder_id()),
            Err(SessionError::WrongDeployment),
        );
        assert_eq!(
            hello.check_addressed_to(&parties.deployment, &parties.responder_id()),
            Ok(()),
        );
    }

    #[test]
    fn a_hello_for_another_responder_is_refused() {
        let parties = Parties::vector();
        let hello = Hello::decode(&array(HELLO)).expect("decodes");
        // A third identity, and the initiator's own.
        let third = Ed25519Signer::from_seed(&[3; 32]).public_key_bytes();
        for other in [third, parties.initiator_id()] {
            assert_eq!(
                hello.check_addressed_to(&parties.deployment, &other),
                Err(SessionError::WrongResponder),
            );
        }
    }

    #[test]
    fn a_hello_that_claims_the_nodes_own_identity_is_refused() {
        let parties = Parties::vector();
        let (_, hello) = Initiator::start(
            parties.deployment,
            parties.responder_id(),
            parties.responder_id(),
            Zeroizing::new(parties.eph_i),
        );
        assert_eq!(
            parties.answer(&hello).err(),
            Some(SessionError::SelfInitiator)
        );
    }

    #[test]
    fn the_checks_of_a_hello_are_made_in_the_order_of_its_fields() {
        let parties = Parties::vector();
        let own = parties.responder_id();
        let mut other_deployment = parties.deployment;
        other_deployment[0] ^= 0x80;

        // Wrong in every way: the deployment is named.
        let all_wrong = Hello {
            deployment: other_deployment,
            initiator: own,
            responder: parties.initiator_id(),
            eph_i: [0; 32],
        };
        assert_eq!(
            all_wrong.check_addressed_to(&parties.deployment, &own),
            Err(SessionError::WrongDeployment),
        );
        // The right deployment, another responder, this node as initiator:
        // the responder is named.
        let two_wrong = Hello {
            deployment: parties.deployment,
            ..all_wrong.clone()
        };
        assert_eq!(
            two_wrong.check_addressed_to(&parties.deployment, &own),
            Err(SessionError::WrongResponder),
        );
        // A bad magic is named before a bad version.
        let mut bytes: [u8; HELLO_LEN] = array(HELLO);
        bytes[0] ^= 1;
        bytes[4] = 2;
        assert_eq!(Hello::decode(&bytes), Err(SessionError::BadMagic));
    }

    // ---- a changed bit ----

    #[test]
    fn every_flipped_bit_of_the_hello_fails() {
        let parties = Parties::vector();
        let honest = parties.run();
        for bit in 0..HELLO_LEN * 8 {
            let mut changed = honest.hello;
            flip(&mut changed, bit);
            let answered = parties.answer(&changed);
            match bit / 8 {
                0..4 => assert_eq!(answered.err(), Some(SessionError::BadMagic), "{bit}"),
                4 => assert_eq!(
                    answered.err(),
                    Some(SessionError::UnsupportedVersion(1 ^ (1 << (bit % 8)))),
                    "{bit}",
                ),
                5..33 => assert_eq!(answered.err(), Some(SessionError::WrongDeployment), "{bit}"),
                65..97 => assert_eq!(answered.err(), Some(SessionError::WrongResponder), "{bit}"),
                _ => {
                    // The claimed identity or the ephemeral key: nothing the
                    // responder can refuse by comparing. Its Reply is over
                    // another transcript than the initiator's, and the
                    // initiator's Finish is over another than its own.
                    let (responder, reply) = answered.expect("the hello is answered");
                    let (initiator, _) = parties.start();
                    assert_eq!(
                        initiator
                            .on_reply(&reply, &parties.initiator, &VERIFIER)
                            .err(),
                        Some(SessionError::BadSignature),
                        "{bit}",
                    );
                    assert_eq!(
                        responder.on_finish(&honest.finish, &VERIFIER).err(),
                        Some(SessionError::BadSignature),
                        "{bit}",
                    );
                }
            }
        }
    }

    #[test]
    fn every_flipped_bit_of_the_reply_fails() {
        let parties = Parties::vector();
        let honest = parties.run();
        for bit in 0..REPLY_LEN * 8 {
            let mut changed = honest.reply;
            flip(&mut changed, bit);
            let (initiator, _) = parties.start();
            assert_eq!(
                initiator
                    .on_reply(&changed, &parties.initiator, &VERIFIER)
                    .err(),
                Some(SessionError::BadSignature),
                "{bit}",
            );
        }
    }

    #[test]
    fn every_flipped_bit_of_the_finish_fails() {
        let parties = Parties::vector();
        let honest = parties.run();
        for bit in 0..FINISH_LEN * 8 {
            let mut changed = honest.finish;
            flip(&mut changed, bit);
            let (responder, _) = parties.answer(&honest.hello).expect("answered");
            assert_eq!(
                responder.on_finish(&changed, &VERIFIER).err(),
                Some(SessionError::BadSignature),
                "{bit}",
            );
        }
    }

    // ---- replay, reflection, another signer ----

    #[test]
    fn a_reply_replayed_against_a_new_hello_fails() {
        let parties = Parties::vector();
        let recorded = parties.run().reply;

        // The same two parties, a fresh ephemeral key.
        let (fresh, _) = Initiator::start(
            parties.deployment,
            parties.initiator_id(),
            parties.responder_id(),
            Zeroizing::new([0x42; 32]),
        );
        assert_eq!(
            fresh
                .on_reply(&recorded, &parties.initiator, &VERIFIER)
                .err(),
            Some(SessionError::BadSignature),
        );

        // The same ephemeral key under another deployment.
        let mut other_deployment = parties.deployment;
        other_deployment[13] ^= 0x10;
        let (elsewhere, _) = Initiator::start(
            other_deployment,
            parties.initiator_id(),
            parties.responder_id(),
            Zeroizing::new(parties.eph_i),
        );
        assert_eq!(
            elsewhere
                .on_reply(&recorded, &parties.initiator, &VERIFIER)
                .err(),
            Some(SessionError::BadSignature),
        );

        // The same ephemeral key from another initiator.
        let third = Ed25519Signer::from_seed(&[3; 32]);
        let (other, _) = Initiator::start(
            parties.deployment,
            third.public_key_bytes(),
            parties.responder_id(),
            Zeroizing::new(parties.eph_i),
        );
        assert_eq!(
            other.on_reply(&recorded, &third, &VERIFIER).err(),
            Some(SessionError::BadSignature),
        );

        // And it is accepted where it belongs.
        let (same, _) = parties.start();
        assert!(same
            .on_reply(&recorded, &parties.initiator, &VERIFIER)
            .is_ok());
    }

    #[test]
    fn a_finish_replayed_against_a_new_reply_fails() {
        let parties = Parties::vector();
        let recorded = parties.run();
        let hello = Hello::decode(&recorded.hello).expect("decodes");
        // The responder answers the recorded Hello again, with a fresh key.
        let (responder, _) = Responder::reply(
            hello.clone(),
            &parties.deployment,
            Zeroizing::new([0x42; 32]),
            &parties.responder,
        )
        .expect("answered");
        assert_eq!(
            responder.on_finish(&recorded.finish, &VERIFIER).err(),
            Some(SessionError::BadSignature),
        );
        // With the key it had, the recorded Finish completes it.
        let (same, _) = parties.reply(hello, &parties.responder).expect("ok");
        assert!(same.on_finish(&recorded.finish, &VERIFIER).is_ok());
    }

    #[test]
    fn a_signature_reflected_into_the_other_role_fails() {
        // One key on both sides, so that the role is all that tells the two
        // signatures apart. A node refuses to answer such a Hello
        // (`SelfInitiator`), so the responder's state is put together here
        // as `Responder::reply` would leave it, with the signature it would
        // have made.
        let mut parties = Parties::vector();
        parties.responder = Ed25519Signer::from_seed(&array(INITIATOR_SEED));
        let (initiator, hello) = parties.start();
        let decoded = Hello::decode(&hello).expect("decodes");
        assert_eq!(decoded.initiator, decoded.responder);
        assert_eq!(
            parties.reply(decoded.clone(), &parties.responder).err(),
            Some(SessionError::SelfInitiator),
        );
        let reply = parties.reply_with(&hello, &array(EPH_R));
        let responder = || Responder {
            hello: decoded.clone(),
            transcript: transcript(&decoded, &array(EPH_R)),
            secret: secret(parties.eph_r),
        };

        // The responder's signature, sent back to it as the initiator's.
        let reflected: [u8; FINISH_LEN] = reply[32..].try_into().expect("64 bytes");
        assert_eq!(
            responder().on_finish(&reflected, &VERIFIER).err(),
            Some(SessionError::BadSignature),
        );

        // The initiator's signature, shown to an initiator as the
        // responder's.
        let (finish, _) = initiator
            .on_reply(&reply, &parties.initiator, &VERIFIER)
            .expect("the reply is the responder's");
        let mut forged = reply;
        forged[32..].copy_from_slice(&finish);
        let (again, _) = parties.start();
        assert_eq!(
            again.on_reply(&forged, &parties.initiator, &VERIFIER).err(),
            Some(SessionError::BadSignature),
        );

        // The same handshake completes when each signature stays in its
        // role: the refusals above are for the role alone.
        assert!(responder().on_finish(&finish, &VERIFIER).is_ok());
    }

    #[test]
    fn a_reply_signed_by_another_key_is_refused() {
        let parties = Parties::vector();
        let (initiator, hello) = parties.start();
        let mut impostor = Parties::vector();
        impostor.responder = Ed25519Signer::from_seed(&[3; 32]);
        let reply = impostor.reply_with(&hello, &array(EPH_R));
        assert_eq!(
            initiator
                .on_reply(&reply, &parties.initiator, &VERIFIER)
                .err(),
            Some(SessionError::BadSignature),
        );
        // The same bytes with the responder's own signature are accepted.
        let (initiator, _) = parties.start();
        let honest = parties.reply_with(&hello, &array(EPH_R));
        assert!(initiator
            .on_reply(&honest, &parties.initiator, &VERIFIER)
            .is_ok());
    }

    #[test]
    fn a_finish_signed_by_another_key_is_refused() {
        let parties = Parties::vector();
        let honest = parties.run();
        let hello = Hello::decode(&honest.hello).expect("decodes");
        let input = reference_signature_input(&reference_transcript(&hello, &array(EPH_R)), 0x00);

        let (responder, _) = parties.answer(&honest.hello).expect("answered");
        let forged = sign64(&Ed25519Signer::from_seed(&[3; 32]), &input);
        assert_eq!(
            responder.on_finish(&forged, &VERIFIER).err(),
            Some(SessionError::BadSignature),
        );
        let (responder, _) = parties.answer(&honest.hello).expect("answered");
        assert!(responder
            .on_finish(&sign64(&parties.initiator, &input), &VERIFIER)
            .is_ok());
    }

    #[test]
    fn an_initiator_identity_that_is_not_a_key_completes_nothing() {
        use ed25519_dalek::Verifier as _;

        let parties = Parties::vector();
        // Under the identity element of the curve as the key, the signature
        // (R, S) with R the identity and S zero satisfies the verification
        // equation for every message. It is the Finish that would complete
        // a handshake in the name of such a key if verification were not
        // strict.
        let mut forged = [0; FINISH_LEN];
        forged[0] = 1;

        // The identity element in its canonical encoding, and the two other
        // encodings the library reads as the same point: `y = p + 1`, and a
        // zero `x` with the sign bit set.
        let identity_encodings = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0100000000000000000000000000000000000000000000000000000000000080",
        ];
        // `y = 2`, which is on no point of the curve.
        let off_curve = "0200000000000000000000000000000000000000000000000000000000000000";

        for (encoding, forgeable) in identity_encodings
            .map(|encoding| (encoding, true))
            .into_iter()
            .chain([(off_curve, false)])
        {
            let not_a_key: [u8; 32] = array(encoding);
            let hello = Hello {
                deployment: parties.deployment,
                initiator: not_a_key,
                responder: parties.responder_id(),
                eph_i: array(EPH_I),
            };
            // Nothing in the bytes of the Hello is refused.
            assert_eq!(
                hello.check_addressed_to(&parties.deployment, &parties.responder_id()),
                Ok(()),
            );

            // The forgery is one: a verifier that is not strict accepts it
            // over this handshake's signature input.
            let input = reference_signature_input(&reference_transcript(&hello, &array(EPH_R)), 0);
            let accepted_when_not_strict = ed25519_dalek::VerifyingKey::from_bytes(&not_a_key)
                .is_ok_and(|key| {
                    key.verify(&input, &ed25519_dalek::Signature::from_bytes(&forged))
                        .is_ok()
                });
            assert_eq!(accepted_when_not_strict, forgeable, "{encoding}");

            for finish in [forged, [0; FINISH_LEN], array(SIG_I)] {
                let (responder, _) = parties
                    .reply(hello.clone(), &parties.responder)
                    .expect("answered");
                assert_eq!(
                    responder.on_finish(&finish, &VERIFIER).err(),
                    Some(SessionError::BadSignature),
                    "{encoding}",
                );
            }
        }
    }

    // ---- ephemeral keys of small order ----

    #[test]
    fn a_small_order_key_gives_no_shared_secret() {
        let keys = small_order_keys();
        assert_eq!(keys.len(), 14);
        for key in &keys {
            for bytes in [array(EPH_I_SECRET), array(EPH_R_SECRET), [0x42; 32]] {
                assert_eq!(
                    secret(bytes).shared_secret(key).err(),
                    Some(SessionError::NonContributory),
                    "{}",
                    hex::encode(key),
                );
            }
        }
    }

    #[test]
    fn a_small_order_key_in_the_reply_is_non_contributory() {
        let parties = Parties::vector();
        let signer = CountingSigner::new(INITIATOR_SEED);
        for key in small_order_keys() {
            // Signed by the responder itself: the signature holds, the key
            // exchange does not, and the initiator signs nothing.
            let (initiator, hello) = parties.start();
            let reply = parties.reply_with(&hello, &key);
            assert_eq!(
                initiator.on_reply(&reply, &signer, &VERIFIER).err(),
                Some(SessionError::NonContributory),
                "{}",
                hex::encode(key),
            );
            // With a signature that does not hold, the signature is what is
            // refused: it is looked at first.
            let (initiator, _) = parties.start();
            let mut unsigned = reply;
            unsigned[95] ^= 1;
            assert_eq!(
                initiator.on_reply(&unsigned, &signer, &VERIFIER).err(),
                Some(SessionError::BadSignature),
            );
        }
        assert_eq!(signer.signed(), 0);
    }

    #[test]
    fn a_small_order_key_in_the_hello_is_non_contributory() {
        let parties = Parties::vector();
        for key in small_order_keys() {
            let hello = Hello {
                deployment: parties.deployment,
                initiator: parties.initiator_id(),
                responder: parties.responder_id(),
                eph_i: key,
            };
            let answer = || {
                parties
                    .answer(&hello.encode())
                    .expect("nothing in the bytes of the hello is refused")
            };
            // A Finish the initiator really signed: the key exchange is
            // what fails.
            let (responder, reply) = answer();
            let eph_r: [u8; 32] = reply[..32].try_into().expect("32 bytes");
            let input = reference_signature_input(&reference_transcript(&hello, &eph_r), 0x00);
            let finish = sign64(&parties.initiator, &input);
            assert_eq!(
                responder.on_finish(&finish, &VERIFIER).err(),
                Some(SessionError::NonContributory),
                "{}",
                hex::encode(key),
            );
            // A Finish that does not verify is refused for that, before any
            // key exchange is looked at.
            let (responder, _) = answer();
            let mut unsigned = finish;
            unsigned[0] ^= 1;
            assert_eq!(
                responder.on_finish(&unsigned, &VERIFIER).err(),
                Some(SessionError::BadSignature),
            );
        }
    }

    // ---- the signer ----

    #[test]
    fn each_side_signs_exactly_once_and_only_after_what_it_checks() {
        let parties = Parties::vector();
        let initiator_signer = CountingSigner::new(INITIATOR_SEED);
        let responder_signer = CountingSigner::new(RESPONDER_SEED);

        let (initiator, hello) = parties.start();
        let decoded = Hello::decode(&hello).expect("decodes");
        let (responder, reply) = parties.reply(decoded, &responder_signer).expect("answered");
        assert_eq!(responder_signer.signed(), 1);

        // A Reply that does not verify gets no signature.
        let mut changed = reply;
        changed[40] ^= 1;
        let (refusing, _) = parties.start();
        assert!(refusing
            .on_reply(&changed, &initiator_signer, &VERIFIER)
            .is_err());
        assert_eq!(initiator_signer.signed(), 0);

        let (finish, _) = initiator
            .on_reply(&reply, &initiator_signer, &VERIFIER)
            .expect("accepted");
        assert_eq!(initiator_signer.signed(), 1);
        assert!(responder.on_finish(&finish, &VERIFIER).is_ok());
        assert_eq!(responder_signer.signed(), 1);
    }

    #[test]
    fn a_signer_with_another_key_signs_nothing() {
        let parties = Parties::vector();
        let honest = parties.run();
        let stranger =
            CountingSigner::new("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");

        // As the responder of a Hello that names another responder.
        let hello = Hello::decode(&honest.hello).expect("decodes");
        assert_eq!(
            parties.reply(hello.clone(), &stranger).err(),
            Some(SessionError::SignerMismatch),
        );
        // The initiator's key is not the responder's either.
        let initiator_key = CountingSigner::new(INITIATOR_SEED);
        assert_eq!(
            parties.reply(hello, &initiator_key).err(),
            Some(SessionError::SignerMismatch),
        );

        // As the initiator of a Hello sent under another identity, with a
        // Reply that would be accepted.
        let (initiator, _) = parties.start();
        assert_eq!(
            initiator
                .on_reply(&honest.reply, &stranger, &VERIFIER)
                .err(),
            Some(SessionError::SignerMismatch),
        );
        let responder_key = CountingSigner::new(RESPONDER_SEED);
        let (initiator, _) = parties.start();
        assert_eq!(
            initiator
                .on_reply(&honest.reply, &responder_key, &VERIFIER)
                .err(),
            Some(SessionError::SignerMismatch),
        );

        // The signer is looked at before the Reply: a Reply that does not
        // verify, and one whose key exchange would be refused, are answered
        // the same way.
        let mut unsigned = honest.reply;
        unsigned[95] ^= 1;
        let small_order = parties.reply_with(&honest.hello, &array(SMALL_ORDER[0]));
        for reply in [unsigned, small_order] {
            let (initiator, _) = parties.start();
            assert_eq!(
                initiator.on_reply(&reply, &stranger, &VERIFIER).err(),
                Some(SessionError::SignerMismatch),
            );
        }

        assert_eq!(stranger.signed(), 0);
        assert_eq!(initiator_key.signed(), 0);
        assert_eq!(responder_key.signed(), 0);
    }

    #[test]
    fn the_responder_signs_no_hello_that_is_not_addressed_to_it() {
        // `Responder::reply` alone, as a caller that skipped
        // `check_addressed_to` would reach it.
        let parties = Parties::vector();
        let signer = CountingSigner::new(RESPONDER_SEED);
        let addressed = Hello::decode(&array(HELLO)).expect("decodes");

        // Another deployment, in its first bit and in its last.
        for bit in [0, DEPLOYMENT_LEN * 8 - 1] {
            let mut elsewhere = addressed.clone();
            flip(&mut elsewhere.deployment, bit);
            assert_eq!(
                parties.reply(elsewhere, &signer).err(),
                Some(SessionError::WrongDeployment),
                "{bit}",
            );
        }
        // The node's own identity as the initiator.
        let from_self = Hello {
            initiator: parties.responder_id(),
            ..addressed.clone()
        };
        assert_eq!(
            parties.reply(from_self.clone(), &signer).err(),
            Some(SessionError::SelfInitiator),
        );
        // Both: the deployment is named, as `check_addressed_to` names it.
        let mut both = from_self;
        both.deployment[13] ^= 0x10;
        assert_eq!(
            parties.reply(both, &signer).err(),
            Some(SessionError::WrongDeployment),
        );
        // Another responder: the signer is not the one named.
        let to_another = Hello {
            responder: parties.initiator_id(),
            initiator: parties.responder_id(),
            ..addressed.clone()
        };
        assert_eq!(
            parties.reply(to_another, &signer).err(),
            Some(SessionError::SignerMismatch),
        );
        assert_eq!(signer.signed(), 0);

        // The Hello that is addressed to it gets its one signature.
        assert!(parties.reply(addressed, &signer).is_ok());
        assert_eq!(signer.signed(), 1);
    }

    #[test]
    fn a_diffie_hellman_value_is_computed_only_for_a_peer_whose_signature_verified() {
        let parties = Parties::vector();
        let start = dh_computed();
        let spent = || dh_computed() - start;

        // The accepting side: none for the Hello, none for a Finish that
        // does not verify, one for the Finish that does.
        let (initiator, hello) = parties.start();
        let (responder, reply) = parties.answer(&hello).expect("answered");
        assert_eq!(spent(), 0);
        let (finish, _) = initiator
            .on_reply(&reply, &parties.initiator, &VERIFIER)
            .expect("accepted");
        assert_eq!(spent(), 1, "the dialling side, for the Reply it accepted");
        let mut unsigned = finish;
        unsigned[0] ^= 1;
        assert!(responder.on_finish(&unsigned, &VERIFIER).is_err());
        assert_eq!(spent(), 1);
        let (responder, _) = parties.answer(&hello).expect("answered");
        assert_eq!(spent(), 1);
        assert!(responder.on_finish(&finish, &VERIFIER).is_ok());
        assert_eq!(spent(), 2);

        // The dialling side: none for a Reply that does not verify, and none
        // where its own signer is not the identity it dialled as.
        let mut unsigned = reply;
        unsigned[40] ^= 1;
        let (initiator, _) = parties.start();
        assert!(initiator
            .on_reply(&unsigned, &parties.initiator, &VERIFIER)
            .is_err());
        let (initiator, _) = parties.start();
        assert!(initiator
            .on_reply(&reply, &parties.responder, &VERIFIER)
            .is_err());
        assert_eq!(spent(), 2);

        // One is spent where the signature holds and the key exchange is
        // refused: the value has to be computed to be found all-zero.
        let (initiator, hello) = parties.start();
        let small_order = parties.reply_with(&hello, &array(SMALL_ORDER[0]));
        assert_eq!(
            initiator
                .on_reply(&small_order, &parties.initiator, &VERIFIER)
                .err(),
            Some(SessionError::NonContributory),
        );
        assert_eq!(spent(), 3);
    }

    #[test]
    fn the_mock_signer_cannot_drive_a_session() {
        let parties = Parties::vector();
        let honest = parties.run();
        let scheme = MockCryptoScheme::with_seed([0; 32]);
        let mock = scheme.signer(scheme.keypair_from_alias("node-a").private);

        let hello = Hello::decode(&honest.hello).expect("decodes");
        assert_eq!(
            parties.reply(hello, &mock).err(),
            Some(SessionError::SignerMismatch),
        );
        let (initiator, _) = parties.start();
        assert_eq!(
            initiator.on_reply(&honest.reply, &mock, &VERIFIER).err(),
            Some(SessionError::SignerMismatch),
        );
    }

    #[test]
    fn a_signature_that_is_not_64_bytes_is_the_signers_fault() {
        let parties = Parties::vector();
        let honest = parties.run();
        for len in [0, 63, 65] {
            let responder = OddSigner {
                inner: Ed25519Signer::from_seed(&array(RESPONDER_SEED)),
                len,
            };
            let hello = Hello::decode(&honest.hello).expect("decodes");
            assert_eq!(
                parties.reply(hello, &responder).err(),
                Some(SessionError::BadSignerOutput),
                "{len}",
            );

            let initiator_signer = OddSigner {
                inner: Ed25519Signer::from_seed(&array(INITIATOR_SEED)),
                len,
            };
            let (initiator, _) = parties.start();
            assert_eq!(
                initiator
                    .on_reply(&honest.reply, &initiator_signer, &VERIFIER)
                    .err(),
                Some(SessionError::BadSignerOutput),
                "{len}",
            );
        }
    }

    // ---- keys ----

    /// Fails to compile if the keys of a session are not overwritten when
    /// the value is dropped.
    #[test]
    fn the_session_keys_are_overwritten_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SessionKeys>();
    }

    #[test]
    fn overwriting_the_session_keys_clears_both_and_keeps_the_session_id() {
        // What is overwritten on drop is every field that is not marked as
        // skipped, and the same marks decide what `zeroize` overwrites.
        let mut keys = Parties::vector().run().initiator;
        assert_eq!(keys.send, array::<32>(K_I2R));
        assert_eq!(keys.recv, array::<32>(K_R2I));
        keys.zeroize();
        assert_eq!(keys.send, [0; 32]);
        assert_eq!(keys.recv, [0; 32]);
        assert_eq!(keys.session_id, array::<16>(SESSION_ID));
    }

    #[test]
    fn the_keys_are_not_printed() {
        let run = Parties::vector().run();
        let printed = format!("{:?}", run.initiator);
        assert_eq!(printed, format!("SessionKeys({SESSION_ID})"));
        assert!(!printed.contains(K_I2R) && !printed.contains(K_R2I));
    }

    #[test]
    fn a_fresh_ephemeral_key_on_either_side_gives_other_keys_and_another_session_id() {
        let base = Parties::vector().run();
        let mut other_i = Parties::vector();
        other_i.eph_i = [0x42; 32];
        let mut other_r = Parties::vector();
        other_r.eph_r = [0x42; 32];
        for other in [other_i.run(), other_r.run()] {
            assert_ne!(other.initiator.send, base.initiator.send);
            assert_ne!(other.initiator.recv, base.initiator.recv);
            assert_ne!(other.initiator.session_id, base.initiator.session_id);
        }
    }

    // ---- simultaneous sessions ----

    #[test]
    fn the_smaller_key_keeps_the_session_it_opened() {
        let (i, r): ([u8; 32], [u8; 32]) = (array(INITIATOR_ID), array(RESPONDER_ID));
        // 3d.. is smaller than d7..: the vector's responder keeps the session
        // it opened, and the vector's initiator keeps that same session.
        assert_eq!(resolve_collision(&r, &i), Collision::KeepOutbound);
        assert_eq!(resolve_collision(&i, &r), Collision::KeepInbound);

        // The order is that of the raw bytes from the first: a key that is
        // smaller in its first byte is the smaller whatever follows.
        let mut low = [0xff; 32];
        low[0] = 0x00;
        let mut high = [0x00; 32];
        high[0] = 0x01;
        assert_eq!(resolve_collision(&low, &high), Collision::KeepOutbound);
        assert_eq!(resolve_collision(&high, &low), Collision::KeepInbound);
        // And the last byte decides between keys equal up to it.
        let mut next = [0x07; 32];
        next[31] = 0x08;
        assert_eq!(
            resolve_collision(&[0x07; 32], &next),
            Collision::KeepOutbound
        );
        assert_eq!(
            resolve_collision(&next, &[0x07; 32]),
            Collision::KeepInbound
        );
    }

    // ---- properties ----

    proptest! {
        #[test]
        fn a_hello_round_trips_and_has_its_fields_where_the_layout_puts_them(hello in any_hello()) {
            let bytes = hello.encode();
            prop_assert_eq!(&bytes[..4], b"PSUB");
            prop_assert_eq!(bytes[4], 1);
            prop_assert_eq!(&bytes[5..33], &hello.deployment);
            prop_assert_eq!(&bytes[33..65], &hello.initiator);
            prop_assert_eq!(&bytes[65..97], &hello.responder);
            prop_assert_eq!(&bytes[97..], &hello.eph_i);
            prop_assert_eq!(Hello::decode(&bytes), Ok(hello));
        }

        #[test]
        fn any_other_magic_is_refused_whatever_follows(
            hello in any_hello(),
            magic in any::<[u8; 4]>(),
            version in any::<u8>(),
        ) {
            prop_assume!(magic != MAGIC);
            let mut bytes = hello.encode();
            bytes[..4].copy_from_slice(&magic);
            bytes[4] = version;
            prop_assert_eq!(Hello::decode(&bytes), Err(SessionError::BadMagic));
        }

        #[test]
        fn arbitrary_bytes_are_a_hello_iff_they_begin_with_the_magic_and_the_version(
            bytes in prop::collection::vec(any::<u8>(), HELLO_LEN),
            with_magic in any::<bool>(),
            with_version in any::<bool>(),
        ) {
            let mut bytes: [u8; HELLO_LEN] = bytes.try_into().expect("129 bytes");
            if with_magic {
                bytes[..4].copy_from_slice(b"PSUB");
            }
            if with_version {
                bytes[4] = 1;
            }
            match Hello::decode(&bytes) {
                // Whatever decodes is those bytes and no others.
                Ok(hello) => prop_assert_eq!(hello.encode(), bytes),
                Err(SessionError::BadMagic) => prop_assert_ne!(&bytes[..4], b"PSUB"),
                Err(SessionError::UnsupportedVersion(version)) => {
                    prop_assert_eq!(&bytes[..4], b"PSUB");
                    prop_assert_eq!(version, bytes[4]);
                    prop_assert_ne!(version, 1);
                }
                Err(other) => prop_assert!(false, "{other:?}"),
            }
        }

        #[test]
        fn arbitrary_bytes_complete_no_handshake(
            reply in prop::collection::vec(any::<u8>(), REPLY_LEN),
            finish in prop::collection::vec(any::<u8>(), FINISH_LEN),
        ) {
            let parties = Parties::vector();
            let reply: [u8; REPLY_LEN] = reply.try_into().expect("96 bytes");
            let finish: [u8; FINISH_LEN] = finish.try_into().expect("64 bytes");
            let (initiator, hello) = parties.start();
            prop_assert_eq!(
                initiator.on_reply(&reply, &parties.initiator, &VERIFIER).err(),
                Some(SessionError::BadSignature)
            );
            let (responder, _) = parties.answer(&hello).expect("answered");
            prop_assert_eq!(
                responder.on_finish(&finish, &VERIFIER).err(),
                Some(SessionError::BadSignature)
            );
        }

        #[test]
        fn a_hello_is_addressed_to_a_node_iff_all_three_comparisons_hold(
            hello in any_hello(),
            other_deployment in any::<[u8; DEPLOYMENT_LEN]>(),
            other_id in any::<[u8; 32]>(),
            same_deployment in any::<bool>(),
            to_responder in any::<bool>(),
            from_self in any::<bool>(),
        ) {
            prop_assume!(other_deployment != hello.deployment);
            prop_assume!(other_id != hello.responder && other_id != hello.initiator);
            prop_assume!(hello.initiator != hello.responder);
            let deployment = if same_deployment { hello.deployment } else { other_deployment };
            // The node is the responder named, or the initiator named, or a
            // third party; with `from_self` the Hello claims the node's own
            // identity on both sides.
            let mut hello = hello;
            let self_id = if to_responder { hello.responder } else { other_id };
            if from_self {
                hello.initiator = self_id;
            }
            let expected = if !same_deployment {
                Err(SessionError::WrongDeployment)
            } else if !to_responder {
                Err(SessionError::WrongResponder)
            } else if from_self {
                Err(SessionError::SelfInitiator)
            } else {
                Ok(())
            };
            prop_assert_eq!(hello.check_addressed_to(&deployment, &self_id), expected);
        }

        #[test]
        fn the_transcript_and_the_signature_inputs_are_the_designs(
            hello in any_hello(),
            eph_r in any::<[u8; EPHEMERAL_LEN]>(),
        ) {
            let t = transcript(&hello, &eph_r);
            prop_assert_eq!(t.len(), 176);
            prop_assert_eq!(&t, &reference_transcript(&hello, &eph_r));
            let for_initiator = signature_preimage(&t, Role::Initiator);
            let for_responder = signature_preimage(&t, Role::Responder);
            prop_assert_eq!(for_initiator.len(), 198);
            prop_assert_eq!(&for_initiator, &reference_signature_input(&t, 0x00));
            prop_assert_eq!(&for_responder, &reference_signature_input(&t, 0x01));
        }

        #[test]
        fn two_parties_derive_mirrored_keys(
            seeds in any_seeds(),
            first in prop::collection::vec(any::<u8>(), 1..=64),
            second in prop::collection::vec(any::<u8>(), 1..=64),
        ) {
            let parties = seeds.parties();
            let run = parties.run();
            prop_assert_eq!(run.initiator.send, run.responder.recv);
            prop_assert_eq!(run.initiator.recv, run.responder.send);
            prop_assert_ne!(run.initiator.send, run.initiator.recv);
            prop_assert_eq!(run.initiator.session_id, run.responder.session_id);

            // The messages and the keys are the design's, from the secrets.
            let hello = Hello::decode(&run.hello).expect("decodes");
            prop_assert_eq!(hello.deployment, parties.deployment);
            prop_assert_eq!(hello.initiator, parties.initiator_id());
            prop_assert_eq!(hello.responder, parties.responder_id());
            let eph_r: [u8; 32] = run.reply[..32].try_into().expect("32 bytes");
            let t = reference_transcript(&hello, &eph_r);
            let dh = x25519_dalek::StaticSecret::from(parties.eph_i)
                .diffie_hellman(&x25519_dalek::PublicKey::from(eph_r));
            prop_assert_eq!(run.initiator.send, reference_key(dh.as_bytes(), &t, 0x00));
            prop_assert_eq!(run.initiator.recv, reference_key(dh.as_bytes(), &t, 0x01));
            prop_assert_eq!(run.initiator.session_id, reference_session_id(&t));
            prop_assert_eq!(
                &run.reply[32..],
                &sign64(&parties.responder, &reference_signature_input(&t, 0x01))[..]
            );
            prop_assert_eq!(
                &run.finish[..],
                &sign64(&parties.initiator, &reference_signature_input(&t, 0x00))[..]
            );

            // What one side seals the other opens, in each direction, and
            // neither opens its own.
            let mut out = Vec::new();
            Sealer::new(run.initiator.send, CAP).seal(&first, &mut out).expect("seals");
            let (header, rest) = out.split_first_chunk::<4>().expect("a frame");
            prop_assert_eq!(Opener::new(run.responder.recv, CAP).open(*header, rest), Ok(&first[..]));
            prop_assert!(Opener::new(run.initiator.recv, CAP).open(*header, rest).is_err());

            let mut back = Vec::new();
            Sealer::new(run.responder.send, CAP).seal(&second, &mut back).expect("seals");
            let (header, rest) = back.split_first_chunk::<4>().expect("a frame");
            prop_assert_eq!(Opener::new(run.initiator.recv, CAP).open(*header, rest), Ok(&second[..]));
            prop_assert!(Opener::new(run.responder.recv, CAP).open(*header, rest).is_err());
        }

        #[test]
        fn a_changed_byte_in_any_message_fails(
            seeds in any_seeds(),
            message in 0..3_u8,
            at in any::<Index>(),
            change in 1..=u8::MAX,
        ) {
            let parties = seeds.parties();
            let honest = parties.run();
            match message {
                0 => {
                    let mut hello = honest.hello;
                    hello[at.index(HELLO_LEN)] ^= change;
                    // Refused by the responder, or answered over a transcript
                    // the initiator does not share.
                    if let Ok((responder, reply)) = parties.answer(&hello) {
                        let (initiator, _) = parties.start();
                        prop_assert_eq!(
                            initiator.on_reply(&reply, &parties.initiator, &VERIFIER).err(),
                            Some(SessionError::BadSignature)
                        );
                        prop_assert_eq!(
                            responder.on_finish(&honest.finish, &VERIFIER).err(),
                            Some(SessionError::BadSignature)
                        );
                    }
                }
                1 => {
                    let mut reply = honest.reply;
                    reply[at.index(REPLY_LEN)] ^= change;
                    let (initiator, _) = parties.start();
                    prop_assert_eq!(
                        initiator.on_reply(&reply, &parties.initiator, &VERIFIER).err(),
                        Some(SessionError::BadSignature)
                    );
                }
                _ => {
                    let mut finish = honest.finish;
                    finish[at.index(FINISH_LEN)] ^= change;
                    let (responder, _) = parties.answer(&honest.hello).expect("answered");
                    prop_assert_eq!(
                        responder.on_finish(&finish, &VERIFIER).err(),
                        Some(SessionError::BadSignature)
                    );
                }
            }
        }

        #[test]
        fn both_sides_of_a_collision_keep_the_same_session(
            a in any::<[u8; 32]>(),
            b in any::<[u8; 32]>(),
        ) {
            prop_assume!(a != b);
            let (at_a, at_b) = (resolve_collision(&a, &b), resolve_collision(&b, &a));
            // One keeps what it opened, the other what it accepted: the same
            // connection. It is the one the smaller key opened.
            prop_assert_ne!(at_a, at_b);
            let expected = if a < b { Collision::KeepOutbound } else { Collision::KeepInbound };
            prop_assert_eq!(at_a, expected);
        }
    }
}
