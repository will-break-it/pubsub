//! What bounds the sessions a node holds and what a peer may make it do:
//! who is answered at all, how many handshakes and sessions there are and
//! which give way when there are too many, what a peer may send in a given
//! time, how a silent peer is noticed, and how long the node waits before
//! it dials again a peer it did not reach.
//!
//! Each bound is tried at its value and one past it. As everywhere in
//! these tests the clock is the runtime's and stands still unless a test
//! waits on it.

use super::*;

// --- Who is answered ---------------------------------------------------

// A registered peer with which a session has no use to the node is not
// answered: not a byte, no session, and the handshake is counted as one
// that failed. The node's answer is asked each time: once a session with
// the same peer has a use, its next Hello is answered.
#[tokio::test(start_paused = true)]
async fn a_registered_but_inadmissible_peer_is_refused() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    world.registry.set(3, Vec::new());
    let answers = Answers::admitting([2]);
    a.answers(&answers);

    let (_, stranger) = hello(3, 1);
    assert_eq!(answer_to(&world, &stranger).await, Vec::<u8>::new());
    assert_eq!(a.stats().handshakes_failed_inbound, 1);
    assert_eq!(a.stats().sessions_established, 0);
    assert!(a.connected().is_empty());

    // The peer a session has a use with is answered.
    let _session = world.session_as(2, 1).await;
    assert_eq!(a.connected(), [identity(2)]);

    answers.admit(3);
    let _session = world.session_as(3, 1).await;
    assert_eq!(a.connected().len(), 2);
    assert_eq!(a.stats().handshakes_failed_inbound, 1);
}

// Before the node has given its answers, as while it starts, registration
// is all that is asked of a peer.
#[tokio::test(start_paused = true)]
async fn before_the_node_gives_its_answers_a_registered_peer_is_answered() {
    let world = World::new();
    let a = world.start(1);
    world.registry.set(2, Vec::new());
    let _session = world.session_as(2, 1).await;
    assert_eq!(a.connected(), [identity(2)]);
}
