//! Both ends of a session that ends, in the CIP profile, through `apply`.
//!
//! [`super::cip_session_loss`] shows what one node does when its network
//! says that the session with a peer ended. Here are two nodes and the
//! network between them, and the question is the one the other file cannot
//! ask: whatever the network does to their sessions, do the two come to
//! hold the same links with each other?
//!
//! The network is a model of the TCP network's rules, small enough to run
//! every order of events in:
//!
//! - an end holds at most one session with its peer, and only that
//!   session delivers to it;
//! - a message sent with no session held starts a dial and waits for it;
//! - a handshake completes at the end that dialled first and then at the
//!   other, and where it meets a session already held, one of the two
//!   goes, by the transport's own rule
//!   ([`keeps_new`](crate::network::tcp::manager::keeps_new)): the new one
//!   stays when both were opened from the same side, and otherwise the one
//!   the smaller key opened;
//! - the messages that waited unwritten on a session another one replaced
//!   are written on that one; what was written and not read is lost;
//! - an end is told that a session ended, after everything the session
//!   delivered and before anything a later one delivers, **for every
//!   session it held**: one whose connection died or that the peer closed,
//!   and one that another session took the place of. A session it never
//!   held, one it refused when it was authenticated, is not mentioned.
//!
//! The last rule is the one the tests are about. The design had the word
//! said only when no other session took the place of the one that ended
//! ([`Rule::OnlyTheLastSession`]); the two cases at the end of this file
//! are the ones in which that leaves a link one end holds and the other
//! does not, for the rest of the epoch.
//!
//! The nodes are on two topics, and on each topic each of them selects the
//! other or does not. They hold no admission budget, so every request is
//! granted. When the network has come to rest and the dial passes of the
//! epoch have been made, the two must hold a link on a topic, each in both
//! directions, exactly when one of them selected the other there.

use std::collections::VecDeque;
use std::sync::Mutex;

use proptest::prelude::*;

use super::super::*;
use super::cip_link::{id, member, shared_verifier, topic_t};
use super::*;
use crate::network::tcp::manager::keeps_new;
use crate::network::tcp::session::resolve_collision;

/// The second topic.
fn topic_u() -> TopicId {
    cip_topic(0x78)
}

/// The topics on which a node selects its peer, which a test may change.
type Picks = Arc<Mutex<BTreeSet<TopicId>>>;

/// A selection that picks every other member of the topics it was told.
struct PicksOn(Picks);

impl ConnectionStrategy for PicksOn {
    fn expected_links(&self, view: &NodeView<'_>) -> BTreeSet<(PeerId, TopicId)> {
        let picks = self.0.lock().expect("not poisoned");
        view.subscriptions
            .iter()
            .filter(|topic| picks.contains(*topic))
            .flat_map(|topic| {
                view.candidates_for(topic)
                    .map(move |peer| (peer.clone(), topic.clone()))
            })
            .collect()
    }
}

/// When an end is told that a session it held ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    /// Whenever a session it held stops being held: the rule of the TCP
    /// network.
    EverySessionHeld,
    /// Only when no other session took its place: the rule the design
    /// had.
    OnlyTheLastSession,
}

/// What an end finds in its mailbox.
enum Item {
    Frame(Message),
    Ended,
}

/// One connection between the two ends.
struct Session {
    /// The end that opened it.
    dialler: usize,
    /// Whether the handshake completed at each end.
    authenticated: [bool; 2],
    /// Whether each end is done with it: it gave the session up, refused
    /// it, or saw it end.
    closed: [bool; 2],
    /// What each end wrote that the other has not read.
    wire: [VecDeque<Message>; 2],
    /// Whether the connection is dead: nothing written on it arrives.
    dead: bool,
}

/// One node and its end of the network.
struct End {
    state: NodeState,
    key: [u8; 32],
    picks: Picks,
    /// The slot of the node's clock.
    slot: u64,
    mailbox: VecDeque<Item>,
    /// The session the end holds.
    held: Option<usize>,
    /// The messages that wait to be written on it.
    queue: VecDeque<Message>,
    /// The end's dial under way, and the messages that wait for it.
    dial: Option<usize>,
    waiting: VecDeque<Message>,
}

/// Two nodes and the network between them. End 0 is the node with the
/// smaller key.
struct Pair {
    ends: [End; 2],
    sessions: Vec<Session>,
    rule: Rule,
}

/// The two nodes' numbers, the one with the smaller key first.
fn numbers() -> [u16; 2] {
    let key = |n: u16| *id(n).ed25519_bytes().expect("an Ed25519 key");
    if key(1) < key(2) {
        [1, 2]
    } else {
        [2, 1]
    }
}

/// How many slots lie between two dial passes of the nodes here, once the
/// first retries of an epoch are made: few, so that a test reaches the
/// passes that follow whatever it did to the sessions.
const REDIAL_SLOTS: u64 = 2;

/// The slot up to which the steps a property draws may move a clock.
const LAST_DRAWN_SLOT: u64 = 40;

/// The slot up to which a test runs the clocks in the end: within the
/// fixtures' first epoch, and dial passes beyond the last drawn slot.
const LAST_SLOT: u64 = 64;

impl Pair {
    /// Two nodes that have installed epoch zero, each selecting the other
    /// on the topics given, with nothing sent yet: what each asks in its
    /// first dial pass has started its dial.
    fn new(rule: Rule, picks: [&[TopicId]; 2]) -> Self {
        let numbers = numbers();
        let ends = [0, 1].map(|i| {
            let n = numbers[i];
            let chosen: Picks = Arc::new(Mutex::new(picks[i].iter().cloned().collect()));
            let accept = UnifiedAcceptance::new(id(n)).with_symmetric(true);
            let strategies = NodeStrategies::relay_only(
                Arc::new(PicksOn(Arc::clone(&chosen))),
                Arc::new(accept),
            )
            .with_symmetric_edges(true);
            let parts = CipParts {
                epoch: EpochConfig {
                    redial_interval_slots: REDIAL_SLOTS,
                    ..EpochConfig::default()
                },
                ..cip_parts(RecoveryConfig::default())
            };
            // The signer and the verifier that remember: the two nodes
            // sign and verify the same few messages in every case.
            let signer: Arc<dyn Signer> = Arc::clone(&member(n).signer) as Arc<dyn Signer>;
            End {
                state: cip_state_of(shared_verifier(), signer, strategies, parts),
                key: *id(n).ed25519_bytes().expect("an Ed25519 key"),
                picks: chosen,
                slot: 0,
                mailbox: VecDeque::new(),
                held: None,
                queue: VecDeque::new(),
                dial: None,
                waiting: VecDeque::new(),
            }
        });
        let mut pair = Self {
            ends,
            sessions: Vec::new(),
            rule,
        };
        for i in [0, 1] {
            let both = || cip_active([topic_t(), topic_u()]);
            let snapshot = cip_snapshot(
                numbers.map(|n| (id(n), both())),
                [(topic_t(), cip_open_topic()), (topic_u(), cip_open_topic())],
            );
            let effects = cip_install(&mut pair.ends[i].state, 0, snapshot);
            pair.run(i, effects);
        }
        pair
    }

    fn peer_of(&self, i: usize) -> PeerId {
        self.ends[1 - i].state.self_id.clone()
    }

    /// Does what the node at end `i` asked: its sends go to the network.
    /// Two honest nodes report nothing of each other.
    fn run(&mut self, i: usize, effects: Vec<Effect>) {
        for effect in effects {
            assert!(
                !effect.is_handshake_violation(),
                "an honest peer was reported"
            );
            if let Effect::Send { to, message } = effect {
                assert_eq!(to, self.peer_of(i), "there is nobody else");
                self.send(i, message);
            }
        }
    }

    /// The send path: to the session held, or to wait for a dial, which is
    /// started if none is under way.
    fn send(&mut self, i: usize, message: Message) {
        let end = &mut self.ends[i];
        if end.held.is_some() {
            end.queue.push_back(message);
            return;
        }
        end.waiting.push_back(message);
        if end.dial.is_none() {
            end.dial = Some(self.sessions.len());
            self.sessions.push(Session {
                dialler: i,
                authenticated: [false; 2],
                closed: [false; 2],
                wire: [VecDeque::new(), VecDeque::new()],
                dead: false,
            });
        }
    }

    /// The clock of end `i` moves one slot.
    fn tick(&mut self, i: usize) {
        let end = &mut self.ends[i];
        end.slot += 1;
        let effects = apply(&mut end.state, tick(end.slot));
        self.run(i, effects);
    }

    /// The node at end `i` applies the next thing in its mailbox.
    fn apply_next(&mut self, i: usize) -> bool {
        let from = self.peer_of(i);
        let end = &mut self.ends[i];
        let Some(item) = end.mailbox.pop_front() else {
            return false;
        };
        let event = match item {
            Item::Frame(message) => Event::MessageReceived { from, message },
            Item::Ended => Event::PeerDisconnected { peer: from },
        };
        let effects = apply(&mut end.state, event);
        self.run(i, effects);
        true
    }

    /// The handshake of session `s` completes at end `i`: at the end that
    /// dialled first. `false` when it cannot.
    fn authenticate(&mut self, s: usize, i: usize) -> bool {
        let session = &self.sessions[s];
        let dialled = session.dialler == i;
        if session.authenticated[i] || session.closed[i] || session.dead {
            return false;
        }
        if !dialled && !session.authenticated[session.dialler] {
            return false;
        }
        self.sessions[s].authenticated[i] = true;
        let peer_key = self.ends[1 - i].key;
        let held = self.ends[i].held;
        let end = &mut self.ends[i];
        if dialled {
            end.dial = None;
        }
        let stays = match held {
            None => true,
            Some(old) => {
                let collision = resolve_collision(&end.key, &peer_key);
                let held_dialled = self.sessions[old].dialler == i;
                let stays = keeps_new(collision, held_dialled, dialled);
                if stays {
                    self.sessions[old].closed[i] = true;
                    if self.rule == Rule::EverySessionHeld {
                        end.mailbox.push_back(Item::Ended);
                    }
                }
                stays
            }
        };
        if stays {
            end.held = Some(s);
        } else {
            self.sessions[s].closed[i] = true;
        }
        // What waited for a dial is the held session's to write, behind
        // what already waits on it.
        let waited: Vec<Message> = end.waiting.drain(..).collect();
        end.queue.extend(waited);
        true
    }

    /// End `i` writes the next message that waits on the session it holds.
    fn write(&mut self, i: usize) -> bool {
        let end = &mut self.ends[i];
        let (Some(s), Some(message)) = (end.held, end.queue.pop_front()) else {
            return false;
        };
        let session = &mut self.sessions[s];
        if !session.dead {
            session.wire[i].push_back(message);
        }
        true
    }

    /// End `i` reads the next message its peer wrote on session `s`, and
    /// delivers it if `s` is the session it holds.
    fn read(&mut self, s: usize, i: usize) -> bool {
        let session = &mut self.sessions[s];
        let Some(message) = session.wire[1 - i].pop_front() else {
            return false;
        };
        let end = &mut self.ends[i];
        if end.held == Some(s) {
            end.mailbox.push_back(Item::Frame(message));
        }
        true
    }

    /// The connection of session `s` dies. Each end notices by itself.
    fn kill(&mut self, s: usize) -> bool {
        let session = &mut self.sessions[s];
        if session.dead || session.closed == [true; 2] {
            return false;
        }
        session.dead = true;
        session.wire = [VecDeque::new(), VecDeque::new()];
        true
    }

    /// End `i` sees session `s` end: its connection is dead, or the peer
    /// is done with it and everything the peer wrote before has been read.
    fn notice(&mut self, s: usize, i: usize) -> bool {
        let session = &mut self.sessions[s];
        if session.closed[i] {
            return false;
        }
        let peer_is_done = session.closed[1 - i] && session.wire[1 - i].is_empty();
        if !(session.dead || peer_is_done) {
            return false;
        }
        session.closed[i] = true;
        let end = &mut self.ends[i];
        if end.dial == Some(s) {
            // The dial failed: what waited for it is dropped.
            end.dial = None;
            end.waiting.clear();
        }
        if end.held == Some(s) {
            end.held = None;
            end.queue.clear();
            end.mailbox.push_back(Item::Ended);
        }
        true
    }

    /// Everything that can happen without the clocks happens, in the order
    /// of the sessions and with end `first` ahead of the other, until
    /// nothing is left to: handshakes complete, messages are written,
    /// read and applied, and every end of a session is noticed.
    fn come_to_rest(&mut self, first: usize) {
        let ends = [first, 1 - first];
        for _ in 0..10_000 {
            let mut moved = false;
            for s in 0..self.sessions.len() {
                let dialler = self.sessions[s].dialler;
                moved |= self.authenticate(s, dialler);
                moved |= self.authenticate(s, 1 - dialler);
            }
            for i in ends {
                while self.write(i) {
                    moved = true;
                }
            }
            for s in 0..self.sessions.len() {
                for i in ends {
                    while self.read(s, i) {
                        moved = true;
                    }
                    moved |= self.notice(s, i);
                }
            }
            for i in ends {
                while self.apply_next(i) {
                    moved = true;
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the two nodes never come to rest");
    }

    /// The rest of the epoch: the network comes to rest, and both clocks
    /// run to the last slot with the network coming to rest after each.
    fn finish(&mut self) {
        self.come_to_rest(0);
        while self.ends.iter().any(|end| end.slot < LAST_SLOT) {
            for i in [0, 1] {
                if self.ends[i].slot < LAST_SLOT {
                    self.tick(i);
                }
            }
            self.come_to_rest(0);
        }
    }

    /// The clock of end `i` runs to `slot`.
    fn tick_to(&mut self, i: usize, slot: u64) {
        while self.ends[i].slot < slot {
            self.tick(i);
        }
    }

    /// What end `i` holds with its peer on `topic`: the state of the link
    /// it receives over, and whether it holds the one it sends over.
    fn link(&self, i: usize, topic: &TopicId) -> (Option<LinkState>, bool) {
        let key = LinkKey::new(topic.clone(), self.peer_of(i), LinkKind::Relay);
        let state = &self.ends[i].state;
        (
            state.upstream.get(&key).copied(),
            state.downstream.contains_key(&key),
        )
    }

    /// Whether the two ends hold the link on `topic`, each in both
    /// directions (`Some(true)`), or neither holds anything of it
    /// (`Some(false)`). `None` when they differ, or one holds half.
    fn linked(&self, topic: &TopicId) -> Option<bool> {
        let held = (Some(LinkState::Active), true);
        match [self.link(0, topic), self.link(1, topic)] {
            [a, b] if a == held && b == held => Some(true),
            [(None, false), (None, false)] => Some(false),
            _ => None,
        }
    }

    /// The network at rest: nothing in flight, and the two ends hold the
    /// same session, or none.
    fn assert_at_rest(&self) {
        for end in &self.ends {
            assert!(end.mailbox.is_empty() && end.queue.is_empty());
            assert!(end.dial.is_none() && end.waiting.is_empty());
        }
        assert_eq!(self.ends[0].held, self.ends[1].held, "one session, or none");
    }
}

/// What a property has the network, or a node, do next. `at` picks an
/// end, and `which` a session among the latest.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// The clock of an end moves by so many slots.
    Tick { at: usize, by: u64 },
    /// A node applies the next thing in its mailbox.
    Apply { at: usize },
    /// An end writes the next message that waits.
    Write { at: usize },
    /// An end reads the next message its peer wrote on a session.
    Read { at: usize, which: usize },
    /// A handshake completes at an end.
    Authenticate { at: usize, which: usize },
    /// A handshake completes at both ends.
    Complete { which: usize },
    /// An end sees a session end.
    Notice { at: usize, which: usize },
    /// A connection dies, and neither end has noticed.
    Kill { which: usize },
    /// The connection of the newest session dies and one end notices: its
    /// node is told, and applies everything in its mailbox.
    DiesAt { at: usize },
    /// Everything that can happen without the clocks does.
    Rest { first: usize },
    /// A node selects its peer on one more topic.
    Select { at: usize, bit: u8 },
}

fn step() -> impl Strategy<Value = Step> {
    let at = || 0..2usize;
    let which = || 0..3usize;
    prop_oneof![
        3 => (at(), 1..=4u64).prop_map(|(at, by)| Step::Tick { at, by }),
        3 => at().prop_map(|at| Step::Apply { at }),
        3 => at().prop_map(|at| Step::Write { at }),
        3 => (at(), which()).prop_map(|(at, which)| Step::Read { at, which }),
        3 => (at(), which()).prop_map(|(at, which)| Step::Authenticate { at, which }),
        2 => which().prop_map(|which| Step::Complete { which }),
        2 => (at(), which()).prop_map(|(at, which)| Step::Notice { at, which }),
        1 => which().prop_map(|which| Step::Kill { which }),
        2 => at().prop_map(|at| Step::DiesAt { at }),
        3 => at().prop_map(|first| Step::Rest { first }),
        1 => (at(), 1..=2u8).prop_map(|(at, bit)| Step::Select { at, bit }),
    ]
}

impl Pair {
    /// The `which`-th of the latest sessions, counted from the newest:
    /// the old ones are over.
    fn session(&self, which: usize) -> Option<usize> {
        self.sessions.len().checked_sub(which + 1)
    }

    /// Takes one step. A step that cannot be taken as things are is
    /// passed over.
    fn take(&mut self, step: Step) {
        match step {
            Step::Tick { at, by } => {
                let to = (self.ends[at].slot + by).min(LAST_DRAWN_SLOT);
                self.tick_to(at, to);
            }
            Step::Apply { at } => {
                self.apply_next(at);
            }
            Step::Write { at } => {
                self.write(at);
            }
            Step::Read { at, which } => {
                if let Some(s) = self.session(which) {
                    self.read(s, at);
                }
            }
            Step::Authenticate { at, which } => {
                if let Some(s) = self.session(which) {
                    self.authenticate(s, at);
                }
            }
            Step::Complete { which } => {
                if let Some(s) = self.session(which) {
                    let dialler = self.sessions[s].dialler;
                    self.authenticate(s, dialler);
                    self.authenticate(s, 1 - dialler);
                }
            }
            Step::Notice { at, which } => {
                if let Some(s) = self.session(which) {
                    self.notice(s, at);
                }
            }
            Step::Kill { which } => {
                if let Some(s) = self.session(which) {
                    self.kill(s);
                }
            }
            Step::DiesAt { at } => {
                if let Some(s) = self.session(0) {
                    self.kill(s);
                    self.notice(s, at);
                    while self.apply_next(at) {}
                }
            }
            Step::Rest { first } => self.come_to_rest(first),
            Step::Select { at, bit } => {
                let mut picks = self.ends[at].picks.lock().expect("not poisoned");
                picks.extend(topics(bit));
            }
        }
    }

    /// The topics each end selects its peer on, as the bits of
    /// [`topics`].
    fn selections(&self) -> [u8; 2] {
        [0, 1].map(|i| {
            let picks = self.ends[i].picks.lock().expect("not poisoned");
            u8::from(picks.contains(&topic_t())) | (u8::from(picks.contains(&topic_u())) << 1)
        })
    }
}

/// The topics among the two that `bits` names.
fn topics(bits: u8) -> Vec<TopicId> {
    let mut topics = Vec::new();
    if bits & 1 != 0 {
        topics.push(topic_t());
    }
    if bits & 2 != 0 {
        topics.push(topic_u());
    }
    topics
}

/// The two ends hold, on each topic, the link in both directions when one
/// of them selected the other there, and nothing of it when neither did.
fn assert_links_as_selected(pair: &Pair, picks: [u8; 2]) {
    pair.assert_at_rest();
    for (bit, topic) in [(1, topic_t()), (2, topic_u())] {
        let selected = (picks[0] | picks[1]) & bit != 0;
        assert_eq!(
            pair.linked(&topic),
            Some(selected),
            "topic {bit}: {:?} at the smaller key, {:?} at the larger",
            pair.link(0, &topic),
            pair.link(1, &topic),
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    // Whatever the network does to the sessions of two nodes, and in
    // whatever order each end sees it (handshakes that cross, connections
    // that die at one end before the other notices, messages written and
    // never read, a session replaced while its messages wait), the two
    // come to hold the same links once the network is at rest and the
    // epoch's dial passes are made: every link one of them selected, in
    // both directions at both ends, and no other.
    #[test]
    fn two_nodes_come_to_hold_the_same_links_whatever_becomes_of_their_sessions(
        picks in (0..4u8, 0..4u8),
        steps in prop::collection::vec(step(), 0..60),
    ) {
        let (smaller, larger) = (topics(picks.0), topics(picks.1));
        let mut pair = Pair::new(Rule::EverySessionHeld, [&smaller, &larger]);
        for step in steps {
            pair.take(step);
        }
        pair.finish();
        assert_links_as_selected(&pair, pair.selections());
    }
}

/// The four moments of a simultaneous open, as `(session, end)`: session
/// 0 is the one the smaller key opened and session 1 the other; each
/// completes at the end that dialled it and then at the other.
const CROSSING: [(usize, usize); 4] = [(0, 0), (0, 1), (1, 1), (1, 0)];

/// Every order of the four moments in which each session completes at its
/// dialler first.
fn crossing_orders() -> Vec<Vec<(usize, usize)>> {
    fn extend(done: &mut Vec<(usize, usize)>, all: &mut Vec<Vec<(usize, usize)>>) {
        if done.len() == CROSSING.len() {
            all.push(done.clone());
            return;
        }
        for moment in CROSSING {
            let (s, i) = moment;
            let at_dialler = (s, s);
            let allowed = !done.contains(&moment) && (i == s || done.contains(&at_dialler));
            if allowed {
                done.push(moment);
                extend(done, all);
                done.pop();
            }
        }
    }
    let mut all = Vec::new();
    extend(&mut Vec::new(), &mut all);
    all
}

// A simultaneous open, in every order its handshakes can complete in at
// the two ends, with the messages moving as soon as they can or only once
// both handshakes are done, and for every way the two nodes select each
// other that makes both dial: it ends with the one session the smaller
// key opened, held at both ends, and the links both ends agree on.
#[test]
fn a_simultaneous_open_leaves_both_ends_with_the_same_links_in_every_order() {
    let orders = crossing_orders();
    assert_eq!(orders.len(), 6, "two chains of two moments");
    // Both dial when each selects the other somewhere.
    for picks in [[1, 1], [1, 2], [2, 1], [3, 3], [1, 3], [3, 2]] {
        for order in &orders {
            for eager in [false, true] {
                for first in [0, 1] {
                    let (smaller, larger) = (topics(picks[0]), topics(picks[1]));
                    let mut pair = Pair::new(Rule::EverySessionHeld, [&smaller, &larger]);
                    assert_eq!(pair.sessions.len(), 2, "both dial");
                    assert_eq!(pair.sessions[0].dialler, 0);
                    for (s, i) in order {
                        // A handshake that meets a session already refused
                        // at that end does not complete, in some orders.
                        pair.authenticate(*s, *i);
                        if eager {
                            for at in [first, 1 - first] {
                                while pair.write(at) {}
                                while pair.read(0, at) || pair.read(1, at) {}
                                while pair.apply_next(at) {}
                            }
                        }
                    }
                    pair.come_to_rest(first);
                    let case = format!("{picks:?} {order:?} eager {eager} first {first}");
                    assert_eq!(pair.ends[0].held, Some(0), "{case}");
                    assert_eq!(pair.ends[1].held, Some(0), "{case}");
                    assert_eq!(pair.sessions.len(), 2, "{case}: no dial after it");
                    pair.finish();
                    assert_links_as_selected(&pair, picks);
                }
            }
        }
    }
}

/// The first of the two cases: a session replaced by one opened from the
/// same side.
///
/// The larger key's node dialled, selecting its peer on topic U, and the
/// two linked there; the smaller key's node then selected its peer on
/// topic T over the same session. The session dies at the dialler's end
/// only. The dialler is told, drops both links and dials again for the
/// one it selected, before its peer has noticed anything: the peer
/// authenticates a second session opened from the same side while it
/// holds the first.
fn replaced_in_the_same_direction(rule: Rule) -> Pair {
    let mut pair = Pair::new(rule, [&[], &[topic_u()]]);
    pair.come_to_rest(0);
    assert_eq!(pair.linked(&topic_u()), Some(true));
    pair.ends[0]
        .picks
        .lock()
        .expect("not poisoned")
        .insert(topic_t());
    pair.tick_to(0, 1);
    pair.come_to_rest(0);
    assert_eq!(pair.linked(&topic_t()), Some(true), "over the same session");
    assert_eq!(pair.sessions.len(), 1);

    assert!(pair.kill(0));
    assert!(pair.notice(0, 1));
    while pair.apply_next(1) {}
    assert_eq!(
        pair.link(1, &topic_t()),
        (None, false),
        "the dialler dropped it"
    );
    // The dialler's next dial pass asks again for the link it selected.
    pair.tick_to(1, 1);
    assert_eq!(pair.sessions.len(), 2, "and that opens a session");
    assert!(pair.authenticate(1, 1));
    assert!(
        pair.authenticate(1, 0),
        "beside the one its peer still holds"
    );
    assert_eq!(pair.ends[0].held, Some(1), "which it takes the place of");
    pair
}

/// The second case: a session closed as the duplicate of a collision.
///
/// The larger key's node dialled, selecting its peer on topic T, and the
/// two linked there. The session dies at the other end only: the smaller
/// key's node is told and drops the link. It then selects its peer on
/// topic U and dials for it, while the larger key's node still holds the
/// session it opened. That node now has two sessions, one opened from
/// each side, keeps the one the smaller key opened, and closes its own.
fn closed_as_the_duplicate_of_a_collision(rule: Rule) -> Pair {
    let mut pair = Pair::new(rule, [&[], &[topic_t()]]);
    pair.come_to_rest(0);
    assert_eq!(pair.linked(&topic_t()), Some(true));

    assert!(pair.kill(0));
    assert!(pair.notice(0, 0));
    while pair.apply_next(0) {}
    assert_eq!(
        pair.link(0, &topic_t()),
        (None, false),
        "it dropped the link"
    );
    pair.ends[0]
        .picks
        .lock()
        .expect("not poisoned")
        .insert(topic_u());
    pair.tick_to(0, 1);
    assert_eq!(pair.sessions.len(), 2, "its request opens a session");
    assert!(pair.authenticate(1, 0));
    assert!(
        pair.authenticate(1, 1),
        "beside the one the peer still holds"
    );
    assert_eq!(pair.ends[1].held, Some(1), "the smaller key's stays");
    assert!(pair.sessions[0].closed[1], "and its own is closed");
    pair
}

// In both cases a node that is told of the end of every session it held
// drops what its peer dropped, and the links come back by the handshake:
// at the end of the epoch the two hold both links.
#[test]
fn a_node_told_of_every_session_it_held_ends_with_the_links_its_peer_holds() {
    let mut pair = replaced_in_the_same_direction(Rule::EverySessionHeld);
    pair.finish();
    assert_links_as_selected(&pair, [1, 2]);

    let mut pair = closed_as_the_duplicate_of_a_collision(Rule::EverySessionHeld);
    pair.finish();
    assert_links_as_selected(&pair, [2, 1]);
}

// The same two cases under the rule the design had, in which a node is
// not told of a session another one took the place of. The node that was
// not told keeps a link its peer dropped: it selected the peer there, so
// its dial pass does not ask for a link it holds, and the peer did not
// select it and has no reason to ask. They differ to the end of the
// epoch. This is why the TCP network does not follow that rule.
#[test]
fn a_node_not_told_of_a_replaced_session_keeps_a_link_its_peer_dropped() {
    let held = (Some(LinkState::Active), true);
    let nothing = (None, false);

    let mut pair = replaced_in_the_same_direction(Rule::OnlyTheLastSession);
    pair.finish();
    assert_eq!(pair.linked(&topic_u()), Some(true), "asked for again");
    assert_eq!(pair.link(0, &topic_t()), held, "kept by the node not told");
    assert_eq!(pair.link(1, &topic_t()), nothing, "dropped by its peer");

    let mut pair = closed_as_the_duplicate_of_a_collision(Rule::OnlyTheLastSession);
    pair.finish();
    assert_eq!(pair.linked(&topic_u()), Some(true));
    assert_eq!(pair.link(1, &topic_t()), held, "kept by the node not told");
    assert_eq!(pair.link(0, &topic_t()), nothing, "dropped by its peer");
}
