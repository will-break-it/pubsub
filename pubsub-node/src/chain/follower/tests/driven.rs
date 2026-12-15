//! Tests of the loop that drives a follower for a node.
//!
//! The runtime's clock is paused. A wait ends as soon as every task is
//! waiting and no poll is under way, so a test that looks "50 ms after a
//! poll" finds that poll done, and none waits in real time. The wall clock
//! is the tests' `ManualClock` and moves only where a test moves it.
//!
//! What a poll should give is asked of a second follower of the same
//! chain, polled by hand at the same wall clock: the reference.

use tokio::sync::mpsc::error::TryRecvError;
use tokio::task::JoinHandle;

use super::super::{follower_loop, hand_over, READER_STOPPED, SHORTEST_POLL_INTERVAL};
use super::*;
use crate::chain::AddressBook;
use crate::epoch::TipView;
use crate::event::{Event, EventQueue, EventReceiver};
use crate::network::PeerDirectory;
use crate::peer::PeerId;

/// The poll interval of [`config`], in milliseconds.
const POLL_MS: u64 = 200;

/// How long after the first poll a test first looks: every later look is
/// a whole number of intervals after this one, and so never at the moment
/// of a poll.
const AFTER_A_POLL_MS: u64 = 50;

/// A follower driven by the loop, with the end of the queue a node would
/// read and the book a transport would ask.
struct Driven {
    /// The reference follower. Its chain is the one the loop reads and its
    /// wall clock the one the loop is told the slot by.
    reference: World,
    book: AddressBook,
    rx: EventReceiver,
    task: JoinHandle<Option<String>>,
}

/// Starts the loop over a follower that has read nothing, on the chain
/// and by the wall clock of `reference`.
fn drive(reference: World, config: FollowerConfig) -> Driven {
    let nonces: Box<dyn LedgerNonceSource> = Box::new(reference.source.clone());
    let core = FollowerCore::new(config, Arc::new(CipRules), Some(nonces));
    let (queue, rx) = EventQueue::channel();
    let book = AddressBook::default();
    let task = tokio::spawn(follower_loop(
        queue,
        core,
        Box::new(reference.source.clone()),
        reference.clock,
        reference.wall.clone(),
        book.clone(),
    ));
    Driven {
        reference,
        book,
        rx,
        task,
    }
}

impl Driven {
    /// Lets `ms` milliseconds of the runtime's time pass and returns what
    /// the loop pushed meanwhile, in order.
    async fn after(&mut self, ms: u64) -> Vec<Seen> {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        let mut pushed = Vec::new();
        while let Ok(event) = self.rx.try_recv() {
            pushed.push(seen_event(event));
        }
        pushed
    }

    /// How often the source was asked for its tip since the last call:
    /// once in every poll.
    fn polls(&self) -> usize {
        self.reference
            .source
            .asked()
            .iter()
            .filter(|asked| matches!(asked, Asked::Tip))
            .count()
    }
}

impl Drop for Driven {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An event of the loop, in the form the follower's outputs are compared
/// in.
fn seen_event(event: Event) -> Seen {
    let output = match event {
        Event::EpochInputs(inputs) => FollowerOutput::Inputs(inputs),
        Event::TipView(view) => FollowerOutput::Tip(view),
        Event::ChainStatus(status) => FollowerOutput::Status(status),
        other => panic!("the loop pushed {other:?}"),
    };
    seen(&[output]).remove(0)
}

/// What the loop pushes of a poll that gave `outputs`: all but what goes
/// to the book.
fn events_of(outputs: Vec<Seen>) -> Vec<Seen> {
    outputs
        .into_iter()
        .filter(|output| !matches!(output, Seen::Addresses(_) | Seen::Keys(_)))
        .collect()
}

fn peer(n: u8) -> PeerId {
    PeerId::new(key(n))
}

/// The transaction `40`, which restricts topic one to node 1.
fn restricts_topic_one() -> Tx {
    tx(0x40)
        .spends(0xd0, 1)
        .topic(&topic_datum(topic_one(), listing(&[1])))
}

// ---- what is pushed, and in which order -------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_loop_pushes_what_each_poll_gave_in_the_poll_s_order() {
    let world = World::deployed();
    world.wall_to(950);
    let mut driven = drive(world, config(0, 1));

    // The first poll is made at once: the deployment is read.
    let first = driven.after(AFTER_A_POLL_MS).await;
    let expected = events_of(driven.reference.poll());
    assert!(matches!(
        expected.as_slice(),
        [Seen::Status(ChainStatus::Healthy { .. })]
    ));
    assert_eq!(first, expected);

    // A block after the cutoff of epoch 3: the status, then the inputs.
    driven.reference.block(986, Vec::new());
    let second = driven.after(POLL_MS).await;
    let expected = events_of(driven.reference.poll());
    assert!(matches!(
        expected.as_slice(),
        [
            Seen::Status(ChainStatus::Healthy { .. }),
            Seen::Inputs { epoch: 3, .. }
        ]
    ));
    assert_eq!(second, expected);

    // A policy confirmed after that cutoff: the status, then the view of
    // the tip.
    driven.reference.wall_to(1020);
    driven.reference.block(1020, vec![restricts_topic_one()]);
    let third = driven.after(POLL_MS).await;
    let expected = events_of(driven.reference.poll());
    assert!(matches!(
        expected.as_slice(),
        [Seen::Status(ChainStatus::Healthy { .. }), Seen::Tip { .. }]
    ));
    assert_eq!(third, expected);

    // A poll that finds nothing new says so and no more.
    let fourth = driven.after(POLL_MS).await;
    assert_eq!(fourth, events_of(driven.reference.poll()));
    assert_eq!(fourth.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_addresses_and_the_snapshot_keys_go_to_the_book_and_not_to_the_queue() {
    let world = World::deployed();
    // Node 3 registers before the cutoff of epoch 3.
    world.block(
        950,
        vec![tx(0x30)
            .signed()
            .node(&registration(3, vec![endpoint(3, 3003)]))],
    );
    world.wall_to(960);
    let mut driven = drive(world, config(0, 1));
    assert!(!driven.book.is_registered(&peer(1)));

    let pushed = driven.after(AFTER_A_POLL_MS).await;
    assert!(matches!(
        pushed.as_slice(),
        [Seen::Status(ChainStatus::Healthy { .. })]
    ));
    assert_eq!(driven.book.endpoints(&peer(1)), vec![endpoint(1, 3001)]);
    assert_eq!(driven.book.endpoints(&peer(2)), Vec::new());
    assert_eq!(driven.book.endpoints(&peer(3)), vec![endpoint(3, 3003)]);
    assert!(driven.book.is_registered(&peer(2)));
    assert!(driven.book.is_registered(&peer(3)));
    assert!(!driven.book.is_registered(&peer(4)));

    // Its entry is spent after the cutoff: it has no address any more,
    // and is known by the snapshot of epoch 3 alone.
    driven.reference.block(986, vec![tx(0x31).spends(0x30, 0)]);
    let pushed = driven.after(POLL_MS).await;
    assert_eq!(epochs_given(&pushed), vec![3]);
    assert_eq!(pushed.len(), 2);
    assert_eq!(driven.book.endpoints(&peer(3)), Vec::new());
    assert!(driven.book.is_registered(&peer(3)));
    assert_eq!(driven.book.endpoints(&peer(1)), vec![endpoint(1, 3001)]);
}

// The outputs of one poll are acted on one after the other: what goes to
// the book is there when the output after it is pushed, and not before
// the output before it is.
#[test]
fn what_a_poll_gave_is_acted_on_in_its_order() {
    let mut world = World::deployed();
    world.block(986, Vec::new());
    let inputs = world
        .poll_raw()
        .into_iter()
        .find(|output| matches!(output, FollowerOutput::Inputs(_)))
        .expect("the inputs of epoch 3");
    let horizon = world.source.chain().tip().expect("a tip");
    let view = TipView {
        horizon,
        narrowings: Vec::new(),
    };

    let outputs = vec![
        FollowerOutput::Status(ChainStatus::Healthy { horizon }),
        FollowerOutput::SnapshotKeys(Arc::new(keys(&[7]))),
        inputs,
        FollowerOutput::Addresses(BTreeMap::from([(key(8), vec![endpoint(8, 3008)])])),
        FollowerOutput::Status(ChainStatus::DeepRollback { height: 1 }),
        FollowerOutput::Tip(Box::new(view)),
    ];

    let book = AddressBook::default();
    let mut pushed = Vec::new();
    hand_over(outputs, &book, |event| {
        let kind = match &event {
            Event::ChainStatus(ChainStatus::Healthy { .. }) => "healthy",
            Event::ChainStatus(_) => "rollback",
            Event::EpochInputs(_) => "inputs",
            Event::TipView(_) => "tip",
            other => panic!("pushed {other:?}"),
        };
        pushed.push((
            kind,
            book.is_registered(&peer(7)),
            book.endpoints(&peer(8)).len(),
        ));
    });
    assert_eq!(
        pushed,
        vec![
            ("healthy", false, 0),
            ("inputs", true, 0),
            ("rollback", true, 1),
            ("tip", true, 1),
        ],
    );
}

// ---- when the source is asked -------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_source_is_polled_at_once_and_then_once_in_each_poll_interval() {
    let mut driven = drive(World::deployed(), config(0, 1));
    driven.after(AFTER_A_POLL_MS).await;
    assert_eq!(driven.polls(), 1);
    // 199 ms after the first poll, and 201 ms after it.
    driven.after(POLL_MS - AFTER_A_POLL_MS - 1).await;
    assert_eq!(driven.polls(), 0);
    driven.after(2).await;
    assert_eq!(driven.polls(), 1);
    // One second on: the polls at 400, 600, 800, 1000 and 1200 ms.
    driven.after(1_000).await;
    assert_eq!(driven.polls(), 5);
}

#[tokio::test(start_paused = true)]
async fn the_poll_interval_is_the_follower_s_setting() {
    let often = FollowerConfig {
        poll_interval: Duration::from_millis(50),
        ..config(0, 1)
    };
    let mut driven = drive(World::deployed(), often);
    // The polls at 0, 50, 100 and so on up to 1000 ms.
    driven.after(1_025).await;
    assert_eq!(driven.polls(), 21);
}

// A loop with no wait between its polls would ask the source without end
// and let no other task run.
#[tokio::test(start_paused = true)]
async fn a_poll_interval_of_nothing_is_read_as_the_shortest_interval() {
    assert_eq!(SHORTEST_POLL_INTERVAL, Duration::from_millis(1));
    let at_once = FollowerConfig {
        poll_interval: Duration::ZERO,
        ..config(0, 1)
    };
    let mut driven = drive(World::deployed(), at_once);
    driven.after(20).await;
    // The polls at 0, 1, 2 and so on: the one at 20 ms may be under way.
    let polls = driven.polls();
    assert!((20..=21).contains(&polls), "{polls} polls in 20 ms");
}

#[tokio::test(start_paused = true)]
async fn each_poll_is_told_the_slot_the_wall_clock_is_in() {
    let world = World::deployed();
    // The slot of the cutoff of epoch 3 itself.
    world.wall_to(cutoff_of(3));
    let mut driven = drive(world, config(0, 1));
    driven.after(AFTER_A_POLL_MS).await;
    let requests = || driven.reference.source.chain().block_requests().to_vec();
    assert_eq!(requests(), Vec::new());

    // One slot on, the wall clock is past the cutoff, and the poll asks
    // the chain for a block after it.
    driven.reference.wall_to(cutoff_of(3) + 1);
    tokio::time::sleep(Duration::from_millis(POLL_MS)).await;
    assert_eq!(requests(), vec![Slot(cutoff_of(3))]);
}

// ---- when the reading goes wrong ----------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_source_that_does_not_answer_is_said_at_each_poll_and_asked_again() {
    let world = World::deployed();
    world.wall_to(950);
    let mut driven = drive(world, config(0, 1));
    let healthy = driven.after(AFTER_A_POLL_MS).await;
    assert_eq!(healthy.len(), 1);

    driven.reference.source.fail(Question::Tip, Fault::Away);
    let away = driven.after(2 * POLL_MS).await;
    assert_eq!(away.len(), 2);
    assert!(away.iter().all(is_unavailable));
    // What the book was given stands.
    assert_eq!(driven.book.endpoints(&peer(1)), vec![endpoint(1, 3001)]);

    driven.reference.source.recover();
    assert_eq!(driven.after(POLL_MS).await, healthy);
}

// The follower names an epoch it cannot prepare at every poll, and the
// loop leaves none of them out: the node takes a status it holds already
// as that one.
#[tokio::test(start_paused = true)]
async fn a_status_that_holds_is_pushed_at_every_poll() {
    // A chain with no deployment.
    let mut driven = drive(World::new(0, 1), config(0, 1));
    let one_poll = events_of(driven.reference.poll());
    assert!(matches!(
        one_poll.as_slice(),
        [
            Seen::Status(ChainStatus::Healthy { .. }),
            Seen::Status(ChainStatus::ParameterUnreadable { .. })
        ]
    ));
    let pushed = driven.after(AFTER_A_POLL_MS + 2 * POLL_MS).await;
    assert_eq!(
        pushed,
        [one_poll.clone(), one_poll.clone(), one_poll].concat()
    );
}

/// A source that panics when it is asked for its tip.
struct Panics;

impl ChainSource for Panics {
    fn network(&self) -> NetworkKind {
        NetworkKind::Devnet
    }

    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError> {
        Err(ChainError::Unavailable("not asked".to_owned()))
    }

    fn tip(&mut self) -> Result<BlockRef, ChainError> {
        panic!("a source that panics, for the test of the loop");
    }

    fn block_at(&mut self, _height: u64) -> Result<BlockRef, ChainError> {
        Err(ChainError::Unavailable("not asked".to_owned()))
    }

    fn transactions(
        &mut self,
        _watched: &[Hash28],
        _after: u64,
        _upto: u64,
    ) -> Result<Vec<ChainTx>, ChainError> {
        Err(ChainError::Unavailable("not asked".to_owned()))
    }
}

#[tokio::test(start_paused = true)]
async fn a_poll_that_panics_is_said_once_and_ends_the_loop() {
    let world = World::deployed();
    let (queue, mut rx) = EventQueue::channel();
    let task = tokio::spawn(follower_loop(
        queue,
        FollowerCore::new(config(0, 1), Arc::new(CipRules), None),
        Box::new(Panics),
        world.clock,
        world.wall.clone(),
        AddressBook::default(),
    ));
    tokio::time::sleep(Duration::from_millis(5 * POLL_MS)).await;

    let said = rx.try_recv().expect("a status");
    assert!(matches!(
        said,
        Event::ChainStatus(ChainStatus::Unavailable { reason }) if reason == READER_STOPPED
    ));
    // Nothing after it, and the loop has let go of the queue.
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
    assert!(task.is_finished());
}

// A follower that refuses the deployment ends the loop with the reason,
// after it handed over what came before: the addresses are in the book.
#[tokio::test(start_paused = true)]
async fn a_refused_deployment_ends_the_loop_with_the_reason() {
    let world = World::with(
        Source::new(NetworkKind::Cardano { magic: 2 }),
        config(0, 1),
        Arc::new(CipRules),
    );
    world.block(900, vec![genesis()]);
    world.wall_to(950);
    let mut driven = drive(world, config(0, 1));
    let refused = tokio::time::timeout(Duration::from_secs(60), &mut driven.task)
        .await
        .expect("the loop ends")
        .expect("without a panic");
    assert_eq!(refused, Some(BeaconError::TestBeaconOffDevnet.to_string()));
    assert!(driven.book.is_registered(&peer(1)));
}
