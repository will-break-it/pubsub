# ADR 0053: Epoch randomness: deterministic test beacon and ledger epoch nonce

**Status**: Accepted
**Date**: 2026-12-04
**Feature**: 018-cip-reference-node (work package WP11)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 10.2, 10.3, 11.6, 17 and 19; `design/epochs-chain.md` decisions D1 to D4 and D11, sections 2.2 and 2.10
**Related**: ADR 0048 (the epoch as a slot schedule, proposed for the contracts), ADR 0049 (the domain tags and the length prefix)

## Context

The CIP gives every dissemination epoch one randomness value η, supplied by
a beacon, and specifies the beacon "as an interface rather than a mechanism"
("The randomness beacon"). A conforming source is unbiasable,
grinding-resistant, publicly recomputable and fixed after the epoch's
registration cutoff. The choice of source is open. For the cutoff the CIP
has one rule: it "MUST fall strictly before the point at which the epoch's
randomness η is determined" ("The snapshot and the registration cutoff").

A node that runs as its own process has to turn that into numbers. Four
things were missing.

- **A schedule.** The CIP states that its parameter schema "records a
  length and a pending change, but no epoch origin or persistent schedule
  anchor", and that it "is not sufficient to derive epoch numbers from slots
  after a length change" ("Epoch-schedule status"). The prototype has no
  schedule at all: its epoch is a `u64` that nothing advances.
- **A slot for "determined".** The rule above names no slot and no margin,
  and does not say what "determined" means for a value derived from the
  chain.
- **A source for a Cardano network.** The ledger's own per-epoch nonce is
  the CIP's second candidate. Used directly it has a trap. The nonce of a
  ledger epoch is a function of the chain before that ledger epoch begins:
  its last input stops changing one stabilisation window before the
  boundary. An indexer reports it only once the ledger epoch has begun. A
  node that took "the current ledger nonce" for epochs shorter than a ledger
  epoch, with a cutoff shortly before each, would put every cutoff but the
  first after the point at which the nonce was already determined, and so
  already public to anyone following the chain.
- **A source for a devnet.** Several processes on one machine have to
  compute the same η with no service to ask, and tests have to know it in
  advance.

Slots are also how the node knows when an epoch begins, so it needs the
relation between the wall clock and slots, as a seam a test can drive.

## Decision

**η is 32 bytes, derived by hashing a source value with the deployment and
the epoch index. A devnet uses a seeded deterministic source, which is
refused on any other network. Cardano networks use the ledger epoch nonce,
which counts as fixed one stabilisation window before its ledger epoch
begins. The registration cutoff precedes the fixing slot by a margin read
from the parameter output, and under the ledger epoch nonce the margin has a
floor.**

### The schedule

`epoch::schedule::EpochSchedule` is what one parameter output says about
epochs: epoch `anchor_epoch` starts at slot `anchor_slot`, every epoch lasts
`t_epoch` slots, and an announced change gives a new length from the start
of epoch `effective_from`.

```text
start(e) = anchor_slot + (e − anchor_epoch) × t_epoch                           e ≤ effective_from, or no change
start(e) = start(effective_from) + (e − effective_from) × pending.t_epoch       e > effective_from
end(e)   = start(e + 1)                                                         exclusive
```

When the change is promoted the output is re-anchored at
`(effective_from, start(effective_from))` with the new length. Promotion
moves no epoch. A node therefore needs only the output it reads, promoted or
not, and a node that joins later derives the same slots as one that watched
every change. This is the schedule of ADR 0048 (epoch `n` is a slot interval
from a fixed origin and a piecewise-constant length) in a form that does not
need the history of earlier lengths: after a promotion the anchor stands for
the origin and everything before it.

The schedule says nothing about an epoch before its anchor
(`BeforeAnchor`), and a slot before the anchor is in no epoch.

### The fixing slot and the registration cutoff

Every source defines the **fixing slot** of an epoch as a pure function of
the slot the epoch starts at: the first slot from which the epoch's
randomness is a function of what is already public.

```text
cutoff_slot(e) = fixing_slot(start(e)) − cutoff_margin
```

`cutoff_margin` is read from the parameter output and is at least one slot,
so the cutoff is strictly before the fixing slot, which is not after the
epoch starts. The registry state of epoch `e` is the state after every
confirmed transaction in a slot up to and including the cutoff. Cutoffs
never decrease with the epoch index, so a reader that builds snapshots in
epoch order only ever moves forward along the chain.

`max_cutoff_lead(beacon, margin)` is the most slots any cutoff can lie
before the start of its epoch. It is the notice an announced change needs to
be on the chain before the cutoff of the epoch it applies from, which lets a
validator hold "announced before the registration cutoff" with one constant
(`min_notice`) and no knowledge of the beacon.

### The derivation

Both sources derive η the same way, each under its own domain tag
(`cip::tags`, ADR 0049):

```text
η = SHA-256( LP(tag) ‖ LP(deployment) ‖ LP(source value) ‖ epoch index as 8 big-endian bytes )
```

`deployment` is the 28-byte script hash of the parameter output. The
deployment keeps two deployments that share a source apart. The epoch index
gives every epoch its own value where several share one source value.

| | Deterministic | Ledger epoch nonce |
| --- | --- | --- |
| tag | `pubsub/beacon/deterministic/v1` | `pubsub/beacon/ledger-nonce/v1` |
| descriptor in the parameter output | `seed`, `lead` | `zero_epoch`, `zero_slot`, `epoch_length`, `stabilisation_window` |
| source value | the seed | the 32-byte nonce of the ledger epoch that contains `start(e)` |
| fixing slot of an epoch starting at `start` | `start − lead` | `S − stabilisation_window`, with `S` the first slot of the ledger epoch that contains `start` |
| available | always | once that ledger epoch has begun and the nonce source reports its nonce |
| greatest lead of a cutoff | `lead + margin` | `(epoch_length − 1) + stabilisation_window + margin` |
| least margin | 1 | three quarters of the stabilisation window, rounded up, and at least 1 |

### The deterministic source

Anyone who reads the seed can compute every η of the deployment at once, so
this source meets none of the CIP's first two requirements. It exists so
that the processes of a devnet agree with no service, and so that a test
knows the topology it will see. `beacon_for` refuses it unless the chain
source says it reads a devnet (`TestBeaconOffDevnet`), whatever else is
configured. The cutoff is still `lead + margin` slots before each epoch, so
a devnet runs the same snapshot code as a Cardano network.

### The ledger epoch nonce

The descriptor states the ledger's epochs: ledger epoch `zero_epoch` starts
at slot `zero_slot`, each lasts `epoch_length` slots, and a ledger epoch's
nonce is determined `stabilisation_window` slots before it starts.

The fixing slot is the point at which the nonce is determined, not the later
point at which it can be read. Every epoch that starts inside one ledger
epoch therefore has the same fixing slot, the same cutoff and the same
snapshot, and its own η through the epoch index. Two shapes of deployment
fall out of the one rule, and the code does not tell them apart:

- epochs as long as ledger epochs and anchored on a ledger epoch boundary:
  one snapshot and one nonce per epoch;
- shorter epochs: the topology is redrawn every epoch, and a change of
  membership takes effect at the first epoch of the next ledger epoch whose
  cutoff it precedes.

`LedgerNonceBeacon` asks a `LedgerNonceSource` for the nonce and answers
`NotYet` while the source has none. It keeps the nonces it has read, at most
eight, the earliest ledger epoch going first, and answers from them without
asking again. That is sound because a ledger epoch's nonce cannot change
once that ledger epoch has begun, short of a rollback deeper than the
stabilisation window, which is far beyond any confirmation depth the reader
uses. A failure of the source is `Unavailable` and nothing is kept from it.

An epoch that starts exactly on a ledger epoch boundary cannot have its η
before it starts: the nonce becomes readable with the first block of the
ledger epoch. Such a node installs the epoch a few blocks late. A deployment
that wants no wait anchors its schedule shortly after a boundary.

### The margin floor

`check_cutoff_margin` refuses a margin below `cutoff_margin_floor`: for the
ledger epoch nonce `⌈3 × stabilisation_window / 4⌉`, and never below one
slot for either source. Where the window is the ledger's own (`4k/f`
slots), the floor is the depth at which the ledger takes a block as settled
(`3k/f`). The registrations that count for an epoch are then beyond a
rollback by the time the last block that contributes to the nonce is made,
so the producer of that block can no longer choose which registrations
count. With a margin of one slot that producer could place a registration in
the last block before the cutoff while already knowing every input of the
nonce but its own.

The check is a pure function. The node calls it at start-up, where the
parameter output is first read, and refuses to run a deployment below the
floor (WP38).

### Clocks

`epoch::clock::WallClock` is the time in milliseconds since the Unix epoch:
`SystemClock` for a running node, `ManualClock` for tests, and later a clock
driven by a devnet's chain log. `SlotClock` turns a time into a slot and
back from a `ClockAnchor` (one slot, the time it begins, the slot length),
which a chain source provides. A time before slot 0 reads as slot 0. Nothing
in the pure core reads a clock: the shell does and tells the core the slot.

### What a chain can make these functions do

Every number in a parameters datum, a beacon descriptor and a clock anchor
is read from a chain or from an indexer, and each is a full 64-bit integer.
All arithmetic is checked. A schedule or a cutoff that cannot be evaluated
in 64 bits is an error (`Overflow`, `CutoffUnderflow`), never a wrapped
slot; `max_cutoff_lead` and the slot clock saturate, and say so. A slot
length of zero milliseconds and ledger epochs of zero slots are refused
where the value is built (`ClockError::ZeroSlotLength`,
`ScheduleError::ZeroLength`), and the types that hold them hold a non-zero
integer.

### Vectors

Both derivations are pinned (deployment 28 × `0x22`):

| Source | Source value | Epoch | η |
| --- | --- | ---: | --- |
| deterministic | 32 × `0x00` | 0 | `89208a4991d72fb34103360a79014f5714cb1282a2282dedad7ed46f4c44d688` |
| deterministic | 32 × `0x00` | 1 | `4a99366b26ad3583139a991710ab921a0cffd2e396b84b022cf03b0c86858c36` |
| deterministic | 32 × `0x00` | 7 | `c484e8c9768b1b7febc3fcbb0da61286c17aa6b7fc1e492c2a090f77e8c0d071` |
| ledger nonce | 32 × `0x11` | 7 | `0fe503a644fab78389cd3282a913bda951fa595b9a29ca7d13c5a8b3c91d01b8` |

The preimages for epoch 7 (110 and 109 bytes) are in the tests as hex. The
four values above are the design's and were recomputed outside the crate
before the code existed. Three further vectors, computed the same way, use
fields whose bytes all differ (a deployment of `00` to `1b`, a 16-byte seed,
a nonce of `40` to `5f`, the epoch indexes `2^64 − 1` and
`0x0102030405060708`) and an empty seed: in the design's vectors every field
repeats one byte, so a field written backwards would pass them.

The schedule is pinned by the design's example (anchor `(0, 1000)`, 3,600
slots, a change to 7,200 from epoch 5: starts 1000, 4600, 8200, 11800,
15400, 19000, 26200, 33400, and after promotion the anchor `(5, 19000)`),
and the ledger cutoff by its example (ledger epochs of 86,400 slots from
slot 0, a window of 34,560, a margin of 600: an epoch starting at slot
86,400, 89,999 or 172,799 has the cutoff 51,240, and one starting at 172,800
or 172,810 the cutoff 137,640).

That ledger example shows the arithmetic of the cutoff and is not a
deployment a node runs. The design gives it in appendix B (decision D3), and
the pinned parameters datum of appendix B 2.4, which is the decoding
fixture of `src/chain/datum.rs`, has the same numbers with the example
schedule. Three rules refuse it:

- the margin floor for a window of 34,560 slots is 25,920, so
  `check_cutoff_margin` answers `MarginBelowFloor { margin: 600, floor:
  25_920 }` (DESIGN 10.3);
- the fixture's schedule is anchored at slot 1,000 and its descriptor's
  first ledger epoch starts at slot 0, so every epoch that starts in that
  ledger epoch has `CutoffUnderflow`: its fixing slot would be 34,560 slots
  before slot 0. The first epoch with a cutoff starts at slot 86,400 or
  later;
- with a margin at the floor the greatest lead of a cutoff is 86,399 +
  34,560 + 25,920 = 146,879 slots, above the fixture's `min_notice` of
  130,000 (appendix B, requirement R-B3, which the node checks at start
  from WP38 on).

A deployment with that ledger geometry that a node does run has a margin of
at least 25,920, a `min_notice` of at least `max_cutoff_lead(beacon,
cutoff_margin)`, and a schedule whose anchor epoch starts in a ledger epoch
whose first slot is at least `stabilisation_window + cutoff_margin`: with
`zero_slot` 0 and a margin at the floor, the ledger epoch after the
descriptor's first. The design is not changed; tests hold the two refusals
(`a_margin_below_the_floor_is_refused`,
`an_epoch_in_the_descriptor_s_first_ledger_epoch_has_no_cutoff`), and the
note on the WP38 task group says the same for the tests that start a node
with the ledger epoch nonce.

### Where the design documents differ, and what was built

Where `DESIGN.md` and appendix B differ, `DESIGN.md` wins. No formula and no
byte of the design was changed. The differences from what the two list:

- **`ChainError` is defined by this package**, in `src/chain/source.rs`,
  with the variants and messages of appendix B 2.5. The plan gives that file
  to WP13 and the earlier package left the type to it
  (`deviations.md`, W10-2). `LedgerNonceSource::ledger_epoch_nonce`, which
  is this package's, returns it, and this package comes first. The type is
  the design's, unchanged, so that the trait has the design's signature;
  WP13 adds the `ChainSource` trait beside it. The beacon reads only the
  error's text.
- **The deployment is taken as its 28 bytes** (`Hash28`) by `beacon_for`
  and the two derivations, as appendix B 2.2 writes them. DESIGN 10.3 has
  `DeploymentId`, which belongs to `src/profile.rs` (WP06), and this package
  depends on WP02 and WP10 only. A caller that holds a `DeploymentId` passes
  `*deployment.as_bytes()`.
- **`BeaconSource` stays in `src/chain/datum.rs`**, where the parameters
  datum decodes into it; `fixing_slot` and `ledger_epoch_of` are an inherent
  `impl` in `src/epoch/beacon.rs` (`deviations.md`, W10-2).
- **`ScheduleError` has one variant more**, `BeforeLedgerZero`: an epoch
  that starts before the first ledger epoch the descriptor describes has no
  fixing slot. The design's six variants have none that says so, and the
  descriptor's geometry cannot be assumed to hold before its own zero. The
  type also derives `Clone`, `Copy`, `PartialEq` and `Eq`. The message of
  `BeforeAnchor` names the epoch by its number (`epoch 4 precedes the
  schedule anchor`); appendix B 2.2 writes it with the debug form, which
  would print `epoch EpochIndex(4)`. The other five messages are the
  design's.
- **`BeaconError` has three variants more** and derives `Clone`,
  `PartialEq` and `Eq`: `NonceSourceMissing` (the ledger source named and no
  nonce source given: a wiring error, not a source that may answer later),
  `Schedule(ScheduleError)` (an epoch that starts before the descriptor's
  first ledger epoch, a ledger epoch number beyond 64 bits, ledger epochs
  of no length) and `MarginBelowFloor { margin, floor }`. The design's
  `DescriptorMismatch` is declared and not produced here: comparing the
  descriptor with a network's genesis is the indexer reader's (WP37, WP38).
- **The margin floor is two functions**, `cutoff_margin_floor` and
  `check_cutoff_margin`. DESIGN 10.3 states the rule and names neither a
  function nor an error. The floor is at least one slot for either source,
  which is the datum's own rule for the margin.
- **`EpochSchedule` has a public constructor and four accessors** (`new`,
  `anchor_epoch`, `anchor_slot`, `t_epoch`, `pending`) beside
  `from_parameters`. Its fields are private, so that a value always has a
  length of at least one slot and a change after the anchor. The snapshot
  digest (WP12) reads the four numbers, and a schedule is otherwise built
  only from a whole parameters datum, of whose twelve fields it reads four.
- **`SlotClock::new` returns a `Result`.** The design's is infallible. A
  `ClockAnchor` has public fields and comes from a chain source, and a slot
  length of zero would divide by zero. The clock holds the length as a
  non-zero integer.
- **`LedgerNonceBeacon` keeps at most eight nonces.** The design's cache is
  a map without a bound. The number of ledger epochs a node lives through
  is small on a Cardano network and is not bounded by anything the node
  controls: the descriptor is chain data, and with ledger epochs of one
  slot the map would grow by one entry per epoch.
- **`epoch_at`, `promoted`, `ledger_epoch_of` and `max_cutoff_lead` say
  what they do at the end of the 64-bit range**: `None` where an epoch
  index or a ledger epoch number does not fit, `None` for a change that
  takes effect beyond the last slot, and saturation for the lead. The
  design gives the signatures only.
- **`ManualClock::advance` stops at the last representable time**, and
  `SystemClock` reads a system time before the Unix epoch as 0 and one
  beyond 64 bits of milliseconds as the last representable time. The
  conversion is two pure functions, tested with fixed times; no test reads
  the machine's clock, so the one line that does (`SystemTime::now()`
  passed to the conversion) is run by no test.
- **`DeterministicBeacon` and `LedgerNonceBeacon` have no public
  constructor.** `beacon_for` is the one way to a beacon, so the rule that
  the deterministic source is a devnet's cannot be walked around.
- **The module `epoch` is public** (`pubsub_node::epoch`), like `chain` and
  `cip`. The crate root keeps its three re-exports. The schedule, the
  beacons and the clocks have no alias at the root.
- **Files the plan's list for this package does not name are changed**:
  `src/chain/source.rs` (new) and `src/chain/mod.rs` (the module and the
  re-export of `ChainError`), `src/lib.rs` (`pub mod epoch` and the
  documentation of the module), `docs/decisions/README.md`.
- **The tests are unit tests in the files they test**, as in the earlier
  packages of the feature.
- **`slot_ticker` is not built.** The plan gives it to WP18, with the
  shell. It was built there, beside the clocks: it reads the wall clock
  once in each period and tells the slot the clock is in when that is
  later than the last one told (`deviations.md`, W18-1). It is the one
  function of the module that names `Event` and `EventQueue`, where
  DESIGN 11.6 places it and against the "no cycles" of DESIGN 3.1
  (`deviations.md`, W18-3).

For later packages:

- **WP12**: the snapshot digest reads `t_epoch()`, `anchor_epoch()`,
  `anchor_slot()` and `pending()`.
- **WP13**: `ChainError` exists; `MemoryChain` implements
  `LedgerNonceSource` against it.
- **WP17**: `beacon_for` takes the deployment's 28 bytes. The follower
  computes `cutoff_slot` before it asks for η, so the `Schedule` error of
  `eta` is reached only if the two are called out of that order. The nonce
  cache is not cleared by a deep rollback, for the reason given above.
- **WP18**: `SlotClock::new` can refuse the anchor; `slot_ticker` is to be
  added to `src/epoch/clock.rs`.
- **WP38**: the start-up checks are `check_cutoff_margin` and
  `min_notice ≥ max_cutoff_lead(beacon, cutoff_margin)` (appendix B,
  requirement R-B3), both over the parameter output as first read and for
  either source. DESIGN 15.3 (step 10, through the rules of 10.3) and the
  plan's test list for WP38 have the first and not the second; T134 and
  T135 carry it as an addition. A test that starts a node with the ledger
  epoch nonce cannot take its parameters from the design's example (see
  "Vectors").

## Consequences

- The experiments' output is unaffected: the package adds modules that
  nothing in the prototype profile calls. The pin (ADR 0064) passes with
  its recorded digests.
- Nodes agree on η, on every epoch's slots and on every cutoff from the
  parameter output alone. A node acting on other numbers derives another
  snapshot under another randomness and is refused by its peers, which is
  the CIP's own argument for reading the epoch length from the chain.
- Under the ledger epoch nonce with epochs shorter than a ledger epoch,
  every topology of a ledger epoch is public from the moment its nonce is
  determined: up to a ledger epoch and a stabilisation window before the
  epoch it applies to. The CIP requires η to be fixed after the cutoff and
  puts no bound on how long before the epoch it may be known. Membership is
  closed before any of those topologies can be computed, so the ordering
  the CIP asks for holds; what an early view of future neighbours enables
  (preparing a denial of service against a chosen node's future peers) is
  not addressed, and is CIP feedback item 10.
- The ledger epoch nonce can be biased by block producers within the bound
  known for Praos. The implementation does not quantify it. The operator's
  profile states the tolerance it accepts (`beacon_bias_bits`, DESIGN 15.2)
  against the deployment's bucket count, as the CIP requires of a
  candidate source.
- The stabilisation window, the ledger epoch length and the claim that a
  nonce is readable from the first block of its ledger epoch are taken from
  the descriptor and the design. None could be checked here against a
  ledger. A window stated too small breaks the ordering silently; the
  comparison of the descriptor with the network's genesis (WP37, WP38)
  catches a descriptor that differs from the network, not a design that
  misreads the ledger.
- A membership change under the ledger epoch nonce waits up to a ledger
  epoch, a stabilisation window and the margin before it takes effect, and
  a parameter change or a topic's end needs notice of
  `max_cutoff_lead`. With the cutoff that far ahead, several future epochs
  can already be fixed when a node retires.
- The deterministic source's seed is hashed behind a length prefix, which
  panics for a field of more than `u32::MAX` bytes (ADR 0049). A seed is
  one byte string of a parameters datum, and what reads datums from a chain
  bounds their size far below that (`deviations.md`, W10-3).
- The tests were written first and run against bodies that refuse or
  answer nothing: of 95, 87 failed. The eight that passed need nothing
  from those bodies (a schedule's accessors, two cases whose answer is
  `None`, and five properties that hold of a function that always
  refuses). One of the 87 held a bound on the seed's length that no test
  could reach, and went with the bound; two were added later, so there
  are 96.
- With the code written, 122 single changes were made to the three files,
  one at a time, in a copy of the crate. 121 made at least one test fail,
  and each of the eight tests above failed under at least one. The one
  that passed changes no value (a schedule without a pending change counts
  one epoch at a length of 0 where it counted none). A change to the time
  of a slot more than two million slots from the anchor passed at first:
  the properties covered small distances and distances at which the
  answer saturates. The two properties far from the anchor, and the
  examples three thousand million slots from it, were added for it.
- The review of the package (`analysis.md`, Addendum 12) found four single
  changes outside those 122 that passed every test, each of which changes
  a value: a system time before the Unix epoch read as 7, one beyond 64
  bits of milliseconds read as 0, the text of a failing nonce source
  dropped from `Unavailable`, and a cache of nine nonces. The 122 did not
  include them, and the sentence above holds for the 122 only. It also
  found that three of the properties over the whole 64-bit range drew the
  epoch, the schedule and the descriptor apart from one another, so that
  few cases had a start or a cutoff to assert on (the review counted a
  cutoff in one or two cases of 256). Each of the four changes now fails a
  test. The three properties draw the epoch from those the schedule has a
  start for, and the descriptor and the margin from what the start leaves
  room for, and assert on every case; two tests with a fixed seed hold
  that the cases are spread over the classes the properties are about.
  There are 104 tests in the three files (43, 41 and 20).

## Alternatives considered

- **A cutoff a fixed number of slots before each epoch** (`start − lead`
  for every source). Simple for a validator. With the ledger nonce it
  satisfies the CIP's ordering only when the lead covers a whole ledger
  epoch, the window and the margin, for every epoch: about a week on a
  network with five-day ledger epochs. Counting from the fixing slot gives
  between the window plus the margin and that figure.
- **The cutoff as node configuration.** Two nodes with different leads read
  different snapshots and refuse each other with nothing to say why.
- **Epochs aligned with ledger epochs only**, refusing any other length.
  Rotation could then be exercised once a day on the shortest public
  network, and it is a special case of the rule adopted.
- **"The current ledger nonce" at the time an epoch starts.** For every
  epoch but the first of a ledger epoch the value is public before the
  cutoff, so an adversary computes its placement before it registers.
- **The nonce of the ledger epoch before the one the epoch starts in**, so
  that η is readable early. It adds a whole ledger epoch of registration
  latency and removes only the short wait at a boundary.
- **A value per block.** Cheap for the producer of that block to grind;
  the CIP prices that against the bucket count. Not decided here.
- **η as the source value itself**, without the deployment and the index.
  Two deployments on one network would draw the same topologies over
  overlapping identities, and epochs inside one ledger epoch would not
  rotate.
- **The schedule as an origin and the history of lengths** (ADR 0048 read
  literally). After the first promotion the current output no longer holds
  the earlier lengths, and a node that joins then cannot derive the slots.
  Dividing by the latest length renumbers past epochs, as the CIP notes.
- **Accepting the deterministic source anywhere, behind a configuration
  flag.** A flag can be set by mistake on the one deployment where it
  matters; the kind of chain cannot.
- **A margin floor of one slot for every source**, leaving the rest to the
  deployment. The floor is where a deployment's mistake would otherwise go
  unnoticed until it is exploited.
- **An unbounded nonce cache, or none.** The first grows with chain data;
  the second asks the indexer again for every epoch of a ledger epoch,
  each time a snapshot is prepared.
- **A trait with an associated error for the nonce source**, in place of
  `ChainError`. The beacon is held as a boxed trait object, and the two
  implementations (the memory chain, the indexer client) both fail as a
  chain source fails.
