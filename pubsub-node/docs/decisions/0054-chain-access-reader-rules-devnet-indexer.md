# ADR 0054: Chain access: source trait, reader rules, devnet file chain, indexer reader

**Status**: Accepted. **Amended on 2026-12-06 after the review of WP13** (`analysis.md`, Addendum 18): a registration that says it is withdrawing is no entry; of several spent node outputs with one key the valid one is continued; a topic output that derives nothing is not held; `apply` reports a topic left without an entry; differences 17 to 22 below. The check of those changes (Addendum 19) corrected what difference 21 says of the cases that change, and what the validator is relied on for once an entry is withdrawing. **Amended on 2026-12-06 with WP17**: the follower as built ("The follower" below; `deviations.md`, W17-1 to W17-13), and as changed after its review (`analysis.md`, Addendum 22).
**Date**: 2026-12-06
**Feature**: 018-cip-reference-node (work package WP13; the devnet file chain is built by WP16, the follower by WP17, the indexer reader by WP37, which amends this record)
**Source**: `specs/018-cip-reference-node/design/DESIGN.md` sections 11.1 to 11.5, 19 and 21; `design/epochs-chain.md` decisions D5 and D12 to D18, sections 2.5 to 2.7 and 7
**Related**: ADR 0048 (the epoch as a slot schedule), ADR 0049 (the CIP's encodings), ADR 0050 (which 32 bytes are a node key), ADR 0053 (the beacon, the registration cutoff, `ChainError` and the ledger nonce source)

## Context

In the CIP profile a node takes three things from the chain: the
deployment's parameters, the node registry and the topic registry. The CIP
has every node derive an epoch's topology from "the registration-cutoff
snapshot", read at one chain position "identically by every node"
("Identity and keys", "The snapshot and the registration cutoff"). Two
nodes that read the registries differently derive different topologies and
refuse each other's links, so how the registries are read is part of the
protocol as it is implemented, not a detail of one node.

Three things had to be decided.

- **Where chain data comes from.** A devnet on one machine has no ledger
  node. A Cardano network is reached through an indexer. Tests need a chain
  they can script, roll back and feed with hostile transactions.
- **Which outputs are entries.** The CIP states what a registration has to
  satisfy: authorised by the operator credential and carrying a proof by
  the node identity key ("Identity and keys"), locking the deposit, one
  entry for one identity ("Lifecycle and the registration cutoff", step
  1); a topic identifier "derived from the transaction's first ordinary
  spending input" ("The topic registry", step 1); "Exactly one parameter
  output MUST exist per deployment" ("The parameter output"). It places these
  on "the on-chain registration rules" and on "the validator". But a
  spending validator runs when an output at its address is *spent*. Paying
  to a script address runs nothing. Anyone who can submit a transaction can
  create an output at a registry with any datum. The contracts in this
  repository define spending validators only, and none of them could be
  compiled in the environment this was built in. A reader that took every
  output at a registry for an entry would let one adversary register
  thousands of identities for the ledger's minimum output value each, take
  a key or a topic identifier that belongs to someone else, or put a second
  entry with another policy beside an existing topic.
- **How a snapshot is made from what was read**, so that every node makes
  the same one.

## Decision

**All chain data comes through the blocking `ChainSource` trait. A registry
index applies confirmed transactions in chain order and enforces the
reader's rules: a single parameter output, the registration proof, the
operator's signature, the deposit, that a registration is active, the
topic identifier's derivation, and that the earliest registration wins.
The devnet is an append-only log file that every process reads
identically. The reader for a Cardano network speaks to a Koios indexer,
behind the opt-in `indexer` feature, which adds `ureq`. A chain held in
memory stands in for both in tests.**

### The source

```rust
pub trait ChainSource: Send + 'static {
    fn network(&self) -> NetworkKind;
    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError>;
    fn tip(&mut self) -> Result<BlockRef, ChainError>;
    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError>;
    fn transactions(&mut self, watched: &[Hash28], after: u64, upto: u64)
        -> Result<Vec<ChainTx>, ChainError>;
    fn ensure_block_after(&mut self, _slot: Slot) -> Result<(), ChainError> { Ok(()) }
}
```

The trait is blocking and object-safe and has one owner, the follower's
thread. It gives no state: `transactions` returns the transactions in
blocks above `after` up to `upto` that pay to, or spend an output at, one
of the watched payment credentials, in chain order, and the state at any
position is rebuilt from them locally. A source therefore needs nothing
that a plain indexer does not have, and a rollback is handled by building
the state again from a kept position.

A source is trusted for what a ledger decides and nothing else: that the
transactions it returns are in the chain in that order and are valid, that
the inputs it lists are all of a transaction's ordinary spending inputs
and none of its reference or collateral inputs, and that the required
signers it lists are those the ledger verified signatures for. What the
transactions *say* is trusted for nothing. Every datum, value and output
below is written by whoever submitted the transaction.

### The index and the reader's rules

`RegistryIndex::apply` takes one transaction at a time, in increasing
position, and `view` gives the registries after the last one applied. The
index holds every unspent parameter output, every unspent output at the
node registry whose datum decodes, and every unspent output of a topic
(rule T), and for each registry output the place its lineage started.

**Lineage.** An output at a registry that carries the node key (or the
topic identifier) of an output the index holds and the same transaction
spends *continues* it: it stands where the spent output stood. Any other
output starts a lineage at its own place, the transaction's position and
the output's index. Among outputs with one key or one identifier the
order of precedence is by the place the lineage started, then by output
reference.

When a transaction spends several node outputs with one key, an output
with that key continues the first in precedence among those that were
valid, or among them all if none was. An output that is no entry can be
paid to the registry by anyone, ahead of a registration; it takes nothing
from an entry it is spent with.

**Rule P, the parameter output.** A parameter output is an output at the
parameter script whose inline datum decodes as parameters and, when the
deployment names a token, that holds exactly one of it. The view exists
only while there is exactly one (`ParameterAbsent`, `ParameterAmbiguous`).
The registry pair, the beacon, the cutoff margin, the minimum notice, the
deposit and the withdrawal delay of the first parameter output ever read
stay the measure: a later output that states another value for one of
them gives no view (`RegistriesChanged` for the pair,
`ImmutableFieldChanged` for the rest) for as long as it stands. The epoch
length, the anchor, a pending change and the authority may change.

**Rule N, node entries.** An output at the node registry is valid if all
of these hold:

- the operator authorised it: the operator is a verification key hash and
  that hash is among the required signers of the transaction that started
  the lineage, or of the transaction that last changed the operator. While
  a continuation keeps the operator, the answer is the spent output's,
  whichever it was;
- the lineage started active: the output that started it stated the
  active state. A registration runs no script, so one that says it is
  withdrawing states a `claimable_from` that nothing computed, and its
  deposit could be claimed at once. It is no entry, and neither is what
  continues it;
- the output holds at least the parameters' deposit in lovelace, and the
  datum states at least that deposit;
- the proof in the datum is a signature by the node identity key over the
  key and the operator's hash, as the CIP's registration proof.

Of the valid outputs with one node key the first in precedence is the
entry. The others are not entries, whatever they state. An entry that
retires is continued as a withdrawing one, which spends it and so runs the
registry's script; it is an entry until its output is spent.

**Rule T, topic entries.** An output at the topic registry is an output
of a topic if it continues one, or if its identifier is the one the CIP
derives from the smallest input of the transaction that creates it. A
transaction with no inputs derives nothing. Of the outputs of one topic
the first in precedence is the entry. Any other output at the topic
registry is read as nothing: it is counted, the index does not hold it,
and a transaction that spends it spends nothing of the registry.

What each rule shuts out is in "Consequences".

Proof and derivation are behind the trait `RegistryRules`, so that the
index is tested apart from the cryptography; `CipRules` is the
implementation a node uses, over `cip::registration::verify_proof` with
strict Ed25519 verification and `cip::topic_id::derive`.

`apply` returns, for every topic the transaction spent an output of or
created an output for, the policy of the topic's entry after it, or that
the topic has no entry after it. That is what the follower feeds to an
epoch's `NarrowingAccumulator` once the epoch's cutoff has passed (ADR
0053). A topic with no entry is reported so that it can be narrowed to
nobody: a topic whose entry went away after the cutoff would otherwise
keep every publisher of the epoch's snapshot.

### What is watched, and when

The index is asked which credentials it has to be given transactions for:
the parameter script, and from the first parameter output on, the two
registries that output names. Registry outputs count from the transaction
that creates the first parameter output: inside one transaction the
parameter outputs are read first. Outputs a registry received before that
are not read.

A source that was asked for the parameter script alone leaves the
registries' outputs out of the transaction that names the registries. The
follower therefore applies a fetched range to a copy of the index. If the
watched set changed, it discards the copy and asks for the same range
again with the new set. `RegistryIndex` is `Clone` for this.

### The follower

Built by WP17 (`src/chain/follower.rs`), after DESIGN 11.7. One poll
(`FollowerCore::step`) reads the blocks that lie the confirmation depth
below the source's tip, keeps the registries at that horizon, and gives
the endpoints of the node entries when they change, the narrowings of the
epochs given when a confirmed policy state changes one, and the inputs of
each epoch once a block after its cutoff is confirmed and the beacon has
its randomness. What the design leaves open, and what was built
otherwise than it says, is decided as follows; `deviations.md`, W17-1 to
W17-12, has the reasons, and W17-13 the tests.

- **A range is applied whole or not at all**, to a copy of the index. It
  is fetched a second time when the copy watches other credentials than
  were asked for, and a source whose second answer does not settle it is
  not followed (W17-4).
- **An answer that cannot be the chain is a source that did not answer**:
  transactions out of the chain's order (`OutOfOrder`) or outside the
  blocks asked for, slots that go back, a block of another height. The
  status is `Unavailable`, nothing is applied, and the next poll asks
  again. A cutoff is final only if what is read later lies later, so the
  source is held to it (W17-5).
- **Registries that make no snapshot** at a final cutoff
  (`SnapshotError`, either kind) make the epoch `ParameterUnreadable`
  (W17-1).
- **A topic left with no entry** (`None` in `Applied::policies`) is
  observed as a policy restricted to nobody, so the epoch's narrowing
  permits no key on it from then on (W17-2; difference 22).
- **The node outputs an index holds are not bounded by the follower.** A
  bound that is not the protocol's would make two readers hold different
  outputs and build different snapshots, and a reader that stopped at a
  bound could be stopped by whoever pays for that many outputs (W17-3;
  difference 9).
- **The transactions kept are those after the last cutoff read**, not
  every transaction read: the cursor index only moves forward and drops
  what it applies (W17-6).
- **Statuses**: which epoch is named when there is no schedule to name
  one by, what is said of an epoch the schedule does not place or the
  beacon refuses, and that a status is given at every poll (W17-7).
- **Confirmed history that changes** is noticed by the horizon's hash, by
  a tip below the horizon, and by the source's own word. The chain is
  read again from its start. Every epoch given before, also those the
  wall clock has left, is measured against it: given again if the same,
  `SnapshotDiverged` and then the inputs as they are now if not. Where
  the parameters at the horizon give such an epoch no cutoff because the
  schedule is anchored at a later epoch, or cannot be read at all, the
  epoch is read at the cutoff of its snapshot. An epoch given again with
  other narrowings than were last given for it has them in a `Tip` after
  the inputs, since a node in the epoch takes no inputs for it twice
  (W17-8).
- **`SnapshotKeys`** is the union over the epochs the follower follows
  (those given, up to `prepare_ahead + 1 + 4`), given before the `Inputs`
  that change it and only when it changes (W17-9).

`follower_loop`, which maps these outputs to events and to the address
book, is WP18's.

### The snapshot

`build_snapshot(view, deployment, cutoff)` turns a view into the
`RegistrySnapshot` the core is handed (ADR 0053). A node entry's 32 bytes
become a key through `parse_public_key` (ADR 0050); an entry whose bytes
are not a key the node accepts is left out, since no signature verifies
under it. A node's topics are kept as listed. A restricted policy's keys
are kept as the 32 bytes the datum lists and are not held to be keys: a
listed key under which nothing verifies authorises nobody. The schedule is
`EpochSchedule::from_parameters`. The digest is `snapshot_digest`, written
to the snapshot's field.

### The chain in memory

`MemoryChain` is a ledger model for tests: blocks of transactions are
pushed, the blocks above a height can be taken away again
(`rollback_to`), and ledger epoch nonces are set by hand. A transaction
that spends an output an earlier one spent, or that has the identifier of
an earlier one, stays in its block and takes no effect, as on the devnet
chain. It implements `ChainSource` and `epoch::LedgerNonceSource`. A tip
beyond the confirmed prefix is a block pushed, rolled back and replaced.
A transaction's index is its place in its block as pushed, counting
those that took no effect. Asked for a block (`ensure_block_after`), the
chain makes none and keeps the slot it was asked for
(`block_requests`).

### The devnet file chain and the indexer reader

These are decided here and built later.

- **Devnet (WP16).** A directory with `genesis.toml` and an append-only
  `chain.log`, one record per line: a transaction or a tick. Line *n* is
  block *n*. Every process that reads the file applies the same rules, so
  all agree on every block hash and on which transactions took effect. The
  devnet has no signatures on transactions; a record's signers are taken
  as a ledger's verified required signers would be. That is a property of
  the devnet and is recorded with it (ADR 0061).
- **Cardano networks (WP37).** A reader over the Koios HTTP interface,
  compiled only with the `indexer` feature, which adds `ureq`. Its
  endpoints, and whether they expose required signers, could not be
  verified from the environment the design was written in. WP37 verifies
  them and amends this record.

### Datums

Datums are read as Plutus Data by the crate's own reader
(`chain::plutus_data`, WP10), not by `minicbor`, which DESIGN 18 lists for
them. The reader bounds nesting, the number of values and what it
allocates, and it was written and tested with the datum layouts
(`deviations.md`, W10-6). The layouts are this implementation's proposal
for the shapes the CIP leaves to the contracts;
`docs/contract-requirements.md` records them with what the validators
have to enforce.

### Where the design documents differ, and what was built

The design documents were written before the code. Where they and the
code differ, the code is as below, and this section is the record.

1. **`apply` returns a result.** DESIGN 11.3 has `apply(&mut self, tx)`
   with the comment "positions strictly increasing". The order is the
   caller's promise, and the caller gets its transactions from a source.
   A source that returns them out of order would otherwise corrupt the
   index silently or have to panic. `apply` returns
   `Result<Applied, OutOfOrder>`: a transaction whose position is not
   after the last one applied is refused and the index is as it was.
2. **`apply` reports the policies of the topics it touched** (`Applied`).
   DESIGN 11.4 has the accumulator fold "every winning topic entry created
   after an epoch's cutoff", and gives the follower no way to learn which
   those are. The report includes a topic whose entry changed because the
   output before it in precedence was spent, and a topic that has no
   entry after the transaction, with `None` for its policy (difference
   22).
3. **Outputs are read by index, and which of two spent outputs with one
   key is continued does not depend on the order a source lists outputs
   and inputs in.** The design does not say; without it two sources could
   make two views of one chain. Which one it is: difference 19.
4. **The parameter outputs of a transaction are read before its other
   outputs**, so that a devnet's genesis transaction can create the
   parameter output and the first entries together. DESIGN 11.3 numbers
   the steps and does not say whether a transaction's own parameter output
   counts for its other outputs.
5. **`watched` and the second fetch.** DESIGN 11.3 has `watched()`; the
   rule that a range is fetched again when the set changes is new, and
   with it `RegistryIndex: Clone`. The follower (WP17) implements it.
6. **An output reference seen twice replaces what the index held under
   it.** A ledger never produces one twice; a faulty source or a devnet
   file could. One reference holds one output.
7. **The token quantity is summed with a check.** A source may list one
   token in several rows. Quantities that do not add up within 64 bits
   are not "exactly one".
8. **`unread()`** counts the outputs at a watched credential that were
   read as nothing (step 5 of DESIGN 11.3 says "counted"; the accessor is
   named here). The count saturates.
9. **The index keeps node outputs that decode and are not valid.** They
   can be spent and continued like any other, and what continues them
   stands where they stood and can be valid, so the index cannot forget
   them. Their number is bounded only by what the ledger asks of whoever
   creates an output: every one of them locks at least the minimum output
   value, which its creator can take back by naming itself the operator.
   `node_outputs()` gives the
   number, for a status view. Topic outputs that are not valid are not
   kept (difference 21).
10. **`build_snapshot` returns `SnapshotError`**, not the `ScheduleError`
    of DESIGN 11.4 and appendix B 2.6. `snapshot_digest` answers `None`
    for a snapshot with no layout (`deviations.md`, W12-1; `analysis.md`,
    F96). What `build_snapshot` makes always has one, except with more
    than 2^32 − 1 entries, which no type excludes. `SnapshotError` has
    `Schedule(ScheduleError)` and `NoDigest`. There is no `expect`, no
    digest of zeroes and no variant added to `ScheduleError`. The step
    that computes the digest is a function of its own, tested with a
    snapshot that has a key of 31 bytes.
11. **`publication_policy`** is public beside `build_snapshot`: the
    follower needs the same conversion for the policies `apply` reports.
12. **`CipRules`** is built here. The design names the trait
    `RegistryRules` and no package for its production implementation.
13. **`MemoryChain` takes `MemoryTx`, with the identifier given.** The
    devnet's transaction type and its identifier derivation
    (`DevnetTx`, DESIGN 11.5) are WP16's. A transaction pushed with the
    identifier of an earlier one takes no effect, which is the model's
    counterpart of the devnet rule that an identifier matches the content.
14. **`MemoryChain`'s block hash** is SHA-256 over the parent's hash and
    the block's content, with counts and lengths written out. The devnet's
    is over the parent's hash and the line of the file. The two chains
    agree on heights, slots, which transactions take effect and the views
    read from them, not on block hashes. DESIGN 11.5 has a property test
    in WP16 compare "the same blocks and views"; with this difference it
    compares the blocks without their hashes.
15. **A range above the tip is refused** by `MemoryChain`
    (`ChainError::Unavailable`), in `block_at` and in `transactions`. An
    empty answer would read as if the chain had those blocks and nothing
    was in them.
16. **A block's slot is never below its parent's.** A block pushed with an
    earlier slot gets the parent's, as on the devnet; its hash is over the
    slot as pushed.
17. **`MemoryChain` makes no block when asked for one.** DESIGN 11.5 calls
    it "the same model" as the devnet chain, whose `ensure_block_after`
    appends a tick. The blocks of a chain in memory are pushed by the test
    that holds it, so a tick of its own would come between the blocks a
    test scripts. `MemoryChain` keeps the slot of every call instead
    (`block_requests()`), which is what a test of the follower needs to
    see that the call was made; the test pushes the block.
18. **A transaction's index on `MemoryChain`** is its place in the block
    as pushed, counting the transactions that took no effect. On the
    devnet it is 0, one record being one block; a source over a ledger
    gives the ledger's index. The index asks only that positions
    increase.

The next four were made after the review of WP13 (`analysis.md`,
Addendum 18). Differences 19 to 21 are corrections to the rules of DESIGN
11.3: each changes which outputs are entries, for every reader alike.

19. **Of several spent node outputs with one key, the first in precedence
    among the valid ones is continued**, and the first of all only if
    none was valid. DESIGN 11.3, step 1, has "the smallest lineage root
    among the spent entries, with that lineage's flags". With that, an
    unsigned copy of a registration, which anyone can pay the registry
    ahead of the registration it copies, was the smallest: an operator who
    spent the copy and the entry in one transaction, to take back the
    deposit in the copy, got a continuation that inherited the copy's
    missing authorisation, and had no entry. The corrected rule gives no
    earlier place than continuing the valid output alone would.
20. **A node lineage has to start active** (rule N). DESIGN 11.3 does not
    read a node entry's state. The CIP has the retirement validator
    compute `claimable_from` "when the entry becomes withdrawing"
    ("Lifecycle and the registration cutoff", step 4), and no validator
    runs when an output is created. A registration written as withdrawing
    with `claimable_from` 0 was an entry: its key was a registered
    identity, and so a publisher on every open topic of the snapshot, for
    a deposit that could be claimed in the next block, where the CIP has
    the withdrawal delay limit "how quickly capital can be reused for new
    identities" ("The node registry"). The state is read where a lineage
    starts and the answer inherited, like the operator's authorisation:
    retiring spends the entry, and the validator answers for that. It
    answers as well for every later update of the entry, which has to
    leave the state as it is: the reader reads no `claimable_from`, so an
    update that could lower it would undo the delay
    (`docs/contract-requirements.md`, N2 and N4).
21. **A topic output whose identifier was not derived is not held.**
    DESIGN 11.3, step 4, tracks every output at the topic registry whose
    datum decodes and records `derivation_ok`, which a continuation
    inherits. An output with `derivation_ok` false can never be an entry
    and neither can what continues it, so holding it bought nothing, and
    anyone could add such outputs to every reader's index for the minimum
    output value each, which they could take back; each also made `apply`
    report the real topic's policy again. Such an output is read as
    nothing and counted in `unread()`. Because it is not held, a
    transaction that spends it and creates an output with its identifier
    starts a lineage, which counts only if that transaction derives the
    identifier. Two cases change, both for the better, and both are of a
    copy that someone paid the registry before the topic was created. A
    creating transaction that also spends the copy creates the topic,
    where under the design's rule its output continued the copy and the
    topic could never exist. And a transaction that spends an output of
    the topic together with the copy continues the topic's output, where
    under the design's rule the copy was the smallest lineage root among
    those spent, the new output took its place and its flag, and the
    topic lost that output for good: the entry, in the common case of a
    topic with one output, and then the topic. The views of the two rules
    agree in every other case. A copy paid after the topic was created
    stands behind every output of the topic, so under the design's rule
    too it took nothing from one it was spent with. And where a
    transaction spends no output of the topic, the rules differ only if
    it spends a copy and derives the identifier, which is the first
    case; that can happen once, since an identifier is derived from one
    output reference and that reference is spent once.
22. **`Applied` reports a touched topic that is left without an entry**,
    with `None` in place of a policy. As first built it listed only the
    topics that had an entry after the transaction. A topic's entry can
    go away after an epoch's cutoff with nothing in its place: spent with
    no continuation, or continued with a datum that does not decode or
    with an output paid elsewhere, which a validator that enforces
    `docs/contract-requirements.md` C1 does not allow before the topic
    has ended. A report of entries only said nothing then, and the epoch
    would have kept every publisher of its snapshot. What the follower
    observes for `None` is WP17's to state; a restricted policy that
    lists nobody is the reading that does not fail open. WP17 built that
    reading ("The follower" above).

### How the tests were shown to be able to fail

The tests of the index were written before its bodies and run against
bodies that read nothing: 50 of 52 failed. The two that passed were the
batching property and the rollback property, which compare one reader with
another and hold for a reader of nothing; each fails under several of the
changes below. The eight tests of `build_snapshot` failed before its body
was written. The tests of `MemoryChain` were written with it and were not
run against empty bodies.

Afterwards single changes were made to a copy of the three files outside
the checkout, one at a time, and the chain tests run against each: 137
changes, 73 to the index, 52 to the chain in memory and 12 to
`build_snapshot` and `publication_policy`. Each drops or weakens one
thing: a rule (a comparison turned, a condition dropped, a check answered
with yes), a step (an output not forgotten, a spent output not recorded,
a rollback that keeps a map), an order (first for last, the sort
dropped), or a field left out of an answer or of the block hash.

- Writing the list showed three things no test held: that outputs are
  read by index whatever order a source lists them in, that a continued
  topic keeps its place, and which of two spent outputs with one topic
  identifier is continued. Three tests were added before the run, and the
  generated histories were given copies of topics. Four of the changes
  fail one of these tests and no other.
- Of the first 131 changes, 127 failed a test. Four passed all: a
  parameter output put under a reference the index already held as an
  entry left the entry in place; the bytes of a token's name and the
  bytes of a datum could be left out of the block hash, because the
  examples changed their length with their content; and an output with no
  datum could go unmarked in the hash. A test of the first, a test that
  compares a block's hash with SHA-256 over the content as the test
  writes it out, and two changes of equal length in the existing example
  were added. All four then failed, and so did six further changes to the
  hash written afterwards (a count or a length left out, the marker left
  out, the counts little-endian).
- At least twelve of the changes fail the batching property, among them the
  watched set short of a registry and outputs counted at a credential
  that is not watched.

**What the list did not show.** "Each of the 137 fails a test" was true of
one run of each. Some of them failed only a property over generated
histories, which fails or passes with the cases a run happens to draw.
The review of WP13 made five single changes that passed every test in its
runs:

- the output index left out of the place a node lineage starts. No
  example failed; `the_view_is_what_the_rules_say` failed in some runs
  and passed in others (it passed 7 of 14 in one reviewer's count and 3
  of 10 in another's);
- the parameter output kept when an entry is read under its reference;
- `MemoryChain` counting an output as spent at a credential only if an
  earlier block created it;
- `MemoryChain` numbering only the transactions that took effect;
- `build_snapshot` writing a fixed retention.

This record names the kinds of change that were made and not the changes,
so it cannot say which of the five were among the 137. Each now fails an
example test that does not depend on what a run draws. The tests of
`MemoryChain`, which were not written first, got three examples for what
happens inside one block.

The rollback property of the index was a finding of the same kind. Both
of its sides were indexes built from nothing over a chain, so it held the
source's rollback and nothing of the index. It now also goes on from a
copy of the index kept at the fork, while the index it was copied from
reads the blocks that are then replaced. It fails when the copies of an
index share the count of unread outputs.

The rules changed after the review (differences 19 to 22) were written
tests first. Nineteen single changes were then run, in a copy outside the
checkout, and each failed a test: the five above; three to the active
start of a lineage; three to which spent node output is continued; five
to which topic outputs are held, continued and reported as touched; and
one each to the report of a topic without an entry, to the count of node
outputs and to the note of a block request. Of the three to which spent
node output is continued, the design's rule (the first in precedence,
valid or not) failed the example and passed the generated property in
that run: a valid and an invalid output of one key continued as one
occurs in about 5 of 256 generated histories.

The check of those changes added one example, for the second case of
difference 21: an output of a topic spent with a copy planted before the
topic. Three changes were run against it, one at a time, and each
failed it: an underived output held as an output of the topic, no output
continuing a spent one, and the design's rule as DESIGN 11.3 has it,
under which the topic is left with no entry.

A record of this kind is of the runs that were made. A change that fails
only a generated property can pass another run; where the review found
one, it now has an example.

## Consequences

**What each rule shuts out.** Each of these is a test in which a
transaction anyone could submit tries it.

- *A second parameter output.* With a token, an output without exactly
  one of it is not read; the one-shot policy leaves one output that can
  hold it. Without a token, which is for a devnet only, a second output
  with a datum that decodes makes the parameters ambiguous and every node
  stops deriving epochs, as the CIP has it for an unreadable output.
- *Parameters that move.* A parameter output that names other registries,
  another beacon, margin, notice, deposit or delay gives no view. Nodes
  that read the earlier values never follow it.
- *A key that is not the registrant's.* Without the node key's proof over
  the operator, no entry. A copy of someone's registration, proof and all,
  needs that operator's key among the required signers. An unsigned copy
  is no entry, and spent together with the entry it takes nothing from it.
- *An operator that did not agree.* A registration naming an operator whose
  key did not sign the transaction is no entry, and stays none however it
  is continued, until a transaction changes the operator to one that
  signs.
- *An entry without the deposit.* An output holding less than the deposit,
  or stating less, is no entry, at registration and at every
  continuation. An identity costs the deposit for as long as it stands.
- *An identity without the withdrawal delay.* A registration that says it
  is withdrawing, with an epoch of its own choosing to claim from, is no
  entry and stays none however it is continued. An entry becomes
  withdrawing only by being spent, where the validator computes that
  epoch. That an update of the withdrawing entry does not change the
  epoch afterwards is the validator's too.
- *A second entry for a key.* The first in precedence is the entry. A
  later registration of the same key changes nothing, whatever it states,
  and an output that is no entry does not take the place of one.
- *Standing borrowed from another output.* A continuation stands where
  the output with *its* key stood. Spending an old entry lends its place
  to no other key or identifier.
- *A topic identifier that was not derived.* An output with an identifier
  its creating transaction does not derive is read as nothing. What
  spends it and makes it again is held to the derivation in its turn. A
  derived identifier cannot be made twice, because the output reference
  it is derived from is spent once.
- *Junk.* An output with no datum, or one that does not decode, is counted
  and has no other effect. Neither it nor an underived topic output is
  held, so neither adds to what a reader keeps. Node outputs that decode
  are held whether or not they are entries (difference 9).

**What the reader does not check, and so relies on.** A continuation
keeps the operator's authorisation and a topic's standing without a new
check, because spending an entry runs the validator. The validators have
to enforce what `docs/contract-requirements.md` lists: that only the
operator spends a node entry and only the owner a topic entry, that the
parameter fields named in rule P never change and the token stays with
the output, the notice periods, and the withdrawal delay: that
`claimable_from` is computed at retirement, that no update changes the
state of an entry, and that the claim waits for that epoch. Appendix E,
7.2 (C-N3) lists what an update leaves unchanged without the state;
requirement N2 has it. Until contracts
exist that do, a deployment on a Cardano network has these on trust. On a
devnet there are no validators at all, and the tools that write the chain
keep to the rules.

**A registration proof does not expire and names no deployment.** The
proof is over the node key and the operator's hash and nothing else (ADR
0050, "Consequences"; `analysis.md`, F28), and the reader checks nothing
else of it. So an operator a node key once signed a proof for can
register that key again without the key's holder: after the entry was
handed to another operator and that operator retired and claimed, or
first in a second deployment on the same chain. That operator signs the
transaction and pays the deposit, so the registration passes every rule.
Because the earliest registration wins, a later registration of the key
by its holder then stands behind it for as long as the first operator
leaves the output unspent, and that operator sets the key's topics and
endpoints meanwhile. The reader cannot close this: the bytes of the
proof are the CIP's. It is CIP feedback (the note on WP39 in `tasks.md`
carries it: bind the deployment into the proof, or let a key revoke an
operator), and `docs/contract-requirements.md` tells an operator to
replace a node key whose earlier operator is no longer trusted, not to
register it again.

**The chain in memory makes no block of its own.** A test of the follower
sees that `ensure_block_after` was called through
`MemoryChain::block_requests`, and pushes the block itself (difference
17).

**Script operators are not accepted.** A reader cannot see from indexer
data whether a script's conditions were met. A registration whose
operator is a script hash is no entry in this version (DESIGN 21, item 2,
for the owner to decide). The CIP allows script operators ("Identity and
keys"); the difference is item 18 of the feedback list in DESIGN 20.

**An entry registered without the operator's signature is not repaired by
an update that keeps the operator.** The answer is inherited. Such an
entry is retired and registered again, or its operator changed. This is
the design's rule and is the simpler one to state to a contract author:
the reader asks for the signature exactly where no validator can.

**Entries before the parameter output are lost.** A deployment creates
its parameter output first, or in the same transaction as its first
entries.

**One reading for all sources.** The devnet reader, the indexer reader
and the chain in memory hand the index the same `ChainTx` values, and the
index reads them independently of the order of outputs and inputs and of
how the transactions were divided among fetches. Two nodes on different
sources make the same snapshot digest or find out by comparing it.

**No new dependency in this package.** `ureq` comes with WP37 and the
`indexer` feature only.

**The prototype profile is untouched.** Nothing in it reads a chain; the
modules are new, and `tests/experiments_pin.rs` passes with its digests
as they were.

## Alternatives considered

- **Trust every output at a registry address.** Rejected: it has no cost
  per identity beyond the minimum output value, and lets anyone take a key
  or a topic. See "Context".
- **Wait for a minting policy that guards creation.** The contract
  requirements list one as a later step. The reader's rules stay correct
  beside it and do not depend on it; a reader that depended on it could
  not run against contracts that do not exist yet.
- **Latest registration wins.** Rejected: an entry could then be displaced
  by anyone able to make a later valid-looking output for the key. With
  the earliest winning, nothing a later transaction creates changes who
  holds a key.
- **Check the operator's signature at every continuation, not only at
  registration and at a change of operator.** Sound, and stricter. Not
  taken: the design has the reader check where no validator runs and
  leaves what a spend has to satisfy to the validator. Taking it later
  would turn entries into non-entries, so it would need a new deployment
  or an agreed epoch, like any change to these rules.
- **A source that returns state at a position** (the unspent outputs at an
  address at a slot). Rejected: indexers answer it for the tip, not for a
  past position, and the registration cutoff is a past position by the
  time it is confirmed.
- **An asynchronous source trait.** Rejected: the follower is one thread
  that polls; a blocking trait keeps the source free of a runtime and
  simple to implement for a file and for a test.
- **`minicbor` for datums.** Rejected in WP10 (`deviations.md`, W10-6).
- **Panic on a transaction out of order.** Rejected: the order comes from
  a source, which is outside the node. See difference 1.
