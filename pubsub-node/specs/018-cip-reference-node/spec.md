# Feature Specification: CIP reference implementation of the pubsub node

**Feature Branch**: `018-cip-reference-node` (the feature identifier; the git
branch that carries the work is assigned by the project owner)

**Created**: 2026-12-04

**Status**: Draft

**Input**: the unified design and its work plan, recorded verbatim in
[`design/`](design/):

- [`design/DESIGN.md`](design/DESIGN.md) — the single authoritative design
  ("DESIGN n" below is its section n);
- [`design/PLAN.md`](design/PLAN.md) — the work packages WP01 to WP43;
- the five area documents the design names as its appendices:
  [`design/encodings-keys-profile.md`](design/encodings-keys-profile.md) (A),
  [`design/epochs-chain.md`](design/epochs-chain.md) (B),
  [`design/transport-wire.md`](design/transport-wire.md) (C),
  [`design/recovery.md`](design/recovery.md) (D),
  [`design/runtime-devnet.md`](design/runtime-devnet.md) (E).

Where this specification and `design/DESIGN.md` differ, the design wins and
the difference is a defect of this file, to be recorded in
[`analysis.md`](analysis.md). This file restates the design as user-visible
requirements so that coverage can be checked; it adds no requirement of its
own. The protocol specification is the CIP at `../docs/cip/README.md`
("CIP l.N" is its line N), read-only.

**What is being built.** `pubsub-node` today is a prototype: mock signatures,
its own byte encodings, in-memory registries and an in-process network, driven
by a deterministic experiments framework. This feature turns the same crate
into a CIP-conformant reference implementation that runs as separate
processes with Ed25519 keys, reads its registries from Cardano (a devnet file
chain first, a testnet through an indexer second), rotates dissemination
epochs on agreed randomness, and recovers missed messages — while the
prototype profile and the experiments keep their behaviour and bytes exactly.

"Epoch" in this document always means a dissemination epoch; Cardano's is a
"ledger epoch".

**Decided before this specification and not reopened** (DESIGN, preamble):
Rust in the existing crate; TCP on tokio; node identity is a raw 32-byte
Ed25519 key; topic identifiers are 32 bytes; the epoch randomness is a byte
string with an explicit `u64` epoch index; chain access sits behind a trait
with a file-backed devnet implementation and an HTTP indexer implementation;
version 1 has the refundable deposit only; identity uniqueness is a reader
rule (earliest registration wins); the testnet beacon is the ledger epoch
nonce and the devnet has a deterministic test beacon.

## User Scenarios & Testing *(mandatory)*

The stories follow the slices of `design/PLAN.md` ("Order and the slices it
delivers"). Each slice ends with something that works and can be shown on its
own.

### User Story 1 - The prototype and its experiments stay byte-identical (Priority: P1)

A researcher who uses the experiments framework re-runs a recorded sweep at
any commit of this feature and gets the same bytes as before it started. A
developer who changes the core learns from one test, on every commit, whether
that still holds.

**Why this priority**: the published measurements rest on the prototype
profile. Every other story edits the code the experiments run, so this guard
has to exist first and stay green throughout.

**Independent Test**: `cargo test --features experiments --test
experiments_pin` on the tree before any other change; then change one
prototype gate domain and watch the test fail.

**Acceptance Scenarios**:

1. **Given** the tree before any other package, **When** the pin test runs,
   **Then** six sweeps produce files whose SHA-256 digests equal the recorded
   ones, and two executions of each sweep agree byte for byte.
2. **Given** any later commit of this feature, **When** CI runs, **Then** the
   build and the tests run with all features and the pin test is among them.
3. **Given** a change to a prototype gate domain, pick-draw domain or the
   topic bytes in their preimages, **When** the pin test runs, **Then** it
   fails and names the sweep and the file that moved.

---

### User Story 2 - CIP bytes and keys, pinned by vectors (Priority: P1)

An implementer of another node checks interoperability from this crate's
vectors alone: the message preimage, hash and CBOR, the relay gate, Table 2,
the topic identifier, the link preimage, the registration proof, Ed25519
signatures and the text forms of keys.

**Why this priority**: every later slice signs, hashes or parses these bytes.

**Independent Test**: the vector tests of WP04 and WP05 through the public
API, with no node running.

**Acceptance Scenarios**:

1. **Given** the CIP's message vector, **When** the preimage is built,
   **Then** it is the 150 bytes of the vector, its SHA-256 is
   `4f2a…906c`, and the deterministic CBOR is the 186 bytes of the vector.
2. **Given** bytes from a peer, a file or the chain, **When** they are decoded
   as a message, a key or a datum, **Then** every non-canonical, oversize,
   truncated or trailing form is rejected without a panic and without
   allocating beyond the stated limits.
3. **Given** a secret key file readable by other users, **When** the node
   reads it, **Then** it refuses; a new secret file is created exclusively
   with mode 0600 and is never overwritten.

---

### User Story 3 - A CIP-profile core that links and accepts messages with real signatures (Priority: P1)

A developer builds a CIP-profile node state, feeds it events, and sees the
CIP's link handshake and message checks decided by `apply` alone: links
requested, accepted, rejected and terminated under the epoch's randomness;
messages accepted only from linked peers and authorised publishers, with
Ed25519 signatures.

**Why this priority**: it is the protocol. Epochs, transport and recovery
only feed and consume it.

**Independent Test**: tests through `apply` on a CIP-profile state (WP07,
WP09), with no chain, clock or socket.

**Acceptance Scenarios**:

1. **Given** a valid link Request, **When** it is applied, **Then** the answer
   is Accepted and the link is active; over capacity the answer is Rejected;
   a Request signed for another recipient or another deployment is dropped
   and reported as misbehaviour.
2. **Given** one peer that cycles Request and Terminated any number of times,
   **When** the requests are applied, **Then** exactly one admission is spent
   and the peer is never rejected.
3. **Given** a message that fails check 0 to 6 of the message path, **When**
   it is applied, **Then** it is dropped with that check's cause and the
   state does not change; an invalid signature severs the link.
4. **Given** a prototype state, **When** any sequence of events is applied,
   **Then** no CIP-profile effect is emitted and CIP-profile messages are
   dropped.

---

### User Story 4 - Nodes form the topology from the chain and rotate epochs (Priority: P2)

An operator registers nodes and topics on a chain. Nodes that read the same
chain derive the same snapshot and the same epoch randomness, form the same
links, and re-form them at every epoch boundary. A publisher removed from a
topic's policy is refused at the confirmed tip and stays refused for the rest
of the epoch.

**Why this priority**: without agreed inputs the selection is not verifiable
between nodes.

**Independent Test**: several CIP-profile nodes in one process over the
in-memory network and one shared chain, with a manual clock (WP18).

**Acceptance Scenarios**:

1. **Given** five registered nodes subscribed to one topic, **When** epoch 0
   starts, **Then** they reach the full mesh and a message published at one
   reaches all with the same hash.
2. **Given** a running epoch, **When** the next epoch's start slot passes,
   **Then** the nodes install it with a different randomness and re-form
   their links.
3. **Given** a node registered after the epoch's cutoff, **When** the epoch
   runs, **Then** the node takes part only from the next epoch.
4. **Given** the chain source is unreachable at an epoch's end, **When** the
   end slot passes, **Then** the node holds its topology for a bounded time
   and then stops; when the parameters are unreadable it stops at the end of
   its epoch; it resumes at the next epoch it can install.

---

### User Story 5 - The same over authenticated TCP sessions (Priority: P2)

Two nodes on different hosts authenticate each other's identity keys, bind
the session to their deployment, and exchange link and dissemination messages
in authenticated frames. A stranger who can open TCP connections cannot stop
two honest nodes from having a session, cannot hold their slots, and cannot
make them allocate without bound.

**Why this priority**: separate processes need a transport; the handshake is
where an unauthenticated party meets the node.

**Independent Test**: loopback sockets on ephemeral ports, waits on state and
never on time (WP22 to WP24).

**Acceptance Scenarios**:

1. **Given** two nodes of one deployment, **When** one dials the other,
   **Then** a session forms and queued messages are delivered after the
   handshake; two nodes of different deployments form no session.
2. **Given** a forged hello naming a victim identity and left unfinished,
   **When** the node dials the victim, **Then** its own dial is neither
   cancelled nor delayed.
3. **Given** both sides dial at once, **When** both handshakes complete,
   **Then** exactly one session remains, the one initiated by the smaller
   key, and no queued message is lost.
4. **Given** a full session table, **When** a newcomer arrives, **Then** a
   linked peer and a young session are never evicted for it.

---

### User Story 6 - An operator runs a devnet of separate node processes (Priority: P2)

An operator creates a devnet directory, starts one `pubsub-node run` per
node, publishes through a node's local interface and watches delivery, gaps
and status on it. Tests do the same with separate processes and drive time
themselves.

**Why this priority**: it is the first form in which someone other than a
developer of this crate can use the reference implementation.

**Independent Test**: `pubsub-node devnet init`, `run`, `ctl`; the process
scenarios of WP30.

**Acceptance Scenarios**:

1. **Given** `devnet init` with a seed, **When** it is run twice, **Then**
   the two directories are byte-identical and every written `node.toml`
   validates.
2. **Given** five node processes on one devnet, **When** a message is
   published through one node's local interface, **Then** all five deliver it
   with a verified signature.
3. **Given** a configuration file with an unknown key, a plain-HTTP indexer
   URL that is not loopback, or a TCP control listener without a token,
   **When** the node starts, **Then** it refuses with a configuration error
   and the matching exit code.
4. **Given** two devnets on one machine, **When** both run, **Then** no
   session forms between them.

---

### User Story 7 - A node recovers what it missed (Priority: P3)

A node that was down, or joined late, learns the heads of the streams it
follows from its linked peers, reports gaps to the application, fills them
from peers that hold the range, and continues its own sequence after a
restart without reusing a sequence number. Two conflicting messages at one
position are both delivered and reported as equivocation.

**Why this priority**: dissemination is useful without it; the CIP's
delivery guarantees are not met without it.

**Independent Test**: tests through `apply` with several states exchanging
effects (WP31 to WP35), then the process scenarios of WP36.

**Acceptance Scenarios**:

1. **Given** a node that was down during publications, **When** it restarts,
   **Then** it reports the gap and fills it.
2. **Given** a restarted publisher, **When** it publishes again, **Then** its
   sequence continues: from its persisted cursor, or after catch-up without
   one; from sequence 0 only with an explicit first-run setting.
3. **Given** two conflicting signed messages for one position submitted at
   two nodes, **When** they spread, **Then** both are delivered everywhere
   and the evidence can be queried.
4. **Given** one topic that is filled to its bound, **When** more arrives,
   **Then** no other topic's bodies are evicted, and within the topic the
   largest stream loses its earliest-expiring bodies first.

---

### User Story 8 - The same node on a Cardano testnet (Priority: P3)

An operator points the node at an indexer for a Cardano network. The node
reads the same registries through it, derives the epoch randomness from the
ledger epoch nonce, and treats the indexer as what it is: trusted for
confirmed history, checked where it can be.

**Why this priority**: it depends on contracts and a deployment that are
outside this plan (DESIGN 21, items 3, 4, 13).

**Independent Test**: a stub HTTP server on a loopback port serving recorded
fixtures (WP37); a memory chain with the ledger-nonce beacon (WP38).

**Acceptance Scenarios**:

1. **Given** the same registry history served by the stub indexer and by the
   in-memory chain, **When** snapshots are built, **Then** their digests are
   equal.
2. **Given** a deterministic test beacon configured on a Cardano network, or
   a cutoff margin below the floor, **When** the node starts, **Then** it
   refuses.
3. **Given** a rollback deeper than the confirmation depth, **When** the
   running epoch's snapshot is unchanged, **Then** the node continues;
   **When** it changed, **Then** the node stops and resumes at the next
   epoch.

---

### User Story 9 - The CIP's authors get feedback, and readers get a map (Priority: P3)

A CIP author reads one document listing every gap and ambiguity this
implementation met and how it resolved each. A reviewer reads, for every CIP
MUST, the function that implements it and the test that checks it.

**Why this priority**: it is the deliverable of a reference implementation
beyond the code, and it can only be written when the code exists.

**Independent Test**: a test that reads the correspondence table and finds
every named test in the tree (WP39).

**Acceptance Scenarios**:

1. **Given** the finished feature, **When** `docs/cip-feedback.md` is read,
   **Then** it lists the 35 items of DESIGN 20.
2. **Given** `correspondence.md`, **When** its test runs, **Then** every test
   it names exists.

### User Story 10 - A topic's publishers can sign with a post-quantum scheme (Priority: P3)

A topic owner lists a publisher key with its signature scheme, Ed25519 or
SLH-DSA-SHA2-128s. Messages of an SLH-DSA publisher carry one signature, are
verified under that scheme, relayed and recovered like any other. Nothing
about Ed25519 publishers, node identity, links or sessions changes. Added on
2026-12-09 at the owner's request; the design is `design/post-quantum-frozen.md`.

**Why this priority**: authenticity of published messages is what the
protocol delivers, and it is the one property a break of elliptic curves
would end. No deployment exists yet, so the registry can still state a scheme
per key without a migration.

**Independent Test**: a devnet topic with one publisher of each scheme
delivers both streams to every subscriber, and a restarted node catches up on
both (WP42).

**Acceptance Scenarios**:

1. **Given** a restricted topic listing an SLH-DSA key, **When** its
   publisher publishes, **Then** every subscriber receives the message and
   its signature verifies against the NIST-conformant implementation.
2. **Given** a message that states a scheme other than the one the list gives
   its key, **When** a node receives it, **Then** it is dropped before any
   signature is checked.
3. **Given** a node built without `pq-signatures`, **When** it receives such
   a message, **Then** it drops it, keeps its links and reports no
   misbehaviour.
4. **Given** any deployment whose topics list only Ed25519 keys, **Then**
   every message byte is the one version 1 defines.

### User Story 11 - A node keeps running when the chain cannot be read (Priority: P3)

An operator who chooses the `freeze` policy has a node that, where it would
otherwise stop, goes on with the last registry snapshot it read and with
randomness derived from the last value the chain gave, until the chain can be
read again. An operator can pin the last trusted snapshot by its digest.
Added on 2026-12-09 at the owner's request.

**Why this priority**: the node is meant to be usable as a channel when the
chain itself is halted. With the default policy it goes silent one epoch
after the chain does.

**Independent Test**: five nodes whose chain source stops keep delivering
across three epoch boundaries and return to the chain when it comes back
(WP43).

**Acceptance Scenarios**:

1. **Given** nodes with the same last snapshot and the `freeze` policy,
   **When** the chain stays unavailable past the hold, **Then** they install
   the same epochs with the same randomness and keep their topics delivering.
2. **Given** a frozen node, **When** the chain gives inputs again, **Then**
   it installs them at once and is no longer frozen.
3. **Given** the default policy, **Then** nothing about today's behaviour
   changes.

### Edge Cases

- A link Request for an epoch the recipient has not installed is ignored
  without an answer and without a misbehaviour report; the dialler retries on
  a schedule (DESIGN 7.2, 9.3; CIP l.588-593).
- A topic with at most 11 members: every member picks every other. While
  the gate is off (at most 40 members) the admission cap is at least the
  number of other members (DESIGN 4.5).
- A publisher revoked at the tip and re-added in the same epoch stays revoked
  until the next snapshot (DESIGN 9.6).
- A dissemination epoch that starts exactly at a ledger epoch boundary cannot
  have its randomness in advance: the node installs late, a brief overrun
  (DESIGN 10.3, CIP feedback item 33).
- A withdrawing node entry is still an authorised publisher key on open
  topics until it is spent, and is not a topic member (DESIGN 10.1).
- A copy of a known message with a different, invalid signature is verified
  and severs the link; a byte-identical copy is not verified again
  (DESIGN 8.2).
- A message for a position the node had given up is delivered once, flagged
  late; one for a position already accepted or forgotten is dropped
  (DESIGN 14.2).
- A lost session ends the links with that peer without a misbehaviour report;
  the re-request is free within the epoch (DESIGN 7.4).
- The local interface closes a connection at the first line that is not a
  JSON object; a subscriber that falls behind is told how many notifications
  it missed (DESIGN 15.4).
- A torn tail of a persistence segment is truncated; a corrupt tracker file
  is set aside; a corrupt cursor file is an error (DESIGN 14.9).

## Requirements *(mandatory)*

Each requirement names the design section that specifies it and the work
packages that deliver it. The design's sections hold the exact layouts,
constants and algorithms; they are not repeated here.

### Functional Requirements

**Invariants (every package)**

- **FR-001**: The prototype profile MUST keep producing byte-identical
  experiment output; one test (`tests/experiments_pin.rs`) defines this and
  its recorded digests are never edited by this feature. (DESIGN 1 EXP;
  WP01, then every package)
- **FR-002**: `apply(state, event) -> Vec<Effect>` MUST remain the only place
  protocol decisions are made; all I/O reaches the core as an `Event` and
  effects execute in order. (DESIGN 1 PURE; every package)
- **FR-003**: Exactly two configurations of the node state MUST be reachable:
  prototype (built by the unchanged `NodeState::new` and `Node::new`) and CIP
  (built only by `NodeState::into_cip` and `Node::from_parts`). (DESIGN 1 TWO
  PROFILES, 6.4; WP07, WP18)
- **FR-004**: Every commit MUST pass the formatting, lint and test gates with
  all features; CI MUST build and test with all features. (DESIGN 1 GATES,
  18; WP01)
- **FR-005**: Untrusted bytes (from a peer, a file or the chain) MUST be
  parsed at the edge into types that cannot hold an invalid value, without
  panics, unbounded allocation or unchecked arithmetic. (DESIGN 1 GATES, 5.1,
  11.2, 12; every package that parses)

**CIP encodings and keys**

- **FR-006**: Every domain tag MUST be declared in one file, pairwise
  distinct, with pairwise prefix-free length-prefixed forms. (DESIGN 4.1;
  WP04)
- **FR-007**: The message preimage, hash and deterministic CBOR MUST match
  the CIP (l.427-444) and its vector; decoding MUST be strict (canonical
  form, exact lengths, whole input, payload at most 65,536 bytes).
  (DESIGN 4.3; WP04)
- **FR-008**: The relay gate, Table 2 bucket counts and the small-topic rule
  MUST match the CIP (l.255-261, l.286-297). (DESIGN 4.4, 4.5; WP04)
- **FR-009**: The topic identifier MUST be derived as in the CIP (l.617-621)
  and reproduce its vector. (DESIGN 4.7; WP04)
- **FR-010**: Identity and publisher keys MUST be raw 32-byte Ed25519 keys,
  accepted only if on the curve, canonical and not of small order, and
  verified strictly. (DESIGN 5.1; WP05)
- **FR-011**: Keys MUST have Bech32 text forms (`pubsub`, `pubsub_sk`);
  secret key files MUST be created exclusively with mode 0600, refused when
  readable by others, never overwritten, and never shown by `Debug` or logs.
  (DESIGN 5.2, 17; WP05)
- **FR-012**: The registration proof MUST match the CIP (l.532-536) over the
  node identity and the raw 28-byte operator credential hash. (DESIGN 4.8;
  WP05)
- **FR-013**: The link signature MUST cover deployment, emitter, recipient,
  action, topic and epoch (preimage v3). (DESIGN 4.6; WP05, WP07)

**The CIP profile in the core**

- **FR-014**: The epoch context MUST be an index and a byte-string
  randomness; a topic MUST be either a prototype name or a 32-byte
  identifier; the prototype's bytes derived from either MUST be unchanged.
  (DESIGN 3.2; WP02, WP03)
- **FR-015**: A profile seam MUST select the message preimage, the gate and
  the selection rules; under the CIP profile selection is symmetric, with
  Table 2 buckets, the small-topic rule and a private pick order.
  (DESIGN 4.2, 4.9; WP06)
- **FR-016**: The link handshake MUST apply the CIP's checks (l.394-416):
  emitter is the authenticated sender, not self, signature valid for this
  recipient and deployment, epoch equal to the installed one. (DESIGN 7.2;
  WP07)
- **FR-017**: The admission budget of a topic in an epoch MUST be the number
  of distinct peers admitted; a repeated or crossing request from an admitted
  peer is granted without spending; the set is cleared only when an epoch is
  installed. (DESIGN 7.3; CIP l.330-348; WP07)
- **FR-018**: The message path MUST apply the CIP's checks (l.444-461) in
  order, each with a named drop cause and no state change on failure; an
  invalid signature severs the link on receive. (DESIGN 8.1, 8.3; WP09)
- **FR-019**: A duplicate MUST skip signature verification only when its
  signature bytes equal the stored copy's. (DESIGN 8.2; WP09)
- **FR-020**: Publisher authorisation MUST be one predicate over the
  snapshot policy and the tip narrowing; an open topic accepts registered
  node keys only; an empty restricted list authorises nobody. (DESIGN 6.5;
  WP06, WP09, WP15)
- **FR-021**: A local publication MUST be validated, sequenced, signed and
  recorded by the core, answering with exactly one outcome, the last effect
  of its batch. (DESIGN 8.4; WP26)

**Epochs and the chain**

- **FR-022**: Epochs MUST change only from inputs the shell prepared (index,
  slots, randomness, snapshot); installing an epoch replaces links,
  admissions, refusals, topics, registered nodes, subscriptions and
  candidates, then dials, with timed retries. (DESIGN 9.2 to 9.4; WP14)
- **FR-023**: When the next epoch cannot be prepared the node MUST hold its
  topology for a bounded time and then stop; it MUST stop at the end of its
  epoch when the parameters are unreadable or the schedule is inconsistent,
  and at once when the running snapshot diverged; a stopped node resumes at
  the next epoch it can install. (DESIGN 9.5; CIP l.645; WP15)
- **FR-024**: Narrowing of publisher authorisation at the confirmed tip MUST
  be sticky within an epoch. (DESIGN 9.6; CIP l.450, l.473; WP12, WP15)
- **FR-025**: The epoch schedule MUST map epochs to slot intervals
  continuously across a pending parameter change; cutoffs never decrease.
  (DESIGN 10.2; WP11)
- **FR-026**: The epoch randomness MUST be 32 bytes derived from a source
  value, the deployment and the epoch index; the deterministic source is
  refused off a devnet; with the ledger epoch nonce the cutoff margin has a
  floor. (DESIGN 10.3; WP11, WP38)
- **FR-027**: Registry and parameter datums MUST be decoded strictly from
  Plutus Data, with bounded depth and size. (DESIGN 11.2; WP10)
- **FR-028**: The reader MUST enforce its rules on confirmed transactions:
  a single parameter output, a valid registration proof, the operator among
  the required signers, the deposit, the topic identifier derivation, and
  earliest registration wins. (DESIGN 11.3; CIP l.532, l.538; WP13)
- **FR-029**: The snapshot of an epoch MUST have a digest that changes with
  any field and does not depend on insertion order or on how transactions
  were batched. (DESIGN 10.1, 11.4; WP12, WP13)
- **FR-030**: All chain data MUST come through one source trait, with an
  in-memory implementation, a devnet file chain read identically by every
  process, and an indexer-backed reader behind an opt-in feature.
  (DESIGN 11.1, 11.5, 11.8; WP13, WP16, WP37)
- **FR-031**: A follower MUST turn chain data into prepared epoch inputs, tip
  views, reader health and peer addresses, respecting the confirmation depth
  and the cutoff, and handle a rollback deeper than the confirmation depth.
  (DESIGN 11.7; WP17, WP18, WP38)
- **FR-032**: The indexer MUST be treated as trusted for confirmed history
  only: plain HTTP is refused except to loopback, an optional second source
  is compared, and the confirmation depth has a floor on Cardano networks.
  (DESIGN 11.8, 11.9, 17; WP37, WP38)

**Wire and transport**

- **FR-033**: A protocol message on the wire MUST be `[kind, body]` in
  deterministic CBOR, decoded strictly; unknown kinds are skipped; core and
  wire types meet in one conversion module. (DESIGN 12; WP19, WP32)
- **FR-034**: A session MUST authenticate both identity keys and bind the
  deployment with a three-message handshake over signed ephemeral keys;
  every frame carries an integrity tag over an implicit sequence number.
  (DESIGN 13.1, 13.3; WP20)
- **FR-035**: Unauthenticated input MUST NOT affect another connection: an
  inbound hello never cancels or delays an outbound attempt, and a collision
  is resolved only between two authenticated sessions. (DESIGN 13.2, 17;
  WP22, WP23)
- **FR-036**: The transport MUST bound pending handshakes, sessions, queues
  and outstanding recovery requests; admit a session only for a peer with a
  topic and gate relation or a pending dial; never evict a linked peer or a
  young session; back off and cool off as specified. (DESIGN 13.2, 13.4;
  WP24)
- **FR-037**: Session loss MUST reach the core as an event that ends the
  links with that peer without a misbehaviour report and without restoring
  or spending admissions. (DESIGN 7.4, 13.5; WP21, WP23)

**Recovery**

- **FR-038**: Messages MUST be cached for the topic's retention window with
  byte bounds per stream, per topic and in total, at most two contents per
  position, and no purge on revocation or topic end. (DESIGN 14.1, 14.4;
  CIP l.473, l.483, l.613; WP08, WP31)
- **FR-039**: Per stream the node MUST track a floor, a head and missing
  ranges, report gaps after a grace period, and deliver a message for a
  given-up position once, flagged late. (DESIGN 14.2, 14.3; CIP l.455, l.477;
  WP31)
- **FR-040**: The node MUST catch up on stream heads at every installed epoch
  and MUST NOT publish before a round is answered, unless its cursor is known
  or a first run is declared explicitly. (DESIGN 14.6; WP33)
- **FR-041**: Missing ranges MUST be requested from linked peers with bounded
  concurrency; timeouts exclude a peer temporarily and only structurally
  invalid responses strike it. (DESIGN 14.7; WP34)
- **FR-042**: Serving MUST be limited to linked peers, the current epoch and
  subscribed topics, budgeted per peer and globally with a share reserved for
  peers the node selected itself; a revoked publisher's stream is not served.
  (DESIGN 14.5, 14.8; WP32)
- **FR-043**: The publisher cursor MUST be made durable before the message is
  sent; persisted state of another deployment is refused. (DESIGN 14.9; WP35)

**Runtime, devnet and documentation**

- **FR-044**: One binary MUST offer `run`, `key`, `devnet`, `ctl` and
  `prototype`; `prototype` behaves as the binary did before this feature.
  (DESIGN 15.1; WP25, WP28, WP29)
- **FR-045**: Configuration MUST be strict TOML (unknown keys rejected) with
  no defaults for the published profile, validated before anything starts,
  and summarised by a profile digest that operators can compare.
  (DESIGN 15.2; WP25)
- **FR-046**: The local interface MUST be versioned, line-delimited JSON on a
  Unix socket of mode 0600, or on loopback TCP protected by a token; it
  offers publishing, notifications with an explicit lag report, gaps,
  equivocation evidence, retained messages and status. (DESIGN 15.4, 15.5;
  WP27, WP36)
- **FR-047**: Start-up MUST follow the stated order, answer on the local
  interface while the clock anchor is unavailable, allow one instance per
  data directory, and on shutdown terminate every link and flush the
  transport. (DESIGN 15.3; WP28)
- **FR-048**: A devnet MUST be a directory with a file chain, keys and
  per-node configuration, reproducible from a seed, with transaction builders
  that enforce what a validator would and a clock that tests can drive.
  (DESIGN 16.1 to 16.3; WP29)
- **FR-049**: Process tests MUST start separate node processes and assert on
  status and notification streams, never on logs or sleeps. (DESIGN 16.4;
  WP30, WP36)
- **FR-050**: The feature MUST deliver the CIP feedback document, the
  contract requirements, the three operator documents and a correspondence
  table from every CIP MUST to its function and test. (DESIGN 20, 21; WP13,
  WP25, WP27, WP29, WP39)
- **FR-051**: Every structural decision MUST be recorded as one of ADRs 0049
  to 0064, each by the package the plan names, and listed in
  `docs/decisions/README.md`. (DESIGN 19; the packages of the plan's summary
  table)
- **FR-052**: Nothing under the repository's `docs/` or `formal_spec/` is
  created, changed or deleted. (DESIGN preamble; every package)

### Key Entities

The design assigns one owner to each shared type (DESIGN 3.2). The entities a
reader of this specification needs:

- **Profile**: prototype or CIP (with its deployment identifier). Selects
  encodings, gate and rules; fixed at construction.
- **Deployment**: the 28-byte script hash that identifies one deployment of
  the registries; bound into link signatures, sessions, randomness, snapshot
  digests and persisted state.
- **Epoch context**: the index of the dissemination epoch and its
  randomness.
- **Registry snapshot**: the node and topic entries valid at an epoch's
  cutoff, with a digest; the input every node must share.
- **Tip narrowing**: per topic, what the confirmed tip has removed from the
  snapshot's publisher authorisation since the cutoff.
- **Link**: a per-epoch, per-topic relation between two nodes, established by
  the signed handshake; **admission set**: the peers a node granted in an
  epoch.
- **Stream**: the messages of one publisher on one topic, in sequence, each
  naming its parent; **gap**: a range of a stream the node has not received.
- **Message store**: retained message bodies with their byte bounds.
- **Session**: an authenticated transport connection between two identities
  of one deployment.
- **Devnet**: a directory holding a file chain, keys and per-node
  configuration.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: At every commit of the feature the pin test passes with the
  digests recorded in WP01; no commit edits them.
- **SC-002**: Every vector the CIP publishes for an encoding this crate
  implements (message, topic identifier) is reproduced exactly, and every
  layout this design adds (link v3, registration proof, session handshake,
  wire bodies, snapshot digest, datums) has a pinned vector.
- **SC-003**: Every test listed for a package in `design/PLAN.md` exists and
  fails when the behaviour it names is removed.
- **SC-004**: Five node processes on a devnet form the full mesh, deliver a
  locally published message with a verified signature at all five, rotate an
  epoch, and admit a late joiner at the next epoch, in tests that never
  sleep and never read a log.
- **SC-005**: The process test suite, recovery scenarios included, is
  measured at the end of WP30 and of WP36 and takes at most 40 seconds on
  the CI runner.
- **SC-006**: For every sequence of link requests and terminations from `m`
  peers, the admitted set of a topic has at most `min(m, cap)` members and no
  admitted peer is rejected (a property test).
- **SC-007**: With one honest linked peer holding a missing range and the
  others silent, empty or busy in any pattern, the range is filled within a
  bounded number of ticks (a property test).
- **SC-008**: Every CIP MUST has a row in `correspondence.md` naming a
  function and an existing test; the 35 feedback items are published in
  `docs/cip-feedback.md`.
- **SC-009**: The three gates pass at every commit, and CI runs them with
  all features.

## Assumptions

- The registry contracts are not part of this feature. The datum layouts and
  the validator rules the reader relies on are proposals written to
  `docs/contract-requirements.md`; a testnet run needs the contracts written
  and deployed, and the parameter output created, outside this plan
  (DESIGN 21, item 4).
- The indexer's endpoints are unverified at design time; WP37 begins by
  checking them, and whether its HTTP client builds with its TLS stack
  (DESIGN 21, items 3 and 5).
- Script credentials are not accepted as node operators in version 1
  (DESIGN 21, item 2).
- Frames are authenticated, not encrypted; denial of service below the
  handshake and identity cost beyond the refundable deposit are out of scope
  for version 1 (DESIGN 17).
- The minimum supported Rust version is 1.85. It was 1.75 when the feature
  began, to stay unless a dependency forced otherwise, in which case an ADR
  raises it (DESIGN 21, item 9). WP04 found that the build needs more, and
  ADR 0049 raised it; the design's own text still reads 1.75.
- The open items of DESIGN 21 (degraded-mode defaults, payload limit,
  confirmation depth, late delivery, a mandatory second indexer, which
  testnet, `fresh_start`, acceptance rate constants) are the owner's to
  decide; the design's stated values apply until then.
- One engineer works on a package at a time, in the order of the plan; a
  package starts only when the packages it depends on are merged
  (`design/PLAN.md`, rules for every package).
