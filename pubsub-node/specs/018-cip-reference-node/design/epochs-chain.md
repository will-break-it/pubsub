# Area B — epochs and chain access (ADRs 0052–0054)

Design for the reference implementation's epoch schedule, registration cutoff and snapshot, epoch
transition inside the pure core, degraded mode, beacon, chain access, datum decoding, revocation and
address resolution at the confirmed tip, the file-backed devnet chain, and the indexer-backed reader.

Conventions. "Epoch" is the dissemination epoch; "ledger epoch" is Cardano's. "CIP n" is line *n* of
`/home/user/pubsub/docs/cip/README.md`. Paths without a root are under `/home/user/pubsub/pubsub-node/`.
"Prototype profile" is today's behaviour (mock crypto, `u64` nonce, registry streams); "CIP profile"
is the selectable second profile. `LP(x)` is the CIP's four-byte big-endian length prefix (CIP 800).

---

## 0. Summary of what exists and what is missing

Read in the code, not assumed:

| Fact | Where |
| --- | --- |
| The epoch is an opaque `u64` nonce; `handle_epoch` stores it and clears the admissions budget, nothing else | `src/state.rs:89`, `src/state.rs:584-589` |
| Nothing ever fires `Event::Epoch` outside tests; experiments assert the nonce stays at genesis | `src/event.rs:74-77`, `src/experiments/driver.rs:905-909` |
| Both registries are folded from live deltas at the tip; readiness is one `Synced` event that also dials once | `src/node.rs:545-622`, `src/state.rs:567-575`, `src/state.rs:666-701`, `src/state.rs:771-849` |
| `handle_heartbeat` dials the expected set, never removes; a `Rejected` dial is dropped and would be re-dialled by a second heartbeat | `src/state.rs:487-558`, `src/state/handlers/mod.rs:189-195` |
| Shutdown is the only teardown; it sends one `Terminated` per link | `src/state.rs:617-651` |
| A topic entry is a publisher set where empty means open; no retention, no explicit policy, no node-key check | `src/topic_registry/topic_entry.rs:22-56` |
| `TopicId` is a `String` newtype; `PublicKey` is `Vec<u8>` | `src/topic.rs:29`, `src/crypto/mod.rs:37` |
| `Effect` is matched exhaustively by the experiments driver | `src/experiments/driver.rs:432`, `:477` |
| The Aiken scaffold has spend validators only, `origin` but no schedule anchor, no beacon, no deposit amount | `/home/user/pubsub/contracts/lib/types.ak`, `/home/user/pubsub/contracts/validators/*.ak` |

The correspondence document lists everything in this area as having no counterpart
(`docs/cip-correspondence.md:37`): the parameter output, the beacon and the epoch it fixes, the
registration cutoff, address resolution, revocation.

---

## 1. Decisions

Each decision gives the CIP rule, the choice, and what was rejected.

### D1 — The schedule is `(anchor_epoch, anchor_slot, t_epoch, pending)`; promotion re-anchors (ADR 0052)

**Rule.** CIP 653: "The current parameter schema records a length and a pending change, but no epoch
origin or persistent schedule anchor. It is not sufficient to derive epoch numbers from slots after a
length change." CIP 655: "The design must let existing and newly joined nodes derive the same epoch
schedule … from agreed verifiable data." ADR 0048 fixes "Epoch `n` is the slot interval
`[origin + s(n), origin + s(n+1))`".

**Choice.** The parameter datum carries an anchor: epoch `anchor_epoch` starts at slot `anchor_slot`.
At deployment the anchor is `(0, origin)`. For `e ≥ anchor_epoch`:

```
start(e) = anchor_slot + (e − anchor_epoch)·t_epoch                                   if no pending, or e ≤ pending.effective_from
start(e) = anchor_slot + (f − anchor_epoch)·t_epoch + (e − f)·pending.t_epoch         if e > f = pending.effective_from
end(e)   = start(e + 1)            (exclusive)
```

The Promote redeemer sets `anchor := (f, start(f))`, `t_epoch := pending.t_epoch`, `pending := none`.
Promotion changes no epoch's slots (pinned example: anchor `(0, 1000)`, `t_epoch` 3600, pending
`(7200, 5)` gives starts 1000, 4600, 8200, 11800, 15400, 19000, 26200, 33400 for epochs 0–7; after
promotion, anchor `(5, 19000)`, `t_epoch` 7200 gives 19000, 26200, 33400 for 5–7). A node therefore
needs only the datum it reads, promoted or not.

**Rejected.** (a) ADR 0048 as written, with only `origin`: after the first promotion `s(n)` needs the
sum of all earlier lengths, which the current datum no longer holds; a new node would have to replay
every past parameter datum. (b) Dividing by the latest `t_epoch`: renumbers past epochs (CIP 653 says
so). (c) Keeping length history in node-local storage: a newly joined node cannot derive it (CIP 653).

### D2 — The registration cutoff is `fixing_slot(e) − cutoff_margin`, defined by the beacon (ADR 0052)

**Rule.** CIP 743: "The cutoff MUST fall strictly before the point at which the epoch's randomness
*η*<sub>e</sub> is determined." CIP 670: "Fixed after the epoch's registration cutoff. The membership
the topology is drawn over is settled before the randomness that draws it."

**Choice.** Every beacon source defines a pure function `fixing_slot(start_slot_of_e)`: the first slot
such that η<sub>e</sub> is a function of chain content (or other public data) in slots strictly below
it. Then

```
cutoff_slot(e) = fixing_slot(start(e)) − cutoff_margin          (cutoff_margin ≥ 1, read from the parameter output)
snapshot(e)    = registry and parameter state after every block whose slot ≤ cutoff_slot(e)
```

`cutoff_margin` is the number of slots of chain growth that must separate the last membership change
from the first slot at which η is known. With margin 1 a block producer who makes the last
nonce-contributing block could put a registration in that same block already knowing the nonce, so a
deployment sets the margin to the ledger's stability window (3k/f slots) or more; the reader enforces
only `≥ 1` and logs when it is below the stability window implied by the beacon descriptor.

**Rejected.** (a) `cutoff(e) = start(e) − lead` with a fixed lead: simple for validators, but with the
ledger nonce it satisfies CIP 743 only when `lead ≥ L + W + margin` (L ledger epoch length, W the
nonce stabilisation window), about seven days on preprod, for every epoch; D2 gives between
`W + margin` and `L + W + margin`. (b) Leaving the cutoff to node configuration: two nodes with
different leads read different snapshots and refuse each other with no diagnostic.

### D3 — Testnet beacon: η<sub>e</sub> derived from the ledger epoch nonce, with the cutoff before that nonce is fixed (ADR 0052)

**Rule.** CIP 665–670 (the four requirements), CIP 677: "The ledger's own per-epoch nonce, which
forces five days." `docs/beacon-and-degraded-mode.md` recommends the ledger epoch nonce for a testnet.

**How the ledger nonce can be η without being known before the cutoff.** Three facts about the ledger
(Praos; the constants are *to verify against the Cardano ledger and consensus specifications and the
network's genesis files*):

1. The nonce η<sub>L</sub>(E) of ledger epoch E is a function of the chain before ledger epoch E
   begins. Its last input, the candidate nonce, stops accumulating block VRF outputs W slots before
   the end of ledger epoch E−1, where W is the randomness stabilisation window (4k/f slots since
   Conway; 172,800 on preprod and mainnet, 34,560 on preview).
2. So η<sub>L</sub>(E) is *determined* at slot `start_L(E) − W`, and an observer of the chain can
   compute it from then on.
3. An indexer exposes it only once ledger epoch E has begun.

Therefore a dissemination epoch may use η<sub>L</sub>(E) only if its cutoff lies before
`start_L(E) − W`. The naive combination (epochs shorter than a ledger epoch, cutoff shortly before
each epoch start, η from "the current ledger nonce") violates CIP 743 for every epoch but the first
of each ledger epoch: η<sub>L</sub>(E) is already public, so an adversary computes its placement
before registering.

**Choice.** With the beacon descriptor `LedgerEpochNonce { zero_epoch, zero_slot, epoch_length: L,
stabilisation_window: W }` in the parameter output:

```
E(s)            = zero_epoch + floor((s − zero_slot) / L)                 ledger epoch containing slot s  (s ≥ zero_slot)
start_L(E)      = zero_slot + (E − zero_epoch)·L
fixing_slot(s)  = start_L(E(s)) − W                                       s = start(e)
cutoff_slot(e)  = fixing_slot(start(e)) − cutoff_margin
η_e             = SHA-256( LP("pubsub/beacon/ledger-nonce/v1") ‖ LP(deployment) ‖ LP(η_L(E(start(e)))) ‖ u64be(e) )
```

`deployment` is the 28-byte parameter script hash; η<sub>L</sub> is the 32 raw nonce bytes; the result
is 32 bytes. The four requirements: (1) and (2) are inherited from the ledger nonce, whose bias is
bounded by what Praos slot leaders near the freeze can grind (the deployment profile must state that
tolerance against its *B*; the CIP asks for this at line 668 and no figure exists yet); (3) holds
because every input is chain data; (4) holds by construction of the cutoff.

Two profiles fall out of the one formula and the code does not distinguish them:

- **Aligned** (what the CIP's "forces five days" describes): `t_epoch = L` and `anchor_slot` on a
  ledger epoch boundary. One snapshot and one nonce per epoch; the cutoff is `W + margin` before the
  epoch. On preview that is a one-day epoch.
- **Derived sub-epochs**: `t_epoch < L`. Every dissemination epoch that starts inside ledger epoch E
  shares the cutoff `start_L(E) − W − margin` and therefore the same snapshot, and gets its own
  η<sub>e</sub> through the epoch index in the hash. Topologies still redraw every `t_epoch`;
  membership changes take effect at the first epoch starting in the next ledger epoch whose cutoff
  they precede. The cost is stated under Risks (the whole ledger epoch's topologies are public
  `W` before it starts) and raised as CIP gap G1.

Examples (preview-like descriptor `zero = (0, 0)`, L = 86,400, W = 34,560, margin 600): an epoch
starting at slot 86,400 or 89,999 has ledger epoch 1, fixing slot 51,840, cutoff 51,240; one starting
at 172,810 has ledger epoch 2, fixing slot 138,240, cutoff 137,640.

η<sub>L</sub>(E) is readable through the indexer only after `start_L(E)`. An epoch that starts exactly
on a ledger boundary therefore waits a few blocks for its η; until then the node is in the hold state
of D10. A deployment that wants no wait sets `anchor_slot` a few minutes after a ledger boundary.

**Rejected.** (a) Aligned only, refusing any other `t_epoch`: rotation could be exercised on a testnet
only once a day (preview) or once in five days (preprod), and it is a special case of the formula
anyway. (b) A per-block value: cheap to grind by the block producer (CIP 668); not decided here.
(c) Using η<sub>L</sub>(E−1) for epochs in E to make η available early: adds a full ledger epoch of
registration latency for nothing.

### D4 — Devnet beacon: deterministic, named in the parameter output, accepted only on the devnet chain (ADR 0052)

Descriptor `Deterministic { seed, lead }`:

```
fixing_slot(s) = s − lead
η_e            = SHA-256( LP("pubsub/beacon/deterministic/v1") ‖ LP(deployment) ‖ LP(seed) ‖ u64be(e) )
```

It is predictable by anyone who reads the seed, so it meets none of CIP 667–668; it exists so that
several processes compute the same η with no service. The follower refuses a parameter output naming
this arm unless `ChainSource::network()` is `NetworkKind::Devnet`. The cutoff ordering is still
exercised structurally (`cutoff = start − lead − margin`), so the same snapshot code runs.

Pinned vectors (deployment = 28 × `0x22`, seed = 32 × `0x00`):

```
e = 0  → 89208a4991d72fb34103360a79014f5714cb1282a2282dedad7ed46f4c44d688
e = 1  → 4a99366b26ad3583139a991710ab921a0cffd2e396b84b022cf03b0c86858c36
e = 7  → c484e8c9768b1b7febc3fcbb0da61286c17aa6b7fc1e492c2a090f77e8c0d071
preimage for e = 7:
  0000001e7075627375622f626561636f6e2f64657465726d696e69737469632f7631
  0000001c22222222222222222222222222222222222222222222222222222222
  000000200000000000000000000000000000000000000000000000000000000000000000
  0000000000000007
```

Ledger-nonce vector (deployment = 28 × `0x22`, η<sub>L</sub> = 32 × `0x11`, e = 7):

```
preimage:
  0000001d7075627375622f626561636f6e2f6c65646765722d6e6f6e63652f7631
  0000001c22222222222222222222222222222222222222222222222222222222
  000000201111111111111111111111111111111111111111111111111111111111111111
  0000000000000007
η_7 = 0fe503a644fab78389cd3282a913bda951fa595b9a29ca7d13c5a8b3c91d01b8
```

### D5 — A position is a slot; a snapshot is read only when a later block is confirmed (ADR 0054)

**Rule.** CIP 746: "The snapshot MUST be read only once the cutoff lies deep enough that a rollback
will not change it; a deployment SHOULD require the same confirmation depth it uses for any other
consequential registry read." CIP 589 (revocation) says the same for tip reads.

**Choice.** The follower ingests only blocks at height `≤ tip.height − confirmation_depth` (the
*horizon*). Everything the node reads, snapshot or tip, is read from that confirmed prefix, so the
local index never rolls back. A cutoff slot `c` is *final* when `horizon.slot > c`: a confirmed block
exists beyond it, so no block with slot `≤ c` can still appear. `confirmation_depth` is node
configuration (default 30 blocks on a Cardano network, 0 on the devnet). If the block hash the source
reports at the last ingested height changes, the follower reports `ChainStatus::DeepRollback` and
rebuilds its index from height 0; the core keeps the current epoch (D10).

**Rejected.** Ingesting to the tip and undoing on rollback: needs an undo log and makes every consumer
handle retraction; the CIP asks for confirmation depth on every consequential read anyway.

### D6 — The core is handed one immutable snapshot value per epoch; the registry streams are not used in the CIP profile (ADR 0053)

**Rule.** CIP 744: "A node MUST derive the epoch from the snapshot, and MUST NOT derive it from the
chain as it currently stands." CIP 745: "The snapshot fixes exactly the inputs the topology is a
function of: the registered identities, their topic interests, and the parameters the admission rules
read. The endpoint is read at the tip and is not fixed by it." CIP 235: "Entries marked withdrawing in
that snapshot MUST be excluded from both this count and the eligible peer list."

**Choice.** `EpochInputs` (section 2.3) carries the epoch index, its slot interval, η, an
`Arc<RegistrySnapshot>` and the revocation narrowing as of build time. Installing it *replaces*
`registered_topics`, `candidates` and `subscriptions` in one fold. In the CIP profile
`Event::MembershipUpdate`, `Event::TopicRegistryUpdate`, `Event::Synced` and `Event::Epoch` are
dropped by the core, and `Node` does not spawn `registry_indexer_loop`. Readiness (`synced`) becomes
"the first snapshot is installed".

Relation to the existing streams, exactly:

| Today (prototype profile, unchanged) | CIP profile |
| --- | --- |
| `TopicRegistry::watch()` snapshot + deltas → `registered_topics` (`src/state.rs:666`) | `snapshot.topics` filtered to topics live in epoch *e* → `registered_topics`, at install only |
| `SubscriptionRegistry::watch(node)` own entry → `subscriptions` (`src/state.rs:773-793`) | own *active* entry's topics ∩ live topics → `subscriptions`, at install only |
| other nodes' entries → `candidates` (`src/state.rs:794-801`) | active entries listing each subscribed live topic → `candidates` (full membership including self, ADR 0038), at install only |
| `Event::Synced` → `synced = true` + one dial | first install → `synced = true` + dial with retries |
| `Event::Epoch { nonce }` → `epoch_nonce`, budget reset | install → index, η, budget reset, teardown |
| (nothing) | `TipView` → revocation narrowing; `AddressBook` → endpoints (shell) |

The `SubscriptionRegistry`/`TopicRegistry` traits and their in-memory implementations stay as the
prototype profile's inputs and are not implemented over the chain.

**Rejected.** (a) Implementing the two registry traits over the chain and emitting deltas at each
boundary (what the comments at `src/subscription_registry/mod.rs:109-111` anticipated): a delta
stream cannot switch membership, topics, η and the budget atomically, and between two deltas the
core would hold a mixture of two snapshots. (b) Folding at the tip and "freezing" at the cutoff inside
the core: the core would need chain positions and rollback handling.

### D7 — The core decides the transition from slot ticks and prepared inputs (ADR 0053)

**Rule.** Binding constraint 3 (every protocol decision in `apply`); ADR 0048 (epoch as a slot
interval).

**Choice.** The shell pushes `Event::SlotTick { slot }` from a wall-clock slot clock and
`Event::EpochInputs` when the follower has a final snapshot and η. The core keeps prepared inputs and,
on either event, installs the prepared epoch with the greatest index whose `start_slot ≤ now`. The
slot comes from the wall clock, not from the latest block, so a quiet or halted chain does not stop
an epoch whose inputs are already fixed.

**Rejected.** (a) The shell decides and pushes a single `EpochStart`: the hold/stop logic and the
"which epoch after a stall" rule would live outside `apply` and outside the state tests. (b) Using the
chain tip's slot as the clock: stalls with the chain and lags by the indexer's delay.

### D8 — At a transition every link is removed silently, the budget and the refused set are reset (ADR 0053)

**Rule.** CIP 412: "Nodes derive fresh links for each epoch and tear down the outgoing epoch's links
at its end. They MUST NOT forward messages over links derived for an epoch that has ended." CIP 345:
"The budget runs for one epoch, and is NOT restored when a link is severed." CIP 407: "A dialler that
is rejected does not retry that peer within the epoch". CIP 604 (topic end): "nodes MUST drop their
subscriptions and tear down their links for it at that epoch boundary."

**Choice.** Install clears `upstream`, `downstream`, `admitted_counts` and a new per-epoch
`refused: BTreeSet<LinkKey>`. Forwarding reads `state.downstream` (`src/state.rs:922-924`) and the
receive gate reads `state.upstream` (`src/state.rs:1046-1049`), so after the clear no ended-epoch link
can carry a message in either direction. No `Terminated` is sent at rotation: both ends reach the
boundary from the same schedule, CIP 371 requires `Terminated` only on shutdown, and one notice per
link from every node at the same instant is a network-wide burst that carries no information.
`refused` records dials answered `Rejected`; the dial pass skips them, which periodic heartbeats
would otherwise violate (today a rejected entry is removed, `src/state/handlers/mod.rs:189-195`, and
the next heartbeat would re-dial it).

**Rejected.** Sending `Terminated` per link at the boundary (burst, and redundant); keeping links to
peers that are also selected in the next epoch (the handshake binds the epoch index, CIP 399, so the
link identity changes).

### D9 — Handover is break-before-make with dial retries; nothing is pre-established (ADR 0053)

**Rule.** CIP 414: "The handover procedure, including whether next-epoch links may be established
before the boundary, remains to be specified … Uninterrupted forwarding during rotation is not yet
guaranteed." CIP 399: "The epoch index MUST equal the acceptor's current epoch."

**Choice.** Links for epoch *e* are requested only after the node has installed *e*. Because CIP 399
makes an acceptor drop a request for an epoch it has not yet entered, two nodes whose clocks differ
by a slot would lose that dial; the core therefore repeats the dial pass at 1, 2, 4, 8 and 16 slots
after install and then every `redial_interval_slots` (default 30). A repeated pass re-requests
`AwaitingAccept` entries and leaves `Active` and refused ones alone. Messages published in the gap
are recovered by area D's catch-up on the new links (CIP 465). The transport may keep or pre-open
connections (links are logical, CIP 410); that is area C's choice and needs nothing from the core.

**Rejected.** Make-before-break (requesting epoch *e*+1 links before the boundary): contradicts
CIP 399 as written and needs a second link table per topic; recorded as CIP gap G12.

### D10 — Degraded mode: hold on transient unavailability, stop on a definitive unreadable parameter output (ADR 0053)

**Rule.** CIP 645: "If the output is absent, unreachable, or cannot be parsed as this proposal's
schema, the node MUST NOT derive a topology for the epoch and MUST NOT open links. It MUST NOT
substitute a default, and MUST NOT carry forward a value read in an earlier epoch." CIP 1170 leaves
halt and fork behaviour open. `docs/beacon-and-degraded-mode.md` §1: "Hold the schedule. The current
topology stands past its nominal end until the beacon and snapshot are available … This is the
default".

**Choice.** Three cases at slot `≥ current.end_slot` with no installable next epoch:

| Cause, as reported by the follower | Core behaviour |
| --- | --- |
| Next epoch's inputs not yet available (cutoff not final, η not yet readable, source unreachable, chain halted) and `degraded_policy = Hold` (default) | Phase `Overrun`: the current epoch continues unchanged under its own index (links, dial retries, admissions against the unreset budget, verification, recovery). Nothing is derived for the next epoch. |
| Same cause, `degraded_policy = Stop` | Phase `Stopped`: links cleared, no dials, inbound requests dropped (`epoch_context()` is `None`); nothing is sent or accepted until an epoch is installed. |
| `ChainStatus::ParameterUnreadable { epoch }` for the next epoch: at a *final* cutoff the parameter output is absent, duplicated without the token, or does not decode | Phase `Stopped` whatever the policy. This is the CIP 645 case that is not a service outage. |

In all three, tip reads (revocation narrowing, addresses) stay at the last view received. The node
leaves the phase when inputs for an epoch with `start_slot ≤ now` arrive. The optional
operator-configured fallback links of the beacon note are left out of version 1.

**Rejected.** Always stop (strict reading of "unreachable" in CIP 645): a single indexer outage at a
boundary would disconnect every node using that indexer, which the fork's own note calls the wrong
default. Always hold: would keep a topology alive for a deployment whose parameter output has been
definitively destroyed. The tension between the two texts is CIP gap G11.

### D11 — The beacon is a trait with two sources (ADR 0052)

**Rule.** CIP 665: "the beacon is specified here as an interface rather than a mechanism".

**Choice.** `Beacon` (section 2.2) has `fixing_slot` (pure, agreed) and `eta` (may answer `NotYet`).
`DeterministicBeacon` and `LedgerNonceBeacon` implement it; the second reads η<sub>L</sub> through a
`LedgerNonceSource`, implemented by the indexer client and by a fixture map in tests. A threshold-VRF
or public randomness service is a third implementation plus a third descriptor arm, not done here.

### D12 — Chain access is a source of confirmed transactions; state at any position is rebuilt locally (ADR 0054)

**Rule.** CIP 752: "What every implementation needs from the chain is the ability to enumerate both
registries, and read the parameter output, at a fixed chain position".

**Choice.** `ChainSource` (section 2.5) answers four questions: the tip, the block at a height, the
transactions touching a set of payment credentials in a height range, and a clock anchor. The node
keeps an event-sourced `RegistryIndex` over those transactions and derives from it, by pure functions,
the state at a cutoff, the state at the horizon, entry lineage, and the policy history between the
two. Both backends (devnet file, indexer) feed the same index, so the reader rules of D14 are written
and tested once.

**Rejected.** "Give me the UTxO set at slot *s*" as the trait: no public indexer offers it (they serve
the current set), and lineage (D14) and revocation history (D15) need the transactions anyway.
A local Cardano node with chain-sync (Ogmios): correct and trust-minimising, but a heavy dependency
this environment cannot exercise; the trait admits it later.

### D13 — On-chain datums are decoded as Plutus Data with the constructor layout of section 2.4 (ADR 0054)

**Rule.** CIP 493: "the datums are given in CDDL under Registry schemas, and the validator
implementation is left to the deployment". The CDDL (CIP 1533–1622) uses plain CBOR arrays, `null`
and `text`.

**Choice.** An inline datum of a Plutus script is Plutus Data, which has no `null`, no text and
encodes a sum type as a tagged constructor; the CDDL as written cannot be the bytes on chain. The
reference decoder reads the Plutus Data that the Aiken types of `/home/user/pubsub/contracts/lib/types.ak`
compile to, with the field changes listed in section 7. It accepts definite and indefinite-length
arrays and chunked byte strings (both occur in ledger-produced data) and rejects anything else:
wrong constructor, wrong field count, wrong byte length, negative or over-`u64` integers, trailing
bytes. An entry whose datum does not decode does not exist for the reader.

**Rejected.** Decoding the CIP's CDDL literally: no validator could produce it.

### D14 — Entries are validated by reader rules; the earliest valid registration of a key wins (ADR 0054)

**Rule.** CIP 704: "An identity MUST NOT hold more than one entry." CIP 532: a registration must
"carry a signature by the node identity key". CIP 579: the topic identifier "MUST be derived from the
transaction's first ordinary spending input". CIP 643: "Exactly one parameter output MUST exist per
deployment". Already decided: uniqueness is a reader rule.

**Why reader rules at all.** A spending validator runs when an output is *spent*. Anyone can *create*
an output at a script address with any datum, and the scaffold has no minting policy
(`/home/user/pubsub/contracts/validators/*.ak` define `spend` only). Until creation is guarded on
chain, the rules CIP 699–705 place on registration can only be checked by readers. The reference
reader checks them itself so that its snapshot does not depend on validators this environment cannot
compile; section 2.6 lists the rules. When a minting policy exists the same rules become redundant
but stay correct.

**Rejected.** Trusting the datum of any output at the registry address: a Sybil could register
thousands of entries holding the minimum UTxO value, squat a known key, or publish a second entry
for an existing topic id with a different policy.

### D15 — Revocation is a per-epoch, monotone narrowing computed from confirmed policy history (ADR 0053/0054)

**Rule.** CIP 589: "Removing a key from a restricted list, or changing the policy so that a previously
authorised key is no longer permitted, is a **revocation**. It takes effect at the chain tip, once it
is deep enough that a rollback will not restore it". CIP 588: a grant applies "from the first epoch
whose snapshot authorises it". CIP 593: "Permissions retained by the new policy continue; newly
granted permissions wait for a common snapshot, and revoked permissions cease once the change is
confirmed."

**Choice.** For epoch *e*, a key K is accepted on topic T iff

```
snapshot_authorises(T, K)  ∧  for every confirmed policy p of T observed at a position in (cutoff(e), horizon]:  permits(p, K)

snapshot_authorises: Open → K ∈ node_keys(snapshot);  Restricted(L) → K ∈ L
permits(p, K):       Open → K ∈ node_keys(snapshot);  Restricted(L′) → K ∈ L′
```

`node_keys(snapshot)` is the set of identity keys of valid entries in the snapshot. The conjunction
over *every* observed policy makes revocation sticky within the epoch: removing a key and adding it
back is a revocation followed by a grant, and the grant waits for a snapshot. The open arm is always
evaluated against the snapshot's node keys, so a node retiring or registering after the cutoff is
neither a revocation nor a grant. The follower computes the conjunction as a `TipNarrowing` per topic
(section 2.3) and the core evaluates it in the message check (area A's step 3).

**Rejected.** Comparing only the latest tip policy with the snapshot: a remove-then-re-add inside one
epoch would re-authorise the key without a snapshot. Sending the full revoked key set: an
open-to-restricted change revokes every node key.

### D16 — Addresses come from the confirmed tip through an `AddressBook` the transport reads (ADR 0054)

**Rule.** CIP 686–689 (authenticated, resolvable, refreshable within an epoch, failing closed); CIP 712:
"A changed endpoint list takes effect at the chain tip".

**Choice.** After each ingest the follower publishes the endpoint list of every winning node entry at
the horizon into a shared `AddressBook`. The transport resolves a `PeerId` there; an absent or empty
entry means the peer is unreachable and the send is dropped (CIP 689). Endpoints never enter the core
(CIP 684: "nothing in the derivation, the gate, the handshake or the analysis reads an endpoint").
They are read at the confirmed horizon, not the raw tip, so a refresh takes `confirmation_depth`
blocks to become visible (CIP gap G15).

### D17 — The devnet chain is an append-only log file that any process may extend (ADR 0054)

Section 2.7. Records are transactions with real Plutus Data datums, or ticks; file order is chain
order; a record's effective slot is clamped up to its predecessor's; finality of a slot is the
presence of a later record, which a waiting node creates itself with a tick. No validator runs on the
devnet: the reader rules are the validation, which also lets tests inject malformed and hostile
entries.

**Rejected.** A daemon that owns the chain (one more process, and the thing under test is the
multi-process node); a database file (needs a dependency and hides the bytes).

### D18 — The indexer-backed reader speaks Koios; a mock of the same six endpoints stands in for it (ADR 0054)

Section 2.8. Koios needs no API key on its public tier, addresses by payment credential, and returns
transactions in batches. Blockfrost has equivalent endpoints (listed for a later adapter) but needs a
project key. All endpoint shapes are marked *to verify against the service's documentation*; this
machine cannot reach either service.

---

## 2. Exact Rust

### 2.1 Module and file layout

```
src/epoch/mod.rs            re-exports
src/epoch/schedule.rs       EpochSchedule, cutoff_slot, ScheduleError                      (pure)
src/epoch/beacon.rs         Beacon, BeaconValue, DeterministicBeacon, LedgerNonceBeacon,
                            LedgerNonceSource, BeaconError                                 (pure except the nonce source)
src/epoch/inputs.rs         EpochInputs, RegistrySnapshot, NodeView/TopicView records,
                            TipView, TipNarrowing, ChainStatus, DegradedPolicy             (values crossing into the core)
src/epoch/clock.rs          SlotClock, WallClock, SystemClock, ManualClock, slot_ticker    (shell)
src/state/epoch.rs          EpochState, EpochPhase, handle_slot_tick, handle_epoch_inputs,
                            handle_tip_view, handle_chain_status, install_epoch            (pure core)
src/state/tests/epoch.rs    state-machine tests and proptests
src/chain/mod.rs            re-exports
src/chain/types.rs          Slot, Hash28, Hash32, OutRef, TxPosition, BlockRef, ChainTx, TxOutput, Token
src/chain/plutus_data.rs    PlutusData, decode, encode, DatumError
src/chain/datum.rs          ParametersDatum, NodeDatum, TopicDatum, Credential, Endpoint, … + decode_* / encode_*
src/chain/source.rs         ChainSource, ChainError, NetworkKind, ClockAnchor
src/chain/memory.rs         MemoryChain: in-memory ChainSource and writer (tests, mock indexer model)
src/chain/devnet.rs         DevnetChain, DevnetGenesis, record codec, append lock
src/chain/index.rs          RegistryIndex, reader rules, RegistryView                      (pure)
src/chain/snapshot.rs       build_snapshot, snapshot_digest, NarrowingAccumulator          (pure)
src/chain/follower.rs       FollowerCore (synchronous step), FollowerConfig, follower_loop, AddressBook, AddressResolver
src/chain/koios.rs          KoiosClient                                                    (feature "indexer")
tests/epoch_rotation.rs     nodes over InMemoryNetwork + MemoryChain
tests/chain_devnet.rs       file chain, several writers
tests/chain_koios_mock.rs   KoiosClient against tests/common/mock_koios.rs                 (feature "indexer")
tests/fixtures/datums/*.hex, tests/fixtures/koios/*.json
```

New dependencies: `minicbor = "0.25"` (shared with area A), `hex = "0.4"`; under the new feature
`indexer`: `ureq = { version = "2", features = ["json"] }` and `serde_json` (already an optional
dependency, `Cargo.toml` feature `experiments`). `serde_json` is also added to `[dev-dependencies]`
for the mock server.

### 2.2 Schedule and beacon (`src/epoch/schedule.rs`, `src/epoch/beacon.rs`)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot(pub u64);                          // defined in chain::types, re-exported here

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpochIndex(pub u64);                    // one definition for the crate; see "Assumed from other areas"

/// η: opaque bytes (32 for both sources here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochRandomness(Box<[u8]>);
impl EpochRandomness { pub fn new(bytes: Vec<u8>) -> Self; pub fn as_bytes(&self) -> &[u8]; }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochSchedule {
    anchor_epoch: EpochIndex,
    anchor_slot: Slot,
    t_epoch: u64,
    pending: Option<PendingChange>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScheduleError {
    #[error("epoch length must be at least one slot")]            ZeroLength,
    #[error("pending change must take effect after the anchor")]  PendingNotAfterAnchor,
    #[error("epoch {0:?} precedes the schedule anchor")]          BeforeAnchor(EpochIndex),
    #[error("slot arithmetic overflow")]                          Overflow,
    #[error("cutoff margin must be at least one slot")]           ZeroMargin,
    #[error("cutoff would precede slot zero")]                    CutoffUnderflow,
}

impl EpochSchedule {
    pub fn from_parameters(p: &ParametersDatum) -> Result<Self, ScheduleError>;
    pub fn start_slot(&self, e: EpochIndex) -> Result<Slot, ScheduleError>;
    pub fn end_slot(&self, e: EpochIndex) -> Result<Slot, ScheduleError>;       // start_slot(e + 1)
    /// None when slot < anchor_slot.
    pub fn epoch_at(&self, slot: Slot) -> Option<EpochIndex>;
    /// The schedule after Promote; None if there is no pending change.
    pub fn promoted(&self) -> Option<EpochSchedule>;
}

/// cutoff_slot(e) = fixing_slot(start(e)) − margin.
pub fn cutoff_slot(schedule: &EpochSchedule, beacon: &BeaconSource, margin: u64, e: EpochIndex)
    -> Result<Slot, ScheduleError>;

/// The largest value of start(e) − cutoff_slot(e) over all e, for the min_notice check (section 7, R-B3).
pub fn max_cutoff_lead(beacon: &BeaconSource, margin: u64) -> u64;
//   Deterministic { lead, .. }                      → lead + margin
//   LedgerEpochNonce { epoch_length: L, stabilisation_window: W, .. } → (L − 1) + W + margin

impl BeaconSource {                                   // the datum enum of section 2.4
    pub fn fixing_slot(&self, start: Slot) -> Result<Slot, ScheduleError>;
    pub fn ledger_epoch_of(&self, slot: Slot) -> Option<u64>;      // None for Deterministic or slot < zero_slot
}

pub enum BeaconValue { Ready(EpochRandomness), NotYet }

#[derive(Debug, thiserror::Error)]
pub enum BeaconError {
    #[error("beacon source unavailable: {0}")]                       Unavailable(String),
    #[error("deterministic beacon is accepted on the devnet only")]  TestBeaconOffDevnet,
    #[error("beacon descriptor inconsistent with the network: {0}")] DescriptorMismatch(String),
}

pub trait Beacon: Send + 'static {
    fn fixing_slot(&self, start: Slot) -> Result<Slot, ScheduleError>;
    fn eta(&mut self, epoch: EpochIndex, start: Slot) -> Result<BeaconValue, BeaconError>;
}

pub trait LedgerNonceSource: Send + 'static {
    /// The nonce of ledger epoch `ledger_epoch`, or None while that ledger epoch has not begun.
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError>;
}

pub struct DeterministicBeacon { /* deployment: Hash28, seed: Vec<u8>, lead: u64 */ }
pub struct LedgerNonceBeacon   { /* deployment, descriptor fields, source: Box<dyn LedgerNonceSource>, cache: BTreeMap<u64, [u8; 32]> */ }

/// Builds the beacon named by the parameter output. `nonces` is required for the ledger arm.
pub fn beacon_for(source: &BeaconSource, deployment: Hash28, network: NetworkKind,
                  nonces: Option<Box<dyn LedgerNonceSource>>) -> Result<Box<dyn Beacon>, BeaconError>;

pub fn derive_eta_deterministic(deployment: &Hash28, seed: &[u8], e: EpochIndex) -> EpochRandomness;
pub fn derive_eta_ledger(deployment: &Hash28, ledger_nonce: &[u8; 32], e: EpochIndex) -> EpochRandomness;
```

### 2.3 Values that cross into the core (`src/epoch/inputs.rs`)

```rust
pub type DeploymentId = Hash28;                       // the parameter output's script hash (CIP 641)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrySnapshot {
    pub deployment: DeploymentId,
    pub cutoff: Slot,                                 // the registration cutoff slot this snapshot was read at
    pub schedule: EpochSchedule,                      // as read at the cutoff
    pub nodes: BTreeMap<PublicKey, SnapshotNode>,     // valid winning entries only (section 2.6)
    pub topics: BTreeMap<TopicId, SnapshotTopic>,     // valid winning entries only
    pub digest: [u8; 32],                             // section 2.3.1
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotNode  { pub active: bool, pub topics: BTreeSet<TopicId> }       // active = false ⇒ withdrawing

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotTopic { pub policy: PublicationPolicy, pub retention: u64, pub ends_at: Option<EpochIndex> }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicationPolicy { Open, Restricted(BTreeSet<PublicKey>) }                 // Restricted(∅) authorises nobody

impl RegistrySnapshot {
    /// Topic T is live in epoch e iff present and (ends_at is None or ends_at > e).           CIP 603-604
    pub fn topic_live(&self, topic: &TopicId, e: EpochIndex) -> bool;
    /// N_T: active entries listing T (the node itself included when it is one).               CIP 235
    pub fn members(&self, topic: &TopicId) -> impl Iterator<Item = &PublicKey>;
    /// Identity keys of every valid entry, active or withdrawing: the open-topic publisher set. CIP 449, 566
    pub fn node_keys(&self) -> impl Iterator<Item = &PublicKey>;
}

/// What remains permitted on one topic after the confirmed policy changes since the cutoff (D15).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TipNarrowing {
    pub node_keys_only: bool,                         // some observed policy was Open
    pub listed_only: Option<BTreeSet<PublicKey>>,     // intersection of every observed Restricted list
}
impl TipNarrowing {
    pub fn observe(&mut self, policy: &PublicationPolicy);
    pub fn permits(&self, key: &PublicKey, node_keys: &BTreeSet<PublicKey>) -> bool;
}
pub type Narrowings = BTreeMap<TopicId, TipNarrowing>;

#[derive(Clone, Debug)]
pub struct EpochInputs {
    pub index: EpochIndex,
    pub start_slot: Slot,                             // inclusive
    pub end_slot: Slot,                               // exclusive; nominal end under the schedule at the cutoff
    pub eta: EpochRandomness,
    pub snapshot: Arc<RegistrySnapshot>,              // shared by epochs with the same cutoff
    pub narrowings: Arc<Narrowings>,                  // confirmed policy history in (cutoff, horizon] at build time
}

#[derive(Clone, Debug)]
pub struct TipView {
    pub horizon: BlockRef,
    /// Cumulative narrowing since each epoch's cutoff, for every epoch the follower has prepared
    /// and whose end_slot is still in the future. The core replaces, never merges.
    pub narrowings: Vec<(EpochIndex, Arc<Narrowings>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainStatus {
    Healthy { horizon: BlockRef },
    Unavailable { reason: String },                   // source unreachable or erroring; last view stands
    DeepRollback { height: u64 },                     // confirmed history changed; index is being rebuilt
    ParameterUnreadable { epoch: EpochIndex },        // definitive, at a final cutoff
    ScheduleInconsistent { epoch: EpochIndex },       // start/cutoff differ between cutoff and horizon parameters
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DegradedPolicy { Hold, Stop }
```

#### 2.3.1 Snapshot digest

A 32-byte value every node with the same snapshot computes identically; shown by the status getter
and compared in tests between the two readers. `SHA-256` over, in order (integers big-endian):

```
LP("pubsub/snapshot/v1")
deployment                                  28 bytes
cutoff                                      u64
t_epoch, anchor_epoch, anchor_slot          u64 each
0x00                                        if no pending change
0x01 ‖ pending.t_epoch ‖ pending.effective_from      (u64 each) otherwise
u32 count of nodes, then per node in ascending key order:
    key (32) ‖ 0x00 active / 0x01 withdrawing ‖ u32 count of topics ‖ topic ids ascending (32 each)
u32 count of topics, then per topic in ascending id order:
    id (32) ‖ 0x00 open / (0x01 ‖ u32 count ‖ publisher keys ascending (32 each)) ‖ retention u64
    ‖ 0x00 live / (0x01 ‖ ends_at u64)
```

Pinned vector: deployment 28 × `0x22`; cutoff 5000; schedule (3600, 0, 1000, pending (7200, 5));
nodes `a1…a1` active with topics {`01…01`, `02…02`} and `a2…a2` withdrawing with {`01…01`}; topics
`01…01` restricted to {`09…09`}, retention 2, ending at 9, and `02…02` open, retention 1, live. The
preimage is 405 bytes and the digest is
`b03787af423896b28735490924e8d89548d6eb214b861ef014f15867596170f2`.

### 2.4 Datums (`src/chain/datum.rs`) and their bytes

```rust
pub type Hash28 = [u8; 28];
pub type Hash32 = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Credential { Key(Hash28), Script(Hash28) }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authority { Immutable, Authorised(Credential) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingChange { pub t_epoch: u64, pub effective_from: EpochIndex }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeaconSource {
    Deterministic { seed: Vec<u8>, lead: u64 },
    LedgerEpochNonce { zero_epoch: u64, zero_slot: u64, epoch_length: u64, stabilisation_window: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParametersDatum {
    pub node_registry: Hash28,
    pub topic_registry: Hash28,
    pub t_epoch: u64,
    pub anchor_epoch: EpochIndex,
    pub anchor_slot: Slot,
    pub pending: Option<PendingChange>,
    pub authority: Authority,
    pub cutoff_margin: u64,
    pub min_notice: u64,
    pub deposit: u64,                                  // lovelace an entry must lock
    pub beacon: BeaconSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostAddr { Name(String), V4([u8; 4]), V6([u8; 16]) }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint { pub host: HostAddr, pub port: u16 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeEntryState { Active, Withdrawing { claimable_from: EpochIndex } }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeDatum {
    pub node_id: [u8; 32],
    pub operator: Credential,
    pub topics: BTreeSet<[u8; 32]>,                    // non-empty; duplicates in the list collapse
    pub endpoints: Vec<Endpoint>,                      // first 8 well-formed ones, in order
    pub deposit: u64,
    pub registered_epoch: EpochIndex,                  // decoded, not used in version 1 (ADR 0047 out of scope)
    pub state: NodeEntryState,
    pub proof: [u8; 64],                               // registration proof (CIP 532-536)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DatumPolicy { Open, Restricted(BTreeSet<[u8; 32]>) }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopicEntryState { Live, Ending { ends_at: EpochIndex } }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopicDatum {
    pub topic_id: [u8; 32],
    pub owner: Credential,
    pub policy: DatumPolicy,
    pub retention: u64,                                // ≥ 1, else the datum is rejected (CIP 481, 580)
    pub state: TopicEntryState,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DatumError {
    #[error("not well-formed Plutus Data: {0}")]              Cbor(String),
    #[error("unexpected constructor {found} for {what}")]     Constructor { what: &'static str, found: u64 },
    #[error("{what}: expected {expected} fields, found {found}")] Arity { what: &'static str, expected: usize, found: usize },
    #[error("{what}: expected {expected} bytes, found {found}")]  Length { what: &'static str, expected: usize, found: usize },
    #[error("{what}: integer out of range")]                  Range { what: &'static str },
    #[error("{what}: wrong kind of value")]                   Kind { what: &'static str },
    #[error("{what}: value not permitted")]                   Invalid { what: &'static str },
}

pub fn decode_parameters(datum: &[u8]) -> Result<ParametersDatum, DatumError>;
pub fn decode_node(datum: &[u8]) -> Result<NodeDatum, DatumError>;
pub fn decode_topic(datum: &[u8]) -> Result<TopicDatum, DatumError>;
pub fn encode_parameters(d: &ParametersDatum) -> Vec<u8>;      // used by the devnet writer and tests
pub fn encode_node(d: &NodeDatum) -> Vec<u8>;
pub fn encode_topic(d: &TopicDatum) -> Vec<u8>;
```

`src/chain/plutus_data.rs`:

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlutusData { Constr(u64, Vec<PlutusData>), Int(i128), Bytes(Vec<u8>), List(Vec<PlutusData>), Map(Vec<(PlutusData, PlutusData)>) }
/// Rejects trailing bytes, nesting deeper than 16, more than 100_000 nodes, floats, text, simple values.
pub fn decode(bytes: &[u8]) -> Result<PlutusData, DatumError>;
/// Definite-length arrays and byte strings (byte strings longer than 64 bytes are chunked in 64s).
pub fn encode(data: &PlutusData) -> Vec<u8>;
```

**Plutus Data encoding accepted.** `Constr i fields`: CBOR tag `121 + i` for `i ≤ 6`, tag
`1280 + (i − 7)` for `7 ≤ i ≤ 127`, tag 102 around `[i, fields]` otherwise; the fields are an array,
definite or indefinite. `Int`: major type 0 or 1, or bignum tags 2 and 3. `Bytes`: definite, or an
indefinite sequence of definite chunks. `List`: array, definite or indefinite. Every integer field
below must be in `0 ..= u64::MAX`.

**Layouts** (`C i [..]` is `Constr i`, `B n` a byte string of exactly `n` bytes, `I` an integer):

```
Credential        = C0 [B28]  (verification key)  |  C1 [B28]  (script)

Parameters        = C0 [ C0 [ node_registry: B28, topic_registry: B28 ]
                       , t_epoch: I            ; ≥ 1
                       , anchor_epoch: I
                       , anchor_slot: I
                       , C0 []  |  C1 [ t_epoch: I, effective_from: I ]          ; pending; t_epoch ≥ 1, effective_from > anchor_epoch
                       , C0 []  |  C1 [ Credential ]                             ; authority
                       , cutoff_margin: I      ; ≥ 1
                       , min_notice: I
                       , deposit: I
                       , C0 [ seed: Bytes, lead: I ]                              ; beacon: deterministic
                         | C1 [ zero_epoch: I, zero_slot: I, epoch_length: I, stabilisation_window: I ]   ; ledger epoch nonce; epoch_length ≥ 1
                       ]

Endpoint          = C0 [ C0 [name: Bytes] | C1 [B4] | C2 [B16] , port: I ]
                    ; name: 1..=255 bytes of ASCII letters, digits, '-' and '.'; port 1..=65535.
                    ; A malformed endpoint is skipped; it does not invalidate the entry.

NodeRegistration  = C0 [ node_id: B32
                       , operator: Credential
                       , topics: List<B32>                                        ; at least one
                       , endpoints: List<Endpoint>
                       , deposit: I
                       , registered_epoch: I
                       , C0 []  |  C1 [ claimable_from: I ]                       ; active | withdrawing
                       , proof: B64
                       ]

TopicRegistration = C0 [ topic_id: B32
                       , owner: Credential
                       , C0 []  |  C1 [ List<B32> ]                               ; open | restricted (list may be empty)
                       , retention: I          ; ≥ 1
                       , C0 []  |  C1 [ ends_at: I ]                              ; live | ending
                       ]
```

**Pinned datum vectors** (definite-length form; `tests/fixtures/datums/`):

```
parameters.hex   registries (aa×28, bb×28), t_epoch 3600, anchor (0, 1000), pending (7200, 5),
                 authority key cc×28, margin 600, min_notice 130000, deposit 100000000,
                 ledger nonce beacon (0, 0, 86400, 34560)
d8798ad87982581caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa581cbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
190e10001903e8d87a82191c2005d87a81d87981581ccccccccccccccccccccccccccccccccccccccccccccccccccccccccc1902581a0001fbd01a05f5e100
d87a8400001a00015180198700

node.hex         node_id 00..1f, operator key dd×28, topics {01×32, 02×32}, endpoints 127.0.0.1:4001 and
                 node.example:4001, deposit 100000000, registered_epoch 3, active, proof ee×64
d879885820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fd87981581cdddddddddddddddddddddddddddddddddddddddddddddddddddddddd
825820010101010101010101010101010101010101010101010101010101010101010158200202020202020202020202020202020202020202020202020202020202020202
82d87982d87a81447f000001190fa1d87982d879814c6e6f64652e6578616d706c65190fa11a05f5e10003d879805840eeee…ee   (64 bytes of ee)

topic.hex        topic 01×32, owner key dd×28, restricted to {09×32}, retention 2, ending at 9
d8798558200101010101010101010101010101010101010101010101010101010101010101d87981581cdddddddddddddddddddddddddddddddddddddddddddddddddddddddd
d87a81815820090909090909090909090909090909090909090909090909090909090909090902d87a8109

topic-indefinite.hex   the same value in the indefinite-length form the ledger emits; must decode to the same TopicDatum
d8799f58200101010101010101010101010101010101010101010101010101010101010101d8799f581cddddddddddddddddddddddddddddddddddddddddddddddddddddddddff
d87a9f9f58200909090909090909090909090909090909090909090909090909090909090909ffff02d87a9f09ffff
```

(Line breaks inside a vector are for the page; the fixture files hold one line.)

### 2.5 Chain access (`src/chain/types.rs`, `src/chain/source.rs`)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutRef { pub tx: Hash32, pub index: u32 }           // Ord = raw tx id bytes, then index: the order of CIP 617

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TxPosition { pub height: u64, pub tx_index: u32 }    // total order of confirmed transactions

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRef { pub height: u64, pub slot: Slot, pub hash: Hash32 }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token { pub policy: Hash28, pub name: Vec<u8>, pub quantity: u64 }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutput {
    pub index: u32,
    pub payment: Hash28,                       // payment credential hash of the output's address
    pub lovelace: u64,
    pub tokens: Vec<Token>,
    pub inline_datum: Option<Vec<u8>>,         // raw CBOR; None for no datum or a datum hash
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainTx {
    pub position: TxPosition,
    pub slot: Slot,
    pub tx_hash: Hash32,
    pub inputs: Vec<OutRef>,                   // every ordinary spending input; no collateral, no reference inputs
    pub outputs: Vec<TxOutput>,                // only outputs paying to a watched credential
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkKind { Devnet, Cardano { magic: u32 } }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockAnchor { pub slot: Slot, pub unix_ms: u64, pub slot_length_ms: u64 }   // slot `slot` begins at `unix_ms`

#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("chain source unavailable: {0}")]                Unavailable(String),
    #[error("chain source returned malformed data: {0}")]    Malformed(String),
    #[error("confirmed history changed at height {height}")] DeepRollback { height: u64 },
    #[error("chain storage: {0}")]                           Io(#[from] std::io::Error),
}

/// Blocking, single-owner access to confirmed chain data. Object-safe.
pub trait ChainSource: Send + 'static {
    fn network(&self) -> NetworkKind;
    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError>;
    /// The current tip (unconfirmed).
    fn tip(&mut self) -> Result<BlockRef, ChainError>;
    /// The block at `height` on the source's current chain.
    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError>;
    /// Every valid transaction in blocks with height in (after, upto] that spends from or pays to one
    /// of `watched`, ascending by position.
    fn transactions(&mut self, watched: &[Hash28], after: u64, upto: u64) -> Result<Vec<ChainTx>, ChainError>;
    /// Ask the source to make `slot` final if it can do so itself. Only the devnet does (by a tick).
    fn ensure_block_after(&mut self, _slot: Slot) -> Result<(), ChainError> { Ok(()) }
}
```

### 2.6 The index and the reader rules (`src/chain/index.rs`, `src/chain/snapshot.rs`)

```rust
pub struct DeploymentConfig {
    pub parameter_script: Hash28,                       // node configuration (CIP 641)
    pub parameter_token: Option<(Hash28, Vec<u8>)>,     // policy id and asset name of the uniqueness token; None only on the devnet
}

/// Area A's primitives, injected so the index is testable on its own.
pub trait RegistryRules: Send + Sync {
    fn proof_valid(&self, node_id: &[u8; 32], operator: &Credential, proof: &[u8; 64]) -> bool;
    fn topic_id(&self, first_input: &OutRef) -> [u8; 32];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Root { pub position: TxPosition, pub index: u32 }    // where an entry's lineage began

pub struct RegistryIndex { /* unspent tracked outputs, lineage roots, spent set, counters */ }

impl RegistryIndex {
    pub fn new(config: DeploymentConfig, rules: Arc<dyn RegistryRules>) -> Self;
    /// Apply one confirmed transaction. Positions must be strictly increasing.
    pub fn apply(&mut self, tx: &ChainTx);
    /// The credentials to watch: the parameter script, plus both registries once a parameter datum has been read.
    pub fn watched(&self) -> Vec<Hash28>;
    pub fn view(&self) -> Result<RegistryView, ViewError>;
}

pub struct RegistryView {
    pub parameters: ParametersDatum,
    pub nodes: BTreeMap<[u8; 32], NodeDatum>,           // winners only
    pub topics: BTreeMap<[u8; 32], TopicDatum>,         // winners only
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ViewError {
    #[error("no readable parameter output")]             ParameterAbsent,
    #[error("more than one candidate parameter output")] ParameterAmbiguous,
    #[error("registry script hashes changed")]           RegistriesChanged,
    #[error("beacon, margin, notice or deposit changed")] ImmutableFieldChanged,
}

pub fn build_snapshot(view: &RegistryView, deployment: DeploymentId, cutoff: Slot) -> Result<RegistrySnapshot, ScheduleError>;
pub fn snapshot_digest(snapshot: &RegistrySnapshot) -> [u8; 32];

/// Folds confirmed policy states after a cutoff into per-topic narrowings (D15).
pub struct NarrowingAccumulator { /* epoch, narrowings */ }
impl NarrowingAccumulator {
    pub fn new() -> Self;
    /// Called after each applied transaction that created a winning topic entry.
    pub fn observe(&mut self, topic: &TopicId, policy: &PublicationPolicy);
    pub fn current(&self) -> Arc<Narrowings>;
}
```

**Reader rules.** `apply(tx)`:

1. Remove every tracked output that `tx.inputs` spends. Remember, per node id and per topic id, the
   smallest `Root` among the spent entries (and, for topics, whether that lineage's derivation was
   valid).
2. For each output paying to the parameter script: track it if its datum decodes as `Parameters`
   and, when a token is configured, it holds exactly quantity 1 of that token.
3. For each output paying to the node registry with a datum that decodes as `NodeRegistration`: its
   root is the remembered root for the same `node_id` if step 1 found one (a continuation: update,
   retire), otherwise `(tx.position, output.index)`. Record `proof_ok =
   rules.proof_valid(node_id, operator, proof)`.
4. For each output paying to the topic registry with a datum that decodes as `TopicRegistration`:
   if step 1 found a spent entry with the same `topic_id` it inherits that root and its derivation
   flag; otherwise its root is new and `derivation_ok = (rules.topic_id(min(tx.inputs)) == topic_id)`,
   false when the transaction has no inputs.
5. Outputs at a watched credential that fail to decode are counted and otherwise ignored.

`view()`:

- **P (parameter output).** Exactly one tracked parameter output, else `ParameterAbsent` /
  `ParameterAmbiguous`. `registries`, `beacon`, `cutoff_margin`, `min_notice` and `deposit` must equal
  the values first read for this deployment, else an error (CIP 813: "the `registries` pair is
  immutable").
- **N (node entries).** An entry is valid iff `proof_ok`, the output holds at least
  `parameters.deposit` lovelace, and `datum.deposit ≥ parameters.deposit`. Among valid entries with
  the same `node_id` the one with the smallest `(Root, OutRef)` wins; the others do not exist.
- **T (topic entries).** An entry is valid iff `derivation_ok` (and `retention ≥ 1`, already enforced
  by the decoder). Among valid entries with the same `topic_id` the smallest `(Root, OutRef)` wins.

`build_snapshot` converts the view: node keys and topic ids become the core's `PublicKey` and
`TopicId`; a node's `topics` are kept as listed (the core intersects them with live topics per epoch,
the strict drop of `src/state.rs:786-791`); the schedule is `EpochSchedule::from_parameters`.

### 2.7 The devnet chain (`src/chain/devnet.rs`, `src/chain/memory.rs`)

```
<dir>/genesis.toml     written once by `devnet init`, never changed
<dir>/chain.log        append-only; one record per line; "\n"-terminated
<dir>/chain.lock       present only while a process is appending
```

`genesis.toml`:

```toml
format = 1
system_start_unix_ms = 1796342400000     # slot 0 begins here
slot_length_ms = 1000
```

A line of `chain.log` is the lowercase hex of one CBOR value (definite lengths):

```
record  = [ 1, 0, slot: uint, tx ]        ; transaction
        / [ 1, 1, slot: uint ]            ; tick: an empty block
tx      = [ tx_hash: bytes .size 32
          , inputs:  [* [ bytes .size 32, uint ] ]
          , outputs: [* [ index: uint, payment: bytes .size 28, lovelace: uint
                        , tokens: [* [ bytes .size 28, bytes, uint ] ]
                        , datum: bytes / null ] ] ]
```

Reading rules, identical for every process:

- Line *n* (1-based) is block height *n*. A final line without `"\n"` is not yet a record.
- A record's effective slot is `max(its slot, the previous record's effective slot)`.
- Block hash *n* = `SHA-256(hash(n−1) ‖ line n as ASCII without the newline)`, with `hash(0)` = 32
  zero bytes. Vector: a first line `830101182a` (a tick at slot 42) has hash
  `5bb97d53bcc1c7f8e43f63919ca1d49a81db5afc6ccb27a65d7413684ea1e02e`.
- A transaction any of whose inputs has already been spent by an earlier record is skipped (the
  double-spend rule a ledger would apply). Its line still counts as a block.
- `tx_index` is always 0; `transactions()` returns every non-skipped transaction that touches a
  watched credential.
- `tip()` is the last complete line. `ensure_block_after(slot)` appends a tick carrying the
  wall-clock slot when that slot is greater than `slot` and no record with a greater effective slot
  exists yet.

Appending: take the lock by creating `chain.lock` with `create_new` (retry every 10 ms for up to 5 s;
a lock file older than 10 s is removed as stale), append the whole line with one `write_all`, `sync_data`,
remove the lock. The writer's slot is the wall-clock slot from the genesis. A line is at most 256 KiB.

```rust
pub struct DevnetGenesis { pub system_start_unix_ms: u64, pub slot_length_ms: u64 }

pub struct DevnetChain { /* dir, genesis, read offset, MemoryChain */ }
impl DevnetChain {
    pub fn init(dir: &Path, genesis: &DevnetGenesis) -> Result<(), ChainError>;      // fails if genesis.toml exists
    pub fn open(dir: &Path, clock: Arc<dyn WallClock>) -> Result<Self, ChainError>;
    /// Append a transaction at the current wall-clock slot; returns its height.
    pub fn submit(&mut self, tx: DevnetTx) -> Result<u64, ChainError>;
    /// Whether the transaction at `height` took effect (was not skipped as a double spend).
    pub fn took_effect(&mut self, height: u64) -> Result<bool, ChainError>;
}
impl ChainSource for DevnetChain { /* network() = NetworkKind::Devnet */ }

pub struct DevnetTx { pub inputs: Vec<OutRef>, pub outputs: Vec<DevnetOutput> }
pub struct DevnetOutput { pub payment: Hash28, pub lovelace: u64, pub tokens: Vec<Token>, pub inline_datum: Option<Vec<u8>> }
/// tx_hash = SHA-256( LP("pubsub/devnet/tx/v1") ‖ CBOR([inputs, outputs]) ).
pub fn devnet_tx_hash(tx: &DevnetTx) -> Hash32;

/// The same model without a file: a ChainSource whose history a test scripts directly,
/// including tips beyond the confirmed prefix and replaced blocks (rollbacks).
pub struct MemoryChain { /* blocks */ }
impl MemoryChain {
    pub fn new(anchor: ClockAnchor, network: NetworkKind) -> Self;
    pub fn push_block(&mut self, slot: Slot, txs: Vec<DevnetTx>) -> BlockRef;
    pub fn rollback_to(&mut self, height: u64);
    pub fn set_ledger_nonce(&mut self, ledger_epoch: u64, nonce: [u8; 32]);
}
impl ChainSource for MemoryChain {}
impl LedgerNonceSource for MemoryChain {}
```

Area E's devnet commands build `DevnetTx` values (spending the previous entry's `OutRef` for an
update or retirement, and a fresh unique "fuel" `OutRef` for a creation so the topic identifier
derivation has an input) and call `submit`.

### 2.8 The indexer-backed reader (`src/chain/koios.rs`, feature `indexer`)

```rust
pub struct KoiosConfig {
    pub base_url: String,            // e.g. "https://preview.koios.rest/api/v1"; a mock's "http://127.0.0.1:PORT"
    pub bearer_token: Option<String>,
    pub network_magic: u32,
    pub timeout: Duration,           // per request, default 20 s
    pub page_limit: usize,           // rows per page, default 1000
    pub tx_batch: usize,             // hashes per tx_info call, default 50
    pub max_body_bytes: u64,         // default 32 MiB; a larger response is ChainError::Malformed
}
#[derive(Clone)]
pub struct KoiosClient { /* ureq::Agent, config */ }
impl KoiosClient { pub fn new(config: KoiosConfig) -> Self; }
impl ChainSource for KoiosClient {}
impl LedgerNonceSource for KoiosClient {}
```

Endpoints used, all **to verify against the Koios API v1 documentation** (names, parameters and field
names are written from the published API as I know it; this machine cannot reach the service):

| Purpose | Request | Fields read |
| --- | --- | --- |
| `tip()` | `GET {base}/tip` | `block_height` (fallback `block_no`), `abs_slot`, `hash`, `block_time`, `epoch_no`, `epoch_slot` |
| `block_at(h)` | `GET {base}/blocks?block_height=eq.{h}&select=hash,abs_slot,block_height&limit=1` | `hash`, `abs_slot`, `block_height` |
| network check, clock | `GET {base}/genesis` | `networkmagic`, `slotlength`, `epochlength`, `securityparam`, `activeslotcoeff` |
| transactions, step 1 | `POST {base}/credential_txs` body `{"_payment_credentials":["<hex28>",…],"_after_block_height":<after+1>}`, paged with `?offset=&limit=` | `tx_hash`, `block_height`; rows above `upto` are discarded |
| transactions, step 2 | `POST {base}/tx_info` body `{"_tx_hashes":[…],"_inputs":true,"_metadata":false,"_assets":true,"_withdrawals":false,"_certs":false,"_scripts":false,"_bytecode":false}` | `tx_hash`, `block_height`, `absolute_slot`, `tx_block_index`, `inputs[].tx_hash`, `inputs[].tx_index`, `outputs[].tx_index`, `outputs[].payment_addr.cred`, `outputs[].value`, `outputs[].inline_datum.bytes`, `outputs[].asset_list[].policy_id / asset_name / quantity` |
| ledger nonce | `GET {base}/epoch_params?_epoch_no={E}` | `nonce`; an empty array means "not begun" |

Behaviour:

- `clock_anchor()` is `(tip.abs_slot, tip.block_time × 1000, slotlength × 1000)`: a block's time is the
  start of its slot, so no era table is needed.
- At construction the follower checks `networkmagic` against configuration and, for a ledger-nonce
  beacon descriptor, that `epoch_length == epochlength`, that `stabilisation_window ==
  ceil(4·securityparam / activeslotcoeff)`, and that `ledger_epoch_of(tip.abs_slot) == tip.epoch_no`
  with `tip.abs_slot − start_L(tip.epoch_no) == tip.epoch_slot`. A mismatch is
  `BeaconError::DescriptorMismatch` and the node does not start.
- HTTP 429 and 5xx are retried with exponential backoff (0.5 s doubling, five attempts), then
  `ChainError::Unavailable`. A JSON shape that does not match is `ChainError::Malformed` and is not
  retried.
- `transactions` sorts by `(block_height, tx_block_index)` and drops outputs whose payment credential
  is not watched. If `credential_txs` turns out not to exist, the fallback is `POST {base}/address_txs`
  with the enterprise address of each script hash (header byte `0x70 | network_id`, Bech32 prefix
  `addr_test` or `addr`); that fallback misses outputs sent to a registry script with a stake
  credential attached, which the registration tooling must then never produce.

Blockfrost mapping for a later adapter (not implemented; also to verify): `GET /blocks/latest`,
`GET /blocks/{height}`, `GET /genesis`, `GET /addresses/{address}/transactions?from={height}&order=asc`,
`GET /txs/{hash}`, `GET /txs/{hash}/utxos`, `GET /epochs/{number}/parameters` (`nonce`), with the
`project_id` header.

**The mock** (`tests/common/mock_koios.rs`): a `std::net::TcpListener` thread that parses one
HTTP/1.1 request per connection and serves the six requests above from an
`Arc<Mutex<MemoryChain>>`, plus `fail_next(n, status)`, `set_page_limit(n)` and `truncate_next_body()`
for fault injection. Because the mock and the devnet share `MemoryChain`, one scripted history can be
served through both readers and must give the same snapshot digest.

### 2.9 The follower (`src/chain/follower.rs`)

```rust
pub struct FollowerConfig {
    pub deployment: DeploymentConfig,
    pub confirmation_depth: u64,              // blocks; default 30 (Cardano), 0 (devnet)
    pub poll_interval: Duration,              // default 5 s (Cardano), 200 ms (devnet)
    pub prepare_ahead: u64,                   // epochs beyond the wall-clock epoch to prepare; default 1
}

/// What one poll produced. `follower_loop` maps the first three to `Event::EpochInputs`,
/// `Event::TipView` and `Event::ChainStatus`; the chain module does not depend on `Event`.
pub enum FollowerOutput {
    Inputs(Box<EpochInputs>),
    Tip(Box<TipView>),
    Status(ChainStatus),
    Addresses(BTreeMap<PublicKey, Vec<Endpoint>>),
}

/// All follower logic, synchronous and free of timers: one call = one poll.
pub struct FollowerCore { /* config, RegistryIndex at horizon, RegistryIndex at the snapshot cursor,
                             ingested transactions, beacon, accumulators per prepared epoch, last pushed state */ }
impl FollowerCore {
    pub fn new(config: FollowerConfig, rules: Arc<dyn RegistryRules>) -> Self;
    pub fn step(&mut self, source: &mut dyn ChainSource, nonces: Option<&mut dyn LedgerNonceSource>,
                wall_slot: Slot) -> Vec<FollowerOutput>;
}

pub trait AddressResolver: Send + Sync + 'static {
    /// Endpoints of `peer`, most preferred first; empty when it cannot be resolved (treated as silence).
    fn resolve(&self, peer: &PeerId) -> Vec<Endpoint>;
}
#[derive(Clone, Default)]
pub struct AddressBook { /* Arc<RwLock<Arc<BTreeMap<PublicKey, Vec<Endpoint>>>>> */ }
impl AddressBook { pub fn replace(&self, entries: BTreeMap<PublicKey, Vec<Endpoint>>); }
impl AddressResolver for AddressBook {}

/// The producer handed to `Node::spawn_producer`: runs `step` on the blocking pool every poll interval.
pub async fn follower_loop(queue: EventQueue, core: FollowerCore, source: Box<dyn ChainSource>,
                           nonces: Option<Box<dyn LedgerNonceSource>>, clock: SlotClock,
                           wall: Arc<dyn WallClock>, book: AddressBook);
```

One `step`, in order:

1. `tip = source.tip()`. `target = tip.height − confirmation_depth` (saturating). If the hash of
   `source.block_at(ingested_height)` differs from the stored one: emit
   `ChainStatus::DeepRollback`, reset both indexes and the ingested list, continue from height 0.
2. If the registries are not yet known, fetch `transactions([parameter_script], ingested, target)`,
   apply them, and read the registries from the first decodable parameter datum; then re-fetch the
   same range for all three credentials. Otherwise fetch `transactions(watched, ingested, target)`.
   Apply each to the horizon index, feeding each prepared epoch's `NarrowingAccumulator` with every
   winning topic entry the transaction created at a position after that epoch's cutoff. Set
   `horizon = block_at(target)`.
3. Emit `Addresses` (all winning node entries at the horizon) if changed; emit
   `Status(ChainStatus::Healthy { horizon })`; emit `Tip` if any narrowing changed.
4. For each epoch `e` from `epoch_at(wall_slot)` to `+ prepare_ahead` not yet pushed (`plan(e)`):
   1. `P_h` = parameters at the horizon. `c0 = cutoff_slot(P_h, e)`.
   2. If `horizon.slot ≤ c0`: call `source.ensure_block_after(c0)` when `wall_slot > c0`; stop (not final).
   3. Advance the snapshot-cursor index to `c0` (apply ingested transactions with `slot ≤ c0`); take
      its view. `ParameterAbsent`/`Ambiguous` → emit `ChainStatus::ParameterUnreadable { epoch: e }`; stop.
   4. `P_c` = parameters at `c0`. If `cutoff_slot(P_c, e) ≠ c0` → emit
      `ChainStatus::ScheduleInconsistent { epoch: e }`; stop. (Cannot happen when the validator enforces
      R-B3; see section 7.)
   5. `start = P_c.start_slot(e)`, `end = P_c.end_slot(e)`; reuse the cached `Arc<RegistrySnapshot>` for
      `c0` or build it.
   6. `beacon.eta(e, start)`: `NotYet` → stop; `Ready(eta)` → create the epoch's accumulator by
      replaying ingested transactions after `c0`, and emit `FollowerOutput::Inputs`.
5. Any `ChainError` from the source: emit `ChainStatus::Unavailable` and return; nothing already
   pushed is withdrawn.

Cutoffs never decrease with `e`, so the snapshot cursor only moves forward.

### 2.10 The clock (`src/epoch/clock.rs`)

```rust
pub trait WallClock: Send + Sync + 'static { fn now_unix_ms(&self) -> u64; }
pub struct SystemClock;                                     // std::time::SystemTime
pub struct ManualClock { /* AtomicU64 */ }                  // tests
impl ManualClock { pub fn new(ms: u64) -> Self; pub fn advance(&self, ms: u64); }

#[derive(Clone, Copy, Debug)]
pub struct SlotClock { anchor: ClockAnchor }
impl SlotClock {
    pub fn new(anchor: ClockAnchor) -> Self;
    pub fn slot_at(&self, unix_ms: u64) -> Slot;            // saturates at slot 0 before the anchor's origin
    pub fn unix_ms_of(&self, slot: Slot) -> u64;
}

/// Pushes Event::SlotTick once per slot (never more often than every 100 ms).
pub async fn slot_ticker(queue: EventQueue, clock: SlotClock, wall: Arc<dyn WallClock>);
```

### 2.11 Core: events, state and handlers (`src/event.rs`, `src/state.rs`, `src/state/epoch.rs`)

New `Event` variants (the enum is `#[non_exhaustive]`, `src/event.rs:24`):

```rust
/// The wall-clock slot, pushed once per slot by the shell's slot clock.
SlotTick { slot: Slot },
/// A prepared epoch: index, slot interval, randomness and the registration-cutoff snapshot.
EpochInputs(Box<EpochInputs>),
/// The confirmed-tip view: revocation narrowing per prepared epoch.
TipView(Box<TipView>),
/// The chain reader's health, for degraded-mode decisions and the status getter.
ChainStatus(ChainStatus),
```

No new `Effect` variant and no new `Message` variant: area B's decisions are observable through
getters, and `Effect` is matched exhaustively in `src/experiments/driver.rs:432-477`, which this area
does not touch.

```rust
// src/state/epoch.rs
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistryMode { Streams, Snapshots }          // prototype profile | CIP profile

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochPhase {
    Idle,                              // no epoch installed yet
    Running,
    Overrun { since: Slot },           // past end_slot, holding (D10)
    Stopped { since: Slot },           // past end_slot, not participating (D10)
}

#[derive(Clone, Debug)]
pub struct EpochConfig {
    pub deployment: DeploymentId,
    pub degraded_policy: DegradedPolicy,      // default Hold
    pub redial_interval_slots: u64,           // default 30
}

pub(crate) struct CurrentEpoch {
    pub index: EpochIndex,
    pub start_slot: Slot,
    pub end_slot: Slot,
    pub eta: EpochRandomness,
    pub snapshot: Arc<RegistrySnapshot>,
    pub node_keys: Arc<BTreeSet<PublicKey>>,  // snapshot.node_keys(), materialised once
}

pub(crate) struct EpochState {
    mode: RegistryMode,
    config: Option<EpochConfig>,                              // Some iff mode == Snapshots
    now: Slot,                                                // greatest SlotTick seen
    phase: EpochPhase,
    current: Option<CurrentEpoch>,
    prepared: BTreeMap<EpochIndex, Box<EpochInputs>>,         // at most MAX_PREPARED = 4, greatest indexes kept
    narrowings: BTreeMap<EpochIndex, Arc<Narrowings>>,        // for current and prepared epochs
    refused: BTreeSet<LinkKey>,                               // dials answered Rejected this epoch
    next_dial: Slot,
    dial_step: u64,                                           // 1, 2, 4, 8, 16, then redial_interval_slots
    unreadable: Option<EpochIndex>,                           // latest ChainStatus::ParameterUnreadable
    chain: Option<ChainStatus>,
}

/// What other areas read.
pub(crate) struct EpochContext<'a> { pub index: EpochIndex, pub eta: &'a EpochRandomness }

impl NodeState {
    /// Switch a freshly built state to the CIP profile's snapshot mode. `NodeState::new` is unchanged.
    pub(crate) fn with_epoch_config(mut self, config: EpochConfig) -> Self;
    /// Some only while Running or Overrun: the epoch a handshake may be evaluated in (CIP 399).
    pub(crate) fn epoch_context(&self) -> Option<EpochContext<'_>>;
    /// CIP 449 step 2, read at the snapshot.
    pub(crate) fn snapshot_authorises(&self, topic: &TopicId, publisher: &PublicKey) -> bool;
    /// CIP 450 step 3, read at the confirmed tip. True only for a key the snapshot authorises.
    pub(crate) fn tip_revokes(&self, topic: &TopicId, publisher: &PublicKey) -> bool;
    /// N_T for a subscribed live topic: the stored full membership (self included).
    pub(crate) fn active_registrations(&self, topic: &TopicId) -> usize;
    /// Whether the dial pass must skip this link for the rest of the epoch (CIP 407).
    pub(crate) fn dial_refused(&self, key: &LinkKey) -> bool;
    pub(crate) fn epoch_status(&self) -> EpochStatus;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStatus {
    pub phase: EpochPhase,
    pub index: Option<EpochIndex>,
    pub start_slot: Option<Slot>,
    pub end_slot: Option<Slot>,
    pub snapshot_digest: Option<[u8; 32]>,
    pub now: Slot,
    pub chain: Option<ChainStatus>,
}
```

`apply` gains four arms (`src/state.rs:454-465`): `Event::SlotTick`, `Event::EpochInputs`,
`Event::TipView`, `Event::ChainStatus`, each calling the handler below. In `Snapshots` mode the arms
for `MembershipUpdate`, `TopicRegistryUpdate`, `Synced` and `Epoch` return `Vec::new()` before
calling their handlers; in `Streams` mode the four new arms return `Vec::new()`.

**`handle_epoch_inputs(state, inputs)`.** Drop the value (log `epoch_inputs_dropped` with a cause)
when: `inputs.snapshot.deployment ≠ config.deployment`; `inputs.start_slot ≥ inputs.end_slot`;
`inputs.eta` is empty; or `inputs.index ≤ current.index`. Otherwise store it in `prepared` and its
`narrowings` in `state.epoch.narrowings`, evicting the smallest index beyond `MAX_PREPARED`; then run
`advance(state)`.

**`handle_slot_tick(state, slot)`.** `now = max(now, slot)`; run `advance(state)`.

**`advance(state)`** (the only place an epoch changes):

1. Let `next` be the prepared entry with the greatest index such that `start_slot ≤ now`. If there is
   one, remove it and every prepared entry with a smaller index, and return `install_epoch(state, next)`.
2. Otherwise, if `phase` is `Running` or `Overrun` and `now ≥ current.end_slot`:
   - if `unreadable` names an epoch greater than `current.index`, or `degraded_policy == Stop`:
     clear `upstream` and `downstream`, set `phase = Stopped { since: current.end_slot }`;
   - else, if `phase == Running`, set `phase = Overrun { since: current.end_slot }`.
3. If `phase` is `Running` or `Overrun` and `now ≥ next_dial`: set `next_dial = now + dial_step`,
   advance `dial_step` (1 → 2 → 4 → 8 → 16 → `redial_interval_slots`, then constant), and return
   `handle_heartbeat(state)`.
4. Return no effects.

**`install_epoch(state, inputs)`**, in this order:

1. `upstream.clear()`, `downstream.clear()`, `admitted_counts.clear()`, `refused.clear()` (D8).
2. `registered_topics` := for every topic live in `inputs.index`, an entry built from its policy and
   retention.
3. `subscriptions` := the topics of the node's own entry if that entry exists and is active,
   intersected with the live topics; empty otherwise.
4. `candidates` := for each topic in `subscriptions`, the `Arc<BTreeSet<PeerId>>` of every active
   entry listing it (the node itself included).
5. `current` := the epoch (with `node_keys` materialised); drop `narrowings` for smaller indexes;
   `phase = Running`; `synced = true`; `unreadable = None` if it named this or an earlier epoch.
6. `next_dial = now + 1`, `dial_step = 2`.
7. `effects = handle_heartbeat(state)` (the first dial pass of the epoch).
8. Append the effects of area D's hook `recovery::on_epoch_installed(state, previous_index, inputs.index)`.

**`handle_tip_view(state, view)`.** For each `(index, narrowings)` in the view whose index is the
current epoch's or a prepared one's, replace the stored map. Others are ignored.

**`handle_chain_status(state, status)`.** Store it; for `ParameterUnreadable { epoch }` set
`unreadable = Some(epoch)` and run `advance`.

**`snapshot_authorises` / `tip_revokes`.**

```
snapshot_authorises(T, K) = match registered_topics[T].policy { Open => current.node_keys ∋ K, Restricted(L) => L ∋ K }   (false if T absent)
tip_revokes(T, K)         = snapshot_authorises(T, K) ∧ narrowings[current.index].get(T).is_some_and(|n| !n.permits(K, current.node_keys))
```

Changes to existing handlers:

- `handle_heartbeat` (`src/state.rs:487`): in both dial loops, `continue` when
  `state.dial_refused(&key)`; return no effects when the phase is `Stopped`. In `Streams` mode
  `refused` is always empty and the phase is always `Idle`, so the function is unchanged there.
- `handlers::relay`, `handlers::publisher`, `handlers::symmetric` `handle_rejected`
  (`src/state/handlers/symmetric.rs:141`, `relay.rs:95`, `publisher.rs:89`): when
  `drop_rejected_dial` returns `true` and the mode is `Snapshots`, insert the key into `refused`.

### 2.12 Shell (`src/node.rs`)

- `Node::new` (`src/node.rs:128`) is unchanged.
- New constructor, sharing a private `Node::start(handle, state)` extracted from `new`'s body (the
  event-loop spawn at `src/node.rs:177-199` and the mailbox producer at `src/node.rs:222`):

```rust
pub async fn new_with_chain<N: Network>(
    self_id: PeerId,
    network: Arc<N>,
    signer: Arc<dyn Signer>,
    verifier: Arc<dyn Verifier>,
    strategies: NodeStrategies,
    fanout_strategy: Arc<dyn FanoutStrategy>,
    epoch: EpochConfig,
) -> Result<Self, NodeError>;
```

  It builds `NodeState::new(.., genesis = 0, ..).with_epoch_config(epoch)` and does not spawn
  `registry_indexer_loop`. The caller (area E's runtime) attaches the two producers with the existing
  `Node::spawn_producer` (`src/node.rs:251`): `slot_ticker` and `follower_loop`.
- New getter `pub fn epoch_status(&self) -> EpochStatus`, taking the state lock like the other getters.
- `execute_effect` (`src/node.rs:480`) is unchanged.

---

## 3. Changes to existing files, and why the prototype profile is unaffected

| File, item | Change |
| --- | --- |
| `Cargo.toml` | add `minicbor`, `hex`; feature `indexer = ["dep:ureq", "dep:serde_json"]`; `serde_json` in dev-dependencies |
| `src/lib.rs` | `pub mod epoch; pub mod chain;` and re-exports of the public types above |
| `src/event.rs`, `Event` | four variants added |
| `src/state.rs`, `NodeState` | one field `epoch: EpochState` (initialised to `Streams`/`Idle` in `new`); `with_epoch_config`; the accessors of 2.11 |
| `src/state.rs`, `apply` | four arms; mode guard on four existing arms |
| `src/state.rs`, `handle_heartbeat` | skip refused keys; no dial when `Stopped` |
| `src/state/handlers/{relay,publisher,symmetric}.rs`, `handle_rejected` | record the refusal in `Snapshots` mode |
| `src/topic_registry/topic_entry.rs`, `TopicEntry` | gains an explicit policy and retention (area A owns the type; B needs the constructor listed under "Assumed") |
| `src/node.rs` | `new_with_chain`, `epoch_status`, private `start` |
| `docs/cip-correspondence.md` | rows for the cutoff, the beacon, the parameter output, address resolution and revocation move from "no counterpart" to the table |

Not touched: `src/strategies/edge.rs`, `src/message.rs`, `src/strategies/connection/selection.rs`,
`src/crypto/`, `src/experiments/`, `src/bin/experiments.rs`, `src/subscription_registry/`,
`src/topic_registry/in_memory.rs`, `NodeState::new`'s signature (so
`src/experiments/population.rs:74` compiles unchanged).

**Why the prototype's bytes and the experiment results are identical.** The experiments build states
with `NodeState::new` and drive them with `MessageReceived`, `Publish`, `MembershipUpdate`,
`TopicRegistryUpdate`, `Synced` and `Heartbeat` only (`src/experiments/driver.rs:289-290`,
`src/experiments/population.rs:617-622`). For such a state the mode is `Streams`, so: the four new
events are never produced and would be no-ops; the mode guard on the four existing arms is false;
`refused` stays empty, because the only insertion is behind `mode == Snapshots`; the phase stays
`Idle`, so the `Stopped` guard is false. Every byte string the prototype hashes or signs is produced
in files this area does not modify. The check that proves it, to be run at each commit that touches
`src/state.rs` or `src/state/handlers/`: run the four smoke sweeps (`configs/experiments/m2-smoke.toml`,
`m3-smoke.toml`, `m5-smoke.toml`, `m4-uniform-symmetric.toml`) with
`cargo run --release --features experiments --bin experiments -- --config <file> --out <dir>` before
and after, and `cmp` `runs.jsonl` and `aggregates.json` (the manifest carries the commit hash and is
excluded). `tests/experiments_framework.rs` already runs in `cargo test --all-features`.

---

## 4. Test plan

**Property tests (proptest).**

| Property | Module |
| --- | --- |
| `start_slot` is strictly increasing in `e`; `epoch_at(start_slot(e)) == e`; `epoch_at(end_slot(e) − 1) == e` | `epoch::schedule` |
| `promoted()` gives the same `start_slot(e)` for every `e ≥ effective_from` | `epoch::schedule` |
| `cutoff_slot(e) < fixing_slot(start(e)) ≤ start(e)`; `cutoff_slot` is non-decreasing in `e`; `start(e) − cutoff_slot(e) ≤ max_cutoff_lead` | `epoch::schedule`, both beacon arms |
| A pending change with `effective_from = f` leaves `start(e)` and `cutoff_slot(e)` unchanged for all `e ≤ f` (the self-consistency the follower relies on) | `epoch::schedule` |
| `decode(encode(d)) == d` for the three datums; re-encoding any accepted input with indefinite arrays or chunked bytes decodes to the same value; every single-byte truncation is rejected; no input panics | `chain::datum`, `chain::plutus_data` |
| Index determinism: applying a transaction list gives a view independent of how the list was batched | `chain::index` |
| Uniqueness: for any history, at most one winner per node id and per topic id, and the winner is the valid entry with the earliest lineage root; an update keeps the winner | `chain::index` |
| A node entry failing any of proof, deposit value, datum deposit is never in the view; a topic entry whose id is not derived from its creating transaction's first input is never in the view | `chain::index` |
| Snapshot at cutoff `c` depends only on transactions with slot `≤ c` (appending later transactions does not change the digest) | `chain::snapshot` |
| Narrowing is monotone: observing more policies never turns `permits` from false to true; `tip_revokes ⇒ snapshot_authorises` | `epoch::inputs` |
| Core: for arbitrary interleavings of `SlotTick`, `EpochInputs`, `TipView`, `ChainStatus`, handshake and dissemination events: the installed index never decreases; immediately after an install both link maps are empty before the dial pass and `admitted_counts` is empty; no `Effect::Send` of a dissemination message goes to a peer without a link created since the last install; a refused key is never re-requested within the epoch; in `Stopped` no effect is emitted | `state::tests::epoch` |
| Core: `Streams`-mode states ignore the four new events (state equality before and after) | `state::tests::epoch` |
| Devnet: any interleaving of appends from several writers yields the same effective slots, heights, hashes and skipped set for every reader; a reader never observes a partial record | `chain::devnet` |
| Follower: with a scripted `MemoryChain`, nothing above `tip.height − depth` is ever ingested; a rollback shallower than the depth changes no output; `EpochInputs` for `e` is emitted only when `horizon.slot > cutoff_slot(e)` | `chain::follower` |

**Pinned vectors.** The two beacon derivations (D4), the schedule example (D1), the ledger fixing
examples (D3), the snapshot digest (2.3.1), the four datum fixtures (2.4), the devnet tick line and
block hash (2.7). Area A's topic identifier vector (CIP 623–633) is exercised through
`RegistryRules::topic_id` in the index tests.

**Integration tests.**

- `tests/epoch_rotation.rs` (in-process, `InMemoryNetwork` + `MemoryChain` + `ManualClock`): three
  nodes form links in epoch 0; advancing the clock past the boundary rotates all three (links
  replaced, `epoch_status().index` advanced, same digest on all); a node registered after the cutoff
  is absent from the next epoch and present in the one after; a withdrawing node is excluded from the
  first snapshot that records it; a topic with `ends_at = e` disappears from subscriptions at `e`;
  removing a publisher at the tip stops acceptance of its messages within the epoch and re-adding it
  does not restore acceptance until the next snapshot; with the source failing at a boundary, `Hold`
  keeps delivering and `Stop` does not; `ParameterUnreadable` stops under either policy; recovery
  from `Overrun` installs the epoch the clock is in, skipping missed ones.
- `tests/chain_devnet.rs`: two `DevnetChain` handles on one directory (and a variant spawning the
  test binary as child writer processes) agree on tip, hashes and snapshot digest; a double spend is
  skipped by both; a tick makes a quiet cutoff final.
- `tests/chain_koios_mock.rs` (feature `indexer`): `KoiosClient` against the mock reproduces the
  digest the devnet reader gives for the same history; pagination (page limit 2), a 429 then success,
  a 500 exhausting retries, a truncated body, a tip that moves between calls, a rollback inside and
  beyond the confirmation depth, a ledger nonce requested before its ledger epoch begins.
- Decoder tests over `tests/fixtures/koios/*.json`: one hand-written response per endpoint in the
  documented shape, including an output with a null inline datum and an asset list.

**Cannot be tested in this environment.** Any request to a real Koios or Blockfrost instance (so
every field name in 2.8 is unverified); datums produced by compiled Aiken validators (the fixtures
are produced by this design's own encoder, so a disagreement with Aiken's actual output would not be
caught); real ledger nonce values and the stabilisation-window constants of preview and preprod;
behaviour under real indexer rate limits; file-append atomicity on network filesystems.

---

## 5. Incremental commit plan

Every commit compiles, passes `cargo test --all-features`, and is clippy-pedantic clean. Commits 2–7
add code nothing else calls yet; 8 is the first to touch the core.

1. **ADRs 0052, 0053, 0054** (`docs/decisions/0052-epoch-schedule-cutoff-and-beacon.md`,
   `0053-epoch-transition-and-degraded-mode.md`, `0054-chain-access-reader-rules-devnet-and-indexer.md`).
2. **`chain::types`, `chain::plutus_data`, `chain::datum`** with the datum fixtures and proptests.
   Adds `minicbor`, `hex`.
3. **`epoch::schedule`** (with `Slot`, `EpochIndex`, `EpochRandomness` unless area A's commit already
   defines them) and its proptests and pinned example.
4. **`epoch::beacon`**: trait, both sources, the derivation vectors, a fixture `LedgerNonceSource`.
5. **`chain::source`, `chain::memory`, `chain::index`, `chain::snapshot`, `epoch::inputs`**: reader
   rules against a test `RegistryRules`; digest vector. (The production `RegistryRules` is wired in
   commit 9 from area A's primitives.)
6. **`chain::devnet`**: record codec, lock, reader, `tests/chain_devnet.rs`.
7. **`chain::follower`** (`FollowerCore`, `AddressBook`) with scripted-chain tests.
8. **Core**: `state/epoch.rs`, the four events, `with_epoch_config`, the two handler changes; state
   tests and proptests; the experiment byte-identity check recorded in the commit message.
9. **Shell**: `epoch::clock`, `follower_loop`, `Node::new_with_chain`, `Node::epoch_status`, the
   production `RegistryRules`; `tests/epoch_rotation.rs`.
10. **`chain::koios`** behind feature `indexer`, the mock server, fixtures, `tests/chain_koios_mock.rs`.
11. **Documentation**: `docs/cip-correspondence.md` rows; `specs/IMPLEMENTATION_NOTES.md` entries
    closing N-025 and N-030 (round agreement is now the epoch index) and recording the left-out items
    of section 9.

Commits 2–7 and 10 depend on nothing outside this area. Commits 8 and 9 come after area A's commit
that introduces the CIP profile's topic identifier, the `TopicEntry` policy constructor and the
primitives behind `RegistryRules`.

---

## 6. Assumed from other areas

**From A (encodings-keys-profile).**

```rust
// one home for these; B defines them in crate::epoch if A does not
pub struct EpochIndex(pub u64);
pub struct EpochRandomness(/* bytes */);            // new(Vec<u8>), as_bytes()

// crate::cip
pub fn registration_preimage(node_id: &[u8; 32], operator: &[u8; 28]) -> Vec<u8>;   // LP(tag) ‖ LP(id) ‖ LP(op), CIP 534
pub fn topic_id(tx_id: &[u8; 32], output_index: u32) -> [u8; 32];                   // CIP 619
pub fn bucket_count(active_registrations: usize) -> u32;                            // Table 2; B supplies N_T
// crate::crypto
pub fn ed25519_verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool;

// core types in the CIP profile
impl TopicId   { pub fn from_bytes32(bytes: [u8; 32]) -> TopicId; }
impl PublicKey { /* PublicKey::new(key.to_vec()) for a 32-byte Ed25519 key, as today */ }
impl TopicEntry { pub(crate) fn from_policy(policy: PublicationPolicy, retention: u64) -> TopicEntry; }
```

A's code reads from B: `NodeState::epoch_context()` for the gate's η and for handshake check 2
(`None` ⇒ drop the request); `NodeState::active_registrations(topic)` for the Table 2 lookup;
`NodeState::snapshot_authorises` and `NodeState::tip_revokes` for message checks 2 and 3;
`NodeState::dial_refused` is used only inside `handle_heartbeat`. B assumes A's CIP-profile selection
is a deterministic function of (private seed, epoch index or η, topic) within an epoch, so that
repeated dial passes request the same set (`src/state.rs:476-478` states this for the prototype).
`PublicationPolicy` is defined once; B's definition in 2.3 is the proposal.

**From C (transport-wire).** C calls `AddressResolver::resolve(&PeerId) -> Vec<Endpoint>` for every
outbound connection and treats an empty answer as an unreachable peer. C does not need to be told
about epoch changes: after an install the core simply sends requests to a new peer set, and C closes
connections by its own idle timeout. C's deployment binding uses `DeploymentId` (28 bytes).

**From D (recovery).**

```rust
// called at the end of install_epoch; D evicts by first-acceptance epoch and starts catch-up
pub(crate) fn on_epoch_installed(state: &mut NodeState, previous: Option<EpochIndex>, current: EpochIndex) -> Vec<Effect>;
```

D reads the per-topic retention from `registered_topics` (built from `SnapshotTopic::retention`) and
the current index from `epoch_context()`. During `Overrun` the index does not advance, so retention
windows extend with the held epoch.

**From E (runtime-devnet).** E parses and passes: `chain.source` (`devnet` | `koios`), `chain.devnet_dir`,
`chain.indexer_url`, `chain.indexer_token`, `chain.network_magic`, `chain.parameter_script_hash`,
`chain.parameter_token` (`<policy hex>.<name hex>`), `chain.confirmation_depth`,
`chain.poll_interval_ms`, `epoch.degraded_policy`, `epoch.redial_interval_slots`. E's devnet commands
use `DevnetChain::init/open/submit/took_effect` and the `encode_*` functions. E owns the feature list;
B proposes `indexer`. E's contract-change list should include section 7.

### 6.1 Differences from area A's draft, for the synthesis

Area A's document (`encodings-keys-profile.md`, its section 7) was readable when this one was
finished. It assumes a slightly different shape for B's interface. The two fit as follows; nothing
below changes a decision in section 1.

| Item | A's draft | This design | Proposed reconciliation |
| --- | --- | --- | --- |
| `EpochIndex`, `EpochRandomness`, `EpochContext` | defined by A in `src/epoch.rs`; `NodeState.epoch: EpochContext`; `EpochRandomness::from_bytes(&[u8]) -> Result` (1..=64 bytes, `Copy`) | provisional definitions in 2.2; a borrowed `EpochContext<'a>`; a field `epoch: EpochState` | A's types win. A's file becomes `src/epoch/context.rs` inside B's `src/epoch/` module. B's field is named `epoch_state`; `install_epoch` writes `state.epoch = EpochContext { index, randomness }`; `epoch_context()` returns `Option<&EpochContext>` (None outside `Running`/`Overrun`). Both beacons produce 32 bytes, within A's bound. |
| Epoch install | one event `Event::EpochStarted { index, randomness, snapshot: Arc<EpochSnapshot> }` | `Event::EpochInputs` + `Event::SlotTick`, and an internal `install_epoch` | `install_epoch` performs exactly the steps A lists (set `state.epoch`, replace `candidates`, `TopicEntry::from_policy`, `set_registered_nodes`, `clear_epoch_scoped_hooks`, clear `admitted_counts`) plus the link clear and the dial. B adds `RegistrySnapshot::project(&self, e: EpochIndex) -> EpochSnapshot` returning A's struct (`nodes`, `members` per live topic, `topics` with policy and retention), so A's code reads the fields it expects. Keeping two events is recommended (D7); if one event is preferred, `advance` moves unchanged into a pure driver in the shell and the stop case needs a second event. |
| Refused dials | A owns `refused_dials: BTreeSet<(TopicId, PeerId)>`, its insertion on `Rejected` and the skip in the dial pass | `refused: BTreeSet<LinkKey>`, `dial_refused` | A's wins; B drops its own field and accessor and relies on `clear_epoch_scoped_hooks()` at install. |
| Revocation | `Event::TipPolicy { topic, policy: Option<PublicationPolicy> }`; accepted iff authorised by the snapshot policy and by the tip policy "when known"; `None` when the tip again equals the snapshot | `TipView` carrying per-epoch `TipNarrowing`s | A `TipNarrowing` equals one effective policy: `Open` if only open policies were observed, otherwise `Restricted(∩ observed lists)`, further intersected with the snapshot's node keys if an open policy was also observed. A's storage (`tip_policies`) and check can therefore stay. Two points of A's assumption must change to keep D15: the value is cumulative since the epoch's cutoff, so it never returns to `None` within an epoch; and the whole map is replaced at install from `EpochInputs` (it is relative to that epoch's cutoff), so `EpochInputs.narrowings` and `TipView.narrowings` become `BTreeMap<TopicId, PublicationPolicy>`. |
| Open-topic key set, N<sub>T</sub> | `set_registered_nodes`, `NodeView::population` | `node_keys`, `active_registrations`, `snapshot_authorises`, `tip_revokes` | A's names win; B's four accessors are dropped. |
| Proof, identifiers | `cip::registration::verify_proof(&dyn Verifier, &[u8; 32], &[u8; 28], &[u8]) -> bool`; topic id `derive(&OutputRef)` / `derive_from_inputs(&[OutputRef])`; `parse_public_key`; `TopicId::from_id_slice`; `DeploymentId::from_script_hash` | `RegistryRules::{proof_valid, topic_id}`; `Hash28` as deployment id | The production `RegistryRules` calls A's functions; `build_snapshot` converts through `parse_public_key` and `TopicId::from_id_slice` and skips an entry that fails; `DeploymentId` is A's newtype. |
| Retention | `TopicEntry::from_policy(policy)` has no retention | 2.11 builds entries "from policy and retention" | Retention stays in the snapshot (`EpochSnapshot.topics[T].retention`), which area D reads through the current epoch. |

---

## 7. Contract requirements the reader depends on

Requirements, not code; none can be compiled here.

- **R-B1 Schedule anchor.** `Parameters` replaces `origin` with `anchor_epoch`, `anchor_slot`; Promote
  re-anchors as in D1.
- **R-B2 Agreed constants on chain, immutable.** `Parameters` gains `cutoff_margin`, `min_notice`,
  `deposit`, `beacon`; no redeemer changes them or `registries`.
- **R-B3 Notice.** Announce, and moving or cancelling a pending change, are allowed only while
  `start(effective_from) − upper_validity_slot ≥ min_notice`; the same for a topic's `ends_at`
  (CIP 602, 605) and, for retirement, `e_last` is the last epoch with
  `start(e) − upper_validity_slot < min_notice`. `min_notice ≥ max_cutoff_lead(beacon, cutoff_margin)`
  is checked by the node at start; a deployment violating it is refused. This lets validators enforce
  "before the registration cutoff" (CIP 661) without computing a beacon-dependent cutoff.
- **R-B4 Proof in the datum.** `NodeRegistration` gains `proof` (64 bytes) as its last field and
  update/retire preserve `node_id`, `operator` and `proof`.
- **R-B5 Endpoint host is a tagged sum** (name | IPv4 | IPv6), since Plutus Data cannot distinguish
  text from bytes.
- **R-B6 Parameter uniqueness token.** A one-shot minting policy; the node is configured with the
  policy id and asset name next to the script hash (CIP 643).
- **R-B7 Deposit.** The entry output holds at least `Parameters.deposit` lovelace for as long as it
  stands, and `datum.deposit` equals the amount locked.
- **R-B8 (later) Creation guard.** A minting policy per registry that enforces at creation what the
  reader rules check (proof, deposit, topic identifier derivation, one topic per transaction). The
  reader does not depend on it.

---

## 8. CIP gaps

Each is a place where the CIP is silent, ambiguous or, in my judgement, wrong for this area, with the
resolution the reference implementation uses.

- **G1. "The ledger's own per-epoch nonce … forces five days" (CIP 677).** It forces five days only if
  each epoch needs its own nonce. A value derived as `H(η_L, e)` satisfies requirements 1–4 as written
  when every epoch sharing a ledger nonce has its cutoff before that nonce is fixed. Requirement 4
  says η must be fixed after the cutoff but puts no bound on how long *before the epoch* it may be
  known; under derivation a whole ledger epoch of topologies is public up to `L + W` ahead. The CIP
  should say whether that horizon matters (it enables targeted non-registration attacks such as
  denial of service against a victim's future eligible peers). *Resolution:* D3, both profiles allowed.
- **G2. The cutoff has no formula.** "Strictly before the point at which η is determined" (CIP 743)
  names neither a slot nor a margin, nor what "determined" means for a chain-derived value (for the
  ledger nonce it is the candidate-nonce freeze, `W` slots before the ledger epoch, not the epoch
  boundary where it becomes readable). *Resolution:* D2, `fixing_slot − cutoff_margin`, with the margin
  on chain.
- **G3. No schedule anchor (CIP 653–655, acknowledged).** ADR 0048's `origin` alone is still
  insufficient after a promotion. *Resolution:* D1.
- **G4. "A fixed chain position" is not defined** (slot, block, or block and transaction index), nor
  when it is safe to read. *Resolution:* D5: state after all blocks with slot ≤ cutoff, readable once
  a later block is `confirmation_depth` deep. The CIP gives no depth; default 30 blocks.
- **G5. The parameter output does not name the beacon, the cutoff, or the deposit amount**, although
  CIP 756 says nodes "must agree on the epoch schedule, snapshot, beacon value". The deposit "is the
  whole of the protocol's Sybil resistance" (CIP 552) yet no rule says how much an entry must lock or
  where that amount is agreed. *Resolution:* R-B2, R-B7; the reader ignores under-funded entries.
- **G6. The registry CDDL cannot be an inline datum.** It uses plain arrays for sum types, `null` and
  `text` (CIP 1544, 1619); Plutus Data has none of these. *Resolution:* D13 and the layouts of 2.4.
- **G7. Creation-time rules cannot be enforced by the specified mechanism.** "Creating, updating and
  retiring an entry are ordinary transactions spending and recreating that output" (CIP 493), but
  creation spends nothing at the registry script, so no validator runs. CIP 701–704 and 579 therefore
  need a minting policy (or equivalent), which the CIP does not mention. *Resolution:* D14, reader rules.
- **G8. Where the registration proof is carried is unspecified** (CIP 532: the transaction must "carry
  a signature"; the datum schema has no field and a creation has no redeemer). Also whether `op` in
  the preimage is the bare 28-byte hash or includes the key/script discriminator. *Resolution:* a
  `proof` datum field (R-B4); bare hash, pending area A.
- **G9. "An identity MUST NOT hold more than one entry" (CIP 704) is not enforceable per UTxO** and the
  CIP gives no reader rule for duplicates. *Resolution:* earliest lineage root wins; an update
  continues the lineage; a claimed entry ends it.
- **G10. Does a withdrawing entry authorise publication on an open topic?** CIP 449/566 say the key
  must match "a node identity key recorded in the node registry at the epoch's agreed snapshot".
  *Resolution:* yes, any valid entry, active or withdrawing; otherwise a retiring node's last messages
  become unrecoverable one epoch early. Entries failing the reader rules do not count.
- **G11. Hold or stop when the next epoch cannot be derived.** CIP 645 forbids carrying forward "a
  value read in an earlier epoch" and lists "unreachable"; the fork's beacon note makes holding the
  default. *Resolution:* D10.
- **G12. Rotation mechanics.** Whether `Terminated` is sent at an epoch end; which clock defines the
  boundary; and that CIP 399 makes any pre-establishment of next-epoch links impossible, so two nodes
  one slot apart drop each other's first request silently. *Resolution:* D8, D9 (silent teardown,
  wall-clock slot, retry schedule). The CIP should either allow a request for `current + 1` within a
  stated window before the boundary or specify the retry.
- **G13. "Announced before the registration cutoff" (CIP 661, 602) requires a validator to compute a
  cutoff that depends on the beacon.** *Resolution:* R-B3 (`min_notice`).
- **G14. Revocation semantics are underspecified** (CIP 589–593): what is compared with what; whether
  a key removed and re-added within an epoch is authorised; whether node retirement on an open topic
  is a revocation; which node set an open policy read at the tip refers to. *Resolution:* D15. A
  polling reader can also miss a remove-and-re-add that happens between two polls only if it does not
  read history; this design reads every confirmed transaction, so it does not.
- **G15. "A changed endpoint list takes effect at the chain tip" (CIP 712)** without saying whether
  confirmation depth applies. *Resolution:* confirmed horizon (D16).
- **G16. Bounds and malformed content.** No limit on the number of topics or endpoints in an entry,
  no rule for duplicates in lists, no upper bound on retention, no statement of what a reader does
  with an entry that does not parse or lists a topic that does not exist. *Resolution:* 2.4 and 2.6
  (lists are sets; first eight endpoints; undecodable entries do not exist; unknown topics are
  dropped per epoch).
- **G17. Epochs whose cutoff precedes the deployment.** Epoch 0's cutoff is before the parameter
  output exists. *Resolution:* no topology until the first epoch whose snapshot contains the
  parameter output.
- **G18. `t_epoch` versus the cutoff lead.** With a lead longer than an epoch, several future epochs
  are already fixed, so `e_last` in the claim rule (CIP 733) can be many epochs ahead and a topic end
  or parameter change needs correspondingly long notice. The CIP's examples assume a lead shorter
  than one epoch. *Resolution:* none needed in the reader; stated for the author.
- **G19. A rollback deeper than the confirmation depth that crosses an adopted cutoff** is not
  addressed. *Resolution:* the current epoch stands; the rebuilt index governs the next one (D5).
- **G20. Uniqueness token.** CIP 641 says the node is configured with one value, the script hash;
  finding the authoritative output needs the token's policy id and name too. *Resolution:* R-B6.

---

## 9. Risks, and what version 1 leaves out

**Risks.**

1. *Indexer API shape.* Every Koios field in 2.8 is unverified here. The decoder is isolated in one
   file with fixture-driven tests so a correction is local; the first run against the real service
   must re-record the fixtures.
2. *A single indexer is trusted for the registry view.* A lying or stale indexer can show a node a
   different snapshot, which isolates that node (its dials are refused). The snapshot digest makes
   the disagreement visible; cross-checking two sources is left out.
3. *Initial sync cost.* History is fetched transaction by transaction (`tx_info`, 50 per call). At
   20,000 entries that is some 400 calls and may exceed a public tier's limits. There is no
   persisted index in version 1, so a restart re-syncs.
4. *Ledger constants.* The stabilisation window (4k/f), the preview and preprod epoch geometry, and
   the claim that an indexer serves a ledger epoch's nonce from its first block are to be verified.
   A wrong `W` that is too small breaks the ordering rule silently; the start-up check compares the
   descriptor with the indexer's genesis but both could be wrong together.
5. *Predictable topologies under derived sub-epochs* (G1), and the unstated grinding tolerance of the
   ledger nonce against the deployment's *B* (CIP 668).
6. *Clock skew.* Boundaries are wall-clock slots. Skew of a few slots costs dropped first requests,
   repaired by the retry schedule; larger skew looks like downtime.
7. *Hold splits.* Under `Hold`, nodes whose reader is ahead rotate while others hold, and the two
   groups refuse each other until the laggards catch up. This is the documented price of holding.
8. *Datum layout drift.* The fixtures are produced by this design's encoder. If the compiled Aiken
   types differ (field order, constructor indexes), every entry is silently ignored. The first
   deployment must add a fixture taken from a real transaction.
9. *Devnet append atomicity* relies on a lock file and a local filesystem.
10. *Memory.* The index holds every tracked output and the ingested transactions since genesis of the
    deployment; fine for a testnet, unbounded in principle.

**Left out of version 1, deliberately.**

- The per-epoch participation fee (ADR 0047) and anything reading `registered_epoch`.
- Make-before-break handover and any transport pre-warming driven by the next epoch's snapshot.
- Operator-configured fallback links during a hold; a bound on how long a hold may last.
- Re-installing the current epoch after a deep rollback.
- A persisted index or checkpoint; a Blockfrost adapter; a local-node (chain-sync) reader;
  cross-checking several sources.
- External beacons (threshold VRF, public randomness services).
- Verifying that a topic's owner credential is not the hash of one of its publisher keys (CIP 587);
  script-credential authorisation; any on-chain enforcement (R-B8).
- Recovery after topic termination (CIP 613), which is area D's and an open activation item.
