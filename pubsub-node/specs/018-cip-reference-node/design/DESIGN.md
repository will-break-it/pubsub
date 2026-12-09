# CIP reference implementation of the pubsub node: unified design

Status: synthesis of the five area designs, after review. Date: 2026-12-04.

This document is the single authoritative design for turning `pubsub-node` into a CIP-conformant
reference implementation that runs as separate processes with real keys, reads its registries
from Cardano (a devnet file chain first, a testnet through an indexer second), rotates
dissemination epochs on agreed randomness, and recovers missed messages.

How to read it:

- Where this document and an area document differ, **this document wins**. The area documents stay
  beside it as appendices with the detailed reasoning, the full test lists and the long vectors:
  - Appendix A: `encodings-keys-profile.md` (encodings, keys, profile seam)
  - Appendix B: `epochs-chain.md` (epochs, beacons, chain reader)
  - Appendix C: `transport-wire.md` (wire codec, TCP sessions)
  - Appendix D: `recovery.md` (message store, gaps, catch-up, range recovery)
  - Appendix E: `runtime-devnet.md` (commands, configuration, local interface, devnet)
  - Appendix F: `post-quantum-frozen.md` (publisher signature schemes, message version 2,
    frozen-snapshot mode; added 2026-12-09 with packages WP40 to WP43, beside version 1)
- "Epoch" always means a dissemination epoch. Cardano's is "ledger epoch".
- "CIP l.N" cites `docs/cip/README.md` at line N. `docs/` and `formal_spec/` at the repository root
  are read-only; everything this work writes lives under `pubsub-node/`.
- The work plan is in `PLAN.md` (work packages WP01 to WP39). Section numbers here are what the
  packages point at.

Already decided and not reopened: Rust in the existing crate; TCP on tokio; node identity is a raw
32-byte Ed25519 key; topic identifiers are 32 bytes; the randomness is a byte string with an
explicit `u64` epoch index; chain access sits behind a trait with a file-backed devnet
implementation and an HTTP indexer implementation; version 1 has the refundable deposit only (no
ADR 0047 fee); identity uniqueness is a reader rule (earliest registration wins); the testnet
beacon is the ledger epoch nonce and the devnet has a deterministic test beacon.

---

## 1. Invariants

**EXP (experiments unchanged).** The prototype profile (mock signing, the prototype's own
encodings and gate tags, a `u64` nonce) keeps producing byte-identical experiment output. One
procedure checks it, landed first on the unmodified tree (WP01):

```
cargo test --features experiments --test experiments_pin
```

`tests/experiments_pin.rs` runs six sweeps (`m2-smoke`, `m3-smoke`, `m5-smoke` from
`configs/experiments/`, and three inline 120-node sweeps with `tool_commit = "pin"`), hashes every
output file, and compares with digests recorded in the test. The manifest's topic string
(`src/experiments/sweep.rs:110`) is one of the pinned channels. `m4-uniform-symmetric.toml` is too
slow for a per-commit check and is not part of the procedure. The CI test step becomes
`cargo test --all-targets --all-features --locked`, so the pin runs on every push.

**PURE.** `apply(state, event) -> Vec<Effect>` stays the only place protocol decisions are made.
Every source of I/O (sockets, files, HTTP, clocks, randomness other than what is passed in) lives
in the shell and reaches the core as an `Event`. Effects execute in order.

**TWO PROFILES.** Exactly two configurations of `NodeState` are reachable:

| | Profile | Registry mode | Recovery | Built by |
| --- | --- | --- | --- | --- |
| Prototype | `Profile::Prototype` | `Streams` | absent | `NodeState::new`, `Node::new` (unchanged) |
| CIP | `Profile::Cip(..)` | `Snapshots` | present | `NodeState::new(..).into_cip(CipParts)`, `Node::from_parts(NodeParts)` |

No other combination can be constructed (section 6.4). Every handler change below is guarded by
the profile or the mode, so prototype control flow and bytes are untouched.

**GATES.** Every commit compiles, passes `cargo fmt --all -- --check`,
`cargo clippy --all-targets --all-features -- -D warnings` (pedantic, as configured in
`Cargo.toml`) and `cargo test --all-targets --all-features --locked`. `#![forbid(unsafe_code)]`
stays. Protocol behaviour is test-first; property tests are preferred; logs are not a test
surface; untrusted bytes are parsed at the edge into types that cannot hold an invalid value.

---

## 2. What the review changed

All blocker and major findings are resolved here. "Section" says where the resolution is specified.

### 2.1 Blockers

| Finding | Resolution | Section |
| --- | --- | --- |
| Two types named `ChainStatus` (B's reader health, D's chain-check result) | D's is renamed `ChainCheck`. B keeps `ChainStatus`. | 6.1, 14.3 |
| Recovery wire seam specified twice (C: kinds 2 to 5 with its own size limits; D: kinds 16 to 19 with its own decoder and error type) | C owns the envelope, the kind numbers 2 to 5, `WireBody` and `WireError`. D defines the four body structs in `recovery::wire` and implements `WireBody` for them. D's limits (`MAX_RUN_MESSAGES`, `MAX_HEAD_PUBLISHERS`, `MAX_RESPONSE_BYTES`) are the only ones; C's `RESPONSE_MAX_MESSAGES` and `RESPONSE_BODY_BUDGET` are deleted. Outstanding requests per peer: 2. | 12, 14.5 |
| Core accessors assumed under four different names and shapes | One predicate `publisher_standing`, one `epoch_context`, one `topic_retention`. `snapshot_authorises`, `tip_revokes`, `active_registrations`, `dial_refused` are not added. | 6.5 |
| Four constructor proposals (`new_with_profile`, `new_with_chain`, `with_recovery`, `from_parts`) | `Node::new` unchanged; `Node::from_parts(NodeParts)` is the only CIP constructor; in the core `NodeState::into_cip(CipParts)`. `EpochConfig` has no deployment field (it is read from the profile). | 6.4 |
| Five commit plans that edit the same functions in incompatible orders | One ordered plan (`PLAN.md`). `record_and_fanout` is edited once for the CIP profile (WP09). `Event::TipPolicy` never lands. | PLAN |
| Session handshake: an unauthenticated inbound hello could cancel the node's own outbound attempt, letting anyone who can open a TCP connection suppress sessions between honest nodes | An inbound hello never touches an outbound attempt. Both handshakes run to completion; the collision rule is applied only between two fully authenticated sessions. | 13.2, 17 |
| Admission budget drained by one peer cycling Request, Accepted, Terminated (confirmed in `src/state/handlers/symmetric.rs:83-117` with `handlers/mod.rs:189-215`) | In the CIP profile the budget is the size of a per-epoch set of admitted peers. A repeated Request from a peer already in the set is granted again without spending. The prototype keeps its counter unchanged. | 7.3, 17 |

### 2.2 Majors (architecture and consistency)

| Finding | Resolution | Section |
| --- | --- | --- |
| Three different procedures for "experiments unchanged" | One: invariant EXP. | 1 |
| A's `Event::TipPolicy` and B's `Event::TipView` both write tip revocation | `Event::TipPolicy` is deleted. `handle_tip_view` is the sole writer of the narrowing state. Narrowing is sticky within an epoch (B's D15). | 9.6 |
| A's link check 2 compares with a field that is absent outside an epoch | Check 2 is `state.epoch_context().is_some_and(\|c\| c.index == link.epoch)`. | 7.2 |
| `TopicId::as_str` removal list incomplete | Full list in section 3.2, including `src/experiments/sweep.rs:110`. | 3.2 |
| Duplicate definitions of `DeploymentId`, `PublicationPolicy`, `OutRef`/`OutputRef`, `EpochIndex`, `EpochRandomness` | Section 3 gives one owner per type. | 3 |
| Domain tags declared in four places | All tags live in `src/cip/tags.rs`, in two blocks, with a test that they are pairwise distinct and none is a prefix of another. | 4.1 |
| `AddressResolver` (B) and `PeerDirectory` (C) are the same seam | `PeerDirectory` is the one trait, in `src/network/directory.rs`. `AddressBook` implements it. | 11.7 |
| Drop causes are bare strings in three areas | `DropCause` enum with `log_tag()`; `PublishRejection::Check(DropCause)`. | 8.3 |
| `KoiosClient::new` called with two signatures | `KoiosClient::new(KoiosConfig)`. | 11.8 |
| `indexer` feature default, `ureq` features, `serde_json` optionality, dependency ADR ownership | Section 18. | 18 |
| serde derives on core types (`RecoveryConfig`, `TransportLimits`, `CoreStatus`) | None. The configuration layer has raw serde structs; the control layer has view structs. | 15.2, 15.5 |
| B and C did not state test-first; no Spec Kit feature directory | Every package lists its tests, written first. WP01 creates `specs/018-cip-reference-node/` through the Spec Kit flow, with one `tasks.md` generated from `PLAN.md` and `/speckit-analyze` run before implementation. | PLAN |
| Clock anchor obtained inside the follower, after the ticker needs it | `runtime::start` obtains the anchor itself, retrying, before it spawns the two producers; the node reports phase `starting` meanwhile. | 15.3 |
| Slot ticker floor of 100 ms makes chain-log devnets slow; `fsync` per record makes process tests slow | `slot_ticker(.., min_period)` (100 ms default, 20 ms on a devnet); `Durability::{Sync, NoSync}` for the devnet chain and for recovery persistence; the process suite must finish within 40 s wall time as an acceptance condition of WP30. | 11.6, 16.4 |

### 2.3 Majors (CIP conformance)

| Finding | Resolution | Section |
| --- | --- | --- |
| Operator authorisation of a node entry not checked by the reader (CIP l.532, l.538) | `ChainTx` carries `required_signers`. A node entry is valid only if, in the transaction that created its lineage, the operator is a key credential whose hash is among the required signers. Script operators are not authorisable in version 1. | 11.3 |
| Revocation at the tip could be undone by a later policy change in the same epoch | Sticky narrowing everywhere; property test with remove then re-add. | 9.6 |
| Sequence floor silently drops late messages (CIP l.455, l.477) | A message below the floor that fills a position recorded as given up, and never accepted, is delivered flagged late. Only positions already accepted, or forgotten by the bounded record, are dropped. The remaining departure is stated as CIP feedback. `is_final` is renamed `given_up`. | 14.2 |
| Bodies purged on revocation or topic end (CIP l.473, l.483, l.613) | Bodies stay for their retention window. Revocation only stops forwarding and serving of that stream while the publisher's standing is not `Authorised`. Bodies of an ended topic stay until expiry. | 14.4 |
| Withdrawal delay (CIP l.731-737) absent from the parameters | `ParametersDatum` gains `withdrawal_delay`; devnet gains a `claim` builder; reader test that a withdrawing entry stays a valid publisher key until spent. | 11.2, 16.2 |
| Population range and bias tolerance of the published profile (CIP l.332, l.668) not represented | `[profile]` gains `population_min`, `population_max`, `beacon_bias_bits`; all are in the profile digest; status reports per topic whether `N_T` is inside the range. | 15.2 |

### 2.4 Majors (security)

Each is specified in the section named and summarised in section 17.

| Finding | Resolution | Section |
| --- | --- | --- |
| Pending-handshake table fills and blocks honest peers | Oldest pending handshake evicted when full; 1 s deadline for the 129 hello bytes; at most two pending inbound handshakes per claimed identity. | 13.2 |
| Any registered identity can hold a session slot | Session admission requires a shared subscribed topic on which the pair passes the gate in the current snapshot, or a pending dial to that peer. Linked peers and sessions younger than the chain poll interval are not evicted. | 13.4 |
| Catch-up always asks the same first peers; a silent or busy set blocks publication for ever or lets a restart reuse sequence numbers | Per-round start offset from the selection secret; `Busy` means retry after refill; a targeted own-stream request; publication from sequence 0 requires an explicit first-run flag when no peer answered. | 14.6 |
| Range scheduling can spin on one peer or exhaust a pass with unanswerable hints | Per-pass counter separate from the cumulative set; hint dropped after one answer without progress. | 14.7 |
| Two timeouts strike a peer permanently; a struck honest peer never serves again | Timeouts cause bounded exclusion cleared by any valid answer. Permanent strikes only for structurally invalid responses. A share of the global serve budget is reserved for peers the node selected itself. | 14.7, 14.8 |
| One publisher can fill the store | Per (topic, publisher) acceptance token bucket; `store_max_bytes` partitioned per subscribed topic. | 14.1 |
| Equivocation evidence grows without bound | Map pruned with body expiry and the floor, capped per stream; evidence log size-capped with rotation. | 14.1, 14.9 |
| The indexer is trusted for everything | Threat model stated; non-loopback `http://` refused; optional second source compared block by block; deep-rollback handling; confirmation-depth floor; `cutoff_margin` floor for the ledger-nonce beacon. | 11.8, 11.9, 17 |
| Local interface over TCP has no authentication | A token file (mode 0600) whose content must be the first line on a `tcp:` connection. The connection closes on the first line that is not a JSON object. | 15.4 |

### 2.5 Minors adopted

Hold bound for degraded mode (9.5); every `ViewError` and `ScheduleInconsistent` lead to `Stopped`
(9.5); open-topic publisher set is every valid entry, active or withdrawing, with a test (10.1);
`Close(Busy)` restricted to sessions that carry no link (13.3); persistence runs under
`block_in_place` with the ordering guarantee in ADR 0059 (14.9); `jitter_seed` in the transport
configuration (13.4); `accept` returns a refusal reason (14.3); devnet genesis cutoff stated as
`s0 + 1` (16.1); the follower owns the nonce source (11.7); recovery `on_tick` runs only in
`Snapshots` mode (14.3); `InboundWindow::release_one` exactly once per `Inbound::Frame` (13.5);
duplicate fast path before signature verification, restricted to byte-identical signatures (8.2);
an invalid link signature from an authenticated session is a transport violation (7.2); backoff
keyed on the resolved socket address as well as the identity (13.4); the local interface states
at-most-once delivery to a lagging subscriber and offers a query for retained messages (15.4).

---

## 3. Module layout and type ownership

### 3.1 Files

`NEW` is created by this work, `CHG` changes, everything else is untouched.

```
src/lib.rs                       CHG  module declarations, re-exports
src/main.rs                      CHG  parse Cli, dispatch (section 15.1)
src/bin/experiments.rs                unchanged
src/profile.rs                   NEW  Profile, CipProfile                                  (4.2)
src/epoch/mod.rs                 NEW
src/epoch/context.rs             NEW  EpochIndex, EpochRandomness, EpochContext            (3.2)
src/epoch/schedule.rs            NEW  EpochSchedule, cutoff_slot, max_cutoff_lead          (10.2)
src/epoch/beacon.rs              NEW  Beacon, DeterministicBeacon, LedgerNonceBeacon       (10.3)
src/epoch/inputs.rs              NEW  RegistrySnapshot, TipNarrowing, EpochInputs, TipView, ChainStatus (10.1)
src/epoch/clock.rs               NEW  WallClock, SystemClock, ManualClock, SlotClock, slot_ticker (11.6)
src/cip/mod.rs                   NEW
src/cip/tags.rs                  NEW  every domain tag                                     (4.1)
src/cip/lp.rs                    NEW  length prefix
src/cip/message.rs               NEW  preimage, hash, CBOR encode and strict decode       (4.3)
src/cip/gate.rs                  NEW  relay gate                                           (4.4)
src/cip/table2.rs                NEW  bucket counts, small-topic rule                      (4.5)
src/cip/link.rs                  NEW  link preimage v3                                     (4.6)
src/cip/topic_id.rs              NEW  OutputRef, topic identifier derivation               (4.7)
src/cip/registration.rs          NEW  registration proof                                   (4.8)
src/cip/bech32.rs                NEW  key text forms                                       (5.2)
src/crypto/mod.rs                CHG  re-exports
src/crypto/ed25519.rs            NEW  Ed25519Signer, Ed25519Verifier                       (5.1)
src/crypto/keyfile.rs            NEW  secret and public key files                          (5.2)
src/topic.rs                     CHG  TopicId representation                               (3.2)
src/message.rs                   CHG  MessagePayload::Opaque, Message::Link, Message::Recovery (6.1)
src/event.rs                     CHG  new Event variants                                   (6.2)
src/state.rs                     CHG  fields, apply arms, into_cip, accessors              (6)
src/state/epoch.rs               NEW  EpochState, advance, install_epoch, tip view, chain status (9)
src/state/link.rs                NEW  CIP-profile link handler                             (7)
src/state/publish.rs             NEW  local publish handlers, PublishOutcome               (8.4)
src/state/status.rs              NEW  CoreStatus                                           (15.5)
src/state/recovery.rs            NEW  accept, on_tick, request and response handlers       (14)
src/state/drop_cause.rs          NEW  DropCause                                            (8.3)
src/state/handlers/*.rs          CHG  guarded additions only (7.4)
src/strategies/**                CHG  NodeView fields, edge_holds, rules, NodeStrategies::cip (4.9)
src/chain/mod.rs                 NEW
src/chain/types.rs               NEW  Slot, Hash28, Hash32, BlockRef, TxPosition, ChainTx, ...  (11.1)
src/chain/plutus_data.rs         NEW  Plutus Data decode and encode                        (11.2)
src/chain/datum.rs               NEW  ParametersDatum, NodeDatum, TopicDatum               (11.2)
src/chain/source.rs              NEW  ChainSource, ChainError                              (11.1)
src/chain/memory.rs              NEW  MemoryChain (tests, and inside DevnetChain)          (11.5)
src/chain/devnet.rs              NEW  DevnetChain: genesis.toml, chain.log                 (11.5)
src/chain/index.rs               NEW  RegistryIndex and the reader rules                   (11.3)
src/chain/snapshot.rs            NEW  build_snapshot, snapshot_digest, NarrowingAccumulator (11.4)
src/chain/follower.rs            NEW  FollowerCore, follower_loop                          (11.7)
src/chain/address_book.rs        NEW  AddressBook (implements PeerDirectory)               (11.7)
src/chain/cross_check.rs         NEW  CrossChecked source                                  (11.9)
src/chain/koios.rs               NEW  KoiosClient, feature `indexer`                       (11.8)
src/network/mod.rs               CHG  Network, Inbound, NetworkSender, InboundWindow       (13.5)
src/network/in_memory.rs         CHG  adapts to Inbound
src/network/directory.rs         NEW  PeerDirectory, SessionPolicy                         (11.7, 13.4)
src/network/tcp/mod.rs           NEW  TcpNetwork, TcpConfig, TcpSender, TransportError     (13.4)
src/network/tcp/session.rs       NEW  handshake (pure)                                     (13.1, 13.2)
src/network/tcp/frame.rs         NEW  frame sealing and opening (pure)                     (13.3)
src/network/tcp/manager.rs       NEW  peer table, pending handshakes, collision, eviction
src/network/tcp/peer.rs          NEW  per-session reader and writer tasks, queues
src/network/tcp/dial.rs          NEW  address policy, dial procedure, backoff
src/network/tcp/limits.rs        NEW  TransportLimits, TransportStats
src/wire/mod.rs                  NEW  envelope, WireBody, WireMessage, WireError           (12)
src/wire/link.rs                 NEW  LinkControl
src/wire/convert.rs              NEW  core <-> wire
src/recovery/mod.rs              NEW  Recovery, constants                                  (14)
src/recovery/types.rs            NEW  StreamKey, SeqRange, Delivery, AppNotification, NotificationSink
src/recovery/config.rs           NEW  RecoveryConfig
src/recovery/store.rs            NEW  MessageStore
src/recovery/tracker.rs          NEW  StreamTrack
src/recovery/chain.rs            NEW  parent-hash edge checks, ChainCheck
src/recovery/wire.rs             NEW  the four request and response bodies
src/recovery/requester.rs        NEW  catch-up rounds, range scheduling
src/recovery/serve.rs            NEW  ServeBudget, serve_range, serve_heads
src/recovery/persist.rs          NEW  PersistOp, RecoveryPersistence, FilePersistence
src/node.rs                      CHG  from_parts, publish_local, status, effect arms       (6.4, 15)
src/config/{mod,raw,validate}.rs NEW  NodeConfig                                           (15.2)
src/cli/{mod,prototype,run,key,devnet,ctl}.rs  NEW                                         (15.1)
src/runtime/{mod,hub,signals}.rs NEW  start, RunningNode, NotificationHub                  (15.3)
src/control/{mod,codec,server,client}.rs NEW  local interface, protocol 1                  (15.4)
src/devnet/{mod,tx,ledger,log_clock,supervisor}.rs NEW                                     (16)
tests/experiments_pin.rs         NEW  invariant EXP
tests/common/procnet.rs, tests/devnet_process.rs, tests/control_interface.rs, tests/cli_commands.rs  NEW
tests/fixtures/{datums,config,control,koios}/   NEW
docs/decisions/0049-*.md ... 0064-*.md           NEW  (section 19)
docs/{running-a-devnet,configuration,local-interface,contract-requirements,cip-feedback}.md  NEW
specs/018-cip-reference-node/    NEW  spec.md, plan.md, tasks.md, analysis.md
```

Dependency direction (no cycles): `cip`, `epoch::context` depend on nothing in the crate but
`crypto` traits; `chain` depends on `cip` and `epoch`; `state` depends on `cip`, `epoch`,
`recovery`; `wire` depends on `cip`, `recovery::wire`, `message`; `network::tcp` depends on `wire`
and `network::directory`; `chain` does not depend on `event` (the follower returns
`FollowerOutput`, the shell maps it to events); `runtime`, `control`, `devnet`, `cli` depend on
everything below them.

### 3.2 One owner per shared type

| Type | Owner (file) | Exact definition | Others must |
| --- | --- | --- | --- |
| `EpochIndex` | `epoch/context.rs` | `pub struct EpochIndex(u64)` with `new`, `get`, `to_be_bytes`, `checked_next`; `Copy, Ord, Hash` | not redefine it (B's tuple struct with a public field is dropped) |
| `EpochRandomness` | `epoch/context.rs` | 1 to 64 bytes held inline, `Copy`; `from_nonce(u64)` (little-endian bytes), `from_bytes(&[u8]) -> Option<Self>`, `as_bytes`, `as_nonce() -> Option<u64>` | B's boxed version is dropped |
| `EpochContext` | `epoch/context.rs` | `pub struct EpochContext { pub index: EpochIndex, pub randomness: EpochRandomness }`, `Copy`; `EpochContext::prototype(nonce: u64)` | B's borrowed struct is dropped |
| `DeploymentId` | `profile.rs` | `pub struct DeploymentId([u8; 28])` with `from_script_hash([u8; 28])`, `from_hex(&str)`, `as_bytes()` | B uses it wherever it wrote `Hash28` for a deployment |
| `TopicId` | `topic.rs` | `pub struct TopicId(Repr)`, `enum Repr { Name(String), Id([u8; 32]) }`; `from_id`, `from_id_slice`, `from_id_hex`, `name() -> Option<&str>`, `id() -> Option<&[u8; 32]>`, `as_bytes() -> &[u8]`; `Display` prints the name or lowercase hex | `as_str` is removed |
| `PublicationPolicy` | `topic_registry` (A's definition) | `enum PublicationPolicy { Open, Restricted(BTreeSet<PublicKey>) }`; `Restricted(∅)` authorises nobody | B's copy is dropped; the datum layer keeps its own `DatumPolicy` over raw bytes |
| `OutputRef` | `cip/topic_id.rs` | `pub struct OutputRef { pub tx_id: [u8; 32], pub index: u32 }`, `Ord` by raw transaction id then index (the order of CIP l.617) | `chain::types` re-exports it; there is no `OutRef` |
| `Slot`, `Hash28`, `Hash32`, `BlockRef`, `TxPosition`, `ChainTx`, `Endpoint`, `HostAddr` | `chain/types.rs`, `chain/datum.rs` | section 11 | C and E import them |
| `Profile`, `CipProfile` | `profile.rs` | section 4.2 | |
| `StreamKey`, `SeqRange`, `AppNotification`, `NotificationSink`, `RecoveryConfig`, `PublishBlocked` | `recovery/` | section 14 | E consumes them |
| `ChainStatus` | `epoch/inputs.rs` | reader health (section 10.1) | D's former `ChainStatus` is `recovery::ChainCheck` |
| `PeerDirectory`, `SessionPolicy` | `network/directory.rs` | sections 11.7, 13.4 | B implements the first, the shell the second |
| `DropCause` | `state/drop_cause.rs` | section 8.3 | A, D, E use it |

Snapshot value types are named `NodeRecord` and `TopicRecord` (B's `SnapshotNode` and
`SnapshotTopic`), to keep "snapshot" for the whole value.

**Removing `TopicId::as_str`.** Call sites and their replacement:

| Site | Replacement |
| --- | --- |
| `src/message.rs:221, 347` (prototype signed bytes) | `topic.as_bytes()` (identical bytes for a `Name`) |
| `src/strategies/edge.rs:166`, `src/strategies/connection/selection.rs:167` (prototype gate and pick preimages) | `topic.as_bytes()` |
| `src/topic.rs:23` (doctest), `:104` | `name()` |
| `src/topic_registry/in_memory.rs:404` | `as_bytes()` |
| `src/experiments/sweep.rs:110` (feeds `manifest.json`) | `description.topic.to_string()` (`Display` of a `Name` is the name, so the manifest is byte-identical; pinned by EXP) |
| `src/state/tests/mod.rs:101, 242`, `src/state/tests/apply_basics.rs:200` | `name().unwrap()` |
| `tests/common/mod.rs:567, 572, 610, 613` | sort by `Ord` on `TopicId` (for two `Name`s this is the string order); print with `Display` |

`Repr` derives `Ord` with `Name` before `Id`, so a state holding only names orders exactly as
before.

---

## 4. CIP encodings and the profile seam

Appendix A sections 3.4 and 3.5 hold the function-by-function detail and all pinned vectors; they
stand unchanged except where noted. `LP(x)` is the four-byte big-endian length of `x` followed by
`x`. All integers are big-endian unless a layout says otherwise.

### 4.1 Domain tags (`src/cip/tags.rs`)

The only file that may declare a tag. Two blocks.

```rust
// Block 1: protocol tags. Bytes that other implementations must reproduce.
pub const MESSAGE_V1:          &[u8] = b"pubsub/message/v1";            // CIP l.440
pub const GATE_RELAY_V1:       &[u8] = b"pubsub/gate/relay/v1";         // CIP l.255-261
pub const LINK_V3:             &[u8] = b"pubsub/link/v3";               // section 4.6
pub const REGISTER_V1:         &[u8] = b"pubsub/register/v1";           // CIP l.534
pub const TOPIC_V1:            &[u8] = b"pubsub/topic/v1";              // CIP l.619
pub const SESSION_V1:          &[u8] = b"pubsub/session/v1";            // section 13.1
pub const SESSION_KEY_V1:      &[u8] = b"pubsub/session/v1/key";
pub const SESSION_ID_V1:       &[u8] = b"pubsub/session/v1/id";
pub const BEACON_LEDGER_V1:    &[u8] = b"pubsub/beacon/ledger-nonce/v1"; // section 10.3
pub const SNAPSHOT_V1:         &[u8] = b"pubsub/snapshot/v1";           // section 10.1

// Block 2: tags of this implementation and of the devnet. Never required of another implementation.
pub const BEACON_DETERMINISTIC_V1: &[u8] = b"pubsub/beacon/deterministic/v1";
pub const DEVNET_TX_V1:        &[u8] = b"pubsub/devnet/tx/v1";
pub const DEVNET_SCRIPT_V1:    &[u8] = b"pubsub/devnet/script/v1";
pub const DEVNET_OPERATOR_V1:  &[u8] = b"pubsub/devnet/operator/v1";
pub const DEVNET_KEY_V1:       &[u8] = b"pubsub/devnet/key/v1";
pub const DEVNET_FUEL_V1:      &[u8] = b"pubsub/devnet/fuel/v1";
pub const PROFILE_DIGEST_V1:   &[u8] = b"pubsub-node/profile/v1";
pub(crate) const SELECTION_SECRET_V1: &[u8] = b"pubsub-node/selection-secret/v1";
pub(crate) const SELECTION_DRAW_V1:   &[u8] = b"pubsub-node/selection/v1";
pub(crate) const CATCHUP_OFFSET_V1:   &[u8] = b"pubsub-node/catchup-offset/v1";
```

A unit test asserts the tags are pairwise distinct. Because every use is `LP(tag)`, which fixes
the tag's length, a tag that is a textual prefix of another (`SESSION_V1` and `SESSION_KEY_V1`)
cannot produce a colliding preimage; the test asserts the `LP` forms are pairwise prefix-free.

### 4.2 Profile (`src/profile.rs`)

```rust
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CipProfile { pub deployment: DeploymentId }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile { Prototype, Cip(CipProfile) }

impl Profile {
    /// Prototype: `plain.signed_bytes()`. Cip: `cip::message::preimage`; None unless the topic is a
    /// 32-byte identifier and the publisher key is 32 bytes.
    pub(crate) fn message_preimage(&self, plain: &PlainMessage) -> Option<Vec<u8>>;
    pub(crate) fn hash_preimage(preimage: &[u8]) -> MessageHash;                 // SHA-256, both profiles
    pub fn message_hash(&self, plain: &PlainMessage) -> Option<MessageHash>;
    pub fn sign_message(&self, signer: &dyn Signer, plain: PlainMessage) -> Option<SignedMessage>;
    pub(crate) fn deployment(&self) -> Option<&DeploymentId>;                    // Some for Cip
}
```

The pick count `k`, the admission budget `C` and the other published profile values are not in
`CipProfile`: `k` and `C` reach the core through `CipStrategyParams`; the rest are operator
configuration summarised by a profile digest (section 15.2).

### 4.3 Message (CIP l.427-444)

Preimage, `145 + |payload|` bytes:

| Offset | Size | Content |
| ---: | ---: | --- |
| 0 | 4 + 17 | `LP("pubsub/message/v1")` |
| 21 | 4 + 32 | `LP(topic)` |
| 57 | 4 + 32 | `LP(publisher key)` |
| 93 | 32 | parent hash (32 zero bytes if first) |
| 125 | 8 | sequence |
| 133 | 8 | timestamp, milliseconds |
| 141 | 4 + n | `LP(payload)` |

Message hash = SHA-256 of the preimage. The signature is Ed25519 by the publisher key over the
preimage.

CBOR, deterministic: `87`; `58 20` topic; `58 20` publisher; `58 20` parent; sequence and timestamp
as shortest-form unsigned integers; payload as a definite-length byte string; `58 40` signature.

`cip::message::decode_cbor` is strict: at most `MAX_ENCODED_LEN = 65_728` bytes; a definite array of
exactly 7; exact lengths; payload at most `MAX_PAYLOAD_LEN = 65_536` (a limit of this
implementation, CIP feedback item 9); the whole input consumed; and re-encoding the decoded value
must reproduce the input (minicbor accepts non-shortest integers; the re-encoding rejects every
non-canonical form in one step).

Pinned: the CIP's own vector (`docs/cip/message-encoding-vector.md`: 150-byte preimage, hash
`4f2a4f658e6a08030a0cdaa5232e581d7948383257c7ab049e4e6932ac35906c`), the RFC 8032 test 1 signature
over it and the 186-byte CBOR (Appendix A 3.5).

### 4.4 Relay gate (CIP l.255-261)

Preimage `LP("pubsub/gate/relay/v1") ‖ LP(η) ‖ LP(T) ‖ LP(min(a,b)) ‖ LP(max(a,b))`, `136 + |η|`
bytes, keys compared as raw bytes. `draw` = the first eight bytes of the SHA-256 digest as a
big-endian `u64`. The pair passes iff `B ≤ 1` or `draw mod B = 0`. Two vectors pinned (Appendix A
3.5).

### 4.5 Table 2 and the small-topic rule (CIP l.286-297)

```rust
pub const BANDS: [(usize, usize); 9] =
    [(40, 1), (80, 2), (160, 4), (320, 8), (640, 16), (1_293, 32), (2_703, 64), (5_666, 128), (11_880, 256)];
pub const TOP_BUCKET_COUNT: usize = 512;
pub const SMALL_TOPIC_COMPLETE_PEERS: usize = 10;
pub const fn bucket_count(n_t: usize) -> usize;                 // n_t ≤ 40 → 1; above the last band → 512
pub const fn effective_pick_count(k: usize, n_t: usize) -> usize; // gate off and n_t − 1 ≤ 10 → n_t − 1; else k
pub const fn effective_cap(c: usize, n_t: usize) -> usize;        // gate off → max(c, n_t − 1); else c
```

`n_t` counts every active snapshot entry listing the topic, the evaluating node included.

### 4.6 Link preimage v3 (167 bytes)

The CIP's draft preimage (l.382-392) omits the recipient and the deployment although the text
requires both to be bound. Version 3 adds them (ADR 0051; CIP feedback item 1).

| Offset | Size | Content |
| ---: | ---: | --- |
| 0 | 4 + 14 | `LP("pubsub/link/v3")` |
| 18 | 4 + 28 | `LP(deployment)` |
| 50 | 4 + 32 | `LP(emitter key)` |
| 86 | 4 + 32 | `LP(recipient key)` |
| 122 | 1 | action: `00` Request, `01` Accepted, `02` Terminated, `03` Rejected |
| 123 | 4 + 32 | `LP(topic)` |
| 159 | 8 | epoch index |

Signed with Ed25519 by the emitter. Vector pinned (Appendix A 3.5).

### 4.7 Topic identifier (CIP l.617-621)

BLAKE2b with a 32-byte digest over `LP("pubsub/topic/v1") ‖ tx_id (32) ‖ index (u32)`, where the
output reference is the smallest ordinary spending input of the creating transaction. The CIP's
vector (`852f36c8…d37a`) is reproduced.

### 4.8 Registration proof (CIP l.532-536)

`LP("pubsub/register/v1") ‖ LP(node id, 32) ‖ LP(operator credential hash, 28)`, 90 bytes, signed
with Ed25519 by the node identity key. The operator is the raw 28-byte credential hash (CIP
feedback item 4). Vector pinned.

### 4.9 Strategies in the CIP profile

`NodeView` carries `epoch: EpochContext` and `profile: Profile`, and offers
`population(&TopicId) -> usize`. One gate entry point:

```rust
pub(crate) fn edge_holds(profile: Profile, draw: EdgeDraw, epoch: &EpochContext, topic: &TopicId,
                         requester: &PeerId, candidate: &PeerId, buckets: usize) -> bool;
```

`BucketRule::{Fixed, CipTable2}`, `PickRule::{Fixed, CipSmallTopic { k }}`,
`CapRule::{Fixed, CipSmallTopic { c }}` resolve against the population. The existing public
`is_valid_edge*` functions keep their `nonce: u64` signatures and call the shared body with the
nonce's little-endian bytes, so prototype draws are unchanged.

```rust
pub struct CipStrategyParams { pub self_id: PeerId, pub pick_count: usize, pub admission_budget: usize,
                               pub selection_secret: [u8; 32] }
impl NodeStrategies { pub fn cip(params: CipStrategyParams) -> Result<Self, StrategyConfigError>; }
```

The CIP profile has one link role (CIP l.821): symmetric relay selection and acceptance, no
publisher seam. The node's own pick order is private: seed
`SHA-256(LP("pubsub-node/selection/v1") ‖ LP(secret) ‖ LP(self key) ‖ e ‖ LP(T))` where `secret` is
`Ed25519Signer::selection_secret()`; nothing outside the node depends on it.

---

## 5. Keys

### 5.1 Signing and verification (`src/crypto/ed25519.rs`)

```rust
pub fn parse_public_key(bytes: &[u8]) -> Result<PublicKey, Ed25519KeyError>;   // on curve, canonical, not small order
pub struct Ed25519Signer { /* ed25519_dalek::SigningKey; zeroised on drop; Debug prints REDACTED */ }
impl Ed25519Signer {
    pub fn generate() -> Self;                         // OsRng
    pub fn from_seed(seed: &[u8; 32]) -> Self;
    pub fn public_key_bytes(&self) -> [u8; 32];
    pub fn selection_secret(&self) -> [u8; 32];        // SHA-256(LP("pubsub-node/selection-secret/v1") ‖ LP(seed))
}
impl Signer for Ed25519Signer {}                       // RFC 8032 deterministic signatures
pub struct Ed25519Verifier;
impl Verifier for Ed25519Verifier {}                   // parse_public_key, 64-byte signature, verify_strict
```

`parse_public_key` is the only way untrusted bytes become an identity or publisher key in the CIP
profile: registry datums, wire frames, key files, command-line arguments.
`PeerId::from_ed25519(&[u8])`, `PeerId::from_bech32(&str)` and `PeerId::ed25519_bytes()` wrap it.

### 5.2 Text forms and key files

Bech32 (not Bech32m): public keys under `pubsub`, secret seeds under `pubsub_sk`. Pinned: RFC 8032
test 1 public key is `pubsub16adfsqvzky9t042tlmfujeq88g8wzuhnm2nzxfd0qgdx3ac82ydq473kx7`.

```rust
pub fn write_new_secret(path: &Path, signer: &Ed25519Signer) -> Result<(), KeyFileError>; // create_new, mode 0600
pub fn read_secret(path: &Path) -> Result<Ed25519Signer, KeyFileError>;                   // refuses group/other bits
pub fn write_public(path: &Path, key: &PublicKey) -> Result<(), KeyFileError>;
pub fn read_public(path: &Path) -> Result<PublicKey, KeyFileError>;
```

Key files are read by the shell only. The X25519 session keys of section 13 are ephemeral and never
stored.

---

## 6. Core vocabulary

### 6.1 `Message`

```rust
pub enum Message {
    Dissemination(SignedMessage),
    RelayConnection(ConnectionMessage),          // prototype profile only
    PublisherConnection(ConnectionMessage),      // prototype profile only
    SymmetricConnection(ConnectionMessage),      // prototype profile only
    Link(LinkMessage),                           // CIP profile: the signed link handshake
    Recovery(RecoveryMessage),                   // CIP profile: catch-up and range recovery (section 14.5)
}
pub struct LinkMessage { pub plain: PlainLink, pub signature: Signature }
pub struct PlainLink { pub emitter: PeerId, pub action: ConnectionAction, pub epoch: EpochIndex }
impl PlainLink { pub fn signed_bytes(&self, deployment: &DeploymentId, recipient: &PeerId) -> Option<Vec<u8>>; }

pub enum MessagePayload { Ping(u64), Opaque(Arc<[u8]>) }
```

In the CIP profile the three prototype connection variants are dropped on receipt; in the
prototype profile `Link` and `Recovery` are dropped. `MessagePayload::Opaque` is signed in the
prototype encoding as tag byte `0x01` followed by the bytes, inside the existing length-prefixed
payload field; `Ping` keeps its bytes.

### 6.2 `Event`

Existing variants are unchanged (`Event` is `#[non_exhaustive]`). New:

```rust
SlotTick { slot: Slot },                      // once per slot from the shell's slot clock
EpochInputs(Box<EpochInputs>),                // a prepared epoch: index, slots, randomness, snapshot
TipView(Box<TipView>),                        // confirmed-tip narrowing per prepared epoch
ChainStatus(ChainStatus),                     // reader health
PeerDisconnected { peer: PeerId },            // the authenticated session with `peer` ended and was not replaced
PublishLocal { request_id: u64, topic: TopicId, publisher: Option<PublicKey>, payload: Arc<[u8]>, timestamp: Timestamp },
PublishSigned { request_id: u64, message: SignedMessage },
```

`Event::TipPolicy` (Appendix A) is not added. In `Snapshots` mode the arms for `MembershipUpdate`,
`TopicRegistryUpdate`, `Synced` and `Epoch` return no effects; in `Streams` mode the seven new arms
return no effects (for the two publish events: one `PublishOutcome` with
`Rejected(UnsupportedProfile)`).

### 6.3 `Effect`

```rust
pub(crate) enum Effect {
    Send { to: PeerId, message: Message },                                              // unchanged
    Misbehaved { peer: PeerId, topic: TopicId, kind: LinkKind, cause: &'static str },   // unchanged
    Notify(AppNotification),                                    // tell the application (section 14)
    Persist(PersistOp),                                         // make durable (section 14.9)
    PublishOutcome { request_id: u64, outcome: PublishOutcome }, // always the last effect of its batch
}
```

The experiments driver matches `Effect` exhaustively (`src/experiments/driver.rs:430-478`); it gains
three arms that do nothing. The prototype profile never emits the new variants, so EXP holds.

### 6.4 Construction

```rust
// src/state.rs
pub(crate) struct CipParts {
    pub profile: CipProfile,
    pub epoch: EpochConfig,                              // section 9.1; no deployment field
    pub recovery: RecoveryConfig,
    pub restored: Option<RestoredRecovery>,
    pub local_signers: Vec<Arc<dyn Signer>>,
}
impl NodeState {
    /// The only way to leave the prototype configuration. Requires symmetric relay strategies, no
    /// publisher strategies and a 32-byte Ed25519 `self_id`. Sets profile = Cip, mode = Snapshots,
    /// recovery = Some.
    pub(crate) fn into_cip(self, parts: CipParts) -> Result<Self, ProfileError>;
}

// src/node.rs
pub struct NodeParts<N: Network> {
    pub profile: CipProfile,
    pub self_id: PeerId,
    pub network: Arc<N>,                                 // TcpNetwork or InMemoryNetwork
    pub signer: Arc<dyn Signer>,
    pub verifier: Arc<dyn Verifier>,
    pub strategies: NodeStrategies,                      // NodeStrategies::cip(..)
    pub fanout_strategy: Arc<dyn FanoutStrategy>,
    pub epoch: EpochConfig,
    pub recovery: RecoveryConfig,
    pub restored: Option<RestoredRecovery>,
    pub notifications: Arc<dyn NotificationSink>,
    pub persistence: Box<dyn RecoveryPersistence>,
    pub local_signers: Vec<Arc<dyn Signer>>,
}
impl Node {
    /// Spawns the event loop and the mailbox producer only. The caller attaches the slot ticker and
    /// the chain follower with the existing `spawn_producer`.
    pub async fn from_parts<N: Network>(parts: NodeParts<N>) -> Result<Self, NodeError>;
}
```

`Node::new` keeps its signature and behaviour and shares a private `Node::start(handle, state, ..)`
with `from_parts`. `NodeError` gains `Profile(ProfileError)`.

`CipParts` grows as packages land: WP07 introduces it with `profile` only; WP09 adds `recovery`;
WP14 adds `epoch`; WP26 adds `local_signers`; WP35 adds `restored`. `NodeParts` and
`Node::from_parts` land in WP18 with the fields that exist by then and gain `local_signers` in
WP26 and `restored` and `persistence` in WP35. Until WP18 a CIP state is built only by the test
helper `state::tests::cip_state`; `Effect::Notify` is executed by `Node` through a sink that is a
no-op for `Node::new`. Each added field is a compile error at the construction sites, which is how
a package knows it is complete. At no commit can a CIP state be built without the parts that exist
at that commit.

### 6.5 Accessors other areas read

```rust
impl NodeState {
    /// Streams mode: always Some(&self.epoch). Snapshots mode: Some only in phase Running or Overrun.
    pub(crate) fn epoch_context(&self) -> Option<&EpochContext>;

    /// The one authorisation predicate. Checks 2 and 3 of the message path, serving and forwarding in
    /// recovery, the local publish verdict and the status view all call it.
    pub(crate) fn publisher_standing(&self, topic: &TopicId, key: &PublicKey) -> Standing;

    /// Retention in epochs of a topic live in the current snapshot.
    pub(crate) fn topic_retention(&self, topic: &TopicId) -> Option<u64>;

    pub(crate) fn epoch_status(&self) -> EpochStatus;                 // section 9.1
    pub(crate) fn linked_peers(&self) -> BTreeSet<PeerId>;            // peers with any upstream or downstream link
    pub(crate) fn session_admissible(&self, peer: &PeerId) -> bool;   // section 13.4
    pub(crate) fn status(&self) -> CoreStatus;                        // section 15.5
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing { Authorised, NotInSnapshot, RevokedAtTip }
```

`publisher_standing(T, K)`:

```
entry = registered_topics[T]                      absent → NotInSnapshot
Prototype: entry.policy().authorises(K, AnyKey) ? Authorised : NotInSnapshot
Cip:       !entry.policy().authorises(K, RegisteredNodes(&registered_nodes))            → NotInSnapshot
           narrowing(current epoch, T) exists and !narrowing.permits(K, &registered_nodes) → RevokedAtTip
           otherwise                                                                     → Authorised
```

### 6.6 State fields

```rust
epoch: EpochContext,                                   // replaces epoch_nonce: u64 (prototype: EpochContext::prototype(nonce))
profile: Profile,                                      // Prototype from `new`
epoch_state: EpochState,                               // section 9; mode Streams from `new`
registered_nodes: Arc<BTreeSet<PublicKey>>,            // identity keys of every valid snapshot entry; empty in Prototype
refused_dials: BTreeSet<(TopicId, PeerId)>,            // peers that answered Rejected this epoch (CIP l.407)
admitted: BTreeMap<TopicId, BTreeSet<PeerId>>,         // CIP profile: peers granted an admission this epoch
recovery: Option<Recovery>,                            // Some iff CIP profile
local_signers: BTreeMap<PublicKey, Arc<dyn Signer>>,   // extra publisher keys; empty from `new`
```

`admitted_counts` stays. In the prototype profile it is the counter it is today. In the CIP profile
it mirrors `admitted[T].len()` so the acceptance strategy reads the same view field in both.
There is no `tip_policies` field: the narrowing state lives in `epoch_state` and is read through
`publisher_standing`.

---

## 7. Link handshake in the CIP profile (`src/state/link.rs`)

### 7.1 Building

`NodeState::control_message(&self, to, kind, action) -> Option<Message>`: in the prototype profile
today's `signed_connection` under `kind`; in the CIP profile a `Message::Link` at
`epoch_context().index`, signed over the v3 preimage with `to` as recipient (`kind` ignored).
`handle_heartbeat` builds requests through it; in the CIP profile it skips a `(topic, peer)` in
`refused_dials` and returns nothing unless `epoch_context()` is `Some`.

### 7.2 Receiving (CIP l.394-416)

```
handle(state, from, LinkMessage { plain, signature }):
  Profile::Cip(cip) = state.profile               else drop LinkVocabularyDisabled
  1a plain.emitter == from                        else drop EmitterNotSender        + Misbehaved
  1b plain.emitter != state.self_id               else drop SelfEmitter
  1c verify(emitter, plain.signed_bytes(&cip.deployment, &state.self_id), signature)
                                                  else drop InvalidLinkSignature    + Misbehaved
  2  state.epoch_context().is_some_and(|c| c.index == plain.epoch)
                                                  else drop EpochMismatch
  match plain.action:
    Request{topic}    -> request(state, emitter, topic)
    Accepted{topic}   -> symmetric::handle_accepted(state, &emitter, &topic)
    Terminated{topic} -> remove_terminated(state, &emitter, &topic, LinkKind::Relay)
    Rejected{topic}   -> if drop_rejected_dial(upstream, key) { refused_dials.insert((topic, emitter)) }
```

`from` is the identity the network authenticated (the in-memory network stamps it; the TCP session
proves it). On TCP a failure of 1a or 1c is reported to the transport as an attributable violation
(the shell maps `Effect::Misbehaved` with those causes to `TcpSender::report_violation(peer)`,
which closes the session with `Close(Violation)` and starts a cool-off). An epoch mismatch is not
misbehaviour: grants wait for a common snapshot (CIP l.588-593) and the dial pass retries.

### 7.3 Request and the admission budget

```
request(state, emitter, topic):
  crossing  = upstream[(topic, emitter)] is AwaitingAccept
  already   = admitted[topic] contains emitter
  admission = acceptance_strategy.admit(&emitter, &topic, &view)      // 3 membership, 4 held, 5 gate, 6 cap
  match admission:
    RejectMembership | RejectIllegitimate          -> silent drop                              // 3, 5
    Accept | RejectOverCapacity  if crossing       -> link Active both halves; reply Accepted; spend nothing
    Accept | RejectOverCapacity  if already        -> link Active both halves; reply Accepted; spend nothing
    Accept                                         -> admitted[topic].insert(emitter); mirror the count;
                                                      link Active both halves; reply Accepted   // 6
    RejectOverCapacity                             -> reply Rejected                            // 6
```

The budget for a topic in an epoch is therefore the number of distinct peers granted, at most
`effective_cap(C, N_T)`. It is "counted as granted and not restored" (CIP l.330-348): a
`Terminated`, a session loss or a re-request never removes a peer from the set, and never adds a
second entry. The set is cleared only by `install_epoch`. A peer cycling
Request, Accepted, Terminated spends one admission, once. Property test: any interleaving of
requests and terminations from `m` peers leaves `|admitted[T]| ≤ min(m, cap)` and never rejects a
peer already in the set.

### 7.4 Session loss

`Event::PeerDisconnected { peer }` (Snapshots mode): remove every upstream and downstream link with
`peer`, on every topic, without `Misbehaved` and without touching `admitted` or `refused_dials`;
tell recovery (`on_peer_disconnected`, section 14.7). The next dial pass re-requests the links this
node selected; the peer re-requests its own, free of charge under 7.3. Without this event a
restarted peer would keep receiving messages over links it no longer knows and drop them.

### 7.5 Guarded edits to existing handlers

- `handle_message_received`: `Message::Link` goes to `link::handle`, `Message::Recovery` to
  `recovery::handle`; in the CIP profile the three prototype connection variants are dropped.
- `handle_heartbeat`: 7.1.
- `symmetric::handle_request` and the other prototype handlers: unchanged.

---

## 8. Message path in the CIP profile

### 8.1 Checks (CIP l.444-461), used by receive and by local publication

```
0   (receive only) an Active link with `from` on the topic        else NotLinked
0'  topic in subscriptions                                        else TopicNotSubscribed
1   registered_topics has the topic                               else TopicNotRegistered
2,3 publisher_standing(topic, key)                                NotInSnapshot → PublisherNotAuthorized
                                                                  RevokedAtTip  → PublisherRevoked
4   preimage = profile.message_preimage(plain)                    else MalformedForProfile
    hash = Profile::hash_preimage(preimage)
    fast path: the store holds `hash` with a byte-identical signature → Duplicate (no verification)
    verifier.verify(key, preimage, signature)                     else InvalidSignature (+ sever the link, receive only)
5   the store holds `hash`                                        → Duplicate
6   recovery.accept(..) (section 14.3)                            Excess → SequenceConflict; other refusals as named there
7   record, notify, fan out
```

The preimage is built once and used for the signature and the hash. In the prototype profile
steps 3 and 6 are vacuous, `seen` is used for step 5 as today, and nothing else changes.

### 8.2 The duplicate fast path

A copy whose hash is held and whose signature bytes equal the stored copy's has already been
verified, so skipping verification cannot hide an invalid signature. A copy with a known hash and
different signature bytes is verified first, so a forged copy still severs the link as CIP l.452
requires.

### 8.3 Drop causes (`src/state/drop_cause.rs`)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropCause {
    NotLinked, TopicNotSubscribed, TopicNotRegistered, PublisherNotAuthorized, PublisherRevoked,
    MalformedForProfile, InvalidSignature, Duplicate, SequenceConflict, Settled, StreamLimit, RateLimited,
    LinkVocabularyDisabled, PrototypeVocabularyDisabled, EmitterNotSender, SelfEmitter,
    InvalidLinkSignature, EpochMismatch, NotParticipating,
}
impl DropCause { pub const fn log_tag(self) -> &'static str; }   // the existing strings where one exists
```

`validate_dissemination` returns `Option<DropCause>`. `Effect::Misbehaved.cause` stays
`&'static str` and is filled from `log_tag()`, so the experiments' effect stream is unchanged.

### 8.4 Local publication (`src/state/publish.rs`)

```rust
pub enum PublishOutcome {
    Accepted { sequence: u64, hash: MessageHash, forwarded_to: u32 },
    Duplicate { sequence: u64, hash: MessageHash },
    Rejected(PublishRejection),
}
pub enum PublishRejection {
    UnsupportedProfile, NotParticipating, PayloadTooLarge { len: usize, max: usize }, NoLocalKey,
    Check(DropCause), Blocked(PublishBlocked), InvalidSignature, SequenceConflict, NodeStopped,
}
impl PublishRejection { pub fn code(&self) -> &'static str; }
```

`handle_publish_local`, in order; a failing step returns exactly one
`PublishOutcome { Rejected(..) }` and changes no state: (1) CIP profile; (2) `epoch_context()` is
`Some`; (3) payload at most `MAX_PAYLOAD_LEN`; (4) a signer for the key (the identity signer or one
of `local_signers`); (5) checks 0' to 3 of 8.1; (6) `recovery.next_publication(stream)` gives the
sequence and parent, or `Blocked`; (7) sign under the profile; (8) hash; (9) `handle_publish` as
today, which reaches `recovery.accept`; (10) `Accepted` with the count of `Send` effects carrying
that message, when the batch contains `Notify(Delivered)` for the hash, else `SequenceConflict`.

`handle_publish_signed`: checks 0' to 3, signature, `Duplicate` if the store holds the hash, then as
steps 9 and 10. Details: Appendix E 2.4, with `Check(DropCause)` in place of `Check(&'static str)`.

---

## 9. Epoch engine (`src/state/epoch.rs`)

### 9.1 Types

```rust
pub(crate) enum RegistryMode { Streams, Snapshots }          // prototype | CIP

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochPhase {
    Idle,                              // no epoch installed yet
    Running,
    Overrun { since: Slot },           // past end_slot, holding the last topology
    Stopped { since: Slot },           // not participating
}

#[derive(Clone, Debug)]
pub struct EpochConfig {
    pub degraded_policy: DegradedPolicy,      // Hold (default) | Stop
    pub redial_interval_slots: u64,           // default 30
    pub max_hold_epochs: u64,                 // default 1: Overrun lasts at most this many epoch lengths
}

pub(crate) struct CurrentEpoch { pub index: EpochIndex, pub start_slot: Slot, pub end_slot: Slot,
                                 pub snapshot: Arc<RegistrySnapshot> }

pub(crate) struct EpochState {
    mode: RegistryMode,
    config: Option<EpochConfig>,                              // Some iff Snapshots
    now: Slot,                                                // greatest SlotTick seen
    phase: EpochPhase,
    current: Option<CurrentEpoch>,
    prepared: BTreeMap<EpochIndex, Box<EpochInputs>>,         // at most MAX_PREPARED = 4, greatest indexes kept
    narrowings: BTreeMap<EpochIndex, Arc<Narrowings>>,        // for the current and prepared epochs
    next_dial: Slot,
    dial_step: u64,                                           // 1, 2, 4, 8, 16, then redial_interval_slots
    unreadable: Option<EpochIndex>,
    chain: Option<ChainStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStatus {
    pub phase: EpochPhase, pub index: Option<EpochIndex>, pub start_slot: Option<Slot>,
    pub end_slot: Option<Slot>, pub snapshot_digest: Option<[u8; 32]>, pub now: Slot,
    pub overrun_slots: Option<u64>, pub chain: Option<ChainStatus>,
}
```

The randomness of the current epoch is `NodeState.epoch.randomness`; the identity keys of the
snapshot are `NodeState.registered_nodes`; refusals are `NodeState.refused_dials`. `EpochState`
does not repeat them.

### 9.2 `handle_epoch_inputs`

Drop the value when `inputs.snapshot.deployment` differs from the profile's deployment,
`start_slot ≥ end_slot`, `eta` is empty, or `inputs.index ≤ current.index`. Otherwise store it in
`prepared` (replacing an entry with the same index: the follower re-sends after a rebuild, section
11.7) and its narrowings in `narrowings`, evict the smallest index beyond `MAX_PREPARED`, and run
`advance`.

### 9.3 `handle_slot_tick` and `advance`

`now = max(now, slot)`; run `advance`; then, in `Snapshots` mode, run `recovery::on_tick`.

`advance` is the only place an epoch changes:

1. Let `next` be the prepared entry with the greatest index whose `start_slot ≤ now`. If there is
   one, remove it and every prepared entry with a smaller index and return `install_epoch(next)`.
   This applies in every phase, so a stopped node resumes at the next epoch it can install.
2. Otherwise, if the phase is `Running` or `Overrun` and `now ≥ current.end_slot`:
   - `unreadable` names an epoch greater than `current.index`, or the policy is `Stop`, or the
     phase is `Overrun` and `now ≥ current.end_slot + max_hold_epochs × (end_slot − start_slot)`:
     clear `upstream` and `downstream`; `phase = Stopped { since: now }`.
   - else if `Running`: `phase = Overrun { since: current.end_slot }`.
3. If the phase is `Running` or `Overrun` and `now ≥ next_dial`: `next_dial = now + dial_step`;
   advance `dial_step` (1, 2, 4, 8, 16, then `redial_interval_slots`); return `handle_heartbeat`.
4. No effects.

### 9.4 `install_epoch`, in this order

1. `upstream`, `downstream`, `admitted`, `admitted_counts`, `refused_dials` are cleared. Links are
   per epoch: old ones end without a message (break before make) and the first dial pass of the new
   epoch requests the new ones. Peers that have not yet installed the same epoch answer nothing
   (check 2 of 7.2); the dial retries of 9.3 cover the skew.
2. `registered_topics` := every topic live in the epoch (`ends_at` absent or greater than the
   index), with its policy and retention.
3. `registered_nodes` := `snapshot.node_keys()`.
4. `subscriptions` := the topics of the node's own entry if it exists and is active, intersected
   with the live topics; empty otherwise.
5. `candidates` := per subscribed topic, every active entry listing it (the node included).
6. `epoch` := `EpochContext { index, randomness: eta }`; `current` := the epoch; narrowings for
   smaller indexes are dropped; `phase = Running`; `synced = true`; `unreadable` is cleared if it
   named this or an earlier epoch.
7. `next_dial = now + 1`, `dial_step = 2`.
8. Effects := `handle_heartbeat(state)`.
9. Append `recovery::on_epoch_installed(state, previous_index, index)`.

### 9.5 `handle_chain_status` and degraded mode

The status is stored for the status view. Then:

| Status | Effect on the core |
| --- | --- |
| `Healthy`, `Unavailable`, `DeepRollback` | none beyond the stored value. While no next epoch can be prepared the node goes `Overrun` at the end of its epoch and holds for at most `max_hold_epochs` epoch lengths, then stops. |
| `ParameterUnreadable { epoch }`, `ScheduleInconsistent { epoch }` | `unreadable = Some(epoch)`; `advance`. The node stops at the end of its current epoch (CIP l.645). The follower emits `ParameterUnreadable` for every `ViewError` at a final cutoff. |
| `SnapshotDiverged { epoch }` with `epoch == current.index` | links cleared, `phase = Stopped` at once: confirmed history changed under an epoch the node is running (section 11.7). |

Holding is this implementation's answer to a gap in the CIP (feedback item 11): the CIP says what
to do when the parameter output is unreadable, not what to do when the chain source is merely
unreachable. A held node keeps the last agreed topology and snapshot, so it stays consistent with
every other node that also cannot advance, and it stops rather than drift indefinitely.

### 9.6 `handle_tip_view` and sticky narrowing

For each `(index, narrowings)` in the view whose index is the current epoch's or a prepared one's,
the stored map is replaced. If the current epoch's map changed, `recovery::on_authorisation_changed`
runs. This handler is the only writer of narrowing state.

A `TipNarrowing` for a topic accumulates every confirmed policy state after the epoch's cutoff:
`node_keys_only` once any observed policy was `Open`, and `listed_only` as the intersection of
every observed `Restricted` list. `permits(key, node_keys)` is `false` as soon as one observed
state excluded the key. A later transaction that re-adds the key in the same epoch does not
restore it: once a node has stopped accepting a publisher at the tip (CIP l.450, l.473) it cannot
safely resume before the next snapshot, because other nodes may have observed the two transactions
at different horizons. Property test: for any sequence of policy states after the cutoff,
`permits(k)` is monotonically non-increasing along the sequence, and the follower's cumulative map
is the same whatever the poll boundaries.

---

## 10. Snapshot and beacon rules

### 10.1 Values that cross into the core (`src/epoch/inputs.rs`)

```rust
pub struct RegistrySnapshot {
    pub deployment: DeploymentId,
    pub cutoff: Slot,                                 // the registration cutoff this snapshot was read at
    pub schedule: EpochSchedule,                      // as read at the cutoff
    pub nodes: BTreeMap<PublicKey, NodeRecord>,       // valid winning entries only
    pub topics: BTreeMap<TopicId, TopicRecord>,       // valid winning entries only
    pub digest: [u8; 32],
}
pub struct NodeRecord  { pub active: bool, pub topics: BTreeSet<TopicId> }      // active = false: withdrawing
pub struct TopicRecord { pub policy: PublicationPolicy, pub retention: u64, pub ends_at: Option<EpochIndex> }

impl RegistrySnapshot {
    pub fn topic_live(&self, topic: &TopicId, e: EpochIndex) -> bool;            // CIP l.603-604
    pub fn members(&self, topic: &TopicId) -> impl Iterator<Item = &PublicKey>;  // N_T: active entries listing T
    pub fn node_keys(&self) -> impl Iterator<Item = &PublicKey>;                 // every valid entry, active or withdrawing
}

pub struct TipNarrowing { pub node_keys_only: bool, pub listed_only: Option<BTreeSet<PublicKey>> }
pub type Narrowings = BTreeMap<TopicId, TipNarrowing>;

pub struct EpochInputs { pub index: EpochIndex, pub start_slot: Slot, pub end_slot: Slot,
                         pub eta: EpochRandomness, pub snapshot: Arc<RegistrySnapshot>,
                         pub narrowings: Arc<Narrowings> }
pub struct TipView { pub horizon: BlockRef, pub narrowings: Vec<(EpochIndex, Arc<Narrowings>)> }

pub enum ChainStatus {
    Healthy { horizon: BlockRef },
    Unavailable { reason: String },
    DeepRollback { height: u64 },
    ParameterUnreadable { epoch: EpochIndex },
    ScheduleInconsistent { epoch: EpochIndex },
    SnapshotDiverged { epoch: EpochIndex },
}
pub enum DegradedPolicy { Hold, Stop }
```

The open-topic publisher set is `node_keys()`: an entry that is withdrawing is still a registered
identity until its output is spent (CIP l.449, l.566, l.719), but it is not a member of any topic.
A reader test covers a withdrawing entry publishing on an open topic.

**Snapshot digest.** SHA-256 over, in order:

```
LP("pubsub/snapshot/v1")
deployment                                  28 bytes
cutoff                                      u64
t_epoch, anchor_epoch, anchor_slot          u64 each
0x00                                        no pending change
0x01 ‖ pending.t_epoch ‖ pending.effective_from      (u64 each) otherwise
u32 count of nodes, then per node in ascending key order:
    key (32) ‖ 0x00 active / 0x01 withdrawing ‖ u32 count of topics ‖ topic ids ascending (32 each)
u32 count of topics, then per topic in ascending id order:
    id (32) ‖ 0x00 open / (0x01 ‖ u32 count ‖ publisher keys ascending (32 each)) ‖ retention u64
    ‖ 0x00 live / (0x01 ‖ ends_at u64)
```

Vector (405-byte preimage, digest `b03787af…70f2`): Appendix B 2.3.1. The digest is shown by the
status view and compared between nodes and between the two readers in tests. It is not sent on the
wire in version 1 (section 21, item 1).

### 10.2 Schedule (`src/epoch/schedule.rs`)

`EpochSchedule { anchor_epoch, anchor_slot, t_epoch, pending }` with `from_parameters`,
`start_slot(e)`, `end_slot(e)`, `epoch_at(slot)`, `promoted()`. Before a pending change takes
effect, `start(e) = anchor_slot + (e − anchor_epoch) × t_epoch`; from `effective_from` on, the new
length applies from `start(effective_from)`.

```rust
/// cutoff_slot(e) = fixing_slot(start(e)) − margin.
pub fn cutoff_slot(schedule: &EpochSchedule, beacon: &BeaconSource, margin: u64, e: EpochIndex) -> Result<Slot, ScheduleError>;
pub fn max_cutoff_lead(beacon: &BeaconSource, margin: u64) -> u64;
```

A snapshot for epoch `e` is the registry state after every confirmed transaction with slot at most
`cutoff_slot(e)`, and it is final once the confirmed horizon's slot is greater than the cutoff.

### 10.3 Beacons (`src/epoch/beacon.rs`)

```rust
pub enum BeaconSource {                                   // decoded from the parameter datum
    Deterministic { seed: Vec<u8>, lead: u64 },
    LedgerEpochNonce { zero_epoch: u64, zero_slot: u64, epoch_length: u64, stabilisation_window: u64 },
}
pub trait Beacon: Send + 'static {
    fn fixing_slot(&self, start: Slot) -> Result<Slot, ScheduleError>;
    fn eta(&mut self, epoch: EpochIndex, start: Slot) -> Result<BeaconValue, BeaconError>;   // Ready(η) | NotYet
}
pub trait LedgerNonceSource: Send + 'static {
    fn ledger_epoch_nonce(&mut self, ledger_epoch: u64) -> Result<Option<[u8; 32]>, ChainError>;
}
pub fn beacon_for(source: &BeaconSource, deployment: DeploymentId, network: NetworkKind,
                  nonces: Option<Box<dyn LedgerNonceSource>>) -> Result<Box<dyn Beacon>, BeaconError>;
```

| | Deterministic (devnet only) | Ledger epoch nonce (Cardano networks) |
| --- | --- | --- |
| fixing slot of `start` | `start − lead` | `S_L − stabilisation_window`, where `S_L = zero_slot + ⌊(start − zero_slot) / epoch_length⌋ × epoch_length` is the first slot of the ledger epoch containing `start` |
| η | `SHA-256(LP("pubsub/beacon/deterministic/v1") ‖ LP(deployment) ‖ LP(seed) ‖ u64(e))` | `SHA-256(LP("pubsub/beacon/ledger-nonce/v1") ‖ LP(deployment) ‖ LP(η_L) ‖ u64(e))`, with `η_L` the nonce of the ledger epoch containing `start` |
| available | always | once that ledger epoch has begun and the source reports its nonce |

Rules:

- `beacon_for` refuses `Deterministic` unless the network is `Devnet` (`TestBeaconOffDevnet`).
- With `LedgerEpochNonce` the node refuses to start when
  `cutoff_margin < ⌈3 × stabilisation_window / 4⌉` (that is, `3k/f` slots when the window is the
  ledger's `4k/f`): the registration cutoff must precede the last point at which block producers
  can still influence the nonce. The descriptor's `epoch_length` and `stabilisation_window` are
  checked against the network's genesis by the indexer reader (`DescriptorMismatch`).
- η is 32 bytes for both sources. Hashing with the deployment and the epoch index gives every
  dissemination epoch inside one ledger epoch a different η and keeps deployments apart.
- Both derivations are pinned by vectors (Appendix B 2.2 and section 4 there).
- Residual bias: the ledger nonce can be biased by block producers within Praos's known bound. The
  operator profile states the tolerance as `beacon_bias_bits` (section 15.2; CIP l.668).

---

## 11. Chain reader

### 11.1 Types and the source (`src/chain/types.rs`, `src/chain/source.rs`)

```rust
pub struct Slot(pub u64);
pub type Hash28 = [u8; 28];
pub type Hash32 = [u8; 32];
pub use crate::cip::topic_id::OutputRef;
pub struct TxPosition { pub height: u64, pub tx_index: u32 }          // total order of confirmed transactions
pub struct BlockRef { pub height: u64, pub slot: Slot, pub hash: Hash32 }
pub struct Token { pub policy: Hash28, pub name: Vec<u8>, pub quantity: u64 }
pub struct TxOutput { pub index: u32, pub payment: Hash28, pub lovelace: u64, pub tokens: Vec<Token>,
                      pub inline_datum: Option<Vec<u8>> }
pub struct ChainTx {
    pub position: TxPosition,
    pub slot: Slot,
    pub tx_hash: Hash32,
    pub inputs: Vec<OutputRef>,                // every ordinary spending input; no collateral, no reference inputs
    pub outputs: Vec<TxOutput>,                // only outputs paying to a watched credential
    pub required_signers: Vec<Hash28>,         // key hashes the transaction body requires and the ledger verified
}
pub enum NetworkKind { Devnet, Cardano { magic: u32 } }
pub struct ClockAnchor { pub slot: Slot, pub unix_ms: u64, pub slot_length_ms: u64 }

pub enum ChainError { Unavailable(String), Malformed(String), DeepRollback { height: u64 }, Io(std::io::Error) }

/// Blocking, single-owner access to chain data. Object-safe.
pub trait ChainSource: Send + 'static {
    fn network(&self) -> NetworkKind;
    fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError>;
    fn tip(&mut self) -> Result<BlockRef, ChainError>;
    fn block_at(&mut self, height: u64) -> Result<BlockRef, ChainError>;
    /// Every valid transaction in blocks with height in (after, upto] that spends from or pays to
    /// one of `watched`, ascending by position.
    fn transactions(&mut self, watched: &[Hash28], after: u64, upto: u64) -> Result<Vec<ChainTx>, ChainError>;
    /// Ask the source to make `slot` final if it can do so itself. Only the devnet does (by a tick).
    fn ensure_block_after(&mut self, _slot: Slot) -> Result<(), ChainError> { Ok(()) }
}
```

### 11.2 Datums (`src/chain/datum.rs`, `src/chain/plutus_data.rs`)

Plutus Data accepted: constructor tags 121 to 127, 1280 to 1400, and 102; arrays and byte strings
definite or indefinite; integers as major type 0 or 1 or bignum tags; nesting at most 16; at most
100,000 nodes; no trailing bytes. Every integer field must be in `0 ..= u64::MAX`.

```
Credential        = C0 [B28]  (verification key)  |  C1 [B28]  (script)

Parameters        = C0 [ C0 [ node_registry: B28, topic_registry: B28 ]
                       , t_epoch: I            ; ≥ 1
                       , anchor_epoch: I
                       , anchor_slot: I
                       , C0 []  |  C1 [ t_epoch: I, effective_from: I ]     ; pending
                       , C0 []  |  C1 [ Credential ]                        ; authority
                       , cutoff_margin: I      ; ≥ 1
                       , min_notice: I
                       , deposit: I            ; lovelace
                       , withdrawal_delay: I   ; epochs, ≥ 1                 (added by this synthesis)
                       , C0 [ seed: Bytes, lead: I ]
                         | C1 [ zero_epoch: I, zero_slot: I, epoch_length: I, stabilisation_window: I ]
                       ]

Endpoint          = C0 [ C0 [name: Bytes] | C1 [B4] | C2 [B16] , port: I ]
                    ; name: 1..=255 bytes of ASCII letters, digits, '-' and '.'; port 1..=65535.
                    ; A malformed endpoint is skipped; at most the first 8 well-formed ones are kept.

NodeRegistration  = C0 [ node_id: B32, operator: Credential, topics: List<B32>     ; at least one
                       , endpoints: List<Endpoint>, deposit: I, registered_epoch: I
                       , C0 []  |  C1 [ claimable_from: I ]                        ; active | withdrawing
                       , proof: B64 ]

TopicRegistration = C0 [ topic_id: B32, owner: Credential
                       , C0 []  |  C1 [ List<B32> ]                                ; open | restricted
                       , retention: I          ; ≥ 1
                       , C0 []  |  C1 [ ends_at: I ] ]                             ; live | ending
```

Rust types (`ParametersDatum`, `NodeDatum`, `TopicDatum`, `Credential`, `Authority`,
`PendingChange`, `Endpoint`, `HostAddr`, `DatumPolicy`, `DatumError`) and the decode and encode
functions are as in Appendix B 2.4, with `withdrawal_delay: u64` added to `ParametersDatum` after
`deposit`. The pinned `parameters.hex` vector changes accordingly: the outer array header becomes
`8b` and the byte `02` (a delay of two epochs) follows the deposit `1a05f5e100`. The `node.hex`,
`topic.hex` and `topic-indefinite.hex` vectors of Appendix B stand. These layouts are this
implementation's proposal for the datum shapes the CIP leaves to the contracts (feedback item 5);
`docs/contract-requirements.md` records them with the validator rules the reader relies on.

### 11.3 The index and the reader rules (`src/chain/index.rs`)

```rust
pub struct DeploymentConfig { pub parameter_script: Hash28, pub parameter_token: Option<(Hash28, Vec<u8>)> }
pub trait RegistryRules: Send + Sync {
    fn proof_valid(&self, node_id: &[u8; 32], operator: &Credential, proof: &[u8; 64]) -> bool;
    fn topic_id(&self, first_input: &OutputRef) -> [u8; 32];
}
pub struct RegistryIndex { /* unspent tracked outputs, lineage roots, counters */ }
impl RegistryIndex {
    pub fn new(config: DeploymentConfig, rules: Arc<dyn RegistryRules>) -> Self;
    pub fn apply(&mut self, tx: &ChainTx);                 // positions strictly increasing
    pub fn watched(&self) -> Vec<Hash28>;
    pub fn view(&self) -> Result<RegistryView, ViewError>;
}
pub enum ViewError { ParameterAbsent, ParameterAmbiguous, RegistriesChanged, ImmutableFieldChanged }
```

`apply(tx)`:

1. Remove every tracked output that `tx.inputs` spends, remembering per node id and per topic id
   the smallest lineage root among the spent entries, with that lineage's flags.
2. An output at the parameter script is tracked if its datum decodes and, when a token is
   configured, it holds exactly one of that token.
3. An output at the node registry whose datum decodes: if step 1 found a spent entry with the same
   `node_id` it continues that lineage (same root); otherwise it starts a lineage rooted at
   `(tx.position, output.index)`. Record `proof_ok = rules.proof_valid(..)` and
   `operator_ok`: the operator is `Credential::Key(h)` with `h ∈ tx.required_signers`, evaluated
   when the lineage starts and again whenever a continuation changes the operator; otherwise
   inherited.
4. An output at the topic registry whose datum decodes: a continuation inherits root and flag;
   a new lineage has `derivation_ok = (rules.topic_id(min(tx.inputs)) == topic_id)`, false with no
   inputs.
5. Undecodable outputs at a watched credential are counted and ignored.

`view()`:

- **P.** Exactly one tracked parameter output. The registry pair, beacon, `cutoff_margin`,
  `min_notice`, `deposit` and `withdrawal_delay` must equal the values first read for this
  deployment (CIP l.813).
- **N.** A node entry is valid iff `proof_ok`, `operator_ok`, the output holds at least
  `parameters.deposit` lovelace and `datum.deposit ≥ parameters.deposit`. Among valid entries with
  one `node_id`, the smallest `(root, output reference)` wins; the others do not exist (earliest
  registration wins). A script credential as operator makes the entry invalid in version 1
  (section 21, item 2).
- **T.** A topic entry is valid iff `derivation_ok`. Among valid entries with one `topic_id` the
  smallest `(root, output reference)` wins.

Why the reader checks creation: paying to a script address runs no validator, so anyone can create
an output that looks like an entry. Proof, operator signature, deposit and identifier derivation
are therefore reader rules. Spending an entry does run the validator; `docs/contract-requirements.md`
lists what it must enforce (operator signature on update and retire, the withdrawal delay, notice
periods, immutability of the parameter fields named in P).

### 11.4 Snapshot building (`src/chain/snapshot.rs`)

`build_snapshot(view, deployment, cutoff) -> Result<RegistrySnapshot, ScheduleError>` converts keys
through `parse_public_key` (an entry whose node id is not a valid key is dropped) and topic ids
through `TopicId::from_id`. `snapshot_digest` implements 10.1. `NarrowingAccumulator` folds every
winning topic entry created after an epoch's cutoff into that epoch's `Narrowings`.

### 11.5 The devnet chain (`src/chain/devnet.rs`, `src/chain/memory.rs`)

```
<dir>/genesis.toml     format = 1, system_start_unix_ms, slot_length_ms; written once
<dir>/chain.log        append-only; one record per "\n"-terminated line
<dir>/chain.lock       present only while a process is appending
```

A line is the lowercase hex of one CBOR value with definite lengths:

```
record  = [ 1, 0, slot: uint, tx ]        ; transaction
        / [ 1, 1, slot: uint ]            ; tick: an empty block
tx      = [ tx_hash: bytes .size 32
          , inputs:  [* [ bytes .size 32, uint ] ]
          , outputs: [* [ index: uint, payment: bytes .size 28, lovelace: uint
                        , tokens: [* [ bytes .size 28, bytes, uint ] ], datum: bytes / null ] ]
          , signers: [* bytes .size 28 ] ]                                  ; required signers
tx_hash = SHA-256( LP("pubsub/devnet/tx/v1") ‖ CBOR([inputs, outputs, signers]) )
```

Reading rules, identical in every process: line *n* is block height *n*; a final line without a
newline is not yet a record; a record's effective slot is the maximum of its slot and the previous
record's effective slot; block hash *n* = `SHA-256(hash(n−1) ‖ line n)` with `hash(0)` zero (vector:
first line `830101182a` hashes to `5bb97d53…e02e`); a transaction spending an already spent input is
skipped but its line still counts as a block; a transaction whose `tx_hash` does not match its
content is skipped; `tx_index` is 0; a line is at most 256 KiB.

Appending: create `chain.lock` with `create_new` (retry every 10 ms for 5 s; a lock older than 10 s
is stale), one `write_all`, `sync_data` when `Durability::Sync`, remove the lock.

```rust
pub enum Durability { Sync, NoSync }                    // NoSync: tests and chain-log devnets
impl DevnetChain {
    pub fn init(dir: &Path, genesis: &DevnetGenesis) -> Result<(), ChainError>;
    pub fn open(dir: &Path, clock: Arc<dyn WallClock>, durability: Durability) -> Result<Self, ChainError>;
    pub fn submit(&mut self, tx: DevnetTx) -> Result<u64, ChainError>;
    pub fn took_effect(&mut self, height: u64) -> Result<bool, ChainError>;
}
pub struct DevnetTx { pub inputs: Vec<OutputRef>, pub outputs: Vec<DevnetOutput>, pub signers: Vec<Hash28> }
```

The devnet has no signatures on transactions: `signers` is taken at face value, as a ledger's
verified required signers would be. That is a property of the devnet, stated in ADR 0061, not of
the protocol.

`MemoryChain` is the same model without a file, with scripted tips beyond the confirmed prefix,
`rollback_to(height)` and `set_ledger_nonce`; it implements `ChainSource` and `LedgerNonceSource`.
A property test generates random devnet histories and checks that `DevnetChain` reading the file
and `MemoryChain` fed the same transactions yield the same blocks and views.

### 11.6 The clock (`src/epoch/clock.rs`)

`WallClock` (`SystemClock`, `ManualClock`), `SlotClock::new(anchor)` with `slot_at` and
`unix_ms_of`, and

```rust
/// Pushes Event::SlotTick once per slot, never more often than every `min_period`
/// (100 ms by default; 20 ms on a devnet).
pub async fn slot_ticker(queue: EventQueue, clock: SlotClock, wall: Arc<dyn WallClock>, min_period: Duration);
```

### 11.7 The follower and the directory (`src/chain/follower.rs`, `src/chain/address_book.rs`)

```rust
pub struct FollowerConfig {
    pub deployment: DeploymentConfig,
    pub confirmation_depth: u64,     // blocks; devnet 0; Cardano networks default 30, minimum 10
    pub poll_interval: Duration,     // 200 ms devnet (20 ms chain-log), 5 s Cardano
    pub prepare_ahead: u64,          // epochs beyond the wall-clock epoch; default 1
}
pub enum FollowerOutput {
    Inputs(Box<EpochInputs>), Tip(Box<TipView>), Status(ChainStatus),
    Addresses(BTreeMap<PublicKey, Vec<Endpoint>>),          // every winning node entry at the horizon
    SnapshotKeys(Arc<BTreeSet<PublicKey>>),                 // node keys of the snapshots in use
}
pub struct FollowerCore { /* config, horizon index, snapshot-cursor index, ingested transactions,
                             beacon, nonce source, accumulators, digests of pushed epochs */ }
impl FollowerCore {
    pub fn new(config: FollowerConfig, rules: Arc<dyn RegistryRules>,
               nonces: Option<Box<dyn LedgerNonceSource>>) -> Self;
    /// One poll. Synchronous, no timers.
    pub fn step(&mut self, source: &mut dyn ChainSource, wall_slot: Slot) -> Vec<FollowerOutput>;
}
pub async fn follower_loop(queue: EventQueue, core: FollowerCore, source: Box<dyn ChainSource>,
                           clock: SlotClock, wall: Arc<dyn WallClock>, book: AddressBook);

// src/network/directory.rs
pub trait PeerDirectory: Send + Sync + 'static {
    /// Endpoints as read at the confirmed tip, most preferred first. Never blocks.
    fn endpoints(&self, peer: &PeerId) -> Vec<Endpoint>;
    /// Whether `peer` has a valid node entry in a snapshot in use or at the confirmed tip.
    fn is_registered(&self, peer: &PeerId) -> bool;
}
// src/chain/address_book.rs
#[derive(Clone, Default)]
pub struct AddressBook { /* Arc<RwLock<..>> */ }
impl AddressBook {
    pub fn replace_horizon(&self, entries: BTreeMap<PublicKey, Vec<Endpoint>>);
    pub fn set_snapshot_keys(&self, keys: Arc<BTreeSet<PublicKey>>);
}
impl PeerDirectory for AddressBook {}
```

`follower_loop` runs `step` on the blocking pool every poll interval and maps `Inputs`, `Tip`,
`Status` to the three events and `Addresses`, `SnapshotKeys` to the book. The chain module does not
depend on `Event`.

One `step`:

1. `tip = source.tip()`; `target = tip.height − confirmation_depth` (saturating). If
   `source.block_at(ingested_height).hash` differs from the stored hash: **deep rollback**. Emit
   `Status(DeepRollback)`; discard both indexes, the ingested list, every cached snapshot and every
   accumulator; keep only the digests of epochs already pushed; continue from height 0 in this and
   later polls.
2. Fetch and apply confirmed transactions up to `target` (first the parameter script alone until
   the registries are known, then all three credentials), feeding each prepared epoch's
   accumulator. `horizon = block_at(target)`.
3. Emit `Addresses` if changed, `Status(Healthy)`, and `Tip` if any narrowing changed.
4. For each epoch `e` from `epoch_at(wall_slot)` to `+ prepare_ahead` not yet pushed (or pushed
   before a rollback and not yet re-checked):
   1. `c0 = cutoff_slot(P_horizon, e)`. If `horizon.slot ≤ c0`: `ensure_block_after(c0)` when
      `wall_slot > c0`; stop.
   2. Advance the snapshot-cursor index to `c0` and take its view. Any `ViewError`: emit
      `Status(ParameterUnreadable { epoch: e })`; stop.
   3. If `cutoff_slot(P_c0, e) ≠ c0`: emit `Status(ScheduleInconsistent { epoch: e })`; stop.
   4. Build or reuse the snapshot for `c0`; `beacon.eta(e, start)`: `NotYet` stops.
   5. If a digest was recorded for `e` before a rollback and the rebuilt `(digest, eta)` differs:
      emit `Status(SnapshotDiverged { epoch: e })`. Otherwise emit `Inputs` (again, after a
      rollback: the core replaces a prepared entry and ignores one at or below its current index)
      and `SnapshotKeys`.
5. Any `ChainError`: emit `Status(Unavailable)` and return; nothing already pushed is withdrawn.

### 11.8 The indexer-backed reader (`src/chain/koios.rs`, feature `indexer`)

```rust
pub struct KoiosConfig { pub base_url: String, pub bearer_token: Option<String>, pub network_magic: u32,
                         pub timeout: Duration, pub page_size: usize }
pub struct KoiosClient { /* ureq::Agent, config, cached genesis */ }
impl KoiosClient { pub fn new(config: KoiosConfig) -> Result<Self, ChainError>; }
impl ChainSource for KoiosClient {}
impl LedgerNonceSource for KoiosClient {}
```

Endpoints relied on. **Every one is to verify against the Koios API v1 documentation before WP37
is implemented; none could be reached from the design environment.**

| Use | Endpoint | Fields relied on |
| --- | --- | --- |
| tip | `GET /tip` | block height, absolute slot, block hash |
| block at a height | `GET /blocks?block_height=eq.{h}` | hash, absolute slot |
| clock anchor, descriptor check | `GET /genesis` | system start, slot length, epoch length, network magic, security parameter, active slot coefficient |
| transactions touching a credential | `POST /credential_txs` (body: payment credentials, `_after_block_height`); fallback `POST /address_txs` | transaction hash, block height |
| transaction content | `POST /tx_info` (body: hashes, with inputs, outputs, assets and inline datums requested) | inputs, outputs with payment credential, value, assets, inline datum bytes, block height, index in block, absolute slot |
| required signers | to verify whether `POST /tx_info` exposes them; otherwise `POST /tx_cbor` and decode key 14 of the transaction body | key hashes |
| ledger epoch nonce | `GET /epoch_params?_epoch_no={E}` | nonce |

Rules: `base_url` must be `https://`, or `http://` to a loopback address; anything else is refused
at configuration time. The bearer token is read from an environment variable named in the
configuration, never from the file. Responses are size-capped and parsed into the types of 11.1 at
the edge; anything unexpected is `ChainError::Malformed`. Tests run against a local stub HTTP
server serving recorded fixtures (`tests/fixtures/koios/`), written from the documentation and
marked as such until checked against a live instance.

### 11.9 Trust in the indexer (`src/chain/cross_check.rs`)

The indexer is trusted for the content of confirmed history. A lying or compromised indexer can
forge a snapshot (and so authorisation, membership and endpoints) for the nodes that use it; it
cannot forge message or link signatures. Mitigations in version 1:

- `CrossChecked<A, B>`: a `ChainSource` over two sources that returns an answer only when both
  agree on `block_at(h).hash` and on the full `transactions` result; disagreement is
  `ChainError::Unavailable("sources disagree")`, which holds the node. Configured by an optional
  second indexer URL.
- The snapshot digest in the status view lets operators compare nodes.
- A node that verifies the chain itself (a local node with a chain-sync client) is the real answer
  and is out of scope for version 1; `ChainSource` is the seam for it.

---

## 12. Wire codec (`src/wire/`)

One protocol message is the body of a frame of type `0x00` (section 13.3).

```cddl
protocol_message =
    [ 0, message ]             ; dissemination; CIP l.427-436, section 4.3
  / [ 1, link_control ]
  / [ 2, catch_up_request ]    ; section 14.5
  / [ 3, catch_up_response ]
  / [ 4, range_request ]
  / [ 5, range_response ]
  ; kinds 6 and above are unassigned; any uint is a syntactically valid kind

link_control =
  [ emitter   : bytes .size 32
  , action    : 0 / 1 / 2 / 3      ; Request, Accepted, Terminated, Rejected
  , topic     : bytes .size 32
  , epoch     : uint
  , signature : bytes .size 64     ; over the v3 preimage of section 4.6; recipient and deployment are not carried
  ]
```

Encoding rules: definite-length arrays and byte strings; shortest-form integers; no tags, floats,
maps or text; exactly one item per frame body; size checks before allocation. `decode` parses
leniently and then requires `encode(parsed) == input` (`WireError::NonCanonical`). An unknown kind
is not an error: `decode` returns `Decoded::UnknownKind(k)` once the envelope header parses, and
the frame is skipped. A change to the body of an existing kind is a new kind number.

A link control message is 139 bytes when `epoch < 24`, at most 147. A dissemination message is
`82 00` followed by the message array.

```rust
pub const MAX_FRAME_PAYLOAD: usize = 1_048_576;
pub const MAX_MESSAGE_PAYLOAD: usize = crate::cip::message::MAX_PAYLOAD_LEN;

pub enum FrameClass { Control, Data, RecoveryRequest, RecoveryResponse }
pub enum WireError { Truncated, TrailingBytes, NonCanonical, BadType { field: &'static str },
                     BadLength { field: &'static str, expected: usize, got: usize },
                     BadValue { field: &'static str },
                     TooLarge { field: &'static str, limit: usize, got: usize },
                     NotEncodable(&'static str) }

pub trait WireBody: Sized {
    const KIND: u64;
    const CLASS: FrameClass;
    fn encode_body(&self, out: &mut Vec<u8>);
    fn decode_body(body: &[u8]) -> Result<Self, WireError>;
}

pub enum WireMessage {
    Dissemination(cip::message::DecodedMessage),          // kind 0, Data
    Link(wire::link::LinkControl),                        // kind 1, Control
    CatchUpRequest(recovery::wire::CatchUpRequestBody),   // kind 2, RecoveryRequest
    CatchUpResponse(recovery::wire::CatchUpResponseBody), // kind 3, RecoveryResponse
    RangeRequest(recovery::wire::RangeRequestBody),       // kind 4, RecoveryRequest
    RangeResponse(recovery::wire::RangeResponseBody),     // kind 5, RecoveryResponse
}
pub enum Decoded { Message(WireMessage), UnknownKind(u64) }
pub fn encode(message: &WireMessage) -> Vec<u8>;
pub fn decode(bytes: &[u8]) -> Result<Decoded, WireError>;

// src/wire/convert.rs — the only place core values and wire values meet
pub(crate) fn to_wire(message: &Message) -> Result<WireMessage, WireError>;     // NotEncodable for prototype values
pub(crate) fn from_wire(message: WireMessage) -> Result<Message, WireError>;    // identifiers through the edge parsers
```

The wire-level structs hold raw arrays and `DecodedMessage`; the core's `RecoveryMessage` holds
`TopicId`, `PublisherId` and `SignedMessage`. `MessageDecodeError` maps into `WireError`
(`Malformed → BadType`, `PayloadTooLarge → TooLarge`, `NotDeterministic → NonCanonical`); there is
no `RecoveryDecodeError`. Kinds 2 to 5 are added to `WireMessage` when their bodies land (WP32);
until then a peer sending them gets `UnknownKind`, which is skipped.

---

## 13. Transport (`src/network/tcp/`)

One TCP connection per pair of peers carries every topic. A session is authenticated at set-up and
every frame is authenticated; payloads are not encrypted in version 1 (messages are public by
design; session version 2 with an AEAD is the upgrade path).

### 13.1 Handshake bytes

```text
Hello   I -> R   129 bytes:  "PSUB" (4) ‖ session_version 01 (1) ‖ deployment (28) ‖ initiator_id (32)
                             ‖ responder_id (32) ‖ eph_i (32, X25519)
Reply   R -> I    96 bytes:  eph_r (32) ‖ sig_r (64) = Ed25519 by responder_id over S(0x01)
Finish  I -> R    64 bytes:  sig_i (64) = Ed25519 by initiator_id over S(0x00)

T        = LP(deployment) ‖ LP(initiator_id) ‖ LP(responder_id) ‖ LP(eph_i) ‖ LP(eph_r)          176 bytes
S(role)  = LP("pubsub/session/v1") ‖ T ‖ role                                                     198 bytes
dh       = X25519(own ephemeral secret, peer ephemeral public); the all-zero value is rejected
k_i2r    = SHA-256( LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ 0x00 )
k_r2i    = SHA-256( LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ 0x01 )
session_id = first 16 bytes of SHA-256( LP("pubsub/session/v1/id") ‖ T )      (logs and statistics only)
```

Both signatures cover both identities, both fresh ephemeral keys and the deployment, so a session
cannot be replayed, relayed to another recipient, re-attributed or moved to another deployment.
The handshake uses the existing `Signer` and `Verifier` traits; the X25519 arithmetic is private to
`session.rs`. Pure functions and vectors: Appendix C 2.4.6 and Appendix A there.

### 13.2 Procedures and the rules that came from the review

Responder, any failure closing the socket without sending anything:

1. Read 129 bytes within `hello_timeout` (1 s). The connection occupies a slot in the
   pending-handshake table from accept; when the table is full the oldest pending handshake is
   closed to make room.
2. Magic, version, deployment, `responder_id == self`, `initiator_id != self`.
3. Policy: `PeerDirectory::is_registered(initiator)`; the identity and the remote address are not
   in cool-off; `SessionPolicy::admissible(initiator)` (13.4); fewer than two pending inbound
   handshakes already claim this initiator identity (a third closes the oldest of them).
4. Ephemeral key, sign `S(0x01)`, write Reply.
5. Read 64 bytes within `handshake_timeout` (5 s from accept); verify `sig_i`.
6. Compute `dh`, reject all-zero, derive keys. The session is authenticated; hand it to the manager.

Initiator: connect, write Hello naming the peer the core addressed, read Reply, verify `sig_r`
under the expected identity, compute `dh`, sign and write Finish, derive keys.

**An inbound hello never cancels, delays or otherwise touches the node's own outbound attempt to
the claimed identity.** A hello is an unauthenticated claim. Both handshakes run to completion
independently. Only when the manager holds two authenticated sessions with the same peer does it
apply `resolve_collision(self_id, peer_id)`: the session initiated by the smaller raw key
survives; the other is closed with `Close(Duplicate)` after its queued frames are moved. A new
authenticated session in the same direction as an existing one replaces it (the old one is a dead
connection the peer has already abandoned).

The responder computes no Diffie–Hellman before the initiator's signature verifies; an
unauthenticated hello costs one key generation and one signature, bounded by the per-address
accept rate and the pending table size.

### 13.3 Frames

```text
frame   = len (u32) ‖ payload (len bytes) ‖ tag (16 bytes)          1 ≤ len ≤ 1,048,576
tag     = BLAKE2b( key = k_dir, 16-byte digest, input = seq (u64) ‖ len (u32) ‖ payload )
          seq = number of frames already sent in this direction, from 0
payload = type (1 byte) ‖ data
  0x00 Protocol   one protocol_message (section 12)
  0x01 Ping       8-byte nonce
  0x02 Pong       the nonce being answered
  0x03 Close      reason: 0 Shutdown, 1 Duplicate, 2 Busy, 3 Violation, 4 Unlinked, 5 Timeout
```

The reader checks `len` before allocating. A tag failure closes the connection and is not
attributed to the peer. Anything malformed that passed the tag (unknown frame type, wrong control
length, a Protocol body that fails `wire::decode`, a message that fails `from_wire`) is an
attributable violation: `Close(Violation)` and a cool-off for the identity. Unknown message kinds
are skipped; unknown frame types are violations.

`Close(Busy)` is sent only when refusing or evicting a session that carries no link. A session with
a linked peer is never closed for capacity, so the CIP's rule that an unreachable peer is treated
as silent (l.689) is not turned into an explicit refusal between linked peers.

### 13.4 Manager, admission and limits

```rust
pub struct TcpConfig { pub listen: SocketAddr, pub allow_private_addresses: bool,
                       pub limits: TransportLimits, pub jitter_seed: Option<u64> }
impl TcpNetwork {
    pub async fn bind(config: TcpConfig, deployment: DeploymentId, signer: Arc<dyn Signer>,
                      verifier: Arc<dyn Verifier>, directory: Arc<dyn PeerDirectory>)
        -> Result<Arc<Self>, TransportError>;
    pub fn local_addr(&self) -> SocketAddr;
    pub fn connected_peers(&self) -> BTreeSet<PeerId>;
    pub fn stats(&self) -> TransportStats;
}

// src/network/directory.rs — implemented by the shell over the core's state
pub trait SessionPolicy: Send + Sync + 'static {
    fn admissible(&self, peer: &PeerId) -> bool;
    fn linked(&self) -> BTreeSet<PeerId>;
}
```

`NetworkSender::attach_session_policy(Arc<dyn SessionPolicy>)` installs the policy (replacing
Appendix C's `LinkView`). The shell's implementation takes the state lock and calls
`NodeState::session_admissible` and `linked_peers`, so the answer is the core's current view, not
a cached copy.

`session_admissible(peer)` is true iff the node is in phase `Running` or `Overrun` and either

- the node has a pending or active dial to `peer` on some topic, or
- some subscribed topic `T` has `peer` among its candidates and the pair passes the relay gate for
  `T` in the current epoch (always true under the small-topic rule), or
- `peer` is an active member of a topic this node is also an active member of in a prepared epoch
  not yet installed (tolerance for epoch-boundary skew).

Before the policy is attached (start-up) only `is_registered` applies. A peer that is merely
registered, shares no topic or fails the gate, cannot hold a session slot.

Eviction when the session table is full: never a peer in `linked()`; never a session younger than
the chain poll interval (it may be about to carry a link the core has not yet recorded); among the
rest, the longest idle. If nothing is evictable the new session is refused with `Close(Busy)`.

Dial procedure, address policy, queues with three priorities, the per-class inbound limits, ping
and idle timeouts, cool-off and graceful shutdown are as in Appendix C 2.6 to 2.8, with these
changes: backoff is keyed on the identity and on each resolved socket address; jitter comes from a
`ChaCha20Rng` seeded from `jitter_seed` (the operating system when absent) so tests are
repeatable; recovery classes allow two outstanding requests per peer and bound a response by
`recovery::MAX_RESPONSE_BYTES`.

### 13.5 The `Network` seam

```rust
pub trait Network: Send + Sync + 'static {
    fn register(&self, id: PeerId) -> impl Future<Output = Result<NetworkHandle, NetworkError>> + Send;
}
pub(crate) enum Inbound { Frame(RoutingFrame), PeerDisconnected(PeerId) }
pub(crate) enum NetworkSender { InMemory(in_memory::InMemorySender), Tcp(tcp::TcpSender) }
impl NetworkSender {
    pub(crate) async fn send(&self, from: &PeerId, to: &PeerId, message: Message) -> Result<(), NetworkError>;
    pub(crate) fn attach_session_policy(&self, policy: Arc<dyn SessionPolicy>);   // in-memory: no-op
    pub(crate) fn report_violation(&self, peer: &PeerId);                         // in-memory: no-op
    pub(crate) async fn flush_and_close(&self, deadline: Duration);               // in-memory: no-op
}
```

The mailbox producer maps `Inbound::Frame` to `Event::MessageReceived` and
`Inbound::PeerDisconnected` to `Event::PeerDisconnected`. `InboundWindow` bounds frames delivered
but not yet applied; the event loop calls `release_one` exactly once after applying each
`Event::MessageReceived` that came from an `Inbound::Frame`. A send to a peer without a session
starts a dial and queues the frame (bounded); it never waits on a socket. `NetworkError` gains
`NotEncodable(WireError)`, `Closed`, `IdentityMismatch(PeerId)`.

The in-memory network keeps stamping `from` and gains nothing else; the experiments do not use the
`Network` trait at all (the driver calls `apply` directly), so this refactor cannot affect EXP, and
the pin test confirms it.

---

## 14. Recovery (`src/recovery/`, `src/state/recovery.rs`)

Appendix D holds the full algorithms (its section 3) and test list. This section fixes the
interfaces and every point where the appendix is superseded.

### 14.1 Store and bounds

`MessageStore` as in Appendix D 2.4: bodies by hash, slots by `(stream, sequence)` holding at most
two hashes in acceptance order (the two-message ceiling of CIP l.461), expiry by epoch
(`expires_at = first_epoch + R + 1`, `R` the topic's retention clamped to `max_retention_epochs`).
`SlotVerdict::{Duplicate, First, Conflict { other }, Excess}`.

Superseding the appendix:

- **Per-topic partition.** `store_max_bytes` is divided equally among the topics subscribed in the
  current epoch. A full partition evicts, within that topic only, the earliest-expiring bodies of
  its largest stream. One topic cannot evict another's messages.
- **Per-publisher acceptance rate.** Each `(topic, publisher)` has a token bucket in bytes:
  capacity `ACCEPT_BUCKET_CAPACITY = 1_048_576`, refill `ACCEPT_BUCKET_REFILL = 65_792` per tick
  (one maximum-size message per slot). A received message that finds the bucket empty is dropped
  with `DropCause::RateLimited` before it is recorded; it later appears as a gap and is recovered
  at the permitted rate. Local publications are exempt. These are constants of the implementation,
  not configuration (feedback item 25).
- **Equivocation evidence.** The in-memory map `(stream, sequence) → (hash, hash)` is pruned when
  both bodies have expired or the floor has passed the sequence, and holds at most 16 entries per
  stream (lowest sequence dropped first).
- **No purge on revocation or topic end.** `purge_stream` and `purge_topic` are removed. Bodies
  leave only by expiry or by the byte bounds.

### 14.2 Tracker and the floor

`StreamTrack { floor, head, missing, epoch_heads, abandoned }` as in Appendix D 2.5 plus
`abandoned: BTreeMap<u64, u64>`, the ranges below the floor that were given up without ever being
accepted (at most `max_gaps_per_stream` ranges; when exceeded the lowest is forgotten).

`classify` gains a class: a sequence below the floor is `Abandoned` if it lies in an `abandoned`
range, else `Settled`. On acceptance:

| Class | Action |
| --- | --- |
| `New`, `Ahead` | accept; reveal the gap below, subject to the grace period |
| `Missing` | accept; `GapUpdated` if the range was declared |
| `Accepted` (same sequence, different hash) | second content: accept, `Equivocation`; third: `Excess` |
| `Abandoned` | accept and deliver with `late: true`; remove the sequence from `abandoned`; no gap is reopened |
| `Settled` | drop (`DropCause::Settled`) |

This narrows the appendix's rule (every sequence below the floor dropped) to what bounded memory
forces: a message is dropped unseen only if its position was already accepted, or was given up so
long ago that the bounded record has forgotten it. The CIP requires late delivery whenever a
missing message arrives (l.455, l.477); the residual departure is feedback item 15.

`GapUnrecoverable { stream, range, reason, given_up: bool }`: `given_up = true` means the node
has stopped asking (floor raised), not that the message cannot exist. The local interface carries
the same field name. A non-final report says only that no asked peer had it (CIP l.469, l.477:
an empty response is not proof).

### 14.3 Acceptance point

```rust
pub(crate) enum Accepted { Delivered { late: bool, conflicts_with: Option<MessageHash> } }
pub(crate) enum AcceptRefusal { Duplicate, Excess, Settled, StreamLimit, RateLimited }
pub(crate) fn accept(state: &mut NodeState, message: &SignedMessage, hash: MessageHash, origin: Origin,
                     source: DeliverySource, effects: &mut Vec<Effect>) -> Result<Accepted, AcceptRefusal>;
```

`record_and_fanout` calls `accept` when `state.recovery` is `Some` and keeps its present body
otherwise. `accept` emits, in order: `Persist(PublisherCursor)` for a local publication;
`Persist(Body)` when bodies are persisted; `Notify(Delivered)`; chain-check notifications;
`Notify(Equivocation)` and `Persist(Equivocation)` for a second content. Forwarding happens after
`accept` returns `Ok`, and only when `publisher_standing` is `Authorised`.

Parent-hash checks are edge-wise (`recovery/chain.rs`): each accepted message is compared with the
bodies held at `sequence − 1` and `sequence + 1`. The result type is

```rust
pub enum ChainCheck { Verified, Incomplete, Conflict }
```

(the appendix's `ChainStatus`). `AppNotification::GapUpdated { .., chain: ChainCheck }`.

`on_tick` runs only in `Snapshots` mode, from `handle_slot_tick`; `Tick` is a slot.

### 14.4 Authorisation changes and epoch installs

`on_authorisation_changed` (from `handle_tip_view`): for every stream whose publisher's standing
is no longer `Authorised`, in-flight range requests are abandoned and its gaps are parked with
`PublisherNotAcceptable`; the stream is neither forwarded nor served while that lasts. Bodies stay.

`on_epoch_installed(previous, current)`: evict expired bodies; apply the horizon rule to every
track; for topics no longer subscribed and live, finalise gaps with `TopicEnded` and keep the
bodies until they expire (CIP l.613); clear serve budgets, exclusions and pending requests (links
were cleared); start a catch-up round on every subscribed topic.

### 14.5 Wire bodies (kinds 2 to 5)

```cddl
catch_up_request  = [ request_id: uint, epoch: uint, topic: bytes .size 32, after: null / bytes .size 32 ]
catch_up_response = [ request_id: uint, status: 0 / 1 / 2 / 3, heads: [* bytes .cbor message], next: null / bytes .size 32 ]
range_request     = [ request_id: uint, epoch: uint, topic: bytes .size 32, publisher: bytes .size 32, first: uint, last: uint ]
range_response    = [ request_id: uint, status: 0 / 1 / 2 / 3, run: [* bytes .cbor message], conflicts: [* bytes .cbor message] ]
; status: 0 complete, 1 partial, 2 empty, 3 busy.  next is present iff status = 1.  last − first < 64.
```

Each embedded message is a byte string holding the message's own CBOR (section 4.3). Limits, part
of the protocol: `MAX_RANGE_LEN = 64`, `MAX_RUN_MESSAGES = 64` (also for `conflicts`),
`MAX_HEAD_PUBLISHERS = 64` (so at most 128 heads), `MAX_RESPONSE_BYTES = 262_144` (sum of embedded
lengths), `REQUEST_COST_BYTES = 512`. Requests are not signed: they are attributed to the
authenticated session they arrive on, and are honoured only from a linked peer, for a subscribed
topic, with `epoch` equal to the current epoch. Body vectors: Appendix D 2.7 (the envelope adds
`82 02` to `82 05`).

### 14.6 Catch-up and the publication gate

A round on a topic starts at every epoch install (and so at start-up). It asks `catchup_peers` (3)
linked peers, up to `catchup_peers_max` (6) when answers are missing, paging by publisher key.

Superseding the appendix:

- **Peer choice.** The linked peers on the topic, sorted, are walked from offset
  `u64(first 8 bytes of SHA-256(LP("pubsub-node/catchup-offset/v1") ‖ LP(selection secret) ‖ LP(T) ‖ u64(e) ‖ u64(round)))
  mod count`, wrapping. An adversary cannot predict or arrange to be asked first.
- **Own stream first.** The first round on a topic in a process starts paging immediately below
  the node's own key and wraps, so the node's own head (if any peer holds one) is in the first
  page.
- **Busy.** A `Busy` answer is not an answer and does not count the peer as asked; the same request
  is re-sent to that peer after the refill time for one request.
- **Publication gate.** `next_publication(stream)`: a known cursor (persisted, or set by a
  publication in this process) is used as is. Otherwise the first round on the topic must have
  completed with at least one peer answering; then the sequence is the stream's head plus one with
  that head as parent, `OwnEquivocation` if two bodies are held at the head, or `(0, none)` if no
  peer knew the stream. With zero answering peers the result stays `CatchUpPending`, unless the
  operator has set `[recovery] fresh_start = true`, which asserts that the node's keys have never
  published in this deployment. A restart without persistence can therefore not silently reuse
  sequence numbers because its peers were slow or absent.

### 14.7 Range recovery

For each declared missing range, in order of age, a chunk of at most 64 sequences is requested
from one linked peer at a time, at most `max_inflight_total` (8) and two per peer.

Superseding the appendix:

- **Pass accounting.** A pass asks `range_peers_per_pass` (3) distinct peers. The pass counter is
  separate from the cumulative `asked` set and is reset when a parked range is retried. When a
  pass ends without progress the range is reported (`GapUnrecoverable`, `given_up: false`) once
  and parked for `retry_ticks`.
- **Hint.** The peer whose delivery revealed the gap is asked first, once. If its answer brings no
  progress the hint is dropped.
- **Timeouts.** A timeout excludes the peer from recovery requests for a period that doubles from
  `request_timeout_ticks` up to `reask_ticks`; any valid answer from the peer clears it.
  `on_peer_disconnected` fails that peer's pending requests without extending the exclusion.
- **Strikes.** A peer is struck (no further recovery requests this epoch) only for a response that
  is structurally invalid: an unknown or reused request id, messages of another stream or outside
  the requested range, a run that is not consecutive or not parent-linked, a limit exceeded. Such
  a response is also reported as misbehaviour.

Every message in a response goes through the full message path of 8.1 from check 1 (check 0 is
replaced by "the request was sent to this peer").

### 14.8 Serving

`ServeBudget` as in Appendix D 2.9: a byte bucket per peer and a global one, each request charged
`REQUEST_COST_BYTES` plus the bytes served. Superseding the appendix: half of the global bucket's
capacity and refill is reserved for peers this node selected itself (links it dialled). Peers the
node merely admitted share the other half. An adversary who fills the admission budget can
therefore not starve the node's own picks of recovery service. A stream whose publisher's standing
is not `Authorised` is answered `Empty`.

### 14.9 Persistence

`PersistOp`, `TrackerSnapshot`, `RestoredRecovery`, `RecoveryPersistence`, `NoPersistence`,
`MemoryPersistence`, `FilePersistence` and the four file formats are as in Appendix D 2.10, with:

- `FilePersistence::open(dir, deployment, durability: Durability)`.
- The shell executes `Effect::Persist` inside the event loop under `tokio::task::block_in_place`,
  so an operation is complete before the next effect of the batch runs. `Persist(PublisherCursor)`
  precedes the `Send` effects of the publication it belongs to; if that write fails the loop stops
  (`StopReason::EventLoopStopped`, exit code 1) and nothing is sent. Failures of the other
  operations are reported in the status view and do not stop the node.
- `equivocations.log` is capped at 16 MiB; when full it is renamed to `equivocations.log.1`
  (replacing any earlier one) and a new file is started. At most one record per stream per epoch.

### 14.10 Notifications

`AppNotification::{Delivered, GapDetected, GapUpdated, GapUnrecoverable, ChainConflict,
Equivocation, CatchUpCompleted}` (`#[non_exhaustive]`), delivered through
`NotificationSink::notify`, which must not block. `RecoveryConfig.delivery_record` chooses whether
deliveries are also appended to `NodeState.received` (`Both`, the library default, keeps
`Node::received_messages` working; the runtime forces `NotificationsOnly`).

---

## 15. Runtime

### 15.1 Commands (`src/cli/`)

`pubsub-node run | key | devnet | ctl | prototype`, as in Appendix E 2.2. `prototype` takes exactly
today's flags and runs today's `main` body. Exit codes: 0 ok, 1 runtime failure, 2 usage,
configuration or key file, 3 refused by the node (`ctl`), 4 timeout (`ctl`).

### 15.2 Configuration (`src/config/`)

TOML with `deny_unknown_fields`, raw serde structs in `raw.rs`, validated into `NodeConfig` in
`validate.rs`; core types (`RecoveryConfig`, `TransportLimits`, `EpochConfig`) carry no serde
derives. The file is Appendix E 2.3 with these changes:

```toml
[chain]
indexer_url_secondary = "https://…"   # optional second source (section 11.9)

[epoch]
max_hold_epochs = 1                   # section 9.5

[transport]
jitter_seed = 7                       # optional; tests only

[profile]                             # all ten required; no defaults
pick_count           = 10
admission_budget     = 24
adversarial_fraction = "1/5"
failure_target       = "1/10000"
honest_downtime      = "0/1"
adversary_identities = "all"
confirmation_depth   = 0
population_min       = 1              # the range of N_T the profile was computed for (CIP l.332)
population_max       = 40
beacon_bias_bits     = 0              # tolerated beacon bias, in bits (CIP l.668)

[control]
token_file = "control.token"          # required when listen is tcp:

[recovery]
fresh_start = false                   # section 14.6
```

Validation adds: `indexer_url` and `indexer_url_secondary` must be `https://` or loopback
`http://`; on a Cardano network `confirmation_depth ≥ 10`; `population_min ≤ population_max`;
`control.listen = tcp:` requires a loopback address and `token_file`.

Profile digest, shown by `hello` and the status view so operators can compare nodes:

```
SHA-256( LP("pubsub-node/profile/v1") ‖ u64(pick_count) ‖ u64(admission_budget)
         ‖ u64(adv.num) ‖ u64(adv.den) ‖ u64(fail.num) ‖ u64(fail.den) ‖ u64(down.num) ‖ u64(down.den)
         ‖ (0x00 | 0x01 ‖ u64(count)) ‖ u64(confirmation_depth)
         ‖ u64(population_min) ‖ u64(population_max) ‖ u64(beacon_bias_bits) )
```

### 15.3 Start-up (`src/runtime/mod.rs`)

`pub async fn start(config: NodeConfig) -> Result<RunningNode, RuntimeError>`, in order:

1. Read the node key and the publisher keys.
2. Create the data directory (mode 0700); single-instance check.
3. `deployment = DeploymentId::from_script_hash(..)`.
4. Recovery persistence (`NoPersistence` or `FilePersistence::open`).
5. Build the chain source: `DevnetChain::open` (system clock or `LogClock`), or `KoiosClient::new`,
   wrapped in `CrossChecked` when a second URL is configured.
6. `AddressBook`; `TcpNetwork::bind(..)`.
7. `NotificationHub`; `NodeStrategies::cip(..)`.
8. `Node::from_parts(NodeParts { .. })`; attach the `SessionPolicy`.
9. Bind the local interface and print the start-up line. The node is in phase `starting`.
10. Obtain the clock anchor: `source.clock_anchor()`, retried every poll interval until it
    succeeds or a stop is requested. Check the beacon rules of 10.3 that need the network.
11. Spawn `slot_ticker` and `follower_loop`. From here the phase is the core's.

A failed step maps to a `RuntimeError` variant and an exit code. `shutdown`: stop accepting
local-interface connections, `node.shutdown()` (which sends `Terminated` on every link and runs the
transport's `flush_and_close`), final persistence, remove the socket.

### 15.4 Local interface, protocol 1 (`src/control/`)

Newline-delimited JSON objects over a Unix socket (default `<data_dir>/control.sock`, mode 0600) or
loopback TCP. Requests, responses, stream events and error codes are as in Appendix E 2.6, with:

- **Authentication on TCP.** The first line of a `tcp:` connection must be
  `{"token":"<content of token_file>"}`; anything else closes the connection. The token file is
  created by the node at first start with mode 0600 (32 random bytes, hex).
- **Strictness.** The connection is closed after the first line that is not a JSON object (one
  `bad_request` response is written first).
- **`messages` request.** `{"cmd":"messages","topic":…,"publisher":…,"first":n,"last":m}` returns
  the retained messages of that stream in the range (at most 64 per request), from the store.
- **Delivery guarantee.** Notifications are kept in a ring of `notification_buffer` entries. A
  subscriber that falls behind receives `{"event":"lagged","missed":n}` and continues from the
  oldest retained entry: delivery to a subscriber is at most once, in order, and a lagging
  subscriber uses `messages` and `gaps` to repair. A local publication appears on the stream with
  `"origin":"local"`.
- `gap_unrecoverable` carries `"given_up"` instead of `"final"`.
- Error code `rate_limited` is added; `PublishRejection::code` maps `Check(cause)` to
  `cause.log_tag()`.

### 15.5 Status

`CoreStatus` (`src/state/status.rs`) is a plain struct of typed values without serde. The control
layer converts it to `StatusView` (hex strings, snake-case names; Appendix E 2.7's fields) and adds
what only the shell knows: `listen`, `connected_peers`, `caught_up`, `profile_digest`,
`persistence_degraded`. Additions to the appendix: `phase` may be `starting`; `overrun_slots`;
`chain` may be `snapshot_diverged`; per topic `population_in_range: bool` and
`admissions_granted` = `|admitted[T]|`. `Node::watch_status()` returns a
`tokio::sync::watch::Receiver<Arc<CoreStatus>>` updated after each `apply` while a watcher exists.

---

## 16. Devnet and process tests

### 16.1 Directory and genesis (`src/devnet/mod.rs`)

`devnet init` writes `devnet.toml` (manifest), `chain/`, `keys/`, and one `node-<i>/` per node with
its key and `node.toml` (Appendix E 2.8). Derivations of the three script hashes, the operator
credential, seeded keys and fuel inputs use the block 2 tags of section 4.1.

Genesis, appended at the slot `s0` the clock reads when `init` runs: the parameter output with
`t_epoch = epoch_slots`, `anchor_epoch = 0`, `anchor_slot = s0 + lead + cutoff_margin + 1`,
`cutoff_margin = 1`, `min_notice = lead + cutoff_margin`, `withdrawal_delay = 1`,
`beacon = Deterministic { seed: devnet_id, lead: 2 }`; one topic entry per topic; one node entry
per node and ghost, each with `signers = [operator]`. Epoch 0 starts four slots after `init` and
its cutoff is `s0 + 1`, so every genesis entry (slot `s0`) is in the first snapshot.

`node.toml` gets `fresh_start = true` only when the devnet has a single node.

### 16.2 Transactions (`src/devnet/tx.rs`, `src/devnet/ledger.rs`)

Builders `create_parameters`, `create_topic`, `register_node`, `update_node`, `retire_node`,
`claim_node`, `set_policy`, `announce_end`, `cancel_end` return a `DevnetTx` or the rule the
transaction would break (`TxError`). They enforce what a validator would: the operator among the
signers, the notice period, an end only moved later, at least one topic, retention at least 1, and
for `claim_node` that the current epoch is at least `claimable_from`
(`retire_node` sets `claimable_from = current epoch + withdrawal_delay`). `DevnetLedger::scan`
folds the chain into the current unspent entries.

### 16.3 Clocks

`system`: wall-clock slots of `slot_ms`. `chain-log`: `LogClock`, a `WallClock` whose time is the
effective slot of the last record of `chain.log`; `devnet tick --slots n` appends a tick. Process
tests use `chain-log`, so the harness is the only source of time and tests do not sleep.

### 16.4 Process harness and scenarios (`tests/common/procnet.rs`, `tests/devnet_process.rs`)

`ProcNet` (Appendix E 2.9) starts `pubsub-node run` as separate processes on ephemeral ports, drives time
by ticks, and waits on status streams with a 30 s deadline per wait that fails with every node's
last status and log tail. The thirteen scenarios of Appendix E section 4 stand (mesh formation,
publish and deliver with real signatures, epoch rotation, late joiner, retirement, policy change
with revocation at the tip, topic end, restart, two devnets on one machine not mixing, and the
recovery scenarios added in WP36). The devnet opens its chain and persistence with
`Durability::NoSync`, and the whole process suite must complete within 40 s of wall time on the
CI runner; a slower suite fails WP30's acceptance.

---

## 17. Security decisions

Threat model: an adversary controls a fraction of registered identities, can open TCP connections
to any node, can observe and delay traffic it relays, and may operate or compromise an indexer.
It cannot forge Ed25519 signatures or break SHA-256, BLAKE2b or X25519.

| Threat | Decision | Section |
| --- | --- | --- |
| Suppressing sessions between honest nodes with forged hellos | Unauthenticated input never affects another connection; collision resolved between authenticated sessions only | 13.2 |
| Exhausting the pending-handshake table or signature work | 1 s hello deadline, oldest-first eviction, two pending per claimed identity, per-address accept rate | 13.2 |
| Squatting session slots with registered but unrelated identities | Admission requires a topic and gate relation in the current snapshot; linked and young sessions protected | 13.4 |
| Draining the admission budget | Budget counts distinct admitted peers per epoch | 7.3 |
| Replaying or redirecting link messages | Link preimage v3 binds deployment, recipient, topic and epoch | 4.6 |
| Cross-deployment confusion | Deployment in the link preimage, the session transcript, η, the snapshot digest and persisted state | 4.6, 13.1, 10 |
| Forged copies of known messages | Fast path only for byte-identical signatures | 8.2 |
| Equivocation flooding | Two contents per (topic, publisher, sequence); evidence bounded | 14.1 |
| Store exhaustion by one publisher or one topic | Per-publisher byte rate, per-stream and per-topic byte bounds | 14.1 |
| Blocking a node's publication or forcing sequence reuse through catch-up | Unpredictable peer choice, own stream first, explicit `fresh_start` | 14.6 |
| Starving or stalling range recovery | Pass accounting, hint dropped, timeouts are exclusions not strikes | 14.7 |
| Starving the node's own picks of recovery service | Reserved half of the serve budget | 14.8 |
| Undoing a revocation within an epoch | Sticky narrowing | 9.6 |
| Fake registry entries created without a validator | Reader rules: proof, operator signature, deposit, identifier derivation, earliest wins | 11.3 |
| Lying indexer | Stated trust; HTTPS or loopback only; optional cross-check; digest visible | 11.8, 11.9 |
| Rollback of confirmed history | Rebuild, compare digests, stop if the running epoch diverged; confirmation depth at least 10 | 11.7, 9.5 |
| Grinding registrations against the beacon | Cutoff precedes the fixing slot by a margin; margin floor for the ledger nonce; test beacon refused off the devnet | 10.3 |
| Local interface reachable by other local users | Unix socket mode 0600 in a 0700 directory; token for TCP; loopback only | 15.4 |
| Secret key exposure | Key files 0600, refusal of wider modes, zeroised in memory, redacted `Debug`, never logged | 5 |

Not addressed in version 1 and stated as such: traffic confidentiality (frames are authenticated,
not encrypted); denial of service at the network layer below the handshake; an adversary with a
majority of an indexer-less node's view; identity cost beyond the refundable deposit.

---

## 18. Dependencies, features and CI

| Crate | Version and features | Used by | ADR |
| --- | --- | --- | --- |
| `ed25519-dalek` | 2, default features plus `zeroize` | `crypto::ed25519` | 0049 |
| `blake2` | 0.10 | topic identifier, frame tag | 0049 |
| `minicbor` | 0.25, `alloc` | message, wire, datums, devnet log, persistence | 0049 |
| `bech32` | 0.11 | key text forms | 0049 |
| `hex` | 0.4 | fixtures, configuration, control interface | 0049 |
| `x25519-dalek` | 2, `static_secrets` | session handshake | 0057 |
| `ureq` | 2, `default-features = false`, `features = ["tls", "json"]`, optional | `chain::koios` | 0054 |
| `serde_json` | 1, no longer optional | control interface, experiments | 0060 (supersedes ADR 0037 on this point) |
| `tokio` | adds `net`, `io-util`, `process` (dev: `test-util`) | transport, control, devnet | 0056 |

Features: `experiments = []` (kept so the experiments binary stays opt-in); `indexer = ["dep:ureq"]`,
not a default feature, so a default build has no TLS stack and the devnet needs none. A
configuration naming the indexer in a build without the feature fails with
`ConfigError::IndexerNotBuilt`. WP37 begins by checking that `ureq` with `tls` (rustls and ring)
builds in the target environments; if it does not, the fallback is `native-tls`, recorded in ADR
0054.

CI (`.github/workflows/pubsub-node-ci.yml`): the build step becomes
`cargo build --all-targets --all-features --locked` and the test step
`cargo test --all-targets --all-features --locked`. The minimum supported Rust version stays 1.75
unless a dependency forces otherwise (section 21, item 9).

---

## 19. ADR list

Each is written in `pubsub-node/docs/decisions/` by the package named in `PLAN.md`.

| No. | Title | Decision |
| --- | --- | --- |
| 0049 | Two protocol profiles and the CIP encodings | The node has a prototype profile (unchanged bytes, the experiments' profile) and a CIP profile selected at construction. CIP encodings live in `src/cip/` as pure functions pinned by vectors; all domain tags are declared in one file. Adds `ed25519-dalek`, `blake2`, `minicbor`, `bech32`, `hex`. |
| 0050 | Node keys, key files and text forms | Identity and publisher keys are raw 32-byte Ed25519 keys, parsed at the edge (on curve, canonical, not small order) and verified strictly. Keys are stored as Bech32 files (`pubsub`, `pubsub_sk`), secret files created exclusively with mode 0600. The private selection secret is derived from the seed. |
| 0051 | Link handshake preimage v3 and the admission set | The link signature covers deployment, emitter, recipient, action, topic and epoch under `pubsub/link/v3`. The CIP profile has one link role. The admission budget is the number of distinct peers admitted per topic per epoch; re-requests by an admitted peer are free. |
| 0052 | Epoch engine: prepared inputs, phases and degraded mode | Epochs change only in `advance`, from inputs the shell prepared (index, slots, randomness, snapshot). Links are per epoch, replaced break-before-make with timed dial retries. Phases Idle, Running, Overrun, Stopped; a node holds for a bounded time when it cannot prepare the next epoch and stops when the parameters are unreadable or its running snapshot diverged. Tip revocation is sticky within an epoch. |
| 0053 | Epoch randomness: deterministic test beacon and ledger epoch nonce | η is 32 bytes derived by hashing a source value with the deployment and the epoch index. The devnet uses a seeded deterministic source, refused on any other network. Cardano networks use the ledger epoch nonce, fixed one stabilisation window before the ledger epoch; the registration cutoff precedes the fixing slot by a margin with a floor. |
| 0054 | Chain access: source trait, reader rules, devnet file chain, indexer reader | All chain data comes through the blocking `ChainSource` trait. A registry index applies confirmed transactions and enforces the reader rules (single parameter output, proof, operator signature, deposit, identifier derivation, earliest registration wins). The devnet is an append-only log file read identically by every process. The Koios reader is behind the opt-in `indexer` feature and adds `ureq`. |
| 0055 | Wire codec: deterministic CBOR envelope and message kinds | A protocol message is `[kind, body]` in deterministic CBOR, decoded strictly by re-encoding. Kinds 0 to 5 are assigned; unknown kinds are skipped; a body change is a new kind. Core and wire types meet only in `wire::convert`. |
| 0056 | Connection manager, admission policy and the network seam | One session per peer pair. The `Network` trait delivers `Inbound` values including session loss, which the core treats as implicit termination. Sessions are admitted only for peers with a topic and gate relation; linked and young sessions are never evicted; limits, backoff and cool-off are explicit and bounded. Adds tokio `net`, `io-util`, `process`. |
| 0057 | Session authentication and frame integrity | A three-message handshake with signed ephemeral X25519 keys under `pubsub/session/v1` authenticates both identities and binds the deployment; every frame carries a keyed BLAKE2b tag over an implicit sequence number. Unauthenticated input never affects another connection. Payloads are not encrypted in version 1. Adds `x25519-dalek`. |
| 0058 | Message store, stream tracking and the equivocation ceiling | Messages are cached for the topic's retention window with byte bounds per stream, per topic and in total. Per stream the node tracks a floor, a head and missing ranges, reports gaps after a grace period, and accepts at most two contents per position. Positions given up are remembered, bounded, so a late message is still delivered. Bodies are not purged on revocation or topic end. |
| 0059 | Catch-up, range recovery, serving budgets and persistence | Unsigned, session-attributed requests among linked peers recover heads and ranges with protocol-level size limits. Peer choice is unpredictable; timeouts exclude temporarily; only invalid responses strike. Serving is budgeted per peer and globally with a reserved share for self-selected peers. A publisher cursor is written ahead of sending; persistence runs in order inside the event loop. |
| 0060 | Node runtime: commands, configuration and the local interface | One binary with `run`, `key`, `devnet`, `ctl`, `prototype`. Strict TOML configuration with no defaults for the published profile. A versioned line-delimited JSON interface on a Unix socket (or token-protected loopback TCP) for publishing, notifications, gaps and status. `serde_json` becomes unconditional. |
| 0061 | Local devnet and process tests | A devnet is a directory with a file chain, keys and per-node configuration; its clock can be the chain log, so tests drive time. Process tests start separate node processes and assert on status and notification streams, never on logs or sleeps. Devnet transactions carry unsigned required signers by construction. |
| 0062 | CIP-profile construction and core accessors | `Node::new` and `NodeState::new` stay the prototype constructors; `Node::from_parts` and `NodeState::into_cip` are the only way to the CIP profile, and only two configurations are reachable. Other modules read the core through `epoch_context`, `publisher_standing` and `topic_retention`. Drop causes are an enum. |
| 0063 | Indexer trust, cross-checking and rollback handling | The indexer is trusted for confirmed history and the design says so. Non-loopback plain HTTP is refused; a second source can be cross-checked; a deep rollback rebuilds the index and stops the node if its running snapshot changed; the confirmation depth has a floor on Cardano networks. |
| 0064 | Experiments pin test and all-features CI | One test pins the experiments' output bytes and is the definition of "experiments unchanged"; CI builds and tests with all features on every push. |
| 0065 | Publisher signature schemes and message version 2 | See Appendix F.7. Written by WP40 and WP42. |
| 0066 | Frozen-snapshot mode | See Appendix F.7. Written by WP43. |

---

## 20. CIP feedback

Gaps and ambiguities found in the CIP, each with the resolution this design chose. WP39 writes
them to `pubsub-node/docs/cip-feedback.md`. The area documents' gap sections remain the detailed
source (Appendix A section 8, B section 8, C section 6, D section 7, E section 8).

| # | Gap or ambiguity | Resolution here |
| ---: | --- | --- |
| 1 | The link preimage (l.382-392) omits the recipient and the deployment that the text says are bound | Preimage v3 under `pubsub/link/v3` adds both (4.6) |
| 2 | The link action byte values are not fixed | 0 Request, 1 Accepted, 2 Terminated, 3 Rejected |
| 3 | The link message has no wire form | `[emitter, action, topic, epoch, signature]` (12) |
| 4 | "Operator credential" in the registration proof has no stated encoding | The raw 28-byte credential hash (4.8) |
| 5 | Registry and parameter datum layouts are not specified | Plutus Data layouts of 11.2, proposed to the contracts |
| 6 | No transport, session authentication or framing is defined | TCP, signed-ephemeral handshake, authenticated frames (13) |
| 7 | No envelope, message kinds or rule for unknown kinds | `[kind, body]`, unknown kinds skipped (12) |
| 8 | Recovery requests and responses have no format or size limits | Four bodies and protocol constants (14.5) |
| 9 | No maximum payload size | 65,536 bytes, an implementation limit (4.3) |
| 10 | How η derives from the ledger nonce, when it is fixed, and how several dissemination epochs share one ledger epoch | Hash with deployment and epoch index; fixing slot one stabilisation window before the ledger epoch (10.3) |
| 11 | Behaviour when the chain source is unreachable (as opposed to the parameter output being unreadable, l.645) | Hold the last topology for a bounded time, then stop (9.5) |
| 12 | "Counted as granted and not restored" (l.330-348): per grant or per peer | Distinct peers admitted per topic per epoch (7.3) |
| 13 | Whether a publisher revoked at the tip and re-added in the same epoch is accepted again | No: narrowing is sticky until the next snapshot (9.6) |
| 14 | Whether cached messages of a revoked publisher or an ended topic are kept and served (l.473, l.483, l.613) | Kept for the retention window; a revoked publisher's stream is not forwarded or served (14.4) |
| 15 | Late delivery is required without bound (l.455, l.477) but memory is finite | Given-up positions are remembered, bounded; only forgotten or already-accepted positions are dropped (14.2) |
| 16 | How long equivocation evidence is kept | With the bodies; bounded map and capped log (14.1, 14.9) |
| 17 | "Unrecoverable" reads as a fact about the message; an empty answer is not proof (l.469) | Reports say "no asked peer had it"; `given_up` says the node stopped asking (14.2) |
| 18 | Where operator authorisation of a node entry is checked (l.532, l.538), given that creating an output runs no validator | By the reader at lineage creation, from the transaction's required signers; script operators not supported (11.3) |
| 19 | Where the withdrawal delay (l.731-737) is published | `withdrawal_delay` in the parameter datum (11.2) |
| 20 | Whether a withdrawing node is still an authorised publisher on open topics (l.449, l.566, l.719) | Yes, until its entry is spent; it is not a topic member (10.1) |
| 21 | Confirmation depth is not specified | A published profile value; floor 10 on Cardano networks (11.7) |
| 22 | Relation between the cutoff margin and the nonce's stabilisation | Margin at least three quarters of the stabilisation window (10.3) |
| 23 | Endpoint format and count in a node entry | Name, IPv4 or IPv6 with a port; first eight well-formed (11.2) |
| 24 | Text forms of keys | Bech32 `pubsub` and `pubsub_sk` (5.2) |
| 25 | No bound on a publisher's rate or on what a node must store | Per-publisher byte rate; byte bounds per stream, topic and store (14.1) |
| 26 | Catch-up: how many peers, and whether a node may publish before catch-up or after a restart without state | Three to six peers; publication waits for an answered round or an explicit `fresh_start` (14.6) |
| 27 | What a lost connection means for a link | Implicit termination; re-request is free within the epoch (7.4) |
| 28 | The published profile (l.332) has no machine-readable form | Operator configuration with a digest shown by every node (15.2) |
| 29 | Peers on different snapshots cannot tell why a request is refused | Not solved in version 1; digest visible in status (21, item 1) |
| 30 | Whether receivers check message timestamps | Not checked; carried and signed only |
| 31 | Table 2 has no row below its first band, and the small-topic rule interacts with the cap | `N_T ≤ 40` gives 1; with the gate off the cap is at least `N_T − 1` (4.5) |
| 32 | A Request for an epoch the recipient has not installed (l.588-593) | Silently ignored; the dialler retries on a schedule (9.3, 9.4) |
| 33 | A dissemination epoch that starts at a ledger epoch boundary cannot have its η in advance | The node installs late (brief overrun); deployments should anchor away from the boundary (10.3) |
| 34 | Topic identifier derivation is only meaningful if someone checks it | The reader checks it at creation (11.3) |
| 35 | The CIP has no notion of a test beacon | Deterministic beacon, refused off the devnet (10.3) |

---

## 21. Unresolved, for the owner

1. **Snapshot digest in the link Request.** Carrying a digest prefix would let peers tell "you are
   on another snapshot" from "you fail the gate". It changes the link preimage and wire form, which
   the CIP defines, so it is not in version 1; the digest is visible in the status view instead.
2. **Script credentials as operators.** Invalid in version 1 because a reader cannot check a script
   witness from indexer data. Accept, or specify how.
3. **Koios endpoints** are unverified (no route from the design environment), in particular whether
   required signers are exposed. If they are not available through Koios, the operator check needs
   transaction CBOR or another indexer.
4. **Contracts.** Aiken could not be compiled here. The datum layouts and the validator rules the
   reader relies on are proposals in `docs/contract-requirements.md`; a testnet run needs the
   contracts written and deployed, and the parameter output created, outside this plan.
5. **TLS stack.** Whether `ureq` with rustls and ring builds in the target environments is checked
   at the start of WP37.
6. **Degraded-mode defaults.** `degraded_policy = hold`, `max_hold_epochs = 1`.
7. **Payload limit.** 65,536 bytes is an implementation limit; it belongs in the CIP or in the
   deployment parameters.
8. **Confirmation depth.** Floor 10, default 30 on Cardano networks.
9. **Minimum Rust version.** 1.75 is kept; WP04, WP05 and WP20 verify the new dependencies build
   with it, and raise it by ADR if not.
10. **Spec Kit.** WP01 creates `specs/018-cip-reference-node/` through the Spec Kit commands; the
    branch and numbering conventions are the owner's.
11. **Late delivery.** Accept the bounded record of given-up positions as a stated departure, or
    require unbounded memory.
12. **Second indexer.** Optional in this design; the owner may want it mandatory on a testnet.
13. **Which testnet,** and who registers the first nodes and topics.
14. **`fresh_start`** as the only way to publish from sequence 0 with no answering peer.
15. **Acceptance rate constants** (one maximum-size message per slot per publisher).
