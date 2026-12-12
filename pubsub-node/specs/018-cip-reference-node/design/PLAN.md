# CIP reference implementation of the pubsub node: work plan

Companion to `DESIGN.md` (same directory). "DESIGN n" points at a section of that document;
"App A" to "App E" point at the area documents (`encodings-keys-profile.md`, `epochs-chain.md`,
`transport-wire.md`, `recovery.md`, `runtime-devnet.md`). Where they differ, `DESIGN.md` wins.
"App F" is `post-quantum-frozen.md`, added on 2026-12-09 with packages WP40 to WP43; it extends
`DESIGN.md` and nothing in it changes version 1.

## Rules for every package

1. One engineer, one sitting, one shared checkout. A package starts only after every package it
   depends on is merged. The order below is a valid order; nothing later is needed by anything
   earlier.
2. Tests first. The tests listed for a package are written before the code they exercise and must
   fail for the right reason before it exists. Protocol behaviour is tested through `apply` or a
   pure function, never through logs; property tests where the rule is a "for all".
3. A package ends with the crate compiling and all of these passing:

   ```
   cargo fmt --all -- --check
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test --all-targets --all-features --locked
   ```

4. **Experiments unchanged (EXP).** `cargo test --features experiments --test experiments_pin`
   passes with the digests recorded in WP01, in every package. No package may edit those digests.
   Each package below says whether it touches code the experiments run and what to look at if the
   pin fails.
5. Paths are relative to `pubsub-node/`. Nothing under the repository's `docs/` or `formal_spec/`
   is written. ADRs go to `docs/decisions/NNNN-title.md` and are added to `docs/decisions/README.md`
   in the package that lists them.
6. Sizes: S (under half a day), M (a day), L (more). There is no L package.

## Order and the slices it delivers

| Slice | Packages | What works at the end |
| --- | --- | --- |
| Keys and CIP bytes | WP01–WP05 | Pin test in CI; every CIP encoding and key operation, pinned by vectors |
| CIP profile in the core | WP06–WP09 | A CIP-profile state handshakes links and accepts messages with real signatures |
| Epochs, file chain, test beacon | WP10–WP18 | Several nodes in one process form the topology from a devnet chain and rotate epochs |
| TCP transport | WP19–WP24 | The same over authenticated TCP sessions |
| Multi-process devnet | WP25–WP30 | `pubsub-node devnet init`, `run`, `ctl`; process tests |
| Recovery | WP31–WP36 | Gaps, catch-up, range recovery, persistence |
| Cardano testnet | WP37–WP38 | Indexer-backed reader, ledger-nonce beacon |
| Publisher signature schemes | WP40–WP42 | A restricted topic lists an SLH-DSA publisher; its version 2 messages are verified, relayed and recovered |
| Frozen-snapshot mode | WP43 | With the chain away, nodes configured to freeze keep rotating on the last snapshot |
| Documentation | WP39 | Feedback, contract requirements, correspondence |

WP40 to WP43 were added after WP39 was numbered. They are built before WP39, which documents
them.

---

## WP01 — Feature directory, experiments pin test, CI

- **Depends on:** nothing. **Size:** S. **ADR:** 0064.
- **Scope:** DESIGN 1 (EXP, GATES), 18 (CI). Create `specs/018-cip-reference-node/` through the Spec
  Kit flow (`/speckit-specify`, `/speckit-plan`, `/speckit-tasks`), with `DESIGN.md`, `PLAN.md` and
  the five area documents copied into `specs/018-cip-reference-node/design/`, one task group per
  work package in `tasks.md`, then `/speckit-analyze` with findings recorded in `analysis.md`. Add
  the pin test on the unmodified tree and record its digests. Change the CI build and test steps
  to `--all-features`.
- **Files:** `specs/018-cip-reference-node/{spec.md,plan.md,tasks.md,analysis.md,design/*.md}`;
  `tests/experiments_pin.rs`; `../.github/workflows/pubsub-node-ci.yml`;
  `docs/decisions/0064-experiments-pin-and-all-features-ci.md`; `docs/decisions/README.md`.
- **Tests:** `experiments_pin`: six sweeps (`m2-smoke`, `m3-smoke`, `m5-smoke`, three inline
  120-node sweeps with `tool_commit = "pin"`), SHA-256 of every output file compared with recorded
  values; run twice in one test to prove the output is deterministic.
- **EXP:** this package defines it. No source file under `src/` changes.

## WP02 — Epoch context types and the state's epoch field

- **Depends on:** WP01. **Size:** M. **ADR:** none (covered by 0049, written in WP04).
- **Scope:** DESIGN 3.2 (`EpochIndex`, `EpochRandomness`, `EpochContext`), 6.6 (`epoch` field); App A
  3.2. Replace `epoch_nonce: u64` in `NodeState` and `NodeView` by `EpochContext`; the prototype's
  `Event::Epoch` sets `EpochContext::prototype(nonce)`. The public `is_valid_edge*` functions keep
  their `u64` signatures.
- **Files:** `src/epoch/mod.rs`, `src/epoch/context.rs`, `src/lib.rs`, `src/state.rs`,
  `src/strategies/view.rs`, `src/strategies/edge.rs`, `src/strategies/connection/selection.rs`,
  call sites under `src/experiments/` and `src/state/tests/` that read the nonce.
- **Tests:** `EpochRandomness` rejects 0 and 65 bytes; `from_nonce(n).as_nonce() == Some(n)` and
  `as_bytes() == n.to_le_bytes()`; `EpochIndex::checked_next` at `u64::MAX`; property: for random
  nonces and keys the prototype gate and pick draws equal test-only reference copies of the
  pre-change functions.
- **EXP:** touches the state and both strategy seams. If the pin fails, compare the bytes fed to the
  prototype gate hash (`to_le_bytes` of the nonce).

## WP03 — `TopicId` representation and the opaque payload

- **Depends on:** WP01. **Size:** M. **ADR:** none (0049).
- **Scope:** DESIGN 3.2 (`TopicId`, the `as_str` removal table), 6.1 (`MessagePayload::Opaque`); App A
  3.2.
- **Files:** `src/topic.rs`, `src/message.rs`, `src/strategies/edge.rs`,
  `src/strategies/connection/selection.rs`, `src/topic_registry/in_memory.rs`,
  `src/experiments/sweep.rs`, `src/state/tests/mod.rs`, `src/state/tests/apply_basics.rs`,
  `tests/common/mod.rs`.
- **Tests:** property: for any valid name `as_bytes()` equals the name's UTF-8, `Display` is the
  name, and `Ord` between two names is string order; `Name < Id`; `from_id_hex` round trip, wrong
  length and non-hex rejected; a prototype `signed_bytes` vector for a `Ping` message captured
  before the change still matches; `Opaque(b)` signs as `0x01 ‖ b`.
- **EXP:** touches prototype signed bytes, gate and pick preimages and the manifest's topic string.
  If the pin fails, diff `manifest.json` first, then the signed-bytes vector.

## WP04 — CIP encodings: tags, length prefix, message, gate, Table 2, topic identifier

- **Depends on:** WP01. **Size:** M. **ADR:** 0049.
- **Scope:** DESIGN 4.1, 4.3, 4.4, 4.5, 4.7, 18; App A 3.4, 3.5. Adds `minicbor`, `blake2`, `hex`.
  All tags of both blocks are declared now so the distinctness test covers the final set. Check the
  crate still builds with Rust 1.75.
- **Files:** `Cargo.toml`, `Cargo.lock`, `src/cip/{mod,tags,lp,message,gate,table2,topic_id}.rs`,
  `src/lib.rs`, `docs/decisions/0049-two-profiles-and-cip-encodings.md`.
- **Tests:** the CIP message vector (150-byte preimage, hash `4f2a…906c`); the 186-byte CBOR; both
  gate vectors; the topic identifier vector; properties: `decode_cbor(encode_cbor(x)) == x`; a
  non-shortest integer, an indefinite array, trailing bytes and an oversize payload are rejected
  (the last before allocation); arbitrary bytes never panic; `bucket_count` at every band edge and
  monotone; small-topic functions at `n_t` 0, 1, 11, 12, 40, 41; gate symmetric in its two keys;
  tags pairwise distinct and their `LP` forms prefix-free.
- **EXP:** new module only; run the pin.

## WP05 — Keys: Ed25519, key files, Bech32, registration proof, link preimage

- **Depends on:** WP04. **Size:** M. **ADR:** 0050.
- **Scope:** DESIGN 5, 4.6, 4.8; App A 3.3, 3.4, 3.5. Adds `ed25519-dalek`, `bech32`.
- **Files:** `Cargo.toml`, `Cargo.lock`, `src/crypto/{mod,ed25519,keyfile}.rs`,
  `src/cip/{bech32,registration,link}.rs`, `src/peer.rs`,
  `docs/decisions/0050-node-keys-key-files-text-forms.md`.
- **Tests:** RFC 8032 tests 1 and 2; the signature over the CIP message vector; link v3 vector (167
  bytes and signature); registration proof vector; Bech32 vectors, Bech32m and wrong prefix or
  length rejected; `parse_public_key` rejects off-curve, non-canonical and the small-order points;
  strict verification rejects a malleated signature; key file: refuses to overwrite, mode 0600,
  refuses a secret file readable by others, round trip; `Debug` shows no key material; property:
  sign then verify succeeds, and fails under any other key or message.
- **EXP:** `PeerId`'s `Display` gains a branch for 32-byte keys after the existing alias rule. The
  experiments' mock keys take the alias branch; the pin confirms.

## WP06 — Profile seam and CIP strategies

- **Depends on:** WP02, WP03, WP05. **Size:** M. **ADR:** none (0049).
- **Scope:** DESIGN 4.2, 4.9, 3.2 (`PublicationPolicy`); App A 3.2, 3.6. `Profile` and its methods;
  `NodeState.profile` (always `Prototype` so far); `edge_holds`; `BucketRule`, `PickRule`,
  `CapRule`; `NodeStrategies::cip`; `PublicationPolicy`, `OpenRule`, `TopicEntry::from_policy` with
  the existing `TopicEntry` API unchanged.
- **Files:** `src/profile.rs`, `src/lib.rs`, `src/state.rs`,
  `src/strategies/{view,edge,rules,config}.rs`, `src/strategies/connection/selection.rs`, the
  unified acceptance strategy file, `src/topic_registry/topic_entry.rs`.
- **Tests:** `Profile::Cip` preimage and hash equal `cip::message`; `None` for a named topic or a
  mock key; sign and verify under Ed25519; property: `Profile::Prototype.message_preimage` equals
  `signed_bytes`; `edge_holds` under `Cip` equals `cip::gate::holds` and is symmetric; rule
  resolution (`Fixed` passes through; Table 2; small topic); under `cip` strategies a topic of at
  most 11 members picks every peer; pick order is stable for one secret and differs between
  secrets; `PublicationPolicy::authorises` truth table including `Restricted(∅)`.
- **EXP:** touches both strategy seams and `TopicEntry`. If the pin fails, check that the builder
  methods still set the `Fixed` variants.

## WP07 — CIP-profile state constructor and link handshake

- **Depends on:** WP06. **Size:** M. **ADRs:** 0051, 0062.
- **Scope:** DESIGN 6.1 (`Message::Link`), 6.4 (`into_cip` with `CipParts { profile }`), 6.5
  (`epoch_context`, here always `Some`), 6.6 (`refused_dials`, `admitted`), 7.1, 7.2, 7.3, 7.5; App A
  3.6, 3.7. Until WP14 a CIP test state takes its epoch from the existing `Event::Epoch`.
- **Files:** `src/message.rs`, `src/state.rs`, `src/state/link.rs`, `src/state/handlers/mod.rs`,
  `src/error.rs`, `src/state/tests/cip_link.rs`,
  `docs/decisions/0051-link-preimage-v3-and-admission-set.md`,
  `docs/decisions/0062-cip-profile-construction-and-core-accessors.md`.
- **Tests (through `apply`):** each of checks 1a, 1b, 1c, 2 drops without changing state; a
  signature made for another recipient or another deployment fails 1c; a valid Request yields
  Accepted and an active link; over capacity yields Rejected; a crossing request is accepted
  without spending; a Rejected answer is remembered and the next dial pass skips that peer;
  **property: one peer cycling Request and Terminated any number of times spends one admission and
  is never rejected; with `m` peers interleaved `|admitted[T]| ≤ min(m, cap)`**; prototype
  connection messages are dropped by a CIP state and `Link` by a prototype state; `into_cip`
  refuses non-symmetric strategies, publisher strategies and a self id that is not 32 bytes.
- **EXP:** adds a dispatch arm and fields to `state.rs`; prototype handlers are not edited.

## WP08 — Message store and recovery value types

- **Depends on:** WP02, WP03. **Size:** M. **ADR:** 0058.
- **Scope:** DESIGN 14.1 (store, per-topic partition, no purge), 14.10, 3.2; App D 2.2, 2.3, 2.4.
  `recovery::types`, `recovery::config` (every field, `validate`, plus `fresh_start`),
  `recovery::store`. Pure; nothing is wired.
- **Files:** `src/recovery/{mod,types,config,store}.rs`, `src/lib.rs`,
  `docs/decisions/0058-message-store-stream-tracking-equivocation-ceiling.md`.
- **Tests:** property: the store invariants of App D 2.4 after any sequence of inserts and expiries;
  verdicts `First`, `Conflict`, `Excess`, `Duplicate`; expiry exactly at `first_epoch + R + 1`;
  filling one topic never evicts another's bodies; early eviction takes the earliest-expiring
  bodies of the largest stream; the two-content ceiling survives eviction of one body;
  `SeqRange`; every `RecoveryConfig::validate` minimum.
- **EXP:** new module only.

## WP09 — CIP-profile message path, drop causes, notifications

- **Depends on:** WP07, WP08. **Size:** M. **ADR:** none (0058, 0062).
- **Scope:** DESIGN 6.3 (`Effect::Notify`, the driver's no-op arm), 6.5 (`publisher_standing` without
  the tip arm, `topic_retention`), 8.1, 8.2, 8.3, 14.3 (acceptance in its first form: store verdict
  and insert, `Delivered`, `Equivocation`; no tracker yet); `CipParts.recovery`; App A 3.7, App D 3.
  `record_and_fanout` and `validate_dissemination` are edited here, once.
- **Files:** `src/state/drop_cause.rs`, `src/state.rs`, `src/state/recovery.rs`,
  `src/recovery/mod.rs`, `src/node.rs` (sink field, `Notify` arm), `src/experiments/driver.rs`,
  `src/state/tests/cip_message.rs`.
- **Tests (through `apply`):** each check 0 to 6 yields its `DropCause` and no state change; an
  invalid signature severs the link on receive only; a byte-identical duplicate is not re-verified
  (counting verifier) while a known hash with a different invalid signature is verified and
  severs; a second content is delivered with `conflicts_with` and reported as `Equivocation`; a
  third is `SequenceConflict`; an open topic accepts registered node keys only; `Restricted(∅)`
  accepts nobody; `Notify(Delivered)` precedes the `Send` effects; a prototype state never emits
  `Notify` (property over random event sequences).
- **EXP:** edits the two functions every experiment message passes through and adds an `Effect`
  variant. If the pin fails, the guard `state.recovery.is_some()` or the `DropCause::log_tag`
  strings are the places to look.

## WP10 — Chain value types, Plutus Data, datums

- **Depends on:** WP04. **Size:** M. **ADR:** none (0054, written in WP13).
- **Scope:** DESIGN 11.1 (types), 11.2; App B 2.4.
- **Files:** `src/chain/{mod,types,plutus_data,datum}.rs`, `src/lib.rs`,
  `tests/fixtures/datums/{parameters,node,topic,topic-indefinite}.hex`.
- **Tests:** the four fixtures decode to the stated values (`parameters.hex` recomputed with
  `withdrawal_delay` and pinned); `topic-indefinite` equals `topic`; `encode(decode(x)) == x` for the
  definite fixtures; property: `decode(encode(d)) == d` for the three datums; rejected: trailing
  bytes, depth 17, more than 100,000 nodes, floats and text, negative or over-`u64` integers, wrong
  constructor or arity, `t_epoch = 0`, `retention = 0`, `withdrawal_delay = 0`, an empty topic list;
  a malformed endpoint is skipped and a ninth dropped; arbitrary bytes never panic.
- **EXP:** new module only.

## WP11 — Epoch schedule, beacons, clocks

- **Depends on:** WP02, WP10. **Size:** M. **ADR:** 0053.
- **Scope:** DESIGN 10.2, 10.3, 11.6 (`WallClock`, `ManualClock`, `SlotClock`; the ticker comes in
  WP18); App B 2.2, 2.10.
- **Files:** `src/epoch/{schedule,beacon,clock}.rs`, `src/epoch/mod.rs`,
  `docs/decisions/0053-epoch-randomness-beacons.md`.
- **Tests:** properties: `start_slot` strictly increasing; `epoch_at(start(e)) == e`;
  `end(e) == start(e + 1)`; continuity across a pending change and equality with `promoted()`;
  cutoffs never decrease with `e`; `max_cutoff_lead` is reached and never exceeded. Vectors for both
  η derivations. `beacon_for` refuses the deterministic source off the devnet; the ledger beacon
  answers `NotYet` until its source has the nonce and then caches it; fixing slots at ledger epoch
  boundaries; the margin floor check; `SlotClock` round trip and saturation before the anchor.
- **EXP:** new module only.

## WP12 — Epoch inputs, snapshot digest, narrowing

- **Depends on:** WP06, WP11. **Size:** S. **ADR:** none (0052, 0054).
- **Scope:** DESIGN 10.1, 9.6 (the `TipNarrowing` rule), 11.4 (`snapshot_digest`,
  `NarrowingAccumulator`); App B 2.3.
- **Files:** `src/epoch/inputs.rs`, `src/chain/snapshot.rs`.
- **Tests:** the digest vector (405-byte preimage); property: changing any one field changes the
  digest, and insertion order does not; `topic_live` at its boundaries; `members` excludes and
  `node_keys` includes a withdrawing entry; property: `permits` never becomes true again along any
  sequence of observed policies (remove then re-add stays removed), and the accumulated result
  does not depend on how the sequence is split.
- **EXP:** new module only.

## WP13 — Chain source, memory chain, registry index and reader rules

- **Depends on:** WP05, WP12. **Size:** M. **ADR:** 0054.
- **Scope:** DESIGN 11.1 (`ChainSource`), 11.3, 11.4 (`build_snapshot`), 11.5 (`MemoryChain`); App B
  2.5, 2.6. First version of `docs/contract-requirements.md`: the validator rules the reader relies
  on.
- **Files:** `src/chain/{source,memory,index,snapshot}.rs`,
  `docs/decisions/0054-chain-access-reader-rules-devnet-indexer.md`, `docs/contract-requirements.md`.
- **Tests:** rule P: absent, ambiguous, token required, each immutable field changed (including
  `withdrawal_delay`); rule N: bad proof, operator not among the required signers, script operator,
  short deposit, duplicate node id (earliest lineage wins whatever happens later), continuation
  keeps its root, operator change re-checked; rule T: wrong derivation, no inputs, duplicate topic
  id; a withdrawing entry stays a node key and is not a member; `build_snapshot` drops an entry
  whose id is not a valid key; properties: the view does not depend on how transactions are
  batched, and an index rebuilt after a rollback equals a fresh one; `MemoryChain` tips beyond the
  confirmed prefix, `rollback_to`, ledger nonces.
- **EXP:** new module only.

## WP14 — Core epoch engine I: events, install, advance, dial retries

- **Depends on:** WP09, WP12. **Size:** M. **ADR:** 0052.
- **Scope:** DESIGN 6.2 (`SlotTick`, `EpochInputs`), 9.1, 9.2, 9.3, 9.4, 6.5 (`epoch_context` gated by
  phase, `epoch_status`), `CipParts.epoch`; App B 2.11. In `Snapshots` mode the four stream events
  are ignored; in `Streams` mode the new ones are.
- **Files:** `src/event.rs`, `src/state.rs`, `src/state/epoch.rs`, `src/state/tests/cip_epoch.rs`,
  `docs/decisions/0052-epoch-engine-phases-degraded-mode.md`.
- **Tests (through `apply`):** install clears links, admissions and refusals and sets topics,
  registered nodes, subscriptions (own active entry ∩ live topics) and candidates, then dials;
  inputs dropped for a wrong deployment, empty η, `start ≥ end`, an index not above the current
  one; eviction beyond four prepared; with two prepared epochs already started the later is
  installed; dial retries at 1, 2, 4, 8, 16 then every 30 slots; no dialling when idle; a Request
  for an epoch not yet installed is ignored and succeeds after the install (two states in one
  test); a node absent from the snapshot or withdrawing has no subscriptions; property: for any
  interleaving of ticks and inputs the current index never decreases and equals the greatest
  prepared index whose start has passed; a prototype state ignores the new events.
- **EXP:** adds arms to `apply` and a guard in `handle_heartbeat`. If the pin fails, check that the
  guard is inactive in `Streams` mode.

## WP15 — Core epoch engine II: tip narrowing, chain status, degraded mode

- **Depends on:** WP14. **Size:** M. **ADR:** none (0052).
- **Scope:** DESIGN 6.2 (`TipView`, `ChainStatus`), 9.5, 9.6, 6.5 (`publisher_standing` with
  `RevokedAtTip`), 8.1 check 3.
- **Files:** `src/event.rs`, `src/state.rs`, `src/state/epoch.rs`, `src/state/tests/cip_epoch.rs`.
- **Tests:** `Overrun` at the end slot when nothing is prepared; `Stopped` after `max_hold_epochs`;
  the `Stop` policy; `ParameterUnreadable` and `ScheduleInconsistent` stop the node at the end of
  its epoch; `SnapshotDiverged` for the current epoch stops it at once; a stopped node resumes at
  the next install; a tip view replaces narrowings wholesale and is ignored for unknown epochs; a
  revoked publisher's message is dropped with `PublisherRevoked`; property: remove then re-add
  stays revoked until the next install; a prepared epoch's narrowing is in force from its install;
  `epoch_status` including `overrun_slots`.
- **EXP:** `state.rs` and `state/epoch.rs` only, behind the mode.

## WP16 — Devnet file chain

- **Depends on:** WP13. **Size:** M. **ADR:** none (0054, 0061).
- **Scope:** DESIGN 11.5 (file format with `signers`, lock, `Durability`); App B 2.7.
- **Files:** `src/chain/devnet.rs`, `src/chain/mod.rs`.
- **Tests:** the block-hash vector; a `devnet_tx_hash` vector computed and pinned here; a partial
  last line is ignored until completed; effective slots never decrease; a double spend is skipped
  but counted as a block; a transaction whose hash does not match is skipped; an over-long line is
  rejected; two writers interleave whole lines; a stale lock is removed; `ensure_block_after`
  appends at most one tick; `init` refuses an existing genesis; property: a random history read
  through the file equals the same history in `MemoryChain`, and two readers of one file agree
  block by block.
- **EXP:** new module only.

## WP17 — Follower and address book

- **Depends on:** WP13. **Size:** M. **ADR:** none (0054).
- **Scope:** DESIGN 11.7 (`FollowerCore::step`, `AddressBook`, `PeerDirectory`); App B 2.9.
- **Files:** `src/chain/{follower,address_book}.rs`, `src/network/directory.rs`,
  `src/network/mod.rs`.
- **Tests (MemoryChain and ManualClock; no timers):** inputs are emitted only when the horizon has
  passed the cutoff and η is ready; `ensure_block_after` is called once the wall clock is past the
  cutoff; confirmation depth is respected; `ParameterUnreadable` for each `ViewError`;
  `ScheduleInconsistent`; epochs sharing a cutoff share one snapshot; property: narrowings are the
  same whatever the poll boundaries; `Addresses` only on change; `SnapshotKeys`; deep rollback with
  unchanged content re-emits inputs with the same digest, with changed content emits
  `SnapshotDiverged`; `Unavailable` withdraws nothing; `AddressBook::is_registered` is the union of
  horizon and snapshot keys.
- **EXP:** new modules only.

## WP18 — Shell: `Node::from_parts`, slot ticker, follower loop; first end-to-end test

- **Depends on:** WP15, WP16, WP17. **Size:** M. **ADR:** none (0062).
- **Scope:** DESIGN 6.4 (`NodeParts`, `from_parts`, shared `Node::start`), 11.6 (`slot_ticker`), 11.7
  (`follower_loop`). The first end-to-end slice: CIP-profile nodes in one process over the
  in-memory network and one shared chain, with real keys and CIP bytes.
- **Files:** `src/node.rs`, `src/epoch/clock.rs`, `src/chain/follower.rs`, `tests/common/cip.rs`,
  `tests/cip_in_process.rs`.
- **Tests (tokio time paused, a manual clock, waits on getters):** five nodes reach the full mesh in
  epoch 0; a CIP-signed message published at one node reaches all with the same hash; the next
  epoch has a different η and re-forms the links; a policy change at the tip revokes a publisher;
  a node registered after the cutoff participates from the next epoch; the existing `Node::new`
  tests are untouched.
- **EXP:** `node.rs` is refactored to share `Node::start`. The experiments do not use `Node`, so the
  pin cannot be affected; the existing node tests guard the prototype shell.

## WP19 — Wire codec

- **Depends on:** WP09. **Size:** M. **ADR:** 0055.
- **Scope:** DESIGN 12 (envelope, kinds 0 and 1, `UnknownKind`, `convert`); App C 2.3.
- **Files:** `src/wire/{mod,link,convert}.rs`, `src/lib.rs`, `src/error.rs`,
  `docs/decisions/0055-wire-codec-envelope-and-kinds.md`.
- **Tests:** exact bytes of a link control message (139 bytes for a small epoch); the 188-byte
  dissemination message of the CIP vector; property round trips; every non-shortest integer form,
  trailing bytes and each truncation length are rejected without panicking; kinds 6 and 2^40 are
  `UnknownKind`; action 4 is rejected; prototype values are `NotEncodable`; `from_wire` rejects an
  emitter that is not a valid key; arbitrary bytes never panic and never allocate more than the
  input length.
- **EXP:** new module only.

## WP20 — Session handshake and frame layer

- **Depends on:** WP05. **Size:** M. **ADR:** 0057.
- **Scope:** DESIGN 13.1, 13.3 (the pure parts); App C 2.4.6, 2.5 and its Appendix A vectors. Adds
  `x25519-dalek`; checks the build with Rust 1.75.
- **Files:** `Cargo.toml`, `Cargo.lock`, `src/network/tcp/{mod,session,frame}.rs`,
  `docs/decisions/0057-session-authentication-and-frame-integrity.md`.
- **Tests:** the vectors (hello bytes, transcript, signature preimages, keys, a sealed frame); two
  in-memory parties derive matching keys; any flipped bit in Hello, Reply or Finish fails; wrong
  deployment, wrong responder, self as initiator; a responder signature reflected as an
  initiator's fails; a low-order ephemeral key is `NonContributory`; a Reply replayed against a new
  Hello fails; frames: wrong sequence, reorder, replay and truncation fail the tag; lengths 0 and
  above the maximum are refused before reading; property: seal then open round trips;
  `resolve_collision` makes both sides keep the same session.
- **EXP:** new module only.

## WP21 — Network seam reshaping and `PeerDisconnected`

- **Depends on:** WP18, WP19. **Size:** M. **ADR:** none (0056, written in WP24).
- **Scope:** DESIGN 13.5, 6.2 (`PeerDisconnected`), 7.4; App C 2.2, 2.9. `Inbound`, the
  `NetworkSender` enum, `InboundWindow`, the mailbox producer's mapping, the shell's mapping of
  link-signature misbehaviour to `report_violation`.
- **Files:** `src/network/mod.rs`, `src/network/in_memory.rs`, `src/node.rs`, `src/event.rs`,
  `src/state.rs`, `src/state/link.rs`, `src/error.rs`.
- **Tests:** the in-memory network's existing tests pass unchanged; `InboundWindow`: `admit` waits
  at capacity, `release_one` once per frame, no underflow for injected events; through `apply`:
  `PeerDisconnected` removes the peer's links in both directions on every topic, emits no
  `Misbehaved`, keeps `admitted`, the next dial pass re-requests, and the peer's own re-request is
  granted without spending; a prototype state ignores the event.
- **EXP:** `network` and `node.rs` are refactored; the experiments use neither. Run the pin and the
  existing integration tests.

## WP22 — TCP network I: listener, dial, handshake, session I/O

- **Depends on:** WP20, WP21. **Size:** M. **ADR:** none (0056).
- **Scope:** DESIGN 13.2 (both procedures and their deadlines), 13.4 (`TcpConfig`,
  `TcpNetwork::bind`), 13.5 (send path); App C 2.6 (dial procedure, address policy). One session per
  peer, protocol frames in both directions, the registered check. No limits beyond the frame size
  yet. Adds tokio features `net`, `io-util`.
- **Files:** `Cargo.toml`, `src/network/tcp/{mod,peer,dial}.rs`, `tests/tcp_transport.rs`.
- **Tests (loopback, ephemeral ports, waits on state not on time):** two networks exchange link and
  dissemination messages; a different deployment yields no session; an unregistered initiator is
  refused; a hello slower than one second is closed; a bad tag closes without cool-off; a
  malformed protocol body closes with `Close(Violation)`; the address policy table; endpoints are
  tried in order and the first success wins; a send before the session exists is queued and
  delivered after the handshake; registering an identity other than the signer's fails.
- **EXP:** new module only.

## WP23 — TCP network II: peer table, collision, queues, disconnect, shutdown

- **Depends on:** WP22. **Size:** M. **ADR:** none (0056).
- **Scope:** DESIGN 13.2 (collision and replacement rule), 13.5 (`PeerDisconnected` emission,
  `flush_and_close`); App C 2.7.1 to 2.7.3.
- **Files:** `src/network/tcp/{manager,peer,mod}.rs`, `tests/tcp_transport.rs`.
- **Tests:** a simultaneous open from both sides ends with exactly one session, the one initiated by
  the smaller key, and no queued message is lost; **a forged hello naming a victim identity, left
  unfinished, neither cancels nor delays the node's own dial to the victim**; a reconnect in the
  same direction replaces the old session; `PeerDisconnected` is delivered once when the last
  session ends and not on replacement; control frames overtake queued data; a full data queue
  drops the oldest data and never a control frame; `flush_and_close` delivers queued frames and
  then `Close(Shutdown)`; the peer's `Close(Shutdown)` yields `PeerDisconnected`.
- **EXP:** transport only.

## WP24 — TCP network III: limits, admission policy, eviction, backoff

- **Depends on:** WP23. **Size:** M. **ADR:** 0056.
- **Scope:** DESIGN 13.2 (pending-handshake table), 13.3 (`Close(Busy)` rule), 13.4 (`SessionPolicy`,
  `session_admissible`, `linked_peers`, eviction, backoff, `jitter_seed`); App C 2.7.4, 2.7.5, 2.8.
  Adds the tokio dev feature `test-util`.
- **Files:** `src/network/tcp/{limits,manager,dial}.rs`, `src/network/directory.rs`, `src/state.rs`,
  `src/node.rs`, `tests/tcp_transport.rs`,
  `docs/decisions/0056-connection-manager-admission-policy-network-seam.md`.
- **Tests:** a full pending table evicts the oldest and the newest proceeds; a third pending hello
  for one claimed identity evicts the oldest of the three; a registered but inadmissible peer is
  refused; a linked peer and a young session are never evicted; with nothing evictable the
  newcomer gets `Close(Busy)`, and a linked peer never does; per-class inbound limits; cool-off
  after a violation; the backoff sequence is repeatable under `jitter_seed` and keyed by identity
  and address; a ping timeout closes with `Close(Timeout)`; two outstanding recovery requests per
  peer; `session_admissible` truth table through the core (pending dial; candidate passing the
  gate; member of a prepared epoch; none).
- **EXP:** two read-only getters on `NodeState`.

## WP25 — Configuration, command skeleton, key commands

- **Depends on:** WP18, WP24. **Size:** M. **ADR:** 0060.
- **Scope:** DESIGN 15.1, 15.2, 18 (`serde_json` unconditional, feature table); App E 2.2, 2.3. The
  `prototype` subcommand is today's `main` moved; `key generate | show | registration-proof`.
- **Files:** `Cargo.toml`, `src/main.rs`, `src/cli/{mod,prototype,key}.rs`,
  `src/config/{mod,raw,validate}.rs`, `src/error.rs`, `src/lib.rs`, `tests/fixtures/config/*.toml`,
  `tests/cli_commands.rs`, `docs/decisions/0060-node-runtime-commands-configuration-local-interface.md`,
  `docs/configuration.md`.
- **Tests:** golden files parse to the expected `NodeConfig`; an unknown key anywhere is rejected;
  each validation rule (indexer needs magic and token; plain HTTP only to loopback; TCP control
  needs loopback and a token file; confirmation depth floor on Cardano networks; population range
  order; chain-log clock only on a devnet; indexer configured in a build without the feature);
  the profile digest vector and its sensitivity to each field; the moved prototype flag tests
  pass; `key generate` refuses to overwrite and prints Bech32 then hex; `key show` round trip; the
  printed registration proof verifies.
- **EXP:** `main.rs` becomes a dispatcher and its body moves to `cli/prototype.rs`; the experiments
  binary is separate and untouched.

## WP26 — Local publish path and status

- **Depends on:** WP18. **Size:** M. **ADR:** none (0060, 0062).
- **Scope:** DESIGN 6.2 (`PublishLocal`, `PublishSigned`), 6.3 (`PublishOutcome`), 8.4, 15.5
  (`CoreStatus`, `watch_status`), `CipParts.local_signers`; App E 2.4, 2.7. `next_publication` in
  its first form: a known cursor, else the stream's head plus one, else sequence 0 (the catch-up
  gate arrives in WP33).
- **Files:** `src/event.rs`, `src/state.rs`, `src/state/{publish,status}.rs`,
  `src/recovery/mod.rs`, `src/node.rs`, `src/experiments/driver.rs`.
- **Tests (through `apply`):** each rejection in its order, with no state change; sequences 0 then 1
  with the parent linked; a publisher key from `local_signers`; `NoLocalKey`; a 65,537-byte
  payload; not participating when idle or stopped; `publish_signed` duplicate, bad signature,
  third content; `PublishOutcome` is the last effect; `forwarded_to` equals the number of sends; a
  prototype state answers `UnsupportedProfile`; the status of a known state (links, members,
  bucket count, admissions, revoked keys capped at 16, `population_in_range`); `watch_status`
  changes only when the status does.
- **EXP:** two `apply` arms and one `Effect` variant with a no-op driver arm.

## WP27 — Local control interface and notification hub

- **Depends on:** WP25, WP26. **Size:** M. **ADR:** none (0060).
- **Scope:** DESIGN 15.4, 15.5 (`StatusView`); App E 2.5 (hub), 2.6. Requests `hello`, `status`,
  `watch_status`, `publish`, `publish_signed`, `subscribe`, `shutdown`; `gaps`, `equivocation` and
  `messages` answer from what exists and are completed in WP36.
- **Files:** `src/control/{mod,codec,server,client}.rs`, `src/runtime/{mod,hub}.rs`, `src/lib.rs`,
  `tests/control_interface.rs`, `tests/fixtures/control/*.jsonl`, `docs/local-interface.md`.
- **Tests (one process, in-memory network, memory chain):** golden request and response lines;
  `publish` then a `message` event with `origin: local`; topic filter and cursor on `subscribe`;
  property on the hub: cursors strictly increase, no entry is delivered twice, and a reader that
  falls behind gets `lagged` with the exact count; a non-object line gets `bad_request` and the
  connection closes; an over-long line; the 65th connection is `busy`; TCP without a token, with a
  wrong token, with the right one; the token file is created with mode 0600; an unknown
  notification variant renders as `unknown`; the status view golden.
- **EXP:** not touched.

## WP28 — Runtime assembly and `run`

- **Depends on:** WP24, WP27. **Size:** M. **ADR:** none (0060).
- **Scope:** DESIGN 15.3; App E 2.5, E8 (start-up line), E9 (single instance); signals and
  end-of-input on standard input.
- **Files:** `src/runtime/{mod,signals}.rs`, `src/cli/run.rs`, `src/cli/mod.rs`,
  `tests/runtime_start.rs`.
- **Tests:** started on a temporary devnet directory the node reaches phase `running`; while the
  clock anchor is unavailable (a source that fails a set number of times) the phase is `starting`
  and the local interface answers; a second instance on the same data directory is
  `AlreadyRunning`; shutdown sends `Terminated` on every link and removes the socket; a stopped
  event loop gives `StopReason::EventLoopStopped`; each `RuntimeError` maps to its exit code.
- **EXP:** not touched.

## WP29 — Devnet tooling

- **Depends on:** WP16, WP25. **Size:** M. **ADR:** 0061.
- **Scope:** DESIGN 16.1, 16.2, 16.3; App E 2.8. `devnet init | tx | tick | show` and `ctl`.
- **Files:** `src/devnet/{mod,tx,ledger,log_clock}.rs`, `src/cli/{devnet,ctl}.rs`, `src/lib.rs`,
  `tests/cli_commands.rs`, `docs/decisions/0061-local-devnet-and-process-tests.md`,
  `docs/running-a-devnet.md`.
- **Tests:** `init` with a seed is reproducible byte for byte; every written `node.toml` validates;
  every genesis entry is in the epoch 0 snapshot (cutoff `s0 + 1`); each builder's refusals,
  including a claim before `claimable_from` and an operator missing from the signers; property:
  after any sequence of builder transactions the ledger scan equals the registry index's view;
  `LogClock` never goes back and `tick` appends exactly one record; `ctl` exit codes against an
  in-process node.
- **EXP:** not touched.

## WP30 — Process harness, devnet scenarios, `devnet up`

- **Depends on:** WP28, WP29. **Size:** M. **ADR:** none (0061).
- **Scope:** DESIGN 16.4; App E 2.9 and the non-recovery scenarios of its section 4;
  `src/devnet/supervisor.rs`. Adds the tokio feature `process`.
- **Files:** `Cargo.toml`, `tests/common/procnet.rs`, `tests/devnet_process.rs`,
  `src/devnet/supervisor.rs`, `src/cli/devnet.rs`.
- **Tests (separate processes, chain-log clock, no sleeps):** five processes form the full mesh; a
  message published through one node's local interface is delivered by all with a verified
  signature; epoch rotation; a late joiner participates from the next epoch; retirement; a policy
  change revokes a publisher at the tip and the publisher stays revoked when re-added; topic end;
  a killed and restarted node re-forms its links and receives new messages; two devnets on one
  machine form no session with each other. Acceptance: the suite completes within 40 s.
- **EXP:** not touched.

## WP31 — Stream tracker, chain checks, gap reporting

- **Depends on:** WP15. **Size:** M. **ADR:** none (0058).
- **Scope:** DESIGN 14.1 (rate bucket, evidence pruning), 14.2, 14.3 (acceptance in full,
  `ChainCheck`, `on_tick`), 14.4; App D 2.5, 2.6 and the `accept`, `on_tick`, `on_epoch_installed`
  and `on_authorisation_changed` algorithms of its section 3.
- **Files:** `src/recovery/{tracker,chain,mod,types}.rs`, `src/state/recovery.rs`,
  `src/state/epoch.rs`, `src/state/tests/cip_recovery.rs`.
- **Tests:** property: tracker invariants under random sequences; the grace period; `Detected`,
  `Updated`, `Finalised`; the horizon example of App D 2.5; a message for a given-up position is
  delivered once with `late: true`, a settled one is dropped, the bounded record forgets its
  lowest range; the chain vectors `m0` to `m3` with the fork; an empty rate bucket drops and the
  message is accepted later; evidence map pruning and cap; an authorisation change parks gaps,
  keeps bodies, stops forwarding; bodies of an ended topic stay until expiry; property: every
  accepted message is notified exactly once.
- **EXP:** the record path, behind `state.recovery.is_some()`.

## WP32 — Recovery wire bodies and serving

- **Depends on:** WP19, WP31. **Size:** M. **ADR:** none (0055, 0059).
- **Scope:** DESIGN 12 (kinds 2 to 5), 14.5, 14.8, 6.1 (`Message::Recovery`); App D 2.7, 2.9.
- **Files:** `src/recovery/{wire,serve,mod}.rs`, `src/wire/{mod,convert}.rs`, `src/message.rs`,
  `src/state/recovery.rs`, `src/state.rs`.
- **Tests:** the body vectors of App D 2.7, with the two response vectors re-pinned using real
  signatures; limits enforced before allocation; property round trips; `serve_range` exactly
  (consecutive, parent-linked run; conflicts; `Complete`, `Partial`, `Empty`, `Busy`);
  `serve_heads` paging; requests refused from an unlinked peer, for another epoch, for an
  unsubscribed topic; budgets per peer and global; admitted peers that exhaust their half leave a
  self-selected peer's allowance intact; a revoked publisher's stream is answered `Empty`.
- **EXP:** one `Message` variant, dropped by a prototype state.

## WP33 — Catch-up and the publisher cursor

- **Depends on:** WP26, WP32. **Size:** M. **ADR:** 0059.
- **Scope:** DESIGN 14.6; App D 2.8 and the catch-up algorithm of its section 3.
- **Files:** `src/recovery/{requester,mod}.rs`, `src/state/recovery.rs`, `src/state/publish.rs`,
  `docs/decisions/0059-catch-up-range-recovery-serving-persistence.md`.
- **Tests (through `apply`, several states exchanging effects):** a round starts at every install;
  the peer order differs between secrets and is stable for one; the first page starts just below
  the node's own key; `Busy` re-asks the same peer after the refill and is not counted; fallback up
  to six peers; `CatchUpCompleted` counts; heads go through the whole message path (an
  unauthorised head is dropped, a forged one strikes the peer); the publication gate: known
  cursor; pending until a round is answered; no answering peer keeps `CatchUpPending`;
  `fresh_start` gives sequence 0; a known head gives head plus one with its hash as parent; two
  heads give `OwnEquivocation`; a state restarted without a cursor learns its own head and
  continues the sequence.
- **EXP:** CIP-only code.

## WP34 — Range recovery

- **Depends on:** WP33. **Size:** M. **ADR:** none (0059).
- **Scope:** DESIGN 14.7; the scheduling, range-response and timeout algorithms of App D section 3.
- **Files:** `src/recovery/requester.rs`, `src/state/recovery.rs`,
  `src/state/tests/cip_recovery.rs`.
- **Tests:** a gap filled from one peer; chunks of 64; at most eight requests in flight and two per
  peer; three peers asked without progress give one report, the range is parked and retried with
  a fresh pass; the hint is asked once; a timeout excludes with doubling and a valid answer
  clears it; a disconnect fails pending requests without exclusion; each kind of structurally
  invalid response strikes and is reported; property: with one honest linked peer holding the
  range and the others silent, empty or busy in any pattern, the range is filled within a bounded
  number of ticks.
- **EXP:** CIP-only code.

## WP35 — Recovery persistence

- **Depends on:** WP28, WP33. **Size:** M. **ADR:** none (0059).
- **Scope:** DESIGN 14.9, 6.3 (`Effect::Persist`), `CipParts.restored`, `NodeParts.persistence`; App D
  2.10 and the restore algorithm.
- **Files:** `src/recovery/persist.rs`, `src/state/recovery.rs`, `src/state.rs`, `src/node.rs`,
  `src/runtime/mod.rs`, `src/experiments/driver.rs`, `tests/recovery_persistence.rs`.
- **Tests:** the 48-byte cursor vector; a torn segment tail is truncated; a corrupt tracker file is
  set aside, a corrupt cursor file is an error; another deployment's state is refused; the cursor
  write precedes the sends in the effect order, and with a persistence that fails the loop stops
  and nothing is sent; property: snapshot then restore yields the same tracker and cursors;
  `DropBodiesBefore`; the evidence log rotates at its cap and holds one record per stream per
  epoch.
- **EXP:** one `Effect` variant with a no-op driver arm.

## WP36 — Recovery process scenarios and control queries

- **Depends on:** WP30, WP34, WP35. **Size:** S. **ADR:** none.
- **Scope:** DESIGN 15.4 (`gaps`, `equivocation`, `messages`), 16.4; the recovery scenarios of App E
  section 4.
- **Files:** `src/control/{mod,server,client}.rs`, `src/cli/ctl.rs`, `tests/devnet_process.rs`,
  `tests/control_interface.rs`.
- **Tests (separate processes):** a node that was down during publications reports the gap and
  fills it after restart; a restarted publisher continues its sequence with persistence, and after
  catch-up without it; two conflicting signed messages submitted at two nodes are both delivered
  everywhere and the evidence is returned by `equivocation`; `messages` returns a retained range;
  the whole process suite still completes within 40 s.
- **EXP:** not touched.

## WP37 — Indexer-backed reader

- **Depends on:** WP13. **Size:** M. **ADR:** none (amends 0054 with the verified endpoint list).
- **Scope:** DESIGN 11.8, 18; App B 2.8. First step, before any code: check each endpoint and field
  of DESIGN 11.8 against the Koios API documentation, correct the table and the fixtures, and
  check that `ureq` with `tls` builds; record the outcome in ADR 0054.
- **Files:** `Cargo.toml`, `Cargo.lock`, `src/chain/koios.rs`, `src/chain/mod.rs`,
  `tests/fixtures/koios/*.json`, `tests/koios_reader.rs`, `docs/decisions/0054-…md`.
- **Tests (feature `indexer`; a stub HTTP server on a loopback port serving fixtures):** tip, block
  at a height, genesis to `ClockAnchor`; transactions paged and ordered by height then index;
  inline datum bytes; required signers; the ledger nonce; malformed, oversize and error responses
  map to `Malformed` or `Unavailable`; the URL policy; the bearer token header; the same registry
  history served by the stub and by `MemoryChain` gives the same snapshot digest.
- **EXP:** behind a feature that is off by default.

## WP38 — Ledger-nonce wiring, cross-check, rollback hardening

- **Depends on:** WP17, WP28, WP37. **Size:** M. **ADR:** 0063.
- **Scope:** DESIGN 10.3 (rules), 11.7 (deep rollback), 11.9, 15.3 (steps 5 and 10).
- **Files:** `src/chain/{cross_check,follower,mod}.rs`, `src/runtime/mod.rs`,
  `src/config/validate.rs`, `tests/cip_in_process.rs`,
  `docs/decisions/0063-indexer-trust-cross-checking-rollback.md`.
- **Tests:** `CrossChecked` passes agreement and turns a differing block hash or transaction list
  into `Unavailable`, on which the node holds; the runtime refuses a margin below the floor, a
  descriptor that does not match the network, and the deterministic beacon on a Cardano network;
  a node on `MemoryChain` with the ledger-nonce beacon rotates across a ledger epoch boundary
  (`NotYet`, brief overrun, install); a rollback deeper than the confirmation depth with unchanged
  content continues, with a changed running snapshot stops the node, which resumes at the next
  epoch.
- **EXP:** not touched.

## WP40 — Signature scheme tags in the registry

- **Depends on:** WP30, WP38. **Size:** M. **ADR:** 0065 (begun here, finished in WP42).
- **Scope:** App F sections F.1.1, F.1.2 and F.2. `SignatureScheme` with the CIP-0206 identifier
  (read CIP-0206 on the CIPs master and record the commit); the publisher entry of the topic datum
  as `Constr 0 [alg_id, key]`; reader rule T7 and the skip rules; the scheme in `TopicRecord`, in
  the restricted policy and in the snapshot digest under a new digest tag version; the devnet
  tooling and every fixture write the new form; `docs/contract-requirements.md` gains the layout
  and T7. No message changes: after this package every listed publisher is still Ed25519 in
  behaviour, and a listed SLH-DSA key is known but nothing can be sent under it.
- **Files:** `src/crypto/{scheme,mod}.rs`, `src/cip/tags.rs`, `src/chain/{datum,index,snapshot}.rs`,
  `src/epoch/inputs.rs`, `src/topic_registry/mod.rs` (only if the policy type is shared),
  `src/devnet/*`, `tests/fixtures/**`, `docs/contract-requirements.md`,
  `docs/decisions/0065-publisher-signature-schemes-and-message-v2.md`.
- **Tests:** datum round trip for a list with both schemes; an entry with an unknown identifier
  or a key of the wrong length is skipped and the rest stands; the same key bytes twice keeps the
  first (T7), in both orders of scheme; the bare 32-byte form is refused; two snapshots that differ
  only in one key's scheme have different digests; the digest of an all-Ed25519 snapshot is
  recorded again and pinned; a property test that decode-then-encode of any accepted datum is the
  identity; the devnet tooling writes a list with a tagged key and the reader gives it back.
- **EXP:** the experiments do not read datums. If the policy type is shared with the prototype
  profile, the pin shows whether anything moved; it must not.

## WP41 — Message version 2 and the scheme-aware message path

- **Depends on:** WP36, WP40. **Size:** M. **ADR:** none (0065).
- **Scope:** App F sections F.1.3 (the `SchemeVerifiers` seam, without SLH-DSA itself) and F.3.
  The version 2 signature input, hash and eight-item CBOR form beside version 1; the decoder
  told apart by the array head; `MAX_ENCODED_LEN_V2` and every bound derived from the encoded
  length (wire frame check, store and tracker budgets, recovery page budgets, persistence records);
  the message path's new checks in the order F.3 gives; drop causes `SchemeMismatch`,
  `SchemeNotBuilt` and the refusal of version 2 on an open topic; recovery serves and accepts
  version 2 messages. Verification under SLH-DSA is exercised with a test-only verifier injected
  for that scheme, so this package needs no new dependency.
- **Files:** `src/cip/{message,message_v2,tags}.rs`, `src/crypto/scheme.rs`, `src/message.rs`,
  `src/wire/{mod,convert}.rs`, `src/recovery/{wire,store,config}.rs`, `src/state.rs`,
  `src/state/{drop_cause,recovery}.rs`, `src/state/tests/cip_message_v2.rs`,
  `tests/wire_allocation.rs`.
- **Tests:** pinned vectors for the version 2 preimage, hash and CBOR (built by hand in the test,
  byte by byte, as App A does for version 1); every version 1 vector unchanged; a version 2
  message stating Ed25519, a signature of the wrong length for its scheme, a seven-item array with
  a long signature and an eight-item array with an unknown identifier are each refused by the
  decoder; through `apply`: accepted and relayed on a restricted topic that lists the key under
  the scheme; dropped before the verifier when the key is unlisted, when the topic is open, and
  when the stated scheme is not the listed one (a counting verifier shows zero calls); dropped
  with `SchemeNotBuilt` and no misbehaviour report when no verifier is built for the scheme; a
  bad signature under the listed scheme severs the link as in version 1; a stream of version 2
  messages chains, reports a gap and is recovered by catch-up and by range; allocation tests for
  the largest version 2 frame.
- **EXP:** touches `src/message.rs` and the message path, which the experiments run. The
  prototype profile never builds a version 2 message; the pin must pass unedited, and if it fails
  the change to a shared type is where to look.

## WP42 — SLH-DSA behind `pq-signatures`, keys and local publication

- **Depends on:** WP28, WP41. **Size:** M. **ADR:** 0065 (finished).
- **Scope:** App F sections F.1.3 (the verifier and signer) and F.4. Choose the SLH-DSA crate
  (look at the pure-Rust crates again; record crate, version, licence, minimum Rust and audit
  state; it must build at Rust 1.85 or the ADR says what changes), behind the non-default cargo
  feature `pq-signatures`, which the all-features gates and CI cover; NIST known-answer vectors
  vendored under `tests/vectors/slh-dsa/`; the tagged key file and text form; `key generate
  --scheme`, `key show`; the devnet tooling lists a tagged publisher; local publication signs on a
  blocking thread with sequence and parent reserved first.
- **Files:** `Cargo.toml`, `Cargo.lock`, `src/crypto/{slh_dsa,keyfile,scheme}.rs`,
  `src/cli/key.rs`, `src/devnet/*`, `src/state/publish.rs` or the shell's publish path,
  `src/runtime/mod.rs`, `tests/slh_dsa_vectors.rs`, `tests/cip_in_process.rs`,
  `tests/devnet_process.rs`, `.github/workflows/*` only if a feature list is spelled out there,
  `docs/decisions/0065-publisher-signature-schemes-and-message-v2.md`.
- **Tests:** the NIST vectors for key generation, signing and verification of SLH-DSA-SHA2-128s;
  a signature with one bit changed, a truncated one and one under another key fail; key file
  round trip, a file without `scheme` reads as Ed25519, a secret of the wrong length is refused;
  the text form round trips and a tagged key with an unknown identifier is refused; two
  publications on one stream issued together come out with consecutive sequences and the second's
  parent is the first; a publication still signing at shutdown is reported to its caller; in one
  process, a restricted topic with one Ed25519 and one SLH-DSA publisher delivers both streams to
  every subscriber; a devnet of processes does the same and a node restarted in between catches
  up on the SLH-DSA stream; a build without the feature drops those messages with
  `SchemeNotBuilt` and keeps its links.
- **EXP:** not touched. The new dependency is optional; `Cargo.lock` changes, so confirm the pin
  and the minimum toolchain build once with and once without the feature.

## WP43 — Frozen-snapshot mode

- **Depends on:** WP35, WP38. **Size:** M. **ADR:** 0066.
- **Scope:** App F section F.5. `DegradedPolicy::Freeze`; the frozen epoch's index, slots,
  snapshot and derived randomness under `pubsub/frozen-eta/v1`; installing frozen epochs where
  `Hold` would stop; chain inputs replacing a frozen epoch, including for the index the node is
  in; the pinned checkpoint in configuration; persisted epoch inputs and loading them at start-up;
  `ctl snapshot export` and `run --import-snapshot`; `EpochStatus.frozen` and the two
  notifications. The default policy stays `Hold`.
- **Files:** `src/epoch/{inputs,beacon,frozen}.rs`, `src/cip/tags.rs`, `src/state/epoch.rs`,
  `src/state/tests/cip_epoch_frozen.rs`, `src/config/{mod,validate}.rs`, `src/runtime/mod.rs`,
  `src/runtime/epoch_store.rs`, `src/control/*`, `src/cli/*`, `tests/cip_in_process.rs`,
  `tests/devnet_process.rs`, `docs/decisions/0066-frozen-snapshot-mode.md`.
- **Tests:** a pinned vector for the derived randomness; through `apply`: under `Freeze`, a node
  whose hold ran out installs the frozen epoch for the index its slot is in, with the last chain
  snapshot's digest and the randomness derived the right number of times, and two nodes that
  begin freezing in different epochs hold the same context once both are frozen; under `Hold` and
  `Stop` nothing changes (the existing tests pass unedited); chain inputs for a later index and
  for the current index each replace a frozen epoch, and the same inputs are still dropped when
  the installed epoch is not frozen; narrowings of the last chain epoch are kept; a property test
  that any interleaving of ticks, chain status changes and inputs leaves a frozen node either
  frozen on the last chain snapshot or on chain inputs, never on a mix; with a pin, inputs above
  the pinned epoch are not installed, a snapshot file with another digest is refused, and a pin
  with no snapshot is a start-up error; the epoch store keeps four, survives a torn write and
  ignores a file whose digest does not verify; in one process, five nodes whose chain source
  stops keep delivering across three frozen boundaries and return to the chain when it comes
  back; a devnet of processes does the same across a restart of one node during the freeze.
- **EXP:** not touched; `Freeze` exists only in a CIP-profile state.

## WP39 — Documentation and correspondence update

- **Depends on:** WP36, WP38, WP42, WP43. **Size:** M. **ADR:** none.
- **Scope:** DESIGN 20 and 21; the constitution's traceability and analysis-ledger rules. Write
  `docs/cip-feedback.md` (the 35 items), finish `docs/contract-requirements.md`, complete the three
  operator documents, update the README and `specs/ROADMAP.md` and
  `specs/IMPLEMENTATION_NOTES.md`, and write `specs/018-cip-reference-node/correspondence.md`: for
  every CIP MUST, the function that implements it and the test that checks it. Run the consistency
  pass that verifies those claims against the code and record it in `analysis.md`.
- **Files:** `docs/cip-feedback.md`, `docs/contract-requirements.md`, `docs/running-a-devnet.md`,
  `docs/configuration.md`, `docs/local-interface.md`, `docs/decisions/README.md`, `README.md`,
  `specs/ROADMAP.md`, `specs/IMPLEMENTATION_NOTES.md`,
  `specs/018-cip-reference-node/{correspondence.md,analysis.md}`.
- **Added with App F:** `docs/cip-feedback.md` also carries what a CIP change for publisher
  signature schemes and for frozen-snapshot mode would have to say (the identifier for Ed25519,
  the version 2 message, the publisher entry, the exception to "a parameter value must not be
  carried forward"), and the operator documents describe `pq-signatures`, tagged keys and the
  `[degraded]` table. `correspondence.md` marks both as extensions with no CIP MUST behind them.
- **Tests:** no new behaviour. Doc tests pass; every test named in `correspondence.md` exists
  (checked by a small test that reads the table and greps the test names); all gates.
- **EXP:** not touched; the final pin run is recorded in `analysis.md`.

---

## Summary table

| Package | Title | Depends on | Size | ADRs written |
| --- | --- | --- | --- | --- |
| WP01 | Feature directory, experiments pin test, CI | nothing | S | 0064 |
| WP02 | Epoch context types and the state's epoch field | WP01 | M | none (covered by 0049, written in WP04) |
| WP03 | `TopicId` representation and the opaque payload | WP01 | M | none (0049) |
| WP04 | CIP encodings: tags, length prefix, message, gate, Table 2, topic identifier | WP01 | M | 0049 |
| WP05 | Keys: Ed25519, key files, Bech32, registration proof, link preimage | WP04 | M | 0050 |
| WP06 | Profile seam and CIP strategies | WP02, WP03, WP05 | M | none (0049) |
| WP07 | CIP-profile state constructor and link handshake | WP06 | M | 0051, 0062 |
| WP08 | Message store and recovery value types | WP02, WP03 | M | 0058 |
| WP09 | CIP-profile message path, drop causes, notifications | WP07, WP08 | M | none (0058, 0062) |
| WP10 | Chain value types, Plutus Data, datums | WP04 | M | none (0054, written in WP13) |
| WP11 | Epoch schedule, beacons, clocks | WP02, WP10 | M | 0053 |
| WP12 | Epoch inputs, snapshot digest, narrowing | WP06, WP11 | S | none (0052, 0054) |
| WP13 | Chain source, memory chain, registry index and reader rules | WP05, WP12 | M | 0054 |
| WP14 | Core epoch engine I: events, install, advance, dial retries | WP09, WP12 | M | 0052 |
| WP15 | Core epoch engine II: tip narrowing, chain status, degraded mode | WP14 | M | none (0052) |
| WP16 | Devnet file chain | WP13 | M | none (0054, 0061) |
| WP17 | Follower and address book | WP13 | M | none (0054) |
| WP18 | Shell: `Node::from_parts`, slot ticker, follower loop; first end-to-end test | WP15, WP16, WP17 | M | none (0062) |
| WP19 | Wire codec | WP09 | M | 0055 |
| WP20 | Session handshake and frame layer | WP05 | M | 0057 |
| WP21 | Network seam reshaping and `PeerDisconnected` | WP18, WP19 | M | none (0056, written in WP24) |
| WP22 | TCP network I: listener, dial, handshake, session I/O | WP20, WP21 | M | none (0056) |
| WP23 | TCP network II: peer table, collision, queues, disconnect, shutdown | WP22 | M | none (0056) |
| WP24 | TCP network III: limits, admission policy, eviction, backoff | WP23 | M | 0056 |
| WP25 | Configuration, command skeleton, key commands | WP18, WP24 | M | 0060 |
| WP26 | Local publish path and status | WP18 | M | none (0060, 0062) |
| WP27 | Local control interface and notification hub | WP25, WP26 | M | none (0060) |
| WP28 | Runtime assembly and `run` | WP24, WP27 | M | none (0060) |
| WP29 | Devnet tooling | WP16, WP25 | M | 0061 |
| WP30 | Process harness, devnet scenarios, `devnet up` | WP28, WP29 | M | none (0061) |
| WP31 | Stream tracker, chain checks, gap reporting | WP15 | M | none (0058) |
| WP32 | Recovery wire bodies and serving | WP19, WP31 | M | none (0055, 0059) |
| WP33 | Catch-up and the publisher cursor | WP26, WP32 | M | 0059 |
| WP34 | Range recovery | WP33 | M | none (0059) |
| WP35 | Recovery persistence | WP28, WP33 | M | none (0059) |
| WP36 | Recovery process scenarios and control queries | WP30, WP34, WP35 | S | none |
| WP37 | Indexer-backed reader | WP13 | M | none (amends 0054 with the verified endpoint list) |
| WP38 | Ledger-nonce wiring, cross-check, rollback hardening | WP17, WP28, WP37 | M | 0063 |
| WP40 | Signature scheme tags in the registry | WP30, WP38 | M | 0065 (begun) |
| WP41 | Message version 2 and the scheme-aware message path | WP36, WP40 | M | none (0065) |
| WP42 | SLH-DSA behind `pq-signatures`, keys and local publication | WP28, WP41 | M | 0065 |
| WP43 | Frozen-snapshot mode | WP35, WP38 | M | 0066 |
| WP39 | Documentation and correspondence update | WP36, WP38, WP42, WP43 | M | none |
