# Area E — runtime and devnet (ADRs 0060–0061)

Design for the operator and application surface of the reference implementation: the
`pubsub-node` binary's commands and configuration, the local interface through which an
application publishes and receives, key commands, the local multi-process devnet, the
process-level end-to-end tests, the crate layout and feature list, documentation updates,
and the contract-side requirements the off-chain reader depends on.

This is a design document. Nothing under `/home/user/pubsub` was changed. Line references
`CIP l.N` are to `/home/user/pubsub/docs/cip/README.md`; code references are to
`/home/user/pubsub/pubsub-node/` at the revision read. "Epoch" means dissemination epoch;
the Cardano notion is written "ledger epoch".

The four sibling documents (`encodings-keys-profile.md`, `epochs-chain.md`,
`transport-wire.md`, `recovery.md`, same directory) were readable when this one was
written. Section 6 uses their names and signatures where they exist and lists every point
where this area asks for something they do not yet offer or proposes a different shape.

---

## 0. What exists today (read, not assumed)

| Fact | Where |
| --- | --- |
| The binary is one flat `clap` struct `Args` with no subcommands; it builds an `InMemoryNetwork` inside the process, so two processes cannot exchange anything | `src/main.rs:16-120`, `src/main.rs:153`; `src/network.rs` doc on `InMemoryNetwork` ("two processes that each construct their own `InMemoryNetwork` cannot exchange messages") |
| Identity is the mock keypair of an alias; the verifier is `TestVerifier` | `src/main.rs:156-162` |
| Registries come from two TOML files read once | `src/main.rs:137-151` |
| On Ctrl-C the binary drops the node; it does not call `Node::shutdown`, so no `Terminated` is sent | `src/main.rs:186-191`; `Node::shutdown` is at `src/node.rs:446-460` |
| Exit code 2 for flag and file errors, 1 for construction and signal errors | `src/main.rs:125-128`, `139-141`, `181-189` |
| `Node::new` takes nine collaborators and spawns the event loop, the mailbox producer and the registry indexer | `src/node.rs:128-232` |
| Effects are executed strictly in the order `apply` returned them, outside the state lock | `src/node.rs:186-194` |
| A producer is any future handed to `Node::spawn_producer`; it is aborted when the node drops | `src/node.rs:251-258`, `463-470` |
| `Node::publish(SignedMessage)` is fire-and-forget: no verdict reaches the caller; the application must already hold a signed message with its own sequence number | `src/node.rs:293-295`; `handle_publish` at `src/state.rs:984-1019` |
| `Effect` has two variants, `Send` and `Misbehaved`, and is matched exhaustively by the shell and by the experiments driver | `src/state.rs:419-445`; `src/node.rs:480-509`; `src/experiments/driver.rs:431-478` |
| `Event` is `#[non_exhaustive]` with eight variants; the experiments driver pushes only `Synced`, `Heartbeat`, `Publish`, `MessageReceived`, `TopicRegistryUpdate`, `MembershipUpdate` | `src/event.rs:24-86`; `src/experiments/driver.rs:289-290`, `354`, `573`; `src/experiments/population.rs:617-622` |
| The message drop causes a local publish can meet are `topic_not_subscribed`, `topic_not_registered`, `publisher_not_authorized`, then `invalid_signature`, then `duplicate` | `src/state.rs:878-908`, `997-1016`, `954-963` |
| `serde_json` is an optional dependency tied to the `experiments` feature (ADR 0037); `tokio` is built without `net` and `io-util` | `Cargo.toml` `[features]`, `[dependencies]` |
| Integration tests run several `Node`s in one process and wait by polling a getter every millisecond up to a deadline; none starts a process | `tests/common/mod.rs` (`await_delivery`, `await_synced`, `await_upstream_active`, …); no `CARGO_BIN_EXE` anywhere under `tests/` or `src/` |
| CI runs `cargo fmt`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo build --all-targets --locked`, `cargo test --all-targets --locked` (default features, so `tests/experiments_framework.rs:5`, gated on `experiments`, is not run by CI) | `.github/workflows/pubsub-node-ci.yml` |
| The contracts are three `spend` validators that check a signature and, for a node update, `topics != []`; no validator inspects the outputs a spend creates; nothing guards creation; `claim_allowed` is `False`; script credentials never authorise | `contracts/validators/node_registry.ak`, `topic_registry.ak`, `parameter.ak`, `contracts/lib/authorisation.ak` |
| Deferred notes this area closes or touches: N-001 (local emission and receipt under an API), N-008 (start-up when the node's entry is not yet on chain), N-010 (a literal same-identity restart) | `specs/IMPLEMENTATION_NOTES.md` |

---

## 1. Decisions

Each decision gives the rule it implements, the choice, and what was rejected.

### E1. One binary with subcommands; the existing flat command line becomes `pubsub-node prototype` (ADR 0060)

**Rule.** CIP l.519-521 separates three key roles and says of the operator credential that
it is "never used by the running node". The running node therefore needs commands that hold
only the node identity key (and optional publisher keys); anything that would spend from the
operator's wallet is a separate act.

**Choice.** `pubsub-node` gains subcommands:

```
pubsub-node run        the reference node (CIP profile): chain reader, TCP transport, recovery, local interface
pubsub-node key        generate | show | registration-proof
pubsub-node devnet     init | up | tx | tick | show        (file-backed local chain only)
pubsub-node ctl        client of a running node's local interface: status | wait | publish | subscribe | gaps | shutdown
pubsub-node prototype  the present single-process command, flags unchanged
```

`src/main.rs` shrinks to parsing and dispatch; every command's logic is library code so
that tests can call it without a process.

**Rejected.**
- *A second binary `pubsub-cli`* (the name `docs/node-lifecycle/joining.md` proposes for
  operator tooling). Two artefacts to build and locate in the process tests for no
  separation the subcommands do not already give; the commands map one to one if a split
  is wanted later.
- *Keeping the flat flags at top level beside subcommands.* `clap` can do it
  (`args_conflicts_with_subcommands`), but `--help` then mixes the prototype's eleven
  selection knobs with the reference node's commands. The project's precedent is to rename
  pre-release flags without aliases (`src/main.rs:14-15`).
- *Deleting the prototype command.* Its flag-validation matrix (`src/main.rs:296-335` and
  the tests at `337-526`) documents the selection plane and costs nothing to keep.

### E2. `run` is one assembly function over the other areas' parts, and it always shuts down gracefully (ADR 0060)

**Rule.** CIP l.371: "Either end MAY send **Terminated** to tear down an established link,
and MUST send one for each link it holds when shutting down." CIP l.645: "A node that cannot
read the parameter output MUST NOT participate."

**Choice.** `runtime::start(config) -> RunningNode` builds, in a fixed order, key → data
directory → persistence → chain source → transport listener → core → producers → local
interface (section 2.5). `RunningNode::shutdown` calls `Node::shutdown` (which emits the
`Terminated` notices, `src/state.rs:608-651` per the correspondence document) on SIGINT,
SIGTERM, a `shutdown` request on the local interface, or end of input on stdin when
`--exit-on-stdin-eof` is given. A node whose chain source cannot yet supply an epoch stays
up in a non-participating phase; it does not exit and it does not invent inputs.

**Rejected.** Exiting when the node's own entry is not found (today's mock "fails fast",
N-008): a registration transaction may simply not be confirmed yet, and CIP l.705 says an
entry "participates in dissemination from the first epoch whose snapshot contains it", which
is a wait, not an error. Dropping the node on a signal (today's behaviour): violates
CIP l.371.

### E3. One TOML file per node; what the CIP says must not be local is not a key (ADR 0060)

**Rules.**
- CIP l.641: "A node is configured with the script hash of the parameter output itself: one
  value, supplied rather than discovered".
- CIP l.645: "It MUST NOT substitute a default, and MUST NOT carry forward a value read in
  an earlier epoch."
- CIP l.647: "*T*epoch MUST be read from this output. No node may substitute its own value."
- CIP l.550: "A node's effective subscriptions are the topics in its registry entry, never a
  local configuration file".
- CIP l.279: "Nodes do not fetch the table from this document or GitHub at runtime."
- CIP l.746: "a deployment SHOULD require the same confirmation depth it uses for any other
  consequential registry read."

**Choice.** A single file (section 2.3), parsed with `deny_unknown_fields` into raw structs
and then validated into `NodeConfig`. There is **no** key for the epoch length, the registry
script hashes, the beacon source, the cutoff, the deposit, the node's topics, the bucket
table or the payload cap: the first six are read from the chain (area B), the bucket table
and the cap are constants of the software (areas A and C). Because unknown keys are errors,
writing `t_epoch = …` into a config file stops the node with exit code 2 instead of being
silently ignored. Pointing a node at a public test network changes three tables
(`[deployment]`, `[chain]`, `[transport]`) and nothing else.

**Rejected.** Command-line flags for every setting (today's style): a devnet of seven nodes
would be seven long command lines and there would be no file to diff against a published
deployment profile. Environment variables: only the indexer token is read from the
environment, so that a secret never sits in a file that is copied around. A
`topics = […]` convenience key (as `joining.md` step 4 suggests): CIP l.550 forbids it from
being authoritative, and a non-authoritative copy can only disagree.

### E4. The deployment profile is required, has no defaults, and is digested (ADR 0060)

**Rules.** CIP l.332: "A deployment MUST publish the integer pick count *k* and admission
budget *C* its nodes are configured to use". CIP l.649: "*μ*, *δ*, *p* and *A* are declared
by the deployment. A node reads them from its configuration at startup; an implementation
MUST NOT compile them in."

**Choice.** `[profile]` carries `pick_count`, `admission_budget`, `adversarial_fraction`,
`failure_target`, `honest_downtime`, `adversary_identities` and `confirmation_depth` as
required keys. Ratios are exact strings `"n/d"` (the CIP's `ratio = [numerator,
denominator]`, "exact; never floating point", l.1614). The node computes

```
profile_digest = SHA-256( LP("pubsub-node/profile/v1")
                          ‖ u64be(k) ‖ u64be(C)
                          ‖ u64be(μ.n) ‖ u64be(μ.d) ‖ u64be(δ.n) ‖ u64be(δ.d) ‖ u64be(p.n) ‖ u64be(p.d)
                          ‖ (0x00 | 0x01 ‖ u64be(A))            ; 0x00 = "all" = ⌈μ·N_T⌉
                          ‖ u64be(confirmation_depth) )
```

(ratios reduced to lowest terms first) and shows it in `status` and on `hello`, so operators
of one deployment can compare a single value. Nothing in the protocol consumes *μ*, *δ*,
*p* or *A* in version 1 (CIP l.778: "Peers cannot verify them"; "the draft does not require
a node to derive them"); they are declared, validated for range, digested and displayed.
`pick_count` and `admission_budget` go to `NodeStrategies::cip` (area A).

**Rejected.** Defaults of `k = 10`, `C = 24`: these are the CIP's *candidate* values, and
a default would be exactly the compiled-in assumption l.649 forbids. Sending the digest in
the session handshake and refusing a peer whose digest differs: attractive, but it would
make *k* and *C* agreement-critical, which CIP l.277 says they are not ("Nothing checks a
dialler's pick count"). Recorded as CIP gap G7.

### E5. The local interface is newline-delimited JSON on a Unix socket; `serde_json` becomes an ordinary dependency (ADR 0060, amends ADR 0037)

**Rules.** CIP l.455: "A node MUST deliver each new verified message to its subscribed
application on arrival, with its sequence number, even if earlier messages are missing."
CIP l.463: "The node MUST notify the application when a gap is detected and when recovered
messages change or close that gap." CIP l.475: "A hash-chain conflict MUST be reported to
the application". CIP l.477: "the node MUST report that range as currently unrecoverable".
The CIP obliges the node towards "the application" in each of these rules and defines no
surface for it (gap G1).

**Choice.** A stream socket on which each side writes one JSON object per line (section
2.6). Default address `unix:<data_dir>/control.sock`, mode `0600` inside a `0700`
directory; `tcp:127.0.0.1:<port>` is accepted for platforms without Unix sockets and is
refused for a non-loopback address. The interface is unauthenticated: reaching the socket
is the authorisation, because a caller can make the node sign with its identity key.

The same types serve three callers: an application, `pubsub-node ctl`, and the process
tests. Binary fields are lowercase hex. The second surface is in-process: the functions the
socket server calls are public methods on `Node` (section 2.4), so a Rust application can
embed the node without the socket.

`serde_json` moves from `optional = true` under `experiments` to an ordinary dependency.
ADR 0037's reason for making it optional was that "the default build never compiles
`serde_json`"; the default build now has a consumer. The `experiments` feature keeps its
name (it still gates the module and the binary) and becomes `experiments = []`. Section 3.1
states why this cannot change experiment output.

**Rejected.**
- *HTTP/JSON or gRPC.* Needs a server framework or a hand-written HTTP parser, plus a
  streaming mechanism for notifications; the constitution asks for few dependencies and no
  roadmap entry names a remote API.
- *The peer wire format (CBOR frames, area C) on a local socket.* One codec fewer, but an
  operator could not drive it with `socat`, every application would need the frame
  authentication of area C, and it would tie an application-facing contract to the
  peer-facing one, which CIP l.798 deliberately separates ("independently of the format
  used to transmit messages").
- *stdin/stdout of the node process.* One application per node, and nothing for `ctl`.
- *A hand-written JSON encoder to avoid the dependency.* ADR 0037 itself records why not:
  "float formatting and string escaping are exactly where byte-reproducibility bugs live if
  hand-rolled"; escaping is the part that applies here.

### E6. A node-signed publication is decided in the core; the shell supplies only the clock and the request id (ADR 0060)

**Rules.** CIP l.418: "Sequence numbers begin at zero and increase by one for each new
message that publisher publishes on the topic. A publisher MUST NOT publish different
signed content under the same sequence number on the same topic." CIP l.424: each message
"carries the hash of the publisher's previous message on the topic" and "a publisher
timestamp, which is signed but carries no consensus meaning". CIP l.459: "Publishing is the
same path with no arrival link to exclude." CIP l.523: "On an open topic, a registered node
publishes using its node identity key as the publisher key. A restricted topic MAY authorise
either a node identity key or a separate publisher key".

**Choice.** Two new events and one new effect (section 2.4):

- `Event::PublishLocal { request_id, topic, publisher, payload, timestamp }`: the
  application gives a topic and bytes. The core chooses the signing key (the node identity
  key, or a configured publisher key named in the request), runs the message checks that do
  not need a signature *before* consuming a sequence number, takes the sequence and parent
  from area D's durable cursor (`NodeState::next_publication`, their R17), signs through
  `Profile::sign_message` (area A), and hands the result to the existing `handle_publish`.
- `Event::PublishSigned { request_id, message }`: the application supplies a complete signed
  message (a publisher key the node does not hold, CIP l.693: "a PubSub node run by the
  publisher key holder injects the messages it signs"). Same path as today's
  `Event::Publish`, plus a verdict.
- `Effect::PublishOutcome { request_id, outcome }`, always the **last** effect of the batch.
  Area D's write-ahead `Effect::Persist(PublisherCursor)` precedes the sends in the same
  batch and a failed write stops the loop (their R15/R17, `src/node.rs:192-194` executes in
  order), so an application is told "accepted" only after the cursor is durable and the
  copies were handed to the transport.

The wall clock is read in the shell (`Timestamp::now()`, `src/crypto/mod.rs:180`) and
travels in the event; the request id is a counter in the shell that pairs the effect with
the waiting caller. No channel or clock enters `apply`.

**Rejected.** Signing in the local-interface task and pushing `Event::Publish`: the
sequence number would be chosen outside `apply` (binding constraint 3) and two concurrent
requests could read the same cursor. Returning the verdict by letting the event carry a
`oneshot::Sender`: a channel inside an event makes `apply` perform I/O by another name and
makes events unusable in property tests. Changing `Event::Publish` to carry an optional id:
it is pushed by the experiments driver (`src/experiments/driver.rs:354`); a new variant
leaves that call site untouched.

### E7. Notifications go through a bounded ring with cursors; the event loop never waits for an application (ADR 0060)

**Rule.** CIP l.455 (deliver on arrival), l.463, l.475, l.477 as quoted in E5. CIP l.455
also says "The application is responsible for buffering if it needs in-order delivery",
i.e. the node does not hold messages back for the application.

**Choice.** Area D's `Effect::Notify(AppNotification)` is executed by calling a
`NotificationSink`. This area's sink is `NotificationHub`: a mutex-protected ring of the
last `control.notification_buffer` notifications (default 4096), each given a strictly
increasing `cursor` starting at 1, plus a `tokio::sync::watch<u64>` that wakes
subscribers. `notify` locks, pushes, evicts the oldest beyond capacity, and returns; it
cannot block on a socket. A subscriber names the cursor it last saw (`after`), receives
everything newer that the ring still holds, and is told how many it missed
(`{"event":"lagged","missed":n}`) if the ring has moved past its position. The cursor space
belongs to one process run; `hello` returns a random `session` value so a client can tell
that the node restarted and its cursor is void.

**Rejected.** `tokio::sync::broadcast`: it reports lag only as a count at the moment of the
next receive and offers no way to resume after a reconnect. An unbounded per-subscriber
queue: one stalled application would hold every message in memory. Blocking the event loop
until the application reads: a local consumer could stall forwarding for the whole topic.
Durable delivery to the application across node restarts: area D's persistence levels decide
what is re-delivered after a restart (their R15); this area adds no second store.

### E8. Readiness is state that can be awaited: a status snapshot, a watch, and one start-up line (ADR 0060)

**Rule.** Constitution, Engineering Standards: "Correctness is asserted through
state-observation surfaces — getters, return values, snapshots — never through log
content." The task requires end-to-end tests with "no fixed sleeps where a readiness signal
can be awaited".

**Choice.**
1. `NodeState::status() -> CoreStatus` is a pure function over the state (section 2.7):
   epoch phase and index (area B's `EpochStatus`), snapshot digest, subscriptions, per-topic
   membership count, bucket count, links with their state, revoked publishers at the tip,
   recovery counters (area D's `RecoveryStatus`).
2. After each `apply`, if anyone is watching (`watch::Sender::receiver_count() > 0`), the
   loop publishes the new `CoreStatus` with `send_if_modified`, so a watcher wakes only when
   something visible changed. `watch_status` on the local interface streams these.
3. When both listeners are bound, `run` writes exactly one line to **stdout** and nothing
   else, ever:
   `{"node_id":"<hex64>","control":"unix:/abs/path/control.sock","listen":"127.0.0.1:41873"}`.
   Logs go to stderr (as today, `src/main.rs:130-133`). A parent process reads that line to
   learn the actual addresses, which is what makes port `0` usable.

**Rejected.** Waiting for a log line (forbidden as a test surface). Polling `status` in a
loop with a sleep (what the in-process helpers do every millisecond; across processes it is
slower and still a sleep). A "ready" file in the data directory (a second mechanism that
can go stale after a crash).

### E9. One instance per data directory, detected through the local-interface socket (ADR 0060)

**Rule.** CIP l.418 (no two contents under one sequence number). Two processes started on
the same data directory would both read the same publisher cursor.

**Choice.** Before binding, `run` tries to connect to the configured Unix socket. If a
server answers `hello`, it exits with code 1 ("already running"). If the connection is
refused, the file is a leftover of a killed process and is removed. For `tcp:` addresses the
bind itself fails. The `SO_REUSEADDR` question does not arise for Unix sockets.

**Rejected.** A lock file with a process id: staleness cannot be checked without `libc`
(`#![forbid(unsafe_code)]`, and no new dependency for it). `std::fs::File::try_lock`: stable
only since Rust 1.89, while `Cargo.toml` declares `rust-version = "1.75"`.

### E10. `devnet init` generates a complete deployment; devnet transactions are built by code that enforces the contract requirements (ADR 0061)

**Rule.** The task: "three to seven node processes can be started on one machine from
generated keys and a shared file-backed chain". CIP l.699-705 (registration), l.577-581
(topic creation), l.637-643 (parameter output).

**Choice.** `pubsub-node devnet init --dir D --nodes N` writes (section 2.8): `N` key files,
the chain directory with a parameter output, the topic entries and `N` node entries
(area B's `DevnetChain` and datum encoders), one `node.toml` per node, and a manifest
`devnet.toml`. `devnet up` starts the nodes as child processes. `devnet tx …` appends
registry transactions for the operator actions the CIP defines (register, update, retire,
create topic, set policy, announce or cancel an end).

The transaction builders in `src/devnet/tx.rs` are the executable form of section 7: each
builder refuses to produce what a conforming validator would reject (an update that changes
`node_id`, a policy change by a non-owner, an `ends_at` inside the notice period, a
retirement with the wrong `claimable_from`). The devnet has no validators (area B, D17);
this keeps honest tooling honest, while tests that want hostile entries call
`DevnetChain::submit` directly.

**Rejected.** A shell script around several commands: not portable and not testable.
Putting node endpoints or topics into `node.toml`: CIP l.550 and l.691 put both in the
registry entry. A devnet "daemon" owning the chain: area B rejected it (D17) and the
supervisor here owns only child processes, not chain state.

### E11. The devnet has two clocks: the system clock, and the chain log itself (ADR 0061)

**Rule.** Constitution: "No assertions may depend on wall-clock time; time-sensitive logic
uses an injected clock." Area B's devnet derives the slot from the system clock and injects
`WallClock` at every point that reads time (`DevnetChain::open`, `follower_loop`,
`slot_ticker`); its `ManualClock` works inside one process only.

**Choice.** `chain.devnet_clock = "system" | "chain-log"`. With `chain-log`, a node's
`WallClock` is `devnet::LogClock`: "now" is the effective slot of the last complete record
in `chain.log`. Time then advances only when some process appends a record with a greater
slot — `pubsub-node devnet tick --slots n`, or the test harness. Every protocol timer in
the node is already slot-denominated (area B's slot tick drives its dial schedule and area
D's `on_tick`), so in this mode a group of processes has no dependence on real time at all:
an epoch boundary, a gap grace period or a request timeout elapses exactly when the test
says so. `devnet init --clock chain-log` records the mode in the manifest and in every
`node.toml`.

**Rejected.** Short real slots (say 50 ms) and waiting: every scenario that must act
"within an epoch" (publish, kill, publish, restart) would race the boundary on a loaded
machine; making epochs long enough to be safe makes rotation tests slow. A clock server
process: one more process to supervise, and a second source of truth beside the chain.

### E12. End-to-end tests run real processes, learn addresses from the processes, and wait on state (ADR 0061)

**Rule.** CIP l.1171: "Exercise rotation, recovery and realistic transport behaviour in
addition to fixed-topology simulations." CIP l.712: "A changed endpoint list takes effect at
the chain tip". CIP l.688: an address must be "Refreshable within an epoch".

**Choice.** Tests in `tests/devnet_process.rs` start the built binary
(`env!("CARGO_BIN_EXE_pubsub-node")`). Robustness rules, all enforced by the harness
(section 2.9):

1. **No fixed ports.** Nodes listen on `127.0.0.1:0`; the harness reads the start-up line
   (E8), then submits an endpoint update for that node to the devnet chain. The registry
   path for address resolution and its mid-epoch refresh are thereby exercised on every
   start and every restart.
2. **No sleeps for correctness.** Every wait is `await_until(description, predicate)` over
   the nodes' status watches and notification streams. Real time appears only as a failure
   deadline (30 s) and as the pacing at which the harness advances logical slots while a
   predicate is unmet.
3. **No orphans.** Each child has a pipe on stdin and runs with `--exit-on-stdin-eof`; if
   the test process dies, the pipe closes and the node stops. A `Drop` guard also kills.
4. **Logs are diagnostics only.** Each child's stderr goes to a file in the test's
   temporary directory; on a failed wait the harness prints the last status of every node
   and the tail of every log. No assertion reads a log.
5. **Absence is asserted with a barrier.** "Node X did not receive M" is checked as: publish
   a later marker message, await it on X, and assert M is not among X's notifications up to
   the marker's cursor.

**Rejected.** Reserving ports by binding and closing them in the harness (a race between
close and the child's bind). Running the scenarios only in-process over `InMemoryNetwork`
(they exist there too, in the other areas' plans, but they cannot show a killed process, a
socket, a key file or a config file). Marking the process tests `#[ignore]`: the
constitution wants every commit to pass all tests and tracked reasons for skips; the suite
is sized to stay in the default run (section 4.5).

### E13. Gate agreement across processes is tested with unmodified Table 2 by registering more identities than processes (ADR 0061)

**Rule.** CIP l.235: "*Active* refers to the registry state; offline nodes with active
entries still count." CIP l.279: "all nodes on that topic MUST use the same table and
value." Area A decided the bucket table is code, not configuration (their D8).

**Choice.** One scenario registers 41 identities on a topic (Table 2's first gated band,
`B = 2`) and runs 7 of them. The 34 others have entries with empty endpoint lists, which
CIP l.689 says "MUST be treated exactly as silence". The test asserts soundness, not
coverage: every link any running node reports `active` is between a pair for which
`cip::gate` (area A) holds under the epoch's η, both ends report it, and no running pair
that fails the gate holds a link. Delivery is asserted only inside the connected component
the test computes from the reported links.

**Rejected.** A configuration key overriding the bucket table for tests: it would be a
switch that, set differently on two nodes, makes them "refuse each other" (CIP l.277); the
ghost registrations test the same code path with no such switch.

### E14. One crate; the indexer client is the only feature-gated runtime part (ADR 0060)

**Rule.** Constitution: "Justified dependencies"; already decided: Rust in the existing
crate.

**Choice.**

```toml
[features]
default     = ["indexer"]
experiments = []                      # still gates src/experiments and the experiments binary
indexer     = ["dep:ureq"]            # area B's Koios client

[dependencies]   # additions and changes only
tokio        = { version = "1", features = ["macros", "rt-multi-thread", "sync", "time", "signal", "net", "io-util"] }
serde_json   = "1"                    # was optional (E5)
ed25519-dalek = "2"                   # area A
blake2       = "0.10"                 # area A
minicbor     = { version = "0.25", features = ["std"] }   # areas A, B, C, D
bech32       = "0.11"                 # area A
hex          = "0.4"                  # areas A, B, E
ureq         = { version = "2", optional = true, default-features = false, features = ["tls", "json"] }   # area B

[dev-dependencies]
tokio        = { version = "1", features = ["process"] }  # process tests only (resolver 2 keeps it out of normal builds)
```

The CIP modules, the transport, recovery, the runtime and the devnet are always compiled,
so `cargo test` with default features covers them (which is what CI runs). `indexer` is on
by default because "pointed at a public testnet later by changing configuration only" must
hold for the binary people actually build; with `--no-default-features`,
`chain.source = "koios"` is a configuration error that says so.

**Rejected.** A workspace with a separate `pubsub-noded` crate: already decided against. A
`node` feature around the whole runtime: the default `cargo test` would stop covering it
unless the feature were default, at which point it gates nothing. `tokio`'s `process`
feature in normal dependencies: `devnet up` uses `std::process` on a blocking thread.

### E15. Version 1 builds no transactions for a Cardano network (ADR 0060)

**Rule.** CIP l.532: a registration transaction must "carry a signature by the node identity
key … over LP(`pubsub/register/v1`) ‖ LP(*id*) ‖ LP(*op*)". CIP l.519: the operator
credential is "never used by the running node". Binding constraint 4: the contracts cannot
be compiled here.

**Choice.** `pubsub-node key registration-proof --key K --operator <28-byte hash hex>`
prints the 64-byte proof (area A's `cip::registration::sign_proof`), which is the only part
of a registration that needs the node's secret. Building, balancing, signing and submitting
the registration transaction is operator tooling outside this crate; it cannot be written
before the validators of section 7 exist. On the devnet the same proof is produced by
`devnet tx register-node`.

**Rejected.** A transaction builder against the scaffold validators: the scaffold cannot be
compiled (so there is no script hash to pay to) and does not enforce what section 7 lists,
so a builder would target scripts that must change.

---

## 2. Exact Rust

### 2.1 Module and file layout

Only this area's files are listed in full; the other areas' trees are in their documents and
do not overlap with these paths.

```
src/main.rs                 CHG  parse `Cli`, build the runtime, dispatch; no logic
src/cli/mod.rs              NEW  Cli, Command, exit codes, `pub fn run(cli) -> ExitCode`
src/cli/prototype.rs        NEW  the present main.rs body, moved: PrototypeArgs (= Args), FlagError,
                                 validate_flag_combinations, build_strategies, their tests
src/cli/run.rs              NEW  `run`: load config, runtime::start, wait for a stop reason
src/cli/key.rs              NEW  `key generate | show | registration-proof`
src/cli/devnet.rs           NEW  `devnet init | up | tx | tick | show`
src/cli/ctl.rs              NEW  `ctl …` over control::client
src/config/mod.rs           NEW  NodeConfig and its parts; load(path)
src/config/raw.rs           NEW  serde structs mirroring the file, deny_unknown_fields
src/config/validate.rs      NEW  raw -> NodeConfig; ConfigError additions
src/runtime/mod.rs          NEW  start(), RunningNode, StopReason
src/runtime/hub.rs          NEW  NotificationHub (implements area D's NotificationSink)
src/runtime/signals.rs      NEW  SIGINT/SIGTERM, stdin end-of-input
src/state/publish.rs        NEW  handle_publish_local, handle_publish_signed, PublishOutcome, PublishRejection
src/state/status.rs         NEW  CoreStatus and NodeState::status()
src/control/mod.rs          NEW  protocol types (Request, Response, StreamEvent, ErrorCode), PROTOCOL = 1
src/control/codec.rs        NEW  line framing, hex helpers, AppNotification -> StreamEvent
src/control/server.rs       NEW  listener and per-connection task
src/control/client.rs       NEW  ControlClient (used by ctl and by the process tests)
src/devnet/mod.rs           NEW  DevnetSpec, init(), Manifest (devnet.toml)
src/devnet/tx.rs            NEW  transaction builders with the checks of section 7
src/devnet/ledger.rs        NEW  DevnetLedger: current outputs of the three scripts, by entry key
src/devnet/log_clock.rs     NEW  LogClock (WallClock driven by chain.log)
src/devnet/supervisor.rs    NEW  `devnet up`
tests/common/procnet.rs     NEW  process harness (section 2.9)
tests/devnet_process.rs     NEW  the process scenarios
tests/control_interface.rs  NEW  server and client in one process over InMemoryNetwork + MemoryChain
tests/cli_commands.rs       NEW  key and devnet commands through the binary
tests/fixtures/config/*.toml        NEW  golden configuration files
tests/fixtures/control/*.jsonl      NEW  golden protocol lines
docs/decisions/0060-node-runtime-commands-configuration-local-interface.md   NEW
docs/decisions/0061-local-devnet-and-process-tests.md                        NEW
docs/running-a-devnet.md, docs/configuration.md, docs/local-interface.md,
docs/contract-requirements.md, docs/cip-feedback.md                          NEW (pubsub-node/docs, writable)
```

`src/cli` is declared from `src/lib.rs` as `pub mod cli;` so `tests/cli_commands.rs` can
also call command functions in-process where a child process adds nothing.

### 2.2 Commands

```rust
// src/cli/mod.rs
#[derive(clap::Parser)]
#[command(name = "pubsub-node", version, about)]
pub struct Cli { #[command(subcommand)] pub command: Command }

#[derive(clap::Subcommand)]
pub enum Command {
    /// Run the reference node.
    Run(RunArgs),
    /// Node and publisher key files.
    #[command(subcommand)] Key(KeyCommand),
    /// A local multi-process network on a file-backed chain.
    #[command(subcommand)] Devnet(DevnetCommand),
    /// Talk to a running node's local interface.
    Ctl(CtlArgs),
    /// The single-process prototype (in-memory network, mock signing).
    Prototype(Box<prototype::PrototypeArgs>),
}

pub const EXIT_OK: u8 = 0;
pub const EXIT_FAILURE: u8 = 1;        // runtime failure, including a stopped event loop
pub const EXIT_USAGE: u8 = 2;          // flags, configuration, key files
pub const EXIT_REFUSED: u8 = 3;        // ctl: the node answered ok=false
pub const EXIT_TIMEOUT: u8 = 4;        // ctl wait / ctl publish --retry: deadline passed

#[derive(clap::Args)]
pub struct RunArgs {
    #[arg(long)] pub config: PathBuf,
    /// Overrides [log].level.
    #[arg(long)] pub log_level: Option<tracing::Level>,
    /// Overrides [log].format.
    #[arg(long)] pub log_format: Option<LogFormat>,
    /// Shut down gracefully when standard input reaches end of input.
    #[arg(long)] pub exit_on_stdin_eof: bool,
}

#[derive(clap::Subcommand)]
pub enum KeyCommand {
    /// Create a new secret key file (refuses to overwrite) and print the public key.
    Generate { #[arg(long)] out: PathBuf, #[arg(long)] public_out: Option<PathBuf> },
    /// Print the public key of a secret key file: Bech32 (`pubsub1…`) and hex.
    Show { #[arg(long)] key: PathBuf },
    /// Print the registration proof binding this key to an operator credential (128 hex characters).
    RegistrationProof { #[arg(long)] key: PathBuf, #[arg(long, value_parser = parse_hash28)] operator: [u8; 28] },
}

#[derive(clap::Subcommand)]
pub enum DevnetCommand {
    Init(DevnetInitArgs),
    /// Start every node of the devnet (or `--only`) and wait; Ctrl-C stops them gracefully.
    Up { #[arg(long)] dir: PathBuf, #[arg(long, value_delimiter = ',')] only: Vec<usize> },
    /// Append one registry transaction.
    Tx { #[arg(long)] dir: PathBuf, #[command(subcommand)] op: DevnetTxCommand },
    /// Advance a chain-log clock by `slots`.
    Tick { #[arg(long)] dir: PathBuf, #[arg(long)] slots: u64 },
    /// Print the manifest and the current registry view.
    Show { #[arg(long)] dir: PathBuf, #[arg(long)] json: bool },
}

#[derive(clap::Args)]
pub struct DevnetInitArgs {
    #[arg(long)] pub dir: PathBuf,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=64))] pub nodes: u16,
    /// `alias` or `alias:open` or `alias:restricted`; repeatable. Default: one open topic `t0`.
    #[arg(long = "topic")] pub topics: Vec<TopicSpec>,
    /// `alias=<node index>`: on restricted topic `alias`, authorise a fresh publisher key held by that node. Repeatable.
    #[arg(long = "publisher")] pub publishers: Vec<PublisherSpec>,
    /// Extra registered identities with no process and no endpoint (E13).
    #[arg(long, default_value_t = 0)] pub ghosts: u16,
    #[arg(long, default_value = "system")] pub clock: DevnetClockKind,     // system | chain-log
    #[arg(long, default_value_t = 1000)] pub slot_ms: u64,                  // system clock only
    #[arg(long, default_value_t = 30)] pub epoch_slots: u64,
    #[arg(long, default_value_t = 2)] pub retention: u64,
    #[arg(long, default_value_t = 10)] pub pick_count: usize,
    #[arg(long, default_value_t = 24)] pub admission_budget: usize,
    /// First TCP port; node i listens on base + i. 0 = every node binds an ephemeral port
    /// and its endpoint is registered after start (`devnet up` does this itself).
    #[arg(long, default_value_t = 4100)] pub base_port: u16,
    /// Derive every key from this value (repeatable runs). Without it keys come from the operating system.
    #[arg(long)] pub seed: Option<u64>,
}

#[derive(clap::Subcommand)]
pub enum DevnetTxCommand {
    RegisterNode { #[arg(long)] key: PathBuf, #[arg(long, value_delimiter = ',')] topics: Vec<String>, #[arg(long)] endpoint: Vec<String> },
    UpdateNode   { #[arg(long)] node: String, #[arg(long, value_delimiter = ',')] topics: Option<Vec<String>>, #[arg(long)] endpoint: Option<Vec<String>> },
    RetireNode   { #[arg(long)] node: String },
    CreateTopic  { #[arg(long)] alias: String, #[arg(long)] policy: PolicyKind, #[arg(long)] publisher: Vec<String>, #[arg(long, default_value_t = 2)] retention: u64 },
    SetPolicy    { #[arg(long)] topic: String, #[arg(long)] policy: PolicyKind, #[arg(long)] publisher: Vec<String> },
    AnnounceEnd  { #[arg(long)] topic: String, #[arg(long)] at_epoch: u64 },
    CancelEnd    { #[arg(long)] topic: String },
}
// `--node` takes a manifest index, a Bech32 identity or 64 hex characters; `--topic`/`--topics` take a
// manifest alias or 64 hex characters; `--publisher` takes 64 hex characters or a Bech32 key;
// `--endpoint` is `host:port` (IPv4, bracketed IPv6, or a name).

#[derive(clap::Args)]
pub struct CtlArgs {
    /// `unix:<path>` or `tcp:<addr>`; or take it from a node configuration file.
    #[arg(long, conflicts_with = "config")] pub socket: Option<String>,
    #[arg(long)] pub config: Option<PathBuf>,
    #[command(subcommand)] pub op: CtlCommand,
}
#[derive(clap::Subcommand)]
pub enum CtlCommand {
    /// One status object as JSON; `--watch` prints one per change until interrupted.
    Status { #[arg(long)] watch: bool },
    /// Block until the node is in `phase` (default `running`); exit 4 on timeout.
    Wait { #[arg(long, default_value = "running")] phase: String, #[arg(long, default_value_t = 30_000)] timeout_ms: u64 },
    /// Publish bytes; prints `{"sequence":…,"hash":…,"forwarded_to":…}`.
    Publish { #[arg(long)] topic: String, #[command(flatten)] payload: PayloadArg, #[arg(long)] publisher: Option<String>,
              /// Retry while the node answers `catch_up_pending` or `not_participating`, up to this long.
              #[arg(long, default_value_t = 0)] retry_ms: u64 },
    /// Publish an already signed message (CIP CBOR, hex).
    PublishSigned { #[arg(long)] message_hex: String },
    /// Print one JSON line per notification until interrupted.
    Subscribe { #[arg(long, value_delimiter = ',')] topics: Vec<String>, #[arg(long, default_value_t = 0)] after: u64 },
    Gaps { #[arg(long)] topic: String, #[arg(long)] publisher: String },
    Shutdown,
}
// PayloadArg: exactly one of --text <utf8>, --hex <hex>, --file <path>.
```

`pubsub-node prototype …` accepts exactly the flags of today's `Args`
(`src/main.rs:18-120`) and runs today's `main` body, with one correction: on Ctrl-C it calls
`node.shutdown().await` instead of `drop(node)`.

Key commands use area A's functions only: `Ed25519Signer::generate`,
`crypto::keyfile::{write_new_secret, write_public, read_secret}`,
`cip::registration::sign_proof`, `PublicKey::to_bech32`. `key generate` prints
`pubsub1…` on the first stdout line and the 64-character hex on the second; `key show`
prints the same two lines.

`main`:

```rust
fn main() -> std::process::ExitCode {
    let cli = <pubsub_node::cli::Cli as clap::Parser>::parse();
    std::process::ExitCode::from(pubsub_node::cli::run(cli))
}
```

`cli::run` builds the tokio runtime itself: multi-thread with `node.worker_threads` workers
for `run` and `prototype`, current-thread for `ctl`, `devnet`, `key`.

### 2.3 Configuration

File format (every key shown; optional keys are marked):

```toml
[node]
key_file       = "node.sk"          # secret key file (area A: Bech32 `pubsub_sk…`, mode 0600)
data_dir       = "data"             # created with mode 0700 if absent
worker_threads = 2                  # optional; default: available parallelism

[deployment]
parameter_script_hash = "…56 hex…"            # CIP l.641: the one supplied value
parameter_token       = "<policy 56 hex>.<name hex>"   # required for source = "koios"; optional on the devnet
network_magic         = 2                     # required for source = "koios" (1 preprod, 2 preview); forbidden for "devnet"

[chain]
source          = "devnet"          # "devnet" | "koios"
devnet_dir      = "../chain"        # devnet only
devnet_clock    = "system"          # devnet only: "system" | "chain-log" (E11); default "system"
indexer_url     = "https://…"       # koios only
indexer_token_env = "KOIOS_TOKEN"   # koios only, optional: NAME of an environment variable holding the bearer token
poll_interval_ms = 200              # optional; default 200 (devnet), 5000 (koios)

[epoch]                              # optional table
degraded_policy       = "hold"      # "hold" | "stop"; default "hold" (area B, D10)
redial_interval_slots = 30          # default 30

[transport]
listen                  = "127.0.0.1:4100"   # port 0 = ephemeral
allow_private_addresses = false     # default false; devnet files set true
[transport.limits]                   # optional; keys are area C's TransportLimits field names,
                                     # durations with an `_ms` suffix, (burst, rate) pairs as two-element arrays

[profile]                            # all seven required; no defaults (E4)
pick_count           = 10
admission_budget     = 24
adversarial_fraction = "1/5"
failure_target       = "1/10000"
honest_downtime      = "0/1"
adversary_identities = "all"        # "all" or a non-negative integer
confirmation_depth   = 0            # blocks

[control]                            # optional table
listen              = "unix:data/control.sock"   # default "unix:<data_dir>/control.sock"
notification_buffer = 4096          # 16 ..= 1_048_576

[[publisher]]                        # optional, repeatable: extra keys this node signs with on request
key_file = "publisher-p0.sk"

[recovery]                           # optional; keys are area D's RecoveryConfig field names;
persistence = "off"                  # "off" | "tracker-only" | "tracker-and-bodies"

[log]                                # optional table
level  = "info"                     # trace | debug | info | warn | error
format = "text"                     # "text" | "json"
```

Relative paths are resolved against the directory of the configuration file.

```rust
// src/config/mod.rs
#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub node: NodeSection,
    pub deployment: DeploymentSection,
    pub chain: ChainSection,
    pub epoch: EpochSection,
    pub transport: TransportSection,
    pub profile: ProfileSection,
    pub control: ControlSection,
    pub publishers: Vec<PathBuf>,
    pub recovery: crate::recovery::RecoveryConfig,          // area D; validated with its own validate()
    pub log: LogSection,
}

#[derive(Clone, Debug)]
pub struct NodeSection { pub key_file: PathBuf, pub data_dir: PathBuf, pub worker_threads: Option<std::num::NonZeroUsize> }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentSection {
    pub parameter_script_hash: [u8; 28],
    pub parameter_token: Option<([u8; 28], Vec<u8>)>,       // asset name 0..=32 bytes
    pub network_magic: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainSection {
    Devnet { dir: PathBuf, clock: DevnetClockKind, poll_interval: Duration },
    Koios  { url: String, token_env: Option<String>, poll_interval: Duration },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum DevnetClockKind { System, ChainLog }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochSection { pub degraded_policy: crate::epoch::DegradedPolicy, pub redial_interval_slots: u64 }

#[derive(Clone, Debug)]
pub struct TransportSection { pub listen: std::net::SocketAddr, pub allow_private_addresses: bool,
                              pub limits: crate::network::tcp::TransportLimits }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ratio { pub numerator: u64, pub denominator: u64 }     // reduced; denominator >= 1; numerator <= denominator
impl std::str::FromStr for Ratio { /* "n/d" */ }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdversaryIdentities { All, Count(u64) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileSection {
    pub pick_count: usize,                 // >= 1
    pub admission_budget: usize,
    pub adversarial_fraction: Ratio,       // < 1
    pub failure_target: Ratio,             // > 0
    pub honest_downtime: Ratio,            // < 1
    pub adversary_identities: AdversaryIdentities,
    pub confirmation_depth: u64,
}
impl ProfileSection { #[must_use] pub fn digest(&self) -> [u8; 32]; }   // E4

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlAddr { Unix(PathBuf), Tcp(std::net::SocketAddr) }       // Tcp must be loopback
impl std::str::FromStr for ControlAddr { /* "unix:<path>" | "tcp:<addr>" */ }

#[derive(Clone, Debug)]
pub struct ControlSection { pub listen: ControlAddr, pub notification_buffer: usize }

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum LogFormat { Text, Json }
#[derive(Clone, Copy, Debug)]
pub struct LogSection { pub level: tracing::Level, pub format: LogFormat }

/// Read, parse and validate. The only function in the crate that reads a configuration file.
pub fn load(path: &Path) -> Result<NodeConfig, ConfigError>;
/// Parse and validate text; `base` resolves relative paths. Used by tests and by `devnet init` to check what it wrote.
pub fn parse(text: &str, base: &Path) -> Result<NodeConfig, ConfigError>;
```

`ConfigError` (`src/error.rs:9-49`) gains:

```rust
#[error("{key}: {reason}")]
Invalid { key: &'static str, reason: String },
#[error("{key} is required when chain.source = \"{source_kind}\"")]
MissingFor { key: &'static str, source_kind: &'static str },
#[error("{key} is not allowed when chain.source = \"{source_kind}\"")]
NotAllowedFor { key: &'static str, source_kind: &'static str },
#[error("this build has no indexer support; rebuild with the `indexer` feature to use chain.source = \"koios\"")]
IndexerNotBuilt,
```

Validation rules beyond types: `chain.devnet_clock = "chain-log"` only with
`source = "devnet"`; `control.listen` of kind `tcp` must be a loopback address;
`transport.listen` may be any address; `profile.pick_count >= 1`; `recovery` passes
`RecoveryConfig::validate`. An unknown key anywhere is `ConfigError::Parse` (serde's
unknown-field message names the key).

Mapping to the names the other areas assumed, for the synthesis:

| This file | Area and its assumed name |
| --- | --- |
| `deployment.parameter_script_hash`, `.parameter_token`, `.network_magic` | B: `chain.parameter_script_hash`, `chain.parameter_token`, `chain.network_magic` |
| `chain.source`, `chain.devnet_dir`, `chain.indexer_url`, `chain.poll_interval_ms` | B: same names |
| `chain.indexer_token_env` | B: `chain.indexer_token` (the token itself); changed so the secret stays out of the file |
| `profile.confirmation_depth` | B: `chain.confirmation_depth` with defaults 30 / 0; here required and part of the digest |
| `epoch.*`, `transport.*`, `recovery.*` | B, C, D: same names |
| `profile.pick_count`, `profile.admission_budget` | A: `CipStrategyParams.pick_count`, `.admission_budget` |

The deployment table is separate from `[chain]` because the deployment identity is consumed
by A (profile), C (session binding) and D (persistence) as well as B.

### 2.4 Core and `Node` additions

```rust
// src/event.rs — two new variants (the enum is #[non_exhaustive], l.24)
/// The local application asks the node to sign and publish `payload` on `topic`.
/// `publisher: None` means the node identity key.
PublishLocal {
    request_id: u64,
    topic: TopicId,
    publisher: Option<PublicKey>,
    payload: std::sync::Arc<[u8]>,
    timestamp: Timestamp,                 // read by the shell
},
/// The local application submits an already signed message; as `Publish`, with a reported outcome.
PublishSigned { request_id: u64, message: SignedMessage },

// src/state.rs — one new Effect variant
/// The verdict on a `PublishLocal` / `PublishSigned` request. Always the last effect of its batch.
PublishOutcome { request_id: u64, outcome: PublishOutcome },
```

```rust
// src/state/publish.rs
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Accepted {
        sequence: u64,
        hash: MessageHash,
        /// Number of peers the message was handed to at acceptance (0 is legal: it stays cached).
        forwarded_to: u32,
    },
    /// The node already held exactly this message; nothing was sent again.
    Duplicate { sequence: u64, hash: MessageHash },
    Rejected(PublishRejection),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishRejection {
    /// The node runs the prototype profile, which has no opaque payload signing path.
    UnsupportedProfile,
    /// No epoch is installed (starting, stopped by degraded mode, or own entry not in the snapshot).
    NotParticipating,
    PayloadTooLarge { len: usize, max: usize },
    /// `publisher` names a key the node holds no secret for.
    NoLocalKey,
    /// A message check failed; the string is the drop cause the receive path uses
    /// (`topic_not_subscribed`, `topic_not_registered`, `publisher_not_authorized`, area A's revocation cause).
    Check(&'static str),
    /// Area D's cursor cannot yet give a sequence number (R17).
    Blocked(crate::recovery::PublishBlocked),
    InvalidSignature,
    /// A third distinct content for a (topic, publisher, sequence) the node already holds two of.
    SequenceConflict,
    /// The event loop has stopped; the request was not processed.
    NodeStopped,
}

impl PublishRejection { #[must_use] pub fn code(&self) -> &'static str; }   // the wire `code` of 2.6

pub(crate) fn handle_publish_local(
    state: &mut NodeState, request_id: u64, topic: TopicId, publisher: Option<PublicKey>,
    payload: std::sync::Arc<[u8]>, timestamp: Timestamp,
) -> Vec<Effect>;
pub(crate) fn handle_publish_signed(state: &mut NodeState, request_id: u64, message: SignedMessage) -> Vec<Effect>;
```

`NodeState` gains one field and one builder (both inert in the prototype profile):

```rust
/// Extra signing keys for node-signed publications, by public key. The identity signer
/// (`signer`, already a field) is always usable and is not repeated here.
local_signers: BTreeMap<PublicKey, Arc<dyn Signer>>,          // empty from NodeState::new

pub(crate) fn with_local_signers(mut self, signers: Vec<Arc<dyn Signer>>) -> Self;
```

**`handle_publish_local`, in order.** Any step that fails returns exactly
`vec![Effect::PublishOutcome { request_id, outcome: Rejected(..) }]` and changes no state.

1. `state.profile` is not `Profile::Cip(_)` → `UnsupportedProfile`.
2. `state.epoch_context()` is `None` (area B) → `NotParticipating`.
3. `payload.len() > cip::message::MAX_PAYLOAD_LEN` (area A, 65,536) → `PayloadTooLarge`.
4. `key = publisher.unwrap_or(state.signer.public_key())`; the signer is `state.signer` if
   its key equals `key`, else `state.local_signers[key]`, else → `NoLocalKey`.
5. Build `plain = PlainMessage { topic, publisher_id: key.into(), parent_hash: None,
   sequence: 0, timestamp, payload: MessagePayload::Opaque(payload) }` and call the existing
   `validate_dissemination(state, &plain)` (`src/state.rs:878`, which reads only topic and
   publisher, extended by area A with the revocation step). `Some(cause)` → `Check(cause)`.
   This is CIP l.448-450 steps 1–3 applied before a sequence number is consumed.
6. `state.next_publication(&StreamKey { topic, publisher })` (area D) → `Err(b)` →
   `Blocked(b)`.
7. Set `plain.sequence` and `plain.parent_hash` from step 6;
   `signed = state.profile.sign_message(&*signer, plain)`; `None` cannot occur after steps
   1 and 4 and is mapped to `Check("unsignable")`.
8. `hash = state.profile.message_hash(&signed.plain)`.
9. `effects = handle_publish(state, signed)` (`src/state.rs:984`, unchanged). With recovery
   on (always, in the CIP profile) this goes through area D's acceptance point, which emits
   `Persist(PublisherCursor)` first, then `Notify(Delivered { origin: Local, .. })`, then
   one `Send` per target.
10. If `effects` contains `Effect::Notify(AppNotification::Delivered(d))` with
    `d.hash == hash`: push `PublishOutcome { Accepted { sequence, hash, forwarded_to } }`
    where `forwarded_to` counts the `Effect::Send` whose message is that
    `Message::Dissemination`. Otherwise push `Rejected(SequenceConflict)` (the only way a
    freshly numbered, locally signed message is not accepted is area D's two-content cap
    after an own-key equivocation; unreachable when step 6 succeeded, kept total).

**`handle_publish_signed`, in order.**

1. `validate_dissemination(state, &message.plain)` → `Check(cause)`.
2. `state.verifier.verify(publisher key, profile preimage, signature)` fails →
   `InvalidSignature` (a local submission has no link to sever, as at
   `src/state.rs:1006-1007`).
3. `state.cached_message(&hash)` (area D's getter) is `Some` → `Duplicate`.
4. `effects = handle_publish(state, message)`; classify as in step 10 above, with
   `SequenceConflict` when no `Delivered` for the hash is present.

Steps 1–3 repeat checks `handle_publish` performs; the repetition costs one signature
verification per *local* submission and leaves `handle_publish` byte-for-byte as it is,
which is what the prototype invariant needs (section 3.1).

`apply` (`src/state.rs:454-465`) gains two arms calling these handlers.

**Shell (`src/node.rs`).**

```rust
/// Everything a CIP-profile node is built from. Assembled by `runtime::start`; also usable by tests.
pub struct NodeParts<N: Network> {
    pub profile: Profile,                                   // area A
    pub self_id: PeerId,
    pub network: Arc<N>,                                    // area C (TcpNetwork) or InMemoryNetwork
    pub signer: Arc<dyn Signer>,
    pub verifier: Arc<dyn Verifier>,
    pub strategies: NodeStrategies,                         // area A: NodeStrategies::cip(..)
    pub fanout_strategy: Arc<dyn FanoutStrategy>,
    pub epoch: crate::state::EpochConfig,                   // area B
    pub recovery: Option<(RecoveryConfig, Option<RestoredRecovery>)>,   // area D
    pub notifications: Arc<dyn NotificationSink>,           // area D's trait; this area's hub
    pub persistence: Box<dyn RecoveryPersistence>,          // area D
    pub local_signers: Vec<Arc<dyn Signer>>,                // this area
}

impl Node {
    /// Build a snapshot-mode node. Spawns the event loop and the mailbox producer only; the caller
    /// attaches the chain follower and the slot ticker with `spawn_producer`.
    pub async fn from_parts<N: Network>(parts: NodeParts<N>) -> Result<Self, NodeError>;

    /// Sign and publish `payload`; resolves with the core's verdict.
    pub fn publish_local(&self, topic: TopicId, publisher: Option<PublicKey>, payload: Arc<[u8]>)
        -> impl Future<Output = PublishOutcome> + Send + 'static;
    /// Publish an already signed message; resolves with the core's verdict.
    pub fn publish_signed(&self, message: SignedMessage)
        -> impl Future<Output = PublishOutcome> + Send + 'static;

    /// A snapshot of the observable state (section 2.7).
    #[must_use] pub fn status(&self) -> CoreStatus;
    /// A receiver that changes whenever `status()` would return a different value.
    #[must_use] pub fn watch_status(&self) -> tokio::sync::watch::Receiver<Arc<CoreStatus>>;
    /// Resolves when the event loop has stopped by itself (a failed write-ahead write).
    pub fn stopped(&self) -> impl Future<Output = ()> + Send + 'static;
}
```

`Node` gains three fields: `next_request_id: AtomicU64`,
`publish_waiters: Arc<Mutex<BTreeMap<u64, oneshot::Sender<PublishOutcome>>>>`,
`status_tx: watch::Sender<Arc<CoreStatus>>`. `publish_local` allocates an id, registers a
waiter, pushes the event with `Timestamp::now()`, and returns a future that resolves to the
waiter's value or to `Rejected(NodeStopped)` if the sender is dropped. `execute_effect`
(`src/node.rs:480`) gains the arm
`Effect::PublishOutcome { request_id, outcome } => { if let Some(tx) = waiters.remove(&request_id) { let _ = tx.send(outcome); } }`.
The event loop, after each `apply` and while still holding the lock, does
`if status_tx.receiver_count() > 0 { let s = state.status(); status_tx.send_if_modified(|cur| if **cur != s { *cur = Arc::new(s); true } else { false }); }`.
In the prototype constructors nobody subscribes, so the branch is never taken.

`Node::new` keeps its signature and behaviour. `from_parts` subsumes the constructors the
other areas sketched (`new_with_profile` in A, `new_with_chain` in B, the recovery
parameters in D); section 6 lists this as a point to reconcile.

### 2.5 Runtime assembly

```rust
// src/runtime/mod.rs
pub struct RunningNode { /* node, hub, control server task, transport, addresses */ }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason { Signal, StdinClosed, ControlRequest, EventLoopStopped }

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error(transparent)] Config(#[from] ConfigError),
    #[error(transparent)] Key(#[from] crate::crypto::keyfile::KeyFileError),
    #[error("a node is already running on {0}")] AlreadyRunning(String),
    #[error("data directory {path}: {source}")] DataDir { path: PathBuf, #[source] source: std::io::Error },
    #[error(transparent)] Persistence(#[from] crate::recovery::PersistError),
    #[error(transparent)] Chain(#[from] crate::chain::ChainError),
    #[error(transparent)] Transport(#[from] crate::network::tcp::TransportError),
    #[error(transparent)] Strategy(#[from] StrategyConfigError),
    #[error(transparent)] Node(#[from] NodeError),
    #[error("local interface {addr}: {source}")] Control { addr: String, #[source] source: std::io::Error },
}

impl RunningNode {
    #[must_use] pub fn node(&self) -> &Node;
    #[must_use] pub fn control_addr(&self) -> &ControlAddr;       // the bound address (absolute path / real port)
    #[must_use] pub fn listen_addr(&self) -> std::net::SocketAddr;
    /// Resolves with the first reason to stop.
    pub async fn wait(&mut self, exit_on_stdin_eof: bool) -> StopReason;
    /// Terminated notices, transport flush, final persistence, socket removal.
    pub async fn shutdown(self);
}

pub async fn start(config: NodeConfig) -> Result<RunningNode, RuntimeError>;
```

`start`, in order (each step's failure is the named `RuntimeError`; exit code 1 unless it is
`Config`/`Key`, which are 2):

1. `signer = keyfile::read_secret(&config.node.key_file)`; `self_id` from its public key;
   read each `[[publisher]]` key file the same way.
2. Create `data_dir` (mode `0700` on Unix). Single-instance check (E9).
3. `deployment = DeploymentId::from_script_hash(config.deployment.parameter_script_hash)`.
4. Recovery persistence: `PersistenceMode::Off` → `NoPersistence`, `restored = None`;
   otherwise `FilePersistence::open(data_dir/recovery, deployment)`.
   `recovery.delivery_record` is forced to `NotificationsOnly` (area D asks for this).
5. Chain source and clock:
   - devnet, `system`: `wall = Arc::new(SystemClock)`; `DevnetChain::open(dir, wall.clone())`.
   - devnet, `chain-log`: `wall = Arc::new(LogClock::open(dir)?)`; `DevnetChain::open(dir, wall.clone())`.
   - koios: `KoiosClient::new(url, token from the named environment variable, network_magic)`; `wall = SystemClock`.
   `anchor = source.clock_anchor()?` (retried by the follower later if the indexer is down:
   a Koios source that cannot answer at start is not fatal; the follower loop obtains the
   anchor on its first successful poll and the node stays in phase `idle` meanwhile).
6. `book = AddressBook::default()`;
   `network = TcpNetwork::bind(TcpConfig { listen, allow_private_addresses, limits }, deployment, signer.clone(), Arc::new(Ed25519Verifier), Arc::new(book.clone()))`.
7. `hub = Arc::new(NotificationHub::new(config.control.notification_buffer))`.
8. `strategies = NodeStrategies::cip(CipStrategyParams { self_id, pick_count, admission_budget, selection_secret: signer.selection_secret() })`.
9. `node = Node::from_parts(NodeParts { profile: Profile::Cip(CipProfile { deployment }), …, epoch: EpochConfig { deployment, degraded_policy, redial_interval_slots }, recovery: Some((config.recovery, restored)), notifications: hub.clone(), persistence, local_signers })`.
10. `node.spawn_producer(|q| slot_ticker(q, SlotClock::new(anchor), wall.clone()))` and
    `node.spawn_producer(|q| follower_loop(q, FollowerCore::new(FollowerConfig { deployment: …, confirmation_depth, poll_interval, prepare_ahead: 1 }, rules), source, nonces, SlotClock::new(anchor), wall, book))`.
11. Bind the local interface; spawn `control::server::serve`.
12. Print the start-up line (E8) and flush stdout.

`shutdown`: stop accepting local-interface connections; `node.shutdown().await` (area C's
`flush_and_close` runs inside it); remove the socket file. `EventLoopStopped` (area D's
failed cursor write) skips the `Terminated` notices because the loop that would emit them
is gone; the process exits with code 1.

```rust
// src/runtime/hub.rs
pub struct NotificationHub { /* Mutex<Ring>, watch::Sender<u64>, session: [u8; 8] */ }
impl NotificationHub {
    #[must_use] pub fn new(capacity: usize) -> Self;
    #[must_use] pub fn session(&self) -> [u8; 8];                 // random per process
    #[must_use] pub fn latest_cursor(&self) -> u64;               // 0 before the first notification
    /// Entries with cursor > `after`, oldest first, at most `max`; and how many older ones were evicted unseen.
    #[must_use] pub fn read_after(&self, after: u64, max: usize) -> (Vec<(u64, Arc<AppNotification>)>, u64);
    #[must_use] pub fn wake(&self) -> tokio::sync::watch::Receiver<u64>;
    /// Topics for which a `CatchUpCompleted` has been seen in this process.
    #[must_use] pub fn caught_up(&self) -> BTreeSet<TopicId>;
}
impl NotificationSink for NotificationHub { fn notify(&self, notification: AppNotification); }
```

### 2.6 The local interface, protocol 1

**Framing.** UTF-8 JSON objects, one per line, `\n`-terminated, in both directions. A
request line longer than `MAX_REQUEST_LINE = 140_000` bytes (a 65,536-byte payload in hex
plus the envelope) closes the connection after an error response. A connection handles
requests one at a time, in order. After a successful `subscribe` or `watch_status` the
server only writes; anything further the client sends is ignored, and the stream ends when
the client closes. At most 64 connections; a 65th is answered `busy` and closed.

**Responses.** `{"ok":true, …}` or `{"ok":false,"code":"<code>","message":"<text>"}`. If the
request carried `"id"` (any JSON value), the response repeats it.

**Requests.**

| `cmd` | Request fields | Success fields |
| --- | --- | --- |
| `hello` | — | `protocol` (1), `version` (crate version), `node_id` (hex), `node_id_bech32`, `session` (16 hex), `profile_digest` (hex), `cursor` (latest notification cursor) |
| `status` | — | `status` (object, section 2.7) |
| `watch_status` | — | `ok` only; then `{"event":"status","status":{…}}` immediately and on every change |
| `publish` | `topic` (hex64), `payload_hex`, optional `publisher` (hex64) | `sequence`, `hash`, `forwarded_to`, `duplicate` (false) |
| `publish_signed` | `message_hex` (the CIP message CBOR, CIP l.426-436, area A's `cip::message::decode_cbor`) | `sequence`, `hash`, `forwarded_to`, `duplicate` |
| `subscribe` | optional `topics` (array of hex64; absent or empty = all), optional `after` (cursor, default = latest, i.e. only new) | `ok`, `cursor` (the position the stream starts after); then stream events |
| `gaps` | `topic`, `publisher` | `gaps`: array of `{"first","last","declared","unrecoverable"}` (area D's `GapEntry`; `unrecoverable` is a reason string or null) |
| `equivocation` | `topic`, `publisher`, `sequence` | `evidence`: null or `{"first_hex","second_hex"}` (the two signed messages, CIP CBOR) |
| `shutdown` | — | `ok`; the node then stops gracefully |

**Error codes.** `bad_request` (not JSON, missing or malformed field), `unknown_command`,
`busy`, `payload_too_large`, `unsupported_profile`, `not_participating`, `no_local_key`,
`topic_not_subscribed`, `topic_not_registered`, `publisher_not_authorized`, the revocation
cause area A defines (proposed `publisher_revoked`), `catch_up_pending`,
`own_equivocation`, `sequence_exhausted`, `invalid_signature`, `sequence_conflict`,
`node_stopped`, `internal`. `PublishRejection::code` produces exactly these. The retryable
ones are `not_participating`, `catch_up_pending` and `busy`.

**Stream events** (after `subscribe`). Every event carries `"cursor": n`.

```json
{"event":"message","cursor":17,"topic":"<hex64>","publisher":"<hex64>","sequence":3,
 "parent":"<hex64, 64 zeros if first>","timestamp_ms":1796342400123,"payload_hex":"…","hash":"<hex64>",
 "origin":"local","from":null,"source":"publish","late":false,"conflicts_with":null,"first_epoch":12}
{"event":"gap_detected","cursor":18,"topic":"…","publisher":"…","first":4,"last":6}
{"event":"gap_updated","cursor":19,"topic":"…","publisher":"…","before":[4,6],"after":[[5,5]],"chain":"verified"}
{"event":"gap_unrecoverable","cursor":20,"topic":"…","publisher":"…","first":5,"last":5,"reason":"no_peer_had_it","final":false}
{"event":"chain_conflict","cursor":21,"topic":"…","publisher":"…","sequence":7,"message":"<hex64>","parent_claimed":"<hex64>|null","predecessors":["<hex64>"]}
{"event":"equivocation","cursor":22,"topic":"…","publisher":"…","sequence":7,"first":"<hex64>","second":"<hex64>"}
{"event":"catch_up_completed","cursor":23,"topic":"…","epoch":12,"asked":3,"answered":2}
{"event":"lagged","missed":120}
```

`origin` is `"local"` or `"peer"` (then `from` is the forwarding peer's key, hex);
`source` is `publish | dissemination | catch_up | recovery`; `chain` is
`verified | incomplete | conflict`; `reason` is the snake-case name of area D's
`UnrecoverableReason`. These are a field-for-field rendering of area D's
`AppNotification` (their 2.2). A notification whose topic is not in the subscriber's filter
is skipped but still consumes its cursor. An `AppNotification` variant this version does not
know (the enum is `#[non_exhaustive]`) is rendered `{"event":"unknown","cursor":n}`.

This closes N-001: a local publication appears on the stream with `"origin":"local"`.

```rust
// src/control/mod.rs
pub const PROTOCOL: u32 = 1;
pub const MAX_REQUEST_LINE: usize = 140_000;
pub const MAX_CONNECTIONS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Hello,
    Status,
    WatchStatus,
    Publish { topic: Hex32, payload_hex: HexBytes, #[serde(default)] publisher: Option<Hex32> },
    PublishSigned { message_hex: HexBytes },
    Subscribe { #[serde(default)] topics: Vec<Hex32>, #[serde(default)] after: Option<u64> },
    Gaps { topic: Hex32, publisher: Hex32 },
    Equivocation { topic: Hex32, publisher: Hex32, sequence: u64 },
    Shutdown,
}
// The optional "id" is read from the raw JSON object before `Request` is deserialised and is not part of it.

pub struct Hex32(pub [u8; 32]);        // serde: 64 lowercase or uppercase hex characters in, lowercase out
pub struct HexBytes(pub Vec<u8>);      // serde: even-length hex

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StreamEvent { Status { status: NodeStatus }, Message { /* fields above */ }, GapDetected { .. }, GapUpdated { .. },
                       GapUnrecoverable { .. }, ChainConflict { .. }, Equivocation { .. }, CatchUpCompleted { .. },
                       Lagged { missed: u64 }, Unknown { cursor: u64 } }

// src/control/client.rs
pub struct ControlClient { /* buffered stream */ }
impl ControlClient {
    pub async fn connect(addr: &ControlAddr) -> std::io::Result<Self>;
    pub async fn hello(&mut self) -> Result<Hello, ClientError>;
    pub async fn status(&mut self) -> Result<NodeStatus, ClientError>;
    pub async fn publish(&mut self, topic: [u8; 32], payload: &[u8], publisher: Option<[u8; 32]>) -> Result<Published, ClientError>;
    pub async fn publish_signed(&mut self, message_cbor: &[u8]) -> Result<Published, ClientError>;
    pub async fn gaps(&mut self, topic: [u8; 32], publisher: [u8; 32]) -> Result<Vec<GapView>, ClientError>;
    pub async fn shutdown(&mut self) -> Result<(), ClientError>;
    /// Consumes the client: the connection becomes a stream.
    pub async fn subscribe(self, topics: &[[u8; 32]], after: Option<u64>) -> Result<EventStream, ClientError>;
    pub async fn watch_status(self) -> Result<StatusStream, ClientError>;
}
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("i/o: {0}")] Io(#[from] std::io::Error),
    #[error("the node refused the request: {code}: {message}")] Refused { code: String, message: String },
    #[error("malformed response: {0}")] Protocol(String),
}
```

### 2.7 Status

```rust
// src/state/status.rs
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CoreStatus {
    pub node_id: String,                       // hex
    /// "idle" | "running" | "overrun" | "stopped"   (area B's EpochPhase)
    pub phase: String,
    pub epoch: Option<EpochView>,              // None while idle
    pub now_slot: u64,
    /// "healthy" | "unavailable" | "deep_rollback" | "parameter_unreadable" | "schedule_inconsistent" | null
    pub chain: Option<String>,
    pub horizon_height: Option<u64>,           // from ChainStatus::Healthy
    /// Whether the node's own entry is active in the current snapshot.
    pub registered: bool,
    pub topics: Vec<TopicStatus>,              // the node's subscriptions, ascending by topic id
    pub recovery: Option<RecoveryView>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpochView { pub index: u64, pub start_slot: u64, pub end_slot: u64, pub eta: String, pub snapshot_digest: String }
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TopicStatus {
    pub topic: String,                         // hex
    pub members: u64,                          // N_T including this node
    pub bucket_count: u64,                     // Table 2 at `members`
    pub policy: String,                        // "open" | "restricted"
    pub retention: u64,
    pub links: Vec<LinkStatus>,                // ascending by peer
    pub admissions_granted: u64,
    /// Publisher keys the snapshot authorises and the confirmed tip revokes; at most 16, ascending.
    pub revoked: Vec<String>,
    pub revoked_total: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LinkStatus { pub peer: String, /* "awaiting_accept" | "active" */ pub state: String }
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecoveryView { pub streams: u64, pub cached_messages: u64, pub cached_bytes: u64,
                          pub declared_gaps: u64, pub outstanding_requests: u64 }

impl NodeState { #[must_use] pub(crate) fn status(&self) -> CoreStatus; }
```

`status()` reads: `epoch_status()` (area B), `subscriptions`, `candidates` (member counts),
`cip::table2::bucket_count` (area A), `registered_topics` (policy, retention), `upstream`
and `downstream` (a link is one entry per peer; in the CIP profile's symmetric links both
maps hold it, `state` is `active` if either half is `Active`, else `awaiting_accept`),
`admitted_counts`, `snapshot_authorises`/`tip_revokes` over the snapshot's policy keys
(restricted) or node keys (open), and `recovery_status()` (area D). `registered` is
`!subscriptions.is_empty() || own key ∈ current.node_keys`.

What the local interface returns as `status` is `NodeStatus`, the core part plus what only
the shell knows:

```rust
// src/control/mod.rs
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NodeStatus {
    #[serde(flatten)] pub core: CoreStatus,
    pub listen: String,                        // the transport's bound address
    pub connected_peers: Vec<String>,          // area C's TcpNetwork::connected_peers(), hex, ascending
    pub caught_up: Vec<String>,                // topics with a completed catch-up round in this process
    pub profile_digest: String,
}
```

The `watch_status` stream re-emits when the core part changes (E8) and, for the shell part,
on a 250 ms comparison tick while a watcher is connected (the transport offers a getter, not
a change signal). Process tests assert on `core.topics[].links`, never on
`connected_peers`, so the tick is not a correctness wait.

### 2.8 Devnet

**Directory written by `devnet init`.**

```
<dir>/devnet.toml                    manifest (below)
<dir>/chain/genesis.toml, chain.log  area B's file chain
<dir>/keys/ghost-<i>.sk, publisher-<alias>.sk
<dir>/node-<i>/node.sk, node.pub, node.toml
<dir>/node-<i>/data/                 created by the node: control.sock, recovery/
<dir>/node-<i>/node.log              written by `devnet up`
```

**Manifest.**

```toml
format        = 1
devnet_id     = "…32 hex…"                    # random, or derived from --seed
clock         = "system"                      # or "chain-log"
slot_ms       = 1000
chain_dir     = "chain"
parameter_script_hash = "…56 hex…"
node_registry_hash    = "…56 hex…"
topic_registry_hash   = "…56 hex…"
operator      = "…56 hex…"                    # the one credential used as every operator, owner and authority
deposit       = 1000000

[[topic]]
alias = "t0"
id    = "…64 hex…"
policy = "open"

[[node]]
index   = 0
id      = "…64 hex…"
bech32  = "pubsub1…"
config  = "node-0/node.toml"
control = "unix:node-0/data/control.sock"
listen  = "127.0.0.1:4100"                    # "127.0.0.1:0" when --base-port 0

[[publisher]]
alias    = "t1"                               # the restricted topic it is authorised on
public   = "…64 hex…"
key_file = "keys/publisher-t1.sk"
held_by  = 0
```

**Derivations (devnet only; none of these is a protocol rule).**

```
script hash "X"  = first 28 bytes of SHA-256( LP("pubsub/devnet/script/v1") ‖ LP(devnet_id) ‖ LP("X") )
                   X ∈ { "parameter", "node-registry", "topic-registry" }
operator         = first 28 bytes of SHA-256( LP("pubsub/devnet/operator/v1") ‖ LP(devnet_id) )
key seed (--seed)= SHA-256( LP("pubsub/devnet/key/v1") ‖ u64be(seed) ‖ LP(role) ‖ u32be(index) )
                   role ∈ { "node", "ghost", "publisher" }
fuel input       = OutRef { tx: SHA-256( LP("pubsub/devnet/fuel/v1") ‖ LP(devnet_id) ‖ u64be(counter) ), index: 0 }
                   counter = number of records already in chain.log
```

`devnet_id` differs between devnets, so two devnets are two deployments (CIP l.639: "Two
deployments … are distinct parameter outputs and never share a topology") and area C's
session binding keeps their nodes apart even on one machine.

**Genesis content,** all appended at the slot the clock reads when `init` runs (`s0`):

1. The parameter output: `ParametersDatum { node_registry, topic_registry, t_epoch:
   epoch_slots, anchor_epoch: 0, anchor_slot: s0 + lead + cutoff_margin + 1, pending: None,
   authority: Authorised(Key(operator)), cutoff_margin: 1, min_notice: lead + cutoff_margin,
   deposit, beacon: Deterministic { seed: devnet_id, lead: 2 } }` (area B's datum, their D1,
   D2, D4). Epoch 0 therefore starts four slots after `init`, with its cutoff at `s0`, so
   every genesis entry is in the first snapshot.
2. One topic entry per `--topic`, each created from a fresh fuel input so that its
   identifier is `cip::topic_id::derive(&fuel)` (CIP l.617-621).
3. One node entry per node and per ghost: `proof = cip::registration::sign_proof(signer,
   &operator)`, `topics` = every topic, `endpoints` = `127.0.0.1:(base_port + i)` for nodes
   (empty for ghosts and when `--base-port 0`), `deposit`, `state: Active`.

Each `node.toml` gets `[deployment] parameter_script_hash`, `[chain] source = "devnet"`,
`devnet_dir = "../chain"`, `devnet_clock`, `poll_interval_ms` (200; 20 with `chain-log`),
`[transport] listen`, `allow_private_addresses = true`, `[profile]` from the flags with
`adversarial_fraction = "1/5"`, `failure_target = "1/10000"`, `honest_downtime = "0/1"`,
`adversary_identities = "all"`, `confirmation_depth = 0`, `[node] worker_threads = 2`, and
`[[publisher]]` entries for the publisher keys the node holds. When `slot_ms ≠ 1000` the
tick-denominated keys of `[recovery]` are written scaled by `ceil(default × 1000 / slot_ms)`
(area D notes its defaults assume one-second ticks). After writing, `init` re-reads each
file with `config::parse` and fails if any does not validate.

```rust
// src/devnet/mod.rs
#[derive(Clone, Debug)]
pub struct DevnetSpec {
    pub nodes: u16, pub ghosts: u16,
    pub topics: Vec<TopicSpec>,                 // (alias, PolicyKind)
    pub publishers: Vec<PublisherSpec>,         // (topic alias, holder index)
    pub clock: DevnetClockKind, pub slot_ms: u64, pub epoch_slots: u64, pub retention: u64,
    pub pick_count: usize, pub admission_budget: usize,
    pub base_port: u16, pub seed: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Manifest { /* the fields of devnet.toml */ }
#[derive(Debug, thiserror::Error)]
pub enum DevnetError { /* Io, Exists(dir), Spec(String), Chain(ChainError), Config(ConfigError), Key(KeyFileError), Tx(TxError) */ }

/// Create the directory. `wall` is the clock used for the genesis slot (SystemClock, or a ManualClock at 0 in tests).
pub fn init(dir: &Path, spec: &DevnetSpec, wall: Arc<dyn WallClock>) -> Result<Manifest, DevnetError>;
pub fn load_manifest(dir: &Path) -> Result<Manifest, DevnetError>;

// src/devnet/ledger.rs
/// The unspent outputs at the devnet's three scripts, found by folding `ChainSource::transactions`.
pub struct DevnetLedger { /* parameter: (OutRef, ParametersDatum), nodes: BTreeMap<[u8;32], (OutRef, u64 lovelace, NodeDatum)>, topics: … */ }
impl DevnetLedger {
    pub fn scan(source: &mut dyn ChainSource, manifest: &Manifest) -> Result<Self, ChainError>;
    pub fn parameters(&self) -> Option<&(OutRef, ParametersDatum)>;
    pub fn node(&self, id: &[u8; 32]) -> Option<&(OutRef, u64, NodeDatum)>;
    pub fn topic(&self, id: &[u8; 32]) -> Option<&(OutRef, u64, TopicDatum)>;
}

// src/devnet/tx.rs — builders; each returns the transaction to submit or the rule it would break
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TxError {
    #[error("no such entry")] NoSuchEntry,
    #[error("the entry is withdrawing")] Withdrawing,
    #[error("a node entry lists at least one topic")] EmptyTopics,
    #[error("topic {0} has no live entry")] UnknownTopic(String),
    #[error("retention must be at least 1")] RetentionTooSmall,
    #[error("the announced epoch is inside the notice period")] InsideNotice,
    #[error("an end can only be moved later")] EndBroughtForward,
    #[error("the owner credential must not be a publisher key's hash")] OwnerIsPublisher,
    #[error("too many {what}: {got} (limit {limit})")] TooMany { what: &'static str, got: usize, limit: usize },
}
pub fn create_parameters(manifest: &Manifest, datum: &ParametersDatum, fuel: OutRef) -> DevnetTx;
pub fn create_topic(manifest: &Manifest, policy: DatumPolicy, retention: u64, fuel: OutRef) -> Result<(DevnetTx, [u8; 32]), TxError>;
pub fn register_node(manifest: &Manifest, ledger: &DevnetLedger, signer: &Ed25519Signer,
                     topics: BTreeSet<[u8; 32]>, endpoints: Vec<Endpoint>, now_epoch: EpochIndex, fuel: OutRef) -> Result<DevnetTx, TxError>;
pub fn update_node(manifest: &Manifest, ledger: &DevnetLedger, node: &[u8; 32],
                   topics: Option<BTreeSet<[u8; 32]>>, endpoints: Option<Vec<Endpoint>>) -> Result<DevnetTx, TxError>;
pub fn retire_node(manifest: &Manifest, ledger: &DevnetLedger, node: &[u8; 32], now_slot: Slot) -> Result<DevnetTx, TxError>;
pub fn set_policy(manifest: &Manifest, ledger: &DevnetLedger, topic: &[u8; 32], policy: DatumPolicy) -> Result<DevnetTx, TxError>;
pub fn announce_end(manifest: &Manifest, ledger: &DevnetLedger, topic: &[u8; 32], ends_at: EpochIndex, now_slot: Slot) -> Result<DevnetTx, TxError>;
pub fn cancel_end(manifest: &Manifest, ledger: &DevnetLedger, topic: &[u8; 32], now_slot: Slot) -> Result<DevnetTx, TxError>;

// src/devnet/log_clock.rs
/// A WallClock whose time is the effective slot of the last complete record of chain.log.
pub struct LogClock { /* Mutex<DevnetChain> opened with a clock fixed at 0; ClockAnchor; last value */ }
impl LogClock { pub fn open(dir: &Path) -> Result<Self, ChainError>; }
impl WallClock for LogClock {
    /// anchor.unix_ms + (tip.slot − anchor.slot) · slot_length_ms; the last value on a read error; never decreases.
    fn now_unix_ms(&self) -> u64;
}
/// Advance a chain-log devnet: append one tick record `slots` beyond the current tip. Returns the new slot.
pub fn tick(dir: &Path, slots: u64) -> Result<Slot, ChainError>;
```

`tick` is implemented with area B's public API only: open the chain with a `ManualClock`
set to the tip slot plus `slots`, and call `ensure_block_after(tip.slot)`, which "appends a
tick carrying the wall-clock slot when that slot is greater" (their 2.7). A node process in
`chain-log` mode never appends a tick itself, because its own clock never reads ahead of the
log.

**`devnet up`.** For each selected node: spawn
`pubsub-node run --config <node.toml> --exit-on-stdin-eof` with stdin piped, stdout piped,
stderr appended to `node-<i>/node.log`; read the start-up line; if the manifest's `listen`
has port 0, submit `update_node` with the reported address. Print one line per node
(`node 0 pubsub1… control unix:… listen 127.0.0.1:…`). On Ctrl-C close every stdin (each
node shuts down gracefully) and wait up to 10 s before killing. If a child exits by itself,
report its exit code and keep the others running.

### 2.9 The process harness (`tests/common/procnet.rs`)

```rust
pub const DEADLINE: Duration = Duration::from_secs(30);

pub struct ProcNet {
    pub dir: tempfile::TempDir,
    pub manifest: Manifest,
    clock: Arc<ManualClock>,                    // the harness is the only writer of time
    chain: DevnetChain,                         // opened with `clock`
    nodes: Vec<ProcNode>,
}
pub struct ProcNode {
    pub index: usize, pub id: [u8; 32],
    child: Option<tokio::process::Child>,       // stdin piped; kill_on_drop(true)
    pub control: Option<ControlAddr>, pub listen: Option<SocketAddr>,
    status: Option<StatusStream>, last_status: Option<NodeStatus>,
}

impl ProcNet {
    /// `devnet::init` with clock = chain-log, base_port = 0; no process started.
    pub async fn create(spec: DevnetSpec) -> Self;
    /// Start node `i`: spawn, read the start-up line (DEADLINE), register its endpoint, open its status stream.
    pub async fn start(&mut self, i: usize);
    pub async fn start_all(&mut self);
    /// SIGKILL and reap. The data directory is left as it is.
    pub async fn kill(&mut self, i: usize);
    /// `shutdown` on the local interface, then await exit status 0 (DEADLINE).
    pub async fn stop(&mut self, i: usize);
    /// Append a tick `slots` ahead.
    pub fn advance(&mut self, slots: u64) -> u64;
    /// Advance to the first slot of the next epoch and await every running node reporting that epoch as `running`.
    pub async fn rotate(&mut self) -> u64;
    /// Submit a registry transaction built with `devnet::tx`; returns its height.
    pub fn submit(&mut self, tx: DevnetTx) -> u64;
    pub fn ledger(&mut self) -> DevnetLedger;
    /// Wait until `pred` holds over the latest status of every running node. While it does not hold and
    /// nothing has changed for 100 ms, advance one slot (when `pump` is true). Panics after DEADLINE with
    /// `what`, every node's last status as JSON, and the last 40 lines of every node's log.
    pub async fn await_status(&mut self, what: &str, pump: bool, pred: impl Fn(&[Option<&NodeStatus>]) -> bool);
    /// Every pair of running nodes among `members` holds an `active` link on `topic`, seen from both ends.
    pub async fn await_full_mesh(&mut self, topic: [u8; 32], members: &[usize]);
    pub async fn client(&self, i: usize) -> ControlClient;
    /// Publish through node `i`, retrying while the answer is `catch_up_pending` or `not_participating`
    /// (pumping one slot between attempts), until DEADLINE.
    pub async fn publish(&mut self, i: usize, topic: [u8; 32], payload: &[u8], publisher: Option<[u8; 32]>) -> Published;
    /// A notification stream on node `i` from cursor 0 (everything since that process started).
    pub async fn stream(&self, i: usize, topics: &[[u8; 32]]) -> Recorder;
}

/// Collects a node's notifications in arrival order.
pub struct Recorder { /* EventStream, Vec<StreamEvent> */ }
impl Recorder {
    /// Read until an event satisfies `pred` (returning it) or DEADLINE; `net` is pumped as in await_status.
    pub async fn until(&mut self, net: &mut ProcNet, what: &str, pred: impl Fn(&StreamEvent) -> bool) -> StreamEvent;
    pub fn seen(&self) -> &[StreamEvent];
    pub fn messages(&self) -> Vec<(u64 /* sequence */, [u8; 32] /* hash */)>;
}
```

Devnet parameters used by the scenarios: `epoch_slots = 200`, lead 2, margin 1, retention
2, `pick_count = 10`, `admission_budget = 24`; with at most seven registered identities
Table 2 gives `B = 1` and area A's small-topic rule makes every node pick every peer, so the
expected topology is the full mesh over running members.

---

## 3. Changes to existing files

| File | Item | Change |
| --- | --- | --- |
| `Cargo.toml` | `[features]`, `[dependencies]`, `[dev-dependencies]` | as in E14 |
| `src/main.rs` | whole file | body moved to `src/cli/prototype.rs`; `main` becomes the six lines of 2.2 |
| `src/cli/prototype.rs` | `Args` → `PrototypeArgs`; `main` body → `pub async fn run(args) -> u8` | verbatim move, plus `node.shutdown().await` in place of `drop(node)` (`src/main.rs:191`); the `#[cfg(test)]` module moves with it unchanged except the type name |
| `src/lib.rs` | module list (l.44-60), re-exports | `pub mod cli; pub mod config; pub mod control; pub mod devnet; pub mod runtime;` re-export `NodeConfig`, `PublishOutcome`, `PublishRejection`, `CoreStatus`, `NodeParts` |
| `src/event.rs` | `Event` (l.26-86) | variants `PublishLocal`, `PublishSigned` |
| `src/state.rs` | `Effect` (l.419-445) | variant `PublishOutcome` |
| `src/state.rs` | `apply` (l.454-465) | two arms |
| `src/state.rs` | `NodeState` (l.51), `NodeState::new` (l.155-185) | field `local_signers`, initialised empty; `with_local_signers`; `mod publish; mod status;` |
| `src/node.rs` | `Node` struct (l.68-80) | three fields (2.4) |
| `src/node.rs` | `Node::new` (l.128-232) | body split: a private `spawn_loop(handle, state, hooks)` holds l.145-207; `new` calls it and then spawns its two producers exactly as at l.222-225 |
| `src/node.rs` | event loop (l.177-199) | the status publication after `apply` (guarded by `receiver_count() > 0`) |
| `src/node.rs` | `execute_effect` (l.480-509) | arm `Effect::PublishOutcome` |
| `src/node.rs` | new items | `NodeParts`, `from_parts`, `publish_local`, `publish_signed`, `status`, `watch_status`, `stopped` |
| `src/error.rs` | `ConfigError` (l.9-49) | four variants (2.3) |
| `src/experiments/driver.rs` | effect match (l.431-478) | arm `Effect::PublishOutcome { .. } => unreachable!("the experiments driver pushes no local publish request")` |
| `src/state/tests/mod.rs`, `src/state/tests/connection.rs` | effect matches area D already turns into `_ => None` | nothing further |
| `README.md` (pubsub-node) | "Status" | reference node, devnet quickstart (five commands), links to the new documents |
| `docs/cip-correspondence.md` | "What has no counterpart" (l.37) | the sentence on Services loses "address resolution" and gains a pointer to `docs/contract-requirements.md`; a new short section "Operator and application surface" maps CIP l.455/463/475/477 to `src/control`, l.641-649 to `src/config`, l.371 (shutdown) to `runtime::RunningNode::shutdown`; the commit pin is updated |
| `docs/architecture-overview.md` | — | unchanged (it is a design note on the list-based architecture) |
| `specs/IMPLEMENTATION_NOTES.md` | N-001, N-008, N-010 | N-001 resolved (local publications appear on the notification stream with origin `local`); N-008 resolved (the node waits in a non-participating phase); N-010 resolved for the reference node (a restart is a new process and a new transport session; the in-memory network keeps its limitation) |
| `CLAUDE.md` (pubsub-node) | "Active work" | one paragraph naming the reference-node work and ADRs 0049–0061 |
| `.github/workflows/pubsub-node-ci.yml` | — | no change needed: `cargo test --all-targets --locked` builds the binary for the process tests |
| `/home/user/pubsub/ROADMAP.md`, `/home/user/pubsub/contracts/**`, `/home/user/pubsub/docs/**` | — | not touched. `docs/` is read-only; the contracts cannot be compiled here, so section 7 is delivered as `pubsub-node/docs/contract-requirements.md`; a pointer from `contracts/README.md` and a status line in `ROADMAP.md` are left to the owner |

### 3.1 Why the prototype profile's bytes and experiment results are unaffected

1. **No existing function body in the core changes.** `handle_publish`,
   `validate_dissemination`, `record_and_fanout` and every handler keep their text as far as
   this area is concerned; the new handlers call them. The two new `apply` arms are reached
   only by events the experiments driver never constructs (it pushes six variants, listed in
   section 0).
2. **The new `Effect` variant is produced only by those two arms.** The driver's new match
   arm is `unreachable!`; if it were ever reached the run would abort loudly instead of
   producing different numbers.
3. **`NodeState::new` initialises the new field empty** and nothing in the prototype path
   reads it.
4. **The status publication is behind `receiver_count() > 0`**, and the driver does not use
   `Node` at all (it drives `NodeState` and `apply` directly, `src/experiments/driver.rs`).
5. **`serde_json` stays the same crate at the same locked version.** `Cargo.lock` pins
   1.0.149 and CI builds with `--locked`. Making the dependency non-optional does not
   change its code. The one way a dependency change could alter the experiments' JSON bytes
   is feature unification: another crate enabling `serde_json`'s `preserve_order`,
   `arbitrary_precision` or `float_roundtrip`. `ureq`'s `json` feature enables none of
   them. The commit that edits `Cargo.toml` records the output of
   `cargo tree -e features -i serde_json` in its message, and the check is repeated in any
   later commit that adds a dependency.
6. **The prototype binary's behaviour** changes in one respect, outside the experiments: it
   now sends `Terminated` notices on Ctrl-C. It talks to an in-process network with no
   peers, so the notices go nowhere.
7. **Verification procedure**, run at the commits marked † in section 5: build the
   experiments binary before and after, run `configs/experiments/m2-smoke.toml`,
   `m3-smoke.toml`, `m5-smoke.toml` and `m4-uniform-symmetric.toml`, and compare
   `runs.jsonl` and `aggregates.json` with `cmp` (the manifest embeds the tool commit and
   differs by design). Area A's `tests/experiments_pin.rs` automates the same comparison
   against pinned digests and is the standing guard.

---

## 4. Test plan

Test-first applies to the protocol-facing parts: the publish handlers (4.1, first three
properties), the local-interface codec, and the transaction builders. The tests are written
against the signatures of section 2 and fail before the implementation exists.

### 4.1 Property tests (proptest)

| Property | Where |
| --- | --- |
| **No self-equivocation across crashes.** Generate a script of local publish requests on up to three streams, interleaved with "crash after executing the first *j* effects of this batch" and "restart from what the in-memory persistence recorded". Over the whole script, the set of dissemination messages that were ever handed to the network contains no two different contents with the same (topic, publisher, sequence), and for consecutive sequences the parent of *n+1* is the hash of *n*. (This is the property that area D's write-ahead cursor and this area's effect ordering exist for.) | `src/state/tests/publish.rs` |
| **Outcome is last and unique.** For any state and any `PublishLocal`/`PublishSigned`, the returned effects contain exactly one `PublishOutcome`, with the request's id, as the final element. | same |
| **A rejection changes nothing.** For any request that yields `Rejected`, the state's `status()`, cursors and store are equal before and after, and no `Send`, `Persist` or `Notify` is emitted. | same |
| **Accepted means delivered locally and forwarded as counted.** `Accepted { forwarded_to }` equals the number of `Send` effects carrying that message, and exactly one `Notify(Delivered)` with origin `Local` and the reported hash precedes it. | same |
| **Request and event codecs round-trip.** `decode(encode(x)) == x` for every `Request`, every response, every `StreamEvent`, every `NodeStatus`. | `src/control/codec.rs` |
| **The request decoder is total.** Any byte string up to `MAX_REQUEST_LINE` yields a `Request` or `bad_request`/`unknown_command`; it never panics. | same |
| **Notification rendering is faithful.** For any `AppNotification`, the `StreamEvent` carries every field (checked by mapping back). | same |
| **Hub cursors.** For any sequence of `notify` and `read_after(after, max)`: cursors are strictly increasing without holes; a reader that always passes its last cursor sees every notification exactly once or receives a `missed` count equal to the number evicted unseen. | `src/runtime/hub.rs` |
| **Configuration round-trip and strictness.** A generated valid `NodeConfig` rendered to TOML parses to an equal value; inserting any unknown key at any table makes parsing fail; for every key the CIP forbids locally (`t_epoch`, `topics`, `node_registry`, `bucket_table`, `beacon`) parsing fails. | `src/config/validate.rs` |
| **Profile digest.** Equal profiles (including unreduced ratios such as `2/10` and `1/5`) give equal digests; changing any single field changes it. | same |
| **Devnet generation.** For `nodes` in 1..=7, `ghosts` in 0..=40, 1..=3 topics, with a seed: every generated `node.toml` validates; node identities are distinct; replaying the chain through area B's `RegistryIndex` yields exactly `nodes + ghosts` valid node entries and the requested topics; two runs with the same seed and a `ManualClock` produce byte-identical `chain.log` and key files. | `src/devnet/mod.rs` |
| **Builders respect section 7.** For any ledger state and any builder input, a returned transaction, applied to the ledger, preserves the immutable fields of the entry it continues, keeps the deposit, and leaves the reader's view (`RegistryIndex::view`) with the entry still valid; inputs that would violate a requirement return the corresponding `TxError`. | `src/devnet/tx.rs` |
| **`LogClock` is monotone** under any interleaving of appended ticks and transactions, and equals the tip's effective slot. | `src/devnet/log_clock.rs` |

### 4.2 Pinned vectors and golden files

- `tests/fixtures/control/requests.jsonl`, `responses.jsonl`, `events.jsonl`: one line per
  request, response and event kind with fixed field values; the tests check both that the
  line decodes to the expected value and that the value encodes to the line byte for byte
  (field order is the struct order, which serde preserves).
- The start-up line for a fixed identity and addresses.
- `tests/fixtures/config/devnet-node.toml` (as `devnet init --seed 1` writes it for node 0)
  and `tests/fixtures/config/preview-node.toml` (a Koios configuration); both must validate,
  and the test asserts that the two differ only inside `[deployment]`, `[chain]`,
  `[transport]`, `[node]` paths and `[profile].confirmation_depth` — the mechanical form of
  "by changing configuration only".
- The profile digest of the devnet defaults (`k = 10`, `C = 24`, `1/5`, `1/10000`, `0/1`,
  all, depth 0). The value is computed when the test is written and pinned; the preimage
  layout is E4.
- `devnet init --seed 1 --nodes 3` with a `ManualClock` at 0: the SHA-256 of `chain.log` and
  the three node identities are pinned (this also pins areas A's and B's encoders through
  one more path).
- `key registration-proof` for the seed-1 node 0 key and operator `dd×28`: the 128 hex
  characters, checked with `cip::registration::verify_proof`.

### 4.3 In-process integration tests

`tests/control_interface.rs`, nodes built with `Node::from_parts` over `InMemoryNetwork`
and area B's `MemoryChain`, with the local-interface server on a Unix socket in a temporary
directory:

- publish through one node's socket, receive on another node's `subscribe` stream; the
  local publication appears on the publisher's own stream with origin `local`;
- `publish` before the first catch-up round answers `catch_up_pending`; after it, sequence
  0, then 1 with the parent equal to the first hash;
- `publish` on a topic the node does not list answers `topic_not_subscribed`; with an
  unknown `publisher` key, `no_local_key`; with a 65,537-byte payload, `payload_too_large`
  (and nothing reaches the core);
- `publish_signed` of a message signed by a key outside a restricted list answers
  `publisher_not_authorized`; of a tampered message, `invalid_signature`; of the same valid
  message twice, `duplicate: true` the second time;
- a subscriber that stops reading while more than `notification_buffer` notifications
  arrive receives `lagged` with the right count when it resumes, and the event loop kept
  processing meanwhile (asserted by the other node's deliveries);
- reconnecting with `after = <last cursor>` yields exactly the notifications that followed;
- a second `runtime::start` on the same data directory fails with `AlreadyRunning`; after
  the first is dropped without shutdown (socket file left behind), a new start succeeds;
- `shutdown` over the socket makes peers' `status` lose their links to the node (the
  `Terminated` notices), and `RunningNode::wait` returns `ControlRequest`.

`tests/cli_commands.rs`: `key generate` refuses to overwrite and writes mode `0600`;
`key show` prints the same key; `run` with a configuration containing `t_epoch` exits 2;
`devnet init` twice on one directory exits 2; `devnet show --json` parses.

### 4.4 Process tests (`tests/devnet_process.rs`)

Each is one `#[tokio::test(flavor = "multi_thread")]` with its own temporary directory, so
they run in parallel. All use the chain-log clock except the last two.

| Scenario | Processes | What is asserted (through status and notification streams only) |
| --- | --- | --- |
| `publish_and_receive` | 3 | all reach `running` in epoch 0 with a full mesh; node 0 publishes two messages; nodes 1 and 2 each receive sequence 0 then 1, the second with `parent` = first hash; node 1 publishes; all snapshot digests are equal |
| `rotation` | 5 | publish in epoch *e*; `rotate()`; every node reports epoch *e+1*, a different η, `admissions_granted` back to 0 and a full mesh again; a message published after rotation arrives everywhere with the next sequence number; a second rotation repeats it (CIP l.412: links are derived afresh) |
| `crash_and_catch_up` | 4 | m0 delivered to all; node 3 killed; m1, m2 published and delivered to nodes 1, 2; node 3 restarted (same data directory, new port, endpoint re-registered); its stream shows m2 with source `catch_up` or `dissemination`, a `gap_detected` covering sequence 1 (and 0 when persistence is off), then m1 with `late: true` and a `gap_updated` whose `after` is empty; finally its message set equals the others' |
| `missed_final_publication` | 4 | node 3 killed; one last message published; no later one; node 3 restarted; it obtains the message through catch-up discovery (CIP l.463: "Catch-up discovery can reveal that final message") |
| `publisher_restart_keeps_sequence` | 3 | node 0 publishes sequences 0–2, is killed and restarted; its next publication is sequence 3 with parent = hash of 2; no `equivocation` event anywhere. Variant: restarted with an empty data directory → first `publish` answers `catch_up_pending`, then (after the round completes) sequence 3 |
| `late_joiner` | 3 + 1 | a fourth identity is registered one slot **after** the cutoff of epoch *e+1*, and its process started; through *e+1* it reports `registered: false` and no links, and the others' `members` stay 3; after the next rotation `members` is 4 everywhere, it joins the mesh, and receives by catch-up the latest message published before it joined (CIP l.705, l.750, l.465) |
| `restricted_topic` | 3 | topic restricted to a separate publisher key held by node 0; node 0 publishes with that key → delivered; node 1 `publish` with its identity key → `publisher_not_authorized`, and (barrier) never appears on node 2; a key granted mid-epoch is refused until the next rotation and accepted after it (CIP l.588) |
| `revocation_at_tip` | 3 | restricted topic; m0 delivered; the owner removes the key (`set_policy`); await every node listing the key under `revoked`; node 0 `publish` → the revocation code; node 2 killed before the revocation and restarted after it does **not** receive m0 by recovery (CIP l.473: "including messages published before revocation") while a later authorised key's messages flow |
| `graceful_stop` | 3 | `stop(2)`: exit status 0; nodes 0 and 1 drop their link to node 2 without any slot being advanced (the `Terminated` notice, CIP l.371) |
| `gate_with_ghost_registrations` | 7 of 41 registered | E13: reported links ⊆ gate-passing pairs, symmetric, and no failing pair is linked; delivery within the publisher's reported component |
| `degraded_hold` | 3 | the harness renames `chain.log` away (the source errors); slots cannot advance; nodes report `chain: "unavailable"` and stay `running` in the same epoch; publications are still delivered; after the file is restored and time advanced, rotation resumes |
| `wall_clock_smoke` | 3, system clock, `slot_ms = 100`, `epoch_slots = 40` | all reach `running`; one message delivered; the epoch index increases at least once within the deadline. Only eventual states are awaited; nothing asserts a duration |
| `koios_configuration` (feature `indexer`) | 2, against area B's mock Koios server in the test process | the same binary with `chain.source = "koios"` reaches `running` and delivers one message; the two configuration files differ from the devnet ones only in the tables named in 4.2 |

### 4.5 Time budget

Targets, to be measured and recorded in ADR 0061 when the tests exist: each process
scenario under 8 s on this machine, the whole of `tests/devnet_process.rs` under 40 s with
the default test parallelism (the present suite's duration was not measured for this
document; measure it in the same ADR for comparison). The costs are process start (a few tens of milliseconds each)
and, per logical step, one follower poll (20 ms) plus area B's slot ticker period (100 ms).
If the target is missed, the first lever is the ticker's minimum period, which this area
asks area B to make configurable (section 6); the scenarios are not to be marked ignored.

### 4.6 What cannot be tested in this environment

- A real indexer (Koios or any other) and a public Cardano test network: no route. The
  `koios` path is exercised only against area B's mock of the endpoints it lists, all marked
  there "to verify against the service's documentation".
- The contracts of section 7: Aiken with its standard library does not build here. The
  devnet builders are the only executable form of the requirements.
- More than one host: every process test uses loopback; NAT, real latency and packet loss
  are not exercised.
- The ledger epoch nonce as a live beacon (fixtures only, area B).
- Platforms other than Linux: the Unix-socket path is the only one exercised; the `tcp:`
  local-interface address has unit tests but no process test.
- Operating a devnet for days (retention expiry over many epochs is covered by logical
  time, not by duration).

---

## 5. Incremental commit plan

Every commit compiles, passes `cargo test --all-features`, `cargo clippy --all-targets
--all-features -- -D warnings` and `cargo fmt --check`. Commits marked † touch files shared
with the experiments and run the comparison of 3.1 item 7. "Needs" names the other areas'
commits that must already be in.

| # | Commit | Needs |
| --- | --- | --- |
| E1 | ADR 0060 and ADR 0061 (documents only) | — |
| E2 † | Commands: `src/cli/`, `prototype` subcommand (moved code and tests), six-line `main` | — |
| E3 † | `serde_json` unconditional, `experiments = []`, `tokio` features `net` and `io-util`; record `cargo tree -e features -i serde_json` | — |
| E4 | `control` protocol types and codec with property tests and golden lines (no server) | E3; D's `AppNotification` for the rendering test (until then the rendering module is added in E9) |
| E5 | `config`: file format, validation, digest, golden files | A (`DeploymentId`), B (`DegradedPolicy`), C (`TransportLimits`), D (`RecoveryConfig`) |
| E6 | `key` commands and their tests | A (keys, key files, registration proof) |
| E7 † | Core: `PublishLocal`, `PublishSigned`, `PublishOutcome`, `local_signers`, the two handlers; tests first (the four publish properties, failing), then the handlers; driver arm | A (profile, opaque payload, `sign_message`), B (`epoch_context`), D (`next_publication`, `Notify`, `Persist`) |
| E8 † | `CoreStatus`, `NodeState::status`, status watch in the loop, `Node::from_parts`, `publish_local`, `publish_signed`, `stopped` | B (`EpochStatus`), D (`recovery_status`) |
| E9 | `NotificationHub`, local-interface server and client, `tests/control_interface.rs` | E4, E7, E8; B (`MemoryChain`) |
| E10 | `runtime::start`, `run` command, start-up line, signals, stdin guard, single-instance check | E5, E9; B (follower, clock, devnet chain), C (`TcpNetwork`) |
| E11 | `devnet`: manifest, `init`, ledger scan, transaction builders with their property tests, `LogClock`, `tick`; `devnet init | tx | tick | show` commands | E5, E6; B (devnet chain, datum encoders), A (topic id) |
| E12 | Process harness and `publish_and_receive` | E10, E11 |
| E13 | `rotation`, `graceful_stop`, `wall_clock_smoke` | E12 |
| E14 | `crash_and_catch_up`, `missed_final_publication`, `publisher_restart_keeps_sequence` | E12; D complete |
| E15 | `late_joiner`, `restricted_topic`, `revocation_at_tip` | E12; B's tip narrowing |
| E16 | `gate_with_ghost_registrations`, `degraded_hold` | E12 |
| E17 | `ctl` commands; `devnet up` | E9, E11 |
| E18 | `koios_configuration` | B's Koios client and mock |
| E19 | Documentation: `running-a-devnet.md`, `configuration.md`, `local-interface.md`, `contract-requirements.md`, `cip-feedback.md`, README, correspondence, notes N-001/N-008/N-010, `CLAUDE.md` | all |

E2 and E3 can land before any other area; E4 and the pure parts of E11 (manifest, spec
parsing) can be developed against the sibling documents' signatures.

---

## 6. Assumed from other areas

Signatures are quoted from the sibling documents where they exist. Items marked **(asked)**
are not in those documents and are requests; items marked **(differs)** are places where
this design proposes another shape.

### From area A (encodings, keys, profile)

```rust
pub struct DeploymentId(/* [u8; 28] */);  impl DeploymentId { pub const fn from_script_hash(hash: [u8; 28]) -> Self; }
pub struct CipProfile { pub deployment: DeploymentId }
pub enum Profile { Prototype, Cip(CipProfile) }
impl Profile {
    pub fn message_hash(&self, plain: &PlainMessage) -> Option<MessageHash>;
    pub fn sign_message(&self, signer: &dyn Signer, plain: PlainMessage) -> Option<SignedMessage>;
}
pub enum MessagePayload { Ping(u64), Opaque(std::sync::Arc<[u8]>) }
impl TopicId { pub fn from_id(id: [u8; 32]) -> Self; pub fn id(&self) -> Option<&[u8; 32]>; }
impl PeerId  { pub fn from_ed25519(bytes: &[u8]) -> Result<Self, Ed25519KeyError>; pub fn ed25519_bytes(&self) -> Option<&[u8; 32]>; }
impl PublicKey { pub fn ed25519_bytes(&self) -> Option<&[u8; 32]>; pub fn to_bech32(&self) -> Option<String>; }

pub struct Ed25519Signer;  impl Signer for Ed25519Signer {}
impl Ed25519Signer { pub fn generate() -> Self; pub fn from_seed(seed: &[u8; 32]) -> Self;
                     pub fn public_key_bytes(&self) -> [u8; 32]; pub fn selection_secret(&self) -> [u8; 32]; }
pub struct Ed25519Verifier;  impl Verifier for Ed25519Verifier {}
pub mod crypto::keyfile { pub fn write_new_secret(path: &Path, signer: &Ed25519Signer) -> Result<(), KeyFileError>;
                          pub fn read_secret(path: &Path) -> Result<Ed25519Signer, KeyFileError>;
                          pub fn write_public(path: &Path, key: &PublicKey) -> Result<(), KeyFileError>; }
pub mod cip::registration { pub fn sign_proof(signer: &dyn Signer, operator: &[u8; 28]) -> Option<[u8; 64]>;
                            pub fn verify_proof(verifier: &dyn Verifier, node_id: &[u8; 32], operator: &[u8; 28], proof: &[u8]) -> bool; }
pub mod cip::message { pub const MAX_PAYLOAD_LEN: usize = 65_536;
                       pub fn decode_cbor(bytes: &[u8]) -> Result<DecodedMessage, MessageDecodeError>; }
pub mod cip::table2 { pub fn bucket_count(active_registrations: usize) -> u32; }
pub mod cip::gate { /* the predicate the ghost-registration test recomputes */ }
pub mod cip::topic_id { pub fn derive(input: &OutputRef) -> [u8; 32]; }
pub struct CipStrategyParams { pub self_id: PeerId, pub pick_count: usize, pub admission_budget: usize, pub selection_secret: [u8; 32] }
impl NodeStrategies { pub fn cip(params: CipStrategyParams) -> Result<Self, StrategyConfigError>; }
```

- A's `validate_dissemination` extension returns a `&'static str` cause for the revocation
  step; this area forwards whatever string it is as the error code. **(asked)** that the
  string be `publisher_revoked`.
- **(asked)** `Ed25519Signer::from_seed` stays public: `devnet init --seed` needs it.
- **(asked)** a conversion from `DecodedMessage` to `SignedMessage` for `publish_signed`
  (A's wire seam in C's `wire::convert` does the same; either may be reused).
- **(differs)** A proposes `Node::new_with_profile(profile, the nine parameters)`. This area
  proposes `Node::from_parts(NodeParts)` as the single CIP-profile constructor (2.4);
  `new_with_profile` can remain as the internal step `Node::new` delegates to.
- A's key-file decision (Bech32 `pubsub_sk`, mode `0600`, never overwritten) is used as is;
  this area adds no key format.
- A's D14 (selection randomness derived from the identity secret and the epoch index) is why
  this design stores no selection seed in the data directory.

### From area B (epochs, chain)

```rust
pub trait WallClock: Send + Sync + 'static { fn now_unix_ms(&self) -> u64; }
pub struct SystemClock;  pub struct ManualClock;  impl ManualClock { pub fn new(ms: u64) -> Self; pub fn advance(&self, ms: u64); }
pub struct SlotClock;    impl SlotClock { pub fn new(anchor: ClockAnchor) -> Self; pub fn slot_at(&self, unix_ms: u64) -> Slot; }
pub async fn slot_ticker(queue: EventQueue, clock: SlotClock, wall: Arc<dyn WallClock>);
pub trait ChainSource: Send + 'static { fn network(&self) -> NetworkKind; fn clock_anchor(&mut self) -> Result<ClockAnchor, ChainError>;
    fn tip(&mut self) -> Result<BlockRef, ChainError>; fn transactions(&mut self, watched: &[Hash28], after: u64, upto: u64) -> Result<Vec<ChainTx>, ChainError>;
    fn ensure_block_after(&mut self, slot: Slot) -> Result<(), ChainError>; /* … */ }
pub struct DevnetGenesis { pub system_start_unix_ms: u64, pub slot_length_ms: u64 }
impl DevnetChain { pub fn init(dir: &Path, genesis: &DevnetGenesis) -> Result<(), ChainError>;
                   pub fn open(dir: &Path, clock: Arc<dyn WallClock>) -> Result<Self, ChainError>;
                   pub fn submit(&mut self, tx: DevnetTx) -> Result<u64, ChainError>;
                   pub fn took_effect(&mut self, height: u64) -> Result<bool, ChainError>; }
pub struct DevnetTx { pub inputs: Vec<OutRef>, pub outputs: Vec<DevnetOutput> }
pub struct DevnetOutput { pub payment: Hash28, pub lovelace: u64, pub tokens: Vec<Token>, pub inline_datum: Option<Vec<u8>> }
pub fn encode_parameters(d: &ParametersDatum) -> Vec<u8>;  pub fn encode_node(d: &NodeDatum) -> Vec<u8>;  pub fn encode_topic(d: &TopicDatum) -> Vec<u8>;
pub fn decode_parameters(..); pub fn decode_node(..); pub fn decode_topic(..);
pub struct FollowerConfig { pub deployment: DeploymentConfig, pub confirmation_depth: u64, pub poll_interval: Duration, pub prepare_ahead: u64 }
pub struct FollowerCore;  impl FollowerCore { pub fn new(config: FollowerConfig, rules: Arc<dyn RegistryRules>) -> Self; }
pub async fn follower_loop(queue: EventQueue, core: FollowerCore, source: Box<dyn ChainSource>, nonces: Option<Box<dyn LedgerNonceSource>>,
                           clock: SlotClock, wall: Arc<dyn WallClock>, book: AddressBook);
pub struct AddressBook;  /* Clone + Default; implements the transport's directory */
pub struct EpochConfig { pub deployment: DeploymentId, pub degraded_policy: DegradedPolicy, pub redial_interval_slots: u64 }
pub struct EpochStatus { pub phase: EpochPhase, pub index: Option<EpochIndex>, pub start_slot: Option<Slot>, pub end_slot: Option<Slot>,
                         pub snapshot_digest: Option<[u8; 32]>, pub now: Slot, pub chain: Option<ChainStatus> }
impl NodeState { pub(crate) fn epoch_status(&self) -> EpochStatus; pub(crate) fn epoch_context(&self) -> Option<EpochContext<'_>>;
                 pub(crate) fn snapshot_authorises(&self, topic: &TopicId, publisher: &PublicKey) -> bool;
                 pub(crate) fn tip_revokes(&self, topic: &TopicId, publisher: &PublicKey) -> bool; }
pub struct MemoryChain;  pub struct KoiosClient;   // in-process tests; feature `indexer`
```

- **(asked)** `EpochStatus` also carries the current η (`eta: Option<EpochRandomness>`), for
  the status view and for the ghost-registration test to recompute the gate.
- **(asked)** the slot ticker's minimum period (100 ms in B's text) becomes a parameter
  (`slot_ticker(queue, clock, wall, min_period)`), set to 20 ms in chain-log mode; it is the
  dominant latency per logical step in the process tests.
- **(asked)** `slot_ticker` pushes the *current* slot when time jumps by many slots (one
  event, not one per skipped slot), and `FollowerCore::step` and `LogClock` both tolerate
  `chain.log` being temporarily unreadable (the `degraded_hold` scenario).
- **(asked)** a constructor for the Koios source that takes `(url, token: Option<String>,
  network_magic)`; the token is read from the environment by this area.
- **(differs)** B assumed `chain.confirmation_depth` with defaults 30 and 0; here it is the
  required `profile.confirmation_depth` (E4), because CIP l.746 makes it a deployment-wide
  agreement.
- **(differs)** B assumed the indexer token in the file (`chain.indexer_token`); here the
  file names an environment variable.
- **(differs)** B sketched `Node::new_with_chain`; subsumed by `Node::from_parts`.
- B's decision that the beacon descriptor, cutoff margin, notice and deposit live in the
  parameter datum is why this design has no `[beacon]` table.
- This area's `LogClock` relies on B's statement that every time read goes through the
  injected `WallClock`, and that `DevnetChain::submit` stamps the writer's clock slot.

### From area C (transport, wire)

```rust
pub struct TcpConfig { pub listen: std::net::SocketAddr, pub allow_private_addresses: bool, pub limits: TransportLimits }
impl Default for TransportLimits {}
impl TcpNetwork {
    pub async fn bind(config: TcpConfig, deployment: DeploymentId, signer: Arc<dyn Signer>, verifier: Arc<dyn Verifier>,
                      directory: Arc<dyn PeerDirectory>) -> Result<Self, TransportError>;
    pub fn local_addr(&self) -> std::net::SocketAddr;
    pub fn connected_peers(&self) -> Vec<PeerId>;
}
impl Network for TcpNetwork {}
```

- `Node::shutdown` flushes and closes the transport (C's 2.9), so `RunningNode::shutdown`
  needs no separate transport call.
- **(asked)** `AddressBook` (B) implements `PeerDirectory` (C); the two documents already
  flag this for reconciliation and this area needs only one value to pass to both.
- **(asked)** `TransportLimits` implements `serde::Deserialize` with `#[serde(default)]`
  per field (or exposes named setters), so `[transport.limits]` can override single values.
- The payload cap (`MAX_MESSAGE_PAYLOAD = 65_536` in C, `MAX_PAYLOAD_LEN` in A) must be one
  constant; the local interface enforces it at the edge.

### From area D (recovery)

```rust
pub enum AppNotification { Delivered(Box<Delivery>), GapDetected { .. }, GapUpdated { .. }, GapUnrecoverable { .. },
                           ChainConflict { .. }, Equivocation { .. }, CatchUpCompleted { .. } }     // #[non_exhaustive]
pub trait NotificationSink: Send + Sync + 'static { fn notify(&self, notification: AppNotification); }
pub struct StreamKey { pub topic: TopicId, pub publisher: PublisherId }
pub enum PublishBlocked { CatchUpPending, OwnEquivocation, SequenceExhausted }
impl NodeState { pub(crate) fn next_publication(&self, stream: &StreamKey) -> Result<(u64, Option<MessageHash>), PublishBlocked>;
                 pub(crate) fn cached_message(&self, hash: &MessageHash) -> Option<SignedMessage>;
                 pub(crate) fn gap_report(&self, stream: &StreamKey) -> Vec<GapEntry>;
                 pub(crate) fn equivocation(&self, stream: &StreamKey, sequence: u64) -> Option<EquivocationEvidence>;
                 pub(crate) fn recovery_status(&self) -> Option<RecoveryStatus>; }
pub struct RecoveryConfig { /* 27 fields */ }  impl Default for RecoveryConfig {}  impl RecoveryConfig { pub fn validate(&self) -> Result<(), RecoveryConfigError>; }
pub trait RecoveryPersistence: Send + 'static { fn apply(&mut self, op: PersistOp) -> Result<(), PersistError>; }
pub struct NoPersistence;
impl FilePersistence { pub fn open(dir: &Path, deployment: DeploymentId) -> Result<(Self, RestoredRecovery), PersistError>; }
Effect::Notify(AppNotification), Effect::Persist(PersistOp)
```

- D's acceptance point emits `Persist(PublisherCursor)` before the `Send`s of the same
  publication and `Notify(Delivered { origin: Local, hash, .. })` for an accepted local
  publication; step 10 of `handle_publish_local` relies on both.
- D's `execute_effect` returns `ControlFlow::Break` on a failed cursor write and the loop
  stops; `Node::stopped()` observes that (the loop's `JoinHandle` completing without a
  `Shutdown` event).
- **(asked)** `RecoveryConfig` implements `serde::Deserialize` with `#[serde(default,
  deny_unknown_fields)]`, with `persistence` rendered `off | tracker-only |
  tracker-and-bodies`; `delivery_record` is not a file key (the runtime sets it).
- **(asked)** with no linked peer on a topic, the first catch-up round still completes (with
  `asked = 0`) after `catchup_fallback_ticks`, so a single-node devnet can publish. If D's
  rule is otherwise, `publish` on a one-node topic stays `catch_up_pending` and the
  `publish_and_receive` scenario is unaffected, but `devnet init --nodes 1` would be
  unusable.

---

## 7. Contract-side requirements the off-chain reader depends on

None of these can be compiled or run in this environment (Aiken with its standard library
does not build here); each is a requirement on the validators, stated so that it can be
turned into a validator test later. They are written against area B's reader (its D13–D15
and section 2.6), which already validates entry *creation* itself (registration proof,
deposit amount, topic identifier derivation, earliest lineage wins) because the scaffold
guards no creation. Area B lists R-B1 to R-B8; they are included here by reference and
extended. The devnet builders (`src/devnet/tx.rs`) enforce every requirement marked ◆, so
the devnet is the one place the list is executable.

**Classes.** **S** — snapshot integrity: without it readers can be made to disagree or to
stop, and no reader rule compensates. **E** — economic: without it the deposit is not a
cost, and no reader rule compensates. **R** — redundant with a reader rule; needed so that
on-chain state means what honest tooling thinks it means. **O** — protects the operator or
owner.

### 7.1 Parameter output

| Id | Class | Requirement | Why the reader depends on it | CIP | Scaffold today |
| --- | --- | --- | --- | --- | --- |
| C-P1 (= R-B6) | S | A one-shot minting policy mints exactly one uniqueness token; the node is configured with its policy id and name beside the script hash. The policy is parameterised by the output reference it consumes, so the script hash differs per deployment and per network. | The reader takes the single output at the script address that holds the token. Without the token anyone can create a second decodable output and every reader stops with "ambiguous" (CIP l.645 then forbids participation). | l.643 | absent: `parameter.ak` has `spend` only |
| C-P2 | S | Every spend recreates exactly one output at the same payment credential, holding the token, with an inline datum of the parameter shape. The `Immutable` authority arm is never spendable. | The token leaving the script, or a hash-only datum, is "parameter absent" for every reader. | l.643, l.651 | `Immutable → False` is present; no output is inspected |
| C-P3 (⊇ R-B2) | S | `registries`, `anchor`-independent constants (`cutoff_margin`, `min_notice`, `deposit`, `beacon`) and `authority` are equal in the spent and the recreated datum. | The reader refuses a deployment whose registries or constants change (B: `RegistriesChanged`, `ImmutableFieldChanged`); a change is therefore a halt for everyone. | l.813: "the `registries` pair is immutable, and no redeemer rewrites it" | absent |
| C-P4 (= R-B1, R-B3) | S | The three redeemers are the only transitions: *Announce* sets `pending` only when none is set or to move the existing one later, with `start(effective_from) − validity_upper_bound ≥ min_notice`; *Cancel* only under the same notice; *Promote* only when `validity_lower_bound ≥ start(effective_from)`, setting `anchor := (effective_from, start(effective_from))`, `t_epoch := pending.t_epoch`, `pending := none`. `t_epoch ≥ 1`. | The schedule every node derives epochs from; a length changed without notice, or an anchor moved, gives nodes that read before and after different epoch boundaries. | l.659-661, l.653-655; ADR 0048 | deferred (a comment); any signed spend passes |
| C-P5 | S | The authorising credential must sign (key) or be satisfied (script). | Otherwise anyone moves the schedule. | l.651 | present for key credentials; script credentials always fail |

### 7.2 Node registry

| Id | Class | Requirement | Why the reader depends on it | CIP | Scaffold today |
| --- | --- | --- | --- | --- | --- |
| C-N1 ◆ (= R-B4) | R | The datum carries the registration proof (64 bytes) as its last field; the proof verifies under `node_id` over `LP("pubsub/register/v1") ‖ LP(node_id) ‖ LP(operator hash, 28 raw bytes)`. | The reader verifies the proof itself and ignores an entry without a valid one; the field must exist for it to do so. | l.532-536 | field absent from `types.ak`; nothing verifies a proof |
| C-N2 ◆ | S | An entry is spendable only with the operator credential's authorisation. | Otherwise a third party can delete or rewrite another node's entry, changing membership. | l.709, l.718 | present for key credentials (`signed_by`) |
| C-N3 ◆ | E | *Update* and *Retire* recreate exactly one output at the same payment credential with an inline datum in which `node_id`, `operator`, `proof`, `deposit` and `registered_epoch` are unchanged, and whose lovelace is at least the spent output's. | The reader would notice a removed deposit (it re-checks the amount), but only the validator can stop the operator from *taking the deposit out through an "update"* with no withdrawal delay. Without this the delay of C-N6 can be bypassed and the deposit is a cost for one block. | l.703: "stays locked for as long as the entry stands"; l.552 | absent: `Update` checks `topics != []` and a signature, and looks at no output |
| C-N4 ◆ (= R-B7) | R/E | At every continuation the output holds at least `Parameters.deposit` lovelace and `datum.deposit` equals the amount locked; the parameter output is read as a reference input identified by its token. | The reader requires `lovelace ≥ parameters.deposit ≤ datum.deposit`; the validator makes an honest update unable to fall below it by mistake. | l.703 | absent |
| C-N5 ◆ | R | `topics` is non-empty, each element 32 bytes, at most 64 elements; `endpoints` at most 8, each a tagged host (name 1..255 bytes, IPv4 4, IPv6 16) and port 1..65535 (= R-B5, and area C's request). | The reader drops a datum that does not decode and keeps only the first 8 well-formed endpoints; the validator keeps honest tooling inside what readers accept. Under the scaffold's `Endpoint { host: ByteArray, port: Int }` a four-byte name and an IPv4 address are indistinguishable. | l.565-566, l.1618-1621 | `topics != []` on update only; endpoint untagged |
| C-N6 ◆ | E | *Retire* sets `state = Withdrawing { claimable_from }` with `claimable_from = max(e_wait + D, e_last + 1)`, where `e_wait` is the first epoch starting at or after the validity upper bound, `e_last` the last epoch whose start is closer than `min_notice` to the validity upper bound (R-B3), and `D ≥ 1` a constant of the deployment. `Withdrawing → Active` is not a transition. | The reader excludes a withdrawing entry from the next snapshot (CIP l.720) and trusts nothing else about it; the *value* of `claimable_from` matters only on chain, where it is the lock. | l.731-735, l.556-557 | `Retire` checks a signature only; the output is not inspected |
| C-N7 | E | *Claim* succeeds only when `validity_lower_bound ≥ start(claimable_from)` and the entry is `Withdrawing`; it recreates nothing at the registry. | As C-N3: this is the withdrawal delay. | l.730 | `claim_allowed = False` (nothing can ever be claimed) |
| C-N8 | E | The recreated output's address carries no staking credential (or a fixed one named by the deployment). | Not read by the reader. Without it the "locked" deposit can be delegated and earn rewards, contrary to l.552 ("it is not delegated, earns nothing"), which lowers the cost of an identity. | l.552 | absent |
| C-N9 (R-B8, later) | R | A creation guard (a minting policy in the same script as the spending rules) enforcing at creation what the reader checks: proof, deposit, datum shape, `state = Active`. | None: the reader's rules stand without it. It removes junk outputs at the address and lets a wallet see a rejected registration instead of an ignored one. | l.701 | absent |

**Uniqueness.** CIP l.704 ("An identity MUST NOT hold more than one entry") is enforced by
the reader, as already decided: among valid entries with one `node_id` the earliest lineage
wins. No validator requirement follows, but two facts must hold for the reader's rule to be
computable: an update or retirement *spends* the previous entry output (C-N3's "recreates"),
so that lineage is traceable through inputs; and the indexer reports each transaction's
position in the chain and its spending inputs (area B's `ChainTx`).

### 7.3 Topic registry

| Id | Class | Requirement | Why the reader depends on it | CIP | Scaffold today |
| --- | --- | --- | --- | --- | --- |
| C-T1 ◆ | S | An entry is spendable only with the owner credential's authorisation. | Otherwise anyone changes who may publish, or ends a topic. | l.587 | present for key credentials |
| C-T2 ◆ | S | *SetPolicy* recreates exactly one output at the same payment credential whose inline datum equals the spent one except `publication_policy`, which equals the redeemer's argument. A restricted list has at most 256 keys, each 32 bytes, no duplicates. | The reader computes grants at the snapshot and revocations at the confirmed tip from the sequence of policy states of *one lineage*; a "policy change" that also altered `topic_id` or `retention`, or that did not continue the entry, would be a different topic or no topic. | l.585-591 | signature only; the redeemer's policy is not compared with any output |
| C-T3 ◆ | S | *AnnounceEnd* and *CancelEnd* are allowed only while `start(ends_at) − validity_upper_bound ≥ min_notice` (for the epoch being set and, when moving or cancelling, for the epoch currently recorded); an end may be moved later, never earlier; the recreated datum differs only in `state`. | Nodes reading the snapshot for epoch *e* must all see the same answer to "is this topic live in *e*". | l.601-605 | signature only |
| C-T4 | S | *Remove* only when `validity_lower_bound ≥ start(ends_at)`; nothing is recreated. | A topic removed early disappears from the next snapshot without the announced notice. | l.606 | signature only: a live topic can be removed at once |
| C-T5 ◆ | R | `retention ≥ 1` and unchanged by every redeemer; `topic_id` and `owner` unchanged. | The reader rejects `retention = 0` at decode. No redeemer is defined that changes retention or owner (gap G10). | l.580, l.481 | absent |
| C-T6 ◆ | O | No key in a restricted list hashes (BLAKE2b-224) to the owner's key hash. | Not read by the reader. | l.587: "That credential MUST NOT be a publisher key" | absent |
| C-T7 (R-B8, later) | R | A creation guard: the identifier equals `BLAKE2b-256(LP("pubsub/topic/v1") ‖ tx_id ‖ uint32be(index))` of the transaction's first ordinary input in the ledger's order; at most one topic created per transaction; the vector of CIP l.623-633 reproduces. | None: the reader recomputes the derivation from the creating transaction's inputs and lets the earliest valid lineage win. | l.579, l.617-621 | absent |

### 7.4 Cross-cutting

| Id | Class | Requirement | Why | Scaffold today |
| --- | --- | --- | --- | --- |
| C-G1 | S | Every recreated registry and parameter output carries an **inline** datum. | The reader treats a datum hash as no datum; an update with a hashed datum silently deletes the entry and locks its deposit. | not checked |
| C-G2 | S | The datum types are exactly the Plutus Data layouts of area B's section 2.4 (constructor indices, field order), published as test vectors with the validators. Differences from `contracts/lib/types.ak` today: `Parameters` replaces `origin` by `anchor_epoch`, `anchor_slot` and gains `cutoff_margin`, `min_notice`, `deposit`, `beacon`; `NodeRegistration` gains `proof`; `Endpoint.host` becomes a three-way tagged value. | Reader and validator must agree byte for byte on what a datum means. | types differ as listed |
| C-G3 | O | Script credentials as operator, owner or authority either work (the script's own witness is checked) or are rejected at creation. | Today `authorisation.signed_by` returns `False` for a script credential, and creation is unguarded: an entry registered with a script operator can never be updated, retired or claimed. The devnet builders refuse script credentials. | locks funds |
| C-G4 | S | The registry scripts identify the parameter output by its token (a script parameter), and read it as a reference input wherever a rule needs the schedule, the notice or the deposit. | C-P4, C-N4, C-N6, C-N7, C-T3, C-T4 all need the schedule. The dependency is one-way (registry scripts are parameterised by the parameter token; the parameter *datum* names the registry hashes), so there is no cycle. | absent |
| C-G5 | S | Entries are matched by **payment credential**; validators must not assume a particular staking part when locating their own continuing output (except C-N8). | The reader and the indexer query address by payment credential (area B's `TxOutput.payment`). | n/a |

### 7.5 What the devnet does instead

The devnet chain runs no validator. The reader rules of area B are the validation; the
builders of `src/devnet/tx.rs` are the honest wallet. Tests that need a hostile transaction
(an update that drops the deposit, a second parameter output, an entry with a bad proof)
construct a `DevnetTx` by hand; area B's reader tests cover what the reader does with them.

---

## 8. CIP gaps

Places where the CIP is silent, ambiguous or, in this area's judgement, wrong, with the
resolution the reference implementation takes. These go to
`pubsub-node/docs/cip-feedback.md` (the CIP text itself is read-only to the implementation).

- **G1. The application interface is undefined.** The CIP places MUSTs on what "the
  application" is told (l.455, l.463, l.475, l.477) and never says what a delivery
  carries beyond "with its sequence number", how a gap report is addressed (per topic and
  publisher is implied), or whether notifications are edge- or level-triggered. *Resolution:*
  the event set of 2.6, which renders area D's notification model; the CIP should list the
  minimum fields of a delivery (topic, publisher, sequence, parent, timestamp, payload,
  message hash, whether late) and of a gap report.
- **G2. A publisher's own state across restarts is unspecified.** l.418 forbids two contents
  under one sequence number but says nothing about a publisher that lost its counter.
  Catch-up cannot settle it ("it does not prove that no later message exists", l.469).
  *Resolution:* area D's write-ahead cursor; with no cursor the node refuses to sign until a
  catch-up round completed, then continues after its highest own message found. The CIP
  should state the obligation (durable sequence state) on publishers.
- **G3. How a non-member publishes is unspecified.** l.566 lets a registered node publish on
  an open topic that its entry "need not list", and l.693 lets a key with no node publish
  through "a PubSub node run by the publisher key holder". Links exist only between members
  of the topic (l.400), so a node that does not list the topic has no link to inject on.
  *Resolution:* the injecting node must itself list the topic; otherwise the request is
  refused with `topic_not_subscribed`. The CIP should either require that or define an
  injection path.
- **G4. Whether a node may accept already signed messages from a local application** is not
  stated; l.693 implies it. *Resolution:* yes, over the local interface only
  (`publish_signed`), with the same checks as any received message.
- **G5. Payload size and publication rate have no value and no home.** l.831: "Payload-size
  and publication-rate limits remain to be defined". A cap must be identical across a
  deployment, or a node with a smaller cap silently cuts larger messages out of its subtree.
  *Resolution:* 65,536 bytes as a constant of the software (areas A and C); no local rate
  limit in version 1. The CIP should make the cap a parameter-output field or a fixed
  protocol constant.
- **G6. "Configured with the script hash of the parameter output" (l.641) is not enough to
  find or identify a deployment.** The recommended uniqueness token (l.643) needs a policy
  id and asset name; the same script bytes have the same hash on every Cardano network, so
  the network must be named too; and the indexer needs to know which network it serves.
  *Resolution:* `parameter_script_hash`, `parameter_token`, `network_magic`. The CIP should
  define the deployment identifier (and say whether the handshake binds the network).
- **G7. Deployment-wide values with no shared, checkable home.** The confirmation depth
  (l.746, "a deployment SHOULD require"), the bucket table's identity (l.279), *k* and *C*
  (l.332, "MUST publish"), and *μ*, *δ*, *p*, *A* (l.649) are all "declared by the
  deployment", but a node cannot tell that it runs the profile its peers run; a wrong
  confirmation depth in particular makes snapshots differ with no diagnostic. *Resolution:*
  a required `[profile]` table and a digest shown to the operator. The CIP should either
  put the agreement-critical ones (confirmation depth, table version) on chain or define a
  profile identifier that nodes can compare.
- **G8. Nothing consumes *μ*, *δ*, *p*, *A* at run time.** l.649 says a node "reads them
  from its configuration at startup", l.778 that the draft "does not require a node to
  derive" anything from them. *Resolution:* declared, range-checked, digested, displayed.
  The CIP should say what a node does with them, or drop the requirement to read them.
- **G9. Creation-time rules are assigned to "the validator", which cannot see creation.**
  l.579 ("The validator MUST check both the creation count and the derived identifier"),
  l.701 ("The on-chain registration rules MUST enforce …") and l.704 describe checks at the
  moment an output is created; a spending validator runs only when an output is spent, and
  l.493 leaves "the validator implementation … to the deployment". *Resolution:* reader
  rules (area B) now, a minting-policy creation guard later (C-N9, C-T7). The CIP should
  say that entries are authenticated by a token or by reader rules, and which.
- **G10. Fields no redeemer changes, without saying they are immutable.** Topic `retention`
  and `owner`, node `operator`, parameter `authority`: the redeemer lists (l.1553-1605) have
  no arm for them, and the text never says they are fixed. *Resolution:* immutable (C-T5,
  C-N3, C-P3).
- **G11. The deposit "earns nothing" (l.552) but nothing prevents the entry address from
  carrying the operator's staking credential.** *Resolution:* requirement C-N8.
- **G12. The registry CDDL is not expressible as a script datum** (`null`, `text`, untagged
  unions, a bare 28-byte `credential` that loses the key/script distinction, l.1533-1622).
  Recorded by area B; repeated here because the contract requirements depend on it (C-G2).
- **G13. A node that is running but not in the current snapshot.** l.705 and l.720 imply it
  takes part in no topology; the CIP does not say whether it may still serve recovery
  requests from its cache, deliver cached messages to its application, or accept local
  publish requests. *Resolution:* no links, hence none of these; local publish requests are
  refused with `not_participating`.
- **G14. Restart within an epoch.** The admissions budget "is NOT restored when a link is
  severed" (l.345) and "A node MUST count an admission as it grants it" (l.344); a restarted
  process has forgotten its count, and a peer that restarts and re-dials is a second
  admission against the acceptor's budget unless the old entry is still held (l.401). An
  acceptor could thus lock out an honest peer that restarts often, and a node could reset
  its own budget by restarting. *Resolution:* version 1 does not persist the admission
  count (a risk, section 9); area A makes the restarted node's selection identical within
  the epoch, so it re-dials the same peers. The CIP should say whether the budget survives
  a restart.
- **G15. Topics have no name and no display form.** A topic is 32 bytes derived from a
  spent input; the entry carries no label, and only node identities have a display encoding
  (l.542). Applications must exchange 64 hexadecimal characters out of band (l.1169 lists
  this as open). *Resolution:* hex everywhere; aliases exist only in the devnet manifest.
- **G16. The endpoint has no transport.** `endpoint = [host, port]` (l.1618) does not say
  which transport listens there, and nothing lets a node check that its registered endpoint
  is the one it is listening on. *Resolution:* TCP (already decided); the status shows the
  bound address so an operator can compare; no automatic check.
- **G17. Small-topic advice is not normative and is per-topic, while *k* and *C* are single
  configured values.** l.367 says a deployment "should set the serving cap to *C* ≥ *N*T − 1"
  and "on the order of ten participants should raise the pick count until the topology is
  complete". A node on a 30-member topic and a 20,000-member topic cannot satisfy both with
  one *C*. *Resolution:* area A applies the rule per topic automatically; `[profile]` holds
  the large-topic values. The CIP should make the per-topic rule normative with exact
  thresholds.

---

## 9. Risks, and what version 1 leaves out

**Risks.**

1. **Dependence on four other designs.** Every signature in section 6 is quoted from a
   document that may change in synthesis. The parts of this area with no such dependence
   (commands, configuration parsing, local-interface codec, hub, manifest) are scheduled
   first.
2. **A testnet deployment is blocked on the contracts, not on the node.** With the scaffold
   as it stands a deposit can be withdrawn through an "update" (C-N3), a claim can never
   succeed (C-N7), the parameter output is not unique (C-P1) and its schedule can be
   rewritten at will (C-P4). "By changing configuration only" holds for the node binary; it
   presupposes validators meeting section 7 and a deployed parameter output.
3. **The local interface can make the node sign.** Its only protection is the socket's file
   mode (or the loopback address). A `tcp:` local-interface address on a shared machine
   exposes signing to every local user; the documentation says so and the default is the
   Unix socket.
4. **Process-test flakiness.** Mitigations are in E12; the remaining exposure is a machine
   so loaded that 30 s deadlines are exceeded, and area B's file-lock retry (5 s) under many
   parallel writers. Each scenario has its own chain directory, so writers do not contend
   across tests.
5. **Logical time can hide real-time bugs.** The chain-log clock removes wall-clock
   behaviour from eleven of thirteen scenarios. `wall_clock_smoke` and
   `koios_configuration` run on the system clock, but only assert eventual states.
6. **Status cost.** With a watcher attached, `status()` is recomputed after every event
   (it walks the node's links and, for restricted topics, the policy keys). This is a
   diagnostic path; with no watcher it costs one atomic read per event.
7. **`serde_json` feature unification** (3.1 item 5) is a standing obligation on every
   later dependency change.
8. **Notification loss on lag.** A slow application loses notifications beyond the ring and
   is told how many; it can re-read state (`gaps`) but not the lost message bodies through
   this interface.
9. **Admission budget and restarts** (G14): a node that restarts mid-epoch starts with a
   fresh budget.
10. **A wrong `[profile]`** is not detected by peers; the digest is for humans.

**Left out of version 1.**

- Building, signing and submitting transactions on a Cardano network (E15); wallet
  integration; the `claim` path.
- Authentication, TLS or remote access on the local interface; HTTP, gRPC or WebSocket
  surfaces; a metrics endpoint. Counters are those of `status` and of area C's
  `TransportStats`.
- Re-reading configuration without a restart; key rotation; encrypted key files.
- A supervisor with restart policies: `devnet up` starts and stops, nothing more.
- Publication rate limiting on the local interface.
- Persisting the admission count across restarts.
- Operator-configured fallback links for degraded mode (area B leaves them out as well).
- Publishing on a topic the node does not list (G3).
- Enumerating the cache through the local interface (only by hash, through recovery
  internals); replay beyond the notification ring.
- Windows process tests.
- A bucket-table override of any kind (E13).
