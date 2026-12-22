# Configuration of a node

A node of the reference implementation is configured by one TOML file. The
file is read once, when the node starts. This page lists every key the file
can have, what each takes, and what is refused.

The same rules hold for every file:

- **A key the node does not know is refused**, in every table. A misspelt
  key stops the node; it is never ignored.
- **A value out of its range is refused.** The message names the key as the
  file writes it (`profile.pick_count`) and says what the key takes. The
  first setting found wrong is the one reported.
- **A relative path is resolved against the directory of the file**, not
  against the directory the node is started in.
- **The file is at most 262,144 bytes**, is a regular file, and is UTF-8
  text. A longer file is refused before it is parsed.
- **No secret is written in the file.** The file names the files that hold
  secret keys and the control token, and the environment variables that
  hold the indexers' tokens. It never holds any of them.
- **A refusal does not repeat what the file holds.** The message names the
  file, the line and the column, or the key, and says what belongs there.
  It never shows the value it found, so a key file or a token file named
  as the configuration by mistake is not printed.
- A time is stated in milliseconds, in a key that ends in `_ms`, and is
  between 1 and 86,400,000 (one day).

Three example files are kept with the tests and are read by them, so they
stay valid: `tests/fixtures/config/devnet-node.toml` (a devnet),
`tests/fixtures/config/preview-node.toml` (the Cardano preview network) and
`tests/fixtures/config/every-key.toml` (every key a devnet file can hold,
with values other than the defaults). The preview file holds the indexer's
keys but the two `_secondary` ones.

## A small file

```toml
[node]
key_file = "node.sk"
data_dir = "data"

[deployment]
parameter_script_hash = "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425"

[chain]
source     = "devnet"
devnet_dir = "../chain"

[transport]
listen                  = "127.0.0.1:4100"
allow_private_addresses = true

[profile]
pick_count           = 10
admission_budget     = 24
adversarial_fraction = "1/5"
failure_target       = "1/10000"
honest_downtime      = "0/1"
adversary_identities = "all"
confirmation_depth   = 0
population_min       = 1
population_max       = 40
beacon_bias_bits     = 0
```

The tables `[node]`, `[deployment]`, `[chain]`, `[transport]` and
`[profile]` are required. `[epoch]`, `[control]`, `[recovery]`, `[log]`,
`[transport.limits]` and `[[publisher]]` are optional.

## `[node]`

| Key | Required | Takes |
| --- | --- | --- |
| `key_file` | yes | The path of the node's secret key file, as `pubsub-node key generate` writes it. |
| `data_dir` | yes | The path of the directory the node keeps its files in. |
| `worker_threads` | no | The number of worker threads, 1 to 1,024. Without the key the node uses as many as the machine has processors for it. |

A path is not empty and holds no NUL character. The files themselves are
opened when the node starts, not when the configuration is read.

`data_dir` is not the path of a secret key file, neither `key_file` nor
the `key_file` of a `[[publisher]]` table.

On Unix a running node holds a lock on `<data_dir>/node.lock` until it
has stopped, its last state written. A second node on the same data
directory does not start while it is held, and exits with code 1. On
other systems, and on a file system that gives no locks (some network
and user-space ones), no lock is taken and the node says so in its log:
run one node on a data directory.

## `[deployment]`

| Key | Required | Takes |
| --- | --- | --- |
| `parameter_script_hash` | yes | The hash of the deployment's parameter script: 56 hexadecimal digits. |
| `parameter_token` | with `source = "koios"` | The token that marks the parameter output: the minting policy (56 hexadecimal digits), a dot, and the asset name in hexadecimal digits (32 bytes at most, and it may be empty). Optional on a devnet. |
| `network_magic` | with `source = "koios"` | The network magic of the Cardano network (1 preprod, 2 preview). Refused on a devnet. |

Everything else about a deployment is read from the chain: the epoch
length, the registry scripts, the topics and who may publish on them. None
of it is a key of this file, and a file that states one is refused.

## `[chain]`

| Key | Required | Takes |
| --- | --- | --- |
| `source` | yes | `"devnet"` or `"koios"`. |
| `devnet_dir` | with `"devnet"` | The directory of the devnet's chain. Refused with `"koios"`. |
| `devnet_clock` | no | `"system"` (default) or `"chain-log"`: where a devnet node takes the time from. Refused with `"koios"`. |
| `indexer_url` | with `"koios"` | The address of the indexer. Refused with `"devnet"`. |
| `indexer_url_secondary` | no | The address of a second indexer, asked so that the first is checked. It must be another address than `indexer_url`: see below. Refused with `"devnet"`. |
| `indexer_token_env` | no | The **name** of the environment variable that holds the indexer's token: letters, digits and underscores, not beginning with a digit, 128 characters at most. Sent to `indexer_url` only. Refused with `"devnet"`. |
| `indexer_token_env_secondary` | no | The **name** of the environment variable that holds the second indexer's token, written as `indexer_token_env` is. Without it the second indexer is asked without a token: the first indexer's is never sent to it. Refused without `indexer_url_secondary`, and with `"devnet"`. |
| `poll_interval_ms` | no | How long the reader waits between two readings of the chain. Default 200 with a devnet, 5,000 with an indexer. |

An indexer's address is `https://…`, or `http://…` to a loopback address
written out (`http://127.0.0.1:…`, `http://[::1]:…`). A name is not taken
over `http://`, not even `localhost`, and an address with user
information, a query or a fragment is refused over either scheme.

Two addresses are the same address when their scheme, host, port and
path are the same. The host's name is compared without regard to letter
case, and a port that is not written is the port of the scheme (443 for
`https://`, 80 for `http://`), so `https://Indexer.Example:443/api/` and
`https://indexer.example/api` are one address and are refused as a pair.
The node cannot tell whether two different addresses lead to one server:
choosing two indexers run by two parties is the operator's part.

With a second indexer the node takes from the chain only what both
indexers say alike: the blocks, the transactions at the registries, the
ledger's epoch nonces, and the clock when the node first reads it. Where
they differ the node holds, as when an indexer does not answer, and goes
on once they agree again. While they differ on the clock the node is
starting; once it reads the chain, a disagreement shows in its status as
`"chain":"unavailable"`, and its log says that the sources disagree. It
reads as far as the lower of the two tips.

The node trusts its indexers for confirmed history: what an indexer
gives as confirmed is taken as the chain's, as a node that reads a chain
through another's node trusts that node. A second indexer turns one
indexer's error into a hold, not into a wrong epoch, so long as the two
do not err alike. The reader has been tested against answers written from
the indexer interface's published shapes, not against a running indexer:
that check comes before a node runs on a public network.

`source = "koios"` needs a build with the `indexer` feature. A build
without it refuses the file and says so; the default build has no TLS
stack and reads a devnet only.

## `[epoch]`

| Key | Default | Takes |
| --- | --- | --- |
| `degraded_policy` | `"hold"` | What the node does when an epoch ends and the next cannot be read: `"hold"` keeps the links of the ended epoch for a bounded time, `"stop"` stops taking part at once, `"freeze"` holds as `"hold"` does and then goes on in frozen epochs (below). |
| `redial_interval_slots` | 30 | How many slots pass between two dial passes of an epoch, once the first retries after its start are done. At least 1. |
| `max_hold_epochs` | 1 | For how many epoch lengths the links of an ended epoch are kept under `"hold"`, and under `"freeze"` before the node freezes. Any whole number. |
| `pinned_epoch` | none | With `pinned_snapshot`, a checkpoint the node runs frozen on from its start: the epoch. Taken only with `degraded_policy = "freeze"`. |
| `pinned_snapshot` | none | With `pinned_epoch`: the digest of that epoch's snapshot, 64 hexadecimal digits. |

**A long hold has a cost.** While a node holds an ended epoch it acts on
the publication policies of that epoch. As long as the reader can read the
chain the node is told what the chain revokes, however long the hold is.
While the reader cannot read the chain, nothing the chain revokes reaches
the node, and `max_hold_epochs` is the only limit on the time the node
goes on accepting publications under policies it cannot refresh. A very
large value is no limit at all. Choose the longest outage of the chain
source you are willing to ride through with stale policies, and no more.

### Frozen epochs

**`"freeze"` is not part of CIP-0201.** It is an extension of this
implementation for a deployment whose chain may be away for longer than
it would hold an epoch, and every node of a topic has to run it for it
to help. A node that freezes and one that holds or stops leave each other
once their epochs differ.

Under `"freeze"`, when the hold of an ended epoch runs out, or at once
when the parameters of the next epoch cannot be read, the node goes on
in a frozen epoch instead of stopping. A frozen epoch has the snapshot
and the narrowings of the last epoch the chain gave, the slots its
schedule gives the index, and randomness derived from that epoch's, one
step for each index after it. Two nodes with the same last epoch are in
the same frozen epoch with the same randomness, whenever each began to
freeze, and so find each other. At the end of a frozen epoch the next
one follows at once. When the chain gives the inputs of the frozen index
or of a later one again, the node installs them and leaves frozen
epochs. A snapshot that the chain shows to have changed is no base to go
on from: the node stops then, as it would under `"hold"`.

The cost is the one of a long hold, with no limit: the node acts on
the publication policies of the last epoch the chain gave for as long as
the chain is away. Its status says that it is frozen and since when
(`frozen` in the [status](local-interface.md#the-status)), and the
notification stream says when it enters frozen epochs and when it leaves
them.

Frozen epochs are predictable: anyone can compute their links for as
long as the chain is away, though nobody can choose them by registering,
since nobody can register. What an attacker who can choose the moment
the chain stops gains from that has not been analysed.

A node that freezes keeps the last four epochs it installed from the
chain, and the chain's clock, in `epochs/` in its data directory, so that
a node restarted while the chain is away starts from them. Restarted, it
reads the slot from the kept clock at once, and freezes on the greatest
kept epoch once it knows the chain is away (the chain cannot be read, or
its last block is an epoch's length old) and that epoch's hold has run
out, or the next epoch is known to be unreadable, as it would have had it
kept running. A file there that is not whole, whose snapshot is not the
one its name states, or whose slots are not the ones its schedule gives,
is passed over.
The files are checked for damage, not signed: a file put there or
imported is trusted as the node's own.

**A pinned checkpoint.** With `pinned_epoch` and `pinned_snapshot` the
node takes nothing from the chain: it runs frozen epochs on the pinned
epoch from its first slot. The pinned epoch has to be kept in `epochs/`
with that snapshot, or the node does not start. To give it a node that
never installed it, export it on a node that did, with
`pubsub-node ctl --config <node.toml> snapshot export --out <file>
[--epoch <n>]` (which reads that node's data directory and prints the
epoch and its snapshot's digest), and start the other with
`pubsub-node run --config <node.toml> --import-snapshot <file>`. A file
that is not an epoch, or is another deployment's, is refused, and so is
one the node would not start from: under a pin, any but the pinned epoch
with the pinned snapshot; without one, an epoch before one already kept,
or the same epoch on another snapshot than the kept one.
The pinned epoch's file is kept however many epochs are kept after it.
A pinned node that never kept the chain's clock reads the slot only once
the chain's clock can be read.

## `[transport]`

| Key | Required | Takes |
| --- | --- | --- |
| `listen` | yes | The IP address and port the node listens on for peers: `127.0.0.1:4100`, `[::1]:4100`. Port 0 lets the system choose. A name is not taken. |
| `allow_private_addresses` | no | `true` lets the node dial peers at loopback, link-local and private addresses. Default `false`, so that a registry entry cannot point the node's dials at its own machine or the network behind it. A devnet on one machine needs `true`. |
| `jitter_seed` | no | A whole number that fixes the transport's random waits. For tests only; leave it out otherwise. |

### `[transport.limits]`

Every key is optional. A key that is absent leaves the transport's own
default in place. A count is 1 at the least, except the frame size.

| Key | Default | Takes |
| --- | --- | --- |
| `max_frame_payload` | 1,048,576 | The largest frame, in bytes. At least 263,168, which holds the longest message of the protocol, and at most 1,048,576. Leave it out unless you have a reason: a smaller value saves nothing a peer can make the node spend. |
| `max_pending_inbound` | 64 | Accepted connections that are in their handshake at once. One accepted beyond that is closed at once. At most 65,536. |
| `hello_timeout_ms` | 1,000 | The time an accepted connection has to send its first handshake message. |
| `handshake_timeout_ms` | 5,000 | The time a handshake has in all. |
| `connect_timeout_ms` | 5,000 | The time opening a connection to one address has. |
| `dns_timeout_ms` | 5,000 | The time one name lookup has. |
| `max_name_lookups` | 8 | Name lookups in flight at once. At most 1,024. |
| `dial_budget_ms` | 15,000 | The time all attempts to reach one peer have together. |
| `max_endpoints_per_peer` | 4 | Endpoints of a peer one dial looks at. At most 64. |
| `max_addrs_per_name` | 4 | Addresses of a name one dial looks at. At most 64. |
| `write_timeout_ms` | 30,000 | The time a connection has to take one frame. A peer whose connection takes nothing for that long loses its session. |
| `close_drain_ms` | 2,000 | The time a session this node closes has to finish what it was writing and say that it closes. |
| `inbound_window` | 1,024 | Frames delivered to the node and not yet applied by it. Beyond that the node reads nothing more from its peers. At most 1,048,576. |
| `control_queue` | `[256, 1048576]` | Link messages that wait to be written on one session, as `[frames, bytes]`. None is dropped: a session whose peer lets this queue fill is closed. |
| `data_queue` | `[1024, 8388608]` | Publications that wait to be written on one session. They wait by topic. When one more does not fit, the oldest of the topic with the most bytes waiting are dropped for it. |
| `recovery_queue` | `[64, 16777216]` | Recovery messages, requests and answers together, that wait to be written on one session. One offered beyond it is dropped. |
| `shutdown_flush_ms` | 2,000 | The time the sessions have, when the node stops, to write what waits on them and say that they close. |
| `dial_queue` | `[256, 1048576]` | What may wait for a dial to one peer to complete. A frame offered beyond it is dropped. |
| `dial_queue_age_ms` | 30,000 | The longest a frame may wait for a dial. |
| `max_sessions` | 512 | Sessions in all. At most 65,536. |
| `max_inbound_sessions` | 384 | Sessions a peer opened. At most 65,536, and not above `max_sessions`. |
| `max_pending_per_source` | 4 | Unfinished inbound handshakes from one address. At most 65,536. A devnet, whose nodes all come from one address, raises it. |
| `accept_rate_per_source` | `[16, 2]` | Inbound connections from one address. A devnet raises it too. |
| `ping_after_ms` | 20,000 | The silence after which a session is pinged. At least 5,000: a peer on default settings answers one Ping in 5 s, and a session that pings sooner is not answered and is given up. |
| `dead_after_ms` | 60,000 | The silence after which a session is given up. Above `ping_after_ms`. |
| `unlinked_grace_ms` | 60,000 | The time a session without a link is kept. |
| `maintenance_interval_ms` | 5,000 | The time between two passes over the sessions. |
| `stable_after_ms` | 30,000 | The time after which a session counts as stable, and the waits between dials of its peer start anew. |
| `violation_cooloff_ms` | 60,000 | The time a peer that broke the protocol is not dialled or accepted. |
| `control_in` | `[256, 32]` | Link messages taken from one session. |
| `data_in_frames` | `[2048, 256]` | Publications taken from one session, in frames. At the least: a session may bring half as much again as the node may take of the topics it carries (`topic_rate_bytes` and `topic_burst_bytes`, with what is allowed beside them), counted at 256 bytes a frame. |
| `data_in_bytes` | `[8388608, 1048576]` | Publications taken from one session, in bytes. At the least, as above. |
| `recovery_request_in` | `[2, 4]` | Recovery requests taken from one session, and sent on one: a peer that is asked faster stops reading. |
| `recovery_response_in_frames` | `[2, 16]` | Recovery responses taken from one session, in frames. |
| `recovery_response_in_bytes` | `[526336, 4194304]` | Recovery responses taken from one session, in bytes. |
| `recovery_out_rate` | `[8388608, 4194304]` | Recovery bytes sent to one session. |

A queue is `[frames, bytes]`: 1 to 1,048,576 frames, and bytes between
`max_frame_payload` and 1,073,741,824, so that a queue always has room for
one frame of the largest size. An array of any other length than two is
refused.

A rate is `[burst, per second]`: what may be used at once, and what
comes back in a second, each between 1 and 1,099,511,627,776.

`command_queue`, which earlier versions of this page listed, is not a key:
it bounded a task the transport does not have.

## `[profile]`

The deployment profile: the numbers the deployment was sized with. **All
ten keys are required and none has a default.** Every node of a deployment
states the same ten values.

| Key | Takes |
| --- | --- |
| `pick_count` | How many peers a node picks on each topic. At least 1. |
| `admission_budget` | How many peers a node admits on each topic beyond those it picked. |
| `adversarial_fraction` | The fraction of nodes assumed adversarial, as `"n/d"`. Below 1. |
| `failure_target` | The probability of failure the deployment accepts, as `"n/d"`. Above 0. |
| `honest_downtime` | The fraction of honest nodes assumed down, as `"n/d"`. Below 1. |
| `adversary_identities` | How many identities the adversary is assumed to register: `"all"` or a whole number. |
| `confirmation_depth` | How many blocks deep a block is before the node reads it. At least 10 with `source = "koios"`, where the chain can replace its last blocks; any value on a devnet. |
| `population_min` | The smallest number of nodes on a topic the profile was computed for. |
| `population_max` | The largest. Not below `population_min`. |
| `beacon_bias_bits` | The bias of the epoch randomness the profile tolerates, in bits. At most 256. |

A fraction is written as two whole numbers with a slash, `"1/5"`, with no
spaces and no sign. The denominator is not zero and the fraction is at
most 1. `"2/10"` and `"1/5"` are the same value.

### The profile digest

The ten values have one digest, which a node shows so that operators can
compare nodes without comparing files: two nodes with the same digest
state the same profile. It is

```
SHA-256( LP("pubsub-node/profile/v1")
         ‖ u64(pick_count) ‖ u64(admission_budget)
         ‖ u64(adversarial_fraction.n) ‖ u64(adversarial_fraction.d)
         ‖ u64(failure_target.n)       ‖ u64(failure_target.d)
         ‖ u64(honest_downtime.n)      ‖ u64(honest_downtime.d)
         ‖ ( 0x00  for "all"  |  0x01 ‖ u64(count) )
         ‖ u64(confirmation_depth)
         ‖ u64(population_min) ‖ u64(population_max)
         ‖ u64(beacon_bias_bits) )
```

where `u64(n)` is the number `n` as eight bytes, most significant first,
`LP(x)` is the length of `x` in bytes as **four** bytes, most significant
first, followed by `x` (here `00 00 00 16` and the 22 bytes of the tag),
and each fraction is in lowest terms. The profile of the small file above
has the digest
`c3f5d9c80fe13127a14a0add821491d04487e44702b937d4dc11d2e0fd67a753`.

## `[control]`

The local interface, through which an application on the same machine
publishes and is told what arrives.

| Key | Default | Takes |
| --- | --- | --- |
| `listen` | `unix:<data_dir>/control.sock` | `unix:<path>` for a Unix socket, or `tcp:<address>:<port>` for TCP on a loopback address (`tcp:127.0.0.1:4200`, `tcp:[::1]:4200`). Any other address is refused. The socket's path is not the path of a secret key file. |
| `token_file` | none | The path of the file that holds the token a TCP connection has to prove it knows. Required with `tcp:`. Refused with `unix:`, where the mode of the socket's file is the protection. Never a secret key file: what this file holds is shared with every application that connects. |
| `notification_buffer` | 4,096 | How many notifications are kept for an application that reads slowly. 16 to 1,048,576. The node also keeps at most 64 MiB of them, counting each with what it holds, whatever this says: of messages it keeps fewer than 200,000 even if their payloads are empty, and about 1,000 if each has the largest payload. |

## `[[publisher]]`

A node publishes under its own key. Each `[[publisher]]` table names one
more secret key file the node may sign publications with.

| Key | Required | Takes |
| --- | --- | --- |
| `key_file` | yes | The path of a secret key file: an Ed25519 key, or, in a build with the `pq-signatures` feature, an SLH-DSA-SHA2-128s key (below). |

At most 256 tables, and no file twice. Two tables that name one file are
refused by their places in the file, counted from 1 ("tables 2 and 4 of
[[publisher]]"), and not by the path they state.

## `[recovery]`

Every key is optional. Times are in ticks, sizes in bytes, retention in
complete epochs.

| Key | Default | Takes |
| --- | --- | --- |
| `gap_grace_ticks` | 2 | How long a gap may stay open before the application is told and recovery starts. 0 tells at once. |
| `request_timeout_ticks` | 10 | How long a peer has to answer a request. At least 1. |
| `range_peers_per_pass` | 3 | How many peers are asked for a missing range before it rests. 1 to 255. |
| `retry_ticks` | 60 | How long a range that was not found rests before it is asked for again. At least 1. |
| `reask_ticks` | 1,800 | The longest a peer or a range is left alone after repeated failures. At least 1. |
| `catchup_peers` | 3 | How many peers a catch-up round asks. 1 to 255. |
| `catchup_peers_max` | 6 | How many it asks at most when answers are missing. Not below `catchup_peers`; at most 255. |
| `catchup_fallback_ticks` | 5 | How long a catch-up round asks only the peers the node picked itself. |
| `catchup_refresh_ticks` | 600 | How long after a catch-up round the next begins. 0: never. A message published while its publisher holds no link is sent to nobody when links form: its peers read it with the stream's next message, or at their next catch-up round, up to this long later. The publication's `forwarded_to: 0` says so. |
| `catchup_max_pages` | 256 | How many further pages of a catch-up answer are asked of one peer. At most 65,535. |
| `max_inflight_total` | 8 | Requests for missing ranges unanswered at once. 1 to 255. |
| `max_inflight_per_peer` | 2 | Requests to one peer unanswered at once. 1 to 255. |
| `backfill_window` | 1,024 | How far below a stream's head missing positions are asked for. At least 1. |
| `gap_horizon_extra_epochs` | 1 | How many epochs beyond the retention a position may stay missing before the node stops asking. |
| `max_gaps_per_stream` | 64 | Missing ranges tracked for one stream. At least 1. |
| `max_streams_per_topic` | 65,536 | Streams tracked on one topic. At least 1. |
| `topic_rate_bytes` | 262,144 | What the node accepts from its peers of one topic in a tick, over all its publishers. A quarter of it is allowed beside it for the missing messages the node asks for. It writes a topic to each of its peers at both together a second. From 32,768 to 67,108,864, and not above `topic_burst_bytes`. |
| `topic_burst_bytes` | 1,048,576 | The most it accepts of one topic at once. Beside it are a quarter of it, and 294,912 at the least, for what the node asks for, and on a restricted topic room for one message of the largest size from each listed publisher. From 147,168 to 268,435,456. |
| `default_retention_epochs` | 2 | The retention of a topic that states none. At least 1. |
| `max_retention_epochs` | 64 | The longest retention the node honours. At least 1. |
| `store_max_bytes` | 536,870,912 | The most bytes of messages the node keeps. |
| `stream_max_bytes` | 16,777,216 | The most it keeps for one publisher on one topic. Room for two messages of the largest size at the least, and not above `store_max_bytes`. |
| `serve_peer_capacity_bytes` | 4,194,304 | The most one peer can be served at once. Room for one request with the largest response at the least. |
| `serve_peer_refill_bytes` | 65,536 | What one peer's allowance regains in a tick. |
| `serve_global_capacity_bytes` | 16,777,216 | The most all peers together can be served at once. Twice the smallest capacity of one peer at the least. |
| `serve_global_refill_bytes` | 1,048,576 | What the allowance of all peers regains in a tick. |
| `persistence` | `"tracker-only"` | What is written to disk: `"off"`, `"tracker-only"` or `"tracker-and-bodies"`. |
| `snapshot_interval_ticks` | 30 | How often the sequence tracking is written while it has changed. |
| `fresh_start` | `false` | `true` is your statement that the keys of this node have never published in this deployment. Without it a node that has no record of its own publications does not publish until its peers have told it where it stood. |

A setting below its minimum or above its maximum, or one of the three
relations not held, is reported under the key `recovery` with the name of
the setting.

The two `topic_` settings bound what the node uploads and downloads, too:
of a topic that is kept at its budget each of the node's links carries
that much. They should be close to those of the other nodes: a node whose
budget is less than two thirds of its peers' can stop reading what they
send, once a session carries several topics (ADR 0074).

With `persistence` other than `"off"` the node keeps its recovery state
in `<data_dir>/recovery`: where each of its own streams stands (written
before a publication leaves the node), the sequence tracking of every
stream (written every `snapshot_interval_ticks`, at each epoch and at
shutdown), the evidence of two contents and, with `"tracker-and-bodies"`,
the messages it holds. After a restart on the same data directory it is
not told again of what it had accepted by the last time its tracking was
written, and it continues its own streams without waiting for its peers.

What it keeps belongs to one deployment: a node of another deployment
does not start on it. A cursor file, or the `deployment` file, that is not
what the node wrote refuses the start and is named in the refusal. Do not
simply move a cursor file away: without it the node no longer knows where
its stream stood, and must learn it from its peers before it publishes
(see `fresh_start`). A tracking file that is not sound is set aside as
`tracker.snapshot.corrupt` and the node starts without it; a message or
evidence record cut short by a crash is dropped.

A node with `persistence = "off"` keeps nothing: restarted, it learns
where its own streams stood from its peers before it publishes, and once
they no longer hold its last message it may number its streams from 0
again. It does not start on a data directory that holds where an earlier
run's streams stood, because a later run that keeps its state would go on
from there; move `recovery` away first. A node that can no longer write
where its stream stands stops; one that cannot write the rest goes on and
reports `persistence_degraded`.

Whether a node keeps a list of everything it received is not a setting: a
node started from a file never keeps one, because nothing would bound it.
A file that states `delivery_record` is refused like any unknown key.

## `[log]`

| Key | Default | Takes |
| --- | --- | --- |
| `level` | `"info"` | `"trace"`, `"debug"`, `"info"`, `"warn"` or `"error"`. |
| `format` | `"text"` | `"text"` or `"json"`. |

`pubsub-node run --log-level` and `--log-format` take the place of these
two for one run.

## Keys and tokens

`pubsub-node key generate --out node.sk` makes a key and writes its secret
key file, readable by its owner only. It refuses a path where anything
exists, so a key file is never replaced. It prints the public key as two
lines: the Bech32 form (`pubsub1…`) and 64 hexadecimal digits.
`--public-out <file>` also writes the public key to a file, which must be
another file than `--out`.

`pubsub-node key show --key node.sk` prints the same two lines for an
existing key file.

A build with the `pq-signatures` feature (`cargo build --release
--features pq-signatures`) also signs and verifies SLH-DSA-SHA2-128s, the
post-quantum scheme a restricted topic may list a publisher key under.
`pubsub-node key generate --scheme slh-dsa-sha2-128s --out pub.sk` makes
such a key. Its file starts with the scheme's name, so that it cannot be
taken for an Ed25519 key. Its public key has no Bech32 form: it is printed
as the scheme's tagged key in hexadecimal (72 digits, starting `01000401`),
which is what `ctl publish --publisher` and the devnet's `set-policy`
take, and then as 64 hexadecimal digits. Such a key can only publish, from
a `[[publisher]]` table: it cannot be a node's own key, and `key
registration-proof` refuses it. A build without the feature refuses its
file, and drops the messages signed under it that it is handed: it cannot
check them. It says so in its log once for each topic it is a member of
that lists such a key.

`pubsub-node key registration-proof --key node.sk --operator <56 hex>`
prints the proof that binds the key to the operator credential whose hash
is given: 128 hexadecimal digits.

No command prints a secret key. A secret key file that others can read is
refused.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command did what it was asked. |
| 1 | It failed while it ran, or another node runs on its data directory. |
| 2 | The command line, the configuration file, a key or token file, a token's environment variable, the permissions of the data directory or of the local interface's directory, the state kept in the data directory or an imported epoch cannot be used; or the deployment the chain names is one the node does not take part in. |
| 3 | A running node refused what it was asked. |
| 4 | A running node did not reach what was waited for in the time given. |
