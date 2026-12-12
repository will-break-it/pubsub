# Running a devnet

A devnet is a deployment of the pubsub node on one machine: a chain kept
in a file, the keys of its nodes, and a configuration file for each node.
Nothing of it touches a Cardano network. It is for trying the node, and
for the tests that start node processes. The decision behind it is ADR
0061.

## Make one

```sh
pubsub-node devnet init --dir ./net --nodes 3
```

writes, into the new or empty directory `./net`:

```text
net/devnet.toml                   the manifest: the devnet's identifier, its topics, nodes and keys
net/chain/genesis.toml, chain.log the chain
net/keys/                         keys of ghosts and of publishers
net/node-<i>/node.sk, node.pub    node i's identity
net/node-<i>/node.toml            node i's configuration
```

and prints the devnet's identifier and one line per node. The chain
starts with the whole deployment: the parameters, the topics, and the
registration of every node. The first epoch begins four slots after
`init` ran, and every node is in it.

| Flag | Default | What it is |
| --- | --- | --- |
| `--nodes N` | (required) | node processes, 1 to 64 |
| `--topic alias[:open\|:restricted]` | one open topic `t0` | a topic; repeat for more |
| `--publisher alias=i[:scheme]` | none | a publisher key, held by node `i`, on the restricted topic `alias`; repeat for more. `scheme` is `ed25519` (the default) or, in a build with the `pq-signatures` feature, `slh-dsa-sha2-128s`; a topic takes one key of each scheme |
| `--ghosts n` | 0 | identities registered with no process and no endpoint |
| `--clock system\|chain-log` | `system` | what tells the nodes the time (below) |
| `--slot-ms` | 1000 | the length of a slot |
| `--epoch-slots` | 30 | the length of an epoch in slots |
| `--retention` | 2 | for how many complete epochs a message is kept |
| `--pick-count`, `--admission-budget` | 10, 24 | the deployment profile's two counts |
| `--base-port` | 4100 | node `i` listens on this port plus `i`; 0 for a port of the system's choosing, which registers no endpoint |
| `--seed n` | none | derive every key and the devnet's identifier from `n`, for a devnet with the same identities at every run |

A topic is named in the other `devnet` commands by its alias, or by its
64 hexadecimal digits; `ctl` takes the 64 hexadecimal digits, which
`devnet show` lists.

## Run its nodes

Each node is a process of its own:

```sh
pubsub-node run --config ./net/node-0/node.toml
```

It prints one line, with its identity, the address it listens on and its
local interface, and runs until it is stopped (Ctrl-C, or SIGTERM).
`--log-level` and `--log-format` take the place of the file's `[log]` for
one run, and `--exit-on-stdin-eof` stops the node gracefully when its
standard input ends, for a supervisor that holds the other end of a pipe.

Or run them all from one command:

```sh
pubsub-node devnet up --dir ./net            # every node
pubsub-node devnet up --dir ./net --only 0,2 # nodes 0 and 2
```

`devnet up` starts each node as a child process, appends what the node
logs to `node-<i>/node.log`, and prints one line per node:

```
node 0 pubsub1… control unix:/…/net/node-0/data/control.sock listen 127.0.0.1:4100
```

A node of a devnet made with `--base-port 0` has its endpoint registered
at the port it bound, by a transaction `devnet up` writes as soon as the
node has started. A node that stops by itself is reported and the others
run on; once every node has stopped, `devnet up` ends with 1. Ctrl-C (or
SIGTERM) stops every node gracefully and ends with 0; a node that has not
stopped 10 seconds later is killed, as is every node at a second Ctrl-C,
and `devnet up` then ends with 1.

## Talk to a node

`ctl` uses a running node's local interface. Name the node by its
configuration file (`--config`, whose `[control]` table names the
interface), or by its socket (`--socket unix:<path>` or
`--socket tcp:<address>:<port>`, with `--token-file <file>` for a TCP
interface):

```sh
pubsub-node ctl --config ./net/node-0/node.toml status
pubsub-node ctl --config ./net/node-0/node.toml wait --phase running --timeout-ms 60000
pubsub-node ctl --config ./net/node-0/node.toml publish --topic t0-id-in-hex --text hello --retry-ms 30000
pubsub-node ctl --config ./net/node-1/node.toml subscribe
pubsub-node ctl --config ./net/node-0/node.toml shutdown
```

| Command | What it prints |
| --- | --- |
| `status [--watch]` | the node's status as one JSON line; with `--watch`, one per change |
| `wait [--phase P] [--timeout-ms T]` | nothing: it ends when the node is in phase `P` (`starting`, `idle`, `running`, `overrun`, `stopped`; default `running`), waiting for a node that does not listen yet too; `T` is 30,000 by default |
| `publish --topic T (--text X \| --hex X \| --file F) [--publisher K] [--retry-ms T]` | the publication's sequence number, hash and the peers it went to |
| `publish-signed --message-hex X` | the same, for a message signed elsewhere |
| `subscribe [--topics T,…] [--after C]` | one JSON line per notification; `--after` is 0 by default, which replays from the oldest notification the node keeps |
| `gaps --topic T --publisher K` | the ranges the node misses of a stream |
| `messages --topic T --publisher K [--first N] [--last M]` | the stream's messages the node holds, at most 64 at a time, and where the rest begins |
| `equivocation --topic T --publisher K --sequence N` | the two messages the node holds at `N`, if it holds two |
| `shutdown` | nothing: the node stops |
| `snapshot export --out F [--epoch N]` | needs `--config`, and reads the node's data directory rather than the node: writes a kept epoch (the greatest, or `N`) to `F` and prints the epoch and its snapshot's digest. Only a node under `degraded_policy = "freeze"` keeps epochs; see [Frozen epochs](configuration.md#frozen-epochs) |

A node that has not yet asked its peers what they hold of its own
streams refuses a publication (`catch_up_pending`), as does a node in no
epoch (`not_participating`); `--retry-ms` tries
again whenever the node's status changes, until the time given has
passed or the node goes away.

Exit codes: 0 done; 1 there is no node to talk to, or the connection
failed; 2 the command, or something it names (a configuration file, a
token file), is not usable; 3 the node
refused (its reason is printed); 4 the time of `wait` or of
`--retry-ms` passed.

## Its time

With `--clock system` the nodes take the time from the system's clock,
and an epoch of 30 slots of one second takes 30 seconds.

With `--clock chain-log` the time of the devnet is the slot of the last
record of its chain's log. Nothing happens until the log is moved on:

```sh
pubsub-node devnet tick --dir ./net --slots 5
```

appends a record five slots after the last one, and every node of the
devnet is then five slots later. Every timer of a node is counted in
slots, so the nodes do in five slots what they would do in five slots of
real time: a lone node, for one, publishes only once its first catch-up
round has run its course, about fifteen slots into the first epoch.

## Change its registries

`devnet tx` appends one registry transaction, as the devnet's operator,
at the slot the devnet's clock reads:

```sh
pubsub-node devnet tx --dir ./net create-topic --alias news --policy open
pubsub-node key generate --out ./extra.sk
pubsub-node devnet tx --dir ./net register-node --key ./extra.sk --topics t0 --endpoint 127.0.0.1:4200
pubsub-node devnet tx --dir ./net update-node --node 2 --topics t0,news
pubsub-node devnet tx --dir ./net set-policy --topic news --policy restricted --publisher <key>
pubsub-node devnet tx --dir ./net announce-end --topic news --at-epoch 5
pubsub-node devnet tx --dir ./net cancel-end --topic news
pubsub-node devnet tx --dir ./net retire-node --node 2
pubsub-node devnet tx --dir ./net claim-node --node 2     # once its epoch has come
```

A node is named by its index in the manifest, by its `pubsub1…` key or
by its 64 hexadecimal digits; an endpoint is `host:port`. A publisher key
of `set-policy` is an Ed25519 key in either of those forms, or a
post-quantum key as the 72 hexadecimal digits `pubsub-node key show`
prints first.
`create-topic` adds the topic to the manifest under its alias. A
retired node's deposit can be claimed from the epoch after the next one
to start, and not before the last epoch whose snapshot may still hold it
has passed; `devnet show` lists that epoch. Commands run at once are
written one after the other.

A transaction that the registries' validators on Cardano would refuse
is refused here too, with exit code 2, and nothing is written: an end
announced with less notice than the deployment asks for, a claim before
its epoch, a node registered twice. A change takes effect for the nodes
at the first epoch whose registration cutoff is after it.

## Look at it

```sh
pubsub-node devnet show --dir ./net
pubsub-node devnet show --dir ./net --json
```

prints the manifest, the slot of the chain's last record and its epoch,
and the topics and nodes as the chain holds them. A restricted topic's
publishers are the ones a node reads from its list, each with its key
and its signature scheme (`ed25519` or `slh-dsa-sha2-128s`); an entry a
node would skip is not shown. On a devnet of the system's clock the last
record can be long past: the nodes' own slot is in their status.

## What a devnet is not

The devnet verifies no signature and runs no script: its rules are kept
by the commands above, and a line written to `chain.log` by other means
is read as it is. Its nodes listen on the loopback address and trust each
other's machine. It is not a network to keep anything on.
