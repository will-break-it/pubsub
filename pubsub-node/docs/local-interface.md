# The local interface of a node, protocol 1

An application that runs on the same machine as a node of the reference
implementation talks to the node through its local interface: it
publishes, it is told what the node accepted and what became of the
streams it follows, and it reads the node's status. This page is for
whoever writes such an application. The values are in `src/control/mod.rs`;
the node's side is `control::ControlServer`, and `control::ControlClient`
is a client in Rust.

`pubsub-node ctl` speaks this interface from the command line: each of
its commands is one request or the stream, and prints the answer as JSON
([Talk to a node](running-a-devnet.md#talk-to-a-node) lists them).

The interface is for the node's own machine. Whoever can use it can make
the node sign messages with its identity key, so it is reachable through a
Unix socket that only the node's user can open, or through a TCP socket on
the loopback interface that asks for a token.

## Connecting

The node's configuration says where the interface listens
(`control.listen`, `docs/configuration.md`):

- `unix:<path>`: a Unix socket, by default `control.sock` in the node's
  data directory. The node creates the socket file with mode `0600` and
  removes it when it stops. The interface never takes the place of a
  file that is at that path, so a second node on the same data directory
  does not start. Keep the directory the socket is in closed to other
  users as well.
- `tcp:127.0.0.1:<port>` (or `[::1]`): a TCP socket on the loopback
  interface. Every user of the machine can connect to it, so a connection
  first has to prove that it knows the node's token (below). Prefer the
  Unix socket where the machine has other users: a port is held by
  whichever process binds it first, and another user's process can bind
  it while the node is not running.

Both sides write JSON objects, one to a line, each line ended by a line
feed, in UTF-8. With `socat`:

```
$ socat - UNIX-CONNECT:/var/lib/pubsub/control.sock
{"cmd":"hello"}
{"ok":true,"protocol":1,"version":"0.1.0","node_id":"…","node_id_bech32":"pubsub1…","session":"0011223344556677","profile_digest":"…","cursor":23}
```

### The token of a TCP connection

The token is the content of the file `control.token_file` names. The node
creates the file when it first starts, with mode `0600`, holding 64
hexadecimal digits from the system's random source and a line feed; at
every later start it reads the file and leaves it as it is. A token file
you write yourself holds one line of 32 to 256 printable ASCII characters
without spaces, quotation marks or backslashes, and must grant nothing to
group or other.

The token itself is never written on a connection. On a TCP connection
the node writes the first line, a challenge of 64 hexadecimal digits that
it draws anew for every connection:

```
{"challenge":"<64 digits>"}
```

The client answers with one line and nothing else:

```
{"proof":"<64 digits>"}
```

The proof is HMAC-SHA-256 in hexadecimal digits. Its key is the content
of the token file without its line end, as the bytes that are in the
file. Its message is ASCII text in three parts with one space between
them:

```
<the challenge> <the client's end> <the node's end>
```

- The challenge is its 64 digits as they stand in the line, not the 32
  bytes they stand for.
- The client's end is the address and port the client's own socket is
  bound to (`getsockname`), and the node's end is the address and port
  that socket is connected to (`getpeername`). Read both from the
  connected socket; do not take the node's end from your configuration.
- An end is written `127.0.0.1:50000`: the address in dotted decimal, a
  colon, the port in decimal without leading zeros. Over IP version 6 it
  is `[::1]:50000`. If your socket is of version 6 and shows a version 4
  address in its mapped form (`::ffff:127.0.0.1`), write the version 4
  address.

With the token `0123456789abcdef` written four times, the challenge `ab`
written 32 times, the client's end `127.0.0.1:50000` and the node's end
`127.0.0.1:4200`, the message is `abab…ab 127.0.0.1:50000 127.0.0.1:4200`
and the proof is
`f65dac86af11cf7616e0a833b172f41a0debbc8309eba800a29df50b2eeb6480`. With
the ends `[::1]:50000` and `[::1]:4200` it is
`37373ee73ebba383b34b2e772783a12b516a16c65ec2001bbc48369a7f4cf581`.

The node writes nothing in answer to the right proof: the connection is
then served like one on the Unix socket. Anything else as the answer, or
no line within five seconds, is answered with one line and the
connection is closed:

```
{"ok":false,"code":"unauthorized","message":"a TCP connection first answers the node's challenge with the proof of its token"}
```

A client must wait for the challenge and never send the token.

What this protects against is a process of another user that has taken
the node's port while the node was not running, and to which a client
with the token connects:

- The token is not sent, so that process does not learn it.
- A proof answers one challenge, so what the client told that process
  answers no challenge the node asks later.
- A proof is of one connection. That process can keep the client's
  connection open, give the port up, wait for the node to start there,
  and then hand the node's challenge to the client and the client's
  answer to the node. The client's answer covers the two ends of the
  client's connection. The node expects the proof of the connection it
  accepted, which comes from that process's own port, so the answer is
  refused. A system has no two TCP connections at once with the same two
  ends, so the process cannot come to the node from the client's port
  while the client's connection is open.

What it does not protect against:

- The proof shows the node that the client knows the token. Nothing
  shows the client that what answers is the node. A process that holds
  the node's port can answer every request as it likes, with the node's
  own `node_id` in `hello`, which is no secret, and is handed whatever
  the client sends, such as a payload to publish. It cannot pass any of
  it on to the node.
- Whoever can change the machine's network, which takes the rights of
  its administrator, is not held by the two ends. That user can read
  the token file as well.

A connection that reaches the node through something that forwards it,
such as an SSH tunnel to the port or a proxy, is refused `unauthorized`:
the client and the node then see different ends. Forward the Unix
socket instead.

Use the Unix socket where the machine has other users. No other user
can take its place or connect to it.

The node holds at most 64 connections that have not yet proved the
token. When one more comes, the one that has waited longest is closed
without a line, so connections that prove nothing keep nobody out; a
client that is closed before its proof was read connects again. (A
user of the machine who opens connections very fast can still have a
client closed in this way time after time. The Unix socket has no such
neighbour.) A
connection takes one of the places of the interface (Limits, below) only
when it has proved the token, and only then is it told `busy`.

The node never prints the token and never writes it to its log. Do not
put it on a command line, where other users can read it.

## Requests and answers

A connection handles one request at a time, in the order they are sent. A
request is an object with a `cmd` and the fields of that command. It may
carry an `id`, an integer or a text of at most 128 bytes, which the answer
repeats. A field the command does not take is an error, and so is a field
stated twice.

An answer is one line: `{"ok":true, …}` with the fields of the command's
answer, or a refusal, `{"ok":false,"code":"<code>","message":"<a sentence>"}`.
The code is stable and is what a program acts on; the sentence is for a
person, and repeats nothing of the request.

Topics, keys, hashes and digests are 64 hexadecimal digits; payloads and
messages are hexadecimal digits, two for each byte. Digits of either case
are read, and lowercase is written.

| `cmd` | Fields | Answer |
| --- | --- | --- |
| `hello` | none | `protocol` (1), `version`, `node_id`, `node_id_bech32`, `session`, `profile_digest`, `cursor` |
| `status` | none | `status`: the node's status (below) |
| `watch_status` | none | nothing more than `ok`; the connection becomes a stream of the status |
| `publish` | `topic`, `payload_hex`, optionally `publisher` | `sequence`, `hash`, `forwarded_to`, `duplicate` |
| `publish_signed` | `message_hex` | `sequence`, `hash`, `forwarded_to`, `duplicate` |
| `subscribe` | optionally `topics` (a list of at most 256), optionally `after` (a cursor) | `cursor`; the connection becomes a stream of notifications |
| `gaps` | `topic`, `publisher` | `gaps`: a list of `{"first","last","declared","unrecoverable"}` |
| `equivocation` | `topic`, `publisher`, `sequence` | `evidence`: `null` or `{"first_hex","second_hex"}` |
| `messages` | `topic`, `publisher`, `first`, `last` | `messages`: a list of messages in hexadecimal; `next` |
| `shutdown` | none | nothing more than `ok` |

### `hello`

Says who the node is. `session` is a value the node's process drew when
it started: if it is another value than the last time, the node was
started again and the cursors of before name nothing. `cursor` is the
cursor of the node's latest notification, 0 if it has told none.
`profile_digest` is the digest of the deployment profile the node was
configured with; two nodes of one deployment show the same.

### `publish`

The node builds a message with `payload_hex` on `topic`, gives it the next
sequence number of its stream and the hash of the message before it,
signs it, and hands it to every peer it holds a link with on the topic.
It signs with its identity key, or with the key `publisher` names if its
configuration holds a key file for that key. `publisher` is the key's 64
hexadecimal digits, of a post-quantum key as of an Ed25519 one.

```
{"cmd":"publish","id":2,"topic":"1111…","payload_hex":"68656c6c6f"}
{"ok":true,"id":2,"sequence":3,"hash":"9999…","forwarded_to":2,"duplicate":false}
```

`forwarded_to` is the number of links the message was sent on. 0 says that
the node holds none on the topic and nothing else: the message is
accepted, and a peer that asks for it later is served it.

The answer comes when the node has accepted the message. The same message
is told on the node's own notification stream with `"origin":"local"`.

A key of a post-quantum scheme signs much more slowly than an Ed25519 key:
an SLH-DSA-SHA2-128s signature takes a noticeable fraction of a second.
The node signs it apart from its other work, so the answer comes later
but the node keeps serving its peers meanwhile. Two publications on the
same stream are signed one after the other, in the order they came. If a
message of the stream was accepted while one was signed (one handed in
with `publish_signed`, say), the publication is numbered after it and
signed again.

### `publish_signed`

For an application that holds a publisher key itself: `message_hex` is a
whole message, signed, in the CBOR form the protocol gives it. The node
checks it as it checks a message from a peer and publishes it.
`"duplicate":true` says that the node had accepted exactly this message
before and did nothing.

### Refusals of a publication

| Code | Meaning | Ask again? |
| --- | --- | --- |
| `not_participating` | the node is in no dissemination epoch | yes, when the status says `running` |
| `catch_up_pending` | the node does not know the last message of the stream yet | yes, after the next `catch_up_completed` of the topic |
| `payload_too_large` | the payload is longer than 65,536 bytes | no |
| `signing_failed` | the key's signer gave no signature for the message; the sequence number it was to have goes to the next publication. The node's log says so | no, not before the signer is mended |
| `no_local_key` | the node holds no key file for `publisher` | no |
| `topic_not_subscribed`, `topic_not_registered` | the node is no member of the topic, or the topic does not exist | no |
| `publisher_not_authorized`, `publisher_revoked` | the key may not publish on the topic | no |
| `version_not_allowed` | a message of a post-quantum publisher on an open topic, which takes Ed25519 messages only | no |
| `scheme_mismatch` | the message is signed under another scheme than the topic lists its key under | no |
| `scheme_not_built` | the node was built without the verifier of the message's scheme | no, not on this node |
| `own_equivocation` | the stream holds messages under this key that the node cannot continue: somebody else publishes with it | no |
| `sequence_exhausted` | the stream's sequence numbers are used up | no |
| `invalid_signature` | the signature of a signed message does not verify | no |
| `sequence_conflict` | the node holds two different messages at this sequence number already | no |
| `unsupported_profile` | the node runs the prototype profile | no |
| `node_stopped` | the node has stopped | no |

A message that fails another check of the message path is refused with
the name of that check. The interface itself refuses with `bad_request`
(the line is not a request: a field is missing, of the wrong form, or not
one the command takes), `unknown_command` (the `cmd` is not one of this
version of the protocol, whatever else the request holds), `busy`,
`unauthorized` and `internal`.

### `gaps`, `equivocation`, `messages`

These read what the node holds of one stream, the messages of one
publisher on one topic.

- `gaps` lists the ranges of sequence numbers the node misses, in
  ascending order. `declared` says whether a `gap_detected` was told for
  the range; one that is not declared yet may be messages still on their
  way. `unrecoverable` is `null` or the reason the node's last attempt to
  recover the range failed, as in `gap_unrecoverable`.
- `equivocation` gives the two messages the node holds at one sequence
  number, if it holds two, each whole and signed: evidence that the
  publisher signed both.
- `messages` gives the messages the node holds with sequence numbers from
  `first` to `last`, lowest first, each whole and signed. One answer holds
  at most 64 messages and about a million bytes of payload. If the answer
  ended before the range did, `next` is the sequence number to ask from
  for the rest; otherwise it is `null`.

A node keeps messages for the time its settings and the topic's
registration say. What it no longer holds it does not answer with.

### `shutdown`

Asks the node to stop. The answer comes first; the node then closes its
links and ends. The node stops also if the connection was closed before
the answer could be written.

## The notification stream

After `subscribe` is answered the node only writes on the connection, one
event to a line, and ignores what the application sends. The stream ends
when the application closes the connection, and the connection's place
is then free for another, whether or not the node has anything to tell.

```
{"cmd":"subscribe","topics":["1111…"],"after":17}
{"ok":true,"cursor":17}
{"event":"gap_detected","cursor":18,"topic":"1111…","publisher":"2222…","first":4,"last":6}
{"event":"message","cursor":21,"topic":"1111…", …}
```

Without `topics`, or with an empty list, the stream tells of every topic.

### Cursors

Every notification of a node has a cursor: the first of a process has 1,
and each one after it the next number. An event of the stream carries the
cursor of its notification. A notification of a topic the subscription
does not name is not written, and still has its cursor, so the cursors of
a filtered stream have holes.

`after` is the cursor to go on from: the stream begins with the first
notification after it. Without `after` the stream tells what happens from
now on. The answer's `cursor` is where the stream begins; it is the
latest cursor if the request named none, or one the node never gave.

To go on after a connection was lost, connect again, check with `hello`
that `session` is the one of before, and subscribe with the cursor of the
last event read as `after`. If the session is another one, the node was
started again: its cursors begin again, and what it told before is gone.

### A reader that falls behind

The node keeps its latest notifications (`control.notification_buffer` of
them, and at most 64 MiB of memory between them, counting each
notification with what it holds) and never waits for a reader. A subscriber that reads more slowly than the node
tells, or that names an old cursor, is sent

```
{"event":"lagged","missed":120}
```

and the stream goes on with the oldest notification the node still
keeps. `missed` is the exact number of notifications that were let go, of
all topics: the cursor of the next event is that many further on. What
was missed is not sent later. Ask `gaps` and `messages` for the streams
that matter to find out what the node holds.

Delivery on the stream is at most once, and in the order of the cursors.

### Events

```
{"event":"message","cursor":17,"topic":"<64 digits>","publisher":"<64 digits>","scheme":"ed25519",
 "sequence":3,"parent":"<64 digits>","timestamp_ms":1796342400123,"payload_hex":"…","hash":"<64 digits>",
 "origin":"local","from":null,"source":"publish","late":false,"conflicts_with":null,"first_epoch":12}
{"event":"gap_detected","cursor":18,"topic":"…","publisher":"…","first":4,"last":6}
{"event":"gap_updated","cursor":19,"topic":"…","publisher":"…","before":[4,6],"after":[[5,5]],"chain":"verified"}
{"event":"gap_unrecoverable","cursor":20,"topic":"…","publisher":"…","first":5,"last":5,"reason":"no_peer_had_it","given_up":false}
{"event":"chain_conflict","cursor":21,"topic":"…","publisher":"…","sequence":7,"message":"…","parent_claimed":"…","predecessors":["…"]}
{"event":"equivocation","cursor":22,"topic":"…","publisher":"…","sequence":7,"first":"…","second":"…"}
{"event":"catch_up_completed","cursor":23,"topic":"…","epoch":12,"asked":3,"answered":2}
{"event":"frozen_entered","cursor":24,"epoch":13,"snapshot_digest":"…","pinned":false}
{"event":"frozen_left","cursor":25,"epoch":15}
{"event":"lagged","missed":120}
{"event":"unknown","cursor":26}
```

(Each event is one line; the first is broken here to fit the page.)

- **`message`**: the node accepted a message. It is told on arrival, with
  its sequence number, whether or not the messages before it have come:
  an application that needs them in order keeps them until then.
  `parent` is the hash of the publisher's message before it, 64 zeros for
  a first message. `origin` is `local` for a message published on this
  node and `peer` for one a peer handed over, whose key is then `from`.
  `source` says what brought it: `publish`, `dissemination`, `catch_up` or
  `recovery`. `late` says that its position had been reported missing.
  `conflicts_with` is the hash of the other message the node accepted at
  the same sequence number, if this is the second. `first_epoch` is the
  dissemination epoch in which the node first accepted it. `scheme` is
  the scheme the message is signed under: `ed25519` or
  `slh-dsa-sha2-128s`. The signature is not in the event; `messages`
  gives the signed message.
- **`gap_detected`**: sequence numbers `first` to `last` of the stream are
  missing.
- **`gap_updated`**: messages came for a range that was reported.
  `before` is the range as it was reported and `after` what is still
  missing of it, an empty list if the gap is closed. `chain` says how the
  parent hashes around the filled positions check: `verified`,
  `incomplete` (a neighbour is not held, which says nothing against the
  messages) or `conflict`.
- **`gap_unrecoverable`**: the node did not recover the range. `reason` is
  `no_peer_had_it`, `no_peers`, `publisher_not_acceptable`,
  `beyond_backfill_window`, `horizon_passed`, `too_many_gaps` or
  `topic_ended`. While `given_up` is `false` the node asks again later.
- **`chain_conflict`**: the message at `sequence` names a parent that is
  not what the node holds before it. `parent_claimed` is `null` if it
  claims to be a first message; `predecessors` are the hashes the node
  holds at the sequence number before.
- **`equivocation`**: the publisher signed two different messages for
  `sequence`; `first` and `second` are their hashes in the order the node
  accepted them. `equivocation` (the request) gives both messages.
- **`catch_up_completed`**: the node has asked its peers what they hold
  of the topic, in the dissemination epoch `epoch`: `asked` peers, of
  which `answered` did.
- **`frozen_entered`**: the node went on in a frozen epoch, `epoch`, on
  the snapshot `snapshot_digest` of the last epoch the chain gave; with
  `pinned`, on a pinned checkpoint
  ([configuration](configuration.md#frozen-epochs)). Not told again at
  the frozen epochs that follow.
- **`frozen_left`**: the node installed `epoch` from the chain and runs on
  the chain's epochs again.
- These two are about the node and not a topic: they are told on every
  stream, whatever topics it names.
- **`unknown`**: a notification this version of the protocol has no line
  for. Keep its cursor and go on. A client should treat an event whose
  name it does not know in the same way.

## The status

`status` answers with the status of the moment. `watch_status` turns the
connection into a stream: the node writes

```
{"event":"status","status":{ … }}
```

at once, and again whenever what the status shows has changed. The
status is shown 25 milliseconds after the first change it has not yet
shown, as it then is, so changes that follow one another within that
time are shown as one and no change waits longer than 25 milliseconds
to be shown. A status that keeps changing is therefore shown once for
every 25 milliseconds and the time until its next change: with a change
every 10 milliseconds, every 30. The node ignores what the application
sends on the stream, which ends when the application closes the
connection.

```
{"node_id":"…","phase":"running",
 "epoch":{"index":6,"start_slot":120,"end_slot":140,"eta":"…","snapshot_digest":"…"},
 "now_slot":133,"overrun_slots":null,"frozen":null,"chain":"healthy","horizon_height":812,
 "registered":true,
 "topics":[{"topic":"…","members":5,"bucket_count":1,"population_in_range":true,"policy":"open",
            "retention":3,"links":[{"peer":"…","state":"active"}],"admissions_granted":2,
            "revoked":[],"revoked_total":0,
            "refused_messages":0,"refused_bytes":0}],
 "recovery":{"streams":2,"cached_messages":31,"cached_bytes":4096,"declared_gaps":1,
             "outstanding_requests":0,"struck_peers":0},
 "listen":"127.0.0.1:4100","connected_peers":["…"],"caught_up":["…"],
 "profile_digest":"…","persistence_degraded":false}
```

| Field | Meaning |
| --- | --- |
| `phase` | `starting` (the process has not read the time from the chain yet), `idle` (no dissemination epoch installed), `running`, `overrun` (the node keeps the links of an epoch that has ended, because it could not install the next), `stopped` (it takes no part until it can install an epoch) |
| `epoch` | the dissemination epoch the node installed last, or `null`: its index, its first slot, the slot after its last, its randomness and the digest of the registry snapshot it was derived from. Two nodes in the same epoch show the same digest |
| `now_slot` | the latest slot the node's clock has told |
| `overrun_slots` | in the phase `overrun`, for how many slots; otherwise `null` |
| `frozen` | in a frozen epoch, `{"since_epoch":…,"pinned":…}`: the first frozen epoch of this run of them, and whether it is on a pinned checkpoint; otherwise `null`. The epoch's snapshot is the one of the last epoch the chain gave |
| `chain` | how the chain reader is doing: `healthy`, `unavailable`, `deep_rollback`, `parameter_unreadable`, `schedule_inconsistent`, `snapshot_diverged`, or `null` before it has said. The node's log has the particulars |
| `horizon_height` | the height of the last confirmed block the reader took in, while `chain` is `healthy` |
| `registered` | whether the node's own registration is active in the snapshot of its epoch |
| `topics` | the topics the node is a member of, in ascending order |
| `topics[].members` | how many members the topic has, the node among them |
| `topics[].bucket_count` | the bucket count for a topic of that size; 1 says that links are not gated |
| `topics[].population_in_range` | whether the deployment's profile was computed for a topic of that size |
| `topics[].policy` | `open` or `restricted` |
| `topics[].retention` | for how many complete epochs the topic's messages are kept, if its registration says |
| `topics[].links` | the node's links on the topic, by peer: `awaiting_accept` or `active` |
| `topics[].admissions_granted` | how many peers the node admitted on the topic in this epoch |
| `topics[].revoked`, `revoked_total` | publisher keys the epoch's snapshot permits and the chain has since revoked: the first sixteen, and how many there are |
| `topics[].refused_messages`, `refused_bytes` | how many new messages of its peers the node refused because the topic's budget (`topic_rate_bytes`) did not cover them, and their bytes. A message that several peers brought counts for each; an old one, and one the node holds already, does not count. Numbers that grow say that the topic is flooded. A node from before there was a budget leaves both out |
| `recovery` | counters of what the node holds and misses |
| `listen` | where the node listens for its peers, once it does |
| `connected_peers` | the peers the node holds a session with |
| `caught_up` | the topics on which a catch-up round has ended since the process started |
| `profile_digest` | as in `hello` |
| `persistence_degraded` | whether the node has given up writing its recovery state to disk |

A node publishes on a topic once `phase` is `running` and a catch-up
round has told it what its peers hold of the topic. `caught_up` lists the
topics on which a round has ended; a round can end without having been
enough, and the node then waits for the next. A publication before that
is refused with a code that says to ask again.

## Limits

| What | Limit | Beyond it |
| --- | --- | --- |
| A request line | 160,000 bytes | `bad_request`, and the connection is closed |
| A line that is not a JSON object | none is accepted | `bad_request`, and the connection is closed |
| Connections served at once | 64 | one more is answered `busy` and closed; try again |
| TCP connections that have not proved the token | 64 | the one that has waited longest is closed without a line |
| `id` | an integer, or a text of 128 bytes | `bad_request` |
| `topics` of a `subscribe` | 256 | `bad_request` |
| A payload | 65,536 bytes | `payload_too_large` |
| One answer to `messages` | 64 messages, about 1 MiB of payload | `next` says where to go on |
| The proof line of a TCP connection | 512 bytes, within 5 seconds of connecting | `unauthorized`, and the connection is closed |

A client should be ready for a line of up to 16 MiB from the node. The
longest the node writes are far shorter: an answer to `messages` at its
limits is about 2.4 million bytes.

An object that is not a valid request is refused with `bad_request` or
`unknown_command`, and the connection stays open for the next line. A
`cmd` this version does not have is answered `unknown_command` even if
the request also has fields this version does not know, so a client can
tell a node that is older than itself.

## From Rust

```rust
use pubsub_node::config::ControlAddr;
use pubsub_node::control::{ControlClient, StreamEvent};

let addr: ControlAddr = "unix:/var/lib/pubsub/control.sock".parse()?;
let mut client = ControlClient::connect(&addr, None).await?;
let hello = client.hello().await?;
let published = client.publish(topic, b"hello", None).await?;

// A second connection for the stream: a connection that subscribes
// answers no further request.
let mut events = ControlClient::connect(&addr, None)
    .await?
    .subscribe(&[topic], Some(hello.cursor))
    .await?;
while let Some(event) = events.next().await? {
    if let StreamEvent::Message(message) = event {
        // message.sequence, message.payload_hex.0, …
    }
}
```

For a TCP address, `connect` takes the path of the token file as its
second argument and answers the node's challenge itself, with the two
ends of its own connection. `connect` waits for the challenge for as
long as whatever listens at the address takes; put it under a deadline
of your own.

`next` of the two streams can be put under a deadline or into a
`select!`: a call that is dropped loses nothing, and the next call goes
on where it stopped, also in the middle of a line. `request` and the
methods that send one cannot: a call that is dropped may have sent its
request, and the connection is then of no further use.
