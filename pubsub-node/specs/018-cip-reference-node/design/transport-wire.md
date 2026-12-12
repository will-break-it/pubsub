# Area C — transport and wire (ADRs 0055–0057)

Design for the TCP implementation of the `Network` trait, the wire codec for every protocol message, mutually authenticated sessions, and connection management, for the reference implementation in `/home/user/pubsub/pubsub-node`.

Conventions in this document:

- "CIP n" means line n of `/home/user/pubsub/docs/cip/README.md`.
- "epoch" means the dissemination epoch.
- `LP(x)` is the CIP's length prefix: four-byte big-endian length, then the bytes (CIP 800). `‖` is concatenation.
- All integers on the wire are big-endian unless stated.
- "prototype profile" is today's behaviour (mock crypto, own byte encodings); "CIP profile" is the selectable second profile (binding constraint 2).

## 0. Summary

| Question | Answer |
| --- | --- |
| Transport | TCP on tokio, one listening socket per node, one session per peer pair carrying every link between the two (CIP 410). |
| Who dials | Demand-driven: the first frame the core sends to a peer with no session triggers address resolution and a dial. No connection is ever opened to a peer the core has not addressed. |
| Session authentication | Three-message handshake: ephemeral X25519 exchange, each side signs (deployment, both identities, both ephemeral keys, role) with its Ed25519 node identity key under the new domain tag `pubsub/session/v1`. |
| Per-frame protection | Every frame carries a 16-byte keyed BLAKE2b tag over (direction key, sequence number, length, payload). Frames are **not encrypted** in version 1 (decision D6). |
| What the core receives | `Event::MessageReceived { from, message }` where `from` is the session-authenticated identity. This discharges the transport obligation recorded in IMPLEMENTATION_NOTES N-013. |
| Recipient and deployment binding | Supplied by the session for every frame (CIP 382 says the `pubsub/link/v2` preimage lacks both). In the CIP profile the core additionally requires `emitter == from` for link control messages (area A's check 1a). Area A's own `pubsub/link/v3` preimage is complementary, not a substitute: dissemination and recovery frames carry no per-hop signature at all. |
| Wire codec | Deterministic CBOR envelope `[kind, body]`; kind 0 is the CIP `message` array unchanged; new kinds are additive and unknown kinds are skipped. |
| Limits | 1 MiB frame cap, 64 KiB application payload cap, per-session token buckets that delay reads instead of dropping, bounded outbound queues, global inbound window tied to the event loop. |
| New dependencies | `x25519-dalek = "2"` (verified to build here, 2.0.1), tokio features `net` and `io-util` (verified), dev-only tokio `test-util`. `minicbor`, `blake2`, `ed25519-dalek` are shared with area A. |
| Prototype profile | Untouched. `InMemoryNetwork` moves file without changing behaviour; the experiments driver never touches the network module. |

## 1. Decisions

Each decision gives the CIP rule it implements, the alternatives rejected, and the reason. D1–D4 go in ADR 0055, D5 and D10–D11 in ADR 0056, D6–D9 in ADR 0057.

### D1. One TCP session per peer pair; links are multiplexed on it

CIP rule (410): "A link is logical. It is identified by a peer and a topic within an epoch, and an implementation MAY carry any number of links to the same peer over a single transport connection; doing so is RECOMMENDED."

Decision: at most one established session exists between two identities. Frames are not tagged with a link identifier; the link a frame belongs to is (session peer, topic named in the message, epoch named in the message).

Alternatives rejected:

- One TCP connection per link. Multiplies sockets by the number of shared topics and contradicts the RECOMMENDED rule.
- Stream multiplexing (QUIC, yamux). Removes head-of-line blocking between topics but adds a large dependency and a second flow-control layer for no version 1 requirement.

Consequence accepted: head-of-line blocking between links that share a session.

### D2. Demand dialling from registry endpoints; address resolution behind a trait

CIP rules: address resolution is "an interface rather than a mechanism" (684) with four requirements (686–689): authenticated to the node identity key, resolvable by every node that derives a link, refreshable within an epoch, and "Failing closed: an address that cannot be resolved MUST be treated exactly as silence". "Recording the endpoint in the node's registry entry is the RECOMMENDED mechanism" (691). "A changed endpoint list takes effect at the chain tip" (712). Endpoints are "ordered, most preferred first; MAY be empty" (1566).

Decision:

- The transport dials a peer only when the core emits `Effect::Send { to, .. }` (state.rs:424) for a peer with no session. Selection therefore stays entirely in the core, and no socket is opened to an eligible-but-unselected peer.
- Endpoints come from `PeerDirectory::endpoints(peer)` (section 2.6), re-read on every dial attempt, so an endpoint update at the tip is picked up without waiting for a cutoff (requirement 3).
- An empty list, a failed DNS lookup, a refused connection or a failed handshake all end in the same state: queued frames are dropped, a backoff starts, nothing is reported to the core (requirement 4).
- The dialler authenticates the identity key in the session handshake, so a wrong or hostile endpoint cannot impersonate the peer; it can only fail closed (requirement 1 is enforced at the session, see CIP gap G9).

Alternatives rejected:

- Eagerly connect to every member of the snapshot. Hides the selection from the network but costs O(N_T) sockets per topic; the CIP sizes nodes at k + C = 34 links per topic (361).
- Eagerly connect to every eligible peer (expected (N_T − 1)/B, at least 2k by the headroom rule, CIP 275). Halves what an observer learns, at double the sockets. Left out of version 1 and recorded as a possible hardening (section 2.10).
- The core emitting connect/disconnect effects. Adds `Effect` variants that the experiments driver matches exhaustively (driver.rs:431–477) for no gain over observing `Send`.

### D3. Simultaneous opens are resolved by identity order; a newer authenticated session replaces an older one

CIP rule: none; the CIP notes only that crossings exist at the link level (403). This is a gap (G18).

Decision: if an inbound hello from P arrives while this node's own outbound handshake to P has already written its hello, the session **initiated by the smaller raw identity key** survives. Raw-byte lexicographic order is the CIP's own convention for pairs (257: "The two keys MUST be sorted by their raw bytes"). If the outbound attempt is still resolving or connecting, the inbound one wins unconditionally (this avoids a livelock when the smaller-key side cannot reach the larger-key side). If an established session with P exists and a new one completes authentication, the new one replaces it (P restarted or its view of the old session differs).

Alternatives rejected: keep both (breaks D1 and doubles limits); only the smaller key may dial (the larger-key node could never open a link it selected).

### D4. Session admission is limited to registered identities

CIP rule: "Nodes that do not register take no part in any topology and are not addressable by it" (1116); the request check "Membership" (400) is evaluated by the core.

Decision: the responder completes a handshake only for an initiator identity for which `PeerDirectory::is_registered` holds. This is a resource guard in the shell, not the membership check: the core still evaluates CIP 396–405 on every request. It makes the deposit the price of occupying a session slot.

Alternative rejected: admit any key and let the core drop everything. Leaves the handshake as free work for anyone on the Internet.

### D5. The wire format is a deterministic CBOR envelope with additive kinds

CIP rules: the message is given in CDDL (427–436); the canonical encoding section defines cryptographic inputs "independently of the format used to transmit messages" (798); "Neither the signature nor any framing used to transmit the message is included in this input" (message-encoding-vector.md:37). The CIP gives no wire form for handshake messages and no envelope (G4).

Decision: every protocol message is one CBOR item `[kind, body]`. Kind 0's body is the CIP `message` array byte for byte. Encoders emit RFC 8949 §4.2.1 deterministic CBOR; decoders reject anything else. A frame with an unknown kind is authenticated, counted and skipped, so a later kind can be introduced without breaking nodes that do not know it.

Alternatives rejected:

- Reuse the LP preimage layout as the wire format. Tempting (one encoding), but the preimage of a link message has no place for a signature, and the CIP explicitly separates the two.
- bincode or another serde format. Not specified independently of Rust; a second implementation (CIP 1173) would have to reverse-engineer it.
- Protocol Buffers. Adds a code generator and a schema language beside the CDDL the CIP already uses.

### D6. Version 1 sessions are authenticated and integrity-protected, not encrypted

CIP rules: "it provides no confidentiality" (834); "Selective processing, onward delivery and any confidentiality are application responsibilities" (832); selection randomness "MUST be private to the node, unpredictable to others" (311); "which of them a node opened is its own private draw" (848); "The framing and session layer remain open" (392).

Decision: frames are sent in the clear with a per-frame MAC. The handshake already produces fresh shared keys, so encryption is a later, additive session version (section 2.4.6).

Reasons:

1. Everything a frame carries is already available to the parties encryption would exclude. Membership, topic interests and endpoints are public registry data (CIP 691 "every participant's address is public and permanent"). Under the hash baseline, which pairs are eligible on which topic is "publicly recomputable" (200). Payloads are delivered to every node that registers for the topic, and registering is open to anyone who pays a deposit.
2. Encryption would not hide the one thing the CIP calls private. The selection leaks through the TCP connection graph: the endpoints are public, so an on-path observer maps each connection to a pair of identities whatever the bytes inside look like. At large B a pair is typically eligible on one shared topic only, so the topic is derivable too. What plaintext adds for that observer is link actions, catch-up queries and payloads on topics it could subscribe to.
3. Integrity is what the core needs (N-013), and integrity without a shared key is not achievable against an on-path attacker. So the key exchange is required either way; the choice is only MAC versus AEAD.
4. Plaintext frames can be pinned as byte-exact conformance vectors and inspected in packet captures, which matters while a second implementation does not exist (CIP 1173).
5. One dependency fewer (`chacha20poly1305` and its seven transitive crates), in line with binding constraint 4.

Why plaintext is safe for link control: a captured `Terminated` or `Request` is useless to the observer whatever the link preimage binds (the CIP's draft `pubsub/link/v2` binds neither recipient nor deployment, CIP 382). It cannot be injected into the session it was captured from (MAC, sequence number) and it cannot be replayed over the observer's own session because the core requires `emitter == from` (D8).

Alternatives rejected: ChaCha20-Poly1305 frames now (reasons above); Noise XX via `snow` or TLS 1.3 via `rustls` (D7).

### D7. A small signed-ephemeral handshake in the CIP's own preimage conventions

CIP rules: "A transport-independent handshake must also authenticate the recipient and deployment bindings described above; taking the emitter from signed bytes alone is insufficient" (392); "Every preimage begins with a length-prefixed domain tag naming what is hashed or signed, so a signature valid in one role cannot be replayed into another" (803); "Identity is the raw Ed25519 public key ... A hash of the key is not a substitute" (527); the node identity key "signs its link-establishment messages" (520).

Decision: section 2.4. Each side signs, with its node identity key, the tag `pubsub/session/v1`, the deployment identifier, both identity keys in initiator/responder order, both ephemeral X25519 public keys and its role. This is the ISO/IEC 9798-3 style of signed Diffie–Hellman in which each signature names the peer's identity, which prevents identity misbinding without a handshake MAC; identity hiding is not needed because identities are public.

Alternatives rejected:

- TLS 1.3 with certificates carrying the Ed25519 identity (the libp2p-tls pattern). `rustls` plus a crypto provider is a heavy dependency not confirmed to build here, and the identity binding lives in an X.509 extension every implementation must reproduce.
- Noise XX via `snow`. Noise static keys are X25519; the identity would have to be converted or attested by a signature anyway, and Noise always encrypts (D6).
- Sign every frame with Ed25519 and exchange nonces only. No key exchange, but 64 bytes and one signature verification per frame, roughly doubling the node's signature load (the core already verifies one publisher signature per message).
- Authenticate only at connection start. An on-path attacker could then inject frames attributed to the authenticated peer, which is exactly what N-013 forbids: "a spoofed frame could get a message admitted via another peer's link or get an innocent peer's link severed".
- Reuse the link handshake signature as the session proof. No freshness and no recipient or deployment binding (CIP 382).

### D8. The frame sender is the authenticated identity; link control must be emitted by the session peer

CIP rules: 382–392 as above; request check 1, "The signature MUST verify against the emitter's key, and the emitter MUST NOT be the acceptor itself" (398).

Decision: the shell sets `RoutingFrame.from` (network.rs:17) to the identity proven in the handshake. In the CIP profile the core drops any link control message whose signed emitter differs from `from`, for all four actions, silently (area A's check 1a, cause `emitter_not_sender`). A frame of any kind is therefore acted on only when it arrives over a session whose two ends, and whose deployment, both sides have signed.

Today the handlers do not see the frame sender at all ("the transport frame's sender is never consulted", handlers/mod.rs:27–30; state.rs:864–866 passes only the message). The check is a core change owned by area A; this area supplies the authenticated `from` it relies on (section 6).

Relation to the link preimage. Area A's design signs `pubsub/link/v3`, which adds recipient and deployment to the preimage without transmitting them. The wire codec carries the 64 signature bytes opaquely and is the same for v2 or v3. The two bindings are complementary and both are kept:

- The session binding is needed regardless of the link preimage, because dissemination and recovery frames carry no per-hop signature, and the core keys its receive gate and its severance on the frame sender (state.rs:1046–1049 and 1098–1106).
- The preimage binding makes a link message self-contained evidence, verifiable away from the session it travelled on.

Alternative rejected: rely on the link preimage alone and leave frames unauthenticated. It would protect link control only; N-013's two attacks are on the dissemination path.

### D9. Keyed BLAKE2b-128 as the frame MAC; SHA-256 with domain tags as the key derivation

CIP rules: SHA-256 and BLAKE2b-256 are the two hashes the CIP already requires (249, 619); domain separation (803).

Decision: `tag = BLAKE2b(key = k_dir, digest size 16, input = seq ‖ len ‖ payload)` (RFC 7693 keyed mode, `blake2::Blake2bMac<U16>`, verified to compile here). Keys are `SHA-256(LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ dir)`.

Alternatives rejected: HMAC-SHA256 and HKDF (two more crates, `hmac` and `hkdf`, for no security gain when the input is a fresh X25519 output and the hash is modelled as a random oracle, the CIP's own assumption at 263); Poly1305 (comes with the AEAD crate).

### D10. Limits delay, they do not drop; loss happens only at bounded outbound queues

CIP rules: "Resource exhaustion and denial of service. Genuinely out of scope" for the analysis (844); "Payload-size and publication-rate limits remain to be defined" (831); recovery "resource limits remain part of the activation requirements" (469).

Decision: an authenticated inbound frame is never discarded for rate reasons. When a session exceeds a token bucket, or the node-wide inbound window is full, the reader stops reading that socket; TCP flow control pushes back to the sender, whose bounded outbound queue then drops its newest data or recovery frames. Dropped dissemination is what gap detection and recovery exist for (CIP 463–477).

Alternative rejected: drop on receive. Wastes the sender's bandwidth and makes loss depend on the receiver's momentary load in a way the sender cannot observe.

### D11. Frame cap 1 MiB, application payload cap 64 KiB

CIP rule: none (G6). Table 7 prices 1 kB messages (893).

Decision: `MAX_FRAME_PAYLOAD = 1_048_576`, `MAX_MESSAGE_PAYLOAD = 65_536`. The caps are constants of the reference implementation and must be identical across a deployment, because a node with a smaller cap silently cuts larger messages out of its subtree.

## 2. Exact design

### 2.1 Module and file layout

```text
src/network/mod.rs            Network trait, RoutingFrame, Inbound, NetworkHandle, NetworkSender (enum), LinkView, InboundWindow
src/network/in_memory.rs      InMemoryNetwork and InMemorySender, moved verbatim from src/network.rs
src/network/tcp/mod.rs        TcpNetwork, TcpConfig, TransportLimits, TransportStats, TransportError, PeerDirectory
src/network/tcp/session.rs    pure handshake state machine (no I/O, randomness injected)
src/network/tcp/frame.rs      pure frame sealing/opening, frame payload types
src/network/tcp/limits.rs     pure token bucket, backoff schedule, address policy
src/network/tcp/fabric.rs     Fabric trait; TcpFabric; #[cfg(test)] DuplexFabric
src/network/tcp/conn.rs       per-connection handshake driver, reader task, writer task
src/network/tcp/manager.rs    connection manager actor (peer table, dialling, collision, eviction, shutdown)
src/wire/mod.rs               WireMessage, WireBody, FrameClass, WireError, encode, decode, limits
src/wire/link.rs              LinkControl, LinkAction and their CBOR
src/wire/convert.rs           core Message <-> WireMessage (the seam with area A's types)
tests/tcp_transport.rs        integration tests on loopback sockets
tests/fixtures/wire/*.hex     pinned vectors (appendix A)
docs/transport.md             operator- and implementer-facing description (pubsub-node/docs, writable)
docs/decisions/0055-*.md, 0056-*.md, 0057-*.md
```

`src/wire` is a sibling of area A's `src/cip`: `cip` owns bytes that are hashed or signed, `wire` owns bytes that are transmitted.

### 2.2 The `Network` trait and the handle

Today (network.rs:38–46) the trait is `async fn register(&self, id: PeerId) -> Result<NetworkHandle, NetworkError>` with a recorded FUTURE note (network.rs:30–37) to revisit the shape when a second implementation arrives. `NetworkHandle` (network.rs:97–101) bundles the id, a `NetworkSender` wrapping the in-memory registry, and an `UnboundedReceiver<RoutingFrame>`.

```rust
// src/network/mod.rs
pub trait Network: Send + Sync + 'static {
    /// Register the node `id` and return its handle. At most once per TCP network.
    fn register(
        &self,
        id: PeerId,
    ) -> impl std::future::Future<Output = Result<NetworkHandle, NetworkError>> + Send;
}

pub(crate) struct RoutingFrame {
    pub from: PeerId,      // in-memory: stamped by the network; TCP: the session-authenticated identity
    pub message: Message,
}

/// What a network delivers to the node's mailbox.
pub(crate) enum Inbound {
    Frame(RoutingFrame),
    /// The established session with `peer` ended and was not replaced (TCP only; see 2.9).
    PeerDisconnected(PeerId),
}

/// Read-only snapshot of the peers the core currently holds any link with.
pub(crate) type LinkView = std::sync::Arc<dyn Fn() -> std::collections::BTreeSet<PeerId> + Send + Sync>;

#[derive(Clone)]
pub(crate) enum NetworkSender {
    InMemory(in_memory::InMemorySender),
    Tcp(tcp::TcpSender),
}

impl NetworkSender {
    /// Hand `message` to the network. Never waits on a socket.
    pub(crate) async fn send(&self, from: &PeerId, to: &PeerId, message: Message) -> Result<(), NetworkError>;
    /// Install the core's link view (TCP: used for eviction and reaping; in-memory: no-op).
    pub(crate) fn attach_link_view(&self, view: LinkView);
    /// Flush queued frames, send Close(Shutdown), close sockets; bounded by `deadline` (in-memory: no-op).
    pub(crate) async fn flush_and_close(&self, deadline: std::time::Duration);
}

pub struct NetworkHandle {
    self_id: PeerId,
    tx: NetworkSender,
    rx: Option<tokio::sync::mpsc::UnboundedReceiver<Inbound>>,
    inbound_window: Option<std::sync::Arc<InboundWindow>>,   // None for in-memory
}

impl NetworkHandle {
    pub fn id(&self) -> &PeerId;                                            // unchanged
    pub async fn send(&self, to: &PeerId, message: Message) -> Result<(), NetworkError>;   // unchanged
    pub(crate) fn take_receiver(&mut self) -> tokio::sync::mpsc::UnboundedReceiver<Inbound>;
    pub(crate) fn sender(&self) -> NetworkSender;                           // unchanged
    pub(crate) fn inbound_window(&self) -> Option<std::sync::Arc<InboundWindow>>;
}

/// Bounds frames delivered to the mailbox but not yet applied by the event loop.
pub(crate) struct InboundWindow {
    permits: tokio::sync::Semaphore,
    outstanding: std::sync::atomic::AtomicUsize,
}
impl InboundWindow {
    pub(crate) fn new(frames: usize) -> Self;
    /// Reader side: wait for room, then count one outstanding frame.
    pub(crate) async fn admit(&self);
    /// Event-loop side: one network frame has been applied. No-op if nothing is outstanding
    /// (an injected `Event::MessageReceived` did not pass through `admit`).
    pub(crate) fn release_one(&self);
}
```

The enum (rather than a boxed trait) keeps both senders' futures `Send` by inspection and avoids an `async-trait` dependency. `Event::MessageReceived` is unchanged.

`NetworkError` (error.rs:53–57) gains:

```rust
#[error("message has no wire encoding: {0}")]
NotEncodable(crate::wire::WireError),
#[error("the network has shut down")]
Closed,
#[error("node identity {0} does not match the transport's signing key")]
IdentityMismatch(PeerId),
```

### 2.3 Wire codec

#### 2.3.1 CDDL

```cddl
; One protocol message, carried as the body of a frame of type 0x00 (section 2.5).
protocol_message =
    [ 0, message ]             ; dissemination; `message` is CIP README.md:427-436, unchanged
  / [ 1, link_control ]
  / [ 2, catchup_request ]     ; area D
  / [ 3, catchup_response ]    ; area D
  / [ 4, range_request ]       ; area D
  / [ 5, range_response ]      ; area D
  ; kinds 6..23 unassigned; any uint is a syntactically valid kind

link_control =
  [ emitter   : node_key           ; bytes .size 32
  , action    : 0 / 1 / 2 / 3      ; 0 Request, 1 Accepted, 2 Terminated, 3 Rejected
  , topic     : topic_id           ; bytes .size 32
  , epoch     : uint               ; < 2^64; the epoch index e of the link preimage
  , signature : bytes .size 64     ; Ed25519 by `emitter` over area A's link preimage; opaque to the codec
  ]
```

The field order of `link_control` follows the preimage order (CIP 388) and is the CDDL area A proposes for the same message. The `action` value on the wire equals the one-byte `action` in the preimage; the CIP does not fix those values (G3), and the table above reuses the prototype's tags (message.rs:338–341), as area A does. Recipient and deployment are not carried: under area A's `pubsub/link/v3` the verifier supplies its own. Only `Message::Dissemination` and area A's CIP-profile `Message::Link` have a wire form, because "The specification defines one bidirectional link role for both publication and forwarding" (CIP 821); the prototype's three connection vocabularies (message.rs:91–98) are not encodable.

#### 2.3.2 Encoding rules

1. Definite-length arrays and byte strings only; integers in shortest form; no tags, no floats, no maps, no text strings in version 1 kinds.
2. Exactly one item per frame body; trailing bytes are an error.
3. The decoder enforces rule 1 by re-encoding: `decode` parses leniently, then rejects the input unless `encode(parsed) == input` (`WireError::NonCanonical`). This is needed because `minicbor` 0.25.1 accepts non-shortest integers (checked here: the bytes `18 05` decode as 5).
4. Size checks are applied before allocation: a byte string header announcing more than the remaining input is `Truncated`; `payload` longer than `MAX_MESSAGE_PAYLOAD` is `TooLarge`.
5. An unknown `kind` is not an error: `decode` returns `Decoded::UnknownKind(k)` once the envelope header (`0x82`, then a canonical uint) parses. The body is not inspected.

Exact bytes of a link control message (139 bytes when `epoch < 24`, at most 147):

```text
82                      array(2)
01                      kind 1
85                      array(5)
58 20 <32 bytes>        emitter
0x                      action, x in 0..3
58 20 <32 bytes>        topic
<1, 2, 3, 5 or 9 bytes> epoch, shortest-form uint
58 40 <64 bytes>        signature
```

A dissemination message is `82 00` followed by the `message` array exactly as area A encodes it; for the CIP test vector's field values with a 64-byte signature that is 188 bytes (computed here).

#### 2.3.3 Rust

```rust
// src/wire/mod.rs
pub const MAX_FRAME_PAYLOAD: usize = 1_048_576;      // type byte + protocol_message
pub const MAX_MESSAGE_PAYLOAD: usize = crate::cip::message::MAX_PAYLOAD_LEN;   // 65_536, defined once by area A
pub const RESPONSE_MAX_MESSAGES: usize = 128;        // per catch-up or range response
pub const RESPONSE_BODY_BUDGET: usize = 1_000_000;   // encoded `message` bytes per response

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameClass { Control, Data, RecoveryRequest, RecoveryResponse }

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("input ended before the item was complete")]
    Truncated,
    #[error("bytes after the end of the item")]
    TrailingBytes,
    #[error("not in deterministic form")]
    NonCanonical,
    #[error("unexpected CBOR type for {field}")]
    BadType { field: &'static str },
    #[error("{field} has length {got}, expected {expected}")]
    BadLength { field: &'static str, expected: usize, got: usize },
    #[error("{field} is out of range")]
    BadValue { field: &'static str },
    #[error("{field} is {got} bytes, limit {limit}")]
    TooLarge { field: &'static str, limit: usize, got: usize },
    #[error("value has no wire encoding in this profile: {0}")]
    NotEncodable(&'static str),
}

/// One message kind. Implemented by each kind's body type; area D implements it for kinds 2..5.
pub trait WireBody: Sized {
    const KIND: u64;
    const CLASS: FrameClass;
    /// Append the body item (deterministic CBOR) to `out`.
    fn encode_body(&self, out: &mut Vec<u8>);
    /// Parse exactly one body item from `body`; lenient about integer width (the envelope
    /// decoder applies the canonical check to the whole message).
    fn decode_body(body: &[u8]) -> Result<Self, WireError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireMessage {
    Dissemination(crate::cip::message::DecodedMessage),   // kind 0, FrameClass::Data; body = cip::message::encode_cbor
    Link(link::LinkControl),                        // kind 1, FrameClass::Control
    CatchUpRequest(crate::recovery::CatchUpRequest),    // kind 2, RecoveryRequest   (type from area D)
    CatchUpResponse(crate::recovery::CatchUpResponse),  // kind 3, RecoveryResponse
    RangeRequest(crate::recovery::RangeRequest),        // kind 4, RecoveryRequest
    RangeResponse(crate::recovery::RangeResponse),      // kind 5, RecoveryResponse
}
impl WireMessage {
    pub fn kind(&self) -> u64;
    pub fn class(&self) -> FrameClass;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded { Message(WireMessage), UnknownKind(u64) }

pub fn encode(message: &WireMessage) -> Vec<u8>;
pub fn decode(bytes: &[u8]) -> Result<Decoded, WireError>;

// src/wire/link.rs
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkControl {
    pub emitter: [u8; 32],
    pub action: crate::cip::link::Action,   // area A: Request = 0x00, Accepted = 0x01, Terminated = 0x02, Rejected = 0x03
    pub topic: [u8; 32],
    pub epoch: u64,
    pub signature: [u8; 64],
}
impl WireBody for LinkControl { const KIND: u64 = 1; const CLASS: FrameClass = FrameClass::Control; /* … */ }

// src/wire/convert.rs
/// Core value -> wire value. `Err(NotEncodable)` for prototype-profile values
/// (string topics, mock keys, the three prototype connection vocabularies, `MessagePayload::Ping`).
pub(crate) fn to_wire(message: &Message) -> Result<WireMessage, WireError>;
/// Wire value -> core value in the CIP profile's representation (`Message::Dissemination`,
/// `Message::Link`, area D's variants). Identifiers go through area A's constructors
/// (`PeerId::from_ed25519`, `TopicId::from_id_slice`); a failure rejects the frame.
pub(crate) fn from_wire(message: WireMessage) -> Result<Message, WireError>;
```

Adding a kind is three edits, all additive: a type implementing `WireBody`, a `WireMessage` variant, and one arm each in `encode`, `decode` and `convert`. No existing byte changes. A body change to an existing kind is a new kind number, never an edit.

### 2.4 Session handshake

#### 2.4.1 Messages

All three handshake messages are fixed-size and are the first bytes on the connection. I is the side that opened the TCP connection, R the side that accepted it.

```text
Hello   I -> R   129 bytes
  offset size  field
  0      4     magic            50 53 55 42  ("PSUB")
  4      1     session_version  01
  5      28    deployment       deployment identifier (section 6, from area B)
  33     32    initiator_id     I's node identity key, raw Ed25519
  65     32    responder_id     the identity I intends to reach
  97     32    eph_i            I's ephemeral X25519 public key

Reply   R -> I   96 bytes
  0      32    eph_r            R's ephemeral X25519 public key
  32     64    sig_r            Ed25519 by responder_id over S(0x01)

Finish  I -> R   64 bytes
  0      64    sig_i            Ed25519 by initiator_id over S(0x00)
```

#### 2.4.2 Preimages

```text
T        = LP(deployment) ‖ LP(initiator_id) ‖ LP(responder_id) ‖ LP(eph_i) ‖ LP(eph_r)        176 bytes
S(role)  = LP("pubsub/session/v1") ‖ T ‖ role                                                   198 bytes
           role = 0x00 for the initiator's signature, 0x01 for the responder's
dh       = X25519(own ephemeral secret, peer ephemeral public)                                  32 bytes
k_i2r    = SHA-256( LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ 0x00 )                           preimage 238 bytes
k_r2i    = SHA-256( LP("pubsub/session/v1/key") ‖ LP(dh) ‖ T ‖ 0x01 )
session_id = first 16 bytes of SHA-256( LP("pubsub/session/v1/id") ‖ T )                        (logs and stats only)
```

`pubsub/session/v1` is a new domain tag under the CIP's rule (803, 817): the node identity key now signs two kinds of preimage, link and session, and the tags keep them apart. Area A reserves the tag in its `cip::tags` list; the two hash-only tags `pubsub/session/v1/key` and `pubsub/session/v1/id` are declared beside it. A change to what `S` covers increments the suffix and the `session_version` byte together.

#### 2.4.3 Responder procedure

Any failure closes the socket without sending anything (fail closed, as CIP 689 treats unreachability).

1. Read 129 bytes within `handshake_timeout`.
2. `magic == "PSUB"`, `session_version == 1`.
3. `deployment` equals the node's own.
4. `responder_id` equals the node's own identity; `initiator_id` differs from it.
5. Policy, asked of the manager: `PeerDirectory::is_registered(initiator_id)`; the identity is not in violation cool-off; the simultaneous-open rule (D3) does not select the node's own outbound attempt.
6. Draw 32 bytes from the OS random source as the ephemeral secret, compute `eph_r`, sign `S(0x01)`, write Reply.
7. Read 64 bytes within the same deadline; verify `sig_i` over `S(0x00)` under `initiator_id`.
8. Compute `dh`; reject the all-zero value (a low-order `eph_i`).
9. Derive keys. The session is authenticated; hand it to the manager, which applies replacement (D3) and capacity (2.7.4).

The responder computes no Diffie–Hellman before step 7 succeeds, so an unauthenticated hello costs one key generation and one signature.

#### 2.4.4 Initiator procedure

1. Connect; draw the ephemeral secret; write Hello naming the peer the core addressed.
2. Read 96 bytes within `handshake_timeout`; verify `sig_r` over `S(0x01)` under the expected `responder_id`.
3. Compute `dh`; reject all-zero.
4. Sign `S(0x00)`, write Finish, derive keys. Frames may follow Finish immediately.

Key confirmation is implicit: the first frame whose tag verifies proves the peer holds the keys.

#### 2.4.5 What the handshake establishes

- Each side has proven possession of the private key for the identity the other side expects, in a signature that covers the other side's fresh ephemeral key (freshness, no replay of an old Reply or Finish).
- Both signatures cover both identities and the deployment, so a session cannot be relayed to a different recipient, re-attributed to a different initiator, or moved to another deployment. This is the "recipient and deployment binding" of CIP 382–392, provided at the session.
- The role byte prevents reflecting a responder's signature back as an initiator's.
- The MAC keys depend on `dh` and on `T`, so an attacker who substitutes an ephemeral key cannot produce valid frames.

#### 2.4.6 Rust

```rust
// src/network/tcp/session.rs  — pure; no I/O, no clock, randomness passed in
pub(crate) const MAGIC: [u8; 4] = *b"PSUB";
pub(crate) const SESSION_VERSION: u8 = 1;
pub(crate) const HELLO_LEN: usize = 129;
pub(crate) const REPLY_LEN: usize = 96;
pub(crate) const FINISH_LEN: usize = 64;
pub(crate) const SIG_TAG: &[u8] = b"pubsub/session/v1";
pub(crate) const KEY_TAG: &[u8] = b"pubsub/session/v1/key";
pub(crate) const ID_TAG: &[u8] = b"pubsub/session/v1/id";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role { Initiator = 0, Responder = 1 }

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SessionError {
    #[error("bad magic")] BadMagic,
    #[error("unsupported session version {0}")] UnsupportedVersion(u8),
    #[error("different deployment")] WrongDeployment,
    #[error("hello addressed to another identity")] WrongResponder,
    #[error("initiator claims this node's identity")] SelfInitiator,
    #[error("handshake signature does not verify")] BadSignature,
    #[error("non-contributory key exchange")] NonContributory,
    #[error("signer returned a signature that is not 64 bytes")] BadSignerOutput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hello {
    pub deployment: [u8; 28],
    pub initiator: [u8; 32],
    pub responder: [u8; 32],
    pub eph_i: [u8; 32],
}
impl Hello {
    pub(crate) fn encode(&self) -> [u8; HELLO_LEN];
    /// Steps 2 of the responder procedure (magic, version) plus field extraction.
    pub(crate) fn decode(bytes: &[u8; HELLO_LEN]) -> Result<Self, SessionError>;
    /// Steps 3 and 4.
    pub(crate) fn check_addressed_to(&self, deployment: &[u8; 28], self_id: &[u8; 32]) -> Result<(), SessionError>;
}

pub(crate) fn transcript(hello: &Hello, eph_r: &[u8; 32]) -> Vec<u8>;            // T
pub(crate) fn signature_preimage(transcript: &[u8], role: Role) -> Vec<u8>;       // S(role)

pub(crate) struct SessionKeys {
    pub send: [u8; 32],
    pub recv: [u8; 32],
    pub session_id: [u8; 16],
}

pub(crate) struct Initiator { /* hello, ephemeral secret */ }
impl Initiator {
    pub(crate) fn start(deployment: [u8; 28], self_id: [u8; 32], peer_id: [u8; 32], eph_secret: [u8; 32])
        -> (Self, [u8; HELLO_LEN]);
    pub(crate) fn on_reply(self, reply: &[u8; REPLY_LEN], signer: &dyn Signer, verifier: &dyn Verifier)
        -> Result<([u8; FINISH_LEN], SessionKeys), SessionError>;
}

pub(crate) struct Responder { /* hello, eph_r, ephemeral secret */ }
impl Responder {
    /// Step 6. The caller has already run `Hello::decode`, `check_addressed_to` and the policy checks.
    pub(crate) fn reply(hello: Hello, eph_secret: [u8; 32], signer: &dyn Signer)
        -> Result<(Self, [u8; REPLY_LEN]), SessionError>;
    /// Steps 7 to 9.
    pub(crate) fn on_finish(self, finish: &[u8; FINISH_LEN], verifier: &dyn Verifier)
        -> Result<SessionKeys, SessionError>;
}

pub(crate) enum Collision { KeepOutbound, KeepInbound }
/// D3: the session initiated by the smaller raw key survives.
pub(crate) fn resolve_collision(self_id: &[u8; 32], peer_id: &[u8; 32]) -> Collision;
```

The handshake uses the existing `Signer` and `Verifier` traits (crypto/mod.rs:221–238), so the transport does not depend on the Ed25519 crate; the X25519 arithmetic (`x25519_dalek::StaticSecret::from(bytes)` and `PublicKey`) is private to `session.rs`. The mock signer cannot drive a session (its keys are not 32 bytes), which is intended: TCP is CIP profile only.

Upgrade path to encryption: `session_version = 2` with tag `pubsub/session/v2`, the same three messages, and frames sealed with an AEAD keyed by the same derivation and nonced by the frame sequence number. A node may accept both versions; the initiator states the one it uses in its hello.

### 2.5 Frame layer

After the handshake each direction is a sequence of frames:

```text
frame = len (4 bytes, u32 big-endian) ‖ payload (len bytes) ‖ tag (16 bytes)
        1 <= len <= MAX_FRAME_PAYLOAD (1,048,576)
tag   = BLAKE2b( key = k_dir, digest size = 16 bytes, no salt, no personalisation,
                 input = seq (u64 big-endian) ‖ len (u32 big-endian) ‖ payload )
        k_dir = k_i2r for frames written by the initiator, k_r2i for the responder
        seq   = number of frames previously sent in this direction on this session, starting at 0

payload = type (1 byte) ‖ data
  type 0x00  Protocol   data = one protocol_message (section 2.3)
  type 0x01  Ping       data = nonce, 8 bytes
  type 0x02  Pong       data = the nonce of the Ping being answered, 8 bytes
  type 0x03  Close      data = reason, 1 byte:
                          0 Shutdown, 1 Duplicate, 2 Busy, 3 Violation, 4 Unlinked, 5 Timeout
```

Rules:

- The reader checks `len` against the cap before reading or allocating the payload. A `len` of 0 or above the cap closes the connection.
- The sequence number is implicit. A dropped, repeated or reordered frame fails the tag.
- A tag failure closes the connection. It is not attributed to the peer (an on-path party can cause it), so no cool-off applies.
- An unknown frame type, a Ping, Pong or Close of the wrong length, or a Protocol body that fails `wire::decode` is an **attributable violation** (it passed the MAC): the session is closed with `Close(Violation)` and the identity enters cool-off.
- Unknown message *kinds* inside a Protocol frame are skipped (2.3.2 rule 5); unknown frame *types* are violations. Frame types belong to the session version; kinds belong to the protocol and evolve additively.
- Frames are sealed by the writer task at the moment of writing, so the three priority queues (2.7.3) can interleave without disturbing `seq`.

```rust
// src/network/tcp/frame.rs  — pure
pub(crate) const LEN_LEN: usize = 4;
pub(crate) const TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FrameError {
    #[error("frame length {len} outside 1..={max}")] BadLength { len: usize, max: usize },
    #[error("frame tag does not verify")] BadTag,
    #[error("unknown frame type {0:#04x}")] UnknownType(u8),
    #[error("malformed control frame")] BadControl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum CloseReason { Shutdown = 0, Duplicate = 1, Busy = 2, Violation = 3, Unlinked = 4, Timeout = 5 }

pub(crate) enum FramePayload<'a> {
    Protocol(&'a [u8]),
    Ping(u64),
    Pong(u64),
    Close(CloseReason),
}
pub(crate) fn parse_payload(payload: &[u8]) -> Result<FramePayload<'_>, FrameError>;
pub(crate) fn protocol_payload(message_bytes: &[u8]) -> Vec<u8>;   // 0x00 ‖ bytes
pub(crate) fn ping_payload(nonce: u64) -> [u8; 9];
pub(crate) fn pong_payload(nonce: u64) -> [u8; 9];
pub(crate) fn close_payload(reason: CloseReason) -> [u8; 2];

pub(crate) struct Sealer { key: [u8; 32], seq: u64 }
impl Sealer {
    pub(crate) fn new(key: [u8; 32]) -> Self;
    /// Append `len ‖ payload ‖ tag` to `out` and advance the sequence number.
    pub(crate) fn seal(&mut self, payload: &[u8], out: &mut Vec<u8>);
}

pub(crate) struct Opener { key: [u8; 32], seq: u64, max_payload: usize }
impl Opener {
    pub(crate) fn new(key: [u8; 32], max_payload: usize) -> Self;
    /// Validate the 4-byte header and return how many more bytes to read (len + TAG_LEN).
    pub(crate) fn expect(&self, header: [u8; LEN_LEN]) -> Result<usize, FrameError>;
    /// Verify the tag in constant time over (seq, len, payload); advance; return the payload.
    pub(crate) fn open<'a>(&mut self, header: [u8; LEN_LEN], rest: &'a [u8]) -> Result<&'a [u8], FrameError>;
}
```

Overhead: 20 bytes per frame plus the type byte. A link control frame is 160 bytes on the wire; a dissemination frame for a 1 kB payload is about 1,210 bytes.

### 2.6 Address resolution and the directory

```rust
// src/network/tcp/mod.rs — consumed by the transport, implemented by area B over its chain view
pub trait PeerDirectory: Send + Sync + 'static {
    /// The peer's endpoints as read at the confirmed tip, most preferred first. Empty if the peer
    /// has no entry or lists none. Must not block on I/O (answers from an in-memory projection).
    fn endpoints(&self, peer: &PeerId) -> Vec<Endpoint>;
    /// Whether `peer` has a node-registry entry (active or withdrawing) in the current epoch's
    /// snapshot or at the confirmed tip.
    fn is_registered(&self, peer: &PeerId) -> bool;
}
```

`is_registered` is deliberately the union of snapshot and tip: a node retired after the cutoff "MUST continue serving each epoch whose agreed snapshot still includes it" (CIP 719), and a node registered after the cutoff may open a session early without harm (it has no links until a snapshot contains it).

Relation to area B's design: `endpoints` is B's `AddressResolver::resolve(&PeerId) -> Vec<Endpoint>` under another name, and B's `AddressBook` (one entry per winning node entry at the confirmed horizon) is the natural implementor. `is_registered` is the one method B's trait does not have; B's book can answer it from its key set provided an entry with an empty endpoint list is kept as a key and the current snapshot's members are included. `Endpoint` and `HostAddr` are B's types (section 6).

Dial procedure for peer P (attempt budget `dial_budget`, default 15 s):

1. `endpoints(P)`; keep the first `max_endpoints_per_peer` (4). None: fail.
2. For each endpoint in order: an IPv4 or IPv6 literal is used as is; a host name is resolved with `tokio::net::lookup_host` under `dns_timeout` (5 s) and its first `max_addrs_per_name` (4) addresses are taken in the order returned.
3. Each address must pass the address policy: port not 0; not unspecified, multicast or broadcast; and, unless `allow_private_addresses` is set, not loopback, link-local, RFC 1918, RFC 6598, or unique-local IPv6. The devnet sets the flag.
4. `connect` under `connect_timeout` (5 s), `set_nodelay(true)`, then the initiator handshake under `handshake_timeout` (5 s). First success wins.
5. All failed: backoff (2.7.5); the dial queue is dropped.

The inbound side never compares the remote address with the registry: the identity is proven by key, and a node's outbound address need not be its listening address.

A node that lists no endpoint can still open sessions to the peers it selected, and those sessions carry links in both directions; peers that selected *it* cannot reach it and treat it as silent. Off-chain signed address records (CIP 691) are out of scope for version 1.

### 2.7 Connection manager

#### 2.7.1 Tasks

- **Manager** (one task): owns the peer table and all policy. Receives commands on a bounded channel (`command_queue`, 8,192).
- **Acceptor** (one task): `Fabric::accept` loop; applies the per-source accept rate and the pending-handshake caps, then spawns an inbound handshake task.
- **Handshake tasks**: one per in-flight inbound or outbound attempt; drive `session.rs` over the stream; consult the manager once (inbound, after decoding the hello) through a oneshot.
- **Reader and writer tasks**: one pair per established session, over the split stream.
- **Maintenance tick**: every `maintenance_interval` (5 s) the manager polls the link view and applies reaping and expiry.

```rust
// src/network/tcp/fabric.rs
pub(crate) trait Fabric: Send + Sync + 'static {
    type Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static;
    fn connect(&self, addr: std::net::SocketAddr)
        -> impl std::future::Future<Output = std::io::Result<Self::Stream>> + Send;
    fn accept(&self)
        -> impl std::future::Future<Output = std::io::Result<(Self::Stream, std::net::SocketAddr)>> + Send;
    fn local_addr(&self) -> std::net::SocketAddr;
}
pub(crate) struct TcpFabric { /* tokio::net::TcpListener */ }
#[cfg(test)] pub(crate) struct DuplexFabric { /* shared map SocketAddr -> listener queue; tokio::io::duplex */ }
```

The fabric exists so that every timing- and limit-dependent behaviour can be tested with tokio's paused clock over in-memory pipes; paused time and OS sockets do not mix reliably.

#### 2.7.2 Peer state

```rust
// src/network/tcp/manager.rs
enum PeerState {
    Idle,
    Connecting { attempt: u32, queue: DialQueue },   // resolving or TCP connect in progress
    HelloSent  { attempt: u32, queue: DialQueue },   // our hello is on the wire
    Established(SessionHandle),
    Backoff    { attempt: u32, until: tokio::time::Instant },
}
struct PeerEntry {
    state: PeerState,
    cooloff_until: Option<tokio::time::Instant>,      // after an attributable violation
    unlinked_since: Option<tokio::time::Instant>,     // first maintenance tick at which the peer was not in the link view
}
struct SessionHandle {
    conn_id: u64,
    we_initiated: bool,
    established_at: tokio::time::Instant,
    last_protocol_frame: tokio::time::Instant,
    control: tokio::sync::mpsc::Sender<Vec<u8>>,      // frame payloads, sealed by the writer
    data: tokio::sync::mpsc::Sender<Vec<u8>>,
    recovery: tokio::sync::mpsc::Sender<Vec<u8>>,
    data_bytes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    recovery_bytes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}
```

Transitions on `Send { to: P, class, bytes }`:

| State of P | Action |
| --- | --- |
| P is this node | drop, count `dropped_self` |
| cool-off active | drop, count |
| `Idle` | start a dial, enqueue, → `Connecting` |
| `Connecting`, `HelloSent` | enqueue in the dial queue (bounded: 256 frames, 1 MiB, 30 s age; overflow drops the newest) |
| `Established` | `try_send` on the class queue (2.7.3) |
| `Backoff` not expired | drop, count `dropped_outbound_backoff` |
| `Backoff` expired | as `Idle`, keeping `attempt` |

Other transitions:

- Outbound handshake succeeds → `Established`; the dial queue is flushed in order into the class queues.
- Outbound attempt fails → `Backoff { attempt + 1 }`; the dial queue is dropped.
- Inbound hello from P: `Idle`, `Backoff` or `Connecting` → proceed (a `Connecting` attempt is cancelled and its queue kept for the inbound session). `HelloSent` → `resolve_collision`: `KeepOutbound` refuses the inbound; `KeepInbound` cancels the outbound and proceeds. `Established` → proceed; on completion the new session replaces the old, which is sent `Close(Duplicate)`.
- A session being replaced or closed stops accepting new frames, its writer drains the control queue, writes Close, shuts down the write half; its reader keeps delivering until end of stream or `close_drain` (2 s).
- Session ends without replacement → `Idle` if it lasted at least `stable_after` (30 s), else `Backoff { attempt + 1 }`; deliver `Inbound::PeerDisconnected(P)`.

#### 2.7.3 Outbound queues and writer

Per session, three bounded queues, written in strict priority Control > Data > Recovery:

| Queue | Classes | Bound | On overflow |
| --- | --- | --- | --- |
| control | `Control`, plus Pong and Close | 256 frames | the peer is not reading: close the session (`Timeout`) |
| data | `Data` | 1,024 frames and 8 MiB | drop the newest frame, count `dropped_outbound_queue_full` |
| recovery | `RecoveryRequest`, `RecoveryResponse` | 64 frames and 16 MiB | drop the newest frame, count |

Recovery frames are additionally paced by a node-wide token bucket (`recovery_out_rate`, 4 MiB/s, burst 8 MiB) so that serving recovery never starves live forwarding. A single frame write that does not complete within `write_timeout` (30 s) closes the session. The writer sends a Ping when it has written nothing for `ping_after` (20 s).

#### 2.7.4 Inbound limits

Per session token buckets, checked after the tag verifies and the frame is classified. When a bucket is empty the reader sleeps until it refills and reads nothing meanwhile:

| Class | Burst | Refill |
| --- | --- | --- |
| Control (kind 1) | 256 frames | 32 frames/s |
| Data (kind 0) | 2,048 frames and 8 MiB | 256 frames/s and 1 MiB/s |
| RecoveryRequest (kinds 2, 4) | 32 frames | 4 frames/s |
| RecoveryResponse (kinds 3, 5) | 64 frames and 16 MiB | 16 frames/s and 4 MiB/s |
| Ping | 4 | 1 per 5 s; excess Pings are not answered |
| Unknown kind | charged to the Data byte bucket, then discarded; more than 1,024 in 60 s is a violation | |

For scale: CIP Table 7 (893) prices 1 kB at one message per second per topic, so one frame per second per shared topic per peer; the Data bucket is two orders of magnitude above that.

Node-wide:

| Limit | Default | Effect when reached |
| --- | --- | --- |
| `inbound_window` | 1,024 frames delivered to the mailbox and not yet applied | readers wait; FIFO-fair across sessions |
| `max_sessions` | 512 established | see eviction below |
| `max_inbound_sessions` | 384 of the 512 may be peer-initiated | as above |
| `max_pending_inbound` | 64 handshakes in flight | new connections are accepted and closed at once |
| `max_pending_per_source` | 4 per source (IPv4 address, IPv6 /64) | as above |
| `accept_rate_per_source` | burst 16, refill 2/s | as above |
| `handshake_timeout` | 5 s from accept to verified Finish | close |
| `dead_after` | 60 s without any frame | close (`Timeout`), deliver `PeerDisconnected` |
| `unlinked_grace` | 60 s continuously absent from the link view | close (`Unlinked`) |
| `violation_cooloff` | 60 s | hellos from the identity refused, sends to it dropped |

Sizing of `max_sessions`: a node holds at most k + C links per topic (CIP 317; 34 at the candidate profile, 361), and links to one peer share a session, so `topics × (k + C)` is an upper bound on linked sessions. 512 covers 15 topics at the candidate profile; operators on more topics raise it.

Eviction when a newly authenticated session would exceed a cap: close (with `Unlinked`) the session whose peer is not in the link view and whose `last_protocol_frame` is oldest. If every session's peer is linked: an inbound newcomer that is itself in the link view (this node has a pending dial to it, a crossing) is admitted over the cap by at most 64; any other inbound newcomer is sent `Close(Busy)`; an outbound session (the core is sending to it) is always admitted over the cap by at most 64. A linked session is never evicted to make room.

`Close(Busy)` is sent after authentication, deliberately: it lets the dialler's operator distinguish a full node from an unreachable one, in the spirit of CIP 405 ("capacity is a normal and honest outcome that the dialler should distinguish from unreachability"). The core is not told; to the protocol a refused session is silence.

#### 2.7.5 Backoff

`delay(attempt, j) = j × min(60 s, 1 s × 2^min(attempt, 6))` with `j` uniform in [0.5, 1.0], drawn from `rand::thread_rng` (not protocol randomness). `attempt` resets to 0 once a session has been established for `stable_after` (30 s). A peer that completes handshakes and immediately closes therefore still backs off.

```rust
// src/network/tcp/limits.rs — pure; time is a parameter
pub(crate) struct TokenBucket { capacity: u64, refill_per_sec: u64, tokens: u64, last_ms: u64 }
impl TokenBucket {
    pub(crate) fn new(capacity: u64, refill_per_sec: u64, now_ms: u64) -> Self;
    /// Take `n` tokens if available; otherwise return how many milliseconds until they are.
    pub(crate) fn take(&mut self, n: u64, now_ms: u64) -> Result<(), u64>;
}
pub(crate) fn backoff_delay(attempt: u32, jitter: f64) -> std::time::Duration;
pub(crate) fn address_allowed(addr: &std::net::SocketAddr, allow_private: bool) -> bool;
```

#### 2.7.6 Shutdown

CIP 371: a node "MUST send one [Terminated] for each link it holds when shutting down." Today `Node::shutdown` returns once the notices "have been handed to the network" (node.rs:440–446), which over TCP is not the same as written.

`NetworkSender::flush_and_close(deadline)` (default `shutdown_flush`, 2 s): the manager stops accepting and stops new dials except one attempt for each peer that has queued frames and is `Idle`; every writer drains control then data until the deadline, writes `Close(Shutdown)`, and shuts down. `Node::shutdown` awaits it after the event loop has finished. Delivery remains best effort: a peer that cannot be reached in two seconds does not receive its notice, which the CIP's model already treats as a node that stopped responding (724).

#### 2.7.7 Public surface

```rust
// src/network/tcp/mod.rs
pub struct TcpNetwork { /* Arc<Inner>: fabric, manager handle, tasks aborted on drop */ }

#[derive(Clone, Debug)]
pub struct TcpConfig {
    pub listen: std::net::SocketAddr,
    pub allow_private_addresses: bool,
    pub limits: TransportLimits,
}

#[derive(Clone, Debug)]
pub struct TransportLimits {
    pub max_frame_payload: usize,            // 1_048_576
    pub max_sessions: usize,                 // 512
    pub max_inbound_sessions: usize,         // 384
    pub max_pending_inbound: usize,          // 64
    pub max_pending_per_source: usize,       // 4
    pub accept_rate_per_source: (u64, u64),  // (16, 2)   burst, per second
    pub handshake_timeout: std::time::Duration,   // 5 s
    pub connect_timeout: std::time::Duration,     // 5 s
    pub dns_timeout: std::time::Duration,         // 5 s
    pub dial_budget: std::time::Duration,         // 15 s
    pub max_endpoints_per_peer: usize,       // 4
    pub max_addrs_per_name: usize,           // 4
    pub ping_after: std::time::Duration,          // 20 s
    pub dead_after: std::time::Duration,          // 60 s
    pub write_timeout: std::time::Duration,       // 30 s
    pub unlinked_grace: std::time::Duration,      // 60 s
    pub maintenance_interval: std::time::Duration,// 5 s
    pub stable_after: std::time::Duration,        // 30 s
    pub violation_cooloff: std::time::Duration,   // 60 s
    pub close_drain: std::time::Duration,         // 2 s
    pub shutdown_flush: std::time::Duration,      // 2 s
    pub inbound_window: usize,               // 1_024
    pub command_queue: usize,                // 8_192
    pub control_in: (u64, u64),              // (256, 32)
    pub data_in_frames: (u64, u64),          // (2_048, 256)
    pub data_in_bytes: (u64, u64),           // (8 MiB, 1 MiB)
    pub recovery_request_in: (u64, u64),     // (32, 4)
    pub recovery_response_in_frames: (u64, u64),  // (64, 16)
    pub recovery_response_in_bytes: (u64, u64),   // (16 MiB, 4 MiB)
    pub control_out_frames: usize,           // 256
    pub data_out: (usize, usize),            // (1_024 frames, 8 MiB)
    pub recovery_out: (usize, usize),        // (64 frames, 16 MiB)
    pub recovery_out_rate: (u64, u64),       // (8 MiB, 4 MiB/s)
    pub dial_queue: (usize, usize),          // (256 frames, 1 MiB)
    pub dial_queue_age: std::time::Duration,      // 30 s
}
impl Default for TransportLimits { /* the values above */ }

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("cannot listen on {addr}: {source}")]
    Bind { addr: std::net::SocketAddr, source: std::io::Error },
    #[error("the signing key is not a 32-byte Ed25519 key")]
    UnsupportedIdentity,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportStats {
    pub sessions_established: u64,
    pub sessions_closed: u64,
    pub handshakes_failed_inbound: u64,
    pub handshakes_failed_outbound: u64,
    pub collisions_resolved: u64,
    pub frames_in: u64,
    pub frames_out: u64,
    pub unknown_kind_frames: u64,
    pub tag_failures: u64,
    pub violations: u64,
    pub dropped_outbound_queue_full: u64,
    pub dropped_outbound_backoff: u64,
    pub dropped_outbound_expired: u64,
    pub dropped_self: u64,
    pub evictions: u64,
}

impl TcpNetwork {
    /// Bind the listening socket. Accepting starts at `register`, so no frame arrives before a mailbox exists.
    pub async fn bind(
        config: TcpConfig,
        deployment: DeploymentId,
        signer: std::sync::Arc<dyn Signer>,
        verifier: std::sync::Arc<dyn Verifier>,
        directory: std::sync::Arc<dyn PeerDirectory>,
    ) -> Result<Self, TransportError>;
    pub fn local_addr(&self) -> std::net::SocketAddr;
    /// State-observation surfaces for tests and operators (logs are not a test surface).
    pub fn stats(&self) -> TransportStats;
    pub fn connected_peers(&self) -> Vec<PeerId>;
}

impl Network for TcpNetwork {
    /// `Err(IdentityMismatch)` unless `id` is the signer's key; `Err(DuplicateRegistration)` on a second call.
    fn register(&self, id: PeerId) -> impl std::future::Future<Output = Result<NetworkHandle, NetworkError>> + Send;
}
```

### 2.8 Limits that recovery messages must respect (for area D)

1. One request or response is one frame. The frame payload cap is 1,048,576 bytes.
2. A response carries at most `RESPONSE_MAX_MESSAGES` (128) messages and at most `RESPONSE_BODY_BUDGET` (1,000,000) bytes of encoded `message` items, whichever comes first, and always at least one message if any is due (one message is at most about 65.8 kB). Larger answers are paginated by D's own cursor.
3. Each message inside a response obeys `MAX_MESSAGE_PAYLOAD` and is checked by the core exactly like a forwarded one (CIP 467, 471). The codec does not verify signatures.
4. A request body is small and fixed-shape; the strict decoder bounds it. D should keep request bodies under 512 bytes.
5. Inbound requests are delayed beyond 32 burst and 4/s per session. A requester should keep at most 4 requests outstanding per peer.
6. A responder's recovery queue per session holds 64 frames or 16 MiB; beyond that responses are dropped at the responder, silently. The node-wide outbound recovery rate is 4 MiB/s. Therefore requests must be idempotent, carry a requester-chosen identifier echoed in the response, and be retried by timer; an absent response is never evidence (CIP 469).
7. Recovery frames have the lowest write priority on a session, behind control and live dissemination.
8. The transport preserves order within a session and guarantees nothing across a session loss.

### 2.9 Shell integration (node.rs) and the one offered event

- `Node::new` (node.rs:128–232): after building `state`, call `handle.sender().attach_link_view(view)` where `view` locks the state and returns `NodeState::linked_peers()`. Keep `handle.inbound_window()` for the loop.
- Event loop (node.rs:177–199): after `apply` returns for an `Event::MessageReceived`, call `InboundWindow::release_one` if a window exists. This is the same kind of carve-out as the existing `Shutdown` inspection (node.rs:179–185): the loop looks at the event kind only to manage a shell resource.
- `network_mailbox_loop` (node.rs:518–525): receives `Inbound`; `Frame` becomes `Event::MessageReceived` as today.
- `Node::shutdown` (node.rs:446–460): after the loop completes, `self.handle.sender().flush_and_close(limit).await`.
- `execute_effect` (node.rs:480–509): unchanged. `TcpSender::send` converts (`wire::convert::to_wire`), encodes, and `try_send`s a command to the manager; it never waits on a socket, so the event loop is never blocked by a slow peer.

New accessor on the core, read-only:

```rust
// src/state.rs
impl NodeState {
    /// Every peer this node holds a link entry with, in either direction and any state.
    pub(crate) fn linked_peers(&self) -> std::collections::BTreeSet<PeerId> {
        self.upstream.keys().chain(self.downstream.keys()).map(|key| key.peer.clone()).collect()
    }
}
```

The manager polls this every 5 s. It uses the answer only to decide which sockets to keep; no protocol decision is taken outside `apply`.

Offered to area B (which owns link lifecycle), not required by anything in this area:

```rust
// src/event.rs
/// The transport's session with `peer` ended and was not replaced. Links held with `peer`
/// may be stale on the peer's side (it may have restarted). TCP only.
PeerDisconnected { peer: PeerId },
```

`network_mailbox_loop` maps `Inbound::PeerDisconnected` to it. The handler in `apply` is B's: the natural use is repair by re-dialling (CIP 401: "Accepting twice is idempotent, which lets a lost reply be repaired by re-dialling") and it answers IMPLEMENTATION_NOTES N-012. If B declines, the variant and the `Inbound` arm are simply not added; the transport already recovers connectivity on its own because the next `Send` re-dials. In the prototype profile the event is never produced.

### 2.10 What the transport reveals, and what it does not

The CIP's cost argument for private selection (848–850): "An attacker that knows a victim's actual connections can target its honest neighbours. An attacker that knows only which peers are eligible cannot directly identify those neighbours."

Reveals:

1. **To a selected peer**: that it was selected. Unavoidable; the Request says so.
2. **To an observer on the network path of a node** (its hosting provider, an ISP, an exchange point): the set of registry endpoints the node holds TCP connections with, hence its realised neighbour set at pair granularity, and who opened each connection. Encryption would not change this. In version 1 the frames are also readable, so the observer sees topics, link actions, epoch indices, catch-up and range requests and payloads.
3. **To the operator of a DNS resolver**, when an endpoint is a host name: which peers the node is about to dial.
4. **To any registered identity that connects**: that the node is reachable and, after authentication, whether it is at session capacity (`Close(Busy)`).
5. **To anyone who sends a well-formed hello** naming the right deployment, the node's identity and some registered initiator: a signature by the node over data the sender chose. It is domain-separated and reveals nothing beyond the public key.
6. **Timing**: an observer of several nodes can follow a message through the topology and infer the first emitter. Encryption would not prevent this.

Does not reveal:

- Nothing is ever sent to an eligible peer the node did not select; no socket is opened to it.
- The transport has no peer exchange and answers no question about third parties. A connected peer learns nothing about the node's other sessions or links.
- Close reasons are limited to the six values of 2.5; none depends on another peer's state except `Busy`.
- An unauthenticated scanner without registry knowledge gets silence: the responder writes nothing before a hello passes checks 2–5 of 2.4.3.

Consequence for the CIP's claim: the privacy of the draw holds against adversaries that are off the network path of the victim and not among its peers. It does not hold against an on-path observer in version 1, and would not with encryption alone. Hardening options, all left out: cover sessions to every eligible peer, pre-resolving every member's host name at epoch start, or an anonymising overlay.

## 3. Changes to existing files

| File, item | Change |
| --- | --- |
| `src/network.rs` | Becomes `src/network/mod.rs`; `InMemoryNetwork`, `PeerSenders` and the in-memory send body move to `src/network/in_memory.rs` unchanged. `NetworkSender` becomes the two-variant enum; `NetworkHandle` gains `inbound_window`; the mailbox item becomes `Inbound`. |
| `src/network/mod.rs`, `Network::register` | `async fn` → `fn … -> impl Future + Send`; removes `#[allow(async_fn_in_trait)]` and resolves the FUTURE note at network.rs:30–37. |
| `src/error.rs`, `NetworkError` | Three variants added (2.2). |
| `src/node.rs`, `Node::new` | Attach link view; keep the inbound window. |
| `src/node.rs`, event loop | Release one window permit after applying a `MessageReceived`. |
| `src/node.rs`, `network_mailbox_loop` | Consume `Inbound`. |
| `src/node.rs`, `Node::shutdown` | Await `flush_and_close`. |
| `src/state.rs`, `NodeState` | Add `linked_peers()`. |
| `src/state.rs`, `handle_message_received` (855–868) and the CIP-profile link handler | Thread `from: &PeerId` into the handler; in the CIP profile only, drop when `plain.emitter != *from` (area A's check 1a, cause `emitter_not_sender`). Owned by area A; D8 depends on it. The three prototype handlers keep their signatures and behaviour. |
| `src/event.rs`, `Event` | `PeerDisconnected { peer }`, only if B takes it. |
| `src/lib.rs` | `mod wire;` and re-exports: `TcpNetwork`, `TcpConfig`, `TransportLimits`, `TransportStats`, `TransportError`, `PeerDirectory`. |
| `Cargo.toml` | tokio features add `net`, `io-util`; add `x25519-dalek = { version = "2", features = ["static_secrets"] }`; dev-dependencies add `tokio = { version = "1", features = ["test-util"] }`. `minicbor`, `blake2` arrive with area A. |
| `src/main.rs` | Area E constructs `TcpNetwork` in the CIP profile and must call `node.shutdown().await` on a signal; today it drops the node (main.rs, `drop(node)` after `ctrl_c`), which sends no `Terminated`. |
| `specs/IMPLEMENTATION_NOTES.md` | N-002 (self-addressing: the transport drops sends to self), N-010 (restart under the same identity becomes expressible), N-012 (liveness: `dead_after` plus the offered event), N-013 (closed by D8), N-016 (domain tags: closed by A's `cip` module plus `pubsub/session/v1`) get resolution notes. |
| `docs/cip-correspondence.md` | New rows: session binding, frame sender authentication, address resolution; the sentence "Address resolution, the node holding no endpoint of any kind" is retired. |

Why the prototype profile's bytes and the experiment results are unaffected:

1. The experiments driver never uses the network module. It drives `apply` directly and consumes `Effect::Send` itself (experiments/driver.rs:431–477); a search of `src/experiments` finds no reference to `Network`, `NetworkSender`, `RoutingFrame` or `InMemoryNetwork`.
2. No encoder that the prototype profile hashes or signs is touched: `PlainMessage::signed_bytes` (message.rs:219–240), `PlainConnection::signed_bytes` (message.rs:336–350), `MessageHash::of` (crypto/mod.rs:148–152) and the gate in `strategies/edge.rs` are outside this area. The wire codec is a separate module that only ever sees CIP-profile values; `to_wire` refuses anything else.
3. No `Effect` variant is added, so the driver's exhaustive match is unchanged. No existing `Event` variant changes; the one optional new variant is never constructed by the driver.
4. The only edit inside `apply`'s call tree that this area depends on is area A passing `from` to its CIP-profile link handler; the prototype handlers neither receive nor read it, so every prototype transition returns the same effects for the same inputs.
5. `InMemoryNetwork` keeps its code; only its file moves and its sender is wrapped in an enum variant.

Verification at each commit that touches `src/state*` or `src/network*`: the 375 existing tests, plus the byte-identity procedure of `notes/experiments-baselines/README.md` on the recorded sweeps.

## 4. Test plan

### 4.1 Property tests (proptest)

Wire codec (`src/wire`):

- Round trip: for every generated `WireMessage` (all kinds, payload lengths 0 to 65,536, epoch over the full `u64` range), `decode(encode(m)) == Decoded::Message(m)`.
- Canonical form: for arbitrary byte strings `b`, if `decode(b)` is `Message(m)` then `encode(m) == b`.
- Robustness: `decode` never panics and never allocates more than the input length plus a constant, on arbitrary input and on single-byte mutations of valid encodings.
- Unknown kinds: `[k, x]` for k outside the known set decodes as `UnknownKind(k)` for any well-formed or malformed `x`.
- Non-canonical rejection: re-encoding any integer in a valid message with a longer form, or any definite length as indefinite, yields `NonCanonical` or a type error, never acceptance.

Frame layer (`frame.rs`):

- `open(seal(p)) == p` for payloads of length 1 to the cap, over sequences of frames.
- Any single-bit change to header, payload or tag fails.
- Deleting, duplicating or swapping frames in a sealed sequence fails at the first affected frame.
- A frame sealed with one direction's key never opens with the other's.
- `expect` rejects 0 and every length above the cap without reading further.

Session (`session.rs`):

- For arbitrary deployment, key pairs and ephemeral secrets, initiator and responder complete and derive `send`/`recv` keys that mirror each other.
- Changing any single byte of Hello, Reply or Finish in transit makes the handshake fail, or (for the hello fields checked by policy) makes the two sides derive different transcripts so the signature fails.
- A Reply recorded from one handshake is rejected in another with a different `eph_i`.
- A responder signature presented as an initiator signature fails (role byte).
- A hello naming another deployment or another responder is rejected before any signature is produced.
- An ephemeral key of small order (the eight known low-order points) yields `NonContributory`.
- `resolve_collision(a, b)` and `resolve_collision(b, a)` select the same connection for all `a != b`.

Limits (`limits.rs`):

- Token bucket: tokens taken over any interval never exceed `capacity + refill × elapsed`; `take` returning a wait of `w` succeeds after `w`.
- Backoff: within `[0.5, 1] × min(60 s, 2^attempt s)`; non-decreasing in `attempt` for fixed jitter.
- Address policy: table of representative addresses per class.

Core check (with area A): in the CIP profile, a link control message of any action whose emitter differs from the frame sender produces no effect and no state change.

### 4.2 Pinned vectors (appendix A, stored under `tests/fixtures/wire/`)

- Session: Hello bytes, transcript `T`, both signatures, `dh`, `k_i2r`, `k_r2i`, `session_id` for fixed keys (RFC 8032 test keys 1 and 2 as identities, RFC 7748 §6.1 keys as ephemerals).
- Wire: the link control `Request` message bytes (139 bytes).
- Frame: that message sealed as sequence 0 (160 bytes); a Ping sealed as sequence 1 (29 bytes).
- Dissemination: `82 00` followed by area A's pinned CBOR for the CIP message vector, and its sealed frame once A fixes the signature bytes.

### 4.3 Deterministic manager tests (`DuplexFabric`, paused tokio clock)

- A send to an unconnected peer dials, authenticates and delivers; `from` equals the peer's identity.
- No endpoint, unresolvable name, refused connection: nothing is delivered, the peer enters backoff, sends during backoff are counted as dropped.
- Backoff schedule: attempts occur at the expected virtual times; the counter resets only after `stable_after`.
- Simultaneous open: both sides dial at the same instant; exactly one session survives, both agree which, and every frame queued on either side before the collision is delivered exactly once.
- Replacement: a second authenticated session from the same identity replaces the first; frames in flight on the old one are still delivered during the drain.
- Handshake timeout: a connection that sends nothing, or stops after the hello, is closed at 5 s; the pending-handshake caps hold under a flood of such connections.
- Wrong deployment, wrong responder, unregistered initiator, impostor (valid hello, signature by another key): no session, no frame, the failure is counted.
- Oversized length header, bad tag, unknown frame type, malformed CBOR, over-long payload: the session closes; only the attributable ones start a cool-off.
- Rate limits: a sender exceeding a bucket is delayed, not dropped; all frames eventually arrive in order.
- Inbound window: with the mailbox consumer stalled, at most `inbound_window` frames are admitted; the sender's data queue fills and `dropped_outbound_queue_full` rises; memory in use is bounded (asserted through queue lengths and stats).
- Keepalive: an idle session exchanges Pings and stays up; a peer that stops reading is detected at `dead_after` and `PeerDisconnected` is delivered.
- Reaping and eviction: a session whose peer is absent from the link view for `unlinked_grace` is closed; at capacity an unlinked session is evicted before a linked one; a linked session is never evicted.
- Shutdown: frames queued before `flush_and_close` are written before `Close(Shutdown)`; the call returns by the deadline when a peer does not read.
- Unknown kind: a frame of kind 99 is skipped and the next frame is delivered.

### 4.4 Integration tests on loopback sockets (`tests/tcp_transport.rs`)

Loopback TCP works in this environment (checked: bind `127.0.0.1:0`, connect, accept).

- Two `TcpNetwork`s exchange link control and dissemination messages in both directions.
- Three `Node`s in the CIP profile over `TcpNetwork` with a fixture `PeerDirectory` form symmetric links and deliver a published message to all (needs areas A and B; uses the `await_*` helpers of `tests/common`, per ADR 0022).
- Restart: a node is dropped and recreated on the same port with the same key; the survivor's next send re-dials and is delivered (the literal restart that N-010 records as inexpressible in memory).
- Graceful shutdown: every counterpart receives `Terminated` before the socket closes.
- A raw-socket client that speaks no handshake is disconnected; one that completes a handshake with an unregistered key is refused.

Multi-process scenarios (epoch rotation, crash and catch-up, late joiner) belong to area E and run on this transport.

### 4.5 What cannot be tested here

- IPv6: binding `[::1]:0` fails in this environment ("Address family not supported by protocol"). IPv6 endpoints are covered by unit tests of the address policy and endpoint conversion only.
- DNS beyond `localhost` (which resolves here); real names, slow resolvers, split-horizon answers.
- Wide-area behaviour: NAT, asymmetric reachability, loss, reordering below TCP, latency, middleboxes.
- Kernel-level floods (SYN floods, accept-queue exhaustion); only the application-level caps are tested.
- Interoperability with a second implementation; the pinned vectors are the substitute.
- Throughput at the CIP's population (hundreds of sessions, CIP Table 7 rates) beyond what one machine's loopback shows.

## 5. Commit plan

Each commit compiles, passes `cargo test --all-features`, and passes clippy pedantic with warnings denied. Commits 2–4 are pure code with no effect on the running node.

1. **Network module split.** `src/network.rs` → `src/network/{mod,in_memory}.rs`; `NetworkSender` enum with one variant; `Inbound` with one variant; `Network::register` return shape. ADR 0055 (transport architecture, D1–D4). No behaviour change; the existing suite is the test.
2. **Wire codec.** `src/wire` with the envelope, `LinkControl`, `WireBody`, limits, `Decoded::UnknownKind`; proptests and the link vector. Kind 0 embeds the bytes of area A's `cip::message::encode_cbor` and decodes them with `cip::message::decode_cbor` (lands after A's message CBOR commit). ADR 0056 (D5, D10, D11; `minicbor` if A has not already recorded it).
3. **Frame layer and session state machine.** `frame.rs`, `session.rs`, `limits.rs`; proptests and the session and frame vectors. Adds `x25519-dalek`. ADR 0057 (D6–D9).
4. **Fabric, connection tasks, manager.** `fabric.rs`, `conn.rs`, `manager.rs`, `TcpNetwork`, `PeerDirectory`, `TcpSender` as the second `NetworkSender` variant; tokio `net`, `io-util`, dev `test-util`. The deterministic manager tests of 4.3.
5. **Shell integration.** `NodeState::linked_peers`, link view attachment, inbound window release, `flush_and_close` in `Node::shutdown`. Loopback integration tests with a fixture directory.
6. **Frame-sender binding in the core** (area A's check 1a, landing with A's CIP-profile link handler): `emitter == from`; state tests. Experiments byte-identity re-checked. From this commit on, `wire::convert` maps A's `Message::Link`.
7. **Recovery kinds** (with area D): kinds 2–5 registered in `WireMessage`; round-trip proptests extended.
8. **`Event::PeerDisconnected`** (with area B, if taken): `Inbound::PeerDisconnected`, mailbox mapping, B's handler and tests.
9. **Documentation.** `docs/transport.md`, correspondence rows, IMPLEMENTATION_NOTES resolutions.

Commits 1–5 depend only on A's key and message types; 6–8 are the joint commits and can land in any order after 5.

## 6. Assumed from other areas

The signatures below are written to match the area A and area B design documents as they stood when this one was written; where this area needs something those documents do not offer, it is marked **(to reconcile)**.

### From area A (encodings, keys, profile)

```rust
// Identity: in the CIP profile a PeerId wraps exactly 32 raw Ed25519 bytes.
impl PeerId {
    pub fn from_ed25519(bytes: &[u8]) -> Result<Self, Ed25519KeyError>;
    /// `Some` iff the key is 32 bytes; `None` for a prototype-profile (mock) identity.
    pub fn ed25519_bytes(&self) -> Option<&[u8; 32]>;
}
impl TopicId {
    pub fn from_id_slice(id: &[u8]) -> Result<Self, TopicIdError>;
    pub fn as_bytes(&self) -> &[u8];
}

// Deployment identifier (src/profile.rs): the parameter output's script hash, CIP 641.
pub struct DeploymentId([u8; 28]);
impl DeploymentId { pub const fn as_bytes(&self) -> &[u8; 28]; }

// Signing: the existing traits (crypto/mod.rs:221-238), implemented for Ed25519.
// `Signer::sign` returns exactly 64 bytes; `Signer::public_key` exactly 32; verification is strict.
pub struct Ed25519Signer { /* … */ }  impl Signer for Ed25519Signer { /* … */ }
pub struct Ed25519Verifier;           impl Verifier for Ed25519Verifier { /* … */ }

// src/cip/message.rs — the CIP message and its CBOR (CDDL at README.md:427-436).
pub const MAX_PAYLOAD_LEN: usize = 65_536;
pub const MAX_ENCODED_LEN: usize = 65_728;
pub struct DecodedMessage {
    pub topic: [u8; 32], pub publisher: [u8; 32], pub parent: [u8; 32],
    pub sequence: u64, pub timestamp_ms: u64, pub payload: Vec<u8>, pub signature: [u8; 64],
}
pub fn encode_cbor(fields: &MessageFields<'_>, signature: &[u8; 64]) -> Vec<u8>;
pub fn decode_cbor(bytes: &[u8]) -> Result<DecodedMessage, MessageDecodeError>;   // strict, deterministic form only

// src/cip/link.rs
#[repr(u8)] pub enum Action { Request = 0x00, Accepted = 0x01, Terminated = 0x02, Rejected = 0x03 }

// src/message.rs — the CIP profile's link message, the only link form with a wire encoding.
pub struct LinkMessage { pub plain: PlainLink, pub signature: Signature }
pub struct PlainLink { pub emitter: PeerId, pub action: ConnectionAction, pub epoch: EpochIndex }
// Message::Link(LinkMessage)
```

Further assumptions on A:

- `wire::convert` needs to move between `SignedMessage` and `DecodedMessage`, and between `LinkMessage` and `LinkControl`. It uses the public fields above plus `EpochIndex` to and from `u64` and `Signature` to and from 64 bytes. **(to reconcile)**: A's document does not name the `SignedMessage` ↔ `DecodedMessage` conversion; this area assumes `pub(crate) fn dissemination_to_wire(&SignedMessage) -> Option<DecodedMessage>` (`None` in the prototype profile) and `pub(crate) fn dissemination_from_wire(DecodedMessage) -> Result<SignedMessage, …>` live with A's profile adapters.
- A's independent figure `MAX_ENCODED_LEN = 65_728` agrees with this document's own calculation of the largest `message`; the 1 MiB frame cap is above it as A requires.
- A implements check 1a (`plain.emitter == from`, drop `emitter_not_sender`) for all four actions in the CIP profile.
- A enforces `MAX_PAYLOAD_LEN` on the local publish path as well, so the node never originates a message its peers' decoders refuse.
- A reserves `pubsub/session/v1` in `cip::tags`; this area adds `pubsub/session/v1/key` and `pubsub/session/v1/id` there (hash inputs, never signed).

### From area B (epochs, chain)

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostAddr { Name(String), V4([u8; 4]), V6([u8; 16]) }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint { pub host: HostAddr, pub port: u16 }     // CDDL README.md:1618-1621

pub trait AddressResolver: Send + Sync + 'static {
    /// Endpoints of `peer`, most preferred first; empty when it cannot be resolved.
    fn resolve(&self, peer: &PeerId) -> Vec<Endpoint>;
}
pub struct AddressBook { /* … */ }   // implements AddressResolver
```

- **(to reconcile)** This area consumes `PeerDirectory` (2.6), which is B's `AddressResolver` plus `is_registered`. Either B's `AddressBook` implements `PeerDirectory` directly, or `AddressResolver` gains `fn is_registered(&self, peer: &PeerId) -> bool` and `PeerDirectory` is dropped. The semantics required: true for any identity with an entry in the current epoch's snapshot or at the confirmed horizon, including entries with no endpoints.
- **(to reconcile)** A and B each define `DeploymentId` (A: a newtype in `src/profile.rs`; B: `type DeploymentId = Hash28`). This area needs only `&[u8; 28]`.
- B reads endpoints at the confirmed horizon rather than the raw tip (its gap G15), so an endpoint refresh becomes visible to the dialler after the confirmation depth. This area re-reads on every dial attempt and has no opinion on the depth.
- B's document says the transport "closes connections by its own idle timeout" and need not be told about epoch changes. That matches 2.7.4: after B's epoch teardown removes link entries, the sessions fall out of the link view and are closed after `unlinked_grace`.
- B decides whether to take `Event::PeerDisconnected` (2.9); its document does not currently use it.
- The transport is epoch-agnostic. Whether next-epoch links are established before the boundary (CIP 414) changes nothing here: the epoch index travels inside the link message and a session outlives epochs.

### From area D (recovery)

- Four body types implementing `WireBody` with `KIND` 2, 3, 4, 5 and classes `RecoveryRequest`, `RecoveryResponse`, `RecoveryRequest`, `RecoveryResponse`.
- Conformance to the eight rules of section 2.8.

### From area E (runtime, devnet)

- Configuration keys for `TcpConfig` (`listen`, `allow_private_addresses`, optional `[transport.limits]` overrides) and construction of `TcpNetwork` before `Node::new`, with the same `Signer`/`Verifier` the node uses.
- `node.shutdown().await` on SIGINT/SIGTERM.
- Contract requirement: the node-registry `Endpoint` must distinguish host name, IPv4 and IPv6 as the CDDL does. The Aiken scaffold has `Endpoint { host: ByteArray, port: Int }` (`contracts/lib/types.ak`), under which a four-byte host name and an IPv4 address are indistinguishable; the validator should also bound `port` to 1..65535 and the list length.

## 7. CIP gaps

Each item states the place, the problem, and the resolution chosen for the reference implementation.

- **G1. Session and framing layer absent** (392: "The framing and session layer remain open"). Resolution: sections 2.4 and 2.5. The CIP should either adopt a session specification or state the properties any session must have: mutual authentication of node identity keys, deployment binding, per-frame integrity with replay protection.
- **G2. Recipient and deployment binding of link messages** (382–384, 1163). The v2 preimage "MUST NOT be used as a deployment handshake". Resolution: two layers. The session binds every frame to both identities and the deployment, and the core requires `emitter == authenticated frame sender`; area A additionally signs a `pubsub/link/v3` preimage that names recipient and deployment. The CIP should say which layer is normative. With (a) a session rule alone, the per-message link signature is redundant for security and survives only as evidence; with (b) a preimage binding alone, link control is protected but dissemination and recovery frames, which carry no per-hop signature, are not, so a session with an authenticated sender is still needed. The CIP should also say what "replay handling" must achieve: under either layer only the emitter itself can resend its own message, and Request/Accepted are idempotent (401), but a resent `Terminated` after a link is re-established within the epoch is still accepted.
- **G3. Action byte values unspecified** (390: "`action` is one byte"). Resolution: 0 Request, 1 Accepted, 2 Terminated, 3 Rejected.
- **G4. No wire form for link messages and no message envelope.** Only `message` has CDDL (427–436). Resolution: section 2.3.1. The CIP needs a discriminator so that a receiver knows whether bytes are a message, a link action, or a recovery exchange.
- **G5. CBOR determinism unstated.** The CDDL uses `uint .size 8`, which constrains the value, not the encoded width; the CIP does not say whether encodings must be shortest-form or whether decoders must reject others. Resolution: RFC 8949 §4.2.1 on encode, rejection of anything else on decode. Since signatures cover the LP preimage and not the CBOR, laxity would not break authenticity, but it would let one message have many byte forms on the wire.
- **G6. No payload-size or rate limits** (831). A frame cap is unavoidable in any transport, and nodes with different caps partition delivery of large messages. Resolution: 64 KiB payload, 1 MiB frame, as deployment-wide constants. The CIP should carry the payload cap as a protocol parameter (or in the topic entry) and say what a node does with a larger message.
- **G7. What identifies a deployment for binding purposes** (641, 643). The node is configured with "the script hash of the parameter output", yet uniqueness is enforced by a token, and two deployments built from the same validator code would share a script hash unless the script is parameterised. Resolution: a 28-byte `DeploymentId` (defined by areas A and B, section 6), assumed unique per deployment. The CIP should define the deployment identifier exactly (for example the token's policy identifier).
- **G8. Endpoint schema under-specified** (1618–1621). `host_name = text .size (1..255)` has no character or IDNA rules; `port : uint .size 2` admits 0; `[* endpoint]` has no maximum; nothing names the transport protocol the endpoint speaks; nothing says how a dialler falls back along "most preferred first" (1566). Resolution: at most 4 endpoints and 4 addresses per name are tried in order, TCP is assumed, port 0 is rejected.
- **G9. "Authenticated to the node identity key"** (686) is not what the on-chain endpoint provides. An endpoint update needs only the operator credential (709); the identity key signs nothing after registration. Resolution: the dialler authenticates the identity in the session, so a wrong endpoint fails closed. The CIP should restate requirement 1 as "the party reached at the address MUST prove possession of the node identity key".
- **G10. Registry endpoints are attacker-chosen dial targets.** Any registrant can list an arbitrary host and port, and every node that selects that identity will connect to it. The CIP does not mention this reflection surface. Resolution: an address policy (no private, loopback, link-local or multicast targets outside a devnet), backoff, and a first message that is a fixed 129-byte hello.
- **G11. Host-name endpoints leak the selection to DNS.** Not mentioned beside the privacy claims (311, 848). Resolution: documented; operators are advised to register address literals.
- **G12. What "private" selection requires of the transport** (311, 848–850). The CIP relies on an attacker not knowing a victim's actual connections but does not state against which observer. Over any direct transport the connection graph is visible on path, encrypted or not. Resolution: section 2.10 states what is and is not revealed. The CIP should state the observer model, or require cover connections if on-path observers are in scope.
- **G13. Confidentiality of link traffic** (834 covers message content only). Whether link actions and recovery queries may travel in the clear is not stated. Resolution: integrity only in version 1 (D6).
- **G14. Session admission.** The CIP does not say who may open a transport connection to a node. Resolution: identities with a registry entry in the current snapshot or at the tip (D4).
- **G15. Transport-level refusal versus the normative refusal semantics** (405). A node at connection capacity cannot answer a Request at all; the dialler sees silence where the CIP wants capacity to be distinguishable. Resolution: `Close(Busy)` after authentication, visible to the operator; the core treats it as silence. The CIP should say whether a transport refusal must be surfaced as `Rejected`.
- **G16. Shutdown notices** (371: "MUST send one for each link it holds when shutting down"). Not said: whether the obligation covers requested-but-unanswered links (the prototype sends for those too, state.rs:608–616), and what "send" means when the peer is unreachable or no connection exists. Resolution: best effort within a two-second flush, including one dial attempt per idle peer.
- **G17. No version for the wire or session.** Versioning (809–821) lists on-chain schemas, signature preimages and the protocol as a whole. A session or wire version is a fourth thing: it does not change what nodes compute and can therefore be upgraded gradually. Resolution: a `session_version` byte tied to the domain tag suffix; additive message kinds.
- **G18. Simultaneous connection attempts.** The CIP defines crossings for links (403) but not for transport connections. Resolution: D3.
- **G19. Liveness of a held link.** Nothing says how a node learns that a peer holding its link has gone or restarted, nor whether it should re-request. Resolution: keepalive with a 60-second dead interval and an optional event to the core.
- **G20. Relationship to the Cardano node.** The Overview says PubSub nodes "run separately from Cardano nodes" (159), while Backward compatibility and Terminology say a node "runs alongside a Cardano node and reads from it" (1116, 1351). Resolution for this area: the transport is its own TCP listener, not a mini-protocol on the Cardano node's multiplexer, and uses none of its peer discovery; chain reads go through area B's trait. The CIP should make the two statements agree.
- **G21. Link delivery assumptions.** The CIP does not say whether a link is reliable or ordered. Resolution: ordered within a session, lossy across session loss and under queue overflow; recovery covers the loss.

## 8. Risks, and what is deliberately left out of version 1

Risks:

- **A handshake of our own.** It is a standard construction (signed ephemeral Diffie–Hellman with both identities under each signature) but it has not been reviewed by a cryptographer. Mitigations: it is small, specified byte for byte, uses only primitives already in the CIP plus X25519, and is pinned by vectors. It should be reviewed before any deployment that matters, or replaced by a standard framework when the CIP settles the session layer.
- **Selection is visible on path** (2.10), in tension with the CIP's privacy-of-the-draw argument.
- **Default limits are unvalidated.** The token bucket and queue sizes are sized from CIP Table 7, not from measurement. Too tight, they delay honest traffic; too loose, they admit floods.
- **The event queue itself is still unbounded** (event.rs:92). The inbound window bounds what the network adds to it; registry and timer producers are outside this area.
- **Link-view polling couples the transport to the node shell** and reacts up to five seconds late. Acceptable for reaping and eviction; it must not be reused for anything protocol-relevant.
- **Rate limits delay by stalling a whole session**, so one busy topic delays a quiet one on the same session.
- **Integrity-only frames expose metadata** to passive observers that a later encrypted version would hide; operators may assume otherwise.
- **Joint commits.** The security claim of D8 depends on area A's core check; until commit 6 lands, a TCP node must not be exposed beyond a devnet.
- **Dependency alignment.** `x25519-dalek` 2 and `ed25519-dalek` 2 share `curve25519-dalek` 4; a future major bump of one forces the other.

Left out of version 1:

- Frame encryption (designed as session version 2).
- Cover sessions, pre-resolution of all members, or any anonymity layer.
- Off-chain address resolution and signed address records (CIP 691); NAT traversal and hole punching.
- QUIC, TLS, stream multiplexing, compression.
- Peer scoring or banning beyond the 60-second violation cool-off; consuming `Effect::Misbehaved` (N-014) in the transport.
- Per-topic or per-link rate limits and fairness.
- Session resumption and zero-round-trip reconnects.
- Multiple listening addresses, runtime reconfiguration of limits, a metrics endpoint (only `stats()`).
- Restricting session admission to identities that share a topic or pass the gate with this node (a cheap further hardening once the directory exposes topic sets).
- Any TCP path for the prototype profile; it stays on `InMemoryNetwork`.

## Appendix A. Test vectors

Computed for this design with a throwaway program (not in the repository) using ed25519-dalek 2.2.0, x25519-dalek 2.0.1, blake2 0.10.6, sha2 0.10 and minicbor 0.25.1. The X25519 values reproduce RFC 7748 §6.1, which checks that part independently. The implementation's tests must re-derive every value below from the inputs before pinning them.

Inputs:

```text
initiator identity secret (RFC 8032 test 1)  9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
initiator_id                                 d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
responder identity secret (RFC 8032 test 2)  4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb
responder_id                                 3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
initiator ephemeral secret (RFC 7748 6.1)    77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
eph_i                                        8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
responder ephemeral secret (RFC 7748 6.1)    5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb
eph_r                                        de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
deployment (28 bytes)                        000102030405060708090a0b0c0d0e0f101112131415161718191a1b
```

Hello (129 bytes):

```text
50535542 01
000102030405060708090a0b0c0d0e0f101112131415161718191a1b
d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
```

Transcript T (176 bytes):

```text
0000001c000102030405060708090a0b0c0d0e0f101112131415161718191a1b
00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
000000203d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
000000208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
00000020de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
```

Signature preimage S(role) (198 bytes) = `00000011 7075627375622f73657373696f6e2f7631` ‖ T ‖ role.

```text
sig_r = Ed25519(responder, S(0x01))
  2833955fd3e9bf2e7f5f97c03ea54c2fcfdcda9d2409f5bad55b7869502e8497
  a8cfc557f223d1c115d2d676201000e44c2b32b047f93ce881133118d6001a01
sig_i = Ed25519(initiator, S(0x00))
  e78c8b9216f013e0101f39ad557da80ff79a2ca05489e2baf714cfd48183854e
  daf8e7cb121e6697765e6b6f762606cba4e9944f374fedf43d8adfed789b3b04
dh         4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
k_i2r      997a611c352c73914997d7bf521309494746896b07cf7bf447c63e36f92fef01
k_r2i      0cfea600a0428dbec2173146e5744be633eea27927d52a9bb4cf1dc701bb6b73
session_id df4550e6694a882ae5f289c5698eaec9
```

Link control `Request` by the initiator identity, topic `000102…1f` (32 bytes), epoch 7. The codec treats the signature as 64 opaque bytes, so this vector pins the codec and the frame layer, not the link preimage. For provenance, the signature below is over the CIP's draft `pubsub/link/v2` preimage with action byte `0x00`; when area A pins its `pubsub/link/v3` vector, the final fixture should carry that signature instead, which changes only the 64 signature bytes and the frame tag. The v2 preimage used here (99 bytes) is

```text
0000000e7075627375622f6c696e6b2f7632
00000020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
00
00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
0000000000000007
```

Wire message (139 bytes):

```text
8201 85
5820 d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
00
5820 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
07
5840 a5142dea1dc2f41b3b4d6599e7e5f7aaccc7276c2c0cd26efc1865d8afa33d8a
     83ce1f1191aebc7d3f4441754e61751f561cd453e516cc5c440fd3e9742c7504
```

That message as the first frame from initiator to responder (sequence 0, 160 bytes): `0000008c` ‖ `00` ‖ the 139 bytes above ‖ tag `812b4bab030b0ab13c1bd9e47aa6d64c`.

A Ping with nonce `0102030405060708` as the second frame in the same direction (sequence 1, 29 bytes):

```text
00000009 01 0102030405060708 8145f29167418ddc99a2ec2a478fce92
```

Sizes checked: a dissemination `protocol_message` for the CIP message vector's field values and a 64-byte signature is 188 bytes and begins `82 00 87 58 20`.

Environment facts established while preparing this design: `x25519-dalek` 2.0.1 and tokio with `net` and `io-util` build here; `blake2::Blake2bMac<U16>` compiles and is the keyed mode used above; loopback TCP on `127.0.0.1` works; IPv6 loopback does not; `localhost` resolves; `minicbor` 0.25.1 accepts non-shortest integers on decode.
