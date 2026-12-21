# Transports and sessions inside Ghosts-I2P

## The problem

The live runtime must make NTCP2 and SSU2 usable from the poll loop without
making protocol code depend on OS sockets, and without allowing a remote peer
to exhaust memory/time:

- NTCP2 is a stream transport with fragmented handshakes and persistent TCP
  connections.
- SSU2 is datagram-oriented, has token retries, handshake states, reliable
  data windows, relay/PeerTest flows and NAT timers.
- Both must enforce signed address validation, trust policy, peer limits and
  clean shutdown.
- Observed network addresses and authenticated handshake timestamps feed
  routing and peer-derived time without becoming an unbounded trust override.

## How Ghosts-I2P solves it

### NTCP2 live adapter

In `src/live.rs`, connection state is explicit:

- dialing/connect completion checks socket errors and validates the target
  RouterInfo/signature before starting the initiator handshake;
- `InitiatorWaitCreated` buffers fragmented handshake bytes and computes the
  expected created length from encrypted padding before parsing;
- on success, the daemon derives peer identity, registers the session with
  `RouterEngine::establish_session`, admits the peer RouterInfo and moves the
  connection to `Data`;
- `Data` decrypts frames through the NTCP2 session, parses/validates I2NP
  messages and dispatches them; failed/closed connections are removed and the
  engine session is disconnected.

Writes use a queued buffer with `write_ready` flush handling so slow peers do
not block the event loop.

### SSU2 live adapter

`src/live/ssu2.rs` owns `Ssu2Runtime` (UDP socket, peer-state map, token table,
relay/PeerTest tables, pending connects and timers):

- Outbound `connect_ssu2` parses and verifies the remote RouterInfo, enforces
  trust and capacity, reserves an engine session, sends SessionRequest and
  records `InitiatorWaitReply`.
- Inbound first packets use `Responder::accept` with a per-address token;
  SessionRetry/Created/Confirmed transitions are explicit. The responder checks
  trust after `SessionConfirmed`, reserves/establishes the engine session and
  moves to `Data`; rejected peers release/close the session and cannot inject
  data.
- `Data` processing decodes packet protection and blocks: ACK/window updates,
  RouterInfo admission with observed IP hint, RelayTag/RelayRequest/RelayIntro,
  PeerTest, path challenges and I2NP payload delivery.
- Relays reserve bounded tags, track pending relay state with timeouts and
  queue introductions only when live peer/state limits allow.
- `ssu2_readable` drains nonblocking UDP datagrams; `ssu2_tick` retries windows
  and expires handshakes/relays/PeerTest/pending-connect state.
- Authenticated handshake timestamps feed the bounded peer-time consensus
  policy (`nettime.frompeers`); SNTP takes precedence when its offset is nonzero.

### Shared session and policy layer

`RouterEngine` transport supervisor enforces global/per-peer budgets and frame
dispatch independent of transport mode. `LiveNode::send_i2np` checks trust,
hidden-mode self-store restrictions and chooses NTCP2 or SSU2 handle; if a
transport has no established session the message fails/deferred according to
policy rather than silently opening an untrusted path.

## Failure modes and limits

- Handshake validation rejects bad keys/signatures, replay, stale addresses,
  malformed frames, untrusted peers and oversized datagrams.
- State is bounded by max connections, SSU2 relay/PeerTest/pending caps,
  window/reassembly limits and expiry timers.
- Trust tests cover trusted/untrusted NTCP2 and SSU2 admission in both
  directions, including rejection after SessionConfirmed and dropped untrusted
  data.
- Public-network SSU2 NAT/relay interoperability and controlled-gateway
  validation remain external gates.

See [M26](../M26.md)–[M30](../M30.md), [M27](../M27.md), [M28](../M28.md),
`src/live.rs` and `src/live/ssu2.rs`.
