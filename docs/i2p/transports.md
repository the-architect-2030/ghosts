# Transports: carrying messages between routers

## The problem

Once a router knows another router's signed address, it still has to send
messages over the real Internet. That raises several practical problems:

- TCP and UDP have different reliability, ordering and packet-size behavior.
- Every router-to-router message must be authenticated and encrypted, including
  handshake data and transport addresses.
- A peer can send malformed frames, oversized lengths, replays or handshake
  floods over a public socket.
- UDP is needed for NAT traversal and hole punching, but UDP itself is
  unreliable, so SSU2 must build reliability, acknowledgments and fragmentation
  on top of it.
- NAT devices block unsolicited inbound packets, so routers need relay and
  reachability-testing mechanisms.

## The I2P solution

I2P defines two modern transports.

### NTCP2 over TCP

NTCP2 performs a Noise XK handshake over TCP using static keys from the signed
RouterInfo records. After authentication, each side sends length-prefixed
encrypted frames carrying I2NP messages. TCP supplies byte-stream reliability,
while NTCP2 supplies authentication, confidentiality, framing, replay limits and
connection state.

### SSU2 over UDP

SSU2 is an authenticated UDP transport designed for both ordinary data and NAT
traversal. It provides:

- a Noise handshake with token retry and
  SessionRequest/SessionRetry/Created/Confirmed flow,
- a reliable data phase with fragmentation, reassembly, ACK blocks, bounded send
  windows and retransmission,
- relay tags and RelayRequest/RelayIntro/RelayResponse for NAT introduction,
- PeerTest messages to test external reachability,
- path challenges and hole punching so two peers can establish or verify a path.

SSU2 keeps the amount of per-peer and per-relay state bounded and expires stale
handshake/test state. A router can be NTCP2-only, SSU2-enabled, or both.

### Transport supervision

A transport supervisor enforces global and per-peer connection limits, bandwidth
budgets, queue fairness and retry bounds. It presents established sessions to
the router layer independently of whether the bytes arrived over TCP or UDP.

## How Ghosts-I2P implements it

- **M26 transport supervisor** owns bounded session admission, queues, fairness,
  expiry and no-fallback policy; `RouterEngine` composes it with transport
  sessions.
- **M27 NTCP2** implements the XK handshake, frame parsing/encoding and session
  supervision. The live runtime buffers fragmented handshake bytes, computes
  expected frame sizes, uses a replay cache and establishes an engine session.
- **M28 SSU2 handshake and packet protection** implements X25519 handshakes,
  packet encryption/authentication and typed blocks. **M29** adds bounded
  ACK/window/recovery, fragmentation/reassembly and timeout handling.
- **M67 post-quantum hybrid handshakes** add ML-KEM frames to NTCP2 versions
  3/4/5 (ML-KEM-512/768/1024), SSU2 versions 3/4 (ML-KEM-512/768) and ratchet
  IK variants, with pinned PQ Noise initializers and pure-Rust FIPS 203
  ML-KEM. Defaults remain version 2 for compatibility; SSU2 ML-KEM-768 requires
  an MTU budget of at least 1258 bytes. Public PQ peer interoperability and
  independent timing review remain external validation gates.
- **M30 SSU2 NAT/relay** implements relay tags, incoming tokens, PeerTest
  correlation, reachability state, hole-punch/relay messages and out-of-session
  policy.
- **Live SSU2 adapter** handles token retry, established data exchange,
  retransmission/window maintenance, relay/PeerTest flows, pending connects and
  expiry on the daemon poll loop.
- **Address checks and trust** verify signed RouterInfo addresses and freshness.
  With explicit trust enabled, unlisted peers are rejected before outbound
  sockets are opened and after inbound handshake authentication.
- Diagnostics expose SSU2 reachability and NAT state in snapshots and UI/control
  status.

## Failure modes and limits

- Oversized datagrams, bad tokens, replayed handshake packets, stale handshakes,
  expired records, mismatched PQ variant frames and untrusted peers are
  rejected.
- Legacy/GOST big-integer scalar arithmetic and ML-KEM polynomial arithmetic
  are implemented without a constant-time claim (documented residual risk);
  public PQ peer validation is still external.
- Handshake, relay, PeerTest and pending-connect tables have explicit caps and
  timeout cleanup.
- SSU2 can attempt NAT introduction/relay testing, but real controlled-gateway
  and public-network validation remain external gates; an unverified router is
  not claimed to be publicly reachable.
- Transport encryption protects the link between routers; it does not by itself
  hide which destinations a user talks to. That is the role of tunnels and
  garlic routing.

See [M26](../M26.md), [M27](../M27.md), [M28](../M28.md), [M29](../M29.md)
and [M30](../M30.md). Next: [Tunnels and garlic routing](tunnels.md).
