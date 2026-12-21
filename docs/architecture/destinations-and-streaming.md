# Destinations, garlic and streaming inside Ghosts-I2P

## The problem

Above tunnels, Ghosts-I2P must turn destination identities into usable application
endpoints:

- create local destinations and persist their private keys safely;
- publish a signed LeaseSet advertising inbound tunnel leases;
- accept incoming garlic messages, decrypt/establish ratchet sessions and map
  cloves to the right local destination;
- provide reliable streams and datagrams to local adapters;
- keep all session, stream, reassembly and event data bounded and clean up
  after close/expiry.

The hard part is coordinating three layers—NetDb publication, destination
session encryption/delivery, and per-application stream/datagram state—without
mixing private keys into network/default logs or leaking state across
destinations.

## How Ghosts-I2P solves it

### Local destination state

`LiveNode` keeps local destinations keyed by destination hash, including the
destination private key material, LeaseSet X25519 encryption key, streaming
state and ratchet sessions. Destinations are:

- created in memory by `create_local_destination`,
- persisted in the protected `destinations` record on creation/shutdown,
- restored and validated on `--daemon-live`,
- listed/published/withdrawn/imported/removed through control/UI actions.

`build_local_leaseset` turns established inbound tunnel leases into a signed
LeaseSet2 (standard or encrypted outer type 5 with auth type 0/1/2 and client
DH/PSK keys); `publish_local_leaseset` routes signed DatabaseStore records to
the closest trusted stored floodfills (`caps=f`, XOR distance; blinded store
hash for encrypted sets) through the outbound tunnel, falling back to direct
peers; a 120 s periodic tick refreshes public LeaseSets before their 300 s lease
lifetime expires; withdrawal sends a strictly-newer expiring zero-lease
LeaseSet. Withdrawals remain suppressed across periodic refresh/NS LeaseSet
attachments until explicitly republished, and republish timestamps advance
strictly past the withdrawal. Nicknames become destination aliases;
`leaseSetPrivKey` decrypts remote encrypted LeaseSet lookups before inner NetDb
admission.

### Incoming garlic and destination delivery

When I2NP messages carry garlic/ratchet/destination data:

- the runtime checks local destination hashes and known remote LeaseSet info,
- ratchet sessions are created/finished using destination keys and bounded
  session tables,
- cloves are decrypted and delivered as destination events or fed into stream
  accept/data handling,
- replies use the sender's advertised lease/tunnel path via
  `send_to_lease`/`send_via_tunnel`;
- unconfirmed IK handshakes retry fresh NS flights/byte-identical NSR replies on
  bounded timers with payload deduplication and per-lease expiry filtering;
- established sessions maintain ACKs, DeliveryStatus receipts, NextKey
  rotations, terminal control and tunnel-delivered reply cloves, with bounded
  per-session status counters and expiry cleanup.

Destination sessions, stream tables and pending events are bounded; failed
decryption, unknown local/remote destinations and expired sessions are
rejected/dropped without touching unrelated destinations.

### Streaming and datagrams

`ghosts-i2p-destination` contains streaming packet/window/reassembly state and
datagram codecs. The live runtime owns stream state per destination, handles
SYN/SYN-ACK/ACK establish, data/ACK relaying and close/reset, and wakes local
client listeners when bytes are ready. Datagram/Data envelopes carry bounded
port/selector payloads to SAM-UDP/UDP forwarders.

Per-destination proxy/shared policies set the stream sender window, advertise
the interactive profile flag in the SYN, enforce bounded one-second
outbound/inbound byte-rate token budgets, bound concurrent streams/incoming
SYNs per minute and configure the resend budget; echo pings can be answered,
duplicate SYNs reuse their stream, inbound buffers are capped and idle/closed
stream entries expire. Each configured destination also owns
an isolated outbound/inbound tunnel pool with configured hop/quantity/variance/
latency bounds, explicit/trusted/ordering selection and scoped LeaseSet
publication/lookups. Idle destinations stop building/refreshing after
`closeIdleTime` with no active streams/clients; activity resumes them and
`newDestOnResume=true` rotates keys/sessions and migrates service/forwarder
bindings. Failures/timeouts reset or close only the affected stream.

The shared gzip/Data-envelope dispatcher is now used live: streaming packets
are encoded with protocol 6, datagram protocols 17–20 route to signed/raw/SAM/
UDP-forward handlers, malformed envelopes and unknown selectors are dropped, and
raw I2CP-style payloads without a gzip envelope remain accepted. Packet-size and
bounded compression rules are documented in [M08](../M08.md)/[M39](../M39.md)/
[M40](../M40.md); compression output is capped before allocation.

## Failure modes and limits

- Unknown destinations, wrong keys, invalid signatures/leases, malformed
  stream packets, out-of-window data and exhausted session limits fail closed.
- Destination key records are private storage; only explicit import/export
  actions cross the daemon/control boundary.
- Live loopback tests cover destination creation/publication/removal, garlic
  delivery through tunnel leases, encrypted destination sessions, streaming and
  SAM/SOCKS/HTTP paths. Multi-peer/public interoperability and congestion
  calibration remain external gates.
- The manual destination import/export format and control schema are bounded;
  they are not an arbitrary filesystem API.

See [M37](../M37.md)–[M40](../M40.md), [M38](../M38.md), `src/live.rs` and
[Live runtime notes](../LIVE-RUNTIME.md).
