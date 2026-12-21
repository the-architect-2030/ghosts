# Tunnels and garlic routing

## The problem

Even with encrypted point-to-point transports, a destination that connects
directly to a peer reveals its router address to that peer and to anyone
observing the path. Two problems remain:

1. **Path privacy:** the remote endpoint should not learn the sender's router
   address or the full sequence of routers carrying the message.
2. **Traffic bundling:** one path should be able to carry multiple clove
   messages so delivery instructions and replies are not trivial to isolate.

The path also needs to be built in advance without the sender revealing itself
to every hop, and volunteer routers need bounded rules for carrying other
users' traffic.

## The I2P solution

### Unidirectional layered tunnels

An I2P tunnel is a one-way path of routers:

- An **outbound tunnel** carries messages away from the sender. Its first hop
  is chosen by the sender; each hop removes one layer of encryption and learns
  only the next hop and tunnel ID.
- An **inbound tunnel** carries messages toward a destination. Its gateway and
  tunnel ID become a **lease** advertised in the destination's LeaseSet.

Messages are packed into fixed-size cells with layered AES encryption. Only the
endpoint can remove the final layer and see the inner I2NP/garlic message. A
single hop knows its predecessor/successor but not both ends of the whole path.

### Tunnel pools and exploratory routing

Routers maintain pools of tunnels with different purposes:

- **Exploratory tunnels** are used for router-level traffic such as NetDb
  lookups and tunnel builds.
- **Client tunnels** carry destination traffic and are described by LeaseSets.
- A pool keeps multiple pending and active tunnels, rotates them before expiry,
  and selects hops using peer profiles, diversity and reachability information.

### Tunnel build protocol

Tunnels are constructed with four-hop short tunnel build records. Each router
decrypts its own slot, reads next/receive/reply fields, and either forwards the
record to the next hop or returns a transformed reply record. The requester
correlates replies by a reply token and installs only valid, bounded builds.

### Transit participation and limits

Any router may choose to carry transit tunnels. Because this consumes bandwidth
and state on behalf of strangers, the router enforces:

- a maximum number of active transit tunnels,
- per-peer admission limits,
- a tunnel lifetime and replay protection for tunnel IVs,
- credit/rate accounting for tunnel payloads,
- a way to drain transit tunnels when the operator disables participation.

## How Ghosts-I2P implements it

- **M31 tunnel crypto** implements AES layers, outbound/inbound route shapes and
  externally generated multi-layer cell vectors.
- **M32 build protocol** parses and builds short tunnel records, processes reply
  correlations and exposes relay actions for transit roles.
- **M33 gateway/endpoint** handles gateway coalescing/fragmentation, endpoint
  reassembly and instruction delivery (`Delivery::Router`, `Delivery::Tunnel`,
  `Delivery::Local`).
- **M34 tunnel pools** manage outbound demand, rotation, expiry and lookup
  handoff. Exploratory length/quantity settings follow i2pd-style defaults
  (two hops, three tunnels per direction) and are configurable through
  `exploratory.*`. M57 extends pools with configured hop variance, build-RTT
  latency filters and isolated per-destination pools; destination services use
  their own inbound/outbound tunnels/leases and idle destinations can stop
  building until activity resumes (optionally with a fresh destination
  identity).
- **M35 transit registry** enforces explicit policy enablement, a 25,000-tunnel
  maximum, peer caps, 600-second lifetime, 1028-byte payload accounting,
  global/peer token buckets and a fixed 1,048,576-cell replay budget shared
  across the tunnel cap. `notransit`, `share=0` and
  `limits.transittunnels` control the live registry and drain/rebuild it on
  reload.
- **Live runtime** builds inbound and outbound pools, wraps outbound I2NP
  messages in TunnelData cells, forwards transit cells through the registry,
  injects TunnelGateway traffic at inbound gateways, and assembles endpoint
  messages locally. Pending outbound messages wait briefly for next-hop
  connections rather than being dropped immediately.
- **Garlic delivery** rides above tunnel endpoints: destination sessions pack
  encrypted cloves and route them through the sender's outbound tunnel and the
  destination's advertised inbound lease.

## Failure modes and limits

- Invalid build checksums/keys, replayed IVs, self/previous-hop loops, oversized
  cells, expired tunnels and over-limit transit requests are rejected.
- A full replay or credit budget fails closed instead of allowing unbounded
  memory or silently forwarding malformed data.
- Tunnels are rotated/expired; a router without enough usable peers does not
  manufacture invalid paths and simply waits/retries within bounds.
- Interoperability of garlic/tunnel traffic with Java I2P/i2pd remains an
  external network gate; loopback Ghosts-I2P paths are tested end to end.

See [M31](../M31.md), [M32](../M32.md), [M33](../M33.md), [M34](../M34.md)
and [M35](../M35.md). Next: [Destinations and LeaseSets](destinations-and-leasesets.md).
