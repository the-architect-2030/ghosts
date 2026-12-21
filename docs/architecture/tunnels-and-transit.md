# Tunnels and transit inside Ghosts-I2P

## The problem

A live router needs to do three tunnel-related jobs with different trust and
resource requirements:

1. **Build its own pools** (outbound/inbound/exploratory) and rotate them
   without blocking the event loop.
2. **Use tunnels** to carry garlic/destination and lookup traffic in both
   directions, with correct cell packing, gateway injection and endpoint
   reassembly.
3. **Optionally act as a transit hop** for other routers, while bounding
   memory/bandwidth and honoring an operator's decision to disable transit.

Tunnel state also interacts with configuration reload and trust policy:
turning transit off should drain active transits, changing the tunnel cap should
resize policy, and untrusted peers must never be selected as hops.

## How Ghosts-I2P solves it

### Pool lifecycle in the live runtime

`LiveNode` can enable an outbound `Pool` with `tunnel_quantity`/`tunnel_hops`
and builds inbound tunnels using `inbound_quantity`/`inbound_hops` (falling
back to `tunnel_hops` when inbound hops is zero). `tunnel_tick`:

- prunes expired inbound tunnels,
- selects trusted, validated established peers from NTCP2/SSU2 with observed
  IP hints and static keys,
- builds inbound request records and sends `ShortTunnelBuild`,
- ticks the outbound pool with reply-target leases and sends build requests,
- handles `ShortTunnelBuildReply` via endpoint/gateway instructions to finish
  builds and install active paths.

Exploratory settings bound lengths/quantities; reload classification keeps
tunnel config changes explicit. Destination services/destinations configured
through proxy/main or tunnel specs own isolated `DestinationTunnelPool` states
alongside the exploratory pool: per-pool outbound/inbound hop count, quantity,
variance (sampled per build in 1..=8), and latency min/max filters over
authenticated build round-trip samples. Destination LeaseSets/publications,
scoped lookups and destination sends use only their pool; reply correlation and
inbound endpoint cell IDs are resolved across all pools. Idle destinations stop
building/refreshing after `closeIdleTime` with no active streams/clients and
resume on service activity; `newDestOnResume` rotates keys/sessions and migrates
service bindings to the new destination hash.

### Sending and receiving data

- `send_via_tunnel`/`send_via_destination_tunnel` pack an I2NP message into
  cells with `Delivery::Router(target)` and send `TunnelData` to the first hop.
- `send_to_lease`/destination-scoped lease sends use
  `Delivery::Tunnel(gateway, lease_tunnel)` for destination traffic through the
  owning destination pool when configured (exploratory pool fallback for
  unconfigured legacy destinations).
- Received `ShortTunnelBuild`/`TunnelData`/`TunnelGateway` messages route to:
  - local endpoint reassembly for inbound-own tunnels (delivering `Local` or
    forwarding `Router`/`Tunnel` instructions),
  - transit `Registry::forward` for other routers' tunnels,
  - gateway injection for local inbound leases.
- Pending outbound messages wait in a bounded deferred queue for the next-hop
  connection before sending.

### Transit registry and reload

`build_transit` derives the runtime registry from config:

- disabled when `share==0` or `notransit=true`,
- tunnel cap from `limits.transittunnels` (default 3500, bounds 2..=25000),
- per-peer cap derived from the tunnel cap,
- per-tunnel replay cells = fixed 1,048,576 budget divided by tunnel cap
  (bounded to 1..=1024),
- global/peer rate/burst credits and 1028-byte payload accounting.

On reload, disabling transit or changing `max_transit_tunnels` drains the old
registry and builds a new one; no active transit state survives a policy change
silently.

## Failure modes and limits

- Registry validation rejects zero caps, excessive cells-per-tunnel, replay
  overflow, loops and expired/malformed cells.
- Trust policy filters candidates before build/connect, and direct sends check
  trust again, preventing a stale profile from bypassing the list.
- A missing/rejected build, expired tunnel or unavailable next hop drops or
  times out bounded state rather than creating unbounded retries.
- Reference interoperability for full garlic/tunnel paths with Java I2P/i2pd
  remains external; loopback Ghosts-I2P tests cover build, transit and endpoint
  delivery end to end.

See [M31](../M31.md)–[M35](../M35.md), `src/live.rs`,
`crates/ghosts-i2p-tunnel/src/transit.rs` and [Guide: configuration](../guide/configuration.md).
