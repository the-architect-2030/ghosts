# Tunnels and garlic routing

Tunnels are the core privacy mechanism of I2P routing. A tunnel is a
unidirectional path of routers built in advance; data is encrypted in layers so
each hop only learns its neighbor and the next tunnel identifier.

## Outbound and inbound pools

- An **outbound tunnel** carries messages from the local router toward a remote
  gateway or destination. The first hop is the local router's next peer; the
  endpoint is the final hop.
- An **inbound tunnel** carries messages toward the local router. Its gateway
  and tunnel id form a lease that can be advertised in a LeaseSet.
- Pools maintain multiple active and pending tunnels with expiry and rotation.
  Exploratory pools default to two hops and three tunnels per direction, with
  configurable length and quantity (`exploratory.*`).

## Build protocol

Tunnel builds use short build records (typically four hops in upstream I2P,
bounded to supported sizes here). Each router decrypts its slot, validates
next/receive/reply fields, and forwards or answers the transformed record.
Ghosts implements:

- outbound short build request/reply processing,
- inbound gateway builds with reply-tunnel targets,
- `relay_short_build` for transit forward/reply roles,
- bounded pending records and timeouts.

The tunnel build protocol is distinct from data forwarding and is layered above
I2NP.

## Layered tunnel data

A data cell carries AES-encrypted layers. The originator wraps layers in reverse
hop order, and each hop strips one layer before forwarding. Ghosts implements
cell packing, verification and layered transforms in `ghosts-tunnel`, including
gateway coalescing/fragmentation and endpoint reassembly.

The live runtime can build an outbound pool, send messages through it, accept
inbound tunnel data at the local endpoint, and inject TunnelGateway messages at
an inbound gateway. Deferred outbound messages wait for a next-hop connection
within a bounded window.

## Transit participation

Routers can participate as transit hops for other routers' tunnels. A transit
registry enforces:

- explicit policy enable/disable and a tunnel cap,
- per-peer admission bounds,
- 600-second tunnel lifetime,
- 1028-byte payload accounting with global and per-peer token buckets,
- replay protection keyed by tunnel layer IV, sharing a fixed 1,048,576-cell
  budget across the configured tunnel cap,
- drain behavior that refuses new admissions while existing traffic finishes.

Configuration options `notransit` and `limits.transittunnels` control this
behavior and hot-apply on reload. A `share=0` setting also disables transit.

## Garlic routing

Garlic messages wrap encrypted cloves so a tunnel path can carry multiple
messages and deliver reply material. Ghosts supports modern garlic/ratchet
destination sessions, including initiation, replies, encrypted clove delivery
through outbound/inbound tunnel leases, and separation between destination
sessions and router identity. Legacy ElGamal bootstrap is dropped; unsupported
legacy formats fail closed.

Tunnel and garlic state is bounded by expiry, queue capacity and outstanding
build limits; failures produce explicit errors rather than unbounded retries.
