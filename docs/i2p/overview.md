# I2P overview

I2P is a packet-switched overlay network designed to route messages without
exposing the sender's router address to the destination. Instead of direct
client-to-server connections, participants exchange encrypted messages through
overlay routers and unidirectional tunnels. This chapter gives the mental model
needed to read the Ghosts source and module documentation.

## Layers

From the wire upward:

1. **Transports** carry encrypted router-to-router messages over TCP or UDP.
   Modern I2P uses **NTCP2** over TCP and **SSU2** over UDP.
2. **I2NP** (I2P Network Protocol) is the router-to-router message format:
   RouterInfo stores, lookups, tunnel build records, tunnel data and delivery
   status messages.
3. **Garlic routing** groups one or more encrypted cloves (messages) so a path
   can carry multiple pieces of traffic together.
4. **Tunnels** are unidirectional paths of routers. An outbound tunnel carries
   traffic away from the originator; an inbound tunnel carries replies toward
   the destination. Tunnels are built hop by hop using short tunnel build
   records.
5. **Destinations and LeaseSets** identify endpoints. A destination is a
   cryptographic identity not tied to a router IP address. Its LeaseSet
   advertises inbound tunnel gateways where senders can deliver messages.
6. **Client protocols** sit on top of destinations: streaming provides
   reliable TCP-like connections, datagrams provide best-effort messages, and
   adapters such as SAM, SOCKS, HTTP proxy, I2CP and forwarders expose those
   capabilities to local applications.

## Network database

Routers need a directory of other routers and of LeaseSets. The **NetDb** is a
distributed hash table using Kademlia-style XOR distance buckets. Routers store
validated signed records and forward lookups; floodfill routers take on a larger
share of storage and lookup traffic. Because an empty NetDb cannot bootstrap
itself, new routers obtain signed bootstrap archives through **reseed**.

## Tunnels in one picture

```text
Sender -> outbound tunnel (hops) -> garlic delivery -> inbound tunnel (hops) -> Destination
```

Each hop strips one layer of tunnel encryption and forwards the next layer. The
gateway of an inbound tunnel is the only address a sender needs to know from a
LeaseSet. Tunnel participants do not learn the full path or the payload because
each layer is encrypted for a specific router.

## What Ghosts implements

Ghosts implements the modern Linux subset of this model: NTCP2 and SSU2
transports, signed RouterInfo/LeaseSet handling, NetDb lookup/publication,
short tunnel builds, outbound and inbound tunnel pools, transit participation,
garlic/ratchet destination delivery, streaming, datagrams, local client
listeners and daemon/UI control. The [module catalog](../MODULES.md) maps each
part to its specification and tests.

The implementation remains experimental: public-network interoperability and
anonymity guarantees are not claimed. Continue with
[identities and cryptography](identities-and-cryptography.md).
