# I2P from scratch: the problem and the big idea

## The problem

Ordinary Internet applications reveal a great deal just by connecting:

- A client's IP address is visible to the server and every network observer on
  the path.
- A server's address is public, so blocking, tracking or correlating it is easy.
- DNS and centralized directories create single points of observation and
  control.
- A direct TCP or UDP connection tells an observer which two endpoints are
  talking, even if the payload is encrypted.
- NAT and firewalls make inbound connections difficult, especially on home
  connections.

Encrypting the payload alone does not solve this. The metadata—who talks to
whom, when, and from which address—is still exposed.

## The I2P idea

I2P is an overlay network that separates **who you are** from **where you are
connected from**. Applications address a cryptographic endpoint called a
**destination**, not an IP address. Messages travel through paths of volunteer
routers called **tunnels**, and routers maintain a distributed directory of
signed reachability records rather than a central server.

The network is built in layers, each solving one problem:

| Problem | I2P mechanism | Ghosts-I2P chapter |
| --- | --- | --- |
| Proving identity without a fixed location | Signed identities and RouterInfo/LeaseSets | [Identities and cryptography](identities-and-cryptography.md) |
| Finding peers without a central directory | NetDb distributed hash table and reseed | [Network database](network-database.md) |
| Carrying traffic between routers | NTCP2 over TCP and SSU2 over UDP | [Transports](transports.md) |
| Hiding the sender and path | Unidirectional tunnels and layered encryption | [Tunnels and garlic routing](tunnels.md) |
| Advertising moving endpoints | Destinations, LeaseSets and tunnel leases | [Destinations and LeaseSets](destinations-and-leasesets.md) |
| Carrying reliable and unreliable application data | Streaming and datagrams | [Streaming and datagrams](streaming-and-datagrams.md) |
| Letting existing applications use I2P | SAM, SOCKS, HTTP proxy, I2CP and forwarders | [Client interfaces](client-interfaces.md) |

A simplified delivery path looks like this:

```text
Local application
      |
      v
Ghosts-I2P client adapter (SAM / SOCKS / HTTP / I2CP / forwarder)
      |
      v
Destination session (ratchet / garlic)
      |
      v
Outbound tunnel hops  --->  remote inbound tunnel hops  --->  Destination
```

Each router-to-router message between hops is an **I2NP** message carried over an
encrypted transport. A router on a tunnel path removes one encryption layer,
learns only the next hop and tunnel ID, and forwards the remaining encrypted
cell. The destination's LeaseSet tells senders which inbound tunnel gateways can
currently deliver messages to it.

## What Ghosts-I2P is

Ghosts-I2P is an independent, pure-Rust implementation of this model for Linux. It
is split into:

- a headless daemon that owns identities, sockets, routing, tunnels, client
  listeners and timers;
- a Slint desktop client that only talks to the daemon through a bounded Unix
  socket control API;
- reusable Rust crates for wire formats, crypto, NetDb, transports, tunnels,
  destinations and client adapters.

This book first explains I2P concepts from the ground up, then explains how
Ghosts-I2P implements each part using the same problem → solution structure.

## What I2P does not solve by itself

I2P is a routing and transport design, not a guarantee that every application is
anonymous. Application payloads, timing patterns, browser fingerprinting,
malicious destinations, traffic confirmation and endpoint compromise can still
leak information. Ghosts-I2P is experimental: public-network interoperability and
anonymity properties have not been independently validated. Do not rely on it
for anonymity-sensitive use.

Continue to [identities and cryptography](identities-and-cryptography.md) to see
how I2P proves identity without a fixed IP address.
