# Local client services inside Ghosts-I2P

## The problem

Once destinations and streams exist, local applications still need a way to use
them. Different apps expect different local protocols, and each listener can be
attacked or misconfigured:

- A local proxy could accidentally allow non-I2P destinations or leak requests
  through system DNS.
- A malformed SOCKS/HTTP/SAM/I2CP frame could cause oversized allocation or
  infinite buffering.
- Forwarder flows need ACLs, quotas and idle cleanup.
- Services should be addable/removable without restarting the router, and a UI
  must be able to manage them without owning any sockets.
- An operator stopping a service should not silently destroy unrelated
  identity/destination state.

## How Ghosts-I2P solves it

### Service registry and ownership

`ghosts-i2p-client` defines bounded service configuration/state and a registry
abstraction (M42). The live daemon maps configured services to actual
listeners/sockets:
`LiveServices` from CLI options (`--socks`, `--http`, `--sam`, `--sam-udp`,
`--i2cp`, `--udp-forwarder`, `--clients-config`) and control actions create
service descriptors with generated/listened addresses and associated local
destination.

Each listener has its own bounded connection/flow table and state machine in
`src/live/client.rs` / `src/live.rs`. The control engine queues service actions
(add/remove/update/start/stop) and applies them on the daemon poll loop, so
socket ownership stays in the daemon.

### Per-protocol handling

- **SOCKS:** incremental greeting/request parsing (SOCKS4a and SOCKS5), strict
  target policy, bounded buffer drains, explicit failure replies and
  close-after-write. Configured listeners can select transient, shared
  (`shareddest`) or key-file destinations and apply streaming policy. Clearnet
  SOCKS targets are rejected by default; with
  `socksproxy.outproxy.enabled=true`, non-I2P CONNECT requests establish a
  bounded nonblocking connection to the configured upstream SOCKS5 proxy,
  perform no-auth greeting and target CONNECT, map failures to client replies
  and relay bytes through bounded buffers while I2P targets stay direct.
- **HTTP proxy:** bounded header search/parse, CONNECT/host handling,
  I2P-only/privacy filtering and explicit 4xx error pages; oversized headers
  are rejected. Clearnet HTTP requests can be routed through a configured
  `http://*.i2p[:port]` outproxy with absolute-URI forwarding and outproxy
  CONNECT passthrough; I2P targets remain direct. `i2paddresshelper` query
  registration and User-Agent pass-through/stripping are configurable.
- **SAM v3:** line/length-bounded session commands, stream/datagram/raw modes,
  `STYLE=MASTER` subsessions and optional `--sam-udp` local UDP forwarding,
  with destination naming wired to local destination/stream state.
- **I2CP:** bounded framing/session/message control mapped to destination
  messages.
- **TCP forwarders:** local listen -> destination or local target with ACL,
  quota/idle expiry and lifecycle.
- **UDP forwarders:** local datagram listener with bounded flow/reply table,
  ACL/quota/expiry and destination mapping.

`--hosts` and address-book APIs resolve `.i2p` names locally; unknown names fail
instead of falling back to public DNS. Optional
`addressbook.defaulturl`/`addressbook.subscriptions` URLs are fetched
asynchronously over I2P streaming with bounded HTTP/gzip parsing, transactional
untrusted updates (never overriding trusted local names), retry/refresh timers
and persistence when `persist.addressbook=true`.

### Proxy destination policy and stream controls

Configured proxy services may share the persistent destination, use
non-persisted transient destinations, load bounded raw/Base64 destination key
files, or select `shareddest`. Per-destination policy options configure live
stream packet windows, interactive SYN profile and bounded one-second
outbound/inbound byte-rate token budgets, `crypto.ratchet.inboundTags`
configures the established-session receive tag window, and explicit/trusted
peer plus ordering-key selection applies to that destination's isolated tunnel
pool. Hop/quantity/variance, build-RTT latency filters and
closeIdleTime/newDestOnResume stop/resume/rebuild are active for dedicated
destinations (M57); single-section tunnel configs retain the legacy first
destination, while multi-section configs get separate transient destinations
unless they share a key file or `shareddest`.

## Control and UI integration

`ClientServices` control methods expose list/add/update/remove/start/stop;
`ClientServicesInfo`/`StateSnapshot` provide redacted listener/connection
counts and statuses. The Slint **Services** page uses those methods with
confirmation feedback and shows stopped/dormant services without making the UI
a network proxy.

## Failure modes and limits

- Oversized/malformed protocol input, non-I2P targets, missing destinations,
  invalid ports/addresses and quota exhaustion produce bounded errors/closes.
- Listener sockets are nonblocking and owned only by the daemon; UI crashes or
  service action failures do not leak threads/sockets.
- Full matrix coverage for every client protocol edge and public interoperability
  remains an integration gate; offline/loopback tests cover documented behavior.
- Richer SAM multi-session/option matrices remain follow-up work; unsupported
  activation fails closed.

See [M41](../M41.md)–[M48](../M48.md), [Guide: client services](../guide/client-services.md)
and `src/live/client.rs`.
