# Client interfaces

## The problem

Most applications do not speak I2P wire protocols. A browser knows HTTP
proxies; a SOCKS-aware client knows SOCKS4a/5; mail or chat software may use
SAM or I2CP; a UDP application needs a local forwarder. If every application
implemented destination keys, ratchets, tunnels and NetDb lookups itself, it
would duplicate security-critical code and leak private keys everywhere.

The daemon therefore needs a small set of **local adapters** with clear policy:

- bind local interfaces deliberately,
- parse foreign protocols with bounded lengths and timeouts,
- map targets and hostnames without DNS leaks,
- share destination/session state safely,
- let the UI and scripts inspect/control listeners.

## The I2P solution

I2P's client layer standardizes several local interfaces:

- **SAM v3** is a text protocol for applications to create sessions, resolve
  names, connect streams and send datagrams.
- **SOCKS** lets generic TCP clients connect to `.i2p` destinations through a
  local proxy.
- **HTTP proxy** handles browser CONNECT requests with I2P-only target policy
  and privacy filtering.
- **I2CP** is the lower-level client-to-router protocol for sessions and
  messages.
- **TCP/UDP forwarders** map ordinary local sockets to a destination or local
  target with ACLs, quotas and idle expiry.

An **address book** maps `.i2p` names to destination hashes locally and can
persist learned aliases.

## How Ghosts-I2P implements it

- **M41 address book** resolves local hosts/literals, bounded subscriptions and
  Linux persistence; M65 adds direct `.b33.i2p` decoding and live blinded-name
  resolution, and no external DNS is used.
- **M42 client context/services** provides a bounded service registry,
  lifecycle and Rust embedding facade; listeners compose on top of it.
- **M43 SAM** provides v3 framing/session engine with destination naming and
  stream/datagram/raw flows exposed through live listeners.
- **M44 HTTP proxy** parses HTTP requests/CONNECT with bounded headers, I2P-only
  policy, privacy filtering and explicit error pages.
- **M45 SOCKS** implements SOCKS4a/5 codecs, reply codes and I2P-only target
  policy with bounded handshakes.
- **M46 TCP forwarders** and **M47 UDP forwarders** implement bounded config,
  ACLs, quotas, idle expiry and live socket adapters.
- **M48 I2CP** implements bounded framing and session/message control with live
  listener delivery.

The daemon owns every listener and timer. The Slint desktop client and control
API can list, add, update, stop/start and remove services without opening
network sockets itself. GeoIP country attribution is offline from operator CSV
files; private/reserved addresses stay `Unknown`.

## Failure modes and limits

- Non-I2P targets, unknown protocol selectors, oversized requests, malformed
  handshakes and over-quota flows are rejected with bounded error responses.
- Listeners bind only configured local addresses; changing service settings
  validates addresses/ports/destinations before mutating live state.
- Session/flow tables have explicit caps and expiration; closing a service
  drains or forgets its state according to lifecycle rules.
- Full public-network interoperability across every SAM/I2CP/client edge case
  remains an external gate; loopback and offline tests cover the documented
  contracts.

See [M41](../M41.md), [M42](../M42.md), [M43](../M43.md), [M44](../M44.md),
[M45](../M45.md), [M46](../M46.md), [M47](../M47.md) and [M48](../M48.md).
