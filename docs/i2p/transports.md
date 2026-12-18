# Transports: NTCP2 and SSU2

I2P router-to-router traffic uses two modern transports. Ghosts implements both
under a shared supervisor that enforces peer limits, bandwidth budgets and
address policy.

## NTCP2 (TCP)

NTCP2 is a Noise XK handshake over TCP followed by length-prefixed encrypted
frames.

- The initiator dials the peer's advertised TCP endpoint.
- The handshake authenticates static keys from the signed RouterInfo records.
- Established connections become transport sessions in `RouterEngine`.
- Frame sizes, buffering, replay and timeouts are bounded; malformed or expired
  records are rejected before session establishment.

Ghosts supports multiple concurrent NTCP2 connections and tracks observed peer
addresses for reachability hints. Direct I2NP messages can be sent once the
session is established.

## SSU2 (UDP)

SSU2 is a UDP transport designed for NAT traversal and hole punching. It
combines:

- an authenticated Noise handshake using RouterInfo static keys,
- token retry and SessionRequest/SessionRetry/Created/Confirmed messages,
- a reliable data phase with fragmentation/reassembly, ACK blocks and a bounded
  send window,
- relay tags and RelayRequest/RelayIntro/RelayResponse messages for NAT
  introduction,
- PeerTest messages to probe external reachability,
- path challenges and hole punching.

SSU2 is enabled only when configured with an SSU2 listen address. Relay and
PeerTest state is bounded and expires; unrelated or untrusted peers cannot grow
in-memory state without limit. The live datagram path handles token retry,
session establishment, ACK/window recovery, relay and peer-test flows and
persists peer/time observations with bounds.

## Transport supervision

`ghosts-netdb`/`ghosts-transport` supervisors apply global and per-peer budgets
and queue fairness. Configuration maps bandwidth settings into transport policy
rates, and transit participation can be disabled independently of outbound
traffic. Connection dialing, retry and accepted connections are bounded so a
hostile peer cannot exhaust memory or sockets.

## Address and trust policy

Every published transport address is checked against the configured network id
and freshness rules. Private/loopback destinations are not published as public
addresses; tests advertise synthetic public addresses while binding real
loopback sockets.

When explicit trusted-router policy is active:

- Outbound NTCP2 and SSU2 connections to unlisted routers are refused before a
  socket is opened.
- Inbound handshakes from unlisted routers are rejected after authentication.
- Direct I2NP sends to unlisted peers return an explicit error.
- Relay/tunnel candidate lists skip unlisted routers.

The implementation does not claim to hide the host IP address from peers when
running on a public network; it provides transport encryption and routing
isolation, not a guarantee of anonymity.
