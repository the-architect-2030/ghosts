# Client interfaces

Applications reach Ghosts through local adapters. These adapters share the
daemon's destination/session machinery but present familiar interfaces to local
programs. All are opt-in per daemon invocation or control action and use
bounded loops and authentication policy.

## Supported adapters

| Interface | Purpose |
| --- | --- |
| SAM v3 | Local TCP/UDP session protocol for naming, streams and datagrams |
| HTTP proxy | HTTP CONNECT proxy with I2P-only destination policy and privacy filtering |
| SOCKS proxy | SOCKS4a/SOCKS5 with I2P-only target policy and bounded replies |
| I2CP | I2CP session/message control for I2P clients |
| TCP forwarders | Local listen -> I2P destination or local target forwarding |
| UDP forwarders | Local UDP listener and reply flow table |
| Address book | Local `.i2p` hosts/alias resolution and persistence |

Each adapter has explicit configuration and validation, and is surfaced through
the control API and Slint UI where supported. For example, SAM supports stream,
datagram and master subsession flows; SOCKS and HTTP proxy requests are parsed
with strict size/length rules; unknown or non-I2P targets are rejected rather
than resolved externally.

## Daemon ownership

The daemon owns listeners, sessions, destinations and timers. The desktop UI
never opens network sockets on behalf of the router; it sends bounded JSON-RPC
commands over a Unix socket. Local client listeners can be listed, added,
updated, stopped, started and removed through control methods.

The detailed contracts and negative cases are in the client module documents:
[M43 SAM](../M43.md), [M44 HTTP](../M44.md), [M45 SOCKS](../M45.md),
[M46 TCP](../M46.md), [M47 UDP](../M47.md) and [M48 I2CP](../M48.md).

## Privacy boundary

Ghosts refuses to resolve destination hostnames through the system DNS and
does not silently proxy non-I2P targets in its I2P-only proxy codecs. GeoIP
attribution is local/offline from operator-supplied CSV data; no external HTTP
or DNS lookup is made. See the [security model](../development/security-model.md).
