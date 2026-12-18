# Workspace and crates

The Cargo workspace is organized by protocol responsibility. Module IDs in
[MODULES.md](../MODULES.md) are stable tracking units; crate boundaries can
change through documented decisions.

## Crates

| Path | Responsibilities |
| --- | --- |
| `crates/ghosts-core` | `wire`, `encoding`, `time`, `config`, `storage`, `telemetry`, `limits`, `runtime`, `compression` |
| `crates/ghosts-crypto` | `symmetric`, `noise`, `modern`, `legacy_signatures`, `legacy_encryption`, blinding/RedDSA/Elligator support |
| `crates/ghosts-protocol` | Identity/certificates, RouterInfo, LeaseSet2/encrypted/meta formats, I2NP, garlic, ratchet and datagram envelopes |
| `crates/ghosts-netdb` | Kademlia/DHT, validated NetDb store, request/publication state machines, profiles/selection, reseed/SU3/HTTP policy |
| `crates/ghosts-transport` | NTCP2 and SSU2 handshake/data, ACK/window/fragmentation, relay/peer-test out-of-session logic, supervisor policy |
| `crates/ghosts-tunnel` | Tunnel crypto layers, build requests/replies, outbound/inbound pool state, gateway/endpoint, transit registry |
| `crates/ghosts-destination` | Local destination lifecycle, streaming, datagrams, destination sessions |
| `crates/ghosts-client` | Address book, SAM, HTTP/SOCKS proxy codecs, TCP/UDP forwarding, I2CP, service registry, daemon client |
| `crates/ghosts-ui` | Slint dashboard/tray application and headless model/benchmark |
| `src/` | Root `ghosts` binary: CLI, live runtime, engine, control, daemon wrapper, install/NAT/reseed TLS adapters |
| `xtask` | Package generation for Arch, Debian, RPM and generic Linux archives |

## Module ownership

The [module catalog](../MODULES.md) lists every active module, source mapping,
slices, dependencies, exit criteria and status. The [source inventory](../INVENTORY.md)
records the upstream C++ units and baseline counts. The
[parity review](../PARITY-REVIEW.md) tracks cross-module gaps that are not
missing files.

## Code organization conventions

- Protocol state machines are plain structs with explicit inputs and outputs so
  they can be unit-tested with virtual clocks and scripted transports.
- No project-authored `unsafe`; the workspace forbids `unsafe_code`.
- Third-party crates are limited and reviewed in
  [DEPENDENCIES.md](../DEPENDENCIES.md) and [PURE_RUST.md](../PURE_RUST.md).
- Tests live beside crates (`crates/*/tests`), integration/live loopback tests
  in `tests/`, and reference i2pd tests are opt-in behind environment gates.
- Error types distinguish configuration, storage, clock, transport, protocol
  and policy failures; security-sensitive settings fail closed.

## Root source map

| File | Role |
| --- | --- |
| `src/main.rs` | CLI parsing, command dispatch, live daemon startup |
| `src/daemon.rs` | Daemon object construction and managed lifecycle |
| `src/engine.rs` | RouterEngine composition, transport supervisor, persistence hooks |
| `src/live.rs` | LiveNode event loop, I2NP dispatch, destinations, control tick, config apply |
| `src/live/` | NTCP2/client/SSU2 runtime adapters and local service processing |
| `src/control.rs` | Bounded JSON-RPC engine and revisioned snapshots |
| `src/geoip.rs` | Offline MaxMind CSV country attribution |
| `src/install.rs` | User XDG installation and live-store preparation |
| `src/nat/` | UPnP and NAT-PMP mapping codecs/clients |
| `src/reseed_tls.rs` | Pure-Rust TLS 1.3 fetch adapter for signed SU3 reseed |
| `src/ssu2_live.rs` | Standalone SSU2 live adapter used by tests |
