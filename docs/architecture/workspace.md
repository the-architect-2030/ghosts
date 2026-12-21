# Workspace and crates

## The problem

I2P spans dozens of protocols and data structures. Putting everything in one
binary would make ownership unclear, encourage untestable socket-coupled code,
and make it easy for a formatting bug to leak into cryptography or routing.
The rewrite also has a strict dependency/security policy: no C/C++/FFI, no
project-authored `unsafe`, no native TLS or hidden fallback, and no foreign
implementation language for tooling.

We need crate boundaries that:

- separate pure protocol logic from live sockets and OS integration;
- allow unit/property tests with virtual clocks and scripted transports;
- keep dependencies reviewed and minimal;
- map clearly to the tracked module IDs (49 modern-core modules plus the 16
  full-parity expansion modules M54–M69).

## How Ghosts-I2P solves it

### Crate map

| Path | Responsibilities | Main module IDs |
| --- | --- | --- |
| `crates/ghosts-i2p-core` | wire, encoding, time, config, storage, telemetry/limits, runtime, compression | M01–M08 |
| `crates/ghosts-i2p-crypto` | symmetric/Noise, modern key agreement/signatures, blinding, legacy DSA/ECDSA/RSA/ElGamal/ECIES-P256, GOST/Streebog and ML-KEM | M09–M13, M63, M64, M67 |
| `crates/ghosts-i2p-protocol` | identity/certificates, RouterInfo, LeaseSets, I2NP, garlic, ratchet/datagrams | M16–M19, M36–M40 |
| `crates/ghosts-i2p-netdb` | Kademlia, store, requests/publication, profiles/selection, reseed | M21–M25 |
| `crates/ghosts-i2p-transport` | NTCP2, SSU2 handshake/data, supervision, NAT/relay | M26–M30 |
| `crates/ghosts-i2p-tunnel` | tunnel crypto/build/pools/gateway/endpoint/transit | M31–M35 |
| `crates/ghosts-i2p-destination` | local destinations, streaming, datagrams, ratchet sessions | M37–M40 |
| `crates/ghosts-i2p-client` | address book, SAM, HTTP/SOCKS, forwarders, I2CP, service registry, daemon client | M41–M48 |
| `crates/ghosts-i2p-ui` | Slint dashboard/tray and headless model/benchmark | M50/M52 UI |
| `src/` | root binary: CLI, live daemon, RouterEngine, control, install/NAT/reseed adapters | M50/M52/M53 integration |
| `xtask` | native package generation for Arch/Debian/RPM/tar | release tooling |

### Root source map

| File | Role |
| --- | --- |
| `src/main.rs` | CLI parser, command dispatch and live daemon startup |
| `src/daemon.rs` | managed daemon construction and lifecycle wrapper |
| `src/engine.rs` | `RouterEngine`: identity/cache/transport supervisor composition, persistence hooks |
| `src/live.rs` | `LiveNode` event loop, I2NP dispatch, destinations, client tick, config apply |
| `src/live/ssu2.rs` | live SSU2 socket adapter, relay/PeerTest/NAT and time sampling |
| `src/live/client.rs` | local listener/client connection state machines |
| `src/control.rs` | bounded JSON-RPC engine, snapshots, config validation preview |
| `src/geoip.rs` | bundled offline DB-IP Lite country attribution plus optional MaxMind CSV override |
| `src/install.rs` | XDG user install and live-store preparation |
| `src/nat/` | UPnP IGD and NAT-PMP codecs/lifecycle |
| `src/reseed_tls.rs` | pure-Rust TLS 1.3 adapter for online SU3 reseed |
| `src/ssu2_live.rs` | standalone SSU2 live adapter used by tests |

## Design rules

- Protocol state machines are explicit structs with validated inputs and
  outputs; tests supply virtual clocks and scripted transports instead of real
  sockets.
- Parsing consumes exactly the expected bytes; lengths are bounded before
  allocation; arithmetic is checked.
- Dependencies are reviewed in [DEPENDENCIES.md](../DEPENDENCIES.md) and must
  comply with [PURE_RUST.md](../PURE_RUST.md); the workspace forbids `unsafe`.
- Security-sensitive settings and unsupported options fail closed rather than
  silently degrading behavior.
- Module status, evidence and remaining gaps live in [MODULES.md](../MODULES.md)
  and [PROGRESS.md](../PROGRESS.md); crate names do not imply unverified claims.

## Limits and open edges

- Offline protocol crates have complete unit/vector tests, while live
  interoperability with Java I2P/i2pd and public network paths remain external
  gates.
- The UI crate depends on Slint (reviewed in the dependency record); the core
  protocol/runtime crates remain independent of GUI dependencies.
- `xtask` is build/packaging tooling only and does not add a runtime fallback
  or foreign backend.
