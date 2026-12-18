# Ghosts I2P Router

Ghosts is an independent, pure-Rust rewrite of an I2P router for Linux. It
consists of a long-running headless daemon and a separate Slint desktop client.
The daemon owns the router identity, network sockets, routing state, tunnels,
destinations, client listeners and timers; closing or crashing the desktop
client must never stop the daemon.

The project is experimental. No anonymity protection is claimed, public-network
interoperability has not been validated against Java I2P, and the router should
not be relied on for anonymity-sensitive traffic. The documentation records both
what is implemented and what remains an external integration gate.

## What this book covers

- [How I2P works](i2p/overview.md) explains the protocol concepts Ghosts
  implements: identities, NetDb, NTCP2, SSU2, tunnels, garlic messages,
  destinations, LeaseSets, streaming, datagrams and client interfaces.
- [Ghosts architecture](architecture/overview.md) describes how the crates,
  daemon, event loop, control socket and Slint client fit together.
- [User guide](guide/installation.md) covers build/install, configuration,
  running locally, client services, packaging and troubleshooting.
- [Development and security](development/security-model.md) records the
  pure-Rust boundary, testing workflow, limitations and threat assumptions.
- [Reference](reference.md) links the complete module specifications, progress
  ledger, parity review and upstream-comparison notes.

## Current implementation snapshot

As recorded in the [progress ledger](PROGRESS.md):

- **45 of 49** Linux modern-core modules are implementation-complete.
- Four modules retain restricted scopes or external validation gates:
  **M11**, **M12**, **M25** and **M53**.
- The configuration inventory currently supports **25** schema keys, defers
  **151**, and explicitly rejects **14** deprecated keys rather than silently
  ignoring them.
- Offline workspace tests: **599 passed, 3 ignored**, plus **6 doctests**.
  Strict Clippy, formatting and release workspace builds pass.

These numbers are a snapshot. `docs/PROGRESS.md` is the canonical ledger.

## Important warnings

- Linux x86_64 is the active platform. Windows, macOS, BSD and Haiku targets
  are out of scope.
- The project forbids project-authored `unsafe`, C/C++/FFI implementations,
  native TLS and assembly protocol backends.
- Legacy DSA/ECDSA identities, ECIES-P256, B33 offline keys and mesh/interface
  selection fail closed or are outside scope.
- Public-network testing and interoperability comparison require explicit
  operator approval and a controlled test environment.
