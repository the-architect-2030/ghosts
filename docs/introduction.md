# Ghosts-I2P Router

Ghosts-I2P is an independent, pure-Rust rewrite of an I2P router for Linux. It
consists of a long-running headless daemon and a separate Slint desktop client.
The daemon owns the router identity, network sockets, routing state, tunnels,
destinations, client listeners and timers; closing or crashing the desktop
client must never stop the daemon.

The project is experimental. No anonymity protection is claimed, public-network
interoperability has not been validated against Java I2P, and the router should
not be relied on for anonymity-sensitive traffic. The documentation records both
what is implemented and what remains an external integration gate.

## How this book is organized

Every chapter follows a **problem → solution** structure. First it explains the
problem I2P or Ghosts-I2P is trying to solve; then it explains the I2P mechanism and
how Ghosts-I2P implements it, followed by failure modes and limits. The book starts
from scratch and assumes only basic familiarity with networking and
cryptography.

- [How I2P works](i2p/overview.md) explains why an overlay network is needed and
  then the protocol concepts Ghosts-I2P implements: identities, NetDb, NTCP2, SSU2,
  tunnels, garlic messages, destinations, LeaseSets, streaming, datagrams and
  client interfaces.
- [Ghosts-I2P architecture](architecture/overview.md) explains how the crates,
  daemon, event loop, storage, transports, tunnels, destinations, client
  services, control socket and Slint client solve the engineering problems.
- [User guide](guide/installation.md) covers build/install, configuration,
  running locally, client services, packaging and troubleshooting. The
  [building and packaging quick reference](guide/build-and-package.md) gives
  copy-ready commands for building both binaries and creating Arch/Debian/RPM/
  tarball packages.
- [Development and security](development/security-model.md) records the
  pure-Rust boundary, testing workflow, limitations and threat assumptions.
  [Reading the Ghosts-I2P code](development/reading-the-code.md) is a guided tour
  for both new Rust programmers and experienced developers: crate map,
  protocol glossary, API-doc conventions, tracing a message end to end and
  building/previewing rustdoc.
- [Reference](reference.md) links the complete module specifications, progress
  ledger, parity review and upstream-comparison notes.

## Current implementation snapshot

As recorded in the [progress ledger](PROGRESS.md):

- **49 of 49** Linux modern-core modules are implementation-complete within
  their documented modern Linux scopes. Full-parity modules M54–M68 (router and
  daemon work, including torrents, BOB, legacy signatures/encryption, B33
  offline keys, Yggdrasil mesh and GOST/ML-KEM) are also complete. M69 Slint UI
  polish is the only partial module (combined ledger: **64 complete, 1 partial**
  out of 65 modules). External public-network/interoperability and deployment
  validation gates remain explicitly separate.
- The configuration inventory currently supports **177** schema keys, defers
  **0**, and explicitly rejects **16** retired/deprecated keys rather than
  silently ignoring them.
- Offline workspace tests: **777 passed, 3 ignored**, plus **14 doctests**.
  Strict Clippy, formatting and release workspace builds pass. The progress
  ledger is the canonical snapshot if these counts change.

These numbers are a snapshot. `docs/PROGRESS.md` is the canonical ledger.

## Build and package in one look

```bash
# Build both release binaries
cargo build --locked --release --workspace

# Build all packages for the native target under target/package/
cargo run --locked -p xtask -- package-all

# Cross-package one or more installed Rust targets (glibc or musl)
cargo run --locked -p xtask -- package-all \
  --target aarch64-unknown-linux-gnu --target x86_64-unknown-linux-musl

# Or build a single format
cargo run --locked -p xtask -- package-arch
cargo run --locked -p xtask -- package-deb
cargo run --locked -p xtask -- package-rpm
cargo run --locked -p xtask -- package-apk
cargo run --locked -p xtask -- package-tar
```

Packages are not built automatically by tests or workspace builds. See
[Building and packaging](guide/build-and-package.md) for prerequisites, output
names, installation commands, reproducible builds and limitations.

## Credits

Ghosts-I2P was made with the help of **DeepSeek 4.1 Flash 1214**, alongside
upstream PurpleI2P/i2pd attribution and reviewed Rust dependencies. See the
repository `CREDITS.md` and `NOTICE.md` files for details.

## Important warnings

- Linux is the active platform across x86_64, aarch64, riscv64, armv7, i686,
  powerpc64le, s390x and loong64 package targets. Windows, macOS, BSD and Haiku
  targets are out of scope.
- The project forbids project-authored `unsafe`, C/C++/FFI implementations,
  native TLS and assembly protocol backends.
- Legacy DSA/ECDSA/RSA identities, key records and offline delegation are
  implemented as a pure-Rust compatibility path under M63, and GOST/ML-KEM are
  implemented under M67. New identities still default to Ed25519/X25519. The
  legacy big-integer paths are not constant-time (see each module's security
  notes); legacy ElGamal/ECIES-P256 encryption blocks/precomputation are
  restored under M64 without a constant-time claim, and B33 offline keys/blinded
  naming runtime is implemented under M65.
- Compatibility-gated settings whose runtime is not yet active fail closed
  (`UnsupportedOption`/`UnsafeSetting`); floodfill (M54), router-family policy
  (M55), web console/i18n (M60), Yggdrasil mesh transport/reseed (M66), legacy
  ElGamal/ECIES-P256 compatibility (M64), legacy identity/GOST/PQ support
  (M63/M67) and the torrent/BOB services (M61/M62) are active. Platform
  compatibility settings are preserved without applying foreign-platform
  behavior on Linux.
- Public-network testing and interoperability comparison require a controlled
  test environment; public-network interoperability and independent security
  review remain external validation gates, not claims made by offline tests.
