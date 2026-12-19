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

## How this book is organized

Every chapter follows a **problem → solution** structure. First it explains the
problem I2P or Ghosts is trying to solve; then it explains the I2P mechanism and
how Ghosts implements it, followed by failure modes and limits. The book starts
from scratch and assumes only basic familiarity with networking and
cryptography.

- [How I2P works](i2p/overview.md) explains why an overlay network is needed and
  then the protocol concepts Ghosts implements: identities, NetDb, NTCP2, SSU2,
  tunnels, garlic messages, destinations, LeaseSets, streaming, datagrams and
  client interfaces.
- [Ghosts architecture](architecture/overview.md) explains how the crates,
  daemon, event loop, storage, transports, tunnels, destinations, client
  services, control socket and Slint client solve the engineering problems.
- [User guide](guide/installation.md) covers build/install, configuration,
  running locally, client services, packaging and troubleshooting. The
  [building and packaging quick reference](guide/build-and-package.md) gives
  copy-ready commands for building both binaries and creating Arch/Debian/RPM/
  tarball packages.
- [Development and security](development/security-model.md) records the
  pure-Rust boundary, testing workflow, limitations and threat assumptions.
- [Reference](reference.md) links the complete module specifications, progress
  ledger, parity review and upstream-comparison notes.

## Current implementation snapshot

As recorded in the [progress ledger](PROGRESS.md):

- **49 of 49** Linux modern-core modules are implementation-complete within
  their documented modern Linux scopes. External public-network/interoperability
  and deployment validation gates remain explicitly separate.
- The configuration inventory currently supports **174** schema keys, defers
  **0**, and explicitly rejects **16** retired/deprecated keys rather than
  silently ignoring them.
- Offline workspace tests: **637 passed, 3 ignored**, plus **6 doctests**.
  Strict Clippy, formatting and release workspace builds pass.

These numbers are a snapshot. `docs/PROGRESS.md` is the canonical ledger.

## Build and package in one look

```bash
# Build both release binaries
cargo build --locked --release --workspace

# Build all Linux package formats under target/package/
cargo run --locked -p xtask -- package-all

# Or build a single format
cargo run --locked -p xtask -- package-arch
cargo run --locked -p xtask -- package-deb
cargo run --locked -p xtask -- package-rpm
cargo run --locked -p xtask -- package-tar
```

Packages are not built automatically by tests or workspace builds. See
[Building and packaging](guide/build-and-package.md) for prerequisites, output
names, installation commands, reproducible builds and limitations.

## Credits

Ghosts was made with the help of **DeepSeek 4.1 Flash 1214**, alongside
upstream PurpleI2P/i2pd attribution and reviewed Rust dependencies. See the
repository `CREDITS.md` and `NOTICE.md` files for details.

## Important warnings

- Linux x86_64 is the active platform. Windows, macOS, BSD and Haiku targets
  are out of scope.
- The project forbids project-authored `unsafe`, C/C++/FFI implementations,
  native TLS and assembly protocol backends.
- Legacy DSA/ECDSA identities, B33 offline keys and mesh/interface selection
  fail closed or are outside scope; legacy ElGamal/ECIES-P256 encryption blocks,
  precomputation and explicit offline bootstrap providers are restored under
  M64 without a constant-time claim.
- Compatibility-gated settings whose runtime is not yet active fail closed
  (`UnsupportedOption`/`UnsafeSetting`), including Yggdrasil mesh transport;
  floodfill (M54), router-family policy (M55), web console/i18n (M60) and legacy
  ElGamal/ECIES-P256 compatibility (M64) are active; platform compatibility
  settings are preserved without applying foreign-platform behavior on Linux.
- Public-network testing and interoperability comparison require explicit
  operator approval and a controlled test environment.
