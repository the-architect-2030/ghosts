# Ghosts-I2P

**A pure-Rust I2P router and desktop client for Linux, independently aligned with i2pd.**

![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)
![Platform](https://img.shields.io/badge/platform-Linux%20multi--arch-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-experimental-red)
[![I2P](https://img.shields.io/badge/I2P-pure--Rust%20router-6F42C1)](docs/i2p/overview.md)
[![DeepSeek](https://img.shields.io/badge/DeepSeek-4.1%20Flash%201214-4D6BFE?logo=deepseek)](CREDITS.md)

> **Experimental software — not for anonymity-sensitive use.** No anonymity
> protection is claimed. Public-network interoperability and interop with Java
> I2P have not been validated. Do not rely on Ghosts-I2P for anonymity.

Ghosts-I2P is an independent Rust rewrite of an I2P router. It ships as a
long-running headless daemon (`ghosts-i2p`) with a separate Slint desktop client
(`ghosts-i2p-ui`). The daemon owns the router identity, sockets, NetDb, tunnels,
destinations, client listeners, timers and control API; closing or crashing the
UI never stops the daemon. Router and daemon parity work (M54–M68) is complete;
Slint UI polish (M69) is the remaining partial module.

See the [documentation book](docs/introduction.md) (built with `mdbook`) for the
full architecture, configuration, operation and security notes.

## Current state

- Linux on x86_64, aarch64, riscv64, armv7, i686, powerpc64le, s390x and loong64, Rust 1.89+ (edition 2024). Native glibc builds and musl/Alpine packages are produced by the Rust `xtask` for available targets.
- Live NTCP2 TCP and SSU2 UDP transports, NetDb, tunnel pools, destinations,
  streaming, ratchet sessions, local SOCKS/HTTP/SAM/I2CP listeners, TCP/UDP
  forwarders, NTCP2/SSU2 outbound proxies, proxy destination policies, bounded
  address-book subscriptions, opt-in UPnP/NAT-PMP mapping and external-IP
  publication, SU3/ZIP reseed and pure-Rust TLS 1.3/1.2 HTTPS reseed support.
- i2pd-compatible configuration keys with Ghosts-I2P non-conflicting local
  defaults (HTTP proxy 14444, SOCKS 14447, web console 17070, SAM 17656, I2CP
  17654, NTCP2/SSU2 51777) so it can coexist with i2pd/other routers, plus
  NTP/address-book/reseed defaults. Floodfill is enabled by default; web
  console, SAM and UPnP are disabled by default; when enabled, UPnP/NAT-PMP supports TCP+UDP mapping and automatic
  public NTCP2+SSU2 RouterInfo publication. Ghosts-I2P also ships a commented
  config template and comprehensive Settings UI coverage (split into individual
  settings pages) for network/NAT/transport/client-listener configuration.
  Bundled offline DB-IP Lite country data provides local-only peer/NetDb
  flags out of the box; no runtime DNS or network lookup is performed.
  Default log level is `info` written to stdout in the live daemon.
- Bounded Unix-socket JSON-RPC control API with an optional HTTPS I2PControl
  listener.
- Typed, fail-closed INI/CLI configuration: **177 supported**, **0 deferred**,
  **16 rejected/aliases** out of the i2pd option inventory. Retired or
  unsupported settings fail explicitly instead of being silently ignored. See
  [docs/M04.md](docs/M04.md) for the live inventory.
- Workspace tests currently record **801 passed, 3 ignored**, plus **14
  doctests**; CI and local checks also cover strict Clippy, formatting and
  release builds.
- Pure-Rust i2pd router/daemon full-parity modules M54–M68 are complete,
  including web console/i18n, torrents, BOB, GOST/Streebog and ML-KEM, legacy
  DSA/ECDSA/RSA compatibility, B33 offline keys and Yggdrasil mesh
  transport/reseed. M69 Slint UI polish remains partial; public-network
  interoperability and independent security review remain external validation
  gates. See [docs/FULL-PARITY.md](docs/FULL-PARITY.md) and
  [docs/PROGRESS.md](docs/PROGRESS.md).

## Quick start

### Build from source

```bash
git clone https://github.com/the-architect-2030/ghosts-i2p.git
cd ghosts-i2p
cargo build --locked --release --workspace
```

Binaries:

- `target/release/ghosts-i2p` — headless daemon, CLI, control API and tools.
- `target/release/ghosts-i2p-ui` — separate Slint desktop client.

Run the checks used by CI:

```bash
cargo fmt --all -- --check
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --release --workspace
```

When all required crates are already cached locally, the same commands work
with `--offline` added. Opt-in reference tests use loopback only and never
touch the public network; they return early unless
`GHOSTS_I2P_RUN_REFERENCE_TESTS=1` is set. See
[docs/development/building-and-testing.md](docs/development/building-and-testing.md).

### Run a local daemon

Running the development build with no arguments starts the live router against
the real I2P network using the default paths and settings:

```bash
./target/release/ghosts-i2p
```

It automatically creates the default config, router identity/store, reseeds
from the built-in HTTPS mirrors, dials peers, builds tunnels, starts the default
local HTTP/SOCKS proxies and NTCP2/SSU2 listeners on the Ghosts-I2P ports above
(web console, SAM and UPnP remain disabled by default), and prints timestamped
live logs to the terminal. Development binaries keep config, router store, UI state and
the control socket under the private temporary root
`/tmp/ghosts-i2p-dev-<uid>/` (mode `0700`), cleared on reboot, unless a
persistent `ghosts-i2p` directory already exists under `~/.config`,
`~/.local/share` or `~/.local/state` (creating one, for example
`~/.config/ghosts-i2p`, opts development runs into normal XDG persistence).

Start `./target/release/ghosts-i2p-ui` in another terminal (it uses the same
control socket and UI-state root), and stop the daemon with
`./target/release/ghosts-i2p --stop` or `Ctrl+C`. Explicit `DIR`/`--config`/
`--listen`/`--advertise` arguments remain available for controlled tests;
installed package binaries always use normal XDG paths. The desktop client
saves text scale and live refresh interval in `ui-preferences.conf`, and splits
its settings into individual section pages with descriptions and collapsible
Read more details. See
[docs/guide/running.md](docs/guide/running.md) and
[docs/guide/client-services.md](docs/guide/client-services.md).

### Packages and per-user install

Build Arch/CachyOS, Debian/Ubuntu, Fedora/RHEL/openSUSE, Alpine/musl or generic
Linux tarballs with the Rust `xtask` (packaging artifacts are never generated
automatically by builds or tests). Repeat `--target TRIPLE` with `package-all`
to build cross-compiled targets with installed Rust std targets and linkers:

```bash
cargo run --locked -p xtask -- package-all
cargo run --locked -p xtask -- package-all --target aarch64-unknown-linux-gnu
cargo run --locked -p xtask -- package-all --target x86_64-unknown-linux-musl
# single formats: package-arch | package-deb | package-rpm | package-apk | package-tar
```

glibc targets produce Arch, Debian, RPM and generic tarball packages; musl
targets produce Alpine `.apk` and static generic tarballs. Outputs land under
`target/package/`. The release binary can also install per-user XDG files
directly:

```bash
./target/release/ghosts-i2p --install-user \
  [--advertise PUBLIC_IP:51777] [--geoip DIR] [--no-enable]
```

Packages install a user service and separate desktop launcher. Built-in defaults
enable HTTP/SOCKS proxies, NTCP2/SSU2 and reseed mirrors/certificates, while the
web console, SAM and UPnP discovery/mapping are disabled by default. Enable UPnP
(or set `host=`/`--advertise`) when you want automatic public endpoint discovery;
without a public endpoint the router runs unpublished/local-UI mode.

```bash
systemctl --user enable --now ghosts-i2p.service
ghosts-i2p-ui
```

See [docs/guide/build-and-package.md](docs/guide/build-and-package.md) and
[docs/PACKAGING.md](docs/PACKAGING.md) for the distribution/architecture
matrix, cross-build commands, reproducibility, glibc portability, signing and
deployment validation.

## Configuration

Main configuration is INI-like `key=value` text; CLI flags override config
files. Unsupported/retired options fail closed with `UnsupportedOption`, and
security downgrades such as `reseed.verify=false` are rejected. Validate a
file before starting:

```bash
./target/release/ghosts-i2p --check-config < ghosts-i2p.conf
```

See [docs/guide/configuration.md](docs/guide/configuration.md),
[docs/architecture/persistence-and-config.md](docs/architecture/persistence-and-config.md)
and [docs/M04.md](docs/M04.md). Deferred/future configuration work is tracked in
[docs/FULL-PARITY.md](docs/FULL-PARITY.md).

## Workspace layout

| Crate | Responsibility |
| --- | --- |
| `ghosts-i2p` (root) | daemon, live runtime, control API, reseed TLS, install/CLI |
| `ghosts-i2p-core` | wire primitives, config, storage, HTTP/compression, runtime |
| `ghosts-i2p-crypto` | reviewed/custom Rust crypto primitives and legacy subsets |
| `ghosts-i2p-protocol` | identities, RouterInfo, LeaseSets and I2NP |
| `ghosts-i2p-netdb` | NetDb store, DHT/selection, profiles, SU3/ZIP reseed |
| `ghosts-i2p-transport` | NTCP2 and SSU2 handshakes, reliable data and NAT helpers |
| `ghosts-i2p-tunnel` | tunnel crypto/build, endpoints, pools and transit |
| `ghosts-i2p-destination` | ratchets, garlic, datagrams and streaming |
| `ghosts-i2p-client` | SAM, HTTP/SOCKS proxies, I2CP, forwarders and daemon client |
| `ghosts-i2p-ui` | Slint desktop client (separate process) |
| `xtask` | native Linux packaging tool |

## Documentation

- [Documentation book](docs/introduction.md) — source start page (also run `mdbook serve . --open`).
- [Online book](https://the-architect-2030.github.io/ghosts-i2p/) — published via GitHub Pages once enabled for the repository.
- [Status and scope](docs/status-and-scope.md) — what is implemented and what is not.
- [Progress ledger](docs/PROGRESS.md) — canonical evidence and current work.
- [Full-parity roadmap](docs/FULL-PARITY.md) — pure-Rust i2pd parity scope and status.
- [Pure-Rust policy](docs/PURE_RUST.md) and [dependency review](docs/DEPENDENCIES.md).
- [Live runtime notes](docs/LIVE-RUNTIME.md) and [module catalog](docs/MODULES.md).
- [Security model](docs/development/security-model.md).
- [Reading the Ghosts-I2P code](docs/development/reading-the-code.md) — guided tour
  and API-documentation conventions for new and experienced Rust developers.
- [Rustdoc API reference](docs/development/reading-the-code.md#build-and-preview-api-documentation)
  — build locally with `cargo doc --locked --offline --workspace --no-deps --open`.

## Credits

Ghosts-I2P was made with the help of **DeepSeek 4.1 Flash 1214**. See
[CREDITS.md](CREDITS.md) for development and upstream attribution details.

## Project boundaries and contributing

- Application code is **pure Rust**; no project-authored `unsafe`, C/C++/FFI,
  native TLS, `ring`, `aws-lc`, or assembly protocol backends. Dependencies that
  cross the OS boundary or provide reviewed primitives are documented in
  [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).
- Linux only (multi-architecture support is documented in
  [docs/PACKAGING.md](docs/PACKAGING.md)); Windows, macOS, BSD and Haiku are out
  of scope. Public-network testing requires explicit operator authorization;
  ordinary tests are offline and loopback-only.
- The i2pd checkout is a behavioral reference only. Ghosts-I2P does not modify,
  link or wrap i2pd, and is not an official PurpleI2P release. See
  [NOTICE.md](NOTICE.md), [LICENSE](LICENSE) (MIT) and
  [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for upstream BSD-3-Clause
  attribution.
- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see
  [SECURITY.md](SECURITY.md).
