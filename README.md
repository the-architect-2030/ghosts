# Ghosts

**A pure-Rust I2P router and desktop client for Linux, independently aligned with i2pd.**

![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)
![Platform](https://img.shields.io/badge/platform-Linux%20multi--arch-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-experimental-red)
[![I2P](https://img.shields.io/badge/I2P-pure--Rust%20router-6F42C1)](docs/i2p/overview.md)
[![DeepSeek](https://img.shields.io/badge/DeepSeek-4.1%20Flash%201214-4D6BFE?logo=deepseek)](CREDITS.md)

> **Experimental software — not for anonymity-sensitive use.** No anonymity
> protection is claimed. Public-network interoperability and interop with Java
> I2P have not been validated. Do not rely on Ghosts for anonymity.

Ghosts is an independent Rust rewrite of an I2P router. It ships as a
long-running headless daemon (`ghosts`) with a separate Slint desktop client
(`ghosts-ui`). The daemon owns the router identity, sockets, NetDb, tunnels,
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
  address-book subscriptions, UPnP/NAT-PMP automatic mapping and external-IP
  publication, SU3/ZIP reseed and pure-Rust TLS 1.3/1.2 HTTPS reseed support.
- i2pd-aligned defaults (HTTP/SOCKS proxies, web console, SAM, NTCP2/SSU2,
  NTP servers, address-book URLs, reseed mirrors/certificates) with Ghosts
  improvements: UPnP enabled by default on Linux, TCP+UDP mapping, automatic
  NAT-PMP fallback, automatic public NTCP2+SSU2 RouterInfo publication, a
  commented config template, and comprehensive Settings UI coverage for
  network/NAT/transport/client-listener configuration.
- Bounded Unix-socket JSON-RPC control API with an optional HTTPS I2PControl
  listener.
- Typed, fail-closed INI/CLI configuration: **177 supported**, **0 deferred**,
  **16 rejected/aliases** out of the i2pd option inventory. Retired or
  unsupported settings fail explicitly instead of being silently ignored. See
  [docs/M04.md](docs/M04.md) for the live inventory.
- Workspace tests currently record **777 passed, 3 ignored**, plus **14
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
git clone https://github.com/the-architect-2030/ghosts.git
cd ghosts
cargo build --locked --release --workspace
```

Binaries:

- `target/release/ghosts` — headless daemon, CLI, control API and tools.
- `target/release/ghosts-ui` — separate Slint desktop client.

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
`GHOSTS_RUN_REFERENCE_TESTS=1` is set. See
[docs/development/building-and-testing.md](docs/development/building-and-testing.md).

### Run a local daemon

The store parent directory must be private (not group/world-writable; `/tmp`
itself is rejected):

```bash
install -d -m 700 /tmp/ghosts-dev
cat > /tmp/ghosts-dev/offline.conf <<'EOF'
reseed.urls=
reseed.yggurls=
http.enabled=false
httpproxy.enabled=false
socksproxy.enabled=false
sam.enabled=false
ssu2.enabled=false
upnp.enabled=false
addressbook.defaulturl=
addressbook.subscriptions=
EOF
./target/release/ghosts --daemon-init-live /tmp/ghosts-dev/live \
  --listen 127.0.0.1:14567 --advertise 8.8.8.8:4567 --dial-peers 0 \
  --config /tmp/ghosts-dev/offline.conf
```

Start `./target/release/ghosts-ui` in another terminal, or manage the daemon
with `./target/release/ghosts --status` and `--stop`. See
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
./target/release/ghosts --install-user \
  [--advertise PUBLIC_IP:4567] [--geoip DIR] [--no-enable]
```

Packages install a user service and separate desktop launcher. Built-in defaults
follow i2pd: HTTP/SOCKS proxies, web console, SAM, NTCP2/SSU2 and
reseed mirrors/certificates are ready, while UPnP discovery/mapping is enabled
by default on Linux with automatic NAT-PMP fallback; a gateway maps TCP and UDP
and publishes the discovered public IPv4 for NTCP2 and SSU2. Without a gateway
the router falls back to unpublished local/UI mode until `--advertise`/`host=`
or the Settings UI supplies an endpoint.

```bash
systemctl --user enable --now ghosts.service
ghosts-ui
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
./target/release/ghosts --check-config < ghosts.conf
```

See [docs/guide/configuration.md](docs/guide/configuration.md),
[docs/architecture/persistence-and-config.md](docs/architecture/persistence-and-config.md)
and [docs/M04.md](docs/M04.md). Deferred/future configuration work is tracked in
[docs/FULL-PARITY.md](docs/FULL-PARITY.md).

## Workspace layout

| Crate | Responsibility |
| --- | --- |
| `ghosts` (root) | daemon, live runtime, control API, reseed TLS, install/CLI |
| `ghosts-core` | wire primitives, config, storage, HTTP/compression, runtime |
| `ghosts-crypto` | reviewed/custom Rust crypto primitives and legacy subsets |
| `ghosts-protocol` | identities, RouterInfo, LeaseSets and I2NP |
| `ghosts-netdb` | NetDb store, DHT/selection, profiles, SU3/ZIP reseed |
| `ghosts-transport` | NTCP2 and SSU2 handshakes, reliable data and NAT helpers |
| `ghosts-tunnel` | tunnel crypto/build, endpoints, pools and transit |
| `ghosts-destination` | ratchets, garlic, datagrams and streaming |
| `ghosts-client` | SAM, HTTP/SOCKS proxies, I2CP, forwarders and daemon client |
| `ghosts-ui` | Slint desktop client (separate process) |
| `xtask` | native Linux packaging tool |

## Documentation

- [Documentation book](docs/introduction.md) — source start page (also run `mdbook serve . --open`).
- [Online book](https://the-architect-2030.github.io/ghosts/) — published via GitHub Pages once enabled for the repository.
- [Status and scope](docs/status-and-scope.md) — what is implemented and what is not.
- [Progress ledger](docs/PROGRESS.md) — canonical evidence and current work.
- [Full-parity roadmap](docs/FULL-PARITY.md) — pure-Rust i2pd parity scope and status.
- [Pure-Rust policy](docs/PURE_RUST.md) and [dependency review](docs/DEPENDENCIES.md).
- [Live runtime notes](docs/LIVE-RUNTIME.md) and [module catalog](docs/MODULES.md).
- [Security model](docs/development/security-model.md).
- [Reading the Ghosts code](docs/development/reading-the-code.md) — guided tour
  and API-documentation conventions for new and experienced Rust developers.
- [Rustdoc API reference](docs/development/reading-the-code.md#build-and-preview-api-documentation)
  — build locally with `cargo doc --locked --offline --workspace --no-deps --open`.

## Credits

Ghosts was made with the help of **DeepSeek 4.1 Flash 1214**. See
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
- The i2pd checkout is a behavioral reference only. Ghosts does not modify,
  link or wrap i2pd, and is not an official PurpleI2P release. See
  [NOTICE.md](NOTICE.md), [LICENSE](LICENSE) (MIT) and
  [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for upstream BSD-3-Clause
  attribution.
- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: see
  [SECURITY.md](SECURITY.md).
