# Installation

Ghosts-I2P targets Linux across x86_64, aarch64, riscv64, armv7, i686, powerpc64le,
s390x and loong64 with Rust 1.89 or newer (edition 2024). It can be built and run
directly from the workspace or installed per-user from the built binary.
Arch, Debian, RPM, Alpine APK and generic tarball packages are generated on
demand by `xtask`, including cross-compiled targets.

## Build and package quick reference

For the complete step-by-step build, package, install and troubleshooting
instructions see [Building and packaging](build-and-package.md).

## Build from source

From the repository root:

```bash
cargo fmt --all -- --check
cargo build --locked --offline --release --workspace
```

The daemon binary is `target/release/ghosts-i2p`; the desktop client is
`target/release/ghosts-i2p-ui` when the workspace is built in release mode.

## Per-user XDG installation

The release binary can install itself for the current user:

```bash
./target/release/ghosts-i2p --install-user \
  [--listen ADDR] [--advertise PUBLIC_IP:51777] [--geoip DIR] [--no-enable]
```

This prepares the user config/store and desktop/systemd user integration files.
Built-in defaults use Ghosts-I2P non-conflicting local ports (HTTP proxy 14444,
SOCKS 14447, web console 17070, SAM 17656, I2CP 17654, NTCP2/SSU2 51777), enable
HTTP/SOCKS proxies, NTCP2/SSU2 and reseed mirrors/certificates, while the web
console, SAM and UPnP discovery/mapping are disabled by default. Enable
`upnp.enabled=true` (with `nat=true`) to map TCP+UDP and auto-publish a
discovered public IPv4 for NTCP2/SSU2. Without UPnP or `--advertise`/`host=`, the
router runs unpublished/local-UI mode. Supplied `--listen`/`--advertise` options are
written into the config file on first install instead of being hard-coded as
systemd CLI overrides, so config/UI edits stay authoritative. `--geoip` selects
an offline MaxMind GeoLite2 CSV directory to override the bundled DB-IP Lite
country dataset used locally for peer/NetDb flags (bundled data works with no
setup and performs no network lookup). Use `--no-enable` if you want the files
installed without enabling the user service.

## Native packages

See [Building and packaging](build-and-package.md) for individual `package-arch`,
`package-deb`, `package-rpm`, `package-apk` and `package-tar` commands,
`--target TRIPLE`, `--skip-build`, `--pkgrel`, `--out`, `SOURCE_DATE_EPOCH`
reproducibility and package validation notes.

Package generation is provided by the Rust `xtask`:

```bash
cargo run --locked --offline -p xtask -- package-all
```

Outputs under `target/package/`:

- Arch/CachyOS `.pkg.tar.zst` for glibc targets.
- Debian/Ubuntu `.deb` for glibc targets.
- Fedora/RHEL/openSUSE `.rpm` for glibc targets.
- Alpine `.apk` for musl targets.
- Generic `.tar.gz` for both glibc and musl targets.

glibc targets include x86_64, aarch64, riscv64, armv7, i686, powerpc64le, s390x
and loong64; musl targets produce APK packages and static tarballs. Install
formats as appropriate for your distribution (for example `sudo pacman -U
FILE`, `sudo apt install ./FILE`, `sudo dnf install FILE` or `apk add
--allow-untrusted ./FILE`). glibc packages are linked against the target
toolchain sysroot, so build with the oldest supported glibc for portable
packages. Cross-package with `--target TRIPLE` after installing the matching
Rust target std library and cross linker; see
[PACKAGING.md](../PACKAGING.md). Package builds are not part of normal test runs
and may need to be run explicitly before release.

## Systemd user service

When a package or `--install-user` provides the unit:

```bash
systemctl --user enable --now ghosts-i2p.service
ghosts-i2p-ui
```

The user service runs the headless daemon; the Slint UI connects to its control
socket and may be closed or restarted independently. See
[PACKAGING.md](../PACKAGING.md) for install paths and package details.
