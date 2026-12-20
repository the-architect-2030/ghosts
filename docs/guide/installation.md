# Installation

Ghosts targets Linux x86_64 with Rust 1.89 or newer (edition 2024). It can be
built and run directly from the workspace or installed per-user from the built
binary. Native packages are generated on demand by `xtask`.

## Build and package quick reference

For the complete step-by-step build, package, install and troubleshooting
instructions see [Building and packaging](build-and-package.md).

## Build from source

From the repository root:

```bash
cargo fmt --all -- --check
cargo build --locked --offline --release --workspace
```

The daemon binary is `target/release/ghosts`; the desktop client is
`target/release/ghosts-ui` when the workspace is built in release mode.

## Per-user XDG installation

The release binary can install itself for the current user:

```bash
./target/release/ghosts --install-user \
  [--listen ADDR] [--advertise PUBLIC_IP:4567] [--geoip DIR] [--no-enable]
```

This prepares the user config/store and desktop/systemd user integration files.
Built-in defaults follow i2pd (HTTP/SOCKS proxies, web console, SAM, NTCP2/SSU2,
reseed mirrors/certificates) and enable UPnP discovery/mapping with `nat=true`
plus automatic NAT-PMP fallback; a gateway maps TCP+UDP and auto-publishes the
discovered public IPv4 for NTCP2/SSU2. Without a gateway the router falls back
to unpublished/local-UI mode. Supplied `--listen`/`--advertise` options are
written into the config file on first install instead of being hard-coded as
systemd CLI overrides, so config/UI edits stay authoritative. `--geoip` selects
an offline country dataset. Use `--no-enable` if you want the files installed
without enabling the user service.

## Native packages

See [Building and packaging](build-and-package.md) for individual `package-arch`,
`package-deb`, `package-rpm` and `package-tar` commands, `--skip-build`,
`--pkgrel`, `--out`, `SOURCE_DATE_EPOCH` reproducibility and package validation
notes.

Package generation is provided by the Rust `xtask`:

```bash
cargo run --locked --offline -p xtask -- package-all
```

Outputs under `target/package/`:

- Arch/CachyOS `.pkg.tar.zst`
- Debian/Ubuntu `.deb`
- Fedora/RHEL/openSUSE `.rpm`
- Generic glibc x86_64 `.tar.gz`

Install formats as appropriate for your distribution (for example
`sudo pacman -U FILE`, `sudo apt install ./FILE`, or `sudo dnf install FILE`).
Packages are built against the host glibc, so build on the oldest supported
glibc for portable packages. Package builds are not part of normal test runs
and may need to be run explicitly before release.

## Systemd user service

When a package or `--install-user` provides the unit:

```bash
systemctl --user enable --now ghosts.service
ghosts-ui
```

The user service runs the headless daemon; the Slint UI connects to its control
socket and may be closed or restarted independently. See
[PACKAGING.md](../PACKAGING.md) for install paths and package details.
