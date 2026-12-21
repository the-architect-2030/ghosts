# Building and packaging Ghosts-I2P

## The problem

Ghosts-I2P is a Linux desktop/router project with two binaries, a headless daemon
and a separate Slint client. Developers and release operators need a predictable
way to:

1. Build both binaries offline from the pinned dependency lockfile.
2. Verify the workspace before distributing anything.
3. Produce installable Linux packages for the distribution and architecture
   they actually use, including cross-compiled targets.
4. Keep the router independent from the UI and avoid silently publishing
   unsigned or host-incompatible packages.

## Build from source

### Prerequisites

- Linux on x86_64, aarch64, riscv64, armv7, i686, powerpc64le, s390x or
  loong64 (native or cross-compiled; glibc and musl targets are supported).
- Rust 1.89 or newer (edition 2024) and, for cross builds, the matching Rust
  target standard library (`rustup target add TRIPLE`).
- For cross-architecture linkers: a glibc target sysroot/GCC driver for glibc
  targets (for example distro cross packages or Bootlin stable toolchains), or
  a target GCC/linker driver with Rust's self-contained musl CRT/libc for musl
  targets.
- Cargo's locked dependency set available in the local registry/cache for
  `--offline` builds. Ordinary workspace checks do not contact the network.
- `mdbook` only if you want to build or preview this book.

Run commands from the repository root (`~/Projects/i2pd/ghosts-i2p` in the example
workspace):

```bash
cd ~/Projects/i2pd/ghosts-i2p
cargo fmt --all -- --check
cargo build --locked --offline --release --workspace
```

The release workspace build creates:

- `target/release/ghosts-i2p` — daemon, CLI, control API and reseed/install tools.
- `target/release/ghosts-i2p-ui` — separate Slint desktop client.

A debug build is also available with:

```bash
cargo build --locked --offline --workspace
# binaries: target/debug/ghosts-i2p and target/debug/ghosts-i2p-ui
```

Quick smoke checks:

```bash
./target/release/ghosts-i2p --version
./target/release/ghosts-i2p --help
./target/release/ghosts-i2p-ui --version
./target/release/ghosts-i2p-ui --help
```

> The examples use `--offline` for cached local builds. On a fresh clone where
> crates still need to be downloaded, omit `--offline` (CI runs the same checks
> with `--locked` only).

For a real development run, simply start the binary. Target binaries use
persistent XDG paths when a `ghosts-i2p` directory already exists under
`~/.config`, `~/.local/share` or `~/.local/state`; otherwise they use the
private temporary root `/tmp/ghosts-i2p-dev-<uid>/` (mode `0700`, cleared on
reboot) for config/store/UI state/socket. They bootstrap from the built-in HTTPS
reseed mirrors, connect to the live I2P network, and print live `info`/`warn`
logs to stdout:

```bash
./target/release/ghosts-i2p
```

You can still supply explicit private paths such as `/tmp/ghosts-i2p-dev/...`
or `--config FILE`; explicit arguments are honored. Installed package binaries
always use normal XDG paths (`~/.config/ghosts-i2p`, `~/.local/share/ghosts-i2p`,
`~/.local/state/ghosts-i2p`, `$XDG_RUNTIME_DIR/ghosts-i2p`). Create e.g.
`~/.config/ghosts-i2p` to opt development runs into those same XDG paths, or use
`GHOSTS_I2P_DEV_ROOT` to force another absolute development root.

See [Running Ghosts-I2P](running.md) for the full local and public-network command
lines and `--status`/`--stop` usage.

## Verify before packaging

```bash
cargo test --locked --offline --workspace --all-targets
cargo test --locked --offline --workspace --doc
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo build --locked --offline --release --workspace
```

Optional local reference tests (loopback only, never public internet) are
behind explicit environment gates; see
[Building and testing](../development/building-and-testing.md).

## Build packages

Packaging is implemented by the Rust `xtask` crate. It is separate from the
normal workspace build: running tests or `cargo build` does not generate or
modify files under `target/package/`.

Build all applicable formats for the native target in one command:

```bash
cargo run --locked --offline -p xtask -- package-all
```

glibc targets produce Arch, Debian, RPM and generic tarball packages; musl
targets produce Alpine `.apk` and static generic tarballs. Or choose one format:

| Format | Command | Typical output under `target/package/` | Install |
| --- | --- | --- | --- |
| Arch/CachyOS | `cargo run --locked --offline -p xtask -- package-arch` | `ghosts-i2p-<normver>-<rel>-<arch>.pkg.tar.zst` | `sudo pacman -U FILE` |
| Debian/Ubuntu | `cargo run --locked --offline -p xtask -- package-deb` | `ghosts_i2p_<rawver>-<rel>_<debarch>.deb` | `sudo apt install ./FILE` |
| Fedora/RHEL/openSUSE | `cargo run --locked --offline -p xtask -- package-rpm` | `ghosts-i2p-<normver>-<rel>.<rpmarch>.rpm` | `sudo dnf install ./FILE` or `sudo zypper install ./FILE` |
| Alpine Linux (musl) | `cargo run --locked --offline -p xtask -- package-apk` | `ghosts-i2p-<apkver>.<apkarch>.apk` | `apk add --allow-untrusted ./FILE` |
| Generic Linux | `cargo run --locked --offline -p xtask -- package-tar` | `ghosts-i2p-<rawver>-linux-<arch>[-musl].tar.gz` | extract and run `bin/ghosts-i2p --install-user` |

`package-all` performs one release build per selected target and then invokes
all applicable packagers. Every packaging command accepts:

- `--target TRIPLE` — target a supported cross triple instead of the native
  host; repeatable with `package-all` (for example
  `--target aarch64-unknown-linux-gnu --target x86_64-unknown-linux-musl`).
- `--skip-build` — reuse existing `target/[TRIPLE/]release/ghosts-i2p` and
  `target/[TRIPLE/]release/ghosts-i2p-ui` instead of rebuilding.
- `--pkgrel N` — package release number (default `1`).
- `--out DIR` — output directory (default `target/package`).
- `SOURCE_DATE_EPOCH=<unix-seconds>` — normalize timestamps for reproducible
  package hashes.

Example reproducible release build:

```bash
SOURCE_DATE_EPOCH=1700000000 \
cargo run --locked --offline -p xtask -- package-all --pkgrel 1 --out target/package
```

### Cross-architecture packaging

With the matching Rust target std installed and Cargo linker environment set,
the same workflow builds foreign-architecture binaries and packages them:

```bash
rustup target add aarch64-unknown-linux-gnu riscv64gc-unknown-linux-musl
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_LINKER=riscv64-linux-gnu-gcc
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=yes -C target-feature=+crt-static"
cargo run --locked --offline -p xtask -- package-all \
  --target aarch64-unknown-linux-gnu --target riscv64gc-unknown-linux-musl
```

Supported mappings cover glibc x86_64, aarch64, riscv64, armv7, i686,
powerpc64le, s390x and loong64, and musl x86_64, aarch64 and riscv64. glibc
cross builds need a target GCC driver with glibc sysroot; musl builds use
Rust's self-contained musl CRT/libc and produce statically linked binaries.
For musl cross-linking, pass `-C link-self-contained=yes -C
target-feature=+crt-static` in the target's `RUSTFLAGS` so the external GCC
driver links the static self-contained CRT/libc (required on some architectures
such as riscv64). Cross-built artifacts are structurally validated in this
environment; running them requires target hardware/emulation and remains
external deployment validation. See [PACKAGING.md](../PACKAGING.md) for the
complete target/format table and glibc portability notes.

## What the packages contain

Packages install the daemon, Slint UI, systemd user unit, desktop launcher,
icon and documentation:

- `/usr/bin/ghosts-i2p`
- `/usr/bin/ghosts-i2p-ui`
- `/usr/lib/systemd/user/ghosts-i2p.service`
- `/usr/share/applications/ghosts-i2p-ui.desktop`
- `/usr/share/icons/hicolor/scalable/apps/ghosts-i2p.svg`
- `/usr/share/icons/hicolor/128x128/apps/ghosts-i2p.png`
- `/usr/share/ghosts-i2p/certificates/reseed/` (19 bundled i2pd SU3 signer certs)
- `/usr/share/doc/ghosts-i2p/`

The packaged user service creates `~/.config/ghosts-i2p/ghosts-i2p.conf` and the private
identity store under `~/.local/share/ghosts-i2p/router` on first start. Built-in
defaults use non-conflicting Ghosts-I2P local ports (HTTP proxy 14444, SOCKS
14447, web console 17070, SAM 17656, I2CP 17654, NTCP2/SSU2 14567), with HTTP/
SOCKS proxies, NTCP2/SSU2 and reseed mirrors/certificates enabled and web
console, SAM and UPnP disabled by default; default log level is `info` on stdout.
Enable `upnp.enabled=true` when you want TCP+UDP mapping and external IPv4
auto-publication for NTCP2/SSU2; otherwise set `--advertise`/`host=` or use
unpublished/local UI operation. The Settings UI edits and persists the daemon-owned config for the
next restart; `--geoip` can be added through `systemctl --user edit`.

After installing a package:

```bash
systemctl --user enable --now ghosts-i2p.service
ghosts-i2p-ui
```

The UI can be closed or restarted independently; the daemon owns identities,
sockets, routing and timers.

## Alternative: per-user XDG install

Without building a package, the release binary can install user-level files:

```bash
./target/release/ghosts-i2p --install-user \
  [--listen ADDR] [--advertise PUBLIC_IP:14567] [--geoip DIR] [--no-enable]
```

Endpoint options are written into a newly created config file rather than
hard-coded into the systemd unit, so later config/UI edits remain authoritative
(an advertise port different from the listen port keeps an explicit
`--advertise` fallback). Use `--no-enable` to skip `systemctl --user enable --now
ghosts-i2p.service`. Existing config and identity stores are kept on re-run.

## Packaging limits and troubleshooting

- **glibc compatibility:** glibc packages link the target toolchain sysroot's
  glibc and carry a detected `libc6 (>= X.Y)` / `glibc >= X.Y` requirement.
  Build with the oldest glibc you support for the widest compatibility;
  newer-glibc packages may refuse to install on older systems.
- **Slint desktop dependencies:** `ghosts-i2p-ui` uses `fontconfig-dlopen` so it
  does not hard-link libfontconfig; desktop runtime libraries are still
  declared for runtime loading and must be installed for the UI.
- **Host tools:** Arch packaging needs `bsdtar`, `gzip` and `zstd`; Debian needs
  GNU `tar`, `gzip`, `xz` and `md5sum`; RPM packaging is pure Rust via the
  reviewed `xtask`-only `rpm` crate; APK packaging needs GNU `gzip` plus the
  in-process PAX/ustar writer and SHA-1/SHA-256; generic tarball needs GNU `tar`
  and `gzip`.
- **Signing:** generated packages are unsigned local artifacts. Sign them with
  distribution/repository tooling before publishing; signing and repository
  publication are not performed by `xtask`.
- **Deployment validation:** source-tree packaging tests do not replace a real
  installation on the target distribution. Install and start the package on a
  test machine/VM before release.
- **Book preview:** `mdbook build .` or `mdbook serve . --open` builds this
  documentation; generated HTML goes to the ignored `book/` directory.

See [PACKAGING.md](../PACKAGING.md) for package metadata, portability details
and prior validation evidence.
