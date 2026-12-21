# Linux distribution packaging

Ghosts-I2P packages the headless daemon, separate Slint desktop client, user systemd
unit, desktop launcher, icon and docs. The package is intentionally thin: all
router logic stays in the daemon, and the UI talks only to the local Unix
socket. Packaging automation is a pure-Rust `xtask` (no shell scripts added), per
`AGENTS.md`.

## Supported package formats and targets

| Format | Command | Output pattern | Target family | Install / remove |
| --- | --- | --- | --- | --- |
| Arch / CachyOS | `package-arch` | `ghosts-i2p-<normver>-<rel>-<arch>.pkg.tar.zst` | glibc | `sudo pacman -U FILE` / `sudo pacman -Rns ghosts-i2p` |
| Debian / Ubuntu | `package-deb` | `ghosts_i2p_<rawver>-<rel>_<debarch>.deb` | glibc | `sudo apt install ./FILE` / `sudo apt remove ghosts-i2p` |
| Fedora / RHEL / openSUSE | `package-rpm` | `ghosts-i2p-<normver>-<rel>.<rpmarch>.rpm` | glibc | `sudo dnf install ./FILE` (or `zypper install ./FILE`) / remove `ghosts-i2p` |
| Alpine Linux | `package-apk` | `ghosts-i2p-<apkver>.<apkarch>.apk` | musl | `apk add --allow-untrusted ./FILE` / `apk del ghosts-i2p` |
| Distribution-neutral Linux | `package-tar` | `ghosts-i2p-<rawver>-linux-<arch>[-musl].tar.gz` | glibc or musl | extract to a stable directory, run `bin/ghosts-i2p --install-user` |
| All applicable formats | `package-all` | every format for each selected target | glibc and/or musl | as above |

`package-all` builds the selected targets and writes all applicable formats:
glibc targets produce Arch, Debian, RPM and generic tarballs; musl targets
produce Alpine `.apk` and static generic tarballs. All commands accept
repeatable `--target TRIPLE` for `package-all`; single-format commands accept
one target.

Supported target triples and architecture mappings:

| Rust target | Family | Arch / Debian / RPM / Tar / APK names |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | glibc | `x86_64` / `amd64` / `x86_64` / `x86_64` |
| `x86_64-unknown-linux-musl` | musl | `x86_64` tarball / `x86_64` APK |
| `aarch64-unknown-linux-gnu` | glibc | `aarch64` / `arm64` / `aarch64` / `aarch64` |
| `aarch64-unknown-linux-musl` | musl | `aarch64` tarball / `aarch64` APK |
| `riscv64gc-unknown-linux-gnu` | glibc | `riscv64` / `riscv64` / `riscv64` / `riscv64` |
| `riscv64gc-unknown-linux-musl` | musl | `riscv64` tarball / `riscv64` APK |
| `armv7-unknown-linux-gnueabihf` | glibc | `armv7h` / `armhf` / `armv7hl` / `armv7` |
| `i686-unknown-linux-gnu` | glibc | `i686` / `i386` / `i686` / `i686` |
| `powerpc64le-unknown-linux-gnu` | glibc | `ppc64le` / `ppc64el` / `ppc64le` / `ppc64le` |
| `s390x-unknown-linux-gnu` | glibc | `s390x` / `s390x` / `s390x` / `s390x` |
| `loongarch64-unknown-linux-gnu` | glibc | `loong64` / `loong64` / `loongarch64` / `loong64` |

The native host target is detected automatically when no `--target` is given.
Architecture names for package metadata follow each distribution's own naming
(for example Debian uses `arm64`/`armhf`/`ppc64el`, while Arch uses
`aarch64`/`armv7h`/`ppc64le` and Alpine uses `x86_64`/`aarch64`/`riscv64`).

Example workspace version `0.1.0-dev` with `--pkgrel 1` on x86_64 glibc:

```text
target/package/ghosts-i2p-0.1.0_dev-1-x86_64.pkg.tar.zst
target/package/ghosts_i2p_0.1.0-dev-1_amd64.deb
target/package/ghosts-i2p-0.1.0_dev-1.x86_64.rpm
target/package/ghosts-i2p-0.1.0-dev-linux-x86_64.tar.gz
```

The same version on x86_64 musl produces:

```text
target/package/ghosts-i2p-0.1.0_pre-r1.x86_64.apk
target/package/ghosts-i2p-0.1.0-dev-linux-x86_64-musl.tar.gz
```

## Build packages

```text
cargo run --locked --offline -p xtask -- package-all
```

Every command accepts:

- `--target TRIPLE` — build/package a supported target triple instead of the
  native host; repeatable only with `package-all`.
- `--skip-build` — package existing `target/[TRIPLE/]release/{ghosts-i2p,ghosts-i2p-ui}`
  binaries without invoking Cargo.
- `--pkgrel N` — package release number (default `1`).
- `--out DIR` — output directory (default `target/package`).
- `SOURCE_DATE_EPOCH=<unix-seconds>` — normalized timestamps for reproducible
  package hashes across all formats.

Host tools (standard on Linux packaging systems; Rust dependencies remain
locked/offline):

- Arch: `bsdtar` (libarchive), `gzip`, `zstd`.
- Debian: GNU `tar`, `gzip`, `xz`, `md5sum`; the `.deb` ar archive is written in
  Rust.
- RPM: none beyond Cargo; the `.rpm` is built with the pure-Rust `rpm` crate
  (`xtask`-only dependency, `gzip-compression` feature) and self-validated by
  reopening the generated package and reading its payload.
- APK: GNU `gzip`; control and data tarballs are written by an in-process
  deterministic PAX/ustar writer so APK v2 format, per-file SHA-1 checksums,
  compressed-data SHA-256 `datahash`, and truncated trailing zero blocks match
  apk-tools expectations. SHA-1/SHA-256 use the already-reviewed RustCrypto
  crates in `xtask` only.
- Generic tarball: GNU `tar`, `gzip`.

Each format's staging directory is kept separate under `target/package/`.
`package-all` builds each selected target once, then runs the applicable
format packagers with `--skip-build`.

### Cross-architecture builds

Cross packaging uses the same `xtask` flow after installing the Rust standard
library for the target and a compatible cross C driver/sysroot:

```bash
rustup target add aarch64-unknown-linux-gnu riscv64gc-unknown-linux-musl
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_LINKER=riscv64-linux-gnu-gcc
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=yes -C target-feature=+crt-static"
cargo run --locked --offline -p xtask -- package-all \
  --target aarch64-unknown-linux-gnu --target riscv64gc-unknown-linux-musl
```

- The linker environment variable is Cargo's standard
  `CARGO_TARGET_<TRIPLE_UPPER_UNDERSCORE>_LINKER`.
- For glibc targets, use a GCC cross driver with the target glibc sysroot (for
  example distro cross packages or a Bootlin stable toolchain).
- For musl targets, Rust links its bundled self-contained musl CRT/libc.
  Passing `-C link-self-contained=yes -C target-feature=+crt-static` in the
  target's `RUSTFLAGS` keeps the output static when the external GCC driver is
  not the native musl toolchain; this is required for some architectures such
  as riscv64 and safe for all supported musl targets.
- Run the build with the same `cargo`/environment used to invoke `xtask`, so
  `build_release` sees the installed target std and linker environment.
- Cross-built binaries are structurally validated (ELF type, statically linked
  for musl, package metadata, payload file presence/type). Executing foreign
  architecture binaries and full target-distribution install tests require
  emulation or real hardware/VMs and remain external deployment validation.

### glibc portability

glibc binaries link the target sysroot's glibc. `xtask` scans both release
binaries for the highest `GLIBC_*` symbol version and writes a matching
dependency: `libc6 (>= X.Y)` in the `.deb` control file and `glibc >= X.Y` in
the `.rpm` (when a glibc symbol is present). RPM dependency sonames also get a
`(64bit)` suffix on 64-bit targets and no suffix on 32-bit targets. Build with
the oldest glibc distribution/sysroot you intend to support for the widest
compatibility; newer-glibc packages correctly refuse to install on older
systems rather than failing at symbol lookup time.

### Slint desktop-link portability

`ghosts-i2p-ui` enables Slint's `fontconfig-dlopen` feature via the existing
`i-slint-common` dependency graph. On the host glibc build the UI links only
`libgcc_s`, `libm` and `libc` directly; fontconfig, X11/Wayland and GL libraries
are loaded at runtime by Slint/winit. Package metadata still declares the common
desktop runtime libraries so missing fonts/display backends are reported at
install time, and multi-arch cross builds do not require a target
`libfontconfig` development library at link time.

Packages are unsigned local artifacts. Sign them with distro/repository tooling
(`dpkg-sig`/repo signing, `rpm --addsign`, pacman keyring, `abuild`/APK signing
keys) before publishing.

## Common payload

All native packages install the same payload under `/usr`:

- `/usr/bin/ghosts-i2p` — daemon/CLI binary (live router, control API, reseed,
  `--prepare-live`, `--install-user`).
- `/usr/bin/ghosts-i2p-ui` — Slint desktop client (`--minimized`, tray aware).
- `/usr/lib/systemd/user/ghosts-i2p.service`:
  - `ExecStartPre=/usr/bin/ghosts-i2p --prepare-live %h/.local/share/ghosts-i2p/router --config %h/.config/ghosts-i2p/ghosts-i2p.conf`
    creates the commented 0600 config template (leaving i2pd-aligned built-in
    defaults active) and private identity store on first use;
  - `ExecStart=/usr/bin/ghosts-i2p --daemon-live ... --config ...` runs the router;
  - `ExecStop=/usr/bin/ghosts-i2p --stop` requests graceful shutdown;
  - `Restart=on-failure`, `RestartSec=2`.
- `/usr/share/applications/ghosts-i2p-ui.desktop` — menu launcher (`Icon=ghosts-i2p`,
  `Exec=ghosts-i2p-ui --minimized`).
- `/usr/share/icons/hicolor/scalable/apps/ghosts-i2p.svg` — scalable vector ghost
  icon from `ui/tray-icon.svg`, used by the Slint tray/window icon and desktop
  icon theme.
- `/usr/share/icons/hicolor/128x128/apps/ghosts-i2p.png` — 128×128 PNG fallback
  from `ui/tray-icon.png` for icon loaders that require a raster image.
- `/usr/share/ghosts-i2p/certificates/reseed/` — 19 i2pd SU3 reseed signer
  certificates bundled for parity with upstream packaging; daemon binaries
  also embed the same trust set for zero-path default bootstrap.
- `/usr/share/doc/ghosts-i2p/` — `README.md`, `LICENSE`, `NOTICE.md`,
  `THIRD_PARTY_LICENSES.md`, this file.

Debian metadata also includes `md5sums` for every payload file and `Installed-Size`;
RPM metadata uses root-owned entries and requires the common glibc/fontconfig/
X11/Wayland/GL sonames so missing desktop runtime libraries are reported at
install time. Arch metadata lists the equivalent Arch package names. APK
metadata includes `pkgname`, `pkgver`, `arch`, `size`, `builddate` and `datahash`
for the compressed data member; the package is a valid unsigned APK v2 archive
that apk-tools accepts with `--allow-untrusted`. Alpine uses OpenRC rather than
systemd, so the bundled user unit is useful only where the operator supplies
compatible user-service tooling; `--install-user` and direct daemon invocation
also work on musl systems.

The daemon embeds a compact offline country range database from DB-IP Lite
(CC BY 4.0, <https://db-ip.com/>) so peer/NetDb country flags work by default;
nothing is downloaded at build time or runtime. Operators can optionally
override it for a daemon run with local MaxMind GeoLite2 Country CSV files in
`~/.local/share/ghosts-i2p/geoip/` (or any chosen daemon-local directory passed
with `--geoip`); private/reserved addresses remain `Unknown` and no DNS/HTTP
lookup is ever performed.

## Service and user files

After installing a system package, enable the user unit (not a system-wide
root daemon):

```text
systemctl --user enable --now ghosts-i2p.service
ghosts-i2p-ui
```

- **First start:** `--prepare-live` creates `~/.config/ghosts-i2p/ghosts-i2p.conf`
  (0600) and initializes `~/.local/share/ghosts-i2p/router`. No identity is created
  at package-install time. Built-in defaults use Ghosts-I2P non-conflicting
  local ports so the package can coexist with i2pd: HTTP proxy 14444, SOCKS
  14447, web console 17070, SAM 17656, I2CP 17654, NTCP2/SSU2 51777. HTTP/SOCKS
  proxies, NTCP2/SSU2, NTP/address-book defaults, reseed mirrors and bundled SU3
  signer certificates work automatically; the web console, SAM and UPnP are
  disabled by default and can be enabled in config. The default `info` log level
  is written to stdout, so no manual `--certs`/`reseed.urls` setup is needed for
  bootstrap.
- **Default mode:** UPnP discovery/mapping is disabled by default. Set
  `upnp.enabled=true` (with `nat=true`) to map both TCP and UDP and publish a
  discovered public IPv4 for NTCP2 and SSU2 automatically; if UPnP is unavailable
  Ghosts-I2P attempts NAT-PMP on the private default-route gateway when UPnP is
  enabled. Without UPnP or `--advertise`/`host=`, the router runs unpublished/
  local and still dials outbound peers. The router stays reachable by the local
  UI over `$XDG_RUNTIME_DIR/ghosts-i2p/control.sock`, and the Settings UI edits
  network/NAT/transport/client-listener/web-console settings through the daemon
  config API.
- **Without a gateway or for manual NAT/GeoIP:** if automatic mapping fails,
  startup logs a warning and continues unpublished/local rather than exiting.
  Edit `~/.config/ghosts-i2p/ghosts-i2p.conf` or use the Settings UI (`host=`,
  `nat`, `upnp.enabled`, transport/client-listener fields) and restart the user
  unit; add `--geoip` through `systemctl --user edit ghosts-i2p.service` if needed,
  then `systemctl --user daemon-reload && systemctl --user restart ghosts-i2p.service`.
- **Updates** keep user config and identity. **Uninstall** removes packaged
  files only; user config, identity and optional GeoIP data are intentionally
  not owned by the package manager.
- **Development binaries vs installed packages:** binaries launched directly
  from Cargo `target/<profile>/` directories use the normal XDG locations above
  when any `ghosts-i2p` directory already exists under `~/.config`,
  `~/.local/share` or `~/.local/state`; otherwise they use the private temporary
  tree `/tmp/ghosts-i2p-dev-<uid>/` for config, store, UI state and socket
  (cleared on reboot) and do not create home XDG files. Package-installed
  binaries under `/usr/bin` (and explicit `--install-user` installs under
  `~/.local/bin`) always use the normal XDG locations. See
  `docs/LIVE-RUNTIME.md` for the complete path mapping and override variables.
- **Desktop autostart:** use KDE Startup settings for `ghosts-i2p-ui --minimized`
  or copy `/usr/share/applications/ghosts-i2p-ui.desktop` to
  `~/.config/autostart/ghosts-i2p-ui.desktop`.

## Distribution-neutral tarball

Extract to a stable directory before installing the service, because the
generated user unit points at the executable path:

```text
tar -xzf ghosts-i2p-0.1.0-dev-linux-x86_64.tar.gz
mkdir -p ~/.local/opt
mv ghosts-i2p-0.1.0-dev-linux-x86_64 ~/.local/opt/ghosts-i2p
~/.local/opt/ghosts-i2p/bin/ghosts-i2p --install-user --no-enable
systemctl --user daemon-reload
systemctl --user enable --now ghosts-i2p.service
```

The tarball layout is `bin/`, `share/` and top-level README/LICENSE/THIRD_PARTY_LICENSES.md; it works on
any glibc or musl Linux matching the packaged architecture with the desktop
runtime libraries (fontconfig/X11/Wayland/GL family) installed, independent of
package manager. musl tarballs carry the `-musl` filename/top-directory suffix
and static binaries. Without `--advertise`, defaults enable UPnP
discovery/mapping with NAT-PMP fallback and auto-publish a discovered public
IPv4 for NTCP2/SSU2, falling back to unpublished/local-UI mode when no gateway
is available.

## Per-user installer (alternative to packages)

`ghosts-i2p --install-user` remains supported for unpackaged/tarball use:

```text
ghosts-i2p --install-user [--listen ADDR] [--advertise ADDR] [--geoip DIR] [--no-enable]
```

It writes per-user XDG files from the running binary and initializes the store
if missing:

- `~/.config/ghosts-i2p/ghosts-i2p.conf` (kept if present, 0600; first creation
  includes supplied `--listen`/`--advertise` values as `address4`/`ipv4`/
  `ipv6`/`address6`, `port` and `host` keys),
- `~/.local/share/ghosts-i2p/router` locked identity store (kept if present),
- `~/.config/systemd/user/ghosts-i2p.service` with absolute ExecStart/ExecStop paths
  and `Restart=on-failure`; endpoint options live in the config file rather than
  being hard-coded as CLI overrides (a distinct advertise port keeps an explicit
  `--advertise` fallback),
- `~/.local/share/applications/ghosts-i2p-ui.desktop` and
  `~/.config/autostart/ghosts-i2p-ui.desktop`,
- `~/.local/share/icons/hicolor/scalable/apps/ghosts-i2p.svg` (canonical vector UI
  icon, embedded in the installer) and
  `~/.local/share/icons/hicolor/128x128/apps/ghosts-i2p.png` (embedded 128×128
  fallback),
- optionally runs `systemctl --user daemon-reload` and
  `enable --now ghosts-i2p.service` (use `--no-enable` to skip).

Re-running keeps the existing config and identity store.

## Validation performed

- `cargo test --locked --offline -p xtask` — version/option normalization,
  multi-target option parsing, APK version/PAX/checksum/header metadata tests,
  numeric glibc symbol scanning, and ar member header/padding tests.
- Host `package-all --skip-build` with fixed `SOURCE_DATE_EPOCH` built all four
  glibc formats; repeating the build produced identical SHA-256 hashes for
  every format, and repeating the x86_64 glibc + musl run produced identical
  SHA-256 hashes for all six outputs including the APK.
- Debian: `file` identifies a format-2.0 `.deb`; `ar t` shows `debian-binary`,
  `control.tar.gz`, `data.tar.xz`; control metadata and `libc6 (>= X.Y)`
  requirement inspected; extracted `md5sum -c` verified every payload file;
  extracted binary reports `ghosts-i2p 0.1.0-dev`.
- RPM: the `rpm` crate reopens the generated package and reads metadata plus the
  compressed payload during build; `file` identifies RPM and `bsdtar -tf` lists
  the expected files, modes and root ownership.
- Generic tarball: `tar -tzvf` verified layout, permissions, root ownership and
  deterministic timestamps.
- APK: built with the in-process PAX/ustar writer and verified with extracted
  apk-tools 3.0.13 (`apk --usermode --root ... --initdb --allow-untrusted
  --no-network --force-non-repository add FILE`); the installed static-pie
  `ghosts-i2p` and `ghosts-i2p-ui` report `ghosts-i2p 0.1.0-dev` / `ghosts-i2p-ui 0.1.0-dev`
  and all 19 reseed certificates are present. The APK verifier separately
  checked the embedded `.PKGINFO` pkgver/arch and SHA-256 `datahash` against the
  compressed data gzip member for x86_64, aarch64 and riscv64.
- Cross-architecture: `package-all --skip-build` with fixed
  `SOURCE_DATE_EPOCH=1700000000` produced **38 packages**:
  - **32 glibc packages** across 8 architectures (x86_64, aarch64, riscv64,
    armv7, i686, powerpc64le, s390x, loong64): Arch, Debian, RPM and generic
    tarball per target.
  - **6 musl packages** across 3 architectures (x86_64, aarch64, riscv64):
    Alpine `.apk` and static generic tarball per target.
  - Structural validation extracted each Arch/Debian/tarball binary and checked
    `file` ELF architecture + dynamic/static linkage, metadata architecture and
    version fields, all 19 certificates in every package/tarball, and Debian
    `libc6 (>= X.Y)` dependency detection (2.43 for most cross sysroots, 2.39
    for riscv64/loong64). Arch packages listed the expected `.PKGINFO` arch;
    RPMs passed `xtask`'s pure-Rust reopen/read self-check and `file` format
    identification; APK metadata/datahash checks are noted above.
  - Foreign-architecture binaries were not executed in this environment;
    runtime installs on non-host architectures remain external validation.
- Arch (previous validation): `pacman -Qip/-Qpl`, clean temporary-root
  `pacman -Udd` install and `-Rdd` uninstall, installed prepare/live/`--stop`
  lifecycle, `systemd-analyze verify` (zero errors), `desktop-file-validate`,
  and reproducible package hash.
- `cargo test --locked --offline --test deployment` covers unit/desktop
  contract, `--prepare-live` idempotent config/store initialization and live
  start/stop lifecycle.

Not performed in this environment: actual `dpkg`/`apt`, `rpm`/`dnf`,
`zypper` or `apk add` installs on target-distribution VMs for foreign
architectures, clean distro chroot builds, package signing, repository
publishing, or a real logged-in KDE Plasma service enable/start. Those remain
external deployment steps. (x86_64 APK installation was validated with extracted
apk-tools as noted above.)
