# Linux distribution packaging

Ghosts packages the headless daemon, separate Slint desktop client, user systemd
unit, desktop launcher, icon and docs. The package is intentionally thin: all
router logic stays in the daemon, and the UI talks only to the local Unix
socket. Packaging automation is a Rust `xtask` (no shell scripts), per
`AGENTS.md`.

## Supported package formats

| Target | Command | Output | Install / remove |
| --- | --- | --- | --- |
| Arch / CachyOS | `package-arch` | `ghosts-<ver>_<rel>-x86_64.pkg.tar.zst` | `sudo pacman -U FILE` / `sudo pacman -Rns ghosts` |
| Debian / Ubuntu | `package-deb` | `ghosts_<rawver>-<rel>_amd64.deb` | `sudo apt install ./FILE` / `sudo apt remove ghosts` |
| Fedora / RHEL / openSUSE | `package-rpm` | `ghosts-<normver>-<rel>.x86_64.rpm` | `sudo dnf install ./FILE` (or `zypper install ./FILE`) / remove `ghosts` |
| Distribution-neutral Linux x86_64 | `package-tar` | `ghosts-<rawver>-linux-x86_64.tar.gz` | extract to a stable directory, run `bin/ghosts --install-user` |
| All of the above | `package-all` | all four files | one release build, then format-specific packaging |

Example workspace version `0.1.0-dev` with `--pkgrel 1`:

```text
target/package/ghosts-0.1.0_dev-1-x86_64.pkg.tar.zst
target/package/ghosts_0.1.0-dev-1_amd64.deb
target/package/ghosts-0.1.0_dev-1.x86_64.rpm
target/package/ghosts-0.1.0-dev-linux-x86_64.tar.gz
```

## Build packages

```text
cargo run --locked --offline -p xtask -- package-all
```

Every command accepts:

- `--skip-build` — package existing `target/release/{ghosts,ghosts-ui}` binaries.
- `--pkgrel N` — package release number (default `1`).
- `--out DIR` — output directory (default `target/package`).
- `SOURCE_DATE_EPOCH=<unix-seconds>` — normalized timestamps for reproducible
  package hashes across all formats.

Host tools (all standard on Linux packaging systems; Cargo dependencies remain
locked/offline):

- Arch: `bsdtar` (libarchive), `gzip`, `zstd`.
- Debian: GNU `tar`, `gzip`, `xz`, `md5sum`; the `.deb` ar archive is written in
  Rust.
- RPM: none beyond Cargo; the `.rpm` is built with the pure-Rust `rpm` crate
  (`xtask`-only dependency, `gzip-compression` feature) and self-validated by
  reopening the generated package and reading its payload.
- Generic tarball: GNU `tar`, `gzip`.

`package-all` builds the release workspace once, then runs the four format
packagers. Each format's staging directory is kept separate under
`target/package/`.

### glibc portability

Binaries link the build host's glibc. `xtask` scans both release binaries for
the highest `GLIBC_*` symbol version and writes a matching dependency:
`libc6 (>= X.Y)` in the `.deb` control file and `glibc >= X.Y` in the `.rpm`
(when a glibc symbol is present). Build on the oldest distribution you intend
to support (or a matching container/chroot) for the widest compatibility; a
package built on CachyOS with newer glibc will correctly refuse to install on
older glibc releases rather than failing at symbol lookup time.

Packages are unsigned local artifacts. Sign them with distro/repository tooling
(`dpkg-sig`/repo signing, `rpm --addsign`, pacman keyring) before publishing.

## Common payload

All native packages install the same payload under `/usr`:

- `/usr/bin/ghosts` — daemon/CLI binary (live router, control API, reseed,
  `--prepare-live`, `--install-user`).
- `/usr/bin/ghosts-ui` — Slint desktop client (`--minimized`, tray aware).
- `/usr/lib/systemd/user/ghosts.service`:
  - `ExecStartPre=/usr/bin/ghosts --prepare-live %h/.local/share/ghosts/router --config %h/.config/ghosts/ghosts.conf`
    creates the commented 0600 config template (leaving i2pd-aligned built-in
    defaults active) and private identity store on first use;
  - `ExecStart=/usr/bin/ghosts --daemon-live ... --config ...` runs the router;
  - `ExecStop=/usr/bin/ghosts --stop` requests graceful shutdown;
  - `Restart=on-failure`, `RestartSec=2`.
- `/usr/share/applications/ghosts-ui.desktop` — menu launcher (`Icon=ghosts`,
  `Exec=ghosts-ui --minimized`).
- `/usr/share/icons/hicolor/scalable/apps/ghosts.svg` — scalable vector ghost
  icon from `ui/tray-icon.svg`, used by the Slint tray/window icon and desktop
  icon theme.
- `/usr/share/icons/hicolor/128x128/apps/ghosts.png` — 128×128 PNG fallback
  from `ui/tray-icon.png` for icon loaders that require a raster image.
- `/usr/share/ghosts/certificates/reseed/` — 19 i2pd SU3 reseed signer
  certificates bundled for parity with upstream packaging; daemon binaries
  also embed the same trust set for zero-path default bootstrap.
- `/usr/share/doc/ghosts/` — `README.md`, `LICENSE`, `NOTICE.md`, `THIRD_PARTY_LICENSES.md`, this file.

Debian metadata also includes `md5sums` for every payload file and `Installed-Size`;
RPM metadata uses root-owned entries and requires the common glibc/fontconfig/
X11/Wayland/GL sonames so missing desktop runtime libraries are reported at
install time. Arch metadata lists the equivalent Arch package names.

No GeoIP database is bundled or downloaded; operator-supplied MaxMind GeoLite2
Country CSV files belong in `~/.local/share/ghosts/geoip/` (or any chosen
daemon-local directory passed with `--geoip`).

## Service and user files

After installing a system package, enable the user unit (not a system-wide
root daemon):

```text
systemctl --user enable --now ghosts.service
ghosts-ui
```

- **First start:** `--prepare-live` creates `~/.config/ghosts/ghosts.conf`
  (0600) and initializes `~/.local/share/ghosts/router`. No identity is created
  at package-install time. Built-in defaults follow i2pd: HTTP/SOCKS proxies,
  web console, SAM, NTCP2/SSU2, NTP/address-book defaults, reseed mirrors and
  bundled SU3 signer certificates work automatically, so no manual
  `--certs`/`reseed.urls` setup is needed for bootstrap.
- **Default mode:** UPnP discovery/mapping is enabled by default on Linux (a
  Ghosts improvement over i2pd) with `nat=true`, mapping both TCP and UDP and
  publishing a discovered public IPv4 for NTCP2 and SSU2 automatically; if UPnP
  is unavailable Ghosts attempts NAT-PMP on the private default-route gateway.
  No manual `--advertise` flag is needed. The router stays reachable by the
  local UI over `$XDG_RUNTIME_DIR/ghosts/control.sock`, and the Settings UI
  edits network/NAT/transport/client-listener/web-console settings through the
  daemon config API.
- **Without a gateway or for manual NAT/GeoIP:** if automatic mapping fails,
  startup logs a warning and continues unpublished/local rather than exiting.
  Edit `~/.config/ghosts/ghosts.conf` or use the Settings UI (`host=`,
  `nat`, `upnp.enabled`, transport/client-listener fields) and restart the user
  unit; add `--geoip` through `systemctl --user edit ghosts.service` if needed,
  then `systemctl --user daemon-reload && systemctl --user restart ghosts.service`.
- **Updates** keep user config and identity. **Uninstall** removes packaged
  files only; user config, identity and optional GeoIP data are intentionally
  not owned by the package manager.
- **Desktop autostart:** use KDE Startup settings for `ghosts-ui --minimized`
  or copy `/usr/share/applications/ghosts-ui.desktop` to
  `~/.config/autostart/ghosts-ui.desktop`.

## Distribution-neutral tarball

Extract to a stable directory before installing the service, because the
generated user unit points at the executable path:

```text
tar -xzf ghosts-0.1.0-dev-linux-x86_64.tar.gz
mkdir -p ~/.local/opt
mv ghosts-0.1.0-dev-linux-x86_64 ~/.local/opt/ghosts
~/.local/opt/ghosts/bin/ghosts --install-user --no-enable
systemctl --user daemon-reload
systemctl --user enable --now ghosts.service
```

The tarball layout is `bin/`, `share/` and top-level README/LICENSE/THIRD_PARTY_LICENSES.md; it works on
any glibc x86_64 Linux with the desktop runtime libraries (fontconfig/X11/
Wayland/GL family) installed, independent of package manager. Without
`--advertise`, defaults enable UPnP discovery/mapping with NAT-PMP fallback and
auto-publish a discovered public IPv4 for NTCP2/SSU2, falling back to
unpublished/local-UI mode when no gateway is available.

## Per-user installer (alternative to packages)

`ghosts --install-user` remains supported for unpackaged/tarball use:

```text
ghosts --install-user [--listen ADDR] [--advertise ADDR] [--geoip DIR] [--no-enable]
```

It writes per-user XDG files from the running binary and initializes the store
if missing:

- `~/.config/ghosts/ghosts.conf` (kept if present, 0600; first creation
  includes supplied `--listen`/`--advertise` values as `address4`/`ipv4`/
  `ipv6`/`address6`, `port` and `host` keys),
- `~/.local/share/ghosts/router` locked identity store (kept if present),
- `~/.config/systemd/user/ghosts.service` with absolute ExecStart/ExecStop paths
  and `Restart=on-failure`; endpoint options live in the config file rather than
  being hard-coded as CLI overrides (a distinct advertise port keeps an explicit
  `--advertise` fallback),
- `~/.local/share/applications/ghosts-ui.desktop` and
  `~/.config/autostart/ghosts-ui.desktop`,
- `~/.local/share/icons/hicolor/scalable/apps/ghosts.svg` (canonical vector UI
  icon, embedded in the installer) and
  `~/.local/share/icons/hicolor/128x128/apps/ghosts.png` (embedded 128×128
  fallback),
- optionally runs `systemctl --user daemon-reload` and
  `enable --now ghosts.service` (use `--no-enable` to skip).

Re-running keeps the existing config and identity store.

## Validation performed

- `cargo test --locked --offline -p xtask` — version/option normalization,
  numeric glibc symbol scanning, and ar member header/padding tests.
- `package-all --skip-build` with fixed `SOURCE_DATE_EPOCH` built all four
  formats; repeating the build produced identical SHA-256 hashes for every
  format.
- Debian: `file` identifies a format-2.0 `.deb`; `ar t` shows
  `debian-binary`, `control.tar.gz`, `data.tar.xz`; control metadata and
  `libc6 (>= X.Y)` requirement inspected; extracted `md5sum -c` verified every
  payload file; extracted binary reports `ghosts 0.1.0-dev`.
- RPM: the `rpm` crate reopens the generated package and reads metadata plus the
  compressed payload during build; `file` identifies RPM and `bsdtar -tf` lists
  the expected files, modes and root ownership.
- Generic tarball: `tar -tzvf` verified layout, permissions, root ownership and
  deterministic timestamps.
- Arch (previous validation): `pacman -Qip/-Qpl`, clean temporary-root
  `pacman -Udd` install and `-Rdd` uninstall, installed prepare/live/`--stop`
  lifecycle, `systemd-analyze verify` (zero errors), `desktop-file-validate`,
  and reproducible package hash.
- `cargo test --locked --offline --test deployment` covers unit/desktop
  contract, `--prepare-live` idempotent config/store initialization and live
  start/stop lifecycle.

Not performed in this environment: actual `dpkg`/`apt`, `rpm`/`dnf`, or
`zypper` installs on Debian/Ubuntu/Fedora/openSUSE VMs, clean distro chroot
builds, package signing, repository publishing, or a real logged-in KDE Plasma
service enable/start. Those remain external deployment steps.
