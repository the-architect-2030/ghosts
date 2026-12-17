# CachyOS / Arch packaging

Ghosts targets CachyOS (Arch-based) with one user-facing Arch package that
installs the daemon, Slint UI, user service, desktop integration and docs. The
package is intentionally thin: all router logic stays in the daemon, and the
UI talks only to the local Unix socket. Packaging automation is a Rust `xtask`
(no shell scripts), per `AGENTS.md`.

## Build a package

Requirements on the build host: Rust 1.89+ (Linux x86_64), `bsdtar` (libarchive),
`gzip`, and `zstd`; all Cargo dependencies are already vendored/locked offline.

```text
cargo run --locked --offline -p xtask -- package-arch
```

The command runs `cargo build --locked --offline --release --workspace` unless
`--skip-build` is passed, stages payload under `target/package/ghosts-root`, and
writes:

```text
target/package/ghosts-<pkgver>-<pkgrel>-x86_64.pkg.tar.zst
```

Options:

- `--skip-build` — package existing `target/release/{ghosts,ghosts-ui}` binaries.
- `--pkgrel N` — Arch package release number (default `1`).
- `--out DIR` — output directory (default `target/package`).
- `SOURCE_DATE_EPOCH=<unix-seconds>` — normalized timestamps for reproducible
  package hashes (directory metadata is fixed to the build epoch).

The package creates standard `.PKGINFO`, gzip-compressed `.MTREE` (root-owned
numeric metadata) and a zstd-compressed tar with root-owned entries. Package
version comes from the workspace `Cargo.toml` (`0.1.0-dev` becomes the Arch
version `0.1.0_dev`).

## Package contents

- `/usr/bin/ghosts` — daemon/CLI binary (live router, control API, reseed,
  `--prepare-live`, `--install-user`).
- `/usr/bin/ghosts-ui` — Slint desktop client (`--minimized`, tray aware).
- `/usr/lib/systemd/user/ghosts.service` — packaged user unit:
  - `ExecStartPre=/usr/bin/ghosts --prepare-live %h/.local/share/ghosts/router --config %h/.config/ghosts/ghosts.conf`
    creates the config template (0600) and identity store on first use and is
    idempotent afterwards;
  - `ExecStart=/usr/bin/ghosts --daemon-live ... --config ...` runs the router;
  - `ExecStop=/usr/bin/ghosts --stop` requests graceful shutdown;
  - `Restart=on-failure`, `RestartSec=2`.
- `/usr/share/applications/ghosts-ui.desktop` — menu launcher (`Icon=ghosts`,
  `Exec=ghosts-ui --minimized`).
- `/usr/share/icons/hicolor/128x128/apps/ghosts.png` — installed from
  `ui/tray-icon.png`.
- `/usr/share/doc/ghosts/` — `README.md`, `LICENSE`, `NOTICE.md` and this file.
- Runtime/UI dependencies declared in `.PKGINFO`: `glibc`, `gcc-libs`,
  `fontconfig`, `freetype2`, `libpng`, `zlib`, `bzip2`, `brotli`, `expat`,
  `libx11`, `libxcb`, `libxkbcommon`, `libxkbcommon-x11`, `libxcursor`, `libxi`,
  `libxrender`, `wayland`, `libglvnd`. Slint's winit backend loads X11 or
  Wayland at runtime.

No GeoIP database is bundled or downloaded; operator-supplied MaxMind GeoLite2
Country CSV files belong in `~/.local/share/ghosts/geoip/` (or any chosen
daemon-local directory passed with `--geoip`).

## Install, update and uninstall

```text
sudo pacman -U target/package/ghosts-0.1.0_dev-1-x86_64.pkg.tar.zst
systemctl --user enable --now ghosts.service
ghosts-ui
```

- **First start:** the user unit's `--prepare-live` creates
  `~/.config/ghosts/ghosts.conf` (0600) and initializes
  `~/.local/share/ghosts/router`. No identity is created at package-install time.
- **Default mode:** the packaged unit starts unpublished/local-UI mode. The
  router is reachable by the local UI/control socket over
  `$XDG_RUNTIME_DIR/ghosts/control.sock`, with no public address advertised.
- **Public reachability or GeoIP:** use `systemctl --user edit ghosts.service`
  and override `ExecStart` (an empty `ExecStart=` first):
  `ExecStart=/usr/bin/ghosts --daemon-live %h/.local/share/ghosts/router --config %h/.config/ghosts/ghosts.conf --advertise PUBLIC_IP:4567 --geoip %h/.local/share/ghosts/geoip`
  then `systemctl --user daemon-reload && systemctl --user restart ghosts.service`.
- **Update:** install the newer package with `sudo pacman -U ...`; user config
  and identity are preserved. Rebuilds use the same package name/version; for
  dependency/layout upgrades `pacman -U` handles replacement.
- **Uninstall:** `sudo pacman -Rns ghosts` removes packaged files. User config,
  identity store and optional GeoIP data are intentionally not owned by pacman
  and must be deleted manually if desired.
- **Desktop autostart:** the package installs the menu launcher. For login
  autostart use KDE Startup settings for `ghosts-ui --minimized` or copy
  `/usr/share/applications/ghosts-ui.desktop` to
  `~/.config/autostart/ghosts-ui.desktop`.

## Per-user installer (alternative to package)

`ghosts --install-user` remains supported for unpackaged/tarball use:

```text
ghosts --install-user [--listen ADDR] [--advertise ADDR] [--geoip DIR] [--no-enable]
```

It writes per-user XDG files from the running binary and initializes the store
if missing:

- `~/.config/ghosts/ghosts.conf` (kept if present, 0600),
- `~/.local/share/ghosts/router` locked router identity store (kept if present),
- `~/.config/systemd/user/ghosts.service` with absolute ExecStart/ExecStop paths
  and `Restart=on-failure`,
- `~/.local/share/applications/ghosts-ui.desktop` and
  `~/.config/autostart/ghosts-ui.desktop`,
- `~/.local/share/icons/hicolor/128x128/apps/ghosts.png` embedded from the UI
  icon,
- optionally runs `systemctl --user daemon-reload` and
  `enable --now ghosts.service` (use `--no-enable` to skip).

Re-running keeps the existing config and identity store. Without
`--advertise`, the installed router starts in unpublished/local-UI mode (the
daemon accepts a valid unpublished RouterInfo with no addresses).

## Local validation performed

- `cargo test --locked --offline -p xtask` — version/option normalization tests.
- `cargo test --locked --offline --test deployment` — unit/desktop contract,
  `--prepare-live` idempotent config/store initialization, and live
  prepare -> daemon start -> `--stop` lifecycle.
- `pacman -Qip` / `pacman -Qpl` — metadata, version, dependency list and file
  manifest validated.
- `pacman --root <tmp-root> -Udd` + `-Rdd` — package install and uninstall in a
  clean temporary root; installed binaries run and all files are removed.
- `systemd-analyze verify --root=<tmp-root> /etc/systemd/system/ghosts.service`
  (copied installed unit) — zero errors.
- `desktop-file-validate` — launcher valid.
- Two builds with the same `SOURCE_DATE_EPOCH` produce identical SHA-256
  package hashes.

Not performed in this environment: clean CachyOS chroot/AUR signing, publishing
a binary repository, or a real logged-in KDE Plasma user-session service
enable/start. Those remain external deployment steps; the unit/package contract
and local lifecycle are tested.
