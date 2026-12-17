# CachyOS / Arch packaging plan

Ghosts targets CachyOS (Arch-based) with one user-facing package that installs
the daemon, Slint UI and desktop integration. The package is intentionally thin:
all router logic stays in the daemon, and the UI talks only to the local Unix
socket.

## Package contents (target)

- `/usr/bin/ghosts` — daemon/CLI binary (live router, control API, reseed).
- `/usr/bin/ghosts-ui` — Slint desktop client (`--minimized` supported).
- `/usr/lib/systemd/user/ghosts.service` — user service with
  `Restart=on-failure`, `RestartSec=2`, `ExecStart=/usr/bin/ghosts ...` and
  graceful `ExecStop=/usr/bin/ghosts --stop`.
- `/usr/share/applications/ghosts-ui.desktop` — menu launcher.
- `/usr/share/icons/hicolor/.../apps/ghosts.png` — installed from
  `ui/tray-icon.png`.
- `/usr/share/doc/ghosts/` — README, license/NOTICE and packaging notes.
- Optional user data (never packaged): `~/.local/share/ghosts/geoip/` for an
  operator-supplied MaxMind GeoLite2 Country CSV directory. No GeoIP database
  is bundled or downloaded by Ghosts (license/privacy/offline rules).

## Install path for users

1. **Package install (target):** `pacman -S ghosts` (CachyOS/AUR once published)
   installs the binaries, user unit and desktop entries.
2. **Current user-level installer:** `ghosts --install-user` (implemented)
   writes all per-user XDG files from the running binary:
   - `~/.config/ghosts/ghosts.conf` (kept if already present),
   - `~/.local/share/ghosts/router` locked identity store (initialized once),
   - `~/.config/systemd/user/ghosts.service` with absolute ExecStart/ExecStop
     paths and Restart=on-failure,
   - `~/.local/share/applications/ghosts-ui.desktop` and
     `~/.config/autostart/ghosts-ui.desktop`,
   - `~/.local/share/icons/hicolor/128x128/apps/ghosts.png` embedded from the UI
     icon,
   - optionally runs `systemctl --user daemon-reload` and
     `enable --now ghosts.service` (use `--no-enable` to skip).
   Options: `--listen ADDR`, `--advertise ADDR`, `--geoip DIR`, `--no-enable`.
   Without `--advertise` the installed router starts unpublished (UI/local use).
   Re-running keeps the existing config and identity store.
3. `ghosts-ui` starts from the application menu, tray, or KDE Autostart and
   reconnects automatically; closing it leaves the daemon running.
4. Optional: place GeoLite2 Country CSV files in `~/.local/share/ghosts/geoip`
   and run `ghosts --install-user --geoip ~/.local/share/ghosts/geoip ...` (or
   add `--geoip` to the unit) so the daemon loads them.

## Current state

- Built binaries: `target/release/ghosts` and `target/release/ghosts-ui`.
- Templates: `contrib/ghosts.service`, `contrib/ghosts-ui.desktop`,
  `ui/tray-icon.png`.
- Lifecycle validation: local test runs init-live -> `--restart` exit 75 ->
  resume -> `--stop` exit 0 with socket cleanup; unit/desktop field contract is
  tested in `tests/deployment.rs`.
- Implemented: `ghosts --install-user` writes XDG config/store/unit/launcher/
  autostart/icon, initializes the router store idempotently, and can enable
  systemd --user; tested in `tests/deployment.rs`.
- Remaining packaging work: Arch `PKGBUILD`/package manifest, package build in
  a clean Arch/CachyOS container, uninstaller flow, and documenting pacman
  install/update. The installed unit still needs a one-time `--advertise`
  address decision; package post-install guidance should explain this.
