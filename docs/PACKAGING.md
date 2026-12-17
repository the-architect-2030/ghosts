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

## Planned install path for users

1. `pacman -S ghosts` (or the CachyOS/AUR package once published) installs the
   binaries, user unit and desktop entries.
2. A Rust `ghosts install-user` helper (planned; replaces manual steps) will:
   - create `~/.config/ghosts/ghosts.conf` from a documented minimal template,
   - copy/enable the user unit (`systemctl --user daemon-reload`,
     `enable --now ghosts.service`),
   - install/enable the UI autostart entry,
   - print the one-time `ghosts --daemon-init-live` / config instructions.
3. `ghosts-ui` starts from the application menu, tray, or KDE Autostart and
   reconnects automatically; closing it leaves the daemon running.
4. Optional: place GeoLite2 Country CSV files in `~/.local/share/ghosts/geoip`
   and start/reload the daemon with `--geoip` pointing at that directory.

## Current state

- Built binaries: `target/release/ghosts` and `target/release/ghosts-ui`.
- Templates: `contrib/ghosts.service`, `contrib/ghosts-ui.desktop`,
  `ui/tray-icon.png`.
- Lifecycle validation: local test runs init-live -> `--restart` exit 75 ->
  resume -> `--stop` exit 0 with socket cleanup; unit/desktop field contract is
  tested in `tests/deployment.rs`.
- Remaining packaging work: user config/data path standardization and
  `ghosts install-user`, Arch `PKGBUILD` (or generated packaging manifest),
  icon install path, package build in a clean Arch/CachyOS container, then
  document `pacman` install and update/uninstall flows.
