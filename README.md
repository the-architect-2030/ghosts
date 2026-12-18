# ghosts

An independent pure-Rust I2P router and desktop client, incrementally aligned
with i2pd 2.61.0.

**Status: experimental implementation. No anonymity protection is active; do
not rely on Ghosts for anonymity. Public-network interoperability and Java I2P
comparison have not been validated.** The Linux x86_64 workspace has a live
daemon with NTCP2/SSU2 transports, NetDb, tunnel pools, destinations, streaming,
local client listeners, local loopback i2pd interop tests, a bounded Unix-socket
control API, and a separate Slint desktop client. See
[docs/PROGRESS.md](docs/PROGRESS.md) for the canonical ledger and
[docs/UI-ARCHITECTURE.md](docs/UI-ARCHITECTURE.md) for the desktop workstream.

## Install and run (Linux packages)

The Rust `xtask` builds native packages with the daemon, Slint UI, user
systemd unit, desktop launcher, icon and docs:

```text
rustup target list --installed  # linux x86_64, Rust 1.89+
cargo run --locked --offline -p xtask -- package-all
```

Formats produced under `target/package/`:

- CachyOS / Arch: `package-arch` -> `.pkg.tar.zst` (`sudo pacman -U FILE`)
- Debian / Ubuntu: `package-deb` -> `.deb` (`sudo apt install ./FILE`)
- Fedora / RHEL / openSUSE: `package-rpm` -> `.rpm` (`sudo dnf install ./FILE` or `zypper install ./FILE`)
- Any glibc x86_64 Linux: `package-tar` -> portable `.tar.gz`

```text
systemctl --user enable --now ghosts.service
ghosts-ui
```

On first start the packaged user service creates
`~/.config/ghosts/ghosts.conf` and `~/.local/share/ghosts/router` (private
identity store). The default service is unpublished/local-UI mode. Add
`--advertise PUBLIC_IP:4567` or `--geoip DIR` through
`systemctl --user edit ghosts.service` for public reachability or offline
country attribution. Packages are built against the host glibc; build on the
oldest supported distro/container for portability. See
[docs/PACKAGING.md](docs/PACKAGING.md).

A per-user XDG installation is also available without a package manager:

```text
./target/release/ghosts --install-user [--advertise PUBLIC_IP:4567] [--geoip DIR] [--no-enable]
```

The UI is a thin client over `$XDG_RUNTIME_DIR/ghosts/control.sock`. Closing or
crashing the UI never stops the daemon; closing the window hides it to the tray.
The daemon owns all identities, sockets, routing and timers. The UI can run
offline and shows an explicit disconnected state if the daemon is unavailable.

## Desktop client

The Slint client provides a dashboard with live peer/NetDb/tunnel/stream stats
and sparklines, country summary and connected-peer table from optional offline
MaxMind GeoLite2 CSV data, tunnel entry details and pool rebuild, destination
list/create/publish/withdraw/remove/import, local client service management
(SOCKS/HTTP/SAM/SAM-UDP/I2CP/TCP/UDP) with stop/start/update, validated config
editing, and level/search-filtered logs. Window visibility drives polling
backoff (5 s when hidden; 200 ms revisioned polling when visible) and bounded
exponential reconnect backoff.

Privacy: GeoIP is local-only and operator-supplied; no DNS or HTTP lookups are
made, and private/loopback/reserved destinations remain `Unknown`. A repeatable
headless UI data-path benchmark is available with
`ghosts-ui --benchmark [ITERATIONS]` (model/snapshot/filter timings and RSS).
Keyboard shortcuts: `Ctrl+1`–`Ctrl+7` switch pages, `Ctrl+R` reloads config
when live, and `Escape` closes confirmation dialogs. The tray menu can open
Dashboard, Network, Tunnels, Logs or Settings directly; `ghosts-ui --help`
lists launch options. List panes are selectable/copyable read-only text, with
a Logs **Copy logs** button. Info (`i`) buttons beside card headings and hover
tooltips on metrics, navigation and actions explain each control. Command
feedback appears in an auto-dismissing toast as well as the footer. Start the daemon with
`--certs DIR` to enable the Settings page's confirmed signed-SU3 reseed import.

## Build and test from source

From `ghosts/`, with Rust 1.89 or newer (edition 2024):

```text
cargo fmt --all -- --check
cargo test --locked --offline --workspace --all-targets
cargo test --locked --offline --workspace --doc
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo build --locked --offline --release --workspace
```

Opt-in local loopback reference tests (never public network):

```text
unshare -rn sh -c 'ip link set lo up; ip addr add 8.8.8.8/32 dev lo; GHOSTS_RUN_REFERENCE_TESTS=1 cargo test --locked --offline --test reference_i2pd'
GHOSTS_RUN_REFERENCE_TESTS=1 cargo test --locked --offline --test reseed_tls
```

Typical local daemon/UI development (the parent directory must not be group- or
world-writable; `/tmp` itself is rejected for store creation):

```text
mkdir -m 700 /tmp/ghosts-dev
cargo run --offline -- --daemon-init-live /tmp/ghosts-dev/live --listen 127.0.0.1:14567 --advertise 8.8.8.8:4567 --dial-peers 0
cargo run --offline -p ghosts-ui
cargo run --offline -- --stop
```

## Documentation book

The project documentation is configured as an mdBook source tree using
`docs/` directly:

```text
mdbook serve . --open
# or
mdbook build .
```

Install `mdbook` separately (for example `cargo install mdbook` or your
distribution package) if it is not already available. The generated `book/`
directory is ignored by Git. The book starts at `docs/introduction.md` and
includes the I2P/architecture guide along with all existing module and design
documents.

## Project boundaries

- Linux modern I2P scope; application code is pure Rust with no project-authored
  `unsafe`, C/C++/FFI, native TLS, or assembly backends. Retired modules (PQ,
  GOST, BOB, web console/i18n, torrents) stay removed.
- Ordinary tests are offline. Public-network testing requires explicit user
  authorization.
- Implementation-complete means documented tests pass; independent human
  review is not a gate per project instructions. Remaining module status is
  tracked honestly in [docs/PROGRESS.md](docs/PROGRESS.md) and
  [docs/MODULES.md](docs/MODULES.md).
- Reference baseline: i2pd 2.61.0, commit
  `95ef8d1692f9c95b12757ba9851d955ec6689755`. See
  [NOTICE.md](NOTICE.md) for licensing, attribution and upstream policy.

## Documentation

1. [Progress ledger](docs/PROGRESS.md): current state, evidence and next work.
2. [Desktop architecture](docs/UI-ARCHITECTURE.md): UI-01–UI-07 workstream.
3. [Packaging](docs/PACKAGING.md): CachyOS/Arch package and installer details.
4. [Complete rewrite plan](docs/PLAN.md) and [49-module backlog](docs/MODULES.md).
5. [Pure-Rust rules](docs/PURE_RUST.md) and
   [dependency review](docs/DEPENDENCIES.md).
6. [Live runtime](docs/LIVE-RUNTIME.md): daemon/control/service details.
