# Running Ghosts-I2P

The daemon is invoked explicitly; it does not auto-start by itself. Running
`ghosts-i2p` with no arguments starts the live router against the real I2P
network; explicit store/config options remain available for testing.

## Development run (real I2P network)

Development binaries under `target/` use persistent XDG paths when any
`ghosts-i2p` directory already exists under `~/.config`, `~/.local/share` or
`~/.local/state` (for example `~/.config/ghosts-i2p`), so creating that directory
opts development runs into durable configuration, identity and UI preferences.
Otherwise they use the private temporary tree `/tmp/ghosts-i2p-dev-<uid>/` for
config, router store, UI state and control socket; nothing is written under
your home XDG directories and `/tmp` is cleared on reboot.

```bash
cd ~/Projects/i2pd/ghosts-i2p
./target/release/ghosts-i2p
```

On first start the daemon creates the default config/identity store, imports a
signed SU3 reseed archive from the built-in HTTPS mirrors, connects to live I2P
peers over NTCP2/SSU2, builds inbound/outbound tunnels, subscribes to the
address book, and prints timestamped `info`/`warn` logs to stdout. Defaults use
ports chosen not to collide with i2pd/other routers:

```text
NTCP2 TCP + SSU2 UDP  0.0.0.0:51777
HTTP proxy            127.0.0.1:14444
SOCKS proxy           127.0.0.1:14447
Web console (disabled) 127.0.0.1:17070
SAM (disabled)        127.0.0.1:17656
I2CP (disabled)       127.0.0.1:17654
I2PControl (disabled) 127.0.0.1:17650
```

UPnP/NAT-PMP mapping and automatic public endpoint publication are disabled by
default; enable `upnp.enabled=true` (with `nat=true`) or pass explicit
`--nat-pmp`/`--advertise`/`host=` when you want inbound reachability. Without
them the router still dials outbound peers and builds tunnels. Use `Ctrl+C` to
stop a foreground run.

From another terminal (also launched from `target/release/`, so it resolves the
same control socket and UI state):

```bash
./target/release/ghosts-i2p --stop
./target/release/ghosts-i2p --status
./target/release/ghosts-i2p-ui
```

In temporary development mode the control socket is
`/tmp/ghosts-i2p-dev-<uid>/run/ghosts-i2p/control.sock`; in persistent XDG mode
and for installed package binaries it is
`$XDG_RUNTIME_DIR/ghosts-i2p/control.sock`. Set `GHOSTS_I2P_DEV_ROOT=/absolute/dir`
to force another development root, or `GHOSTS_I2P_CONTROL_SOCKET` to override
the socket base. Explicit `--config`, `--listen`, `--advertise`, `--dial-peers`
(default 32, maximum 64) or `DIR` arguments remain available for isolated
testing when needed (for example loopback tests with `--dial-peers 0`).
Ghosts-I2P also periodically sends exploratory NetDb lookups to connected
floodfill peers and fetches RouterInfos for discovered router hashes, so the
known-router count grows after bootstrap; `Peers` shows active NTCP2/SSU2
sessions while `NetDbRouters` shows stored RouterInfos. With
`unix.handle_sigtstp=true` in the main config, `SIGTSTP` suspends router
transports (closing peer connections and resetting tunnel pools) and `SIGCONT`
resumes them while keeping the control socket and local listeners bound; the
default `false` keeps normal OS signal behavior.

## Desktop client

Launch the separate Slint client in another terminal:

```bash
cargo run --offline -p ghosts-i2p-ui
```

Closing the window hides it to the tray; exiting or crashing the UI leaves the
daemon running. `ghosts-i2p-ui --minimized` starts hidden to tray and
`ghosts-i2p-ui --socket PATH` selects a control socket. The Settings page
provides Appearance & display controls for text scale (100%, 115%, 130%) and
live refresh interval (0.5–10 s); both are saved privately in
`$XDG_STATE_HOME/ghosts-i2p/ui-preferences.conf` (or the development state
root). Settings opens on a section index; each section opens in its own page
with a plain-language description and a collapsible Read more panel for technical
details.

## Optional SSU2 and client listeners

SSU2 UDP, HTTP/SOCKS proxies and NTCP2 are enabled by default on the Ghosts-I2P
ports listed above. The web console, SAM and I2CP are disabled by default, and
UPnP/NAT-PMP mapping is opt-in (`upnp.enabled=true` or explicit `--nat-pmp`).
Override or enable additional listeners with CLI flags or the corresponding
configuration keys:

```text
--socks 127.0.0.1:14447 --http 127.0.0.1:14444
--sam 127.0.0.1:17656 --sam-udp 127.0.0.1:17657
--i2cp 127.0.0.1:17654
--udp-forwarder LISTEN,DESTINATION,PORT
```

Use `--clients-config FILE` for structured client/forwarder declarations and
`--hosts FILE` for local `.i2p` address-book entries. Main-config options can
also select proxy destination keys/policies (`httpproxy.*`, `socksproxy.*`,
`shareddest.*`), SOCKS outproxy (`socksproxy.outproxy*`) and bounded I2P
address-book subscriptions (`addressbook.defaulturl`,
`addressbook.subscriptions`).

## Bootstrap and public-network mode

A new store has no NetDb. Ghosts-I2P uses built-in defaults automatically:
19 HTTPS reseed mirror URLs ordered with reachable mirrors first (appending
`i2pseeds.su3` to mirror bases) and the 19 i2pd SU3 signer certificates bundled
from upstream `contrib/certificates/reseed`. No reseed flags are required; the
default no-argument invocation above performs this bootstrap automatically:

```bash
./target/release/ghosts-i2p
# or installed package binary after enabling the user service:
systemctl --user start ghosts-i2p.service
```

To choose explicit live endpoints/store, pass them directly:

```bash
./target/release/ghosts-i2p --daemon-live /abs/store \
  --listen 0.0.0.0:51777 --advertise PUBLIC_IP:51777 \
  --ssu2-listen 0.0.0.0:51777 --ssu2-advertise PUBLIC_IP:51777 \
  --dial-peers 16
```

For an explicit local archive or custom mirror list, pass `--reseed
/path/to/i2pseeds.su3` or `--reseed-url https://mirror.example/`. `--certs
/path/to/certs` or `certsdir=DIR` overrides bundled trust; `reseed.urls=` or
`reseed.file=`/`reseed.zipfile=` in the config file select manual modes. If all
URL reseed attempts fail, the daemon logs a warning and continues with its local
NetDb/UI.

Ghosts-I2P defaults keep i2pd-compatible keys while using non-conflicting local
ports: HTTP proxy `14444`, SOCKS `14447`, web console `17070`, SAM `17656`, I2CP
`17654`, NTCP2/SSU2 `51777`. Default log level is `info` written to stdout. The
web console, SAM and UPnP are disabled by default. Enable `upnp.enabled=true`
(with `nat=true`) to try UPnP discovery/mapping with NAT-PMP default-gateway
fallback; when a gateway is available the daemon maps both TCP and UDP listeners
and publishes the discovered public IPv4 for NTCP2 and SSU2 automatically. Without
UPnP or an explicit `--advertise`/`host=`, the router starts unpublished/local and
still connects outbound, or set `--advertise`/`host=` through the config file or
Settings UI for manual reachability. Disable default local services in the config file if they conflict
with ports already in use. Public-network interoperability and real reseed
validation remain external gates; Ghosts-I2P does not claim production anonymity. An opt-in
`tests/public_interop.rs` probe can resume a preseeded live store to test public
peer/tunnel setup, local LeaseSet floodfill publication, optional remote
floodfill verification and fresh ratchet/streaming HTTP to a `.b32.i2p` or
hosts-file target such as `stats.i2p`; see the building and testing guide for
its environment variables.
