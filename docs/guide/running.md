# Running Ghosts-I2P

The daemon is invoked explicitly; it does not auto-start by itself. Use
`--daemon-init-live` for a new store and `--daemon-live` for subsequent runs.

## Local development run

This runs a private store under a private parent directory, listens on loopback,
and advertises a synthetic public address for loopback testing. `--dial-peers 0`
prevents outgoing peer attempts.

```bash
cd ~/Projects/i2pd/ghosts-i2p
install -d -m 700 /tmp/ghosts-i2p-dev
cat > /tmp/ghosts-i2p-dev/offline.conf <<'EOF'
reseed.urls=
reseed.yggurls=
http.enabled=false
httpproxy.enabled=false
socksproxy.enabled=false
sam.enabled=false
ssu2.enabled=false
upnp.enabled=false
addressbook.defaulturl=
addressbook.subscriptions=
EOF

./target/release/ghosts-i2p --daemon-init-live /tmp/ghosts-i2p-dev/live \
  --listen 127.0.0.1:14567 \
  --advertise 8.8.8.8:4567 \
  --dial-peers 0 \
  --config /tmp/ghosts-i2p-dev/offline.conf
```

The process runs in the foreground on the `mio` event loop. On subsequent runs,
use the existing store:

```bash
./target/release/ghosts-i2p --daemon-live /tmp/ghosts-i2p-dev/live \
  --listen 127.0.0.1:14567 \
  --advertise 8.8.8.8:4567 \
  --dial-peers 0 \
  --config /tmp/ghosts-i2p-dev/offline.conf
```

From another terminal:

```bash
./target/release/ghosts-i2p --status
./target/release/ghosts-i2p --stop
```

`Ctrl+C` also stops a foreground run. The control socket is
`$XDG_RUNTIME_DIR/ghosts-i2p/control.sock` (set `XDG_RUNTIME_DIR` consistently when
using status/stop or the UI). With `unix.handle_sigtstp=true` in the main
config, `SIGTSTP` suspends router transports (closing peer connections and
resetting tunnel pools) and `SIGCONT` resumes them while keeping the control
socket and local listeners bound; the default `false` keeps normal OS signal
behavior.

## Desktop client

Launch the separate Slint client in another terminal:

```bash
cargo run --offline -p ghosts-i2p-ui
```

Closing the window hides it to the tray; exiting or crashing the UI leaves the
daemon running. `ghosts-i2p-ui --minimized` starts hidden to tray and
`ghosts-i2p-ui --socket PATH` selects a control socket.

## Optional SSU2 and client listeners

Enable SSU2 UDP with `--ssu2-listen ADDR` and optionally advertise it with
`--ssu2-advertise ADDR`, or via the corresponding `ssu2.*` configuration keys
(`ssu2.enabled`, `ssu2.port`, `ssu2.published`, MTU/firewalled options). Local
client interfaces are opt-in:

```text
--socks 127.0.0.1:4447 --http 127.0.0.1:4444
--sam 127.0.0.1:7656 --sam-udp 127.0.0.1:7657
--i2cp 127.0.0.1:7654
--udp-forwarder LISTEN,DESTINATION,PORT
```

Use `--clients-config FILE` for structured client/forwarder declarations and
`--hosts FILE` for local `.i2p` address-book entries. Main-config options can
also select proxy destination keys/policies (`httpproxy.*`, `socksproxy.*`,
`shareddest.*`), SOCKS outproxy (`socksproxy.outproxy*`) and bounded I2P
address-book subscriptions (`addressbook.defaulturl`,
`addressbook.subscriptions`).

## Bootstrap and public-network mode

A new store has no NetDb. Like i2pd, Ghosts-I2P now uses built-in defaults
automatically: the 19 i2pd HTTPS reseed mirror URLs (appending
`i2pseeds.su3` to mirror bases) and the 19 i2pd SU3 signer certificates bundled
from upstream `contrib/certificates/reseed`. No reseed flags are required:

```bash
./target/release/ghosts-i2p --daemon-live /abs/store \
  --listen 0.0.0.0:4567 --advertise PUBLIC_IP:4567 \
  --ssu2-listen 0.0.0.0:4568 --ssu2-advertise PUBLIC_IP:4568 \
  --dial-peers 16
```

For an explicit local archive or custom mirror list, pass `--reseed
/path/to/i2pseeds.su3` or `--reseed-url https://mirror.example/`. `--certs
/path/to/certs` or `certsdir=DIR` overrides bundled trust; `reseed.urls=` or
`reseed.file=`/`reseed.zipfile=` in the config file select manual modes. If all
URL reseed attempts fail, the daemon logs a warning and continues with its local
NetDb/UI.

Defaults follow i2pd: HTTP/SOCKS proxies, web console (`127.0.0.1:7070`), SAM
(`127.0.0.1:7656`), NTCP2 and SSU2 are enabled, with UPnP discovery/mapping
enabled by default on Linux and a NAT-PMP default-gateway fallback. When a
gateway is available the daemon maps both TCP and UDP listeners and publishes
the discovered public IPv4 for NTCP2 and SSU2 automatically, refreshing the
RouterInfo when the address changes; no manual `--advertise`/certificate/reseed
setup is required. Without a gateway, startup logs a warning and continues
unpublished/local, or set `--advertise`/`host=` through the config file or the
Settings UI. Disable default local services in the config file if they conflict
with ports already in use. Public-network interoperability and real reseed
validation remain external gates; Ghosts-I2P does not claim production anonymity. An opt-in
`tests/public_interop.rs` probe can resume a preseeded live store to test public
peer/tunnel setup, local LeaseSet floodfill publication, optional remote
floodfill verification and fresh ratchet/streaming HTTP to a `.b32.i2p` or
hosts-file target such as `stats.i2p`; see the building and testing guide for
its environment variables.
