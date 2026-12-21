# Troubleshooting

## `storage error: InsecurePermissions`

Ghosts-I2P requires the parent directory of a new store to be private: it must not
be group- or world-writable. `/tmp` has mode `1777`, so this fails by design:

```bash
ghosts-i2p --daemon-init-live /tmp/ghosts-i2p-live ...
# ghosts-i2p: storage error: InsecurePermissions
```

Use a private parent directory:

```bash
install -d -m 700 /tmp/ghosts-i2p-dev
./target/release/ghosts-i2p --daemon-init-live /tmp/ghosts-i2p-dev/live ...
```

The target `live` directory is created with mode `0700`; do not pre-create it
yourself and do not loosen permissions with `chmod 777`. For permanent use,
choose a directory under your home such as
`~/.local/share/ghosts-i2p/router`.

## `directory is in use` or lock errors

A store is locked for the lifetime of one daemon. Stop the running process
(`ghosts-i2p --stop` or the systemd user unit) before starting another daemon on the
same store. Do not delete `.ghosts-i2p-lock` while a process is running.

## UI shows disconnected state

- Confirm the daemon is running: `ghosts-i2p --status` from the same binary
  location/mode.
- Development binaries under `target/` use
  `$XDG_RUNTIME_DIR/ghosts-i2p/control.sock` when opted into persistent XDG
  paths, otherwise `/tmp/ghosts-i2p-dev-<uid>/run/ghosts-i2p/control.sock`;
  installed package binaries always use
  `$XDG_RUNTIME_DIR/ghosts-i2p/control.sock`. Set `GHOSTS_I2P_DEV_ROOT` or
  `GHOSTS_I2P_CONTROL_SOCKET` consistently when overriding those bases.
- Pass `--socket PATH` to `ghosts-i2p-ui` if using a non-standard socket.
- A stale `control.sock` left by an unclean exit (`Ctrl+C`/kill) is removed
  automatically on the next daemon start; a socket with a live listener still
  fails with `AddrInUse` so two daemons do not silently steal the control path.
- Check the daemon log tail in the UI Logs page or `LogsTail` control method.
  The UI reconnects with bounded backoff; it does not start the daemon itself.

## No peers or lookups do nothing

- A fresh store has an empty NetDb and needs a verified SU3 reseed file/URL or
  imported RouterInfo records for controlled tests.
- `--dial-peers 0` disables outbound dialing; the default is 32 with a
  maximum of 64. Ghosts-I2P also runs periodic exploratory NetDb lookups and
  queues discovered router hashes for background RouterInfo fetches, so NetDb
  grows beyond the initial reseed set when connected peers/floodfills respond.
- If `Peers` remains at the dial limit, raise `--dial-peers`; if `NetDbRouters`
  is not growing, check that at least one connected peer answers lookup
  requests and that the exploratory outbound tunnel pool is active.
- With `trust.enabled=true`, only listed `trust.routers` may connect, receive
  direct sends or be used as tunnel candidates. Check canonical Base64 hashes
  and restart after changing trust policy.
- Hidden mode (`trust.hidden=true`) suppresses publication/lookup stores by
  design; trusted peers can still connect through authenticated handshakes.

## Config validation fails

Retired or unsupported options fail closed rather than being ignored; all 193
catalog names are classified (177 supported, 0 deferred, 16 rejected aliases).
Run `ghosts-i2p --check-config < FILE` and compare against [M04](../M04.md). Check
that changing restart-required fields is followed by a restart, and that
fail-closed security/runtime settings are not requested: `reseed.verify=false`,
`meshnets.yggdrasil=true`, empty trust lists,
hidden mode without trust or invalid tunnel limits. Nonempty `family` or
`trust.family` requires matching P-256 certificate/key files in the i2pd
`family/` directory layout; missing, malformed, duplicate or mismatched family
material fails startup rather than silently omitting trust. `ssu2.proxy` only accepts
unauthenticated `socks://`/`socks5://` URLs and relays over SOCKS5 UDP
ASSOCIATE.

## Local/private router endpoints are rejected

Remote and local RouterInfo endpoints reject loopback/private/link-local/
documentation addresses by default (`reservedrange=true`). For controlled local
or private-network tests, set `reservedrange=false` and restart; this policy
applies to local record construction, NetDB admission/cache restore,
NTCP2/SSU2 handshakes and live dialing. Unspecified, broadcast and multicast
addresses remain rejected.

## SIGTSTP suspends the router or does nothing

With `unix.handle_sigtstp=true`, `SIGTSTP` disconnects peer transports and logs
`network suspended (SIGTSTP)`, while `SIGCONT` restores pools and auto-dials
known peers. The control socket and local listeners stay bound. With the default
`false`, Ghosts-I2P leaves normal OS signal behavior unchanged and does not trap
`SIGTSTP`/`SIGCONT`.

## SOCKS outproxy connections fail

Clearnet SOCKS requests are rejected by default. To route them through a local
upstream SOCKS5 proxy, set `socksproxy.outproxy.enabled=true`,
`socksproxy.outproxy=HOST`, and `socksproxy.outproxyport=PORT` (defaults
`127.0.0.1`/9050); the daemon resolves/reaches that local proxy when the SOCKS
listener starts. `.i2p`/`.b32.i2p` destinations continue direct routing.
Upstream auth/command/address failures are returned as bounded SOCKS failure
replies and close the client connection after the response is flushed.

## Address-book subscriptions do not update

Check that the URL uses `http://` with an `.i2p` host, no credentials/query/
fragment, and is listed in `addressbook.defaulturl` or
`addressbook.subscriptions` with `addressbook.enabled=true`. The daemon needs a
usable local destination, connected peers, and a resolved/known remote LeaseSet
for the subscription host; failures retry after 5 minutes and time out after
60 seconds. A 304 response is treated as a no-update refresh, and malformed,
oversized or conflicting hosts text is rejected transactionally.

## Reseed fails

Online reseed uses the built-in i2pd HTTPS mirror defaults and bundled 19 SU3
signer certificates automatically, with pure-Rust rustls verifying certificate
chains. `--certs DIR` or `certsdir=DIR` overrides that trust set; HTTP URLs and
unsupported TLS cipher suites/curves fail closed. If all configured mirrors
fail, startup logs a warning and continues with the local NetDb. For offline
testing use a signed local archive with `--reseed FILE` or clear
`reseed.urls=`/`reseed.yggurls=`. Check file permissions and that the archive
signature/signer CN is trusted when supplying custom material.

## Port bind failures or public reachability

The default NTCP2/SSU2 port is `51777`; local services default to HTTP proxy
`14444`, SOCKS `14447`, web console `17070` (disabled by default), SAM `17656`
(disabled by default), and I2CP `17654` (disabled by default), chosen to avoid
i2pd's customary ports. Override ports or enable/disable listeners in config if
they still conflict with another service. The dev tree prints timestamped logs
to stdout at default `loglevel=info`. UPnP mapping is disabled by default; set
`upnp.enabled=true` to try UPnP/NAT-PMP mapping and auto-publish a public
external IPv4 for NTCP2 and SSU2. Otherwise forward TCP/UDP ports at the
firewall/NAT and advertise the reachable address via `--advertise`/`host=` or the
Settings UI (`Nat`, `UpnpEnabled`, `Host`, `Ntcp2*`, `Ssu2*`).
Loopback/private addresses are not published as public transport addresses
under the default `reservedrange=true` policy unless auto-mapped.

## Package or UI issues

Packages are generated explicitly with `xtask`; normal workspace builds do not
touch `target/package/`. glibc packages (Arch/Debian/RPM/tarball) carry a
detected `libc6`/`glibc` minimum requirement, so a package built against a newer
glibc can refuse to install on older systems; rebuild with an older sysroot if
needed. musl/Alpine packages are self-contained static binaries (tar/APK) but
still declare desktop runtime libraries for the Slint UI's runtime loading;
unsigned local APKs require `apk add --allow-untrusted FILE`. If a UI package
fails to start, check that the common desktop runtime libraries (fontconfig,
X11/Wayland, GL) are present for your distribution and run `ghosts-i2p-ui --help`
or `ghosts-i2p-ui --version` from a terminal. The UI benchmark mode
(`ghosts-i2p-ui --benchmark`) works without a display for model-path checks.
