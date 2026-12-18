# Troubleshooting

## `storage error: InsecurePermissions`

Ghosts requires the parent directory of a new store to be private: it must not
be group- or world-writable. `/tmp` has mode `1777`, so this fails by design:

```bash
ghosts --daemon-init-live /tmp/ghosts-live ...
# ghosts: storage error: InsecurePermissions
```

Use a private parent directory:

```bash
install -d -m 700 /tmp/ghosts-dev
./target/release/ghosts --daemon-init-live /tmp/ghosts-dev/live ...
```

The target `live` directory is created with mode `0700`; do not pre-create it
yourself and do not loosen permissions with `chmod 777`. For permanent use,
choose a directory under your home such as
`~/.local/share/ghosts/router`.

## `directory is in use` or lock errors

A store is locked for the lifetime of one daemon. Stop the running process
(`ghosts --stop` or the systemd user unit) before starting another daemon on the
same store. Do not delete `.ghosts-lock` while a process is running.

## UI shows disconnected state

- Confirm the daemon is running: `ghosts --status`.
- Ensure `XDG_RUNTIME_DIR` matches between daemon and UI; the default socket is
  `$XDG_RUNTIME_DIR/ghosts/control.sock`.
- Pass `--socket PATH` to `ghosts-ui` if using a non-standard socket.
- Check the daemon log tail in the UI Logs page or `LogsTail` control method.
  The UI reconnects with bounded backoff; it does not start the daemon itself.

## No peers or lookups do nothing

- A fresh store has an empty NetDb and needs a verified SU3 reseed file/URL or
  imported RouterInfo records for controlled tests.
- `--dial-peers 0` disables outbound dialing; use a positive value when peers
  are known.
- With `trust.enabled=true`, only listed `trust.routers` may connect, receive
  direct sends or be used as tunnel candidates. Check canonical Base64 hashes
  and restart after changing trust policy.
- Hidden mode (`trust.hidden=true`) suppresses publication/lookup stores by
  design; trusted peers can still connect through authenticated handshakes.

## Config validation fails

Unsupported or retired options fail closed rather than being ignored. Run
`ghosts --check-config < FILE` and compare against the supported subset in
[M04](../M04.md). Check that changing restart-required fields is followed by a
restart, and that `reseed.verify=false`, empty trust lists, hidden mode without
trust and invalid tunnel limits are not used.

## Reseed fails

Online reseed requires an HTTPS URL, verified certificate chains and trusted
SU3 signer certificates passed with `--certs DIR`. HTTP URLs and unsupported TLS cipher suites/curves
fail closed. For offline testing use a signed local archive with `--reseed FILE`.
Check file permissions and that the archive signature/signer CN is trusted.

## Port bind failures or public reachability

The default port is `4567`; use a non-privileged loopback port for local
development (for example `14567`). For public operation, forward TCP/UDP ports
at the firewall/NAT and advertise the reachable address. `--advertise` is
required on first initialization; loopback/private addresses are not published
as public transport addresses.

## Package or UI issues

Packages are generated explicitly with `xtask`; normal workspace builds do not
touch `target/package/`. If a UI package fails to start, check that its shared
Slint/desktop runtime dependencies are present for your distribution and run
`ghosts-ui --help` or `ghosts-ui --version` from a terminal. The UI benchmark
mode (`ghosts-ui --benchmark`) works without a display for model-path checks.
