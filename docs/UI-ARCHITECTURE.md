# Ghosts Linux desktop architecture (daemon + Slint UI)

**Decision (2026-12-16, user request):** implement Ghosts as a **headless Linux
daemon plus a separate Slint UI client**, not as a single GUI-owned router.
This is a root integration/product deliverable (M50 + Rust embedding), not one
of the retired web-console/i18n module IDs. The Slint dashboard must remain a
thin client; router state, keys, networking and timers stay in the daemon.

## Process layout

```text
ghosts daemon   headless router process (systemd --user service)
  - M20 router identity/context, M07 runtime/reactor, core subsystems
  - owns config, keys, NetDb, transports, tunnels, client services
  - local Unix-socket JSON-RPC control server (M52 engine)
  - no GUI dependency and no windowing/event-loop coupling

ghosts-ui      Slint desktop application
  - dashboard/settings/tray; connects to the daemon
  - reconnect/retry loop; closing window hides to tray
  - never owns router keys or networking state
```

Both can be subcommands of one Rust workspace/binary:
`ghosts daemon`, `ghosts ui`, `ghosts ui --minimized`. Shared logic lives in
libraries; low-level crates must not depend on Slint or the root daemon.

## Local control API

- Unix domain socket: `$XDG_RUNTIME_DIR/ghosts/control.sock` (fallback
  `/run/user/<uid>/ghosts/control.sock`), created with directory `0700` and
  socket `0600`; same-user only by default, no TCP listener.
- Line-delimited/HTTP-free JSON-RPC reusing the bounded M52 `control` engine:
  `Authenticate` (or same-UID trust plus optional password), `Echo`, `RouterInfo`,
  status/lifecycle/config methods. Reject oversized/malformed requests and
  cap concurrent connections.
- Daemon pushes state updates by polling or an incremental event stream; UI
  reconnects with bounded backoff if the daemon is not ready.
- Shutdown/restart requests are explicit and authenticated; UI disconnect never
  stops the daemon.

## KDE autostart / lifecycle

1. **Daemon:** `systemd --user` service (`ghosts.service`), enabled with
   `systemctl --user enable --now ghosts.service`, restart-on-failure,
   graceful stop. It starts at login independent of the UI.
2. **UI:** add `ghosts-ui --minimized` to KDE **System Settings → Startup and
   Shutdown → Autostart** (or `~/.config/autostart/ghosts-ui.desktop`).
3. **Tray:** UI starts hidden/minimized with a status tray icon; clicking opens
   the Slint window, closing hides again. KDE tray integration uses a Rust
   StatusNotifier/D-Bus helper (for example a `ksni`-style crate) subject to the
   usual `docs/PURE_RUST.md` dependency review. Slint itself does not guarantee
   a tray icon API; keep tray support isolated behind a small trait so UI core
   works without it initially.
4. If the daemon is unavailable, the UI shows an explicit disconnected state and
   retries; it must not silently spawn a second identity/router instance.

## Implementation order

1. Make the root daemon long-running on Linux: config validation, identity
   initialize/resume, M07 runtime loop, controlled shutdown, duplicate-instance
   lock (already held by M05 `DataDir`), and Unix-socket M52 control server.
2. Add a small client module for the UI: status/config commands, reconnection,
   bounded timeouts, no router logic.
3. Add the Slint UI binary/crate using the daemon client; start with a status
   dashboard (network/version/uptime/bytes), then start/stop/config views.
4. Add KDE tray integration and `--minimized` behavior.
5. Ship Linux `systemd --user` unit and `.desktop` autostart, with documented
   install/enable steps and tests for connect/retry/disconnect/teardown.

Implemented: Overview dashboard, Commands tab with live daemon controls
(service/forwarder/SSU2/address-book status and explicit shutdown request),
tray/menu and `--minimized`; the daemon remains the sole owner of router state.
Config editing/reload controls and installer validation remain future work.

## Constraints

- Linux only; pure Rust project code; no `unsafe`; no C/C++/Python/shell/JS
  implementation. Slint and any tray/D-Bus crates require dependency/backend
  review in `PURE_RUST.md` and `Cargo.lock` update offline.
- Existing standalone `ui/dashboard.slint` + `--snapshot-offline` viewer remains
  available for offline viewing until the embedded client UI replaces it.
- UI crash/close must never kill the router; daemon graceful shutdown is
  explicit; no callbacks after teardown; secrets never sent to the UI except
  explicit redacted status.

## systemd unit template

```ini
[Unit]
Description=Ghosts I2P router daemon
After=network.target

[Service]
ExecStart=%h/.local/bin/ghosts --daemon-offline %h/.ghosts
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
```

The daemon holds the M05 store lock (duplicate instance rejected), serves the
`0600` control socket under `$XDG_RUNTIME_DIR/ghosts/control.sock`, and stops on
an authenticated/local `RouterManager` Shutdown request. KDE Autostart should
launch only the Slint UI (`ghosts-ui --minimized`), which retries connecting if
the daemon is not ready yet.
