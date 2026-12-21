# Desktop UI: keeping the router independent

## The problem

Operators want a graphical way to monitor peers, tunnels, destinations,
services, settings and logs. But the GUI is the most likely process to be
closed accidentally, restarted during a display/session change, or crash. It
also should not block on network I/O, leak secrets into logs/widgets, or require
extra runtime privileges.

The router must therefore function headlessly and the desktop client must be a
**thin, disconnect-tolerant view/control process**.

## How Ghosts-I2P solves it

### Separate process and bounded client

`crates/ghosts-i2p-ui` is a Slint 1.19.1 application; it owns no router identity,
network socket, tunnel or timer. `ghosts-i2p-client::daemon_client` implements a
bounded Unix-socket JSON-RPC client. The UI:

- connects to `$XDG_RUNTIME_DIR/ghosts-i2p/control.sock` or `--socket PATH`,
- polls `StateSnapshot`/logs on a background thread and updates the UI thread,
- shows an explicit disconnected state and retries with bounded exponential
  backoff instead of exiting or spawning a daemon,
- starts minimized to tray with `--minimized`, and closing the window hides to
  the tray rather than stopping the router,
- toggles the window on tray-icon left-click (show/restore when hidden or
  minimized, hide when visible), starts maximized with no saved state, and
  remembers its normal logical size/maximized state under XDG state.

### Seven operational pages

1. **Dashboard:** peer/NetDb/tunnel/stream counters, sparklines, country summary
   bars and status cards from redacted snapshots.
2. **Network:** connected peer table with filtering, peer details and
   connect/disconnect/lookup actions.
3. **Tunnels:** inbound/outbound tunnel details (hops, age, IDs, state) and
   pool rebuild action.
4. **Destinations:** local destination list plus create/import,
   publish/withdraw and remove actions with confirmations.
5. **Services:** SOCKS/HTTP/SAM/SAM-UDP/I2CP/TCP/UDP service management with
   add/update/remove and start/stop toggles.
6. **Settings:** validated configuration editor with changed-field and
   restart-required preview, persistence/trust settings, and confirmed signed
   SU3 reseed import.
7. **Logs:** bounded tail with level/search filtering and copy action.

The controls use disabled/confirmation states for destructive actions,
auto-dismissing feedback toasts, tooltips/info buttons and keyboard shortcuts
(`Ctrl+1`–`Ctrl+7`, `Ctrl+R`, `Escape`) so the operator can understand and
undo mistakes quickly.

### Slint source layout

The UI source tree is split into focused Slint modules instead of one large
file so the shell, reusable widgets, pages and settings groups can be edited
independently:

- `ui/dashboard.slint` — exported `Dashboard` shell, public properties/callbacks
  consumed by Rust, sidebar/top/footer, page routing, toast and confirmation
  overlay.
- `ui/theme.slint` — `Theme` color/radius tokens.
- `ui/components/foundation.slint` — `Spirit`, `InfoTip`, `Pill`.
- `ui/components/controls.slint` — `NavItem`, `FieldInput`, `SelectField`,
  `BoolField`, `ActionButton` (keyboard/focus/accessibility behavior).
- `ui/components/display.slint` — `Card`, `KeyValue`, `StatCard`, `CountryMap`,
  `ScrollText`.
- `ui/pages/*.slint` — `DashboardPage`, `NetworkPage`, `TunnelsPage`,
  `DestinationsPage`, `ServicesPage`, `LogsPage`, `SettingsPage`.
- `ui/pages/settings/*.slint` — independent settings cards for the configuration
  editor, persistence/transit, trust/family, control/GeoIP, proxy/web console,
  credentials, tunnel policy, tunnel file sections, runtime policy, daemon
  controls, network/transports and client listeners/address book.
- `ui/tray.slint` — system tray icon and menu.

Pages receive only the properties/callbacks they need from `Dashboard`; each
component starts with a short purpose comment and the settings cards carry
section-level comments so future field changes are easy to locate.

### Visibility-driven polling and offline features

Window visibility drives poll cadence: 200 ms while visible, 5 s while hidden
to tray. Bounded list panes are selectable/read-only with copy support.
GeoIP country attribution uses optional local CSV files only; no DNS/HTTP lookup
is made. Refresh/sparkline model building is bounded so a stalled daemon cannot
freeze the render thread. A headless benchmark (`ghosts-i2p-ui --benchmark
[ITERATIONS]`) measures model/snapshot/filter timings and RSS without a display.

## Failure modes and limits

- Daemon unavailable/socket errors -> visible disconnected state, bounded
  reconnect, no router shutdown.
- Malformed/redacted snapshot or command rejection -> error feedback, no local
  state corruption; commands execute in the daemon after validation.
- UI close/crash -> tray hide or process exit only; daemon continues.
- Remaining UI polish items recorded in the ledger: flags/vector map, richer
  tunnel/client schema editor, richer config diff, runtime GeoIP/certificate
  settings and real GPU/frame benchmarking with real display hardware.

See [UI-ARCHITECTURE.md](../UI-ARCHITECTURE.md), [M50](../M50.md) and
[M52](../M52.md).
