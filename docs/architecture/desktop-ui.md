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

### Eight operational pages

1. **Dashboard:** peer/NetDb/tunnel/stream counters, country summary and status
   cards from redacted snapshots; values are plain numeric readouts with no
   trend graphs or map graphics.
2. **Network:** connected peer table with filtering, peer details and
   connect/disconnect/lookup actions.
3. **NetDb:** paged table of all known routers with bundled offline GeoIP
   country flags (DB-IP Lite, CC BY 4.0, db-ip.com; local-only),
   role/connected markers, capability, version, endpoint, address count and
   update age, plus search, role filter and refresh/pagination controls.
4. **Tunnels:** inbound/outbound tunnel details (hops, age, IDs, state) and
   pool rebuild action.
5. **Destinations:** local destination list plus create/import,
   publish/withdraw and remove actions with confirmations.
6. **Services:** SOCKS/HTTP/SAM/SAM-UDP/I2CP/TCP/UDP service management with
   add/update/remove and start/stop toggles.
7. **Logs:** bounded tail with level/search filtering and copy action.
8. **Settings:** validated configuration editor with changed-field and
   restart-required preview, persistence/trust settings, and confirmed signed
   SU3 reseed import.

Country flags on Network and NetDb use a bundled offline DB-IP Lite (CC BY 4.0,
db-ip.com) dataset compiled into the daemon, with local-only lookups and no DNS
or clearnet requests; an operator-supplied MaxMind GeoLite2 CSV directory can
override it or Clear can disable labels for the current run. The Tunnels page
also shows active transit tunnel relays with the configured transit cap.

The controls use disabled/confirmation states for destructive actions,
auto-dismissing feedback toasts, tooltips/info buttons and keyboard shortcuts
(`Ctrl+1`–`Ctrl+8`, `Ctrl+R`, `Escape`) so the operator can understand and
undo mistakes quickly.

### Slint source layout

The UI source tree is split into focused Slint modules instead of one large
file so the shell, reusable widgets, pages and settings groups can be edited
independently:

- `ui/dashboard.slint` — exported `Dashboard` shell, public properties/callbacks
  consumed by Rust, sidebar/top/footer, page routing, toast and confirmation
  overlay.
- `ui/theme.slint` — `Theme` color/radius tokens plus the user-adjustable
  `font-scale` token applied to text sizes across all pages.
- `ui/components/foundation.slint` — `Spirit`, `InfoTip`, `Pill`.
- `ui/components/controls.slint` — `NavItem`, `FieldInput`, `SelectField`,
  `BoolField`, `ActionButton` (keyboard/focus/accessibility behavior).
- `ui/components/display.slint` — `Card` (simple description plus optional
  collapsible Read more details), `KeyValue` (padded aligned label/value
  columns), `StatCard` (plain metric card, no graph), `ScrollText`.
- `ui/components/tables.slint` — structured `TableRow`/`DataTable` with header,
  zebra rows, tooltips, scrolling and empty states used for peers, country
  summary, tunnels, destinations/streams, services and logs.
- `ui/pages/*.slint` — `DashboardPage`, `NetworkPage`, `NetDbPage`,
  `TunnelsPage`, `DestinationsPage`, `ServicesPage`, `LogsPage`,
  `SettingsPage`.
- `ui/pages/settings/*.slint` — independent settings sections for appearance &
  display (text scale and refresh interval), configuration editor,
  persistence/transit, trust/family, control/GeoIP, proxy/web console,
  credentials, tunnel policy, tunnel file sections, runtime policy, daemon
  controls, network/transports and client listeners/address book. Settings opens
  on a section index (`settings-index-item.slint`); every section opens on its
  own dedicated page with a Back button, a plain description and a collapsible
  Read more details panel.
- `ui/tray.slint` — system tray icon and menu.

Pages receive only the properties/callbacks they need from `Dashboard`; each
component starts with a short purpose comment and the settings cards carry
section-level comments so future field changes are easy to locate.

### Visibility-driven polling and offline features

Window visibility drives poll cadence: the visible learner interval is
selectable in Settings (0.5, 1, 2, 3, 5 or 10 s; default 1 s), while hidden
windows back off to a 5 s health check and offline reconnects use bounded
backoff. Text scale (100%, 115% or 130%) and refresh interval are persisted
privately in `$XDG_STATE_HOME/ghosts-i2p/ui-preferences.conf` (0600, 0700
parent). Bounded list panes are selectable/read-only with copy support. GeoIP
country attribution uses optional local CSV files only; no DNS/HTTP lookup is
made. Operational lists are structured tables with tooltips; hidden ScrollText
panes retain whole-list copy where offered. No sparkline/map model is built and
list filtering stays bounded so a stalled daemon cannot freeze the render thread. A headless benchmark
(`ghosts-i2p-ui --benchmark [ITERATIONS]`) measures model/snapshot/filter
timings and RSS without a display.

## Failure modes and limits

- Daemon unavailable/socket errors -> visible disconnected state, bounded
  reconnect, no router shutdown.
- Malformed/redacted snapshot or command rejection -> error feedback, no local
  state corruption; commands execute in the daemon after validation.
- UI close/crash -> tray hide or process exit only; daemon continues.
- Remaining UI polish items recorded in the ledger: richer tunnel/client schema
  editor, richer config diff, runtime GeoIP/certificate settings and real
  GPU/frame benchmarking with real display hardware. Charts, sparklines and the
  vector country map were intentionally removed; country attribution is shown
  as the text/bar summary only.

See [UI-ARCHITECTURE.md](../UI-ARCHITECTURE.md), [M50](../M50.md) and
[M52](../M52.md).
