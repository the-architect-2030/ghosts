# Desktop UI

The desktop client is a separate Slint application (`crates/ghosts-ui`) with a
tray icon and seven navigation pages. It uses the same Rust model/state types
where useful, but all router state comes from the daemon through the bounded
control socket.

## Pages and behavior

- **Dashboard:** live peer/NetDb/tunnel/stream counters, sparklines, country
  summary bars from optional offline GeoIP data, status cards.
- **Network:** connected peer table with filtering, peer details and
  connect/disconnect actions, lookup actions.
- **Tunnels:** inbound/outbound tunnel details, expiry/hops/IDs and pool
  rebuild action.
- **Destinations:** local destination list, create/import, publish/withdraw
  and removal with confirmation dialogs.
- **Services:** local client service management for SOCKS/HTTP/SAM/SAM-UDP/
  I2CP/TCP/UDP, stop/start/update with dormant retention.
- **Settings:** configuration validation/apply editor, persistence and trust
  fields with restart-required preview, signed SU3 reseed import.
- **Logs:** level/search filter, copy action and bounded polling tail.

## Interaction details

- Keyboard shortcuts (`Ctrl+1`–`Ctrl+7`, `Ctrl+R` reload, `Escape` closes
  confirmation dialogs).
- Tray menu navigation and show/hide behavior; window close hides to tray.
- Hover tooltips and information (`i`) buttons beside metrics/controls.
- Auto-dismissing command feedback toast plus footer status.
- Bounded exponential reconnect backoff and visible/hidden polling intervals.
- Selectable/read-only list panes with copy support.
- `--minimized` startup and `--socket PATH` override.
- Headless benchmark mode: `ghosts-ui --benchmark [ITERATIONS]` measures
  model/snapshot/filter timings and RSS without a display.

## Architecture boundaries

`crates/ghosts-client/src/daemon_client.rs` implements the bounded client
transport; `crates/ghosts-ui/src/model.rs` turns snapshots into display models;
`ui/dashboard.slint` defines the layout. The UI is intended to be optional and
restart-safe: daemon lifecycle, sockets, identities and timers belong entirely
to the headless process. See [UI-ARCHITECTURE.md](../UI-ARCHITECTURE.md) for the
detailed design history and open polish items (flags/vector map, schema editor,
richer diff, runtime GeoIP/certificate settings and real GPU/frame benchmarks).
