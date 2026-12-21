# Ghosts-I2P Linux desktop architecture (daemon + Slint UI)

**Decision (2026-12-16, user request):** implement Ghosts-I2P as a **headless Linux
daemon plus a separate Slint UI client**, not as a single GUI-owned router.
This is a root integration/product deliverable (M50 + Rust embedding), not one
of the upstream web-console module. The Slint dashboard must remain a
thin client; router state, keys, networking and timers stay in the daemon.

## Process layout

```text
ghosts-i2p daemon   headless router process (systemd --user service)
  - M20 router identity/context, M07 runtime/reactor, core subsystems
  - owns config, keys, NetDb, transports, tunnels, client services
  - local Unix-socket JSON-RPC control server (M52 engine)
  - no GUI dependency and no windowing/event-loop coupling

ghosts-i2p-ui      Slint desktop application
  - dashboard/settings/tray; connects to the daemon
  - reconnect/retry loop; closing window hides to tray
  - never owns router keys or networking state
```

Both can be subcommands of one Rust workspace/binary:
`ghosts-i2p daemon`, `ghosts-i2p ui`, `ghosts-i2p ui --minimized`. Shared logic lives in
libraries; low-level crates must not depend on Slint or the root daemon.

## Local control API

- Unix domain socket: `$XDG_RUNTIME_DIR/ghosts-i2p/control.sock` (fallback
  `/run/user/<uid>/ghosts-i2p/control.sock`), created with directory `0700` and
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

1. **Daemon:** `systemd --user` service (`ghosts-i2p.service`), enabled with
   `systemctl --user enable --now ghosts-i2p.service`, restart-on-failure,
   graceful stop. It starts at login independent of the UI.
2. **UI:** add `ghosts-i2p-ui --minimized` to KDE **System Settings → Startup and
   Shutdown → Autostart** (or `~/.config/autostart/ghosts-i2p-ui.desktop`).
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
(service/forwarder/SSU2/address-book status, bandwidth edit and explicit
shutdown request), tray/menu and `--minimized`; the daemon remains the sole owner
of router state. The full-control/rich-presentation roadmap below is the
authoritative plan for the remaining Slint desktop work.

**UI-01 progress (2026-12-17):** control API core has a monotonic `Revision`,
bounded `StateSnapshot` sections (router, stats, config, destinations, peers,
services, tunnels, logs), `Since` unchanged replies for cheap polling, and a
bounded redacted `LogsTail` ring. The Slint worker polls `StateSnapshot` every
~200 ms using `Since` and avoids full parsing/UI updates when unchanged; a small
live peer/service status collector feeds the daemon snapshot (country remains
`Unknown` until the offline GeoIP slice). `DaemonClient` now parses service
entries and bounded log tails alongside the revisioned runtime/config view.
Remaining UI-01 work: richer method/action matrix and delta/event stream, then
UI-02..UI-07.

**UI-02 progress (2026-12-17):** `ui/dashboard.slint` now has a shared
`Theme` design-token global, reusable navigation/stat/card/pill/button
components, sidebar navigation (Dashboard, Network & peers, NetDb,
Tunnels, Destinations, Client services, Logs, Settings), a top
connection/health strip
with live state pill, version, uptime and country placeholder, footer command
feedback, and responsive card layouts from compact 820 px width.
Dashboard shows plain live peer/NetDb/tunnel/stream stat cards (no graphs),
identity/service summaries; Network/Tunnels/Destinations show live summaries
until their full UI-03/05 slices; Client services and Logs render snapshot
service details and bounded log lines; Settings exposes config snapshot,
reload, bandwidth apply, restart and shutdown actions. A pure `model.rs` holds
history/formatting with unit tests; Slint compile and headless screenshot
rendering pass. **UI-07 performance lifecycle progress (2026-12-17):** the Slint client now
tracks window visibility (explicit HideWindow close-to-tray callback + 250 ms
visibility timer). When hidden/minimized the worker backs off to a 5 s health
check and skips UI/log updates; when visible it resumes 200 ms revisioned
polling and republishes immediately. Daemon-unavailable reconnect uses bounded
exponential backoff (200 ms doubling to 5 s, reset on success), and hidden windows
avoid redundant event-loop updates. A `next_reconnect_backoff` model test covers
the bounded schedule. **UI-07 packaging progress (2026-12-17):** Rust `xtask` now builds a real Arch
`.pkg.tar.zst` package (root-owned metadata/MTREE, reproducible timestamps,
reproducible hashes) containing the daemon, UI, user unit, launcher, icon and
docs. The packaged unit uses a new idempotent `ghosts-i2p --prepare-live` pre-start
step to create the user config/identity, and the daemon now accepts a valid
empty unpublished RouterInfo so packaged and `--install-user` routers start in
local/UI mode without `--advertise`. Package install/uninstall, unit verify,
desktop validation and reproducibility were exercised locally. Packaging was
then extended to Debian/Ubuntu `.deb`, Fedora/RHEL/openSUSE `.rpm` and a generic
Linux `.tar.gz` via `package-all`. **UI-07 benchmark progress (2026-12-17):** added headless
`ghosts-i2p-ui --benchmark [ITERATIONS]` (default 2000) reporting average
`snapshot_apply_ms`, `full_view_format_ms`, `peers_filter_ms`,
`logs_filter_ms`, and `rss_kib` over a deterministic synthetic snapshot
(64 peers, 32 tunnels, 4 destinations, 4 services, 64 log entries). A model
unit test checks bounded iterations/metric presence. This gives a repeatable
CPU/model/memory regression signal without a display; GPU present/frame timing
still needs a real desktop session.

**UI-04 reseed control progress (2026-12-17):** added bounded `Reseed`
control action (`Path` absolute daemon-local SU3 archive, queue 4) verified
against the daemon's configured `--certs` trust directory via existing
`import_su3`, logging imported router count/warnings. Settings -> Daemon
controls adds a confirmed **Import SU3** path field; `DaemonClient::reseed_import`
is covered by request/validation tests. The window minimum height is 700 px to
fit the added control cleanly.

**UI-06 toast progress (2026-12-17):** added an auto-dismissing top-right
command feedback toast driven by changes to `control-note`: success/neutral
notes use a good accent, error-like notes use danger styling, and the toast
hides after ~2.4 seconds (200 ms UI-thread timer). A unit test covers tone
classification.

**UI-06 inline help progress (2026-12-17):** added a reusable `InfoTip`
information button (`i` with hover/focus ring styling) beside every major Card
heading, plus hover tooltips on NavItems, StatCards and descriptive
ActionButtons. Tooltips explain router/NetDb/tunnel/stream metrics, peer
actions, destinations, services, logging/diagnostics, config apply/restart
rules, reseed and lifecycle controls. Hover handling places the synthesized
TooltipArea after interactive children and avoids an overlapping TouchArea on
the info icon so pointer hover reaches the tooltip zone.

**UI-06 focus/visual polish progress (2026-12-17):** `NavItem` and
`ActionButton` now wrap their touch handling in a `FocusScope`, are reachable
by Tab traversal, activate on Enter/Space, focus on click, and show an accent
focus ring with hover/pressed background states. `ScrollText` adds a slim
proportional vertical scrollbar thumb when content exceeds its viewport and
still supports wheel/touch/drag scrolling.

**UI-06 copy helpers progress (2026-12-17):** `ScrollText` panes now use a
read-only `TextInput` instead of `Text`, so peer/country/tunnel/destination/
service/log text can be selected and copied with the native Slint clipboard
(`Ctrl+C`). Logs page adds a **Copy logs** button that selects/copies/clears
the full rendered log view through the same component helper; no extra
clipboard dependency was added.

**UI-06 tray/CLI progress (2026-12-17):** tray menu now includes direct
Dashboard, Network & peers, Tunnels, Logs & diagnostics and Settings entries in
addition to Open/Quit; selecting a page shows the window and sets the public
`page` property. `ghosts-i2p-ui --help` and `--version` document available launch
options.

**UI-06 logs pause progress (2026-12-17):** Logs page adds Pause/Resume
control that stops daemon `LogsTail` polling while keeping cached filtered
entries visible; resuming triggers an immediate log refresh. Diagnostics and
country summaries include GeoIP dataset status.

**UI-06 keyboard shortcuts progress (2026-12-17):** the Dashboard root is
wrapped in a forwarding `FocusScope` with `Ctrl+1..8` page navigation,
`Ctrl+R` config reload (when live), and `Escape` to dismiss the confirmation
overlay. The sidebar status card advertises the page shortcuts. Country summary
rows now include proportional text bars for quick peer-country comparison and
show explicit offline GeoIP status (not configured / loaded prefixes and
countries / unavailable message) from the snapshot's `GeoIP` section.

**UI-06 confirmation progress (2026-12-17):** destructive UI actions
(restart daemon, shut down router, remove destination, remove client service)
now open an accessible modal confirmation overlay describing the impact;
Cancel, Confirm or clicking the backdrop dismisses it, and only Confirm invokes
the existing daemon control callback. Remaining UI-06 polish: keyboard
shortcuts, copy-to-clipboard helpers and tray surface audit.

**UI-06 accessibility/diagnostics progress (2026-12-17):** every custom input
now exposes a labelled `text-input` accessibility role with its current value
and placeholder hint, focused fields get an accent border, and the Logs page
adds **Save diagnostics**. The daemon-backed export writes a bounded redacted
report (router/config/services/destinations/peers/countries/tunnels/logs) to
`$XDG_STATE_HOME/ghosts-i2p/diagnostics-<unix>-<pid>.txt` (or
`~/.local/state/...`) with 0700 directory and 0600 file permissions; no private
key material enters the report. Unit tests cover report sections/redaction,
private file creation/collision/1 MiB bound, and the end-to-end daemon query
path via a loopback Unix-socket fixture.

**UI-06 logs progress (2026-12-17):** Logs page now has level/search filters
with Apply/Clear controls. The worker keeps the bounded fetched log cache and
re-renders only when the filter or fetched logs change (no redundant redraws);
`DashboardModel::logs_text_filtered` performs pure formatting/filtering with
unit coverage. Remaining UI-06 work: export/diagnostics helpers, richer
accessibility/focus audit, and tray/reconnect lifecycle polish.

**UI-03 service lifecycle progress (2026-12-17):** `ClientServices` now
supports `stop`, `start` and `update` in addition to add/remove. Stopping a
service deregisters its listener/socket but keeps a dormant configuration shown
with `enabled:false` in snapshots; starting reactivates it, update rebuilds the
service preserving its local destination and rolls back to the old service if
the new one fails to bind. Slint Services page adds Stop/Start/Update controls
alongside the existing form and status feedback.

**UI-03 destinations progress (2026-12-17):** added `Destinations`
list/create/publish/remove control actions with a bounded queue; live daemon
creates persisted local destinations, publishes LeaseSets to connected peers,
rejects removing destinations with active streams or bound services, removes
safe destinations and alias entries, and logs outcomes. `DaemonClient` now
parses `DestinationList` (aliases, leases, stream counters) and sends destination
actions; the Slint Destinations page lists public addresses/leases/streams and
has Create/Publish/Withdraw/Remove/Import controls. Import reads an explicit
daemon-local bounded binary or I2P-Base64 modern Ed25519/X25519 private-key
file, validates it and never exposes secret material; withdraw publishes an
immediately-expiring zero-lease LeaseSet2. Private-key export remains
deliberately unsupported.

**UI-04 progress (2026-12-17):** added `ConfigValidate`/`ConfigApply`
control methods for the supported live-editable fields (log level, bandwidth,
transit share, SNTP enabled/interval/servers), with typed validation, changed
field preview, restart-required classification, a bounded pending-apply slot
and `LastApplyOk`/`LastApplyMessage` status. `LiveNode` applies accepted
proposals via the same atomic live-apply path as file reload, writes the
daemon-owned config file atomically when configured, restores the old file if
live apply fails, and applies in-memory when no config path is configured.
The Slint Settings page now has an editor with Validate/Apply/Reload buttons
and separate reload/apply/editor feedback. DaemonClient adds
`config_validate`/`config_apply` and NTP-server snapshot parsing. **UI-04 restart-required progress (2026-12-17):** `ConfigGet`/snapshots now
include listener `Port`, `Ipv4` and `Ipv6` alongside the live-editable fields.
`ConfigValidate` accepts these optional fields, validates port range and at
least one address family, reports them in `Changed`, and sets
`RestartRequired: true` with a clear message; `ConfigApply` persists restart-required changes atomically to the daemon-owned
config file for the next restart (leaving the live runtime unchanged and
reporting `configuration saved; restart required`), while live-only changes
continue to apply/write/rollback. With no config path configured, restart-only
changes return a clear error. The Slint Settings editor exposes Port/IPv4/IPv6 with
restart-required feedback and displays current port/address-family state.
Remaining UI-04 work: schema-driven tunnel/client sections and richer diff
preview UI polish.

**UI-03 progress (2026-12-17):** added `ClientServices` control actions
(`list`/`add`/`remove`) with validation and a bounded daemon action queue;
`LiveNode` adds/removes SOCKS, HTTP, SAM, I2CP, SAM-UDP, TCP client/server and
UDP listeners dynamically in the poll loop, updating snapshots and logs.
`DaemonClient::add_service`/`remove_service` and a Slint Services-page form
(kind/name/listen/target/port with Add/Remove) are wired. Full edit/start/stop
state retention, destination create/import/publish management and richer
service option editing remain UI-03 work.

**UI-05 progress (2026-12-17):** added pure-Rust offline GeoLite2 Country CSV
loading (`src/geoip.rs`) with bounded file/line/prefix limits, longest-prefix
IPv4/IPv6 lookup, public-address-only filtering (private/loopback/reserved stay
`Unknown`), CLI `--geoip DIR`, `GeoIPStatus` control method, and peer snapshot
`country`/`countryName`. The UI parses `PeerList` and shows a local-only country
badge plus aggregate country summary on the Network page, and the Network page
now lists connected peers with transport, endpoint, router prefix and local
country attribution beside country totals. Tunnel pool detail is now exposed:
StateSnapshot `TunnelEntries` lists outbound active/building and inbound
ready/building tunnels (direction, state, first hop, hops, age, ID), the Tunnels
page shows the list plus Rebuild pools action via `Tunnels rebuild`. **UI-05 peer detail/filter/actions progress (2026-12-17):** connected peer
snapshots now include RouterInfo capabilities, router version and address
count alongside transport/endpoint/country; the Slint Network page adds
case-insensitive search across router/endpoint/country/caps/version plus
`ntcp2`/`ssu2` transport filtering, and filtered country summaries. New
`Peers` control actions `disconnect`/`connect`/`reconnect` (64-hex RouterHash,
bounded queue) close NTCP2/SSU2 sessions or dial validated stored RouterInfo
endpoints with logged outcomes; the UI adds matching action controls and
client methods. Added bounded `Lookup` control actions (router/leaseset
64-hex keys) with client methods and a Network-page Lookup button reusing the
peer router hash field; lookup starts/outcomes are logged. **UI-05 scrolling progress (2026-12-17):** peer, country summary, tunnel,
destination, service and log panes now use a reusable `Flickable` `ScrollText`
component (single bound text element with content height from text layout) so
long bounded lists scroll with mouse wheel, touchpad or drag instead of being
clipped. Remaining UI-05: flags/vector map; true row-widget virtualization is
unnecessary while each list renders as one bounded text element.
**UI-05 offline flags progress (2026-12-20):** peers and country summary rows
now include offline Unicode regional-indicator flags derived from ISO alpha-2
codes (neutral white flag for Unknown/private/reserved labels), with pure model
tests and no network or asset lookup.
**UI-04 diff preview progress (2026-12-20):** the Settings editor adds a
**Preview changes** action that compares current editor values against the
worker's latest loaded configuration snapshot and displays live-field changes
and restart-required port/address-family changes in a dedicated preview line;
pure model tests cover unchanged and live+restart diffs.

**UI-06 icon refresh (2026-12-20):** the friendly lavender ghost icon has
`ui/tray-icon.svg` as its vector source. Slint uses that SVG directly for the
tray/window icon, and packages/per-user installs place it at
`hicolor/scalable/apps/ghosts-i2p.svg`; a 128×128 transparent RGBA PNG fallback
(`ui/tray-icon.png`) is also installed under `hicolor/128x128/apps/ghosts-i2p.png`
for raster-only icon loaders. It stays legible when scaled to tray sizes.

**UI-04 persistence/transit/trust editor progress (2026-12-20):** the Slint
Settings page is now vertically scrollable and exposes the daemon's remaining
proposal fields: persistence (`PersistProfiles`, `PersistAddressbook`,
`PersistNetdbIntervalSeconds`), transit (`Notransit`, `MaxTransitTunnels`), and
restart-required trust/family controls (`TrustEnabled`, `TrustHidden`,
trusted Base64 `TrustRouters`, `Family`, `TrustFamily`). `DaemonClient` gained a
typed `ConfigUpdate` request model used by validate/apply, parsed the expanded
snapshot fields with backward-compatible defaults, and the client-side diff
preview marks live versus restart-required changes; control validation now
also classifies `family`/`trust_family` changes as restart-required. Tests cover
totals/request fields, diff text and restart classification, and diagnostics
include the expanded config values. Remaining UI-04 work is the schema-driven
editor for tunnel/client files and richer config UI polish.

**UI-04 runtime policy and diagnostics polish (2026-12-20):** `DaemonClient`
now parses the daemon snapshot's read-only listener/policy flags
(`NtpFromPeers`, `AddressbookEnabled`, `HttpProxyEnabled`,
`SocksProxyEnabled`, `HttpEnabled`, `SamEnabled`, `I2cpEnabled`,
`I2pControlEnabled`, `PrecomputationElgamal`, `Floodfill`), the Settings page
shows a read-only Runtime listeners & policy card with GeoIP/config-path state
and a visible scrollbar for the scrollable editor, and diagnostics reports
include the read-only flags. Tests cover parsing and model formatting;
the Settings page was checked at 1080×760 (scrolled) and 1080×1220 (all cards).
Remaining UI-04 work is the schema-driven editor for tunnel/client files.

**UI-04 tunnel/proxy policy editor progress (2026-12-20):** Settings adds a
restart-required **Tunnel & client policy** card exposing exploratory tunnel
pool hop/quantity fields, HTTP/SOCKS proxy destination hop/quantity, streaming
profile/window and idle/new-destination policy, and shared-destination
hop/quantity/profile fields. `ConfigUpdate`/snapshot/diff-preview models and
diagnostics carry all fields; control validation enforces ranges and
`newDestOnResume` requires nonzero `closeIdleTime`, `ConfigValidate` marks the
fields restart-required, and `ConfigApply` atomically persists them to the
daemon-owned main config file for the next restart without changing live
runtime state. Tests cover control validation/request encoding, live
persistence/restart isolation, model diff text and diagnostics; the expanded
Settings layout was verified with 1080×760 and full-height screenshots.
Remaining UI-04 work is the schema-driven editor for tunnel/client files.

**UI-04 tunnel/client file section editor progress (2026-12-20):** `TunnelConfig`
control actions `list`/`add`/`update`/`remove` now manage client/server sections
in the daemon-owned `tunconf` file (validated with the existing bounded tunnel
schema and saved atomically with restart-required feedback; `tunnelsdir` files
remain separate). Add/update accept typed schema fields for kind, listen
address/port, destination/host and endpoint port, keys (blank preserves on
update, transient default for clients, required for servers), server accesslist,
inbound/outbound hops/quantity, streaming profile, max window, close-idle and
new-dest-on-resume, plus optional advanced `key=value` destination options.
Existing file content (comments, other sections and torrents sections) is
preserved; kind changes are rejected and torrents sections are listed
read-only. `StateSnapshot` exposes redacted section summaries and last result,
the Slint Settings page adds a **Tunnel & client file sections** form with
list/remove confirmation and validated feedback, and `DaemonClient` encodes
multiline advanced options. Tests cover control validation/queueing, client
encoding/parsing, live file add/update/remove/kind-change/error isolation and
model formatting; Settings was verified at 1080×760 and full-height 1080×2120
screenshots. Remaining UI-04 work is GeoIP/control-listener/certificate settings
and richer advanced-option presets.

**UI-04 control listener, certificates and GeoIP progress (2026-12-20):**
Settings adds a **Control listener, certificates & GeoIP** card exposing
restart-required I2PControl `enabled`/address/port, TLS certificate/key paths
and `certsdir`. `ConfigUpdate`/snapshot/diff-preview models and redacted
diagnostics carry the fields; control validates paths/addresses, marks changes
restart-required and `ConfigApply` persists them atomically without changing the
live listener, while preserving the existing control password. New `GeoIp`
control actions `load`/`clear` load or clear an explicit daemon-local absolute
offline dataset directory at runtime, updating `GeoIPStatus` and logging the
outcome without network lookups; Settings provides the path field and
Load/Clear controls, and the runtime policy card shows the configured control
endpoint/certificate state. Tests cover control validation/queueing, client
request encoding/parsing, live persisted-config/restart isolation and runtime
GeoIP load/invalid-path/clear snapshots; Settings was checked at 1080×760 and
full-height 1080×2290. Remaining UI-04 work is proxy/web-console listener
settings, write-only password updates and richer advanced-option presets.

**UI-04 selector/checkbox form polish (2026-12-20):** added reusable Slint
`SelectField` (accessible combobox with popup option list, keyboard Up/Down/
Return/Escape handling and value-change callback) and `BoolField` (accessible
checkbox toggle preserving the existing `"true"`/`"false"` string model).
Migrated closed-set inputs away from free text: client service kind, log level
filter/config level, HTTP/SOCKS/shared/tunnel streaming profiles, tunnel section
kind, and all boolean config/tunnel flags (IPv4/IPv6, NTP, persistence,
notransit, trust, I2PControl, proxy/tunnel new-dest-on-resume). Tunnel section
`client`/`server` selection now updates endpoint/keys labels and placeholders,
hides new-dest/allowlist controls for client sections, and clears
server-only values when switching to server. Added markup assertions for
combobox/checkbox roles and option lists; verified Settings and Services
layouts at 1080×760 and full-height 1080×2290 screenshots. No backend or
dependency changes.

**UI-04 proxy listeners and web console settings progress (2026-12-20):**
Settings adds a **Proxy listeners & web console** card exposing restart-required
HTTP/SOCKS proxy listener enabled/address/port fields and web console
enabled/address/port/auth/user/strict-Host-header/hostname/webroot/language/theme/
show-total-TCSR fields. `ConfigUpdate`/snapshot/diff-preview models and
diagnostics carry the fields; control validates addresses, ports, paths,
hostnames, webroot, language/theme and rejects enabling web-console auth when
the daemon config has no nonempty `http.pass` (`HttpPasswordSet` is exposed as a
read-only redacted flag). `ConfigApply` persists values atomically for restart
without changing live listeners; proxy/web-console controls use the existing
selector/toggle components. Tests cover control validation/auth rejection,
request encoding/parsing, saved-config persistence/restart isolation, diff text
and diagnostics; Settings was checked at 1080×760 and full-height 1080×2540.
Remaining UI-04 work is write-only password updates and richer advanced presets.

**UI-04 write-only password updates progress (2026-12-20):**
`ConfigValidate`/`ConfigApply` accept optional write-only `HttpPassword` and
`I2pControlPassword` values (empty/omitted leaves the stored secret unchanged),
validate length/control/trim rules, report `http_password`/`i2pcontrol_password`
as restart-required changes, and `ConfigGet`/snapshots expose only
`HttpPasswordSet`/`I2pControlPasswordSet` booleans. Live apply writes updated
values into daemon-owned `http.pass`/`i2pcontrol.password` atomically for
restart, while enabling web-console auth with a new password is allowed and
still rejected without one. `ConfigProposal`, `ConfigUpdate` and UI editor
values use redacted `Debug`; password diff preview lines contain only
"(write-only) set" and never the secret. Settings adds a **Write-only
credentials** card with masked `FieldInput` password mode (password input type
and no raw accessible value) and live current-set status from the redacted
snapshot flags; editor values are never loaded back from snapshots and are
cleared on fresh live initialization. Tests cover control validation/rejection
(auth without password, control characters, leading whitespace), changed/
restart classification, client encoding/parsing and Debug redaction, live
saved-config persistence/redaction/restart isolation, diff/diagnostic redaction
and markup password bindings; Settings was checked at 1080×760 and full-height
1080×2702. Remaining UI-04 work is richer advanced-option/config presets.

**UI-04 configuration presets completion (2026-12-20):** Settings adds a
**Configuration preset** selector (`custom`, `low bandwidth`, `balanced`,
`high throughput`) and an explicit **Load preset** action. Pure model
definitions fill only bandwidth, transit participation/cap, exploratory pool
and HTTP/SOCKS/shared-destination tunnel-policy fields; identity, trust,
listener enablement/addresses/ports, web console settings, NTP, persistence,
paths and write-only passwords stay under explicit operator control. Presets
are client-side editor helpers and never bypass Preview/Validate/Apply or send
changes to the daemon. Tests cover bounded preset values, preserved operator
settings, expected/redacted diff preview lines and Settings selector/callback
markup; verified Settings at 1080×760 and full-height 1080×2760 screenshots.
UI-04 is complete within software scope.

**UI-06 log source filter progress (2026-12-20):** the Logs page adds a
separate Source filter beside level and message search, with Clear resetting all
three fields; the pure model filters level/source/message independently,
benchmark coverage exercises source filtering, and the compact row fits the
minimum window width.

**UI-06 tray click and window geometry progress (2026-12-20):** the tray
now forwards its built-in left-click activation to the dashboard and toggles
the window: a visible, non-minimized window hides; a hidden or minimized window
is shown and unminimized. The window defaults to maximized on first launch,
persists its logical normal size and maximized state under
`$XDG_STATE_HOME/ghosts-i2p/ui-window.conf` (versioned format v2; 0600, 0700 parent;
fallback `~/.local/state`), restores a saved maximized/normal geometry on
startup, and samples visible changes with bounded dimension clamping (minimum
820×700) and persists synchronously before hiding/closing/quitting. Showing the
window from the tray reapplies the saved maximized/normal geometry; for
maximized windows it forces a maximize transition so Wayland recreated windows
are truly maximized by the compositor/KDE rather than merely screen-sized
normal windows. Tests cover geometry parsing/clamping/
private persistence and tray-click decision logic; markup checks the tray click
forwarding. Remaining UI-06 work is real desktop tray-shell validation under
UI-07.

**UI-06 accessibility/tray/reconnect completion (2026-12-20):** the Slint
markup now exposes navigation, banner, main and content-info landmarks;
Cards/StatCards carry accessible group labels (with subtitle descriptions), all
scrollable list panes have explicit labels, and the command toast is an
assertive/polite live region. The worker poll cadence and tray page clamp are
pure model helpers with unit coverage for visible/hidden/offline intervals and
page bounds. The tray menu now exposes all eight pages (including Destinations
and Client services) plus a Hide window callback. A static markup test checks
the accessibility landmarks, scroll labels, tray page entries and hide callback.
UI-06 is complete within software scope; real desktop screen-reader/AT-SPI and
tray-shell behavior remains external UI-07 validation.

**UI-03 service max-connections progress (2026-12-20):** `ClientServices`
`add`/`update` accept bounded optional `MaxConnections` (`0..=64`, `0` means
default 16) for `tcp-client`/`tcp-server` forwarders only; control validation
rejects wrong kinds/ranges, `DaemonClient` carries the field, and live
forwarder registration enforces `1..=64` while snapshots report the effective
limit. The Slint Services page adds a Max conn field and client-side range
validation. Tests cover control validation/queueing, client request encoding,
live add/update snapshot values and UI compile/check. Also fixed explicit
card anchors on the Destinations, Services and Logs pages so stacked cards no
longer overlap in headless/desktop rendering, verified with a Services-page
screenshot. Remaining UI-03 work is remaining service/destination polish.

**UI-03 TCP server allowlist progress (2026-12-20):** `ClientServices`
`add`/`update` accept optional `AllowedPeers` arrays of canonical 44-character
Base64 32-byte destination hashes (at most 64, unique, nonzero) for
`tcp-server` forwarders only; snapshots return both the `acl` summary and
`allowedPeers`. `DaemonClient` encodes the list, the Slint Services form adds
an Allowed peers field with client-side validation, live forwarders enforce
and preserve the allowlist across stop/start/update, and server tunnel-config
`accesslist` policy now passes into the live forwarder. Tests cover
control/client request validation, live add/update allowlist snapshots and
existing TCP forwarder ACL/quota engine tests. Remaining UI-03 work is
remaining service/destination polish.

**UI-03 service destination binding progress (2026-12-20):** `ClientServices`
`add`/`update` accept an optional `LocalDestination` alias, b32 address or
nickname resolved against daemon-local destinations; add defaults to the first
persistent destination when blank, while update preserves the existing binding
when blank. Unknown or malformed names fail closed. `DaemonClient` and the Slint
Services form carry and validate the field, and live build/update resolves it
through the same nickname/address-book/b32 lookup used by destination actions.
Tests cover control validation/queueing, request encoding and live add/update
binding snapshots; the Services layout was verified with a fresh screenshot.

**UI-03 transient destination warning progress (2026-12-20):**
`LocalDestinationStatus`, `StateSnapshot` destination entries and
`LocalDestinationInfo` now include an explicit redacted `transient` boolean
populated from daemon-owned local destination state (persistent destinations
report `false`; transient service identities report `true`).
`DaemonClient::DestinationSnapshot` parses the flag with a false default for
older snapshots, and the Destinations list marks transient identities with a
`⚠` marker plus a clear “not persisted; addresses and keys are lost on daemon
restart” warning while persistent entries remain unchanged. Corrected the empty
list wording so it no longer claims transient identities are persisted; tests
cover control JSON/info status, client parsing, live persistent-versus-transient
snapshot flags and model warnings. No dependency or backend-crypto changes.

**UI-03 public detail copy controls progress (2026-12-20):** Destinations and
Client services cards now expose **Copy destinations** and **Copy services**
actions that copy their rendered public addresses, LeaseSets, stream counters,
listener endpoints, targets, bound destinations and ACL summaries through the
existing `ScrollText.copy-all()` clipboard helper. Tooltips state that private
keys are never included; markup tests cover both button-to-scroll bindings and
both pages were checked at 1080×760 screenshots.

**UI-03 services and destinations completion (2026-12-20):** Client services
and Destinations now cover the documented software scope: add/update/start/stop/
remove with listen/target/port/max-connections/TCP-server allowlist/local
destination binding, confirmations and validation feedback; destination
create/import/publish/withdraw/remove with LeaseSet and stream counters,
explicit transient-identity warnings, and public-detail copy controls. Live
control tests exercise service add/update/start/stop/remove and destination
create/import/publish/withdraw/remove with busy-destination and duplicate-import
guards; control, client, model and markup tests cover validation, encoding,
status rendering and UI controls, and the Services/Destinations pages were
verified at 1080×760 screenshots. UI-03 is complete within software scope.

**UI-05 offline country map progress (2026-12-20):** the Network page right
column now shows an offline stylized vector world map with bounded country
markers above the text heat list. A pure model projection maps common ISO
alpha-2 country codes to approximate local positions and builds at most eight
diamond marker Path commands plus a short caption from the already-filtered
peer rows; unknown, private, reserved, unmapped and non-matching peer rows are
skipped on the map and remain in the text country summary. No network lookup,
new dependency or external map asset is used; the land geometry and grid are
authored directly in Slint, and `CountryMap` exposes an accessible image label.
Tests cover projection bounds, filtered/offline marker counts, unknown/unmapped
handling, markup bindings and a 1080×760 Network screenshot with markers.
UI-05 is complete within software scope (bounded single-text lists avoid row
virtualization while caps stay bounded).

**UI polish update (2026-12-21):** at operator request all graph widgets were
removed: `StatCard` sparklines and the `CountryMap` component/projection model
were deleted from the UI and benchmark; the Network page right column now shows
only the text country summary. Settings was split into a section index plus one
dedicated page per section (Back button returns to the index), each with a plain
description and a collapsible keyboard-accessible Read more details panel. A new
Appearance & display section provides persisted text scale (100/115/130%) and
refresh interval (0.5–10 s, default 1 s; hidden windows stay at 5 s). Preferences
persist privately in `$XDG_STATE_HOME/ghosts-i2p/ui-preferences.conf` (0600,
0700 parent). Operational lists were upgraded from formatted text panes to
structured `DataTable` tables with headers, zebra rows, cell tooltips and empty
states for peers, country attribution, tunnels (direction/state/first hop/hops/
age/id), destinations and streams, client services and logs, while hidden
`ScrollText` panes preserve existing copy buttons. Dashboard
key/value rows gained padded aligned columns and action buttons gained padded,
elided labels with widened call sites; pages were verified with 1080×760
headless screenshots plus expanded-details renders. Development binaries now
opt into persistent XDG paths when a `ghosts-i2p` directory already exists
under `~/.config`, `~/.local/share` or `~/.local/state`, otherwise they keep
using the private temporary `/tmp/ghosts-i2p-dev-<uid>/` tree.

**UI-07 benchmark coverage progress (2026-12-20):** `ghosts-i2p-ui --benchmark`
measures snapshot apply, full view formatting, peer/log filters and RSS
(`country_map_ms` was removed with the graph/map widgets).
Recorded local headless baseline (`--benchmark 2000`): snapshot apply 0.0115 ms,
full view format 0.0419 ms, peer filter 0.0083 ms, log filter 0.0003 ms,
country map 0.0044 ms, RSS 7644 KiB (host-specific regression signal, not a
GPU/frame budget). Real desktop GPU/frame budgets, screen-reader/AT-SPI/tray
validation, systemd/KDE cross-distro installs and package signing/repository
publication remain UI-07 external gates.

**UI maintainability progress (2026-12-20):** split the monolithic
`ui/dashboard.slint` into a documented modular Slint source tree:
`theme.slint`, `tray.slint`, `components/{foundation,controls,display}.slint`,
seven `pages/*.slint` operational pages and twelve independent
`pages/settings/*.slint` configuration cards, with `dashboard.slint` retaining
the public Dashboard API/shell, page routing, toast and confirmation overlay.
Pages project only the properties/callbacks they use and preserve existing
markup/accessibility landmarks; added purpose/section comments to every Slint
file. The UI unit test now reads the whole `ui/` tree, asserts the modular
imports/files/comments, and the existing markup accessibility/tray coverage
still runs across the combined sources.

**Dashboard detail-card polish (2026-12-21):** `KeyValue` now keeps labels
left-aligned with an adjacent info help marker and right-aligns values to the
card edge with taller divided rows and bounded wrapping for long values.
Every Dashboard Router identity / Daemon services row has a plain-language
tooltip (including Country attribution, bandwidth limit and transit share);
Tunnels summary rows explain active/pending pools and client listeners.

**Transit count and bundled GeoIP progress (2026-12-21):** the Tunnels page now
shows a **Transit tunnels** stat card with the live active transit relay count
and configured cap/disabled note from `StateSnapshot.Stats.TransitTunnels` and
the live config. The daemon now embeds an offline DB-IP Lite (CC BY 4.0,
db-ip.com) country dataset (`contrib/geoip/`, gzip parsed with pure-Rust
`flate2`/`miniz_oxide`, bounded and cached) and loads it by default so Network
and NetDb country flags/names work with no setup; `--geoip DIR` / Settings Load
still override it with a local MaxMind GeoLite2 CSV folder for the run and
Clear disables labels until restart. No DNS, HTTP, update check or third-party
GeoIP service is contacted at runtime (privacy note retained in UI and docs).

**NetDb known-routers page (2026-12-21):** added a dedicated **NetDb** page
(`ui/pages/netdb-page.slint`, sidebar/tray entry and `Ctrl+8`) listing every
router stored in the local NetDb in a paged structured table with columns
`COUNTRY · ROUTER · ROLE · CAPS · VERSION · ENDPOINT · AGE`. Country flags
come from the optional offline GeoIP dataset (unknown when not configured or
unmapped), `●` marks currently connected routers, and the page supports search
and role filtering (all/floodfill/router/connected) plus Previous/Next
pagination, Filter/Clear/Refresh actions and headline Known routers, Floodfills
and Countries cards. To keep snapshots and CPU bounded, the daemon caches
router metadata every 30 seconds and serves it through a dedicated bounded
`NetDbRouters` JSON-RPC method (max 200 rows, search/kind/offset/limit) instead
of adding thousands of routers to every `StateSnapshot`; the UI fetches pages
only while its window is visible.

Remaining UI slices: true row-widget virtualization only if UI-05 lists
outgrow bounded single-text rendering, and real-desktop GPU/frame/CPU/memory
budget recording plus external real-display/screen-reader/tray/systemd/KDE/
cross-distro/package-signing validation (UI-07). UI-03, UI-04, UI-05 and UI-06
are complete within software scope.
See `docs/PACKAGING.md` for the CachyOS/Arch packaging plan.

## Full-control desktop product workstream (user decision, 2026-12-17)

**Goal:** make the separate Slint UI the complete, fast, attractive operator
surface for the headless router while keeping the daemon authoritative and
UI-independent. Every router action available through the local daemon API must
be exposed or deliberately documented; closing/crashing the UI never stops the
router, and the UI never owns private keys, sockets, tunnels or timers.

### Functional scope

- **Dashboard:** identity/version/status, uptime, network, descriptor size,
  reachability, transport mix, peer counts, tunnel pools/success rates/queues,
  NetDb router/LeaseSet counts, bandwidth limits (plain numeric readouts, no
  trend graphs), client service/stream/listener totals, resource counters and
  alerts.
- **Full daemon control:** explicit graceful shutdown, request restart through
  the managed systemd/D-Bus or daemon control path, reseed with operator
  confirmation, config validation/apply/reload, bandwidth/NTP/share settings,
  and clear success/error feedback for every action. Destructive actions require
  confirmation and show exactly what will change.
- **Network and peers:** transport sessions and endpoints, RouterInfo details,
  capabilities/addresses, reachability, profile/selection signals, per-peer
  country/flag/unknown attribution, filters/sorting, and safe actions such as
  disconnect/redial where the daemon API supports them.
- **Tunnels:** inbound/outbound pools, hop/length, build status, age/expiry,
  success rate, queue/backlog, participating/transit totals, and rebuild/rotate
  actions with bounded feedback.
- **Destinations and streams:** create/import-by-daemon-path, publish/withdraw
  LeaseSets, lease/tunnel details, destination b32/address copying, stream list
  and byte counters, and explicit warnings for transient identities. Private key
  material is never sent to or displayed by the UI; identity import is a
  daemon-side bounded operation on an explicit local path or secure prompt.
- **Client services:** list, add, edit, start/stop, remove and validate SOCKS,
  HTTP, SAM, I2CP, TCP client/server forwarders and UDP forwarders, including
  listen address, destination binding/target and safe permission/ACL summary.
- **Configuration:** schema-driven editor backed by daemon validation for the
  supported config surface (main settings, tunnels/clients, NTP, GeoIP, control
  listener); preview/apply with diff, redacted secrets, restart-required badges
  and rollback on validation failure. Config files stay daemon-owned.
- **Logs and diagnostics:** bounded redacted log ring buffer with level/source
  filters, pause/autoscroll, copy/export-safe diagnostics, and error toasts.
- **Tray and lifecycle:** open/hide/quit, minimize to tray, background daemon
  reconnect with bounded backoff, explicit disconnected/loading/partial states,
  KDE autostart and systemd --user lifecycle validation.

### Country display and privacy

- Country attribution is an **optional local-only network visualization** for
  public router/peer endpoints observed by the daemon, shown as ISO country
  codes/flags and aggregate per-country text totals/bars. Unknown, private,
  loopback, reserved and unmapped addresses display as `Unknown`. No world-map
  or chart graphic is rendered.
- No per-peer OS DNS, HTTP geolocation, clearnet lookup or external service is
  performed. The daemon loads an operator-supplied offline pure-Rust GeoIP data
  file (or uses a bundled attributable dataset only if a reviewed pure-Rust
  source is added under `PURE_RUST.md`). Dataset path/refresh status and
  enable/disable are explicit settings; missing data never blocks routing.
- Country data is **never** inserted into RouterInfo, LeaseSets, I2P wire
  messages, logs or remote I2PControl responses. It is sent only to the
  same-user local UI over the bounded Unix socket. The UI shows a short privacy
  note explaining that country attribution is approximate and optional; hidden
  or minimized UI avoids collecting/publishing it further.
- Destinations/users are never geolocated; only transport/router endpoints that
  are already public in NetDb/transport state are eligible.

### Presentation and UX standard

- Coherent design system: spacing/type/color tokens, reusable Slint components,
  dark theme first with accessible contrast, clear hierarchy, soft depth, crisp
  icons and consistent status colors; no HTML/JavaScript or foreign UI toolkit.
- Sidebar navigation: Dashboard, Network/Peers, Tunnels, Destinations, Client
  Services, Logs, Settings; top connection/health strip with version/uptime,
  country summary badge and command feedback/toasts.
- Rich but responsive layouts: described settings sections with collapsible
  Read more details, cards, tables with sort/filter, plain numeric metric cards,
  country text bars, status pills, empty/loading/error states, keyboard
  shortcuts, focus/accessibility labels, confirmation dialogs, tooltips and
  copy-to-clipboard for public addresses/diagnostics. Text scale and live
  refresh interval are configurable in Appearance & display.
- Responsive desktop sizing from compact 750px width through wide monitors;
  smooth transitions; no flicker or layout jumps during updates; DPI-aware.

### Fast and bounded performance requirements

- UI remains a thin client: worker threads perform IPC/parse work; the Slint
  event-loop thread performs only model updates and drawing.
- Daemon exposes a revisioned bounded state snapshot plus coalesced deltas/event
  stream (or bounded long-poll) so updates need not re-fetch/parse the whole
  model every tick. Target: first window paint <500 ms after process start,
  status freshness <250 ms when visible, immediate (<100 ms) local command
  feedback, and no full-list rebuild for small deltas.
- When hidden/minimized, polling stops or backs off to a low-rate health check;
  reconnect uses bounded exponential backoff; stale/disconnected state is
  explicit.
- Bounded queues/response sizes/table rows/log ring; virtualized/lazy tables and
  charts; sequence-numbered responses prevent stale writes; no busy loops,
  unbounded allocations or blocking I/O on the UI thread. Measure CPU/memory,
  interaction latency and frame responsiveness in a repeatable UI benchmark.

### Control API additions (M52 + daemon facade)

Build these behind the bounded local Unix socket/JSON-RPC engine (same-user
`0700/0600`, optional password/token, request/connection limits, redacted
errors):

1. `StateSnapshot` with monotonic `Revision` and typed router/peer/tunnel/
   destination/service/metrics/log-tail sections; `StateDelta`/bounded event
   subscription for visible UI updates.
2. `ConfigGet`, `ConfigValidate`, `ConfigApply` with diff/redacted view,
   restart-required classification and atomic rollback on failed validation.
3. `ClientServices` list/add/update/start/stop/remove for local services and
   forwarders, returning validation errors and current listener endpoints.
4. `Destinations` list/create/publish/withdraw/remove/import-daemon-path with
   no private-key export.
5. `PeerList`/`PeerDetail`, `TunnelList`/`TunnelAction`, bounded `Lookup`/
   `Reseed`/`ReconnectPeer` actions with idempotency/result IDs.
6. `LogsTail`/`LogQuery` over a bounded redacted in-memory ring.
7. `GeoIPStatus`/local dataset config and local-only country summary; never part
   of wire or remote control responses.

### Phased UI slices (tracking IDs; separate from the 49 module ledger)

| Slice | Deliverable | Acceptance |
| --- | --- | --- |
| **UI-01** | Control API core: revisioned snapshot/delta, config/service/destination/peer/tunnel/log/action methods, auth/limits | Unit tests for schemas, redaction, auth, limits, stale revisions, reconnect and compatibility; daemon-backed integration tests |
| **UI-02** | Slint shell, design system, navigation, status strip, responsive layout, dashboard with plain live metrics (no graphs), reconnect/loading/error states | Widget/component compile tests, state-driven model tests, interaction latency target, no blocking UI thread |
| **UI-03** | Client services, forwarders and destinations full management; confirmations and validation feedback | End-to-end local tests add/edit/start/stop/remove services and destinations through daemon |
| **UI-04** | Schema-driven config editor, diff/preview/apply, restart-required and rollback; settings pages incl. NTP/control/GeoIP | Validation/apply/rollback daemon tests + UI callback/model tests |
| **UI-05** | Network/peers/tunnels tables and detail views; text country summary with flags and offline GeoIP loader (no map graphic) | Local fixture/IP country tests, unknown/private handling, privacy/no-lookup tests, large-list filtering performance |
| **UI-06** | Logs ring/filter/search/diagnostics, toasts/confirmations, keyboard/accessibility, tray/autostart polish | Accessibility/focus checks, log bound/filter tests, tray/reconnect lifecycle tests |
| **UI-07** | Performance/packaging/deployment: event coalescing, delta updates, virtualization, benchmarks, systemd/KDE install validation, docs | Recorded startup/freshness/frame/CPU/memory budgets on loopback; clean install/stop/reconnect validation |

**Tracking:** these slices are the product workstream; implement and record
status here and in `PROGRESS.md` while M50/M52 remain the nearest module owners.
Do not count UI slices as closed modules; update their acceptance evidence
explicitly.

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
Description=Ghosts-I2P router daemon
After=network.target

[Service]
ExecStart=%h/.local/bin/ghosts-i2p --daemon-offline %h/.ghosts-i2p
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
```

The daemon holds the M05 store lock (duplicate instance rejected), serves the
`0600` control socket under `$XDG_RUNTIME_DIR/ghosts-i2p/control.sock`, and stops on
an authenticated/local `RouterManager` Shutdown request. KDE Autostart should
launch only the Slint UI (`ghosts-i2p-ui --minimized`), which retries connecting if
the daemon is not ready yet.
