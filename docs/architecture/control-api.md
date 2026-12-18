# Control API and daemon lifecycle

The control API is a bounded JSON-RPC interface over a local Unix domain socket
(`$XDG_RUNTIME_DIR/ghosts/control.sock` by default). It is the boundary between
the daemon and the Slint client and is also usable by scripts.

## Request shape

Requests are one JSON object per line with an `id`, `method` and optional
`params` object. Responses carry the same `id`, either `result` or `error`.
Input size, nesting, array entries and string lengths are bounded; malformed
requests return an error without mutating runtime state.

Optional password authentication issues time-limited tokens. The listener can
also be exposed through a TLS 1.3 control listener with configured
certificate/key files; certificate verification and TLS policy remain explicit.

## Method groups

The engine exposes the following bounded method families (see
[M52.md](../M52.md) for the full matrix):

- **Authentication/diagnostics:** `Authenticate`, `Echo`, `RouterInfo`,
  `RuntimeStatus`, `LogsTail`, `StateSnapshot`, `GeoIPStatus`.
- **Configuration:** `ConfigGet`, `ConfigValidate`, `ConfigApply`.
  Validate returns `Valid`, `Changed` fields, `RestartRequired` and a bounded
  message without echoing secret values. Apply mutates live-editable settings
  and persists the config request for restart-required settings as designed.
- **Network state:** `NetworkSetting`, `Peers` (list/connect/disconnect),
  `Lookup` (RouterInfo/LeaseSet), `Reseed` (signed SU3 import), `Tunnels`
  (list/rebuild).
- **Destinations and clients:** `LocalDestinationInfo`, `Destinations`
  (list/create/import/publish/withdraw/remove), `ClientServices`
  (list/add/update/remove/start/stop), `ClientServicesInfo`.
- **Lifecycle:** `RouterManager` (`Shutdown`, `Reload`, stop/restart actions).

`StateSnapshot` is revisioned and sectioned (state, peers, tunnels,
destinations, services, config, logs, GeoIP) so clients can poll efficiently.
The UI reads snapshots and submits validated actions; it never writes daemon
state files directly.

## Lifecycle and shutdown

- The daemon creates the control socket only after identity/storage
  initialization and removes it on clean shutdown.
- A duplicate daemon cannot open the same private store because the store lock
  is held for the process lifetime.
- Shutdown drains pending work within bounds, runs persistence checkpoints and
  stops listeners. Restart is signalled to a supervising service manager using
  the restart exit code.
- The UI handles daemon absence gracefully; closing or crashing the UI has no
  effect on router availability.

## Security notes

- Control socket permissions are restricted to the current user by the runtime
  directory; methods are bounded and validate all externally supplied hashes,
  destinations, addresses and port ranges before acting.
- The API does not expose private key material or arbitrary filesystem access.
- Diagnostics/log export is redacted and bounded; paths and identifiers are
  omitted where required.
