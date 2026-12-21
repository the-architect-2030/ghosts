# Control API and daemon lifecycle

## The problem

The desktop UI and scripts need to inspect and control a running router without
sharing memory or owning network sockets, and without exposing an unrestricted
local RPC surface. A bad request must not corrupt router state, leak private
keys or leave a listener half-changed. The daemon also needs to distinguish
reloadable settings from restart-required ones, and to shut down or restart
cleanly while holding a private store lock.

## How Ghosts-I2P solves it

### Bounded Unix-socket JSON-RPC

The daemon serves line-delimited JSON requests on a user runtime socket
(`$XDG_RUNTIME_DIR/ghosts-i2p/control.sock` by default). The bounded protocol
engine in `src/control.rs` limits request size/nesting/arrays/strings and
parses into typed values before dispatch.

Optional password authentication issues expiring tokens with bounded capacity
and constant-time comparison. An optional TLS 1.3 control listener uses
configured certificate/key files for clients that require transport security;
it does not expose arbitrary filesystem access. The UI uses the plain local
Unix socket by default; CLI `--socket` can select another path.

### Method families and safety

- **Diagnostics:** `Echo`, `RouterInfo`, `RuntimeStatus`, `StateSnapshot`,
  `LogsTail`, `GeoIPStatus` return redacted/bounded views.
- **Configuration:** `ConfigGet`, `ConfigValidate`, `ConfigApply` parse and
  validate a full proposed config, return `Valid`/`Changed`/`RestartRequired`
  and a bounded message without secret values, and only mutate live-editable
  fields on apply.
- **Network:** `NetworkSetting` updates bandwidth; `Peers` lists/filters or
  connects/disconnects trusted router hashes; `Lookup` starts bounded
  RouterInfo/LeaseSet lookups; `Reseed` imports signed SU3; `Tunnels` lists or
  rebuilds pools.
- **Destinations/services:** `LocalDestinationInfo`, `Destinations`
  (list/create/import/publish/withdraw/remove), `ClientServices`
  (list/add/update/remove/start/stop), `ClientServicesInfo`.
- **Lifecycle:** `RouterManager` handles shutdown/reload/restart actions and
  returns structured state; `I2PControl` manages the optional control password.

Validation is the gate: destinations/hashes must be canonical and valid,
addresses/ports must parse within bounds, service definitions must pass the
same config validation as startup, and retired/unsupported compatibility
settings fail closed (the catalog has 177 supported, 0 deferred and 16 rejected
legacy aliases).

### Revisioned snapshots for the UI

`StateSnapshot` contains revisioned sections (state, peers, tunnels,
destinations, services, config, logs, GeoIP). When nothing changed, clients
reuse the previous revision; when a section changes, only bounded redacted
data is emitted. Logs have bounded tails and filters. This keeps polling cheap
and predictable without letting the UI write daemon files or query arbitrary
state.

### Lifecycle and shutdown

- The daemon opens/creates its private store with a persistent lock; a second
  process gets `Locked`/`AlreadyExists` errors instead of sharing keys.
- Startup validates config and storage before binding network/control sockets.
- Clean shutdown drains bounded work, saves configured checkpoints, closes
  listeners and removes the control socket. A restart request uses the restart
  exit code so a service manager can relaunch.
- The UI treats socket loss as a disconnected state with exponential backoff;
  closing or crashing it has no effect on daemon state.

## Failure modes and limits

- Malformed JSON, invalid ids/types, oversized frames, invalid tokens, rejected
  config proposals and untrusted peer targets return structured errors without
  mutating state.
- Control listeners are local by default; exposing them beyond the user runtime
  directory is an explicit operator choice and requires appropriate auth/TLS.
- The I2PControl compatibility surface is still an expanded matrix, not a claim
  that every upstream Java method/key is implemented; unsupported requests
  return method/parameter errors.
- Secret values and private key material are never returned in snapshots or
  diagnostics; redaction and bounded output are tested offline.

See [M52](../M52.md), [M04](../M04.md), [M50](../M50.md) and
[UI architecture](../UI-ARCHITECTURE.md).
