# Runtime and event loop

The daemon is a single-threaded `mio` poll loop for network and control state,
with bounded work per tick. The desktop client runs separately and communicates
only through the control socket.

## Main loop

`LiveNode::poll_once` (in `src/live.rs`) performs:

1. Poll registered tokens with a timeout.
2. Dispatch readable/writable events:
   - NTCP2 listener and connections,
   - SSU2 UDP socket,
   - Unix control listener and control connections,
   - optional TLS control listener,
   - SNTP UDP socket and SAM UDP,
   - SOCKS/HTTP/SAM/I2CP listeners,
   - TCP/UDP forwarder listeners.
3. Run periodic maintenance:
   - lookup attempts and timeouts,
   - tunnel pool ticks and inbound tunnel expiry,
   - streaming and client connection ticks,
   - TLS/SSU2/SNTP timers,
   - pending outbound flush and engine frame pump,
   - publication timeout and auto-dial,
   - NAT mapping refresh,
   - connection expiry.
4. Refresh the signed local RouterInfo on schedule and write periodic
   checkpoints for cache, profiles and address book.
5. Push revisioned snapshots, logs and metrics to the control engine.

Every socket operation is nonblocking; failures close only the affected
connection or session unless a fatal configuration/storage error requires
shutdown.

## Configuration and reload

`LiveNode::apply_config` validates a full proposed configuration before changing
runtime state. Reloadable settings are applied in place:

- log level and bandwidth policy,
- transit share/`notransit` (draining or rebuilding the transit registry as
  needed) and `limits.transittunnels` (rebuilding on cap change),
- SNTP enable/schedule/servers,
- persistence flags and NetDb checkpoint interval.

Restart-required fields (data directory, network id, listen ports/address
families, trust settings, peer-time source flags) are rejected with a clear
message instead of applying partially. The control API exposes validation
previews, changed-field lists and restart requirements.

## Persistence and shutdown

The M05 store uses private marked roots, lock files, versioned bounded records
and atomic replacement. On startup Ghosts restores validated identity, cache,
profiles, address book and local destinations. On reload and graceful shutdown
it saves cache/profiles/address book according to persistence flags. Corrupt
records fail closed rather than being silently replaced.

A stop/restart request is surfaced as a bounded control action; the process
exits with the documented restart exit code when a restart is requested.
Duplicate instances are prevented by the store lock.

## Resource limits

Budgets exist at several layers: configuration and wire lengths, connection and
peer caps, control request sizes, tunnel build/transit limits, replay caches,
destination/stream/session tables, and bounded queues in the runtime kernel.
Timers use monotonic time, while protocol expiries use wall time with bounded
clock-skew checks.

## UI polling model

The Slint client polls the revisioned control snapshot at 200 ms while visible
and backs off to 5 s while hidden. It reconnects with bounded exponential
backoff if the daemon socket disappears and displays a disconnected state; UI
polling never stops or restarts the daemon implicitly.
