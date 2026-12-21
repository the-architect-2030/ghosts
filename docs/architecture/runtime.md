# Runtime and event loop

## The problem

A live router has many independent activities happening at once:

- NTCP2 TCP accept/read/write and connection handshakes,
- SSU2 UDP datagrams, handshakes, relays and retransmissions,
- NetDb lookups, tunnel pool builds/rotation and transit cells,
- destination ratchets, streams and local client listeners,
- SNTP/NTP and peer-derived time updates,
- NAT-PMP/UPnP maintenance,
- Unix control socket requests and periodic persistence.

Doing blocking I/O or long work on shared threads would create races, stalls
and shutdown problems. Doing unbounded work per event could let a hostile peer
starve everything else. We need one ownership model for router state, bounded
per-event work, deterministic timers and clean shutdown.

## How Ghosts-I2P solves it

### Single-threaded `mio` poll loop

`LiveNode::poll_once` in `src/live.rs` owns the live runtime state and runs a
nonblocking `mio` event loop. Each poll cycle:

1. **Waits for events** with a bounded timeout.
2. **Dispatches by token:**
   - NTCP2 listener and connection IDs,
   - SSU2 UDP socket,
   - Unix control listener and control connections,
   - optional TLS control listener,
   - SNTP UDP and SAM UDP,
   - SOCKS/HTTP/SAM/I2CP listeners,
   - TCP/UDP forwarder listeners.
3. **Runs periodic ticks:**
   - lookup drive/timeouts,
   - tunnel pool builds/expiry,
   - stream/client/TLS control ticks,
   - SSU2 retransmit/expiry/relay cleanup,
   - NTP scheduling,
   - pending/deferred outbound flush and transport frame pump,
   - publication timeout, auto-dial, NAT refresh and connection expiry.
4. **Refreshes state:** periodically re-signs the local RouterInfo and writes
   cache/profile/address-book checkpoints on configured intervals.
5. **Serves control:** updates revisioned snapshots, metrics, logs, pending
   config reload/actions and service/tunnel/destination state.

All socket operations are nonblocking. A failed connection/session is closed
locally; a malformed packet is rejected without aborting the loop. Fatal
storage/config failures happen before the loop where possible.

### Bounded work and ownership

- Connections/sessions remove themselves from their map while mutating, then
  reinsert only on success. This avoids borrowing conflicts and ensures a
  failed state transition drops the connection rather than leaving partial
  state behind.
- Queues, streams, tunnels, pending builds, SSU2 relay/PeerTest state and
  client flows all have explicit capacities and expiration.
- Time uses both monotonic deadlines (timers/retries) and wall-clock protocol
  timestamps validated with bounded skew windows. Peer-derived time uses
  authenticated SSU2 handshake timestamps plus bounded distinct-peer consensus;
  SNTP takes precedence when active.
- Outbound frames are sealed/enqueued through `RouterEngine` and pumped after
  event handling, so I2NP/IPv4/session state stays consistent.

### Control and UI integration

The control listener is part of the same poll loop. It receives bounded JSON
lines, processes actions with validation, and returns revisioned snapshots and
results. The UI runs in a separate process and polls: 200 ms while visible,
5 s while hidden, with bounded reconnect backoff. UI disappearance never stops
the loop.

### Shutdown and restart

A stop/restart request sets a controlled state and exits cleanly with a restart
exit code when appropriate. Before exit, persistence checkpoints save cache,
profiles, address book and shutdown state. The store lock prevents a second
daemon from opening the same directory while the first is alive.

## Failure modes and limits

- Blocking operations are avoided in loop code; heavy work like cryptographic
  verification or storage writes is bounded and local.
- A single slow peer cannot force an infinite read loop: sockets/queues are
  bounded and per-tick work has explicit limits.
- Live external NTP/network tests are separate from offline tests; protocol
  time cannot become an unbounded trust override.
- An event-loop crash still loses the daemon process; the UI's disconnected
  state and a service manager restart are operational recovery, not an
  in-process guarantee.

See `src/live.rs`, `src/live/ssu2.rs`, [LIVE-RUNTIME.md](../LIVE-RUNTIME.md) and
[Control API](control-api.md).
