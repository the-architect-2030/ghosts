# Architecture overview: how Ghosts is put together

## The problem

A router is more than a protocol parser. It must keep long-lived identities,
sockets, tunnels, timers and client listeners alive while the user opens and
closes a desktop window, receives malformed packets, reloads settings, and
occasionally restarts. If the UI owns router state, closing or crashing it
breaks the network. If protocol code touches sockets and wall clocks directly,
it becomes hard to test offline and easy to introduce race conditions or
unbounded resource use.

Ghosts therefore separates three concerns:

1. **Protocol and state-machine crates** that are deterministic and testable
   with injected clocks/transports.
2. **A headless daemon** that owns identity, sockets, timers and persistence.
3. **A thin desktop client** that only observes and controls the daemon through
   a bounded local IPC protocol.

## How Ghosts solves it

### Process split

```text
+-----------------------------+        Unix socket JSON-RPC       +----------------------+
| ghosts daemon               | <--------------------------------> | ghosts-ui (Slint)    |
| - identity + NetDb          |                                    | - dashboard/pages    |
| - NTCP2/SSU2 sockets        |                                    | - config/editor      |
| - tunnel pools + transit    |                                    | - logs/services      |
| - destinations + sessions   |                                    | - tray/autostart     |
| - client listeners          |                                    +----------------------+
| - timers + persistence      |
+-----------------------------+
```

The daemon binds the control socket and client listeners after it has opened
and validated storage/config. The UI can appear, disappear, reconnect or crash
without affecting routing. A daemon stop/restart is an explicit controlled
action (with a restart exit code for a supervisor), not a side effect of the
UI process ending.

### Layered composition

The root `ghosts` binary and `src/live.rs` wrap `RouterEngine`, which composes
the library crates:

| Layer | Responsibility |
| --- | --- |
| `ghosts-core` | checked wire primitives, encodings, clocks, config, private storage, budgets/telemetry, runtime kernel, compression |
| `ghosts-crypto` | reviewed Rust crypto adapters, Noise transcripts, modern keys/signatures, blinding, and pure-Rust legacy/GOST/ML-KEM implementations |
| `ghosts-protocol` | identities/certificates, RouterInfo, LeaseSet formats, I2NP, garlic, destination/ratchet and datagram envelopes |
| `ghosts-netdb` | validated store, Kademlia routing, lookup/publication state machines, profiles/selection, reseed/SU3/HTTPS policy |
| `ghosts-transport` | NTCP2/SSU2 handshakes/data, ACK/window/fragmentation, relay/peer-test messages, supervisor |
| `ghosts-tunnel` | tunnel crypto, short build protocol, pools, gateway/endpoint, transit registry |
| `ghosts-destination` | local destinations, streaming, datagrams, destination/garlic sessions |
| `ghosts-client` | address book, SAM, proxies, TCP/UDP forwarders, I2CP, service registry, daemon client |
| root `ghosts` | CLI, live event loop, control API, RouterEngine, NAT/UPnP, TLS reseed adapter, install helpers |
| `ghosts-ui` | Slint dashboard/tray application and headless benchmark model |
| `xtask` | Arch/Debian/RPM/tarball package generation |

### Startup sequence

1. Parse CLI/config and validate bounds, security-sensitive options and network
   settings.
2. Create a new private store (`--daemon-init-live`) or open an existing one
   (`--daemon-live`) with exact ownership/permission checks and a lock.
3. Initialize/resume router identity, load persisted cache/profiles/address
   book/destinations.
4. Build transport supervisors, tunnels/transit registry, NTP/SSU2 runtime and
   enabled client services.
5. Bind NTCP2/SSU2/control/client listeners and enter the poll loop.
6. Advertise the signed RouterInfo and optionally refresh/publish on schedule.

Invalid config or storage failure happens before network bind and fails closed.

### Data flow examples

- **Inbound message:** transport/session decrypt -> I2NP parse/time check ->
  store/admit, lookup answer, tunnel forwarding or destination delivery ->
  optional client listener output.
- **Outbound application stream:** local adapter -> destination ratchet session
  -> garlic message -> outbound tunnel -> remote inbound lease -> stream
  reassembly at the destination.
- **UI action:** Slint callback -> background JSON-RPC request -> control
  validation -> runtime action -> revisioned snapshot/log update.
- **Reload:** proposed config validated against all invariants -> rejected if
  any restart-required field changes -> live-editable fields applied and
  persistence scheduled.

## Failure modes and boundaries

- Protocol crates are testable offline; live adapters are thin and bounded, so
  a bad packet or remote peer should not corrupt process state.
- Daemon/UI separation means UI failures cannot stop routing or release keys.
- Configuration and trust changes that alter security boundaries require a
  restart instead of silently applying a partial policy.
- Public-network interoperability and production anonymity remain external
  gates; architecture completeness is not a security guarantee.

Next: [Workspace and crates](workspace.md) or [Runtime and event loop](runtime.md).
