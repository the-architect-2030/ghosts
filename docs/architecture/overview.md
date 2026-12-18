# Architecture overview

Ghosts is split into a headless daemon, shared Rust library crates and a thin
Slint desktop client. The architecture favors explicit ownership and bounded
state so protocol invariants can be tested offline without sockets.

## Process model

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

- The daemon is the only process that holds identities, network sockets,
  routing/tunnel state, client listeners and timers.
- The UI is disposable: closing the window hides to tray, and killing/crashing
  the UI does not affect the daemon.
- A daemon restart can be requested through control; the process uses a
  restart exit code and a service manager/user script can relaunch it.

## Layered composition

The daemon runtime (`src/live.rs` and `src/live/`) wraps `RouterEngine`, which
composes the module crates:

1. `ghosts-core`: wire primitives, encodings, time, config, storage, telemetry,
   runtime kernel.
2. `ghosts-crypto`: modern primitives, Noise transcripts, legacy verifier
   subsets, blinding/ratchet support.
3. `ghosts-protocol`: identities, RouterInfo, LeaseSet formats, I2NP messages,
   garlic and destination envelopes.
4. `ghosts-netdb`: NetDb store, Kademlia routing, peer profiles, lookup and
   publication state machines, reseed.
5. `ghosts-transport`: NTCP2/SSU2 packet protection, sessions, supervision and
   out-of-session NAT messages.
6. `ghosts-tunnel`: tunnel crypto, build records, pools, gateway/endpoint data
   and transit registry.
7. `ghosts-destination`: local destination lifecycle, streaming, datagrams and
   garlic/ratchet sessions.
8. `ghosts-client`: SAM, proxies, forwarders, I2CP, address book, service
   registry and daemon client.
9. Root `ghosts`: CLI, live event loop, control server, engine, NAT and TLS
   reseed adapters, packaging-facing install helpers.
10. `ghosts-ui`: Slint dashboard/tray client.
11. `xtask`: native package generation.

## Startup path

`--daemon-init-live` validates the config, creates a new marked private store
with mode `0700`, initializes the router identity and starts the daemon.
`--daemon-live` opens an existing store, revalidates configuration and restores
the identity, cache, profiles, address book, destinations and service state.
Unsupported or unsafe configuration fails before any network bind.

The live startup then creates listeners (NTCP2, optional SSU2, optional Unix
control socket and client services), restores/publishes RouterInfo addresses
and enters the `mio` event loop. Loopback development uses a synthetic public
advertised address while binding a real local listener.

## Data flow examples

- **Incoming NTCP2/SSU2 message:** socket event -> handshake/data processing ->
  I2NP envelope verification -> store/admit, lookup reply, tunnel or destination
  delivery -> optional client listener output.
- **Outbound client stream:** local listener -> destination ratchet session ->
  garlic message -> outbound tunnel -> remote LeaseSet lease -> inbound tunnel
  at destination -> stream assembler.
- **UI action:** Slint callback -> background JSON-RPC request -> control
  dispatcher -> validated action -> revisioned snapshot update.
- **Persistence:** config/profile/address-book changes and periodic/shutdown
  checkpoints write bounded atomic records into the private data root.

The detailed runtime notes live in [LIVE-RUNTIME.md](../LIVE-RUNTIME.md) and
[UI-ARCHITECTURE.md](../UI-ARCHITECTURE.md).
