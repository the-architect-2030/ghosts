# Ghosts-I2P vs i2pd — design coverage review, 2026-12-15

> **Scope update 2026-12-17 (user decision):** Linux-only modern I2P. Windows
> (`Win32/`) and `Haiku/` platform units are out of scope; out-of-scope modules
> and source references have been removed. Passing tests are the acceptance
> bar; no specialist review gate.
>
> **Trust update 2026-12-17:** explicit `trust.enabled`/`trust.routers` now
> restrict live outbound/inbound connections, direct I2NP sends and tunnel
> candidates to the configured RouterHashes, with fail-closed validation.
> `trust.hidden` suppresses local RouterInfo publication (RouterContext.cpp:1478)
> and withholds it from lookup replies. Trusted/untrusted NTCP2 and SSU2
> loopback admission tests pass, as do direct-vs-tunneled lookup trust checks
> and encrypted tunneled RouterInfo query/reply delivery with authenticated
> hints; router-family policy (M55) activates `family`/`trust.family`,
> P-256 family certificates, signed RouterInfo family claims and verified
> membership admission/trust/selection checks.
>
> **Configuration update 2026-12-19:** all 193 main-catalog keys now have an
> explicit classification: 177 supported, 0 deferred and 16 rejected legacy
> aliases. Runtime activation for compatibility-gated settings remains
> fail-closed and is tracked in [FULL-PARITY.md](FULL-PARITY.md) and
> [M04.md](M04.md).


Every active main C++ implementation unit has a planned owner. This is not
behavioral equivalence. [PROGRESS](PROGRESS.md) reports current implementation
status.

## Method

Compared the recursive Git tree at 95ef8d1692f9c95b12757ba9851d955ec6689755
(i2pd 2.61.0 / protocol 0.9.70) with [INVENTORY](INVENTORY.md) and
[MODULES](MODULES.md). Checked all 74 main .cpp paths (47 router, 15 client,
8 daemon, 4 Windows) and 12 headers without same-stem .cpp files. Selected
behavior traces follow. This is neither a line-by-line audit nor runtime
interoperability evidence. C++ line references use the pin; unqualified
C++ filenames below are in libi2pd/.

Previous comparison e485e138c713dff2ff81bfba112c086da3fe7793 declares i2pd 3.0.0 /
protocol 0.9.71 in libi2pd/version.h. Still 74 main units including the
unchanged move daemon/HaikuDaemon.cpp → Haiku/HaikuDaemon.cpp. Track changes
separately: SSU2 session-state checks, SU3 stream failures, IPv6 URL parsing,
HTTP proxy behavior and destination reload. Use git diff, not just ChangeLog:
several 3.0 features were already in the pin.

## Recheck after the 2026-12-15 pull

Current comparison: 38bf40e066b4d4c792eca3758a509165fc7ab818, matching
the local origin/openssl tracking ref. Still 3.0.0 / 0.9.71. The previous
comparison was e485e138 (233 additional commits, 80 changed paths).
The fixture pin stays at 95ef8d169. All 74 current main .cpp paths match
the index after accounting for the Haiku relocation. No new main source
unit or need to renumber modules was identified.

| Finished scope | Findings against the pulled revision |
| --- | --- |
| M01 wire | No change to I2PEndian, LittleBigEndian or Tag since the pin. Existing bounds and byte-order tests pass. |
| M02 encodings | Base table access now uses C++ spans; no alphabet change. Ghosts-I2P requires exact classic host lengths. Extended names remain M13/M41. |
| M05 storage | Upstream uses filesystem paths more widely, including certificate and hashed storage. Ghosts-I2P retains explicit private Linux roots. Migration, OS-specific paths and discovery remain separate. |
| M06 telemetry | Upstream changed batching, early logging and pooling. Ghosts-I2P uses bounded typed events, deliberately different from arbitrary queued text. Check startup and drain when wiring M50. |
| M07 runtime | Queue.h adds intrusive queues and locking changes. Rust channels and supervised workers have different internals. Require shutdown/backpressure integration at M50, not a copy of the C++ pool. |
| M08 HTTP/compression | Added bare-authority URL round-trip coverage and bounded HTML escaping. Full URL preserves an absent path; HTTP origin target still uses slash. Outbound compression now supports real deflate with a stored fallback. M44 must still validate URLs separately. |
| M09 crypto | Crypto.cpp changes affect X25519 (M10) and legacy ElGamal (M12), not the symmetric/Noise primitives. Low-order rejection already has Rust tests. Require M12 provider to reject over-width recovered integers before conversion. |

Router handling: M37 Noise N now rejects nested local Garlic and tunnel
tests shorter than 12 bytes before dispatch, following RouterContext.cpp
and I2NPProtocol.h. Apply the same rules at future M19/M20 router dispatch
boundaries. Do not reject forwarded encrypted receipts globally.

Follow-up checks for partial/unstarted work: M37 reply retry state, M17
RouterInfo address changes, M18 LeaseSet expiration boundaries, M25 redirect
limits and certificate loading, M28–M30 handshake-state restrictions, resend
timing and fragment limits, M34 hop variance after reload (now sampled per
build within configured bounds), and M43/M45/M48 client input validation. M24 family certificate updates require trust review;
M50 deployment should account for changed OpenRC files. These are review
targets, not claims of tested compatibility. No live router or Slint
integration was exercised.

## Missing or underspecified acceptance criteria

These are recommendations, not new module IDs.

| Owners | Evidence and gap | Completion check to add |
| --- | --- | --- |
| M04/M20/M23/M24/M26/M34 | daemon/Daemon.cpp:432–462, Transports.cpp:508,836,995,1374 and NetDb.cpp:800 tie trust settings and limited connectivity to runtime decisions. Ghosts-I2P catalogs trust.* and stan; M24 family metadata alone does not enforce policy. | Test inbound/outbound admission, direct vs tunneled lookup, first-hop selection, hidden publication and reload. Unsupported settings must not silently relax policy. |
| M08/M19/M38–M40 | Streaming.cpp:2540–2562 and Destination.cpp:1260–1302 share a gzip Data envelope carrying two ports and a protocol selector. Ghosts-I2P M40 now provides the bounded codec and the live destination dispatcher routes protocol 6 streaming, protocol 17–20 datagrams/raw, rejects malformed envelopes/unknown selectors, and preserves raw I2CP payload handling. | Envelope port byte order, caps, unknown selectors, streaming, raw, repliable, Datagram2 and Datagram3 are covered by M40 offline vectors plus live loopback tests; independent reference fixtures remain external. |
| M08/M19/M28/M39/M40 | SSU2Session.cpp:2976, I2NPProtocol.cpp:293 and Streaming.cpp:2548 use actual compression. M08 now provides a bounded compressor and M19 follows the 940-byte stored/deflected rule with a short-message budget. | Remaining: keep packet-fit budgets aligned when M38–M40 share the gzip Data envelope; test those separately. |
| M19/M20/M23/M26/M27/M50 | daemon/Daemon.cpp starts NetDb, transports, tunnels, context and clients. Root composition is now implemented offline (`engine::RouterEngine`, `tests/integration.rs`: two identities, signed RouterInfo exchange, lookup completion, transport frame handoff, shutdown/restart); live transport sockets/reference interop remain separate. | Keep live socket adapters and reference G2 interop separate; extend integration with destination/tunnel engines as they go live. |
| M04/M22/M34/M38 | TunnelPool.cpp:252,343,537,547 measures and filters latency. NetDb.cpp:660 reads limits.zombies. M57 now records authenticated build-RTT latency samples, filters outbound/inbound pools by configured min/max, preserves pending/unknown samples and rebuilds unusable paths; isolated per-destination pools and variance are active. | Covered offline/loopback for samples, thresholds, pending/unknown latency, variance and recovery; separate periodic paired inbound/outbound tunnel-test probes and live calibration remain follow-up. Test NetDb cleanup under low build success separately. |
| M43/M46/M52 | libi2pd_client/SAM.cpp:424,903,1010 includes 3.3 branches; libi2pd_client/I2PTunnel.cpp:720 splits multiple targets; daemon/I2PControlHandlers.cpp:105 implements LocalDestinationInfo. | Pin SAM 3.3 commands, multi-target selection/reload cases and control method fixtures explicitly. |
| M50 or dedicated desktop workstream | M50.md describes the Linux daemon plus Slint desktop client. | Define live redacted updates, start/stop, settings, lifecycle errors, responsiveness and supported builds. This is a Ghosts-I2P product goal, not a C++ file omission. |

## 2026-12-16 plan-alignment recheck

Rechecked the current checkout at `38bf40e0` (i2pd 3.0.0 / 0.9.71):
`libi2pd` 47, `libi2pd_client` 15, `daemon` 7, `Win32` 4, `Haiku` 1 = **74
active main `.cpp` units**, all assigned to the active 49 modules after
accounting for the `daemon/HaikuDaemon.cpp` → `Haiku/HaikuDaemon.cpp` relocation
and omitted out-of-scope units. No new module ID is required for the 3.0 changes
checked in this audit; they fit the existing module owners as follow-up tests.

Corrected planning details:

- `TunnelConfig.cpp` also owns short-build request record encryption, layer/IV
  key derivation and response decryption (`M32`, not only `M31` config), and
  endpoint OTBRM garlic key/tag derivation (`M36` consumer). `M32` source
  mapping updated to include it.
- `util.cpp` is not only M03/M05/M07/M08/M53: its `Mapping` codec is shared by
  M04/M17/M18/M36/M43, and seed/runtime/thread-name helpers affect M09/M10/M07/M50.
- `Family.cpp` implemented under M55 using the shared project-authored
  `ghosts-i2p-crypto::ecdsa` P-256 verification arithmetic, bounded X.509 family
  certificate parsing and deterministic local P-256 claim signing in
  `ghosts-i2p-netdb::family`; no foreign crypto provider or new dependency was
  added (residual big-int/non-constant-time review risk documented).
- `Transports.cpp` contains listener/session adapters and proxy/environment
  helpers beyond M26's deterministic supervisor; its socket adapters are
  integration consumers of M27/M28/M30/M53 rather than a missing module.
- The shared gzip Data envelope dispatcher is wired into live streaming,
  datagram/SAM/forwarder delivery and malformed/unknown-filter rejection; trust/
  hidden-routing policy is also enforced. Remaining packet-fit budget alignment
  with reference peers stays tracked above, not as a missing C++ assignment.

## Scope and bookkeeping

- M02 intentionally rejects noncanonical encodings. M05 is complete for Linux
  x86_64 storage primitives, not migration. M25 mandates signature verification.
- M42 supplies Rust embedding. C ABI, Go/SWIG wrappers and external GUI projects
  are intentionally excluded from scoped parity.
- M11 provider approval, M12 secret operations, M25 HTTPS/SU3 and independent
  interop are known unfinished work, not missing source assignments.
- Use PROGRESS for status. Keep IDs stable and track acceptance tests per behavior and reference revision.

## Pinned source index (ownership only)

| C++ path | Assignment from INVENTORY |
| --- | --- |
| `Win32/DaemonWin32.cpp` | M50 Windows daemon integration |
| `Win32/Win32App.cpp` | M50 native app controls, using Rust OS interfaces |
| `Win32/Win32NetState.cpp` | M50 network-change handling |
| `Win32/Win32Service.cpp` | M50 Windows service |
| `daemon/Daemon.cpp` | M50 lifecycle, M20 composition |
| `Haiku/HaikuDaemon.cpp` | M50 Haiku integration (moved from `daemon/` in upstream 5c11f1ad) |
| `daemon/I2PControl.cpp` | M52 control protocol |
| `daemon/I2PControlHandlers.cpp` | M52 handlers |
| `daemon/UPnP.cpp` | M53 UPnP |
| `daemon/UnixDaemon.cpp` | M50 Unix services/signals |
| `daemon/i2pd.cpp` | M50 entry point |
| `libi2pd/Base.cpp` | M02 I2P encodings |
| `libi2pd/Blinding.cpp` | M13 blinding; M18/M41 consumers |
| `libi2pd/Config.cpp` | M04 option/schema compatibility |
| `libi2pd/Crypto.cpp` | M09 symmetric/Noise, M10 modern keys, M11 signatures, M12 legacy encryption, M31 tunnel crypto |
| `libi2pd/CryptoKey.cpp` | M10/M12 key adapters, M16 key formats |
| `libi2pd/Datagram.cpp` | M40 datagrams |
| `libi2pd/Destination.cpp` | M38 local destinations |
| `libi2pd/ECIESX25519AEADRatchetSession.cpp` | M37 ratchets |
| `libi2pd/Ed25519.cpp` | M10 modern signatures, M13 special curve/blinding operations |
| `libi2pd/Elligator.cpp` | M13 Elligator |
| `libi2pd/FS.cpp` | M05 storage |
| `libi2pd/Family.cpp` | M24/M55 family certificates, claims and trust/selection metadata |
| `libi2pd/Garlic.cpp` | M36 garlic/legacy sessions, M37 modern session integration |
| `libi2pd/Gzip.cpp` | M08 compression |
| `libi2pd/HTTP.cpp` | M08 HTTP helpers; M25/M44/M52 consumers |
| `libi2pd/I2NPProtocol.cpp` | M19 I2NP, M32 build helpers |
| `libi2pd/I2PEndian.cpp` | M01 wire primitives |
| `libi2pd/IdentMetrics.cpp` | M21 routing keys/XOR distance, M24 peer ordering, M09 SHA256/SipHash primitives; not telemetry |
| `libi2pd/Identity.cpp` | M16 identity/key/offline formats |
| `libi2pd/KadDHT.cpp` | M21 DHT |
| `libi2pd/LeaseSet.cpp` | M18 LeaseSets |
| `libi2pd/Log.cpp` | M06 logging |
| `libi2pd/NTCP2.cpp` | M27 NTCP2 |
| `libi2pd/NetDb.cpp` | M22 NetDb |
| `libi2pd/NetDbRequests.cpp` | M23 lookup/publication requests |
| `libi2pd/Profiling.cpp` | M24 peer profiles |
| `libi2pd/Reseed.cpp` | M25 bootstrap/SU3/HTTPS |
| `libi2pd/RouterContext.cpp` | M20 router context |
| `libi2pd/RouterInfo.cpp` | M17 RouterInfo |
| `libi2pd/SSU2.cpp` | M28 SSU2 transport/handshake, M30 reachability |
| `libi2pd/SSU2OutOfSession.cpp` | M30 out-of-session/NAT |
| `libi2pd/SSU2Session.cpp` | M28 handshake, M29 reliability, M30 NAT/relay |
| `libi2pd/Signature.cpp` | M10/M11/M13 signature dispatch |
| `libi2pd/Streaming.cpp` | M39 streaming |
| `libi2pd/Timestamp.cpp` | M03 clocks and synchronization |
| `libi2pd/TransitTunnel.cpp` | M35 transit, M32 build admission |
| `libi2pd/Transports.cpp` | M26 transport manager, M53 environment/proxy/mesh adapters |
| `libi2pd/Tunnel.cpp` | M32 build, M34 pools/management, M35 transit dispatch |
| `libi2pd/TunnelBase.cpp` | M31 tunnel types |
| `libi2pd/TunnelConfig.cpp` | M31 tunnel config, M32 short build record encryption/key derivation, M36/M37 OTBRM garlic key consumer |
| `libi2pd/TunnelEndpoint.cpp` | M33 endpoint/reassembly |
| `libi2pd/TunnelGateway.cpp` | M33 gateway/fragmentation |
| `libi2pd/TunnelPool.cpp` | M34 pool lifecycle |
| `libi2pd/api.cpp` | M42 Rust embedding API; no C++ ABI compatibility |
| `libi2pd/util.cpp` | M03 time/seed helpers, M05 storage, M07/M50 runtime services/thread names, M04/M17/M18/M36/M43 mapping wire codec, M08 helpers, M53 interface/MTU/Yggdrasil environment policy; split by responsibility |
| `libi2pd_client/AddressBook.cpp` | M41 naming/subscriptions |
| `libi2pd_client/ClientContext.cpp` | M04 tunnel/client schema, M42 service registry |
| `libi2pd_client/HTTPProxy.cpp` | M44 HTTP proxy |
| `libi2pd_client/I2CP.cpp` | M48 I2CP |
| `libi2pd_client/I2PService.cpp` | M42 service handles/lifecycle |
| `libi2pd_client/I2PTunnel.cpp` | M46 TCP forwarding |
| `libi2pd_client/MatchedDestination.cpp` | M42 matched destination selection |
| `libi2pd_client/SAM.cpp` | M43 SAM |
| `libi2pd_client/SOCKS.cpp` | M45 SOCKS |
| `libi2pd_client/UDPTunnel.cpp` | M47 UDP forwarding |

Standalone headers checked: `Win32/resource.h`, `Win32/winres.h`, `libi2pd/CPU.h`, `libi2pd/LittleBigEndian.h`, `libi2pd/Queue.h`, `libi2pd/Siphash.h`, `libi2pd/Socks5.h`, `libi2pd/Tag.h`, `libi2pd/TransportSession.h`, `libi2pd/version.h`, `libi2pd_client/BoostStream.h`.
