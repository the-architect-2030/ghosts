# Feature and module checklist

This page is the single at-a-glance checklist for what Ghosts-I2P has implemented
and what remains. It complements the detailed evidence in the
[progress ledger](PROGRESS.md), [M04](M04.md), [live runtime notes](LIVE-RUNTIME.md)
and [full-parity roadmap](FULL-PARITY.md).

## Legend and current snapshot

- `[x]` — implemented and verified within the documented Linux scope.
- `[ ]` — not implemented, compatibility-gated at runtime, or an external
  validation/deployment gate.
- **Modules:** **49 / 49** Linux modern-core modules implementation-complete
  within their documented scopes.
- **Full-parity expansion (M54–M69):** 16 planning modules — 15 complete
  (M54–M61, M62, M63, M64, M65, M66, M67, M68), 1 partial (M69), 0 blocked, 0
  unstarted/deferred; remaining 1/16 = 6.3% (complete 15/16 = 93.8%; started
  16/16 = 100% under the ledger convention). Combined with the modern core: 65
  modules — 64 complete, 1 partial, 0 blocked, 0 unstarted/deferred; remaining
  1/65 = 1.5% by module count; started 65/65 = 100%; complete 64/65 = 98.5%.
  M54–M68 are complete router/daemon parity; M69 is active Slint UI polish.
  See [MODULES.md](MODULES.md#full-parity-expansion-modules--planning-m54m69)
  and [FULL-PARITY.md](FULL-PARITY.md).
- **Configuration catalog:** **193 names** classified as **177 supported /
  0 deferred / 16 rejected legacy or deprecated aliases**.
- **Tests:** **777 passed, 3 ignored**, plus **14 doctests**; strict Clippy,
  formatting, release build and `mdbook build .` pass.
- **Not claimed:** production anonymity, full public-network interoperability,
  independent security review, real systemd/KDE installation or package signing.

## Module completion checklist (49 modules)

| Done | Module | Implemented scope | Remaining / follow-up |
| --- | --- | --- | --- |
| `[x]` | **M01** Bounded wire primitives | Checked cursors/writers, endian codecs, fixed hash/ID types, trailing/overflow checks | Independent review external |
| `[x]` | **M02** I2P text encodings | Bounded Base64/Base32, canonical decoding, classic destination hostnames | Blinded/B33 names covered by later scope/follow-ups |
| `[x]` | **M03** Clocks and network time | Timestamps, virtual/real clocks, bounded consensus, live SNTP and peer-time supervision | Public NTP/network validation external |
| `[x]` | **M04** Configuration and compatibility | INI/CLI parser, redaction, restart/reload decisions, all 193 catalog keys and 34 Destination.h parameters classified, live apply including floodfill, destination policy and router family | Remaining compatibility-gated runtime (mesh, legacy) remains |
| `[x]` | **M05** Filesystem, persistence and keys | Private Linux store, locks, atomic versioned records, destination/profile/cache persistence using portable `nix::fcntl::OFlag` flags | Other OS backends out of scope; power-loss testing external |
| `[x]` | **M06** Logging, metrics and budgets | Bounded redacted logs, counters, scopes, rate/lease budgets, log sink selection | Independent review external |
| `[x]` | **M07** Runtime and task supervision | Budgeted channels, cooperative/CPU work, `mio` reactor and event-loop driver | Non-Linux targets out of scope |
| `[x]` | **M08** Compression, HTTP and archives | Bounded DEFLATE/gzip, HTTP/URL/chunked parsing, safe ZIP extraction | M25 owns signature trust; full HTTP edge-case matrix remains follow-up |
| `[x]` | **M09** Symmetric crypto and Noise | Reviewed RustCrypto/dalek adapters, Noise transcript state, nonce/tag bounds | Independent review/per-target backend checks external |
| `[x]` | **M10** Modern key agreement and Ed25519 | OS CSPRNG, X25519, Ed25519/Ed25519ph verification paths | Provider review/MSRV/target matrix external |
| `[x]` | **M11** Historical signature subset | RSA-raw SHA-512 SU3 verifier, X.509 issuer-CN/RSA extraction, plus M63 DSA/ECDSA/RSA PKCS#1 v1.5 pure-Rust signing/verification/key import | Legacy i2pd interop external |
| `[x]` | **M12** Legacy encryption subset | Fixed-width ElGamal block operations and ECIES-P256/AES-256-CBC blocks (M64) with independent vectors | Legacy big-integer/P-256 operations are not constant-time (reviewed residual risk) |
| `[x]` | **M13** Blinding, RedDSA and Elligator | Elligator2, RedDSA, blinding, credentials/subcredentials, store hashes, B33 encode/decode and M65 B33 offline keys/blinded-name runtime | Public i2pd/Java B33 interop external |
| `[x]` | **M16** Identity and certificates | Identity/cert parsing, hashing, Ed25519/Ed25519ph/RedDSA/GOST verification, modern/hybrid PrivateKeys, M63 legacy DSA/ECDSA/RSA records/offline delegation and M65 B33 material | Public B33/legacy/GOST interop external |
| `[x]` | **M17** RouterInfo and addresses | Parse/verify/check records, build signed RouterInfo with validated addresses/options | Public peer acceptance is an external gate |
| `[x]` | **M18** LeaseSet formats | Standard/legacy LS2, encrypted/meta LeaseSets, lease windows and key binding | None in documented scope |
| `[x]` | **M19** I2NP messages and envelope | Bounded framing, message kinds/options/payloads, tunnel/garlic/store envelopes | None in documented scope |
| `[x]` | **M20** Router context and local identity | Offline identity lifecycle, refresh/update, snapshot and persistence | None in documented scope |
| `[x]` | **M21** Kademlia routing | Distance/XOR keys, buckets/prefixes, migration/expiry/closest queries, live NetDb composition including floodfill hints/replication | Public floodfill calibration/interoperability remains external |
| `[x]` | **M22** NetDb store | Validated signed caching, expiry, corruption handling, private persistence, peer admission; live floodfill store/serve/forward under M54 | Public remote-floodfill validation remains external |
| `[x]` | **M23** Lookup and publication | Bounded request/publication state machines, live lookups/publication, encrypted/tunneled replies, floodfill exploratory/miss hints and record serving | Public reference validation remains external |
| `[x]` | **M24** Peer profiles and selection | Profiles, persistence, age/selection policy, trusted-router/family policy and trusts with verified family certificates | Public family-network interoperability remains external |
| `[x]` | **M25** Reseed and HTTPS bootstrap | Local SU3/ZIP, HTTPS/SSRF policy, pure-Rust TLS 1.3/1.2 (RSA/Ed25519/ECDSA), proxy/redirect/retry/limits | Public-network reseed validation and Yggdrasil mesh reseed remain external/unavailable |
| `[x]` | **M26** Transport supervisor | Bounded sessions, policy, fairness/credits, bandwidth limit | None in documented scope |
| `[x]` | **M27** NTCP2 | XK handshake, framing, live TCP listener/connector, NTCP2 outbound proxy | Public interoperability validation external |
| `[x]` | **M28** SSU2 handshake | Packet protection, X25519 token/retry/created/confirmed handshake, live UDP listener, SOCKS5 UDP ASSOCIATE outbound proxy | Public-network/proxy interoperability validation external |
| `[x]` | **M29** SSU2 reliable data | ACKs, windows, retransmission, fragmentation/typed blocks, live transport dispatch | Public congestion/reference calibration external |
| `[x]` | **M30** SSU2 NAT/relay | Relay tags/RelayRequest, PeerTest, path challenge, reachability, loopback i2pd checks | Public-network probing and production validation external |
| `[x]` | **M31** Tunnel crypto and config | AES layers, IV/cell encryption, inbound/outbound route validation | None in documented scope |
| `[x]` | **M32** Tunnel build protocol | Short build requests/replies, layered build, inbound/outbound live pools | Legacy/other build variants and reference calibration follow-ups |
| `[x]` | **M33** Tunnel gateway/endpoint | Fragmentation/coalescing, endpoint reassembly, delivery, live gateway dispatch | None in documented scope |
| `[x]` | **M34** Tunnel pools and exploratory routing | Outbound/inbound pools, rotation/expiry, exploratory hop/quantity/variance/latency config, per-destination pools, tunnel status/rebuild | Periodic live tunnel-test probes and public calibration remain external validation |
| `[x]` | **M35** Transit tunnels | Participant state, forwarding roles, credits, replay, expiry, live registry/cap/reload | Public transit validation external |
| `[x]` | **M36** Garlic and legacy sessions | Modern garlic/status/AES-tag envelopes, encrypted receipts, local clove delivery, live clove/tunnel forwarding (M58) and explicit built-in ElGamal/ECIES-P256 bootstrap providers (M64) | Legacy compatibility identities M63 complete; independent interop remains external |
| `[x]` | **M37** ECIES-X25519 ratchet | IK/Elligator2, tags, configurable receive tag window, rotation, Noise N, receipts, termination, single-use replies; live rotation/ACK/status/reply-tunnel/termination integration (M58) | Independent ratchet vectors and public validation remain external |
| `[x]` | **M38** Local destination lifecycle | Key lifecycle, LS2 build/verify/publish/withdraw, idle/resume and remote cache; live destination management with isolated pool and `newDestOnResume` identity rebuild | Public interoperability remains external |
| `[x]` | **M39** I2P streaming | Packet codec, bounded window/reassembly/retransmit/close/reset, live stream relay, configured window/profile/rate budgets | Full congestion control/reference calibration follow-up |
| `[x]` | **M40** Datagrams and sessions | Shared Data envelope, raw/v1/v2/v3 codecs, auth labels, live SAM/UDP/forwarder dispatch | Encrypted/offline-signature datagram variants remain outside scope |
| `[x]` | **M41** Address book and resolution | Local hosts, `.b32`/literal resolution, transactional subscriptions, persisted records, live bounded subscription fetch and M65 direct `.b33.i2p` decoding/live resolution | Public B33 interop external |
| `[x]` | **M42** Client context and service registry | Typed service handles, bounded registry/lifecycle/teardown, embedding facade | Full UI service/control polish remains deferred |
| `[x]` | **M43** SAM bridge | SAM v3 sessions/streams, datagram/raw, MASTER/ADD cross-connection sharing, UDP forwarding, option matrix, transient destinations, SILENT/Naming and live adapters (M68) | `STREAM FORWARD` explicit unsupported; public interop external |
| `[x]` | **M44** HTTP proxy | Request policy, privacy filtering, CONNECT/GET live relay, HTTP outproxy, address-helper, User-Agent controls and M68 Host/target/label/dynamic-hop edge matrix | Public interop external |
| `[x]` | **M45** SOCKS proxy | SOCKS4a/5 codecs, I2P-only policy, live relay, destination policy/shared destination, local upstream SOCKS5 outproxy relay and M68 error-code/edge matrix | No-auth handshake only; public interop external |
| `[x]` | **M46** TCP forwarding | ACL/quota/idle lifecycle, live client/server forwarders | None in documented scope |
| `[x]` | **M47** UDP forwarding | Flow table, ACL/quota/expiry, live UDP forwarder and datagram routing | None in documented scope |
| `[x]` | **M48** I2CP server | Bounded framing/session/control, live TCP adapter, send/inbound payload, bandwidth limits, M68 Mapping/Destination.h option matrix, reliability/expires, HOST/DEST lookup and live policy apply | Dynamic post-connect address-book refresh; public interop external |
| `[x]` | **M50** Daemon, platform and release | Foreground/daemon lifecycle, control socket, SIGTSTP/SIGCONT transport suspend/resume, installer/systemd/autostart templates, package generation tooling, Slint app | Real systemd/KDE/cross-distro install validation and package signing/repository publication external; UI polish deferred |
| `[x]` | **M52** I2PControl and handlers | Bounded JSON-RPC, token auth/expiry, optional TLS 1.3 listener, expanded methods, redacted snapshots/config API, M68 destination/service `info` details and ConfigGet service/addressbook/NTP/legacy/floodfill flags | Some UI control polish remains deferred |
| `[x]` | **M53** UPnP and NAT-PMP | Bounded UPnP IGD/NAT-PMP codecs/clients, live SSDP discovery and mappings | Live controlled-gateway validation external; mesh/Yggdrasil selection out of scope |

## Full-parity expansion module checklist (M54–M69)

Detailed scope, dependencies and estimates are in
[MODULES.md](MODULES.md#full-parity-expansion-modules--planning-m54m69).
Statuses here are module-level planning statuses; the 49 core modules above
remain complete within their documented scopes.

| Done | Module | Scope | Status | Remaining |
| --- | --- | --- | --- | --- |
| `[x]` | **M54** | Floodfill router service (`floodfill=true`, DHT forwarding/storage) | complete — [M54.md](M54.md) | Public remote-floodfill validation external |
| `[x]` | **M55** | Router family policy and certificate verification | complete — [M55.md](M55.md) | Public family-network interoperability external |
| `[x]` | **M56** | Advanced destination policy runtime (nicknames, encrypted LeaseSet auth) | complete — [M56.md](M56.md) | b33 hostname resolution completed under M65 |
| `[x]` | **M57** | Per-service tunnel pools, latency filters and idle rebuild | complete — [M57.md](M57.md) | Build-RTT latency samples; no periodic tunnel-test probe |
| `[x]` | **M58** | Live ratchet rotation, ACK/status and reply-tunnel integration | complete — [M58.md](M58.md) | Independent i2pd/Java ratchet vectors and public validation external |
| `[x]` | **M59** | Live destination/transport hardening and NS retry | complete — [M59.md](M59.md) | Public stats.i2p/Java I2P/SSU2 probe remains external; opt-in harness added |
| `[x]` | **M60** | Web console and i18n | complete — [M60.md](M60.md) | Six built-in languages; public console exposure remains operator responsibility |
| `[x]` | **M61** | Torrent service | complete — [M61.md](M61.md) | Full live/offline torrent service complete; public i2pd/Java I2P tracker/peer/DHT interop remains external |
| `[x]` | **M62** | BOB service | complete — [M62.md](M62.md) | Cached LeaseSet lookup/ping only; public i2pd/Java BOB interop external |
| `[x]` | **M63** | Legacy identity/signature compatibility | complete — [M63.md](M63.md) | Pure-Rust DSA/ECDSA/RSA signing/verification, legacy key records/Base64, offline delegation; live i2pd legacy interop external |
| `[x]` | **M64** | Legacy encryption and ElGamal precomputation | complete — [M64.md](M64.md) | Not constant-time (documented legacy residual risk); M63 adds compatibility identity signatures/records |
| `[x]` | **M65** | B33 offline keys and blinded naming runtime | complete — [M65.md](M65.md) | Public i2pd/Java B33 interop external |
| `[x]` | **M66** | Yggdrasil mesh transport and reseed | complete — [M66.md](M66.md) | Host-interface/daemon and public mesh interop external |
| `[x]` | **M67** | GOST and post-quantum providers | complete — [M67.md](M67.md) | Pure-Rust Streebog/GOST R 34.10 and ML-KEM-512/768/1024, PQ Noise/identity/NTCP2/SSU2/ratchet integration; public PQ interop and timing review external |
| `[x]` | **M68** | Client option matrices and I2PControl detail | complete — [M68.md](M68.md) | SAM `STREAM FORWARD` and public interop external |
| `[ ]` | **M69** | Slint UI completion | partial | Offline country flags and config diff preview landed; remaining UI-03..UI-07 polish |

## Implemented feature checklist

### Configuration and compatibility

- [x] Bounded INI parser with CLI precedence, redaction and line/argument errors.
- [x] Exact classification of all **193** main i2pd catalog names: **177 supported / 0 deferred / 16 rejected aliases**.
- [x] Typed defaults, bounds and invalid-combination rejection for all supported keys.
- [x] Restart-required versus live-reloadable classification (`ConfigGet`, `ConfigValidate`, `ConfigApply`, `RouterManager Reload`).
- [x] Live reload of log level, bandwidth, share, transit limit/notransit, SNTP, persistence settings and related runtime controls.
- [x] Compatibility keys for proxy/shared-destination destination policy, stream window/profile/rate caps, destination keys and HTTP outproxy/address-helper/User-Agent.
- [x] Linux interface selection through `ifname`/`ifname4`/`ifname6` using reviewed `nix::ifaddrs`.
- [x] Address-book subscription URLs (`addressbook.defaulturl`, `addressbook.subscriptions`) with bounded live I2P fetch.
- [x] Platform-compatibility keys (`service`, `insomnia`, `close`, `openbsd.*`, `conf`) validated/preserved without foreign-platform behavior on Linux.
- [x] Reviewed SIGTSTP/SIGCONT transport suspension/resume via `unix.handle_sigtstp=true` (`signal-hook` flags polled by the live loop, disconnecting NTCP2/SSU2 sessions, resetting tunnel pools and restoring auto-dial on resume).
- [x] Reserved-range policy (`reservedrange=true` default / `false` permits loopback/private endpoints while rejecting unspecified/broadcast/multicast) applied across RouterInfo construction, NetDB store/cache, transport handshakes and live dial/tunnel selection.
- [x] Fail-closed security/runtime gates (`reseed.verify=false`, invalid/unsupported compatibility settings).
- [x] Complete serialization/round-trip and redacted diagnostics coverage for supported configuration.

### Routing, NetDb, transports and tunnels

- [x] Router identity creation, resume, refresh, signed RouterInfo publication and persistence.
- [x] RouterInfo/LeaseSet validation, private NetDb cache, lookup/publication workflows and trusted-router/hidden-publication policy.
- [x] NTCP2 TCP transport: handshake, encrypted sessions, live listener/connector, outbound proxy, persistence across restarts.
- [x] SSU2 UDP transport: handshake, reliable data, ACKs/retransmission, path challenges, Relay/PeerTest NAT flows.
- [x] SSU2 outbound proxy: `ssu2.proxy` validates unauthenticated `socks://`/`socks5://` URLs and relays SSU2 datagrams through SOCKS5 UDP ASSOCIATE with bounded control handshake/limits, association reconnect, proxy-aware datagram sizing and direct-only Relay/PeerTest guards.
- [x] Live outbound/inbound tunnel pools, exploratory length/quantity config, ShortTunnelBuild, gateway/endpoint forwarding, transit registry and tunnel status/rebuild controls.
- [x] Tunnel configuration files/directories (`tunconf`, `tunnelsdir`, `--clients-config`) with bounded parsing and conflict/symlink rejection.
- [x] Pure-Rust reseed: signed SU3, local ZIP, HTTPS URL list, TLS 1.3/1.2, HTTP CONNECT/SOCKS5 proxy, redirect policy and threshold.
- [x] Offline GeoIP CSV country attribution and redacted status output.
- [x] NAT-PMP/UPnP IGD bounded codecs and live discovery/mapping lifecycle with TCP+UDP mapping, default-gateway NAT-PMP fallback and automatic public NTCP2+SSU2 external-address publication.

### Destinations, garlic, streaming and datagrams

- [x] Local destination generation/import/export/removal, private key persistence and LeaseSet2 publish/withdraw, including closest-floodfill outbound-tunnel publication, 120 s periodic refresh and withdrawal timestamp sequencing.
- [x] ECIES-X25519-AEAD ratchet sessions, multi-clove NS with local LeaseSet, garlic clove delivery, encrypted destination messages, remote/inbound lease rotation and duplicate NTCP2 session tie-break.
- [x] Live ratchet maintenance (M58): automatic/explicit ACK requests and replies, generation-bound DeliveryStatus receipts, NextKey forward/reverse rotation with proactive tagset threshold, termination send/receive and restart, reply-tunnel/garlic clove forwarding, per-session status counters and expiry cleanup.
- [x] Streaming connections over encrypted destination sessions: corrected stream-ID direction and SYN options, seqn-0 pure ACK, gap NACK/ACK, ordering/reassembly, 9 s RTO retransmit, window, close/reset.
- [x] B33 offline keys and blinded naming (M65): B33OfflineKeys generation/parse/select with daily blinded RedDSA verification and zeroizing transient material, master/B33 offline LeaseSet2 builders, direct `.b33.i2p` AddressBook parsing, live SOCKS/HTTP/SAM blinded lookup/decrypt/admission and cached datagram/forward mapping.
- [x] Yggdrasil mesh transport and reseed (M66): active `meshnets.yggdrasil` and mesh `meshnets.yggaddress`/local-interface selection, mesh IPv6 RouterInfo address validation/publication alongside clearnet NTCP2, bounded mesh URL parsing/plain-HTTP reseed fetch policy and live daemon reseed integration.
- [x] BOB service (M62): bounded `BOB 00.00.10` command engine and complete command matrix, `bob.enabled/address/port` configuration, live command listener with persistent named destinations, standard inbound/outbound I2P stream tunnels, SOCKS/HTTP proxy tunnel types, address-book/cached LeaseSet lookup and status/list/help/clear lifecycle.
- [x] Client option matrices and I2PControl detail (M68): SAM SAM-3.3 gating, option validation, transient destinations, SILENT/ME, live process-wide master/subsession sharing; I2CP Mapping/Destination.h validation, message reliability/expires, HOST/DEST lookup and live option application; HTTP Host/target/Connection edge validation; SOCKS error-code edge matrix; control destination/service detail and expanded ConfigGet flags.
- [x] Legacy encryption and precomputation (M64): ECIES-P256/AES-256-CBC blocks and legacy padded key layouts, bounded ElGamal fixed-base precomputation with `precomputation.elgamal=true`, built-in ElGamal/ECIES-P256 tagged-session bootstrap/receipt/continuation providers, and documented non-constant-time legacy residual review.
- [x] Legacy identity/signature compatibility (M63): pure-Rust DSA-SHA1, ECDSA P-256/P-384/P-521 and RSA PKCS#1 v1.5 signing/verification with independent OpenSSL/Python vectors; legacy `LegacyPrivateKeys` byte/Base64 import/export, offline delegation signatures/expiry checks and compatibility identities. Live legacy i2pd interop remains external.
- [x] Destination/transport hardening (M59): fresh-ephemeral NS retry and byte-identical NSR `ReplyFlight` retry with deadlines/bounds and payload deduplication; expired-lease filtering, cached LeaseSet re-adoption and withdrawal suppression/timestamp advance; `maxConcurrentStreams`, `maxConnsPerMinute`, configured `maxResends`, `answerPings` echo pongs, duplicate-SYN stream reuse, bounded inbound buffers/idle cleanup; opt-in public floodfill/`stats.i2p`/SSU2 probe harness.
- [x] Per-destination streaming policy: configured sender window, interactive profile flag and one-second outbound/inbound rate budgets.
- [x] Shared gzip/Data-envelope dispatcher for stream, datagram, raw, I2CP and forwarder traffic.
- [x] Datagram1/2/3/raw payloads, signed/repliable handling and bounded session tables.
- [x] Local destination aliases and bounded address-book persistence.
- [x] Advanced destination policy runtime (M56): nicknames as destination aliases/resolution; encrypted LeaseSet2 (type 5) publication/withdrawal/refresh with auth type 0/1/2 and client DH/PSK keys; `i2cp.leaseSetPrivKey` raw DH/PSK decryption for remote encrypted LeaseSet lookup, verified outer/inner handling, NetDb admission and lookup store cache; main proxy/shared-destination type 5/private-key config.
- [x] Per-service destination tunnel pools and idle rebuild (M57): isolated exploratory and per-destination outbound/inbound pools with per-destination leases/publication/lookups; hop/quantity variance, build-RTT latency filters, closeIdleTime stop-building, activity resume and newDestOnResume key/service migration; main proxy/shared and tunnel-spec config apply dedicated pool policy.
- [x] Router family policy (M55): nonempty `family`/`trust.family` normalization and validation, P-256 family certificates/signing keys loaded from i2pd-style directories, signed `family`/`family.sig` RouterInfo claims preserved across refresh, fail-closed family signature admission/restore validation, and verified family membership in transport, lookup, floodfill and tunnel/endpoint selection trust checks.
- [x] Floodfill router service (M54): `floodfill=true` activation with `caps=f` RouterInfo preserved across refresh; validated store/serve/forward for RouterInfo, standard LeaseSet, EncryptedLeaseSet and MetaLeaseSet records; reply acknowledgements; closest-floodfill replication with next-day targets; exploratory/miss lookup hints and encrypted/direct/tunneled replies; bounded storage, per-second rate budgets, floodfill metrics in RuntimeStatus/RouterInfo/web and transit coexistence.

### Client services and proxies

- [x] SOCKS4a/SOCKS5 listener with I2P-only target policy, bounded handshakes/replies and optional `socksproxy.outproxy.enabled=true` clearnet relay through a configured local upstream SOCKS5 proxy.
- [x] `httpproxy.*`: destination keys, shared/transient/key-file destinations, policy/stream controls, outproxy to an I2P HTTP destination, address-helper registration and User-Agent controls.
- [x] HTTP CONNECT and GET forwarding over live destination streams.
- [x] SAM v3 line protocol: sessions, NAMING (including ME), DEST with real modern key material, option matrix, transient destinations, STREAM CONNECT/ACCEPT with SILENT, datagram/raw styles, MASTER/ADD cross-connection sharing and optional SAM UDP forwarding (M43/M68).
- [x] I2CP bounded TCP adapter: bounded Mapping/Destination.h option matrix, sessions, GET_DATE, SEND_MESSAGE/SEND_MESSAGE_EXPIRES, reliability modes, HOST_LOOKUP/DEST_LOOKUP, inbound destination payload delivery and bandwidth-limit responses (M48/M68).
- [x] TCP client/server forwarding with ACL/quotas/idle expiry and live loopback tests.
- [x] UDP forwarding with bounded flow/reply mapping and signed datagram routing.
- [x] Address-book local hosts file, `.i2p`/`.b32.i2p` resolution, trusted-entry precedence and bounded subscriptions fetched over I2P streaming.
- [x] Client-service control lifecycle: list/add/update/remove/start/stop with dormant service retention and bind rollback.

### Control, persistence and desktop

- [x] Bounded Unix-socket JSON-RPC control API with local/token password authentication and redacted snapshots.
- [x] Optional HTTPS I2PControl listener with pure-Rust TLS and operator certificate/key support.
- [x] Control actions for config validate/apply/reload, peer actions, lookups, reseed, destinations, tunnels, services, logs and lifecycle.
- [x] Private store persistence for identity, RouterInfo cache, profiles, address book, local destinations and config/state records.
- [x] Atomic updates, file locks, restrictive permissions, corruption detection and recovery/failure tests.
- [x] Slint desktop client (`ghosts-i2p-ui`) with eight operational pages (including the paged NetDb known-routers table with offline country flags), tray, reconnect/backoff, service/destination/config/log controls and headless benchmark.
- [x] User-level installer, systemd/autostart templates and `ghosts-i2p --daemon-live`/`--daemon-init-live`/install/stop/restart/status commands.
- [x] Pure-Rust policy: project code forbids `unsafe`, no C/C++/FFI, no native TLS/`ring`/AWS-LC/assembly fallbacks.

### Packaging and repository readiness

- [x] `xtask` package generation for Arch/CachyOS, Debian, RPM, Alpine/musl APK and tarball formats with `--target TRIPLE` cross-packaging across glibc and musl Linux architectures (not automatically run by tests).
- [x] Reproducible-build metadata hooks and package layout/validation notes.
- [x] MIT project license, upstream BSD-3-Clause attribution/notices, CREDITS and DeepSeek 4.1 Flash 1214 credit.
- [x] GitHub CI, monthly Dependabot, issue/security/contributing templates and GitHub Pages mdBook workflow.
- [x] Local web console (M60): GET/HEAD-only event-loop server with navigation, translated status/client-tunnel/peer/log/config pages, validated log filters, HTML escaping, redacted configuration and six built-in language resources (English, German, Spanish, French, Italian, Russian).

## Partial / compatibility-gated checklist

These are parsed, validated and preserved for configuration compatibility, but
runtime activation is partial or deliberately fails closed:

- [x] **Per-service proxy tunnel policy** — M57 complete: destination stream
  window/profile/rate caps, isolated per-service tunnel pools, hop/quantity
  variance, latency filters and idle/newDestOnResume rebuild are active on
  dedicated destinations.
- [x] **Floodfill** — M54 complete: `floodfill=true` advertises `caps=f`,
  stores/serves/forwards RouterInfo, standard/encrypted/meta LeaseSets, returns
  exploratory/miss hints under bounded storage/rate budgets, exposes metrics
  and coexists with transit.
- [x] **Router family policy** — M55 complete: `family`/`trust.family` validate,
  family certificates and P-256 keys sign/verify i2pd `family`/`family.sig`
  RouterInfo claims, invalid signatures fail admission and verified membership
  drives trust/selection; missing/mismatched family material fails startup.
- [x] **Yggdrasil mesh** — M66 complete: `meshnets.yggdrasil=true` activates
  mesh IPv6 address selection/publication and coexist NTCP2 RouterInfo mesh
  address entries; `meshnets.yggaddress` and `reseed.yggurls` drive bounded
  mesh-range validation and plain-HTTP mesh reseed fetching verified by SU3
  signer certificates; host Yggdrasil interface/public mesh interop remain
  external deployment validation.
- [x] **Legacy ElGamal precomputation** — M64 complete: `precomputation.elgamal`
  accepts true/false (restart-required); `legacy_encryption::Precomputation`
  provides a bounded fixed-base window table used by explicit precomputed
  ElGamal APIs/bootstrap paths.
- [ ] **Platform-only options** — `service`, `insomnia`, `close` and `openbsd.*`
  are validated/preserved compatibility settings without Linux runtime effect.
- [x] **Advanced destination policy runtime** — M56/M59 complete: all 34
  Destination.h parameters are parsed/validated; active runtime fields cover
  destination/isolated tunnel-pool state and shared streaming behavior,
  including nicknames, LeaseSet type 5 with auth type 0/1/2 and client DH/PSK
  keys, `i2cp.leaseSetPrivKey` remote decryption, `i2cp.dontPublishLeaseSet`,
  ratchet inbound tags, explicit/trusted peers, ordering keys, variance/latency
  filters, closeIdle/newDestOnResume rebuild, stream concurrent/incoming-rate
  limits, configured max resends and answerPings. Legacy `crypto.tagsToSend`/
  `crypto.ratchet.outboundTags` remain validated compatibility policy and
  `i2p.streaming.initialAckDelay` does not add a delayed-ACK timer. b33 hostname
  resolution is completed under M65.
- [x] **Client option matrices** — M68 complete: SAM option/cross-connection
  matrix, transient destinations, SILENT/NAMING ME, I2CP Mapping/Destination.h
  options and lookup replies, HTTP/SOCKS edge matrices and control details;
  SAM `STREAM FORWARD` remains explicit unsupported.

## Remaining full-parity / not-yet-implemented checklist

- [x] Bounded multi-page local web console and translation framework (M60):
  status/client-tunnels/peers/logs/config pages, six built-in languages,
  validated `http.lang`, redacted config/log views and query validation.
- [x] Torrent support — complete within documented bounded scope: protocol/bencode/metainfo/tracker/peer-wire/piece engines, resume/disk I/O, `type=torrents` config and live activation, HTTP RPC/web UI, HTTP/UDP trackers, outbound/inbound/magnet peers, BEP10/ut_metadata/BEP6/PEX/DHT extensions, local DHT routing/KRPC/store + iterative find_node discovery/announce loop, and Torrents control actions. Public i2pd/Java I2P tracker/peer/DHT interoperability remains an external deployment validation gate.
- [x] Pure-Rust GOST Streebog and GOST R 34.10-2012 identities/signatures (M67): independent reference vectors, LegacyPrivateKeys and IdentityEx integration.
- [x] Pure-Rust FIPS 203 ML-KEM-512/768/1024 and post-quantum integration (M67): independent OpenSSL/Python vectors, pinned Noise initializers, hybrid key types/config, NTCP2 3/4/5, SSU2 3/4 and ratchet IK handshakes with live loopback tests.
- [x] Legacy DSA/ECDSA/RSA identity signing and compatibility identity key
  records/offline delegation (M63); live legacy i2pd interoperability remains
  an external validation gate.
- [x] Complete I2CP/HTTP/SAM option matrices and I2PControl destination/service/
  config detail coverage (M68); SAM `STREAM FORWARD` remains explicit unsupported.
- [ ] Slint UI polish slices (M69 partial; richer maps, remaining schema editing,
  runtime GeoIP/certificate settings, real display/GPU benchmarking and remaining
  control-page depth).
- [x] B33 offline keys and blinded-name resolution (M65): B33OfflineKeys
  generate/parse/select verification, master/B33 offline LS2 builders,
  direct `.b33.i2p` SOCKS/HTTP/SAM resolution through encrypted LeaseSet
  lookup/decrypt/admission, client-auth flag and cached mapping support; advanced
  Destination.h policy runtime M56 and per-service tunnel pools/idle rebuild M57
  are complete.

## External validation and deployment gates

These are implemented as far as offline/loopback tests can prove, but remain
unverified without explicit environments/approval:

- [ ] Public-network interoperability (partial live pilot): authorized live pilot validated public NTCP2 peers, NetDB, 3+3 tunnels, local i2pd 3.0.0 HTTP/SOCKS bodies and public `blossom.i2p` (999,962 bytes); M59 adds automatic NS/NSR retry and the opt-in `tests/public_interop.rs` probe, but fresh NS to `stats.i2p`, broad Java I2P/SSU2, old DSA sites and live remote floodfill storage still need an explicitly run public validation pass.
- [ ] Public HTTPS SU3 reseed and certificate trust distribution against real
  endpoints.
- [ ] Real controlled UPnP/NAT-PMP gateway behavior and live firewall/NAT
  integration.
- [ ] Actual systemd/KDE user-session installation, autostart behavior and
  cross-distro package installation on target machines/VMs (package artifacts
  are built and structurally validated for the documented architectures).
- [ ] Package signing, repository publication and release distribution.
- [ ] Power-loss durability testing and independent security review.
- [ ] Production anonymity assessment; Ghosts-I2P claims no anonymity protection.
- [ ] Package rebuild/signing/publication is intentionally user-run and is not
  performed by the assistant or ordinary tests.

## Keeping this checklist current

Update this page whenever a module batch, runtime activation, configuration
classification change, feature removal or external gate changes. The canonical
evidence remains [PROGRESS.md](PROGRESS.md), [M04.md](M04.md) and
[FULL-PARITY.md](FULL-PARITY.md).
