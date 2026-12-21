# The 49-module rewrite backlog

See [PROGRESS](PROGRESS.md) for current implementation counts and
[PARITY-REVIEW](PARITY-REVIEW.md) for the upstream comparison and gaps.
Implementation completion is scoped to the documented contracts; independent
review and reference interoperability are separate gates.

Module IDs are stable; names/crate boundaries can
change through documented decisions. All hours are **base engineering hours**,
before the plan's cross-system reserve; the 49 modern-core modules sum to
**3,220–5,940**; the 16 full-parity expansion modules M54–M69 add a preliminary
**1,064–2,128** base hours (combined 65 modules: **4,284–8,068** base hours).

"Depends" means implementation prerequisites. A dependency may initially expose
a tested, narrow interface; that does not make the entire prerequisite complete.
"Later" marks integration that should not create a crate dependency cycle.
The current user preference is **two modules per continuation**. Task IDs remain
bounded implementation units inside each batch. Do not skip prerequisites,
testing or review gates or count partial/blocked modules as complete.

All exits also require the shared definition of done in [PLAN.md](PLAN.md).
Paths refer to the parent i2pd checkout, not new Rust files. Companion headers
are included in the mapping even when not repeated here.

## Foundation — M01–M08 — 196–356 hours

### M01 — Bounded wire primitives — 16–28 h

- **Status:** implementation complete, D01–D08. Checked cursor and writer,
  range-scoped checkpoints, bounded subcursors, trailing-byte checks, explicit
  endian u16/u32/u64 codecs, length-prefixed fields, checked size arithmetic and
  public fixed-size/hash/ID types. [Contracts and evidence](M01.md). Offline
  tests/self-audit complete; independent human review remains pending. No external
  crates, unsafe code or live-network requirements for this foundational module.
- **Source:** `libi2pd/I2PEndian.cpp`, `I2PEndian.h`, `LittleBigEndian.h`, `Tag.h`.
- **Target:** `ghosts-i2p-core::wire`. **Depends:** none.
- **Slices:** 1. Checked cursor with structured offset/needed/remaining errors.
  2. Explicit big/little-endian reads and writes, length-prefixed fields and
  checked output sizing. 3. Fixed-size hash/ID types; complete-consumption rules.
- **Exit:** independent byte-order vectors; every truncation boundary and integer
  overflow rejected; failed reads have documented cursor behavior; no unchecked
  input indexing or allocation based on an unvalidated length.

### M02 — I2P text encodings — 12–24 h

- **Status:** implementation complete, D09–D14: actual bounded Base64/Base32
  encoder/decoder, checked sizing and domain-typed classic destination hostnames.
  Literal, malformed, exhaustive, capacity/limit and canonicalization tests pass.
  [API and evidence](M02.md); independent human review remains pending.
- **Source:** `libi2pd/Base.cpp`, encoding helpers in `Tag.h`.
- **Target:** `ghosts-i2p-core::encoding`. **Depends:** M01.
- **Slices:** 1. I2P-specific Base64 alphabet/length rules. 2. Base32 and destination
  hash formatting. 3. Canonical decoding and bounded outputs.
- **Exit:** upstream/published vectors and independent expected bytes; invalid
  characters, padding and trailing bits handled per format; standard Base64 is
  not silently substituted for I2P Base64.

### M03 — Clocks and network time — 16–32 h (live SNTP wired)

- **Status:** implementation complete for clocks, timestamps, lifetime checks,
  bounded consensus, SNTP wire/scheduling, endpoint supervision and the runtime
  pump adapter. Router startup wiring and live external NTP remain integration
  gates. [Contracts and remaining gates](M03.md).
- **Source:** `libi2pd/Timestamp.cpp`, `util.cpp` time helpers, `nettime.*` options.
- **Target:** `ghosts-i2p-core::time`. **Depends:** M01; M07 for optional async sync.
- **Slices:** 1. Wall/monotonic clock interfaces and timestamp conversions.
  2. Expiry/skew policy and virtual-clock tests. 3. Optional peer/NTP adjustment
  with bounded trust, retry, and no system-clock mutation.
- **Exit:** time jumps, overflow, future/expired timestamps and hostile time
  sources tested; protocol time cannot become an unbounded trust override.

### M04 — Configuration and compatibility schema — 32–56 h (live tunnel/NTP subset wired)

- **Status:** implementation complete for bounded parsing, typed validation,
  explicit unsupported/unknown handling, precedence and restart metadata;
  optional proxy/UDP/auth/crypto schema expansion and live daemon apply
  remain integration work. [Supported subset and evidence](M04.md).
- **Source:** `libi2pd/Config.cpp`, `contrib/i2pd.conf`, tunnel options in
  `libi2pd_client/ClientContext.cpp`, `contrib/tunnels.conf` and `tunnels.d/` examples.
- **Target:** `ghosts-i2p-core::config`. **Depends:** M01; M02 for encoded values.
- **Slices:** 1. Inventory and classify every baseline option. 2. Typed validation,
  file/CLI precedence and diagnostics. 3. Tunnel sections, aliases and redacted
  effective configuration. 4. Reloadable versus restart-required fields.
- **Exit:** no silently ignored unknown/security options; precedence and invalid
  combinations tested; unimplemented options report unsupported status explicitly.

### M05 — Filesystem, persistence and key-safe storage — 32–56 h

- **Status:** implementation complete for Linux local filesystems across
  supported architectures; independent review/other OS backends remain open. Private marked roots, std locks,
  strict paths, bounded versioned records, atomic replace, sync/error handling,
  listing/removal, read-only record copy and failure/recovery tests. Rust 1.89
  minimum required. [Threat model, contracts and evidence](M05.md).
- **Source:** `libi2pd/FS.cpp`, storage helpers in `util.cpp`.
- **Target:** `ghosts-i2p-core::storage`. **Depends:** M01/M04.
- **Slices:** 1. Separate data directory, path validation and locking. 2. Atomic
  replacement/versioned records and restrictive key permissions. 3. Corrupt-file,
  interrupted-write, disk-full and migration-copy handling.
- **Exit:** another router's directory is never modified; archive paths cannot
  escape roots; platform-specific durability/permission guarantees documented
  and tested; keys are not exposed in errors or logs.

### M06 — Logging, metrics and resource budgets — 24–40 h

- **Status:** foundation implementation complete: finite-event bounded logger,
  fixed-cardinality checked counters, bounded global/peer/session scope budgets,
  refundable admission leases and monotonic rate buckets. Independent review and
  protocol integration remain open. [Scope and evidence](M06.md).
- **Source:** `libi2pd/Log.cpp`, resource patterns in `util.h/.cpp`.
  IdentMetrics routing/peer-ordering crypto is correctly assigned to M09/M21/M24.
- **Target:** `ghosts-i2p-core::telemetry` and `limits`. **Depends:** M03/M04.
- **Slices:** 1. Structured levels and redaction. 2. Aggregate counters/snapshots.
  3. Per-session/peer/global memory, work and queue budgets.
- **Exit:** injected secret markers do not appear in normal logs; untrusted IDs
  cannot cause unlimited metric cardinality; budget exhaustion is deterministic
  and does not disable authentication or crash the router.

### M07 — Runtime and task supervision — 32–56 h

- **Status:** implementation complete. Bounded budgeted channels (with bounded
  asynchronous send-readiness), cooperative Future execution, cancellation/status,
  injected timers, idle notifications, fixed CPU workers, a sendable CPU
  submission handle, a `mio`-backed edge-triggered I/O reactor with socket
  adapters and an autonomous event-loop driver are implemented/tested. Independent
  human review and non-linux targets remain pending. [Contracts and evidence](M07.md).
- **Source:** `libi2pd/Queue.h`, async/service helpers in `util.cpp`, Boost service
  ownership scattered through router/client code.
- **Target:** `ghosts-i2p-core::runtime`. **Depends:** M03/M06; dependency approval.
- **Slices:** 1. Bounded commands/events and cancellation contracts. 2. Supervised
  async tasks and bounded CPU work. 3. Shutdown/drain/join and deterministic
  scheduling adapters for tests.
- **Exit:** cancellation, full queues, worker failures and shutdown races tested;
  no busy retry loops, detached immortal tasks or blocking crypto on I/O workers.

### M08 — Compression, HTTP helpers and archive safety — 32–64 h

- **Status:** implementation complete, dependency-free `std` only. From-scratch
  RFC 1951 DEFLATE inflate plus RFC 1952 gzip framing with explicit output caps;
  bounded URL/request/response/chunked HTTP parsing that rejects ambiguous body
  lengths; bounded ZIP central-directory parsing/extraction with traversal-safe
  names. Real gzip/ZIP fixtures, corruption/bomb/traversal tests and ported
  baseline HTTP vectors pass; independent human review remains pending. SU3
  signature trust stays in M25. [Contracts and evidence](M08.md).
- **Source:** `libi2pd/Gzip.cpp`, `HTTP.cpp`, relevant `util.cpp` helpers.
- **Target:** `ghosts-i2p-core::compression` and bounded HTTP adapters. **Depends:** M01/M06.
- **Slices:** 1. Pure-Rust gzip/deflate with output/work limits. 2. URL/request/
  response/chunked-body behavior needed by clients. 3. ZIP/SU3 payload extraction
  with bounded counts/sizes and safe names; keep signature trust in M25.
- **Exit:** decompression bombs, corrupt streams, duplicate/ambiguous HTTP lengths,
  invalid chunks and traversal archives rejected; baseline HTTP vectors ported
  with attribution. HTTP parsing does not imply approved TLS support.

## Cryptography — M09–M13 — 264–480 hours

Each cryptographic module needs source/backend review and independent vectors,
not just encrypt/decrypt round trips. Implement protocol adapters around reviewed
Rust primitives, not new low-level cryptosystems.

### M09 — Symmetric crypto and Noise transcript building blocks — 40–72 h (implementation complete)

- **Source:** `libi2pd/Crypto.cpp`, `Crypto.h`, `Siphash.h`, `CPU.h` backend behavior.
- **Target:** `ghosts-i2p-crypto::symmetric` and `noise`. **Depends:** M01; dependency gate.
- **Slices:** 1. SHA/HMAC/HKDF/SipHash and AES/ChaCha adapters. 2. AEAD nonce/AAD
  contracts. 3. I2P Noise transcript operations with exact hash/key/nonce evolution.
- **Exit:** known-answer and transcript vectors; wrong tags/AAD rejected; nonce
  exhaustion terminates; required portable Rust backends verified on each target.

### M10 — Modern key agreement and Ed25519 — 40–72 h (implementation complete)

- **Source:** `libi2pd/Crypto.cpp`, `CryptoKey.cpp`, `Ed25519.cpp`, `Signature.cpp`.
- **Target:** `ghosts-i2p-crypto::modern`. **Depends:** M09.
- **Slices:** 1. OS CSPRNG and secret wrappers. 2. X25519 generation/agreement,
  key encoding and invalid/low-order handling. 3. Ed25519 and protocol-required
  Ed25519ph variants with explicit verification semantics.
- **Exit:** independent signature/agreement vectors; no fallback entropy; secret
  copies/debug output reviewed; invalid-point/noncanonical/signature cases covered.

### M11 — Historical signature verification/signing — 56–104 h (implementation complete for restored modern scope)

- **Status:** implementation complete: required SU3 RSA-raw SHA-512 verifier subset, X.509 issuer-CN/RSA key extraction, and M63 DSA-SHA1/ECDSA P-256/P-384/P-521/RSA PKCS#1 v1.5 signing/verification/key generation plus DER/SPKI import/export (`ghosts-i2p-crypto::{dsa,ecdsa,legacy_signatures}`, independent OpenSSL/Python vectors).
- **Source:** `libi2pd/Signature.cpp`, DSA/RSA helpers in `Crypto.cpp`.
- **Target:** `ghosts-i2p-crypto::legacy_signatures`. **Depends:** M09/M10.
- **Slices:** 1. Required SU3 RSA verifier subset early. 2. DSA-SHA1 and ECDSA
  P-256/P-384/P-521 parameter/encoding adapters. 3. RSA sizes/hash variants and
  optional signing/key import where baseline supports them.
- **Exit:** each supported signing type has independent positive/negative vectors,
  fixed-width wire encodings and input limits; algorithm confusion/downgrade
  rejected; legacy use is compatibility-only, never a new-key default.

### M12 — Legacy encryption and key formats — 56–104 h (implementation complete for restored modern scope)

- **Status:** implementation complete for the documented restored scope: fixed-width I2P ElGamal keygen/encrypt/decrypt (`ghosts-i2p-crypto::legacy_encryption`) and M64 ECIES-P256/AES-256-CBC (`ghosts-i2p-crypto::ecies_p256`) with independent vectors, malformed-element and tamper tests. `num-bigint` modular exponentiation and legacy P-256 scalar multiplication are not constant-time, recorded as a residual risk for legacy traffic only.
- **Source:** `libi2pd/Crypto.cpp`, `CryptoKey.cpp`, legacy garlic helpers.
- **Target:** `ghosts-i2p-crypto::legacy_encryption`. **Depends:** M09/M11.
- **Slices:** 1. Exact ElGamal group/key/ciphertext formats. 2. Reviewed constant-
  time secret operations and legacy ECIES-P256 where used. 3. Protocol padding,
  validation and compatibility adapters; legacy session composition stays M36.
- **Exit:** published/reference vectors and malformed-element tests; no generic
  variable-time secret exponentiation approved by accident; missing reviewed
  primitives block support instead of enabling native code.

### M13 — Blinding, RedDSA and Elligator — 72–128 h

- **Status:** implementation complete for Elligator2 mapping/eligibility, RedDSA signing/verification, daily key blinding, credentials/subcredentials, store hashes and b33 encode/decode (including two-byte/client-auth flags). Independent Python-derived vectors; M65 adds B33 offline key records/signing and direct b33 runtime resolution. [M13](M13.md).
- **Source:** `libi2pd/Blinding.cpp`, `Elligator.cpp`, `Ed25519.cpp` special operations.
- **Target:** `ghosts-i2p-crypto::blinding`. **Depends:** M09/M10.
- **Slices:** 1. Blinded identities, date/secret derivation and address encodings.
  2. RedDSA key/signature adapters. 3. Elligator maps and inverse eligibility.
- **Exit:** independent blinding/Elligator vectors and edge points; day rollover,
  invalid encodings, subgroup and secret-scalar behavior reviewed. Do not replace
  RedDSA with standard Ed25519 and call it compatible.

### M16 — Identity, certificates and key serialization — 48–88 h

- **Status:** implementation complete for identity/certificate parsing, hashing,
  all built-in signature types (M63 adds DSA/ECDSA/RSA verification and legacy
  key records/offline delegation; Ed25519/Ed25519ph/RedDSA and B33 offline
  material are already present); M67 adds GOST Streebog/3410 and ML-KEM. [Contracts](M16.md).
- **Source:** `libi2pd/Identity.cpp`, `Identity.h`.
- **Target:** `ghosts-i2p-protocol::identity`. **Depends:** M01/M02/M09/M10;
  M11–M13 for their respective optional type IDs.
- **Slices:** 1. Identity/certificate parsing and hash computation. 2. Modern
  key generation/import/export. 3. Offline/transient signatures, B33 offline
  material, all remaining supported type-specific sizes and serializers.
- **Exit:** known serialized identities hash exactly; truncation/oversized
  certificates/unknown types rejected; offline expiry checked; import preserves
  the destination hash and never silently changes identity.

### M17 — RouterInfo and transport address records — 48–88 h

- **Status:** implementation complete for parsing, signed envelopes, address checks and validated signed record construction; external peer acceptance remains an integration gate. [M17](M17.md).
- **Source:** `libi2pd/RouterInfo.cpp`.
- **Target:** `ghosts-i2p-protocol::router_info`. **Depends:** M03/M16.
- **Slices:** 1. Bounded parser, options/addresses/capabilities and signed bytes.
  2. Verification/expiry/network-ID/address policy. 3. Builder, serialization
  and capability publication for implemented transports only.
- **Exit:** invalid/expired/cross-network records never enter trusted NetDb;
  duplicate/oversized options and unsupported addresses handled explicitly;
  reference peers accept generated signed records.

### M18 — LeaseSet formats and encrypted metadata — 72–136 h

- **Status:** implementation complete for legacy/standard LS2 verification,
  lease window and store retention, plus EncryptedLeaseSet2 outer parse/verify,
  no-auth/DH/PSK client-authorization decryption, builder, MetaLeaseSet2 inner
  parse/verify, DatabaseStore key binding and an independent Python ELS2
  decrypt vector. MetaLeaseSet2 builder is not exposed yet. [M18](M18.md).
- **Source:** `libi2pd/LeaseSet.cpp`.
- **Target:** `ghosts-i2p-protocol::lease_set`. **Depends:** M03/M09/M16;
  M12/M13 for the formats that use them.
- **Slices:** 1. Legacy and LeaseSet2 syntax/signatures/expiry. 2. Modern
  encryption keys, offline signatures and publication options. 3. Encrypted and
  meta LeaseSets, authorization and blinded lookup key derivation.
- **Exit:** type-specific vectors, invalid lease counts/signatures/authorization
  and expiries tested; parsers distinguish supported versus opaque/unsupported
  formats; encrypted LeaseSet privacy behavior reviewed.

### M19 — I2NP messages and dispatch envelope — 48–88 h

- **Status:** implementation complete for bounded offline framing, payloads,
  freshness gate, store builders and single-layer validation; live engine/socket
  dispatch remains integration work. [M19](M19.md).
- **Source:** `libi2pd/I2NPProtocol.cpp`.
- **Target:** `ghosts-i2p-protocol::i2np`. **Depends:** M01/M03/M09;
  M17/M18 for database message payloads.
- **Slices:** 1. Header/message type/expiry/checksum and transport header forms.
  2. Database lookup/store/search replies and delivery status. 3. Tunnel/garlic/
  data envelope builders and bounded dispatch to later engines.
- **Exit:** independently expected bytes for each claimed message; malformed
  lengths/checksums, unknown types and expired messages do not reach handlers;
  dispatch cannot trigger unlimited work.

### M20 — Router context and local identity lifecycle — 56–104 h

- **Status:** implementation complete for Linux offline identity lifecycle,
  atomic refresh, address updates/re-signing and restart continuity; async
  composition and live service remain integration work. [M20](M20.md).
- **Source:** `libi2pd/RouterContext.cpp`.
- **Target:** root daemon `router`. **Depends:** M04/M05/M06/M07/M16/M17/M19.
- **Slices:** 1. Local identity state and signed RouterInfo lifecycle.
  2. Reachability/capability updates through injected interfaces. 3. Key rotation,
  startup recovery, configuration transitions and orderly shutdown.
- **Exit:** restart retains identity without key reuse mistakes; no half-written
  publication; address changes update signatures correctly; context is testable
  without live transport/NetDb implementations.

## NetDb and bootstrap — M21–M25 — 280–512 hours

### M21 — Kademlia distance and routing table — 32–56 h

- **Status:** implementation complete for the offline routing index and bounded bucket policy; live NetDb integration and human review remain open. [M21](M21.md) records contracts and limits.
- **Source:** `libi2pd/KadDHT.cpp`, routing-key/XOR portions of `IdentMetrics.cpp`.
- **Target:** `ghosts-i2p-netdb::dht`. **Depends:** M01/M03/M16.
- **Slices:** 1. XOR distance/order and routing keys. 2. Bucket operations,
  replacement/expiry and closest-peer queries. 3. Diversity and bounded table
  maintenance policies.
- **Exit:** fixed expected distance/order vectors and routing-key day changes;
  duplicate/hostile inserts cannot grow state unboundedly or defeat chosen limits.

### M22 — NetDb store, validation and floodfill behavior — 64–112 h

- **Status:** implementation complete for validated signed caching, persistence, expiry and corruption handling; live floodfill serving/replication is implemented under M54. [M22](M22.md).
- **Source:** `libi2pd/NetDb.cpp`, `NetDb.hpp`.
- **Target:** `ghosts-i2p-netdb::store`. **Depends:** M05/M06/M17/M18/M19/M21.
- **Slices:** 1. Validated in-memory store and disk cache. 2. Expiry/exploration/
  publication, admission and cleanup. 3. Floodfill lookup/store handlers,
  replication, rate limits and special publication cases.
- **Exit:** malformed/stale updates cannot replace good entries improperly;
  restart/corruption handled; floodfill behavior tested against references,
  not declared complete when only a local hashmap exists.

### M23 — NetDb lookup requests and publication coordination — 64–112 h

- **Status:** implementation complete for bounded offline request/publication coordination; live bootstrap/tunneled lookups remain external integration. [M23](M23.md).
- **Source:** `libi2pd/NetDbRequests.cpp`.
- **Target:** `ghosts-i2p-netdb::requests`. **Depends:** M07/M19/M21/M22;
  later M26/M34 through injected transport/tunnel handles.
- **Slices:** 1. Pending requests, deduplication and bounded retries.
  2. Search replies, failure/timeout handling and direct bootstrap queries.
  3. Tunnel-based lookups, encrypted replies and publication acknowledgements.
- **Exit:** virtual-clock tests for loops, malicious search replies, missing
  acknowledgements and shutdown; isolated real lookups resolve through tunnels.

### M24 — Peer profiles, families and selection policy — 56–104 h

- **Status:** implementation complete for offline profiles, age-based
  persistence and seeded diversity selection; verified router-family
  certificates/claims/trust are implemented under M55 and production
  calibration/live family interoperability remain external gates.
  [M24](M24.md).
- **Source:** `libi2pd/Profiling.cpp`, `Family.cpp`, peer ordering in
  `IdentMetrics.cpp`, other selection helpers. Primitive SipHash is M09.
- **Target:** `ghosts-i2p-netdb::profiles` and `selection`. **Depends:** M03/M05/M09/M17/M21.
- **Slices:** 1. Profile updates/decay and bounded persistent state.
  2. Family signature/trust metadata. 3. Selection/diversity, exclusions and
  resistance to repeated failure/eclipsing; wire test events from later modules.
- **Exit:** deterministic selection invariants under seeded test RNG; no family
  or untrusted metric silently bypasses diversity policy; bias/anonymity review.

### M25 — Reseed, SU3 trust and HTTPS bootstrap — 64–128 h (implementation complete; public-network validation external)

- **Status:** implementation complete for local/online scope: local SU3 parsing, mandatory RSA-raw signature verification, trusted signer CN/key store, bounded ZIP/RouterInfo ingestion, HTTPS URL/SSRF policy, redirect/retry/fetch state machine and offline fixtures (`ghosts-i2p-netdb::reseed`). Online HTTPS reseed uses the user-authorized pure-Rust TLS 1.3/1.2 transport in `ghosts_i2p::reseed_tls` (`rustls` custom provider + `rustls-webpki` + `webpki-roots`; RSA/Ed25519/ECDSA P-256/P-384/P-521 server chains; TLS 1.2 RFC 7905 ChaCha20-Poly1305; no `ring`/AWS-LC/native TLS) with CLI `--reseed-url`. Public-network reseed validation remains an external deployment gate. No verification bypass or native fallback exists.

- **Source:** `libi2pd/Reseed.cpp`, reseed certificate material under `contrib/`.
- **Target:** `ghosts-i2p-netdb::reseed`. **Depends:** M05/M07/M08/M11/M17/M22;
  approved pure-Rust TLS and certificate-verification chain for online mode.
- **Slices:** 1. Local SU3 parsing, trusted signer/certificate selection and
  mandatory signature verification. 2. Bounded archive/RouterInfo ingestion.
  3. HTTPS fetch, hostname/certificate verification, redirect/proxy policy,
  retries and operator diagnostics.
- **Exit:** forged SU3, wrong signer, unsafe archives and bad TLS chains rejected;
  local fixtures work offline; unsupported TLS paths fail closed. Never
  reproduce the reference's disabled-verification default.

## Transports — M26–M30 — 496–912 hours

### M26 — Transport supervisor and bandwidth policy — 64–112 h

- **Status:** implementation complete for the offline session supervisor,
  budgets, queues, fairness, expiry and no-fallback mode policy; live host
  transport adapters remain integration work. [M26](M26.md).
- **Source:** `libi2pd/Transports.cpp`, `TransportSession.h`, `Socks5.h` helpers.
- **Target:** `ghosts-i2p-transport::manager`. **Depends:** M06/M07/M17/M19;
  M20 supplies configuration at composition time; later M27/M28–M30 implementations.
- **Slices:** 1. Session handles, connection selection/deduplication and send queues.
  2. Global/peer bandwidth budgets, backpressure and reachability events.
  3. Proxy routing, reconnect, transport fallback and shutdown.
- **Exit:** bounded behavior under connection floods/slow peers; no fallback to
  an unapproved transport or clearnet application path; fairness/failure tests.

### M27 — Standard NTCP2 — 120–224 h

- **Status:** implementation complete for offline NTCP2 XK handshake, framing and session supervision; TCP adapter/reference interop remain external integration. [M27](M27.md).
- **Source:** `libi2pd/NTCP2.cpp`.
- **Target:** `ghosts-i2p-transport::ntcp2`. **Depends:** M03/M07/M09/M10/M17/M19/M26.
- **Slices:** 1. Deterministic initiator/responder handshake engine and transcript.
  2. Framing, padding, data blocks, encryption/rekey and termination.
  3. TCP adapter, deadlines, identity validation and reference interoperability.
- **Exit:** both directions interoperable; fragmented/coalesced TCP input,
  handshake tampering, replay, clock skew, oversize blocks, counter exhaustion
  and shutdown covered; no success based solely on two ghosts-i2p peers.

### M28 — SSU2 packet protection and session handshake — 96–176 h

- **Status:** implementation complete for offline SSU2 data protection, X25519 request/retry/created/confirmed handshake and typed blocks; TokenRequest/fragmentation/live dispatch are explicit unsupported or external integration boundaries. [M28](M28.md).
- **Source:** `libi2pd/SSU2.cpp`, handshake/header sections of `SSU2Session.cpp`.
- **Target:** `ghosts-i2p-transport::ssu2::handshake`. **Depends:** M07/M09/M10/M17/M19/M26.
- **Slices:** 1. Packet headers, tokens, packet-number/nonce construction and
  protection. 2. Initiator/responder handshake and key transition state machine.
  3. UDP adapter, cookie/token budgets and reference packet tests.
- **Exit:** transcript/packet vectors and reference handshake both ways; spoofed
  or unauthenticated packets cannot allocate unlimited state or expensive work.

### M29 — SSU2 reliable data and congestion behavior — 120–224 h

- **Status:** implementation complete for bounded ACKs, typed blocks,
  fragmentation/reassembly, window recovery and timeout accounting; reference
  non-ideal-link interoperability remains external. [M29](M29.md).
- **Source:** reliability/data sections of `libi2pd/SSU2Session.cpp`.
- **Target:** `ghosts-i2p-transport::ssu2::reliable`. **Depends:** M19/M28.
- **Slices:** 1. Blocks, fragmentation/reassembly and ACK encoding.
  2. Retransmission, duplicate detection, congestion/window scheduling.
  3. MTU handling, key lifecycle, termination, queue and timer accounting.
- **Exit:** deterministic loss/duplicate/reorder/MTU simulations recover correctly;
  replay never redelivers data; malformed ACKs/reassembly cannot consume unbounded
  memory; interoperability under non-ideal links.

### M30 — SSU2 NAT, relay and out-of-session traffic — 96–176 h (implementation complete)

- **Status:** implementation complete for bounded relay tags, incoming tokens, peer-test correlation, reachability state and out-of-session policy; live UDP adapters remain integration. [M30](M30.md).

- **Source:** `libi2pd/SSU2OutOfSession.cpp`, relay/peer-test sections of
  `SSU2.cpp` and `SSU2Session.cpp`.
- **Target:** `ghosts-i2p-transport::ssu2::reachability`. **Depends:** M24/M28/M29.
- **Slices:** 1. Introducers, relay requests and out-of-session packet policies.
  2. Peer tests, address changes and NAT state. 3. IPv4/IPv6/firewalled paths,
  expiration, anti-amplification and reference topology tests.
- **Exit:** reachable/firewalled states converge in isolated controlled topologies;
  wrong identities/addresses cannot steer sessions; reflected traffic and relay
  reservations are bounded.

## Tunnels — M31–M35 — 392–720 hours

### M31 — Tunnel configuration and layered data crypto — 48–88 h

- **Status:** implementation complete for AES layers, outbound and inbound route
  shapes and externally generated multilayer vectors; live build integration
  remains outside this module. [M31](M31.md).
- **Source:** `libi2pd/TunnelBase.cpp`, `TunnelConfig.cpp`, tunnel AES in `Crypto.cpp`.
- **Target:** `ghosts-i2p-tunnel::config` and `crypto`. **Depends:** M01/M09/M10/M17.
- **Slices:** 1. Tunnel IDs, hop/config types and lifetime limits. 2. Layer/IV
  key generation and exact double-IV encryption/decryption behavior.
  3. Deterministic multi-hop crypto vectors and invalid configuration handling.
- **Exit:** independent per-hop vectors and fixed cell sizing; keys are distinct
  and secret; invalid hop counts/IDs fail before allocating/building tunnels.

### M32 — Tunnel build protocol and reply processing — 120–224 h

- **Status:** implementation complete for offline outbound short builds and reply correlation; garlic/inbound/legacy formats and reference peers remain external integration. [M32](M32.md).
- **Source:** build sections of `libi2pd/Tunnel.cpp`, short build records/keys
  in `TunnelConfig.cpp`, build helpers in `I2NPProtocol.cpp` and
  `TransitTunnel.cpp`.
- **Target:** `ghosts-i2p-tunnel::build`. **Depends:** M03/M07/M09/M10/M19/M24/M31;
  M12 only for required legacy build formats; injected M26 transport handle.
- **Slices:** 1. Modern short/variable build records, encryption and ordering.
  2. Build reply decryption, status, matching and timeouts. 3. Required historical
  formats and isolated multi-hop integration.
- **Exit:** tampered/replayed/mismatched replies rejected; no route/hop information
  leakage in errors; reference peers build and accept multi-hop tunnels.

### M33 — Tunnel gateway, endpoint and fragmentation — 80–144 h

- **Status:** implementation complete for offline gateway coalescing/fragmentation, endpoint reassembly and delivery; live dispatch/reference fixtures remain external integration. [M33](M33.md).
- **Source:** `libi2pd/TunnelGateway.cpp`, `TunnelEndpoint.cpp`.
- **Target:** `ghosts-i2p-tunnel::data`. **Depends:** M06/M19/M31/M32.
- **Slices:** 1. Tunnel cell packing, padding/checksums and delivery instructions.
  2. Message fragmentation/reassembly and ordering. 3. Gateway/endpoint I2NP
  delivery, duplicate limits and timeout cleanup.
- **Exit:** reference cell fixtures and gateway/endpoint interoperability;
  missing/overlapping/hostile fragments cannot grow state unboundedly or deliver
  invalid messages; exact fixed cell sizes retained.

### M34 — Tunnel pools, rotation and exploratory routing — 80–144 h

- **Status:** implementation complete for offline outbound pool demand, rotation, expiry and lookup handoff; inbound/live exploratory routing remains external integration. [M34](M34.md).
- **Source:** `libi2pd/TunnelPool.cpp`, management sections of `Tunnel.cpp`.
- **Target:** `ghosts-i2p-tunnel::pool`. **Depends:** M03/M07/M24/M31/M32/M33;
  later M23 integration through lookup callbacks.
- **Slices:** 1. Inbound/outbound pool demand, build scheduling and matching.
  2. Expiry/rotation, tunnel tests and graceful draining. 3. Exploratory/client
  configuration and failure recovery without exposing inconsistent routes.
- **Exit:** virtual-clock churn tests; successful real exploratory lookup through
  reference peers; no all-at-once rotation storm, impossible retry loop or
  accidental use of disallowed peer/hop combinations.

### M35 — Transit tunnel participation — 64–120 h

- **Status:** implementation complete for offline participant state, forwarding roles, credits, replay and expiry; live transport/reference traffic remain external integration. [M35](M35.md).
- **Source:** `libi2pd/TransitTunnel.cpp`, admission dispatch in `Tunnel.cpp`.
- **Target:** `ghosts-i2p-tunnel::transit`. **Depends:** M06/M26/M31/M32/M33.
- **Slices:** 1. Build admission and role-specific forwarding. 2. Bandwidth/
  count/lifetime enforcement and per-peer limits. 3. Reference participation,
  notransit policy and shutdown/draining.
- **Exit:** correct participant/gateway/endpoint roles under reference traffic;
  malformed requests/traffic cannot bypass budgets; no forwarding after expiry.

## Destinations — M36–M40 — 536–976 hours

### M36 — Garlic messages and legacy session management — 72–136 h

- **Status:** implementation complete for modern garlic, status and pre-established AES tag envelopes; M64 adds explicit built-in ElGamal/ECIES-P256 bootstrap providers while modern-session unknown tags still fail closed. [M36](M36.md).
- **Source:** `libi2pd/Garlic.cpp`.
- **Target:** `ghosts-i2p-destination::garlic`. **Depends:** M09/M16/M18/M19/M33;
  M12 for legacy mode; later M37 modern session implementation.
- **Slices:** 1. Clove parsing, delivery instructions and expiry.
  2. Modern session dispatch and delivery-status binding. 3. Legacy AES/ElGamal
  tag/session behavior, bounded key/tag caches and cleanup.
- **Exit:** malformed/expired/duplicate cloves and delivery-status forgery tested;
  external vectors/interoperability for claimed modes; legacy and modern session
  keys/tags never confused.

### M37 — ECIES-X25519-AEAD ratchet sessions — 144–256 h

- **Status:** implementation complete for Elligator2 IK frames, rotation, Noise N, receipts, termination and single-use replies; tests pass under the Linux/modern test-based acceptance scope. [M37](M37.md).
- **Source:** `libi2pd/ECIESX25519AEADRatchetSession.cpp`.
- **Target:** `ghosts-i2p-destination::ratchet`. **Depends:** M03/M07/M09/M10/M18/M19;
  M36 envelope interface; M13 Elligator2 for two-way wire setup.
- **Slices:** 1. New-session Noise transcripts and one-way/two-way setup.
  2. Existing-session tags, ratchet advancement, key caches and acknowledgements.
  3. Out-of-order/loss/replay, expiration, restart policy and independent interop.
- **Exit:** per-transition key/tag/transcript vectors; no nonce/key reuse, replay
  or unbounded skipped-key cache; secret erasure and state compromise properties
  reviewed; both reference directions tested.

### M38 — Local destination lifecycle and LeaseSet publication — 96–176 h (implementation complete)

- **Status:** implementation complete for local destination LS2 publication/withdrawal/idle-resume and bounded remote LS2 cache; live NetDb/tunnel adapters remain integration. [M38](M38.md).

- **Source:** `libi2pd/Destination.cpp`.
- **Target:** `ghosts-i2p-destination::manager`. **Depends:** M05/M07/M16/M18/M34/M36/M37;
  injected M23 lookup/publication handle.
- **Slices:** 1. Persistent/transient destinations, key ownership and tunnel demand.
  2. LeaseSet publication/refresh, remote resolution and encrypted variants.
  3. Offline keys, idle/resume, authorization and shutdown/recovery.
- **Exit:** destination identity survives restart; correct LeaseSets reach
  reference NetDb and peers; idle/resume does not silently reuse invalid session
  state or lose incoming reachability without reporting it.

### M39 — I2P streaming protocol — 160–288 h (implementation complete)

- **Status:** implementation complete for streaming packet codec, bounded window/reassembly/retransmission and close/reset state machine; live tunnel transport/congestion calibration remain integration. [M39](M39.md).

- **Source:** `libi2pd/Streaming.cpp`.
- **Target:** `ghosts-i2p-destination::streaming`. **Depends:** M03/M07/M16/M36/M37/M38.
- **Slices:** 1. Packet codec, flags/options, signatures and connection handshake.
  2. ACK/NACK, sequence/window/congestion and retransmission behavior.
  3. Ordered byte streams, async backpressure, half/full close/reset and idle
  handling. 4. Loss/reordering, long-lived streams and reference client/server.
- **Exit:** two-way reference echo/file hash matches; duplicate/invalid packets
  cannot corrupt stream or bypass authentication; bounded windows and fair
  recovery under loss; no "TCP over I2P" shortcut replacing the actual protocol.

### M40 — Datagram formats and sessions — 64–120 h (implementation complete)

- **Status:** implementation complete for bounded Data envelope, raw/v1/v2/v3 datagram codecs, authentication labels and session limits; live sockets/options/offline keys remain outside scope. [M40](M40.md).

- **Source:** `libi2pd/Datagram.cpp`.
- **Target:** `ghosts-i2p-destination::datagram`. **Depends:** M16/M36/M37/M38.
- **Slices:** 1. Repliable/raw format codecs and authentication differences.
  2. Session send/receive, ports and size limits. 3. Any baseline newer variant,
  cache/replay policies and reference integration with SAM/UDP consumers.
- **Exit:** each claimed variant has separate vectors and interoperability;
  unauthenticated/raw traffic is not mislabeled authenticated; receive queues
  and signature-verification work bounded.

## Client services — M41–M48 — 576–1,064 hours

### M41 — Address book and destination name resolution — 64–112 h (implementation complete)

- **Status:** implementation complete for local hosts, `.b32`/literal resolution, bounded subscriptions and Linux persistence; M65 adds direct `.b33.i2p` decoding and live blinded-name resolution. [M41](M41.md).

- **Source:** `libi2pd_client/AddressBook.cpp`.
- **Target:** `ghosts-i2p-client::address_book`. **Depends:** M02/M05/M08/M16/M18/M38;
  M13 for blinded names; injected streaming client for subscriptions.
- **Slices:** 1. Local hosts, `.b32.i2p` and destination literal resolution.
  2. Subscriptions, persistence/conflicts and address-helper policy.
  3. B33/encrypted lookups, authorization and bounded caching (M65 direct `.b33.i2p` decoding and live resolution added).
- **Exit:** no OS DNS lookup for `.i2p`; poisoned/oversized hosts files and
  ambiguous helpers rejected or require explicit consent; name substitutions
  cannot silently override trusted local entries.

### M42 — Client context, services and Rust embedding API — 56–104 h (implementation complete)

- **Status:** implementation complete for bounded service registry, lifecycle and Rust embedding facade; wire service adapters compose on top. [M42](M42.md).

- **Source:** `libi2pd_client/ClientContext.cpp`, `I2PService.cpp`,
  `MatchedDestination.cpp`, `BoostStream.h`, `libi2pd/api.cpp`.
- **Target:** `ghosts-i2p-client::manager` and root Rust embedding facade.
  **Depends:** M04/M07/M38/M39; later all enabled service adapters.
- **Slices:** 1. Typed destination/stream handles and service ownership.
  2. Matched destination/lease selection and listener lifecycle.
  3. Rust API, reload-safe service registry and shutdown/cancellation contract.
- **Exit:** embedded and daemon modes share real implementations; no callbacks
  after teardown, leaked destinations or undocumented global singleton; no C/Go
  ABI promised or foreign wrapper added.

### M43 — SAM bridge — 96–176 h (implementation complete; datagram/raw wired)

- **Status:** implementation complete for bounded SAM v3 protocol/session engine (M41 naming, DEST generate, STREAM session checks); live socket forwarding is adapter integration. [M43](M43.md).

- **Source:** `libi2pd_client/SAM.cpp`, `tests/test-sam-version.sh` behavior.
- **Target:** `ghosts-i2p-client::sam`. **Depends:** M07/M16/M38/M39/M41/M42;
  M40 for datagram/raw modes.
- **Slices:** 1. Bounded line parser/version negotiation and errors.
  2. Basic session, naming, stream connect/accept/forward (alpha subset).
  3. Full chosen baseline command/options/session modes, datagram/UDP transport,
  concurrency and session cleanup.
- **Exit:** command/version support matrix and real SAM applications tested;
  split lines/malformed parameters/duplicate IDs/full buffers handled; no session
  identity leaks across clients. Alpha subset is not full SAM completion.

### M44 — HTTP proxy — 64–120 h (implementation complete)

- **Status:** implementation complete for bounded I2P-only HTTP proxy request policy, privacy filtering and error pages; socket/stream relay is adapter integration. [M44](M44.md).

- **Source:** `libi2pd_client/HTTPProxy.cpp`.
- **Target:** `ghosts-i2p-client::http_proxy`. **Depends:** M07/M08/M39/M41/M42.
- **Slices:** 1. Request target/host handling and I2P routing. 2. Header privacy,
  address helpers, body streaming/CONNECT where supported. 3. Explicit outproxy
  policy, authentication/error pages and abuse limits.
- **Exit:** no `.i2p` clearnet/DNS fallback, no header credential leak; request
  smuggling/ambiguous hosts/oversized headers tested; browser/reference integration
  with controlled endpoints and streaming backpressure.

### M45 — SOCKS proxy — 56–104 h (implementation complete)

- **Status:** implementation complete for bounded SOCKS4a/SOCKS5 codecs, reply codes and I2P-only policy; stream relay is adapter integration. [M45](M45.md).

- **Source:** `libi2pd_client/SOCKS.cpp`.
- **Target:** `ghosts-i2p-client::socks_proxy`. **Depends:** M07/M39/M41/M42;
  M40 for supported UDP behavior.
- **Slices:** 1. Baseline-supported SOCKS versions/auth/commands and address
  codec. 2. I2P connect, relay and bounded half-close. 3. Optional UDP/outproxy
  policies only where supported, failure mapping and timeouts.
- **Exit:** byte-exact handshake/error fixtures and real client tests; unsupported
  commands explicit; no direct clearnet or DNS fallback for I2P destinations.

### M46 — TCP client/server tunnel forwarding — 64–120 h (implementation complete)

- **Status:** implementation complete for bounded TCP forwarder config, ACL, quotas, idle expiry and lifecycle; live socket connect/accept adapters compose on top. [M46](M46.md).

- **Source:** `libi2pd_client/I2PTunnel.cpp`.
- **Target:** `ghosts-i2p-client::tcp_tunnel`. **Depends:** M04/M07/M38/M39/M41/M42.
- **Slices:** 1. Tunnel config/keys, client forwarder and destination resolution.
  2. Server accept/target connections, ACLs and privacy-sensitive metadata.
  3. Reload/port changes, idle/retry/half-close and connection quotas.
- **Exit:** inbound/outbound controlled echo/file tests through reference peers;
  shutdown/reload does not orphan sockets or change keys; ACL and local-target
  restrictions applied before connecting.

### M47 — UDP tunnels and forwarding — 64–120 h (implementation complete)

- **Status:** implementation complete for bounded UDP listener/flow table, reply routing, ACL/quotas and expiry; live socket adapters compose on top. [M47](M47.md).

- **Source:** `libi2pd_client/UDPTunnel.cpp`.
- **Target:** `ghosts-i2p-client::udp_tunnel`. **Depends:** M04/M07/M38/M40/M41/M42.
- **Slices:** 1. Port/address/session mapping and config. 2. Datagram forwarding,
  flow lifetimes, MTU/size and identity semantics. 3. ACLs, quotas, NAT reply
  mapping and reload/shutdown.
- **Exit:** controlled bidirectional UDP fixtures/interoperability; no cross-client
  reply leakage or unbounded flow table; reflection/amplification risks reviewed.

### M48 — I2CP server — 112–208 h (implementation complete)

- **Status:** implementation complete for bounded I2CP framing and session/message control engine; live tunnel/socket delivery remains adapter integration. [M48](M48.md).

- **Source:** `libi2pd_client/I2CP.cpp`.
- **Target:** `ghosts-i2p-client::i2cp`. **Depends:** M07/M16/M18/M38/M40/M42;
  optional M11–M13 type capabilities.
- **Slices:** 1. Message framing/codecs, handshake and size limits.
  2. Session creation/reconfiguration, destination/LeaseSet and lookup flows.
  3. Message delivery/status, bandwidth limits, authentication and client interop.
- **Exit:** baseline command/option matrix, Java/client interoperability and
  negative framing/session-state tests; one client cannot access another's
  session or force unlimited expensive operations.

## Operations and platforms — M50, M52–M53 — 208–416 hours

### M50 — Daemon, platform integration, migration and release — 80–160 h

- **Status:** implementation complete for Linux foreground daemon/control socket, M52 client, Slint UI/tray, systemd/KDE autostart templates and lifecycle tests; installer/service-manager execution outside sandbox remains deployment validation. [M50](M50.md).
- **Source:** `daemon/i2pd.cpp`, `Daemon.cpp`, `UnixDaemon.cpp`, Linux build/install/config material in the checkout. Windows/Win32 and Haiku platform files are out of scope (Linux only).
- **Target:** root `ghosts-i2p` binary/library. **Depends:** M04/M05/M06/M07/M20/M42;
  composes implemented subsystems rather than importing all before first startup.
- **Slices:** 1. Linux foreground startup, config validation and supervised stop.
  2. Linux service/signals/privilege handling and read-only import/copy migration. Windows/Win32/Haiku/macOS/BSD targets remain out of scope.
  4. Versioned artifacts, licenses, install/upgrade/rollback instructions.
- **Exit:** each advertised target built/tested; service install/stop/restart,
  duplicate instance and crash recovery verified; no parent directory writes or
  silent key changes; legacy packaging scripts are not copied as implementations.

### M52 — I2PControl and handlers — 64–128 h (implementation complete; expanded matrix)

- **Status:** implementation complete for bounded JSON-RPC control engine, token auth/expiry, expanded reference methods, optional HTTPS TLS 1.3 listener with Ed25519/RSA certs, and M68 destination/service detail plus expanded ConfigGet fields. [M52](M52.md).

- **Source:** `daemon/I2PControl.cpp`, `I2PControlHandlers.cpp`.
- **Target:** root `control` module. **Depends:** M04/M07/M08/M20/M42;
  approved pure-Rust TLS for TLS-enabled compatibility.
- **Slices:** 1. JSON-RPC grammar, authentication/token expiration and limits.
  2. Read-only methods and stable errors. 3. Mutating/restart/config methods,
  certificate lifecycle and administrative authorization.
- **Exit:** supported-method matrix/reference-client tests; invalid/expired tokens,
  oversized payloads and concurrent state changes safe; no shared insecure
  default credential; no TLS bypass to claim completion.

### M53 — UPnP and mesh/proxy environment integration — 64–128 h (implementation complete for UPnP/NAT-PMP scope)

- **Status:** implementation complete for the documented bounded UPnP IGD/NAT-PMP scope, including pure-Rust private-gateway HTTP transport, live SSDP discovery/config (`upnp.enabled`/`upnp.name`), automatic public NTCP2+SSU2 external-address publication with TCP+UDP mapping and default-gateway NAT-PMP fallback, and NAT-PMP RFC 6886 codecs/client lifecycle, with offline scripted-transport tests. Mesh/Yggdrasil address/interface selection is explicitly out of scope; live controlled-gateway validation remains an external deployment gate.

- **Source:** `daemon/UPnP.cpp`, `libi2pd/util.cpp` interface helpers,
  Yggdrasil/mesh options in `Config.cpp` and `Transports.cpp`.
- **Target:** root network-environment module with Rust-only protocols.
  **Depends:** M04/M07/M08/M20/M26/M30.
- **Slices:** 1. Bounded discovery/XML parsing and UPnP mapping lifecycle.
  2. External-address change/refresh/shutdown behavior and untrusted gateway tests.
  3. Mesh address/interface selection, explicit proxy compatibility and publication.
- **Exit:** no miniupnpc binding; malicious discovery/XML cannot cause SSRF or
  unbounded work; mappings cleaned up where possible; real controlled gateway/
  mesh tests and documented unsupported environments.

## Full-parity expansion modules — planning (M54–M69)

Added 2026-12-19 to decompose the remaining full pure-Rust i2pd parity work
into countable modules. These IDs are stable and do not reuse the historical
unused IDs. Hours are preliminary **base engineering hours** before system
reserve and exclude external deployment/validation gates. Contracts and
detailed exit evidence will be written when each module starts.

Status key: **complete** = all scoped exit evidence passes; **partial** = some
slices already exist in the core implementation, remaining scope is open;
**blocked** = requires a reviewed pure-Rust provider/dependency decision before
implementation can proceed; **unstarted** = no scoped implementation yet.

| Module | Scope | Status | Depends on | Base estimate |
| --- | --- | --- | --- | ---: |
| **M54 — Floodfill router service** | `floodfill=true` activation, `caps=f` RouterInfo, DHT store/serve/forward for RouterInfo/LeaseSet/encrypted/meta records, lookup forwarding and hints, storage/rate budgets, metrics and transit coexistence — complete, see [M54](M54.md) | complete | M21/M22/M23/M38 | 80–160 h |
| **M55 — Router family policy** | Nonempty `family`/`trust.family`, family certificate create/sign/verify, membership checks in admission/selection/trust, config and negative tests — complete, see [M55](M55.md) | complete | M16/M17/M24 | 24–48 h |
| **M56 — Advanced destination policy runtime** | Destination.h runtime completion: nicknames, encrypted LeaseSet authorization/private-key handling, fail-closed removal after implementation — complete, see [M56](M56.md) | complete | M04/M18/M38/M40 | 32–64 h |
| **M57 — Per-service tunnel pools and idle rebuild** | Isolated per-service/destination tunnel pools, latency filters, hop/quantity variance, closeIdleTime/newDestOnResume rebuild semantics — complete, see [M57](M57.md) | complete | M04/M34/M38/M42/M48 | 64–128 h |
| **M58 — Live ratchet rotation and reply tunnels** | Live session rotation, ACK/status maintenance, reply-tunnel interoperability and termination integration beyond current offline core — complete, see [M58](M58.md) | complete | M36/M37/M38/M39 | 48–96 h |
| **M59 — Live destination/transport hardening** | Automatic NS/NSR retry timer, `stats.i2p` fresh-NS interoperability, public SSU2/Java I2P validation harness, floodfill storage checks and streaming/lease edge hardening — complete for offline/loopback/harness scope, see [M59](M59.md); public stats.i2p/Java validation remains external | complete | M23/M27–M30/M36–M39 | 64–128 h |
| **M60 — Web console and i18n** | `http.*` console pages (status/client-tunnels/peers/logs/config), bounded six-language translation framework/resources and redacted log/config views — complete, see [M60](M60.md) | complete | M08/M50/M52 | 64–128 h |
| **M61 — Torrent service** | Bounded BitTorrent-over-I2P protocol engine, `type=torrents` configuration/snapshot, HTTP JSON-RPC/web, disk/resume/piece I/O, live tunnel RPC/web activation, HTTP/UDP tracker transport, outbound/inbound/magnet peers, BEP10/ut_metadata/BEP6/PEX/DHT extensions, local DHT codecs/routing/store and live discovery/announce loop, and Torrents I2PControl actions — complete, see [M61](M61.md); public tracker/peer/DHT interoperability remains external | complete | M38/M39/M42/M50 | 96–192 h |
| **M62 — BOB service** | Bounded BOB command engine, `bob.*` configuration, live command channel, standard inbound/outbound stream tunnels, SOCKS/HTTP proxy tunnel types, address-book/LeaseSet lookup and compatibility tests — complete, see [M62](M62.md) | complete | M38/M39/M41/M43 | 64–128 h |
| **M63 — Legacy identity and signature compatibility** | Pure-Rust DSA-SHA1, ECDSA P-256/P-384/P-521 and RSA PKCS#1 v1.5 signing/verification, legacy `LegacyPrivateKeys` records import/export/Base64, offline delegation records and compatibility identities — complete, see [M63](M63.md); live legacy i2pd interop remains external, RSA identity types have no upstream verifier | complete | M09/M10/M11/M16 | 96–192 h |
| **M64 — Legacy encryption and ElGamal precomputation** | Legacy ECIES-P256/AES-256-CBC blocks, bounded ElGamal fixed-base precomputation config/API, built-in ElGamal/ECIES-P256 legacy bootstrap providers and documented constant-time residual review — complete, see [M64](M64.md) | complete | M12/M36 | 48–96 h |
| **M65 — B33 offline keys and blinded naming** | B33OfflineKeys generation/parse/select, master/B33 offline LeaseSet2 builders, direct `.b33.i2p` SOCKS/HTTP/SAM resolution with encrypted LeaseSet lookup/decrypt/admission — complete, see [M65](M65.md) | complete | M13/M18/M41 | 48–96 h |
| **M66 — Yggdrasil mesh transport and reseed** | Active `meshnets.yggdrasil`, mesh `yggaddress`/interface selection, NTCP2 mesh RouterInfo publication/validation coexistence, plain-HTTP mesh reseed fetching and tests — complete, see [M66](M66.md) | complete | M04/M25/M26/M53 | 96–192 h |
| **M67 — GOST and post-quantum providers** | Self-authored pure-Rust Streebog/GOST R 34.10-2012, FIPS 203 ML-KEM-512/768/1024, PQ Noise initializers, hybrid crypto key types/config/identity/ratchet integration, NTCP2 3/4/5 and SSU2 3/4 handshake frames with independent vectors and live loopback tests — complete, see [M67](M67.md) | complete | M09/M10 | 96–192 h |
| **M68 — Client option matrices and I2PControl detail** | SAM version/option validation, transient destinations, DEST GENERATE material, SILENT and live process-wide master/subsession sharing; I2CP Mapping/typed Destination.h option matrix, reliability/expires, HOST/DEST lookup; HTTP/SOCKS edge matrices; control destination/service info and ConfigGet details — complete, see [M68](M68.md) | complete | M43/M44/M45/M48/M52 | 64–128 h |
| **M69 — Deferred Slint UI completion** | Active UI-03..UI-07 polish: offline country flags and config diff preview landed; service/destination editing depth, schema config editor, vector map/virtualization, logs/accessibility polish, deployment validation remain | partial | M50/M52/UI core | 80–160 h |

**Expansion module counts (module-count percentages, not effort):**
- Router/daemon full-parity modules M54–M68: **15 total — 15 complete (M54–M61, M62, M63, M64, M65, M66, M67, M68), 0 partial, 0 blocked, 0 unstarted; remaining 0/15 = 0% (complete 15/15 = 100%).**
- Including UI module M69: **16 total — 15 complete, 1 partial (M69), 0 blocked, 0 unstarted/deferred; remaining 1/16 = 6.3% (complete 15/16 = 93.8%; started 16/16 = 100%).**
- Combined with the 49 complete modern-core modules: **65 total — 64 complete, 1 partial, 0 blocked, 0 unstarted/deferred; remaining = 1/65 = 1.5% by module count; started = 65/65 = 100%; complete = 64/65 = 98.5%.**
- Preliminary base engineering estimate for M54–M69: **1,064–2,128 hours** (M54–M68: 984–1,968 h; M69: 80–160 h), before the 35–50% system reserve. These are planning ranges, not commitments; provider availability and upstream feature scope may move them.

**External validation/deployment gates (not counted as modules):** public Java
I2P/SSU2/`stats.i2p`/remote-floodfill validation, public HTTPS SU3 trust
distribution, controlled UPnP/NAT-PMP gateways, real systemd/KDE/cross-distro
installation, package signing/repository publication, power-loss testing,
independent security review and production anonymity assessment.

## Cross-cutting work, not additional counted modules

- Rust-only `xtask` for fixture provenance, dependency audits and opt-in local
  reference-process orchestration. It must not silently download/build C++ tools.
- A configuration/feature/platform support matrix and architecture decisions.
- Threat model, independent security review, deterministic mutation tests,
  multi-component simulations, benchmarks, soaks and release evidence.
- Audit fixes, compatibility discrepancies, migration and packaging rework.

Routine module tests/docs are in module hours. Whole-system work is represented
by the **35–50% reserve**, not a hidden 57th production module. External audit
fees/waiting time and substantial new primitive/TLS research are not estimated.