# ghosts-i2p: complete incremental rewrite plan

**Scope update 2026-12-17 (user decision):** Linux-only targets. Out-of-scope
modules have been removed from the backlog and source references. Active modern
scope is **49 modules**;
M11/M12/M25 retain restored interoperability subsets, and Windows/Win32/Haiku
platform code remains out of scope. Passing tests and reference-derived offline
fixtures are the acceptance bar; no specialist review gate.

Planning baseline: **2026-10-16**, local i2pd **2.61.0**, commit
`95ef8d1692f9c95b12757ba9851d955ec6689755`.

This is a source-grounded initial engineering estimate, not a completed protocol
audit. Counts were taken from this checkout; compatibility claims require future
tests. No production rewrite module is implemented by the scaffold.

## 1. Objective and non-negotiable constraints

Build an independently usable I2P router in Rust, eventually replacing the
in-scope behavior of this i2pd version. Preserve protocol interoperability, not
C++ classes, memory layouts, thread topology, or implementation accidents.

1. **Rust implementations only**, including third-party algorithm backends.
   No OpenSSL, Boost, zlib, miniupnpc, C/C++ wrappers, Go, or embedded
   interpreters. See [PURE_RUST.md](PURE_RUST.md) for the OS boundary and assembly.
2. Existing i2pd stays intact and can remain the user's daily router. It is not
   linked into ghosts-i2p. Incremental means a growing Rust implementation, not a
   mixed-language executable.
3. Every supported wire feature has specification references, bounded parsing,
   independent vectors, negative tests, and interoperability evidence.
4. No home-grown replacement cryptosystems. Missing reviewed Rust primitives
   are blockers or explicit unsupported features, never native fallbacks.
5. Anonymity and security are release properties requiring review. Memory safety
   alone, passing tests, and AI-generated code do not establish them.

## 2. How much needs rewriting?

There are **74 main C++ implementation units** in `libi2pd/`,
`libi2pd_client/`, `daemon/`, and `Win32/`, totaling **156 source/header files**
and **77,229 physical lines**. There are also **24 localization C++ units**,
one C++ wrapper implementation, Go/SWIG wrapper files, **13 C++ test files**,
a SAM shell test, configuration, assets, and packaging. These are not all built
on every platform. Physical lines include comments and blank lines.

The proposed rewrite has **49 logical work modules**, the workspace crates, and
eventually a Rust-only development harness (`xtask`, not a production crate).
These are planning units: one C++ file may become several Rust modules; several
C++ files may collapse into one responsibility. Do not confuse work-module,
source-file, crate, or test counts. [INVENTORY.md](INVENTORY.md) maps the sources;
[MODULES.md](MODULES.md) contains all 49 estimates and exit criteria.

### Scope tiers

| Tier | Included | Explicitly not yet included |
| --- | --- | --- |
| Offline foundation | codecs, bounded data parsing, vectors, configuration, storage | network routing or anonymity |
| Transport laboratory | authenticated NTCP2 to reference peers, validated RouterInfo, I2NP exchange | usable application tunnels |
| Limited alpha | Linux, IPv4 outbound NTCP2, signed reseed, non-floodfill NetDb, multi-hop exploratory/client tunnels, modern destination encryption, streaming, a SAM stream subset, local keys, basic lifecycle | SSU2/NAT traversal, full SAM, full historical algorithms, production safety claims |
| Router beta | inbound/outbound NTCP2 + SSU2, IPv6, NAT handling, transit, recovery, modern LeaseSet variants, datagrams, HTTP/SOCKS, TCP/UDP forwarding, address book, full chosen SAM profile | all legacy/optional features and all platform integrations |
| Scoped parity | supported historical crypto, I2CP, floodfill, control, UPnP/NAT-PMP, platform services, migration and Rust embedding API | foreign-language ABI, SWIG/Go bindings, external companion GUI projects, distribution-store infrastructure |

"Full scoped parity" is deliberately not byte-for-byte parity with every user
interface, binary ABI, or package from upstream. Windows service/network behavior
and native app controls are in M50, but exact tray/UI appearance need not match.
External Android/Qt/macOS GUI repositories are outside this checkout and scope.
If any in-scope algorithm/platform cannot satisfy the pure-Rust rule, parity
remains blocked; do not quietly redefine "complete". Deprecated ignored options
are explicitly classified, not automatically copied as working features.

## 3. Architecture

The offline CLI and seven libraries through ghosts-i2p-destination exist.
The root executable still needs to integrate the router engines. See
[PROGRESS](PROGRESS.md) for status and [PARITY-REVIEW](PARITY-REVIEW.md)
for behavior gaps, including the integrated Slint desktop application.
Create additional crates only as real code needs them. Planned layout:

```text
ghosts-i2p/
  Cargo.toml                 workspace; ghosts-i2p executable and daemon integration
  src/                       CLI and lifecycle composition (M50)
  crates/
    ghosts-i2p-core/             M01–M08: types, codecs, config, I/O policies, runtime
    ghosts-i2p-crypto/           M09–M13: reviewed primitives and I2P-specific adapters
    ghosts-i2p-protocol/         M16–M19: signed wire objects and I2NP codecs
    ghosts-i2p-netdb/            M21–M25: DHT, persistence, lookups, profiles, bootstrap
    ghosts-i2p-transport/        M26–M30: NTCP2, SSU2, transport selection
    ghosts-i2p-tunnel/           M31–M35: builds, forwarding, pools, transit
    ghosts-i2p-destination/      M36–M40: garlic, ratchets, destinations, streams, datagrams
    ghosts-i2p-client/           M41–M48: names, services, SAM, proxies, forwarding, I2CP
  xtask/                     later: Rust fixture tooling, audits, local interop runner
  tests/                     offline integration, opt-in loopback interoperability
  docs/                      plan, progress, decisions, security and support matrix
```

M20 (router context), M50–M53 (operations) live in the root daemon library/binary
or its internal modules. **Desktop architecture decision:** Linux daemon
(`ghosts-i2p daemon`, systemd --user) plus separate Slint UI client
(`ghosts-i2p ui --minimized`, KDE Autostart/tray) over a same-user Unix-socket
JSON-RPC control API; see [UI-ARCHITECTURE](UI-ARCHITECTURE.md). An embedding API is Rust-only (M42/M50), not a C ABI.
Root daemon code composes crates; low-level crates must never depend on it.

### Desktop full-control workstream (UI-01–UI-07)

The Slint UI is planned to become the complete, fast, presentation-grade
operator surface for the daemon, not just a status monitor. The full slice
definitions, acceptance criteria, control API additions (revisioned snapshots/
deltas, config/service/destination/peer/tunnel/log/action methods) and
performance budgets are maintained in
[UI-ARCHITECTURE.md](UI-ARCHITECTURE.md#full-control-desktop-product-workstream-user-decision-2026-12-17).
It covers full daemon/router control, schema-driven config editing, client
service and destination management, peer/tunnel/log views, optional local-only
offline country flags/map for public peer endpoints (never destination
geolocation or clearnet lookups), a cohesive dark-first visual system, and
fast bounded updates (thin UI thread, coalesced revisions, lazy lists, no work
when minimized). UI slices are tracked separately from the 49 protocol/module
counts; their evidence and status are recorded in `PROGRESS.md` and
`UI-ARCHITECTURE.md`.

### Dependency direction and ownership

```text
core → crypto → protocol
core + protocol → netdb, transport
core + crypto + protocol → tunnel
core + crypto + protocol + tunnel interfaces → destination
destination + core + protocol → client
root daemon → all components; wires commands/events together
```

The arrows describe allowed dependence, not an obligation to pull in every
preceding crate. Crypto need not depend on config or HTTP. Keep internal core
APIs narrow; split foundational types later if dependency size justifies it.

- **Protocol parsers** take bytes and limits, return values/errors, never open
  sockets, read clocks, allocate directly from unvalidated lengths, or mutate
  global state. Use explicit checked integer conversion and byte order.
- **Protocol engines** consume events and emit actions. Inject clocks, randomness,
  transport handles, and storage. A deterministic test can drive a whole session.
- **Async adapters** will run sockets/timers and bounded channels. M07 currently
  provides a std-only cooperative executor/channel/timer/worker kernel, not an
  I/O reactor. Tokio remains a candidate subject to source/backend audit. No
  thread per peer and no implication that std Future alone supplies async I/O.
- **Ownership**: supervisor owns lifecycle; session actor owns its keys/counters;
  tunnel manager owns tunnel state; destination owns its ratchets and streams.
  No `Arc<Mutex<Everything>>`, unbounded queues, or locks held across `.await`.
- **Interface seams**: transport sends validated I2NP envelopes by router hash;
  NetDb resolves hashes via injected query/tunnel handles; tunnel engines emit
  forwarding/build actions; destinations use a tunnel handle; clients use a
  destination handle. Inject handles to avoid crate cycles.
- CPU-heavy cryptography and compression run in bounded worker capacity, not on
  a socket executor indefinitely. Stop, drain, and join tasks predictably.
- Wall clock is for protocol timestamps/expiry; monotonic clock is for timers.
  Clock skew must not silently weaken signature or expiration validation.

Decide public APIs in short architecture decision records before large modules.
Do not stabilize a general plugin API before routing actually works.

## 4. Milestones and dependency order

Numbers below are **cumulative engineering hours**, including milestone-specific
integration allowance. They are approximate delivery bands, not sums of every
entire module touched: an alpha may implement a tested subset of M11/M18/M43
without declaring those whole modules done.

| Gate | Cumulative hours | Demonstration required |
| --- | ---: | --- |
| G0: project scaffold | created now; no protocol estimate credited | build, test, honest status, no network activity |
| G1: offline foundation | 250–450 | checked codecs, crypto vectors for modern core, signed fixture parsing, deterministic harness; TLS provider decision recorded |
| G2: transport laboratory | 650–1,150 | bidirectional standard NTCP2 authentication and I2NP exchange against reference routers on an isolated network |
| G3: limited alpha | 1,800–3,200 | restart with retained test keys, signed bootstrap, lookup, multi-hop tunnels, garlic/ratchet and streaming, outbound and inbound test stream through basic SAM |
| G4: router beta | 3,200–6,000 | SSU2/NAT, inbound operation, proxies/names/forwarding, loss recovery, resource limits and long-running isolated interop |
| G5: scoped parity + hardening | 4,347–8,910 | all 49 module exits, support/config matrix, tests, audits, release and rollback drills |

An offline-only G1 can still be useful while public-network validation is
pending. Standard handshakes are the only wire modes in scope.

### Recommended implementation waves

1. M01–M08 foundation; audit candidate dependencies early. M01/M02 first.
2. M09/M10, the reseed-required verifier subset of M11, M16/M17/M19.
   Add M13 and M18's modern formats as destination work approaches.
3. M20, M21/M22/M24, a local-fixture M25, M26/M27, M50 minimum lifecycle.
   Complete signed online M25 only after the pure-Rust HTTPS gate passes.
4. M31/M32/M33/M34; integrate M23 tunnel lookups. Resolve the bootstrap cycle
   with a local peer set and direct queries, then exploratory tunnels. Do not
   pretend a mocked lookup proves a working router.
5. M36/M37/M38/M39, M41 local naming, M42, the SAM streaming subset of M43.
   This closes the first usable end-to-end vertical slice.
6. M28/M29/M30 and M35, M40, full M41/M43, M44–M47. Expand IPv6, inbound
   reachability, persistence/recovery, and rate limiting. Then M52 basics.
7. Complete M11/M12/M13 and all remaining formats, M48, M50/M52/M53
   platform/operations behavior.
8. Whole-system rework, interoperability matrix, independent security review,
   release candidates. Hardening also happens throughout, not only in this last
   wave.

This order is not M01 through M53 in sequence. Hardening and public-network
validation do not block local alpha development. Phase boundaries are
integration points; keep the main branch compiling after every daily slice.

## 5. Effort estimate and calendar reality

The per-module estimates include specification study, implementation, ordinary
unit/negative tests, documentation, and local module integration. They do not
assume a complete test suite already exists in C++. They are person-hours of
focused engineering, including human review of AI-assisted output.

| Work area | Module count | Base hours |
| --- | ---: | ---: |
| Foundation M01–M08 | 8 | 196–356 |
| Cryptography M09–M13 | 5 | 264–480 |
| Wire objects/context M16–M20 | 5 | 272–504 |
| NetDb/bootstrap M21–M25 | 5 | 280–512 |
| Transports M26–M30 | 5 | 496–912 |
| Tunnels M31–M35 | 5 | 392–720 |
| Destinations M36–M40 | 5 | 536–976 |
| Client services M41–M48 | 8 | 576–1,064 |
| Operations/platforms M50, M52–M53 | 3 | 208–416 |
| **Base total** | **49** | **3,220–5,940** |
| Cross-component integration, security fixes, soak tests, packaging and rework | — | **+35% low / +50% high** |
| **Planning envelope** | **49** | **4,347–8,910** |

The reserve covers engineering/remediation time, not fees or waiting lists for
external audits, certification, app stores, hardware purchase, or legal review.
It assumes access to an experienced Rust/networking engineer and protocol review.
Learning Rust or I2P from scratch can increase it substantially. A missing
reviewed pure-Rust TLS or crypto implementation can delay parity indefinitely;
the estimate is conditional on resolving these blockers without new research.

| Sustainable focused hours/week | Limited alpha, months | Full scoped parity, months |
| ---: | ---: | ---: |
| 30 (approximately full-time after overhead) | 14–25 | 40–83 |
| 15 | 28–49 | 80–165 |
| 10 (two hours, five days/week) | 41–74 | 120–248 |
| 5 (one hour, five days/week) | 83–147 | 240–496 |

Formula: hours / weekly focused hours / 4.345. Round up for scheduling. These
are single-contributor equivalents, not proposed deadlines. Multiple developers
can overlap work, but state machines, interop, review, and shared interfaces
prevent dividing the whole calendar by team size. No fixed AI speed multiplier
is assumed. A narrower well-tested router is a more practical first goal than
promising complete i2pd parity from short daily sessions.

After 20 sessions, then after each gate: compare actual effort to estimates,
measure review/rework, revise remaining estimates, and record the new baseline.
Do not increase completion percentages merely because files or stubs exist.

## 6. Compatibility and migration

Maintain a support matrix with: wire feature/type/version, source/spec reference,
Rust status, supported parameter sets, fixture evidence, interop evidence,
default setting, and deliberate differences. Useful states: unimplemented,
parse-only, tested subset, interoperable, reviewed, released. Unknown type IDs
are never treated as a supported default.

- **Wire compatibility:** stable I2P formats are the primary contract. Record
  exact spec revision and baseline behavior for discrepancies.
- **Configuration:** inventory every option in `Config.cpp`, tunnel keys in
  `ClientContext.cpp`, and examples in `contrib/`. Classify each as supported,
  renamed, deprecated/ignored with warning, or rejected. Preserve documented
  CLI-over-file precedence where implemented and test it explicitly. Do not
  silently accept an option for an unavailable security feature.
- **Storage:** use a separate ghosts-i2p data directory and format version. Do not
  reuse or mutate the running i2pd directory. Import a copy of selected identities
  only after format/permission validation; do not run two routers with the same
  identity simultaneously. Fresh keys are the default for laboratory tests.
- **Keys:** export/import needs a round-trip and known-reference test for every
  claimed key type, including offline signatures. Never "migrate" by regenerating
  keys under an existing destination name.
- **Runtime coexistence:** use explicit non-conflicting ports and independent
  data directories for reference processes. No replacement of system services
  until the user opts in after the relevant release gate.
- **Rollback:** stop ghosts-i2p, retain its data for diagnosis, restart the untouched
  i2pd instance. Restore imports from backup, never downgrade a changed directory
  in place. Document incompatibilities in every release.

## 7. Test strategy and definition of done

### Evidence layers

1. **Specifications and vectors:** prefer published vectors; annotate source,
   license, version, and assumptions. Existing `tests/` covers some crypto/base
   and HTTP behavior, not an exhaustive router conformance suite.
2. **Unit/negative tests:** malformed, truncated at every field, unsupported IDs,
   overflow, extra bytes, invalid MAC/signature, nonce exhaustion and replay,
   expired/future timestamps, invalid state transitions, cancellation and limits.
3. **Property/mutation tests:** bounded parser round-trip/canonicalization where
   meaningful; Rust-only deterministic mutation harness and optionally reviewed
   `proptest`. Round-trip tests alone cannot reveal shared encoder/decoder bugs.
   Do not add C++ libFuzzer/cargo-fuzz as an unnoticed language exception.
4. **Deterministic simulations:** fake clock, seeded test-only RNG, loss,
   duplication, reordering, MTU changes, NAT mappings, retries, resource pressure,
   ratchet key loss, shutdown/restart. Production randomness must remain an OS
   CSPRNG; deterministic test seeding must be impossible in production builds.
5. **Differential/reference tests:** compare independently obtained fixtures and
   behavior against this i2pd revision. Use Java I2P as another oracle where
   feasible, as a separate external process only. Neither becomes a dependency
   of ghosts-i2p or of offline tests. Never declare C++ behavior authoritative when
   it contradicts the protocol/security requirements; document the discrepancy.
6. **Isolated interoperability:** opt-in loopback/test network, fresh identities,
   known peer set, restricted egress, reference i2pd and Java router versions
   recorded. A reference process is not built into the project. Network tests
   require explicit user approval and are not run by normal `cargo test`.
7. **Release evidence:** rate-limited public-network pilot only with approval,
   24-hour beta smoke/72-hour release-candidate soak as initial minimum targets,
   resource/failure profiling, then independent crypto/protocol/anonymity review.
   Time spent running a soak is not automatically engineering labor. Soak length
   alone is not proof of security or stability.

### Per-module exit checklist

- All implementation slices and prerequisites complete for its claimed scope.
- Spec/behavior references, public API, explicit limits and error taxonomy.
- No secret-bearing `Debug`/logs; key erasure, ownership, timing considerations
  reviewed where relevant. No panics driven by untrusted input.
- Positive, negative, boundary, mutation/property, and integration tests pass.
- Dependency source/backend and license reviews pass; unsafe remains forbidden
  in project code; transitive implementation meets pure-Rust policy.
- Evidence and unsupported cases recorded in the support matrix/progress ledger.
- Formatter, tests, Clippy, and the relevant interop gates pass. Human review is
  required; a generated implementation and self-authored tests alone are not an
  independent correctness review.

### Initial performance policy

Measure reference throughput, handshake latency, memory, CPU, tunnel success,
lookup latency, stream recovery, and queue occupancy on identical hardware and
topology. Set numerical performance budgets after G2 measurements rather than
inventing unsupported claims. Enforce hard resource limits from day one. Do not
weaken authentication, padding, peer diversity, or replay protection for speed.

## 8. Security defaults

- Fail closed on unauthenticated reseed, unknown algorithms, tampering, expired
  credentials, unavailable cryptographic providers, and nonce exhaustion.
- Loopback-only application/control listeners by default; authentication and
  explicit operator acknowledgement before non-loopback control exposure.
- No clearnet DNS resolution or direct connection fallback for `.i2p` requests;
  outproxies and clearnet bootstrap are separate, explicit policies.
- No unrestricted filesystem paths from archives/remote objects, no zip bombs,
  bounded decompression and request/handshake/header sizes.
- Per-peer/session/global memory, work, timer, queue and retry budgets; avoid
  reflection/amplification, unauthenticated expensive crypto, and deadlocks.
- Peer selection preserves diversity and resists eclipse/Sybil concentration;
  do not copy heuristics without documenting anonymity consequences.
- Redacted logs, no destination/peer linkability telemetry by default. Crash
  reports and traces need explicit privacy review.
- Threat model covers malicious peers, local untrusted clients, compromised
  reseed endpoints, file tampering, clock manipulation, NAT and traffic analysis.

## 9. Major risks and stop conditions

| Risk | Mitigation / stop condition |
| --- | --- |
| Pure-Rust TLS provider availability and maturity | Adopted pure-Rust `rustls` custom provider with RSA/Ed25519/ECDSA verification; public-network validation remains external. No insecure HTTPS workaround. |
| Rare legacy/ElGamal/RedDSA/Elligator gaps | Capability matrix early; reuse reviewed Rust primitives; separate unsupported types; no speculative crypto in release. |
| Tunnels, ratchets, SSU2 and streaming interact badly | Explicit state machines and deterministic fault simulations; integrate vertical slices early, not only at the end. |
| Privacy regressions despite correct packets | Dedicated review of peer selection, padding/timing, errors, proxy headers, names, logs and downgrade paths. |
| Platform parity conflicts with dependency rules | Audit each target/backend separately. Rust OS API access is allowed; bundled foreign implementations are not. Unverified targets are not advertised. |
| Tiny sessions create context loss | Stable task IDs, one next task, recorded references/fixtures/decisions, weekly integration and monthly re-estimation. |
| Upstream changes during a multi-year rewrite | Pin this baseline; review new protocol/security changes separately and update estimates explicitly. |
| Lack of independent review | Keep experimental status and withhold production-anonymity claims, even if all implementation tasks appear finished. |

## 10. Next batch

See [PROGRESS.md](PROGRESS.md) for current remaining work and acceptance
evidence. Protocol slices remaining are live SSU2 relay/PeerTest forwarding,
config-file live reload/service-listener detail, and deployment/public-network
validation. The Slint full-control product workstream (UI-01–UI-07: full daemon
control, rich polished presentation, optional local-only country flags/map, and
fast bounded updates) is planned in
[UI-ARCHITECTURE.md](UI-ARCHITECTURE.md#full-control-desktop-product-workstream-user-decision-2026-12-17)
and tracked in `PROGRESS.md`. Do not relabel incomplete work as complete to meet
a batch size.
